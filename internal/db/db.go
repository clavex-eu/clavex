package db

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clavex-eu/clavex/internal/config"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	pgxdriver "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/rs/zerolog/log"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Manager holds the connection pool and, when running in embedded mode,
// the lifecycle handle for the bundled PostgreSQL process.
type Manager struct {
	Pool     *pgxpool.Pool
	embedded *embeddedpostgres.EmbeddedPostgres // nil in external mode
}

// Close shuts down the connection pool and, in embedded mode, stops the
// PostgreSQL process cleanly.
func (m *Manager) Close() {
	m.Pool.Close()
	if m.embedded != nil {
		if err := m.embedded.Stop(); err != nil {
			log.Error().Err(err).Msg("failed to stop embedded postgres")
		} else {
			log.Info().Msg("embedded postgres stopped")
		}
	}
}

// Open initialises the database according to the configuration:
//   - "external": connects to the user-supplied DSN.
//   - "embedded": starts a managed PostgreSQL process and connects to it.
func Open(cfg config.DatabaseConfig) (*Manager, error) {
	switch cfg.Mode {
	case config.DatabaseModeEmbedded:
		return openEmbedded(cfg)
	case config.DatabaseModeExternal, "": // default to external
		return openExternal(cfg)
	default:
		return nil, fmt.Errorf("unknown database.mode %q (valid: external, embedded)", cfg.Mode)
	}
}

// openExternal connects to a pre-existing PostgreSQL server using the DSN
// supplied in the configuration.
func openExternal(cfg config.DatabaseConfig) (*Manager, error) {
	if cfg.DSN == "" {
		return nil, fmt.Errorf("database.dsn must be set when database.mode is \"external\"")
	}
	pool, err := newPool(cfg.DSN, cfg.MaxConns, cfg.MinConns)
	if err != nil {
		return nil, err
	}
	log.Info().Str("mode", "external").Msg("database connected")
	return &Manager{Pool: pool}, nil
}

// openEmbedded starts an embedded PostgreSQL instance managed by the process,
// then returns a connected pool. The binary is cached in the system cache
// directory and re-used across restarts; data files persist in DataDir.
func openEmbedded(cfg config.DatabaseConfig) (*Manager, error) {
	dataDir := cfg.Embedded.DataDir
	if dataDir == "" {
		cacheDir, err := os.UserCacheDir()
		if err != nil {
			cacheDir = os.TempDir()
		}
		dataDir = filepath.Join(cacheDir, "clavex", "pgdata")
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create embedded postgres data dir: %w", err)
	}

	pg := embeddedpostgres.NewDatabase(
		embeddedpostgres.DefaultConfig().
			Username(cfg.Embedded.Username).
			Password(cfg.Embedded.Password).
			Database(cfg.Embedded.Database).
			Port(cfg.Embedded.Port).
			DataPath(dataDir).
			Logger(&embeddedPostgresLogger{}),
	)

	log.Info().
		Str("data_dir", dataDir).
		Uint32("port", cfg.Embedded.Port).
		Msg("starting embedded postgres")

	if err := pg.Start(); err != nil {
		return nil, fmt.Errorf("start embedded postgres: %w", err)
	}

	dsn := fmt.Sprintf(
		"postgres://%s:%s@localhost:%d/%s?sslmode=disable",
		cfg.Embedded.Username,
		cfg.Embedded.Password,
		cfg.Embedded.Port,
		cfg.Embedded.Database,
	)

	pool, err := newPool(dsn, cfg.MaxConns, cfg.MinConns)
	if err != nil {
		_ = pg.Stop()
		return nil, err
	}

	log.Info().Str("mode", "embedded").Msg("database connected")
	return &Manager{Pool: pool, embedded: pg}, nil
}

func newPool(dsn string, maxConns, minConns int32) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse dsn: %w", err)
	}
	if maxConns > 0 {
		poolCfg.MaxConns = maxConns
	}
	if minConns > 0 {
		poolCfg.MinConns = minConns
	}
	// Set search_path so queries work transparently after migration 000017 moves
	// tables into the identity / sessions / audit schemas.
	poolCfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET search_path = identity, sessions, audit, public`)
		return err
	}

	pool, err := pgxpool.NewWithConfig(context.Background(), poolCfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}
	if err := pool.Ping(context.Background()); err != nil {
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

// reconcileMigrationsBookkeeping retains the pre-pin clean-ledger compatibility
// repair under the same advisory-lock identity as golang-migrate. Up subsequently
// reacquires that lock and rereads the authoritative version. Neither dirty ledger may be
// repaired automatically; unknown or multi-row bookkeeping fails closed.
func reconcileMigrationsBookkeeping(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var name string
	if err := tx.QueryRow(ctx, "SELECT current_database()").Scan(&name); err != nil {
		return err
	}
	lockID, err := migrationLedgerLockID(name)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockID); err != nil {
		return err
	}
	type position struct {
		version int64
		dirty   bool
	}
	read := func(schema string) (*position, error) {
		var reg *string
		if err := tx.QueryRow(ctx, "SELECT to_regclass($1)::text", schema+".schema_migrations").Scan(&reg); err != nil {
			return nil, err
		}
		if reg == nil {
			return nil, nil
		}
		// The migration advisory lock serialises cooperating startups. Do not
		// demand UPDATE privileges for a clean, SELECT-only no-change startup.
		rows, err := tx.Query(ctx, "SELECT version, dirty FROM "+pgx.Identifier{schema, "schema_migrations"}.Sanitize())
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var result *position
		for rows.Next() {
			if result != nil {
				return nil, fmt.Errorf("%s.schema_migrations has multiple rows", schema)
			}
			result = &position{}
			if err := rows.Scan(&result.version, &result.dirty); err != nil {
				return nil, err
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if result != nil {
			if result.dirty {
				return nil, fmt.Errorf("%s.schema_migrations is dirty at %d; explicit operator recovery required", schema, result.version)
			}
			entries, err := migrationsFS.ReadDir("migrations")
			if err != nil {
				return nil, err
			}
			known := false
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), fmt.Sprintf("%06d_", result.version)) && strings.HasSuffix(entry.Name(), ".up.sql") {
					known = true
					break
				}
			}
			if !known {
				return nil, fmt.Errorf("%s.schema_migrations has unsupported version %d", schema, result.version)
			}
		}
		return result, nil
	}
	public, err := read("public")
	if err != nil {
		return err
	}
	historical, err := read("identity")
	if err != nil {
		return err
	}
	if historical == nil || (public != nil && public.version >= historical.version) {
		return tx.Commit(ctx)
	}
	if public == nil {
		_, err = tx.Exec(ctx, "INSERT INTO public.schema_migrations (version, dirty) VALUES ($1, false)", historical.version)
	} else {
		result, updateErr := tx.Exec(ctx, "UPDATE public.schema_migrations SET version=$1 WHERE version=$2 AND NOT dirty", historical.version, public.version)
		if updateErr != nil {
			return updateErr
		}
		if result.RowsAffected() != 1 {
			return fmt.Errorf("migration bookkeeping changed during reconciliation")
		}
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Migrate applies all pending up-migrations using golang-migrate.
// Migrations are embedded at compile time from internal/db/migrations/.
func Migrate(pool *pgxpool.Pool) error {
	// Construct the pinned ledger first. Reconcile under its existing lock ID;
	// golang-migrate then reacquires the lock and rereads version/dirty state.
	m, err := newMigrator(pool)
	if err != nil {
		return err
	}
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), m.LockTimeout)
	defer cancel()
	if err := reconcileMigrationsBookkeeping(ctx, pool); err != nil {
		return fmt.Errorf("reconcile migrations bookkeeping: %w", err)
	}

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("run migrations: %w", err)
	}

	v, _, _ := m.Version()
	log.Info().Uint("version", uint(v)).Msg("database schema up to date")
	return nil
}

// MigrateDown rolls back n migration steps (pass -1 for all).
func MigrateDown(pool *pgxpool.Pool, steps int) error {
	m, err := newMigrator(pool)
	if err != nil {
		return err
	}
	defer m.Close()

	if steps < 0 {
		return m.Down()
	}
	return m.Steps(-steps)
}

// MigrateTo migrates to a specific version (up or down).
func MigrateTo(pool *pgxpool.Pool, version uint) error {
	m, err := newMigrator(pool)
	if err != nil {
		return err
	}
	defer m.Close()
	return m.Migrate(version)
}

// MigrateVersion returns the current applied migration version.
func MigrateVersion(pool *pgxpool.Pool) (uint, bool, error) {
	m, err := newMigrator(pool)
	if err != nil {
		return 0, false, err
	}
	defer m.Close()
	return m.Version()
}

// MigrateForce force-sets the schema version without executing SQL.
// Use only to recover from a failed migration that left the DB in a dirty state.
func MigrateForce(pool *pgxpool.Pool, version int) error {
	m, err := newMigrator(pool)
	if err != nil {
		return err
	}
	defer m.Close()
	return m.Force(version)
}

func newMigrator(pool *pgxpool.Pool) (*migrate.Migrate, error) {
	src, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("create migration source: %w", err)
	}

	driver, err := openMigrationDriver(pool)
	if err != nil {
		return nil, err
	}
	m, err := migrate.NewWithInstance("iofs", src, "pgx5", driver)
	if err != nil {
		_ = driver.Close()
		return nil, fmt.Errorf("create migrator: %w", err)
	}
	m.Log = &migrateLogger{}
	return m, nil
}

const (
	migrationLedgerSchema = "public"
	migrationLedgerTable  = "schema_migrations"
)

// Keep the stable pgx URL driver's DatabaseName convention for existing writers.
// Its Open method uses the decoded URL path, including the leading slash.
func migrationDriverDatabaseName(databaseName string) string {
	return "/" + databaseName
}

func migrationLedgerLockID(databaseName string) (string, error) {
	return database.GenerateAdvisoryLockId(migrationDriverDatabaseName(databaseName), migrationLedgerSchema, migrationLedgerTable)
}

func openMigrationDriver(pool *pgxpool.Pool) (database.Driver, error) {
	// Use a dedicated migration connection with the pool's actual transport
	// settings. Resolve the name at the server, including implicit database
	// defaults, so textual DSN differences cannot split the ledger lock.
	cc := pool.Config().ConnConfig.Copy()
	if cc.RuntimeParams == nil {
		cc.RuntimeParams = make(map[string]string)
	}
	cc.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	conn := stdlib.OpenDB(*cc)
	var name string
	if err := conn.QueryRow("SELECT current_database()").Scan(&name); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("resolve migration database: %w", err)
	}
	driver, err := pgxdriver.WithInstance(conn, &pgxdriver.Config{
		DatabaseName:          migrationDriverDatabaseName(name),
		SchemaName:            migrationLedgerSchema,
		MigrationsTable:       pgx.Identifier{migrationLedgerSchema, migrationLedgerTable}.Sanitize(),
		MigrationsTableQuoted: true,
	})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("open migration driver: %w", err)
	}
	return driver, nil
}

// migrateLogger bridges golang-migrate log output to zerolog.
type migrateLogger struct{}

func (l *migrateLogger) Printf(format string, v ...interface{}) {
	log.Info().Str("component", "migrate").Msgf(format, v...)
}
func (l *migrateLogger) Verbose() bool { return false }

// embeddedPostgresLogger bridges embedded-postgres output to zerolog.
type embeddedPostgresLogger struct{}

func (l *embeddedPostgresLogger) Write(p []byte) (int, error) {
	log.Debug().Str("component", "embedded-postgres").Msg(string(p))
	return len(p), nil
}
