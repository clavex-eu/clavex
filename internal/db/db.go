package db

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sync/singleflight"
	"os"
	"path/filepath"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/metrics"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/golang-migrate/migrate/v4"
	pgxdriver "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/rs/zerolog/log"
)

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

	// Keep any existing query/connect tracing while observing real acquisitions.
	if poolCfg.ConnConfig.Tracer == nil {
		poolCfg.ConnConfig.Tracer = metrics.PoolAcquireTracer{}
	} else {
		poolCfg.ConnConfig.Tracer = multitracer.New(poolCfg.ConnConfig.Tracer, metrics.PoolAcquireTracer{})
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

// Migrate applies all pending up-migrations using golang-migrate.
// The selected immutable historical lineage and future plan are embedded at compile time.
var bootstrapFlights singleflight.Group

// Migrate shares only concurrent, identical bootstrap requests on one pool.
// PostgreSQL still serializes distinct pools, processes and legacy admissions.
// Completed attempts (including failures) are never cached.
func Migrate(pool *pgxpool.Pool) error {
	_, err, _ := bootstrapFlights.Do(fmt.Sprintf("%p", pool), func() (any, error) {
		return nil, MigrateWithLegacyAdmission(pool, nil)
	})
	return err
}

// LegacyAdmission records an operator's explicit source-lineage statement for
// an installation predating the M1 journal. It never authorises conversion.
type LegacyAdmission struct {
	Lineage       string
	Version       uint
	HistorySHA256 string
}

func MigrateWithLegacyAdmission(pool *pgxpool.Pool, admission *LegacyAdmission) error {
	m, driver, err := buildMigrator(pool)
	if err != nil {
		return err
	}
	defer m.Close()
	if admission != nil {
		copy := *admission
		driver.legacy = &copy
	}

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("run migrations: %w", err)
	}

	v, _, _ := m.Version()
	log.Info().Uint("version", uint(v)).Msg("database schema up to date")
	return CheckSchemaAdmission(pool)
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
func MigrateForce(_ *pgxpool.Pool, _ int) error {
	return fmt.Errorf("unverified force is disabled; use receipt-based recover or supported snapshot recovery")
}

// RecoverMigration acknowledges only an exact committed future transaction.
// Failed transactions without receipts require operator diagnosis/snapshot recovery.
func RecoverMigration(pool *pgxpool.Pool, version uint, contractHash string) error {
	return recoverMigration(pool, version, contractHash, false)
}

// RetryMigration resets only a known, uncommitted transactional future entry.
// It requires the exact contract hash and still-valid preconditions.
func RetryMigration(pool *pgxpool.Pool, version uint, contractHash string) error {
	return recoverMigration(pool, version, contractHash, true)
}

func recoverMigration(pool *pgxpool.Pool, version uint, contractHash string, retry bool) error {
	m, driver, err := buildMigrator(pool)
	if err != nil {
		return err
	}
	defer m.Close()
	driver.retry = retry
	driver.recoverVersion = version
	driver.recoverHash = contractHash
	if len(contractHash) != 64 {
		return fmt.Errorf("exact contract SHA256 required")
	}
	if err = driver.Lock(); err != nil {
		return err
	}
	return driver.Unlock()
}

func newMigrator(pool *pgxpool.Pool) (*migrate.Migrate, error) {
	m, _, err := buildMigrator(pool)
	return m, err
}

func buildMigrator(pool *pgxpool.Pool) (*migrate.Migrate, *lineageDriver, error) {
	history, data, err := migrationHistory()
	if err != nil {
		return nil, nil, err
	}
	plan, err := loadMigrationPlan(history, data)
	if err != nil {
		return nil, nil, err
	}
	src, err := newPlannedSource(history, plan)
	if err != nil {
		return nil, nil, err
	}
	cc := pool.Config().ConnConfig.Copy()
	cc.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	cc.RuntimeParams["lock_timeout"] = "30s"
	cc.RuntimeParams["standard_conforming_strings"] = "on"
	conn := stdlib.OpenDB(*cc)
	// Use the existing pgx driver, dedicated session lock and pinned public ledger.
	base, err := pgxdriver.WithInstance(conn, &pgxdriver.Config{MigrationsTable: `"public"."schema_migrations"`, MigrationsTableQuoted: true, SchemaName: "public"})
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	driver := &lineageDriver{Driver: base, db: conn, plan: plan}
	m, err := migrate.NewWithInstance("catalog", src, "pgx5", driver)
	if err != nil {
		_ = base.Close()
		return nil, nil, err
	}
	m.Log = &migrateLogger{}
	m.LockTimeout = 40 * time.Second
	return m, driver, nil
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
