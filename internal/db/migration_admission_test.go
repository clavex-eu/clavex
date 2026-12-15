package db

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	pgxdriver "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

// Uses only the existing integration/CI PostgreSQL. Each test owns a database,
// never the caller's application data or an additional laboratory/service.
func lineageTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("M1 migration SQL gates require the configured CI PostgreSQL")
		}
		t.Skip("existing CI PostgreSQL TEST_DATABASE_URL required")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	name := "m1_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE DATABASE "+quoted)
	require.NoError(t, err)
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.Database = name
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() {
		pool.Close()
		_, err := admin.Exec(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)")
		if err != nil {
			t.Errorf("fixture cleanup: %v", err)
		}
		admin.Close()
	})
	return pool
}

func frozenPosition(t *testing.T, pool *pgxpool.Pool, version uint) {
	t.Helper()
	h, _, err := migrationHistory()
	require.NoError(t, err)
	src, err := iofs.New(h, ".")
	require.NoError(t, err)
	conn := stdlib.OpenDB(*pool.Config().ConnConfig)
	driver, err := pgxdriver.WithInstance(conn, &pgxdriver.Config{MigrationsTable: `"public"."schema_migrations"`, MigrationsTableQuoted: true, SchemaName: "public"})
	require.NoError(t, err)
	m, err := migrate.NewWithInstance("legacy", src, "pgx5", driver)
	require.NoError(t, err)
	defer m.Close()
	started := time.Now()
	require.NoError(t, m.Migrate(version))
	t.Logf("immutable historical SQL only to %d: %s", version, time.Since(started))
}

func schemaInventory(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var result string
	// Stable definitions and owner/ACL names, no OIDs, timestamps, data or secrets.
	err := pool.QueryRow(context.Background(), `SELECT COALESCE(jsonb_agg(x ORDER BY x::text),'[]'::jsonb)::text FROM (
 SELECT jsonb_build_array('relation',n.nspname,c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relacl::text) x FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('identity','sessions','audit')
 UNION ALL SELECT jsonb_build_array('column',table_schema,table_name,column_name,ordinal_position,data_type,is_nullable,column_default) FROM information_schema.columns WHERE table_schema IN ('identity','sessions','audit')
 UNION ALL SELECT jsonb_build_array('constraint',n.nspname,c.relname,k.conname,pg_get_constraintdef(k.oid)) FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('identity','sessions','audit')
 UNION ALL SELECT jsonb_build_array('index',schemaname,tablename,indexname,indexdef) FROM pg_indexes WHERE schemaname IN ('identity','sessions','audit')
 UNION ALL SELECT jsonb_build_array('function',n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),pg_get_functiondef(p.oid),pg_get_userbyid(p.proowner),p.proacl::text) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('identity','sessions','audit')
 UNION ALL SELECT jsonb_build_array('trigger',n.nspname,c.relname,t.tgname,pg_get_triggerdef(t.oid),t.tgenabled) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('identity','sessions','audit') AND NOT t.tgisinternal
 ) a`).Scan(&result)
	require.NoError(t, err)
	return result
}

func TestLineageCleanAndRetainedUpgrades(t *testing.T) {
	for _, version := range []uint{0, 195, 216, 217} {
		t.Run(stringVersion(version), func(t *testing.T) {
			pool := lineageTestPool(t)
			if version > 0 {
				frozenPosition(t, pool, version)
			}
			// Independent upgrade reference: execute frozen history with the old engine,
			// then apply the selected immutable future catalog through explicit admission.
			reference := lineageTestPool(t)
			frozenPosition(t, reference, 217)
			identity, err := SelectedMigrationIdentity()
			require.NoError(t, err)
			require.NoError(t, MigrateWithLegacyAdmission(reference, &LegacyAdmission{Lineage: identity.Lineage, Version: 217, HistorySHA256: identity.HistorySHA256}))
			expected := schemaInventory(t, reference)
			if version > 0 {
				require.ErrorContains(t, Migrate(pool), "explicit legacy admission required")
				identity, err := SelectedMigrationIdentity()
				require.NoError(t, err)
				admit := func() error {
					return MigrateWithLegacyAdmission(pool, &LegacyAdmission{Lineage: identity.Lineage, Version: version, HistorySHA256: identity.HistorySHA256})
				}
				if version == 217 {
					// The selected primary upgrade, including the new index, must be
					// serialised/idempotent under simultaneous replica admission.
					results := make(chan error, 2)
					var replicas sync.WaitGroup
					for range 2 {
						replicas.Go(func() { results <- admit() })
					}
					replicas.Wait()
					close(results)
					for result := range results {
						require.NoError(t, result)
					}
				} else {
					require.NoError(t, admit())
				}
			} else {
				require.NoError(t, Migrate(pool))
			}
			require.NoError(t, CheckSchemaAdmission(pool))
			require.Equal(t, expected, schemaInventory(t, pool))
			require.NoError(t, Migrate(pool))
			require.Equal(t, expected, schemaInventory(t, pool))
		})
	}
}
func stringVersion(v uint) string { b, _ := json.Marshal(v); return string(b) }

func TestLineageConcurrentAdmissionAndDirtySplit(t *testing.T) {
	pool := lineageTestPool(t)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() { errs <- Migrate(pool) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.NoError(t, CheckSchemaAdmission(pool))
	// Retain the lower-level admitted boundary even when a future catalog entry
	// makes the source's stronger snapshot-only rollback guard run first.
	m, driver, err := buildMigrator(pool)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = m.Close() })
	require.NoError(t, driver.Lock())
	require.ErrorContains(t, driver.SetVersion(int(driver.plan.Baseline)-1, true), "admitted lineage boundary")
	require.NoError(t, driver.Unlock())
	rollbackReason := "admitted lineage boundary"
	if driver.plan.head() > driver.plan.Baseline {
		rollbackReason = "future migration rollback requires supported snapshot recovery"
	}
	require.ErrorContains(t, MigrateTo(pool, driver.plan.Baseline-1), rollbackReason)
	ctx := context.Background()
	_, err = pool.Exec(ctx, `CREATE TABLE identity.schema_migrations(version bigint,dirty boolean); INSERT INTO identity.schema_migrations VALUES(216,false); UPDATE public.schema_migrations SET dirty=true`)
	require.NoError(t, err)
	require.ErrorContains(t, Migrate(pool), "dirty public ledger")
	var v int
	var dirty bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT version,dirty FROM public.schema_migrations`).Scan(&v, &dirty))
	head, err := LatestSchemaVersion()
	require.NoError(t, err)
	require.Equal(t, int(head), v)
	require.True(t, dirty)
	require.Error(t, CheckSchemaAdmission(pool))
	require.Error(t, MigrateForce(pool, 217))
}

func TestRuntimeAdmissionReadOnlyAndWrongProfile(t *testing.T) {
	pool := lineageTestPool(t)
	frozenPosition(t, pool, 217)
	require.Error(t, CheckSchemaAdmission(pool))
	identity, err := SelectedMigrationIdentity()
	require.NoError(t, err)
	require.NoError(t, MigrateWithLegacyAdmission(pool, &LegacyAdmission{Lineage: identity.Lineage, Version: 217, HistorySHA256: identity.HistorySHA256}))
	ctx := context.Background()
	role := "m1_runtime_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = pool.Exec(ctx, `CREATE ROLE `+role+` LOGIN PASSWORD `+quoteSQL(pool.Config().ConnConfig.Password)+`; GRANT CONNECT ON DATABASE `+pgx.Identifier{pool.Config().ConnConfig.Database}.Sanitize()+` TO `+role+`; GRANT USAGE ON SCHEMA public,identity,sessions,audit TO `+role+`; GRANT SELECT ON public.schema_migrations,public.clavex_schema_lineage,public.clavex_schema_changes,identity.signing_keys TO `+role)
	require.NoError(t, err)
	cfg := pool.Config().Copy()
	cfg.ConnConfig.User = role
	runtime, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, CheckSchemaAdmission(runtime))
	_, err = pool.Exec(ctx, `ALTER TABLE public.clavex_schema_recoveries RENAME TO missing_recoveries`)
	require.NoError(t, err)
	require.ErrorContains(t, CheckSchemaAdmission(runtime), "incomplete runtime migration metadata")
	_, err = pool.Exec(ctx, `ALTER TABLE public.missing_recoveries RENAME TO clavex_schema_recoveries`)
	require.NoError(t, err)
	_, err = runtime.Exec(ctx, `UPDATE public.clavex_schema_lineage SET lineage='public'`)
	require.Error(t, err)

	require.NoError(t, CheckSchemaAdmission(pool))
	_, err = pool.Exec(ctx, `UPDATE public.clavex_schema_lineage SET lineage=CASE lineage WHEN 'public' THEN 'private' ELSE 'public' END`)
	require.NoError(t, err)
	require.Error(t, Migrate(pool))
	require.Error(t, CheckSchemaAdmission(pool))
	// The role is cluster-scoped; the fixture database is dropped before role cleanup.
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DROP OWNED BY "+role); _, _ = pool.Exec(ctx, "DROP ROLE "+role) })
}

func transactionFixture(t *testing.T, pool *pgxpool.Pool) (*migrate.Migrate, *lineageDriver, schemaChange) {
	t.Helper()
	history, data, err := migrationHistory()
	require.NoError(t, err)
	p, err := loadMigrationPlan(history, data)
	require.NoError(t, err)
	payload := []byte("SELECT 1;")
	c := schemaChange{ID: "shared/receipt_fixture", Version: p.head() + 1, SQL: "shared/fixture.sql", Source: "shared", SHA256: sha(payload), Preconditions: []string{"SELECT true"}, Postconditions: []string{"SELECT true"}, data: payload}
	p.Changes = append(p.Changes, c)
	src, err := newPlannedSource(history, p)
	require.NoError(t, err)
	conn := stdlib.OpenDB(*pool.Config().ConnConfig)
	base, err := pgxdriver.WithInstance(conn, &pgxdriver.Config{MigrationsTable: `"public"."schema_migrations"`, MigrationsTableQuoted: true, SchemaName: "public"})
	require.NoError(t, err)
	driver := &lineageDriver{Driver: base, db: conn, plan: p}
	m, err := migrate.NewWithInstance("catalog", src, "pgx5", driver)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = m.Close() })
	return m, driver, c
}

func TestInterruptedCommittedMigrationRecovery(t *testing.T) {
	pool := lineageTestPool(t)
	require.NoError(t, Migrate(pool))
	m, driver, c := transactionFixture(t, pool)
	require.NoError(t, driver.Lock())
	require.NoError(t, driver.SetVersion(int(c.Version), true))
	data, err := c.wrapped(driver.plan)
	require.NoError(t, err)
	require.NoError(t, driver.Run(strings.NewReader(string(data))))
	require.NoError(t, driver.Unlock())
	require.ErrorContains(t, m.Up(), "dirty public ledger")
	require.Error(t, CheckSchemaAdmission(pool))
	driver.recoverVersion = c.Version
	driver.recoverHash = strings.Repeat("0", 64)
	require.Error(t, driver.Lock())
	driver.recoverHash = c.contractHash()
	require.NoError(t, driver.Lock())
	require.NoError(t, driver.Unlock())
	driver.recoverHash = ""
	require.ErrorIs(t, m.Up(), migrate.ErrNoChange)
	var count int
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT count(*) FROM public.clavex_schema_changes`).Scan(&count))
	require.Equal(t, len(driver.plan.Changes), count)
	// Altering a completed receipt must never pass normal admission.
	_, err = pool.Exec(context.Background(), `UPDATE public.clavex_schema_changes SET payload_sha256='wrong'`)
	require.NoError(t, err)
	require.ErrorContains(t, m.Up(), "receipt mismatch")
}

func TestUncommittedMigrationCannotBeForcedClean(t *testing.T) {
	pool := lineageTestPool(t)
	require.NoError(t, Migrate(pool))
	_, driver, c := transactionFixture(t, pool)
	require.NoError(t, driver.Lock())
	require.NoError(t, driver.SetVersion(int(c.Version), true))
	c.data = []byte("UPDATE public.clavex_schema_lineage SET actor='rollback_probe';")
	c.SHA256 = sha(c.data)
	c.Postconditions = []string{"SELECT false"}
	driver.plan.Changes[len(driver.plan.Changes)-1] = c
	data, err := c.wrapped(driver.plan)
	require.NoError(t, err)
	require.Error(t, driver.Run(strings.NewReader(string(data))))
	var actor string
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT actor FROM public.clavex_schema_lineage WHERE singleton`).Scan(&actor))
	require.NotEqual(t, "rollback_probe", actor)
	require.NoError(t, driver.Unlock())
	driver.recoverVersion = c.Version
	driver.recoverHash = c.contractHash()
	require.ErrorContains(t, driver.Lock(), "committed receipt required")
	v, dirty, err := driver.Version()
	require.NoError(t, err)
	require.Equal(t, int(c.Version), v)
	require.True(t, dirty)
	driver.retry = true
	require.NoError(t, driver.Lock())
	require.NoError(t, driver.Unlock())
	v, dirty, err = driver.Version()
	require.NoError(t, err)
	require.Equal(t, int(c.Version)-1, v)
	require.False(t, dirty)
	var count int
	require.NoError(t, pool.QueryRow(context.Background(), `SELECT count(*) FROM public.clavex_schema_recoveries WHERE action='retry' AND failed_version=$1`, c.Version).Scan(&count))
	require.Equal(t, 1, count)
}

func TestExactDirtyPosition(t *testing.T) {
	require.True(t, matchesDirtyPosition(230, true, 230))
	require.False(t, matchesDirtyPosition(230, false, 230))
	require.False(t, matchesDirtyPosition(230, true, 229))
	require.False(t, matchesDirtyPosition(-1, true, ^uint(0)))
	require.False(t, matchesDirtyPosition(-1, true, uint(0xffffffff)))
}
