package db

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Own only databases on the existing CI PostgreSQL; never use application state.
func bookkeepingPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal("configured CI PostgreSQL is required")
		}
		t.Skip("existing PostgreSQL TEST_DATABASE_URL required")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	name := "ledger_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE DATABASE "+quoted)
	require.NoError(t, err)
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.Database = name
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

func seedBookkeeping(t *testing.T, pool *pgxpool.Pool, pub, hist string) {
	t.Helper()
	for _, schema := range []string{"public", "identity"} {
		_, err := pool.Exec(context.Background(), "CREATE SCHEMA IF NOT EXISTS "+schema+"; CREATE TABLE "+schema+".schema_migrations (version bigint NOT NULL PRIMARY KEY, dirty boolean NOT NULL)")
		require.NoError(t, err)
	}
	for schema, values := range map[string]string{"public": pub, "identity": hist} {
		if values != "" {
			_, err := pool.Exec(context.Background(), "INSERT INTO "+schema+".schema_migrations VALUES "+values)
			require.NoError(t, err)
		}
	}
}

func bookkeepingSnapshot(t *testing.T, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) []string {
	t.Helper()
	rows, err := conn.Query(t.Context(), "SELECT 'public',version,dirty FROM public.schema_migrations UNION ALL SELECT 'identity',version,dirty FROM identity.schema_migrations ORDER BY 1,2")
	require.NoError(t, err)
	defer rows.Close()
	var result []string
	for rows.Next() {
		var schema string
		var v int64
		var dirty bool
		require.NoError(t, rows.Scan(&schema, &v, &dirty))
		result = append(result, fmt.Sprintf("%s:%d:%t", schema, v, dirty))
	}
	require.NoError(t, rows.Err())
	return result
}

func TestAutomaticBookkeepingRefusesDirtyAndContradictoryState(t *testing.T) {
	for _, tc := range []struct{ name, pub, hist string }{
		{"dirty_public_clean_identity", "(216,true)", "(217,false)"},
		{"dirty_public_ahead_of_identity", "(217,true)", "(216,false)"},
		{"dirty_identity_clean_public", "(217,false)", "(216,true)"},
		{"both_dirty", "(216,true)", "(217,true)"},
		{"dirty_identity_empty_public", "", "(217,true)"},
		{"multiple_public_positions", "(216,false),(217,false)", "(217,false)"},
		{"multiple_identity_positions", "(217,false)", "(216,false),(217,false)"},
		{"unsupported_public", "(9999,false)", "(217,false)"},
		{"unsupported_identity", "(217,false)", "(9999,false)"},
		{"negative_identity", "(217,false)", "(-1,false)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := bookkeepingPool(t)
			seedBookkeeping(t, pool, tc.pub, tc.hist)
			before := bookkeepingSnapshot(t, pool)
			require.Error(t, Migrate(pool))
			require.Equal(t, before, bookkeepingSnapshot(t, pool), "refused startup must not alter either ledger")
		})
	}
}

func TestAutomaticBookkeepingPreservesCleanCompatibility(t *testing.T) {
	for _, tc := range []struct{ name, pub, hist string }{
		{"carry_clean_identity_forward", "(216,false)", "(217,false)"},
		{"seed_empty_public", "", "(217,false)"},
		{"equal_positions", "(217,false)", "(217,false)"},
		{"retain_newer_public", "(217,false)", "(216,false)"},
		{"empty_identity", "(217,false)", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool := bookkeepingPool(t)
			seedBookkeeping(t, pool, tc.pub, tc.hist)
			require.NoError(t, Migrate(pool))
			require.NoError(t, Migrate(pool))
			var v int
			var dirty bool
			require.NoError(t, pool.QueryRow(context.Background(), "SELECT version,dirty FROM public.schema_migrations").Scan(&v, &dirty))
			require.Equal(t, 217, v)
			require.False(t, dirty)
		})
	}
	t.Run("absent_identity", func(t *testing.T) {
		pool := bookkeepingPool(t)
		seedBookkeeping(t, pool, "(217,false)", "")
		_, err := pool.Exec(context.Background(), "DROP TABLE identity.schema_migrations")
		require.NoError(t, err)
		require.NoError(t, Migrate(pool))
	})
}

func TestAutomaticBookkeepingWaitsForMigrationLockAndSerializesStartup(t *testing.T) {
	pool := bookkeepingPool(t)
	seedBookkeeping(t, pool, "(216,false)", "(217,false)")
	blocker, err := newMigrator(pool)
	require.NoError(t, err)
	// Block the reconciliation transaction at the lock it actually takes.
	aid, err := migrationLedgerLockID(pool.Config().ConnConfig.Database)
	require.NoError(t, err)
	conn, err := pool.Acquire(context.Background())
	require.NoError(t, err)
	_, err = conn.Exec(context.Background(), "SELECT pg_advisory_lock($1)", aid)
	require.NoError(t, err)
	locked := true
	t.Cleanup(func() {
		if locked {
			_, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", aid)
		}
		conn.Release()
		blocker.Close()
	})
	result := make(chan error, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); result <- Migrate(pool) }()
	}
	// Observe through the lock holder. All other pool slots may be held by the
	// startups waiting for this lock, so the observer cannot borrow one of them.
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var waiting bool
		err := conn.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
				AND objsubid = 1 AND classid = ($1::bigint >> 32)::oid
				AND objid = ($1::bigint & 4294967295)::oid
			)`, aid).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond, "startup must wait for the reconciliation lock")
	require.Equal(t, []string{"identity:217:false", "public:216:false"}, bookkeepingSnapshot(t, conn), "no pre-lock reconciliation")
	_, err = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", aid)
	require.NoError(t, err)
	locked = false
	wg.Wait()
	close(result)
	for err := range result {
		require.NoError(t, err)
	}
	require.Equal(t, []string{"identity:217:false", "public:217:false"}, bookkeepingSnapshot(t, pool))
}

func TestAutomaticBookkeepingDoesNotRedefineExplicitForce(t *testing.T) {
	pool := bookkeepingPool(t)
	seedBookkeeping(t, pool, "(217,true)", "")
	require.Error(t, Migrate(pool))
	// This is an owned fixture, not an instruction to repair a live database.
	require.NoError(t, MigrateForce(pool, 217))
	require.Equal(t, []string{"public:217:false"}, bookkeepingSnapshot(t, pool))
}

func TestAutomaticBookkeepingRetainsSelectOnlyHistoricalPrivileges(t *testing.T) {
	pool := bookkeepingPool(t)
	seedBookkeeping(t, pool, "(216,false)", "(217,false)")
	ctx := context.Background()
	role := "ledger_reader_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{role}.Sanitize()
	password := uuid.NewString()
	_, err := pool.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+password+"'")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "REVOKE ALL ON public.schema_migrations, identity.schema_migrations FROM "+quoted+
			"; REVOKE ALL ON SCHEMA public, identity FROM "+quoted)
		if err != nil {
			t.Errorf("role grants cleanup: %v", err)
		}
		_, err = pool.Exec(ctx, "DROP ROLE "+quoted)
		if err != nil {
			t.Errorf("role cleanup: %v", err)
		}
	})
	_, err = pool.Exec(ctx, "GRANT USAGE ON SCHEMA public, identity TO "+quoted+"; GRANT SELECT ON identity.schema_migrations TO "+quoted+"; GRANT SELECT, INSERT, UPDATE, DELETE ON public.schema_migrations TO "+quoted)
	require.NoError(t, err)
	cfg := pool.Config().Copy()
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	limited, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer limited.Close()
	var canUpdate bool
	require.NoError(t, limited.QueryRow(ctx, "SELECT has_table_privilege(current_user,'identity.schema_migrations','UPDATE')").Scan(&canUpdate))
	require.False(t, canUpdate)
	require.NoError(t, Migrate(limited))
	require.Equal(t, []string{"identity:217:false", "public:217:false"}, bookkeepingSnapshot(t, pool))
	// Already-updated installations retain their existing SELECT-only startup.
	_, err = pool.Exec(ctx, "TRUNCATE identity.schema_migrations; REVOKE INSERT, UPDATE, DELETE ON public.schema_migrations FROM "+quoted)
	require.NoError(t, err)
	require.NoError(t, limited.QueryRow(ctx, "SELECT has_table_privilege(current_user,'public.schema_migrations','UPDATE')").Scan(&canUpdate))
	require.False(t, canUpdate)
	require.NoError(t, Migrate(limited))
	require.Equal(t, []string{"public:217:false"}, bookkeepingSnapshot(t, pool))
}

func TestAutomaticBookkeepingCancelledLockWaitCannotReconcileLater(t *testing.T) {
	pool := bookkeepingPool(t)
	seedBookkeeping(t, pool, "(216,false)", "(217,false)")
	ctx := context.Background()
	lockID, err := migrationLedgerLockID(pool.Config().ConnConfig.Database)
	require.NoError(t, err)
	conn, err := pool.Acquire(ctx)
	require.NoError(t, err)
	defer conn.Release()
	_, err = conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lockID)
	require.NoError(t, err)
	locked := true
	defer func() {
		if locked {
			_, _ = conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lockID)
		}
	}()
	timeout, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	require.Error(t, reconcileMigrationsBookkeeping(timeout, pool))
	require.Equal(t, []string{"identity:217:false", "public:216:false"}, bookkeepingSnapshot(t, pool))
	_, err = conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", lockID)
	require.NoError(t, err)
	locked = false
	require.NoError(t, Migrate(pool))
	require.Equal(t, []string{"identity:217:false", "public:217:false"}, bookkeepingSnapshot(t, pool))
}

func TestMigrationDriverAndReconcilerExcludeEachOther(t *testing.T) {
	t.Run("driver_blocks_reconciler", func(t *testing.T) {
		pool := bookkeepingPool(t)
		seedBookkeeping(t, pool, "(216,false)", "(217,false)")
		driver, err := openMigrationDriver(pool)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, driver.Close()) })
		require.NoError(t, driver.Lock())
		held := true
		defer func() {
			if held {
				require.NoError(t, driver.Unlock())
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- reconcileMigrationsBookkeeping(ctx, pool) }()
		waitForAdvisoryWaiter(t, pool)
		require.Equal(t, []string{"identity:217:false", "public:216:false"}, bookkeepingSnapshot(t, pool))
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.NoError(t, driver.Unlock())
		held = false
		require.Equal(t, []string{"identity:217:false", "public:216:false"}, bookkeepingSnapshot(t, pool))
		require.NoError(t, Migrate(pool))
		require.Equal(t, []string{"identity:217:false", "public:217:false"}, bookkeepingSnapshot(t, pool))
	})

	t.Run("reconciler_blocks_driver", func(t *testing.T) {
		pool := bookkeepingPool(t)
		seedBookkeeping(t, pool, "(216,false)", "(217,false)")
		driver, err := openMigrationDriver(pool)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, driver.Close()) })

		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		blocker, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer func() { _ = blocker.Rollback(context.Background()) }()
		_, err = blocker.Exec(ctx, "LOCK TABLE identity.schema_migrations IN ACCESS EXCLUSIVE MODE")
		require.NoError(t, err)
		reconciled := make(chan error, 1)
		go func() { reconciled <- reconcileMigrationsBookkeeping(ctx, pool) }()

		// The production reconciler reads the historical ledger only after
		// acquiring the advisory lock. Hold its table read at that point.
		require.Eventually(t, func() bool {
			var waiting bool
			err := blocker.QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND locktype = 'relation'
					AND relation = 'identity.schema_migrations'::regclass
					AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
			return err == nil && waiting
		}, 5*time.Second, 10*time.Millisecond, "reconciler must reach the protected ledger read")

		driverDone := make(chan error, 1)
		go func() {
			if err := driver.Lock(); err != nil {
				driverDone <- err
				return
			}
			driverDone <- driver.Unlock()
		}()
		waitForAdvisoryWaiter(t, pool)
		require.NoError(t, blocker.Commit(ctx))
		select {
		case err := <-reconciled:
			require.NoError(t, err)
		case <-ctx.Done():
			t.Fatal("reconciler did not complete after releasing the ledger table")
		}
		select {
		case err := <-driverDone:
			require.NoError(t, err)
		case <-ctx.Done():
			t.Fatal("migration driver did not progress after reconciliation committed")
		}
		require.Equal(t, []string{"identity:217:false", "public:217:false"}, bookkeepingSnapshot(t, pool))
	})
}

func waitForAdvisoryWaiter(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var waiting bool
		err := pool.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
				AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&waiting)
		return err == nil && waiting
	}, 5*time.Second, 10*time.Millisecond, "the second operation must queue on the advisory lock")
}
