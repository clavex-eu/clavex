package db

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// Reuse existing CI PostgreSQL and per-test database ownership; no runtime grants.
func TestUserSearchMigrationPrivilegesAndExtensionSchema(t *testing.T) {
	for _, preinstalled := range []bool{false, true} {
		t.Run(map[bool]string{false: "trusted_install", true: "preinstalled_custom_schema"}[preinstalled], func(t *testing.T) {
			ctx := context.Background()
			role := "m2_migrator_" + strings.ReplaceAll(uuid.NewString(), "-", "")
			quoted := pgx.Identifier{role}.Sanitize()
			reader := pgx.Identifier{role + "_runtime"}.Sanitize()
			var cleanupDSN string
			// Register first so the fixture's database cleanup runs before dropping
			// cluster roles. DROP OWNED can remove trusted-extension dependencies
			// in an invalid order; the owned fixture database is disposable in full.
			t.Cleanup(func() {
				if cleanupDSN == "" {
					return // fixture admission skipped before creating any role
				}
				admin, e := pgx.Connect(ctx, cleanupDSN)
				require.NoError(t, e)
				defer admin.Close(ctx)
				_, e = admin.Exec(ctx, "DROP ROLE IF EXISTS "+quoted+", "+reader)
				require.NoError(t, e)
			})
			pool := lineageTestPool(t)
			cleanupDSN = os.Getenv("TEST_DATABASE_URL")
			_, err := pool.Exec(ctx, "CREATE ROLE "+quoted+" NOSUPERUSER NOCREATEDB NOCREATEROLE; CREATE ROLE "+reader+" NOSUPERUSER NOCREATEDB NOCREATEROLE; CREATE SCHEMA identity AUTHORIZATION "+quoted)
			require.NoError(t, err)
			payload, err := sharedMigrationCatalog.ReadFile("catalog/shared/user_substring_search.sql")
			require.NoError(t, err)
			if preinstalled {
				_, err = pool.Exec(ctx, "CREATE SCHEMA extensions; CREATE EXTENSION pg_trgm WITH SCHEMA extensions; GRANT USAGE ON SCHEMA extensions TO "+quoted)
			} else {
				denied, e := pool.Begin(ctx)
				require.NoError(t, e)
				_, e = denied.Exec(ctx, "SET LOCAL ROLE "+quoted)
				require.NoError(t, e)
				_, e = denied.Exec(ctx, string(payload))
				var privilegeError *pgconn.PgError
				require.ErrorAs(t, e, &privilegeError)
				require.Equal(t, "42501", privilegeError.Code)
				require.NoError(t, denied.Rollback(ctx))
				var absent bool
				require.NoError(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname='pg_trgm')").Scan(&absent))
				require.True(t, absent)
				_, err = pool.Exec(ctx, "GRANT CREATE ON DATABASE "+pgx.Identifier{pool.Config().ConnConfig.Database}.Sanitize()+" TO "+quoted+"; GRANT CREATE ON SCHEMA public TO "+quoted)
			}
			require.NoError(t, err)
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer tx.Rollback(ctx)
			_, err = tx.Exec(ctx, "SET LOCAL ROLE "+quoted+"; CREATE TABLE identity.users(id int,org_id int,email text,first_name text,last_name text); INSERT INTO identity.users VALUES(1,1,'alpha@example.test','Élodie','工程師'),(2,2,'alpha@example.test','Other','Tenant')")
			require.NoError(t, err)
			_, err = tx.Exec(ctx, string(payload))
			require.NoError(t, err)
			var super bool
			require.NoError(t, tx.QueryRow(ctx, "SELECT rolsuper FROM pg_roles WHERE rolname=current_user").Scan(&super))
			require.False(t, super)
			require.NoError(t, tx.Commit(ctx))
			var definition string
			require.NoError(t, pool.QueryRow(ctx, "SELECT pg_get_indexdef('identity.idx_users_search_trgm'::regclass)").Scan(&definition))
			require.Contains(t, definition, "USING gist")
			require.Equal(t, 3, strings.Count(definition, "siglen='64'"))
			for column, name := range []string{"email", "first_name", "last_name"} {
				require.NoError(t, pool.QueryRow(ctx, `SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=i.indkey[$1::int] WHERE i.indexrelid='identity.idx_users_search_trgm'::regclass`, column).Scan(&definition))
				require.Equal(t, name, definition)
			}
			// Distinct runtime role: SELECT/USAGE only, no migration ownership or CREATE.
			_, err = pool.Exec(ctx, "REVOKE CREATE ON DATABASE "+pgx.Identifier{pool.Config().ConnConfig.Database}.Sanitize()+" FROM "+quoted+"; REVOKE CREATE ON SCHEMA public FROM "+quoted+"; GRANT USAGE ON SCHEMA identity TO "+reader+"; GRANT SELECT ON identity.users TO "+reader)
			require.NoError(t, err)
			conn, err := pool.Acquire(ctx)
			require.NoError(t, err)
			defer conn.Release()
			_, err = conn.Exec(ctx, "SET ROLE "+reader)
			require.NoError(t, err)
			defer conn.Exec(ctx, "RESET ROLE")
			var id int
			require.NoError(t, conn.QueryRow(ctx, "SELECT id FROM identity.users WHERE org_id=1 AND (email ILIKE '%alpha%' OR first_name ILIKE '%élo%' OR last_name ILIKE '%工程%') ORDER BY email,id LIMIT 1").Scan(&id))
			require.Equal(t, 1, id)
			var create bool
			require.NoError(t, conn.QueryRow(ctx, "SELECT has_database_privilege(current_user,current_database(),'CREATE')").Scan(&create))
			require.False(t, create)
			var valid bool
			require.NoError(t, conn.QueryRow(ctx, "SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid='identity.idx_users_search_trgm'::regclass").Scan(&valid))
			require.True(t, valid)
		})
	}
}

func TestUserSearchMigrationTransactionalLocking(t *testing.T) {
	pool := lineageTestPool(t)
	ctx := context.Background()
	_, err := pool.Exec(ctx, `CREATE SCHEMA identity; CREATE TABLE identity.users(id int,org_id int,email text,first_name text,last_name text); INSERT INTO identity.users SELECT i,1,'synthetic-'||lpad(i::text,6,'0')||'@m2.invalid','Synthetic','Person' FROM generate_series(1,100000) i`)
	require.NoError(t, err)
	payload, err := sharedMigrationCatalog.ReadFile("catalog/shared/user_substring_search.sql")
	require.NoError(t, err)
	for _, commit := range []bool{false, true} {
		tx, err := pool.Begin(ctx)
		require.NoError(t, err)
		defer tx.Rollback(ctx)
		started := time.Now()
		_, err = tx.Exec(ctx, string(payload))
		require.NoError(t, err)
		t.Logf("transactional build on 100000 existing rows: %s", time.Since(started))
		var count int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM identity.users").Scan(&count))
		require.Equal(t, 100000, count)
		blocked, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
		_, err = pool.Exec(blocked, "UPDATE identity.users SET first_name='Writer' WHERE id=1")
		cancel()
		require.ErrorIs(t, err, context.DeadlineExceeded, "writer must remain blocked until migration transaction ends")
		if commit {
			require.NoError(t, tx.Commit(ctx))
		} else {
			require.NoError(t, tx.Rollback(ctx))
		}
		_, err = pool.Exec(ctx, "UPDATE identity.users SET first_name='Synthetic' WHERE id=1")
		require.NoError(t, err)
		var exists bool
		require.NoError(t, pool.QueryRow(ctx, "SELECT to_regclass('identity.idx_users_search_trgm') IS NOT NULL").Scan(&exists))
		require.Equal(t, commit, exists)
	}
}
