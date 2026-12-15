package delegation

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func fenceFixture(t *testing.T) (Store, Gate, *pgxpool.Pool) {
	t.Helper()
	adminDSN, runtimeDSN := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_DATABASE_URL_RUNTIME")
	if adminDSN == "" || runtimeDSN == "" {
		t.Skip("isolated migrated SQL and restricted runtime login required; SKIP is not PASS")
	}
	ctx := context.Background()
	admin, e := pgxpool.New(ctx, adminDSN)
	require.NoError(t, e)
	t.Cleanup(admin.Close)
	pool, e := pgxpool.New(ctx, runtimeDSN)
	require.NoError(t, e)
	t.Cleanup(pool.Close)
	g := Gate{Enabled: true, InstallationID: uuid.New(), Lineage: uuid.New(), Epoch: uuid.NewString(), NotBefore: time.Now().Add(-time.Hour).Truncate(time.Second)}
	_, e = admin.Exec(ctx, `INSERT INTO identity.delegation_fences(installation_id,security_domain,lineage,epoch,state,not_before,redis_marker) VALUES($1,'cross-org-delegation',$2,$3,'ACTIVE',$4,'test')`, g.InstallationID, g.Lineage, g.Epoch, g.NotBefore)
	require.NoError(t, e)
	path := filepath.Join(t.TempDir(), "pin.json")
	data, e := json.Marshal(g)
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(path, data, 0600))
	return Store{Pool: pool, GatePath: path}, g, admin
}
func testEffect(tx *Tx) error {
	_, err := tx.Exec(tx.Context(), `INSERT INTO identity.delegation_events(request_id,action,actor,metadata,epoch) VALUES($1,'test','test','{}',$2)`, tx.requestID, tx.gate.Epoch)
	return err
}
func TestDelegationTransactionSQLFenceAndRollback(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	for _, kind := range []string{"commit", "callback_failure", "deadline_exhausted", "lineage_stale", "epoch_stale", "db_closed", "duplicate_request"} {
		t.Run(kind, func(t *testing.T) {
			req := uuid.NewString()
			current := g
			if kind == "lineage_stale" {
				current.Lineage = uuid.New()
			}
			if kind == "epoch_stale" {
				current.Epoch = uuid.NewString()
			}
			if kind == "db_closed" {
				_, e := admin.Exec(ctx, `UPDATE identity.delegation_fences SET state='CLOSING' WHERE installation_id=$1`, g.InstallationID)
				require.NoError(t, e)
			}
			e := s.Transaction(ctx, current, req, func(tx *Tx) error {
				if e := testEffect(tx); e != nil {
					return e
				}
				if kind == "callback_failure" {
					return ErrDenied
				}
				if kind == "deadline_exhausted" {
					tx.BoundCommit(time.Now().Add(-time.Second))
				}
				return nil
			})
			if kind == "commit" || kind == "duplicate_request" {
				require.NoError(t, e)
			} else {
				require.Error(t, e)
			}
			var count int
			require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE request_id=$1`, req).Scan(&count))
			if kind == "commit" || kind == "duplicate_request" {
				require.Equal(t, 1, count)
			} else {
				require.Zero(t, count)
			}
			if kind == "duplicate_request" {
				require.Error(t, s.Transaction(ctx, g, req, testEffect))
				require.NoError(t, admin.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE request_id=$1`, req).Scan(&count))
				require.Equal(t, 1, count)
			}
			_, e = admin.Exec(ctx, `UPDATE identity.delegation_fences SET state='ACTIVE' WHERE installation_id=$1`, g.InstallationID)
			require.NoError(t, e)
		})
	}
}
func TestDelegationOldWriterCannotBypassSink(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	conn, e := s.Pool.Acquire(ctx)
	require.NoError(t, e)
	defer conn.Release()
	old, e := conn.Begin(ctx)
	require.NoError(t, e)
	defer old.Rollback(ctx) //nolint:errcheck
	_, e = old.Exec(ctx, `SELECT set_config('clavex.guard','ACTIVE',true)`)
	require.NoError(t, e)
	_, e = old.Exec(ctx, `INSERT INTO identity.delegation_events(request_id,action,actor,metadata,epoch) VALUES('old','proof.issued','old','{}',$1)`, g.Epoch)
	require.Error(t, e)
	require.NoError(t, old.Rollback(ctx))
	for _, sql := range []string{`TRUNCATE identity.delegation_proofs`, `ALTER TABLE identity.delegation_events DISABLE TRIGGER delegation_guard`, `UPDATE identity.delegation_fences SET state='ACTIVE'`, `INSERT INTO identity.delegation_operations(xid) VALUES(pg_current_xact_id())`, `SET session_replication_role='replica'`} {
		_, e = conn.Exec(ctx, sql)
		require.Error(t, e, sql)
	}
	// Runtime refuses an owner/superuser login even when that login can bypass
	// triggers by definition. Such credentials must be rotated at activation.
	unsafe := s
	unsafe.Pool = admin
	require.Error(t, unsafe.Transaction(ctx, g, uuid.NewString(), testEffect))
	require.NoError(t, (Store{Pool: admin}).Close(ctx, g.InstallationID, g.Lineage, g.Epoch))
	require.Error(t, s.Transaction(ctx, g, uuid.NewString(), testEffect))
	_, e = conn.Exec(ctx, `INSERT INTO identity.delegation_events(request_id,action,actor,metadata,epoch) VALUES('after-close','proof.issued','old','{}',$1)`, g.Epoch)
	require.Error(t, e)
}
func TestDelegationCloseSerializesAndNeverConfirmsTimeout(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	entered, release := make(chan struct{}), make(chan struct{})
	issued := make(chan error, 1)
	go func() {
		issued <- s.Transaction(ctx, g, uuid.NewString(), func(tx *Tx) error { close(entered); <-release; return testEffect(tx) })
	}()
	<-entered
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	require.Error(t, (Store{Pool: admin}).Close(short, g.InstallationID, g.Lineage, g.Epoch))
	var state string
	require.NoError(t, admin.QueryRow(ctx, `SELECT state FROM identity.delegation_fences WHERE installation_id=$1`, g.InstallationID).Scan(&state))
	require.Equal(t, "ACTIVE", state)
	done := make(chan error, 1)
	go func() { done <- (Store{Pool: admin}).Close(ctx, g.InstallationID, g.Lineage, g.Epoch) }()
	select {
	case err := <-done:
		t.Fatalf("close passed a shared-locked in-flight transaction: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-issued)
	require.NoError(t, <-done)
	require.Error(t, s.Transaction(ctx, g, uuid.NewString(), testEffect))
}
func TestDelegationSavepointCannotRetainFalseAuthority(t *testing.T) {
	s, g, _ := fenceFixture(t)
	ctx := context.Background()
	tx, e := s.Pool.Begin(ctx)
	require.NoError(t, e)
	defer tx.Rollback(ctx) //nolint:errcheck
	_, e = tx.Exec(ctx, `SAVEPOINT before_guard`)
	require.NoError(t, e)
	_, e = tx.Exec(ctx, `SELECT identity.delegation_begin($1,$2,$3,$4,'test',clock_timestamp()+interval '5 seconds')`, g.InstallationID, g.Lineage, g.Epoch, uuid.New())
	require.NoError(t, e)
	_, e = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT before_guard`)
	require.NoError(t, e)
	_, e = tx.Exec(ctx, `INSERT INTO identity.delegation_events(request_id,action,actor,metadata,epoch) VALUES('savepoint','proof.issued','old','{}',$1)`, g.Epoch)
	require.Error(t, e)
}

func TestDelegationRoleRevocationAndUnsafePrivileges(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	// Already-open connections and transactions are not made safe by NOLOGIN.
	// Revoke effective privileges and test the existing session explicitly.
	role := "h_old_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, e := admin.Exec(ctx, `CREATE ROLE `+role+` LOGIN PASSWORD 'synthetic-old-only'; GRANT h_runtime TO `+role)
	require.NoError(t, e)
	cfg, e := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL_RUNTIME"))
	require.NoError(t, e)
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = "synthetic-old-only"
	old, e := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, e)
	defer old.Close()
	t.Cleanup(func() { old.Close(); _, e := admin.Exec(ctx, `DROP ROLE `+role); require.NoError(t, e) })
	conn, e := old.Acquire(ctx)
	require.NoError(t, e)
	defer conn.Release()
	tx, e := conn.Begin(ctx)
	require.NoError(t, e)
	defer tx.Rollback(ctx) //nolint:errcheck
	_, e = admin.Exec(ctx, `REVOKE h_runtime FROM `+role)
	require.NoError(t, e)
	_, e = tx.Exec(ctx, `INSERT INTO identity.delegation_events(request_id,action,actor,metadata,epoch) VALUES('old-role','test','old','{}',$1)`, g.Epoch)
	require.Error(t, e)
	require.NoError(t, tx.Rollback(ctx))
	unsafe := s
	unsafe.Pool = old
	require.Error(t, unsafe.Transaction(ctx, g, uuid.NewString(), testEffect))
	// A misconfigured role with TRIGGER is rejected before any callback/effect.
	_, e = admin.Exec(ctx, `GRANT TRIGGER ON identity.delegation_events TO h_runtime`)
	require.NoError(t, e)
	e = s.Transaction(ctx, g, uuid.NewString(), testEffect)
	_, revokeErr := admin.Exec(ctx, `REVOKE TRIGGER ON identity.delegation_events FROM h_runtime`)
	require.NoError(t, revokeErr)
	require.Error(t, e)
}

func TestDelegationCrashRollsBackAndReleasesFence(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	conn, e := s.Pool.Acquire(ctx)
	require.NoError(t, e)
	defer conn.Release()
	tx, e := conn.Begin(ctx)
	require.NoError(t, e)
	_, e = tx.Exec(ctx, `SELECT identity.delegation_begin($1,$2,$3,$4,'test',clock_timestamp()+interval '5 seconds')`, g.InstallationID, g.Lineage, g.Epoch, uuid.New())
	require.NoError(t, e)
	require.NoError(t, testEffect(&Tx{Tx: tx, ctx: ctx, gate: g, requestID: uuid.NewString()}))
	var killed bool
	require.NoError(t, admin.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, conn.Conn().PgConn().PID()).Scan(&killed))
	require.True(t, killed)
	require.Error(t, tx.Commit(ctx))
	require.NoError(t, (Store{Pool: admin}).Close(ctx, g.InstallationID, g.Lineage, g.Epoch))
}

func TestDelegationGovernedRecoveryRejectsIncompleteAuthority(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	fresh := uuid.New()
	receipt := map[string]any{"profile": "standard-stop-world-v1", "all_writers_isolated": true, "restart_blocked": true, "q_release_verified": true, "unknown_writers": false, "barrier_sha256": strings.Repeat("a", 64), "inventory_sha256": strings.Repeat("b", 64), "lineage_record_sha256": strings.Repeat("c", 64)}
	_, e := s.Pool.Exec(ctx, `SELECT identity.delegation_recover($1,$2,$3,$4,$5)`, g.InstallationID, fresh, fresh.String(), strings.Repeat("x", 50), receipt)
	require.Error(t, e, "runtime cannot operate recovery")
	for _, bad := range []any{nil, map[string]any{}, map[string]any{"all_writers_isolated": true}} {
		_, e = admin.Exec(ctx, `SELECT identity.delegation_recover($1,$2,$3,$4,$5)`, g.InstallationID, fresh, fresh.String(), strings.Repeat("x", 50), bad)
		require.Error(t, e, "missing JSON fields must not pass through SQL NULL semantics")
	}
	_, e = admin.Exec(ctx, `SELECT identity.delegation_recover($1,$2,$3,$4,$5)`, g.InstallationID, g.Lineage, g.Lineage.String(), strings.Repeat("x", 50), receipt)
	require.Error(t, e, "lineage cannot be reused")
	_, e = admin.Exec(ctx, `SELECT identity.delegation_recover($1,$2,$3,$4,$5)`, g.InstallationID, fresh, g.Epoch, strings.Repeat("x", 50), receipt)
	require.Error(t, e, "new lineage cannot reuse old authority epoch")
	_, e = admin.Exec(ctx, `SELECT identity.delegation_quarantine($1,$2,$3,'{}')`, g.InstallationID, g.Lineage, g.Epoch)
	require.Error(t, e)
	_, e = admin.Exec(ctx, `SELECT identity.delegation_reopen($1,$2,$3,'{}')`, g.InstallationID, g.Lineage, g.Epoch)
	require.Error(t, e)
}

// FenceFixtureForTest shares the restricted fixture with the external session regression.
var FenceFixtureForTest = fenceFixture
