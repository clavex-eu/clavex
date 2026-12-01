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
	for _, dsn := range []string{adminDSN, runtimeDSN} {
		config, err := pgxpool.ParseConfig(dsn)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", config.ConnConfig.Host)
		require.Equal(t, "clavex_rel03_delegation", config.ConnConfig.Database)
	}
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
