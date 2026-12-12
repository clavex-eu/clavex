package delegation

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestRecoveryOperatorLockWithoutPrivateDML(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL_OPERATOR")
	if dsn == "" {
		t.Skip("restricted operator required; SKIP is not PASS")
	}
	operator, e := pgxpool.New(ctx, dsn)
	require.NoError(t, e)
	defer operator.Close()
	_, e = operator.Exec(ctx, `UPDATE identity.delegation_fences SET state='QUARANTINED' WHERE installation_id=$1`, g.InstallationID)
	require.Error(t, e)
	_, e = s.Pool.Exec(ctx, `SELECT * FROM identity.delegation_operator_lock($1)`, g.InstallationID)
	require.Error(t, e)
	tx, e := operator.Begin(ctx)
	require.NoError(t, e)
	defer tx.Rollback(ctx) //nolint:errcheck
	_, e = tx.Exec(ctx, `SELECT * FROM identity.delegation_operator_lock($1)`, g.InstallationID)
	require.NoError(t, e)
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	require.Error(t, (Store{Pool: admin}).Close(short, g.InstallationID, g.Lineage, g.Epoch), "protected operator lock serialises concurrent fence transitions")
	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, (Store{Pool: admin}).Close(ctx, g.InstallationID, g.Lineage, g.Epoch))
}
