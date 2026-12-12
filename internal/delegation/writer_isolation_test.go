package delegation

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPrivilegedWriterAndExistingSessionBoundary(t *testing.T) {
	s, g, admin := fenceFixture(t)
	ctx := context.Background()
	require.NoError(t, (Store{Pool: admin}).Close(ctx, g.InstallationID, g.Lineage, g.Epoch))
	// Actual maintenance credential bypass: a fence cannot constrain its owner.
	id := uuid.NewString()
	_, err := admin.Exec(ctx, `INSERT INTO identity.delegation_events(request_id,action,actor,metadata,epoch) VALUES($1,'test.owner.counterexample','owner','{}',$2)`, id, g.Epoch)
	require.NoError(t, err)
	_, err = s.Pool.Exec(ctx, `INSERT INTO identity.delegation_events(request_id,action,actor,metadata,epoch) VALUES($1,'test','runtime','{}',$2)`, uuid.NewString(), g.Epoch)
	require.Error(t, err)
	t.Log("COUNTEREXAMPLE: maintenance owner writes after CLOSE; privileged fleet isolation remains an operational prerequisite.")
	name := "h2_old_" + uuid.New().String()[:8]
	ident := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN", ident))
	require.NoError(t, err)
	defer func() { _, e := admin.Exec(ctx, "DROP ROLE "+ident); require.NoError(t, e) }()
	cfg := admin.Config().ConnConfig.Copy()
	cfg.User = name
	cfg.Password = ""
	// Local disposable cluster uses SCRAM. Set synthetic per-test password.
	password := uuid.NewString()
	_, err = admin.Exec(ctx, fmt.Sprintf("ALTER ROLE %s PASSWORD '%s'", ident, password))
	require.NoError(t, err)
	cfg.Password = password
	old, err := pgx.ConnectConfig(ctx, cfg)
	require.NoError(t, err)
	defer old.Close(ctx)
	pid := old.PgConn().PID()
	_, err = admin.Exec(ctx, "ALTER ROLE "+ident+" NOLOGIN")
	require.NoError(t, err)
	_, err = old.Exec(ctx, "SELECT 1")
	require.NoError(t, err, "NOLOGIN does not terminate established SQL connections")
	reconnect, e := pgx.ConnectConfig(ctx, cfg)
	if reconnect != nil {
		_ = reconnect.Close(ctx)
	}
	require.Error(t, e)
	var killed bool
	require.NoError(t, admin.QueryRow(ctx, `SELECT pg_terminate_backend($1)`, pid).Scan(&killed))
	require.True(t, killed)
	_, err = old.Exec(ctx, "SELECT 1")
	require.Error(t, err)
}
