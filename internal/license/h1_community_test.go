package license

import (
	"context"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"os"
	"testing"
	"time"
)

// Uses a dedicated, authentic schema195 database. It neither signs licenses nor
// changes the production grace period or periodic checker implementation.
func TestH1CommunityPeriodicGraceRecovery(t *testing.T) {
	dsn := os.Getenv("H1_LICENSE_DATABASE_URL")
	if dsn == "" {
		t.Skip("dedicated disposable H1 license database required")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()
	var count int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM organizations").Scan(&count))
	require.Zero(t, count, "dedicated empty fixture required")
	orgs := repository.NewOrgRepository(pool)
	a, err := orgs.Create(ctx, "H1 Community A", "h1-community-a", nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, orgs.Delete(ctx, a.ID)) }()
	c := NewChecker(pool, nil, true)
	c.refresh(ctx)
	require.Equal(t, "community", c.State().Tier)
	require.Equal(t, 1, c.State().OrgLimit)
	require.Equal(t, 1, c.State().CurrentOrgCount)
	require.False(t, c.State().AuthBlocked)
	b, err := orgs.Create(ctx, "H1 Community B", "h1-community-b", nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, orgs.Delete(ctx, b.ID)) }()
	require.Equal(t, 1, c.State().CurrentOrgCount, "cached state changes on checker refresh, not organization insertion")
	c.refresh(ctx)
	require.True(t, c.State().ExceedsLimit)
	require.False(t, c.State().AuthBlocked)
	require.NotNil(t, c.State().FirstViolationAt)
	_, err = pool.Exec(ctx, "UPDATE installation SET first_violation_at=$1 WHERE id=1", time.Now().Add(-gracePeriod-time.Hour))
	require.NoError(t, err)
	c.refresh(ctx)
	require.True(t, c.State().GracePeriodExpired)
	require.True(t, c.State().AuthBlocked)
	require.NoError(t, orgs.Delete(ctx, b.ID))
	require.True(t, c.State().AuthBlocked, "cached block persists until checker refresh")
	c.refresh(ctx)
	require.False(t, c.State().AuthBlocked)
	require.False(t, c.State().ExceedsLimit)
	require.Nil(t, c.State().FirstViolationAt)
	t.Log("H1 Community: existing periodic state, 1-org limit, 30-day grace, expiry and recovery preserved; no valid commercial signature fixture used")
}
