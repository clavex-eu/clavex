package repository

import (
	"context"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestTokenExchangeTrustRepositoryDirectionAndOwnership(t *testing.T) {
	pool := idorPool(t)
	ctx := context.Background()
	a, b := twoOrgs(t, ctx, pool)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, `DELETE FROM organizations WHERE id=ANY($1)`, []uuid.UUID{a, b})
		require.NoError(t, err)
	})
	repo := NewCrossOrgTrustRepository(pool)
	ttl := 30
	trust, err := repo.Create(ctx, a, b, []string{"read"}, []string{"client"}, &ttl, false, "test")
	require.NoError(t, err)
	found, err := repo.GetTrust(ctx, a, b)
	require.NoError(t, err)
	require.Equal(t, trust.ID, found.ID)
	_, err = repo.GetTrust(ctx, b, a)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.ErrorIs(t, repo.Revoke(ctx, trust.ID, b), pgx.ErrNoRows)
	require.NoError(t, repo.Revoke(ctx, trust.ID, a))
	_, err = repo.GetTrust(ctx, a, b)
	require.ErrorIs(t, err, pgx.ErrNoRows)
}
