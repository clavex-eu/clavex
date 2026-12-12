package repository

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestServiceAccountVerifySecretForOrg(t *testing.T) {
	pool := idorPool(t)
	ctx := context.Background()
	a, b := twoOrgs(t, ctx, pool)
	repo := NewServiceAccountRepository(pool)
	sa, secret, err := repo.Create(ctx, CreateServiceAccountParams{OrgID: a, Name: "A1 isolated"})
	require.NoError(t, err)
	got, err := repo.VerifySecretForOrg(ctx, a, sa.ClientID, secret)
	require.NoError(t, err)
	require.Equal(t, a, got.OrgID)
	got, err = repo.VerifySecretForOrg(ctx, b, sa.ClientID, secret)
	require.ErrorIs(t, err, ErrNotFound)
	require.Nil(t, got)
	got, err = repo.VerifySecretForOrg(ctx, a, sa.ClientID, "wrong")
	require.Error(t, err)
	require.Nil(t, got)
	_, err = pool.Exec(ctx, `UPDATE service_accounts SET is_active=false WHERE id=$1`, sa.ID)
	require.NoError(t, err)
	got, err = repo.VerifySecretForOrg(ctx, a, sa.ClientID, secret)
	require.ErrorIs(t, err, ErrNotFound)
	require.Nil(t, got)
	closed, err := pgxpool.New(ctx, "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, err)
	closed.Close()
	got, err = NewServiceAccountRepository(closed).VerifySecretForOrg(ctx, a, sa.ClientID, secret)
	require.Error(t, err)
	require.Nil(t, got)
}
