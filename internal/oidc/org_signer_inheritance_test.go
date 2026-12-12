package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestSignerInheritanceOverrideRemovalAndGlobalRotation(t *testing.T) {
	pool := orgSignerPool(t)
	ctx := context.Background()
	org := newTestOrg(t, ctx, pool)
	other := newTestOrg(t, ctx, pool)
	global := newTestKeySet(t)
	first := NewOrgSignerCacheFromKEK(pool, testKEK(), global).DisableAutoProvision()
	second := NewOrgSignerCacheFromKEK(pool, testKEK(), global).DisableAutoProvision()
	inherited, err := first.Resolve(ctx, org)
	require.NoError(t, err)
	require.Equal(t, global.KID(), inherited.KID())
	tc := &TokenConfig{Keys: inherited, Issuer: "https://issuer.test/org", AccessTokenTTL: time.Hour}
	globalToken, _, err := tc.IssueAccessToken("client", "read", nil, nil, nil)
	require.NoError(t, err)
	_, err = first.RotateForOrg(ctx, org)
	require.ErrorIs(t, err, pgx.ErrNoRows, "rotation must not silently create an override")
	kid, err := first.GenerateForOrg(ctx, org)
	require.NoError(t, err)
	override, err := second.Resolve(ctx, org)
	require.NoError(t, err)
	require.Equal(t, kid, override.KID())
	tc.Keys = override
	ownToken, _, err := tc.IssueAccessToken("client", "read", nil, nil, nil)
	require.NoError(t, err)
	otherSigner, err := first.Resolve(ctx, other)
	require.NoError(t, err)
	tc.Keys = otherSigner
	_, _, _, err = tc.VerifyAccessToken(ownToken)
	require.Error(t, err)
	require.NoError(t, first.RemoveForOrg(ctx, org))
	restored, err := second.Resolve(ctx, org)
	require.NoError(t, err)
	require.Equal(t, global.KID(), restored.KID())
	require.Contains(t, string(restored.JWKS()), kid)
	tc.Keys = restored
	_, _, _, err = tc.VerifyAccessToken(ownToken)
	require.NoError(t, err, "removed override remains verifiable during grace")
	_, _, _, err = tc.VerifyAccessToken(globalToken)
	require.NoError(t, err)
	_, err = first.RotateForOrg(ctx, org)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.NoError(t, global.Rotate())
	tc.Keys, err = second.Resolve(ctx, org)
	require.NoError(t, err)
	require.Equal(t, global.KID(), tc.Keys.KID())
	_, _, _, err = tc.VerifyAccessToken(globalToken)
	require.NoError(t, err, "global rotation retains its grace keys")
	// Grace expiry must be observed on every replica.
	_, err = pool.Exec(ctx, `UPDATE signing_keys SET expires_at=NOW()-INTERVAL '1 second' WHERE org_id=$1`, org)
	require.NoError(t, err)
	tc.Keys, err = second.Resolve(ctx, org)
	require.NoError(t, err)
	require.NotContains(t, string(tc.Keys.JWKS()), kid)
	_, _, _, err = tc.VerifyAccessToken(ownToken)
	require.Error(t, err)
	_, err = repository.NewSigningKeyRepository(pool).GetActiveForOrg(ctx, org)
	require.ErrorIs(t, err, pgx.ErrNoRows)
}

func TestSignerInheritanceFailsClosedOnRepositoryError(t *testing.T) {
	closed, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, err)
	closed.Close()
	cache := NewOrgSignerCacheFromKEK(closed, testKEK(), newTestKeySet(t)).DisableAutoProvision()
	signer, err := cache.Resolve(context.Background(), [16]byte{1})
	require.Error(t, err)
	require.Nil(t, signer, "repository failure is not proof that no override exists")
}
