package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestTenantResolverAuditHistoryIsNotLiveTrust(t *testing.T) {
	pool := orgSignerPool(t)
	ctx := context.Background()
	org := newTestOrg(t, ctx, pool)
	other := newTestOrg(t, ctx, pool)
	global := newTestKeySet(t)
	cache := NewOrgSignerCacheFromKEK(pool, testKEK(), global)
	resolver := NewTenantKeyResolver(pool, global, cache)
	oldKid, err := cache.GenerateForOrg(ctx, org)
	require.NoError(t, err)
	own, err := resolver.ForOrg(ctx, org)
	require.NoError(t, err)
	tc := &TokenConfig{Keys: own, Issuer: "https://issuer.test/tenant", AccessTokenTTL: time.Hour}
	old, _, err := tc.IssueAccessToken("client", "read", nil, nil, nil)
	require.NoError(t, err)
	otherKid, err := cache.GenerateForOrg(ctx, other)
	require.NoError(t, err)
	_, err = cache.RotateForOrg(ctx, org)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE signing_keys SET status='expired',expires_at=NOW()-INTERVAL '1 second' WHERE org_id=$1 AND kid=$2`, org, oldKid)
	require.NoError(t, err)
	tc.Keys, err = resolver.ForOrg(ctx, org)
	require.NoError(t, err)
	_, _, _, err = tc.VerifyAccessToken(old)
	require.Error(t, err)
	archive, err := resolver.AuditJWKS(ctx, org)
	require.NoError(t, err)
	require.Contains(t, string(archive), oldKid)
	require.NotContains(t, string(archive), otherKid)
	require.NotContains(t, string(tc.Keys.JWKS()), oldKid, "audit history must never leak into live token trust")
	_, err = repository.NewSigningKeyRepository(pool).GetActiveForOrg(ctx, org)
	require.NoError(t, err)
}

func TestTenantResolverRefreshesInstallationKeyAcrossReplicas(t *testing.T) {
	pool := orgSignerPool(t)
	ctx := context.Background()
	org := newTestOrg(t, ctx, pool)
	repo := repository.NewSigningKeyRepository(pool)
	_, err := repo.GetActive(ctx)
	if err == nil {
		t.Skip("requires an isolated database without an existing installation signer")
	}
	require.ErrorIs(t, err, pgx.ErrNoRows)
	first, err := NewDBSigner(ctx, pool, testKEK())
	require.NoError(t, err)
	second, err := NewDBSigner(ctx, pool, testKEK())
	require.NoError(t, err)
	firstKid := first.KID()
	cache := NewOrgSignerCacheFromKEK(pool, testKEK(), first).DisableAutoProvision()
	resolver := NewTenantKeyResolver(pool, first, cache)
	require.NoError(t, second.Rotate())
	secondKid := second.KID()
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, `DELETE FROM signing_keys WHERE org_id IS NULL AND kid=ANY($1)`, []string{firstKid, secondKid})
		require.NoError(t, err)
	})
	effective, err := resolver.ForOrg(ctx, org)
	require.NoError(t, err)
	require.Equal(t, secondKid, effective.KID(), "a replica must observe installation rotation without restart")
	_, err = cache.GenerateForOrg(ctx, org)
	require.NoError(t, err)
	effective, err = resolver.ForOrg(ctx, org)
	require.NoError(t, err)
	require.NotContains(t, string(effective.JWKS()), firstKid)
	require.NotContains(t, string(effective.JWKS()), secondKid, "an override's public JWKS must not advertise installation signing keys")
}

func TestTenantResolverDoesNotIgnoreOverrideWithoutTenantCache(t *testing.T) {
	pool := orgSignerPool(t)
	ctx := context.Background()
	org := newTestOrg(t, ctx, pool)
	global := newTestKeySet(t)
	fallbackOnly := NewTenantKeyResolver(pool, global, nil)
	signer, err := fallbackOnly.ForOrg(ctx, org)
	require.NoError(t, err)
	require.Same(t, global, signer)
	cache := NewOrgSignerCacheFromKEK(pool, testKEK(), global)
	_, err = cache.GenerateForOrg(ctx, org)
	require.NoError(t, err)
	signer, err = fallbackOnly.ForOrg(ctx, org)
	require.Error(t, err)
	require.Nil(t, signer, "missing KEK/resolver is not permission to bypass a stored override")
}
