package repository

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

func TestJWTBearerRepositoryTrustAndPolicyIsolation(t *testing.T) {
	pool := idorPool(t)
	orgA, orgB := twoOrgs(t, context.Background(), pool)
	ctx := context.Background()
	repo := NewJWTBearerTrustedIssuerRepository(pool)
	raw := json.RawMessage(`{"keys":[]}`)
	p := &models.JWTBearerWorkloadPolicy{MaxAssertionLifetimeSeconds: 300, MaxTokenTTLSeconds: 120, Bindings: []models.JWTBearerWorkloadBinding{{Subject: "exact-subject", ClientID: "deploy", Scopes: []string{"read"}}}}
	issuer := "https://ci-" + uuid.NewString() + ".example"
	trust, err := repo.Create(ctx, orgA, issuer, &raw, nil, nil, []string{"read"}, "test", p)
	require.NoError(t, err)
	found, err := repo.GetActiveByIssuer(ctx, orgA, issuer)
	require.NoError(t, err)
	require.Equal(t, p, found.WorkloadPolicy)
	_, err = repo.GetActiveByIssuer(ctx, orgB, issuer)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	require.ErrorIs(t, repo.Revoke(ctx, trust.ID, orgB), pgx.ErrNoRows)
	require.NoError(t, repo.Revoke(ctx, trust.ID, orgA))
	_, err = repo.GetActiveByIssuer(ctx, orgA, issuer)
	require.ErrorIs(t, err, pgx.ErrNoRows)
	for _, target := range []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "org_id", "client_id", "token_type", "scope", "azp", "act", "cnf", "roles", "realm_access"} {
		_, err = repo.Create(ctx, orgA, issuer+target, &raw, nil, map[string]string{"injected": target}, nil, "test")
		require.Error(t, err, target)
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM jwt_bearer_trusted_issuers WHERE org_id=$1 AND issuer LIKE $2`, orgA, issuer+"%").Scan(&count))
	require.Equal(t, 1, count, "rejected configurations must not be persisted")
}
