package handler

import (
	"context"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
	"net/url"
	"testing"
	"time"
)

const workloadSourceIssuer = "https://ci.example/oidc"
const workloadSourceSubject = "repo:owner/project:environment:prod"

type bearerFixture struct {
	vciIssuanceFixture
	handler *OIDCHandler
	trust   *models.JWTBearerTrustedIssuer
	client  *models.OIDCClient
	policy  *models.JWTBearerWorkloadPolicy
}

func newBearerFixture(t *testing.T) bearerFixture {
	t.Helper()
	f := vciFixture(t)
	h, _, _ := confidentialWallet(t, f)
	client, _, err := h.clients.Create(context.Background(), f.org.ID, "deploy-"+uuid.NewString(), "workload", []string{}, nil, []string{jwtBearerGrantType}, nil, nil, true)
	require.NoError(t, err)
	_, err = f.pool.Exec(context.Background(), `UPDATE oidc_clients SET scopes=ARRAY['read'],access_token_ttl=150 WHERE client_id=$1`, client.ClientID)
	require.NoError(t, err)
	p := &models.JWTBearerWorkloadPolicy{MaxAssertionLifetimeSeconds: 300, MaxTokenTTLSeconds: 120, MappedClaims: []string{"ext_repository"}, Bindings: []models.JWTBearerWorkloadBinding{{Subject: workloadSourceSubject, ClientID: client.ClientID, Claims: map[string]string{"repository": "owner/project", "ref": "refs/heads/main", "environment": "prod"}, Scopes: []string{"read"}}}}
	raw := json.RawMessage(f.h.keys.JWKS())
	trust, err := h.jwtBearerIssuers.Create(context.Background(), f.org.ID, workloadSourceIssuer, &raw, nil, map[string]string{"repository": "ext_repository"}, []string{"read"}, "test", p)
	require.NoError(t, err)
	return bearerFixture{f, h, trust, client, p}
}

func (f bearerFixture) assertion(t *testing.T, mutate func(jwt.Token)) string {
	t.Helper()
	tok, err := jwt.NewBuilder().Issuer(workloadSourceIssuer).Subject(workloadSourceSubject).
		Audience([]string{"https://issuer.example/" + f.org.Slug + "/token"}).
		IssuedAt(time.Now().Add(-time.Second)).Expiration(time.Now().Add(240*time.Second)).JwtID(uuid.NewString()).
		Claim("repository", "owner/project").Claim("ref", "refs/heads/main").Claim("environment", "prod").Build()
	require.NoError(t, err)
	if mutate != nil {
		mutate(tok)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, f.h.keys.PrivateKey()))
	require.NoError(t, err)
	return string(signed)
}
func (f bearerFixture) form(assertion string) url.Values {
	return url.Values{"grant_type": {jwtBearerGrantType}, "assertion": {assertion}, "client_id": {f.client.ClientID}, "scope": {"read"}}
}
