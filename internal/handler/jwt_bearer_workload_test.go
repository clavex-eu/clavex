package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	workload "github.com/clavex-eu/clavex/internal/policy/workload"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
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

func TestJWTBearerWorkloadHTTPPositiveAndReplay(t *testing.T) {
	f := newBearerFixture(t)
	assertion := f.assertion(t, nil)
	rec := m2mHTTP(f.handler, f.org.Slug, f.form(assertion), "", "", nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Equal(t, "Bearer", out.TokenType)
	require.Equal(t, 120, out.ExpiresIn)
	require.Empty(t, out.RefreshToken)
	require.Empty(t, out.IDToken)
	tc, err := f.handler.verificationTC(context.Background(), "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	tok, _, _, err := tc.VerifyAccessToken(out.AccessToken)
	require.NoError(t, err)
	require.Equal(t, []string{f.client.ClientID}, tok.Audience())
	require.Equal(t, workload.ExternalSubject(f.org.ID.String(), workloadSourceIssuer, workloadSourceSubject), tok.Subject())
	org, _ := tok.Get("org_id")
	require.Equal(t, f.org.ID.String(), org)
	mapped, _ := tok.Get("ext_repository")
	require.Equal(t, "owner/project", mapped)
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, f.form(assertion), "", "", nil))
	var metadata map[string]any
	err = f.pool.QueryRow(context.Background(), `SELECT metadata FROM audit_logs WHERE org_id=$1 AND action='oauth.jwt_bearer' AND status='success' ORDER BY created_at DESC LIMIT 1`, f.org.ID).Scan(&metadata)
	require.NoError(t, err)
	require.Equal(t, workloadSourceIssuer, metadata["external_issuer"])
	require.Equal(t, workloadSourceSubject, metadata["external_subject"])
	require.Equal(t, tok.Subject(), metadata["output_subject"])
	require.Equal(t, f.client.ClientID, metadata["destination"])
	require.Equal(t, "allow", metadata["policy_decision"])
	require.NotEmpty(t, metadata["request_id"])
	b, err := json.Marshal(metadata)
	require.NoError(t, err)
	require.NotContains(t, string(b), assertion)
}

func TestJWTBearerWorkloadHTTPRejections(t *testing.T) {
	f := newBearerFixture(t)
	other, err := f.handler.orgs.Create(context.Background(), "Other workload", "workload-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, cleanupErr := f.pool.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, other.ID)
		require.NoError(t, cleanupErr)
	})
	tests := []struct {
		name     string
		mutate   func(jwt.Token)
		request  func(url.Values)
		sql      string
		endpoint string
	}{
		{name: "foreign tenant trust", endpoint: other.Slug},
		{name: "unknown tenant", endpoint: "missing-org"},
		{name: "unknown issuer", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("iss", "https://unknown.example")) }},
		{name: "disabled issuer", sql: `UPDATE jwt_bearer_trusted_issuers SET is_active=false WHERE id=$1`},
		{name: "wrong signature", request: func(form url.Values) {
			parts := []byte(form.Get("assertion"))
			pos := len(parts) - 20
			if parts[pos] == 'A' {
				parts[pos] = 'B'
			} else {
				parts[pos] = 'A'
			}
			form.Set("assertion", string(parts))
		}},
		{name: "wrong source audience", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("aud", []string{"https://attacker.invalid/token"})) }},
		{name: "foreign issuer endpoint confusion", mutate: func(tok jwt.Token) {
			require.NoError(t, tok.Set("aud", []string{"https://issuer.example/" + other.Slug + "/token"}))
		}},
		{name: "unauthorised subject", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("sub", "other-subject")) }},
		{name: "wrong repository", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("repository", "attacker/project")) }},
		{name: "wrong ref", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("ref", "refs/heads/untrusted")) }},
		{name: "wrong environment", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("environment", "dev")) }},
		{name: "missing environment", mutate: func(tok jwt.Token) { require.NoError(t, tok.Remove("environment")) }},
		{name: "non string claim", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("repository", []string{"owner/project"})) }},
		{name: "arbitrary client", request: func(form url.Values) { form.Set("client_id", "arbitrary-client") }},
		{name: "missing client", request: func(form url.Values) { form.Del("client_id") }},
		{name: "foreign client", sql: `UPDATE oidc_clients SET org_id=$3 WHERE client_id=$2`},
		{name: "disabled client", sql: `UPDATE oidc_clients SET is_active=false WHERE client_id=$2`},
		{name: "grant not registered", sql: `UPDATE oidc_clients SET grant_types=ARRAY['authorization_code'] WHERE client_id=$2`},
		{name: "scope escalation", request: func(form url.Values) { form.Set("scope", "read admin") }},
		{name: "trust scope cap", sql: `UPDATE jwt_bearer_trusted_issuers SET allowed_scopes=ARRAY[]::text[] WHERE id=$1`},
		{name: "client scope cap", sql: `UPDATE oidc_clients SET scopes=ARRAY[]::text[] WHERE client_id=$2`},
		{name: "audience override", request: func(form url.Values) { form.Set("audience", "aws-sts") }},
		{name: "resource override", request: func(form url.Values) { form.Set("resource", "azure") }},
		{name: "missing jti", mutate: func(tok jwt.Token) { require.NoError(t, tok.Remove("jti")) }},
		{name: "missing iat", mutate: func(tok jwt.Token) { require.NoError(t, tok.Remove("iat")) }},
		{name: "expired", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("exp", time.Now().Add(-time.Second))) }},
		{name: "not yet valid", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("nbf", time.Now().Add(10*time.Second))) }},
		{name: "future iat", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("iat", time.Now().Add(time.Minute))) }},
		{name: "excess assertion lifetime", mutate: func(tok jwt.Token) { require.NoError(t, tok.Set("exp", time.Now().Add(time.Hour))) }},
		{name: "unsafe mapping bypassed admin", sql: `UPDATE jwt_bearer_trusted_issuers SET claim_mappings='{"repository":"org_id"}' WHERE id=$1`},
		{name: "mapping not allowlisted", sql: `UPDATE jwt_bearer_trusted_issuers SET claim_mappings='{"repository":"ext_unapproved"}' WHERE id=$1`},
		{name: "invalid workload policy bypassed admin", sql: `UPDATE jwt_bearer_trusted_issuers SET workload_policy='{}' WHERE id=$1`},
		{name: "DPoP binding cannot be silently dropped", sql: `UPDATE oidc_clients SET dpop_bound_access_tokens=true WHERE client_id=$2`},
		{name: "mTLS token binding cannot be silently dropped", sql: `UPDATE oidc_clients SET tls_client_certificate_bound_access_tokens=true WHERE client_id=$2`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			_, resetErr := f.pool.Exec(ctx, `UPDATE jwt_bearer_trusted_issuers SET is_active=true,claim_mappings=$2,workload_policy=$3,allowed_scopes=ARRAY['read'] WHERE id=$1`, f.trust.ID, f.trust.ClaimMappings, f.policy)
			require.NoError(t, resetErr)
			_, resetErr = f.pool.Exec(ctx, `UPDATE oidc_clients SET org_id=$2,is_active=true,scopes=ARRAY['read'],grant_types=$3,dpop_bound_access_tokens=false,tls_client_certificate_bound_access_tokens=false WHERE client_id=$1`, f.client.ClientID, f.org.ID, []string{jwtBearerGrantType})
			require.NoError(t, resetErr)
			if test.sql != "" {
				// pgx binds only placeholders actually present in the statement.
				switch {
				case test.name == "foreign client":
					_, err = f.pool.Exec(ctx, `WITH arg AS (SELECT $1::uuid) `+test.sql, f.trust.ID, f.client.ClientID, other.ID)
				case strings.Contains(test.sql, "$2"):
					_, err = f.pool.Exec(ctx, `WITH arg AS (SELECT $1::uuid) `+test.sql, f.trust.ID, f.client.ClientID)
				default:
					_, err = f.pool.Exec(ctx, test.sql, f.trust.ID)
				}
				require.NoError(t, err)
			}
			form := f.form(f.assertion(t, test.mutate))
			if test.request != nil {
				test.request(form)
			}
			slug := f.org.Slug
			if test.endpoint != "" {
				slug = test.endpoint
			}
			assertM2MRejected(t, m2mHTTP(f.handler, slug, form, "", "", nil))
		})
	}
}

func TestJWTBearerWorkloadStoreFailureAndConcurrency(t *testing.T) {
	f := newBearerFixture(t)
	original := f.handler.rdb
	f.handler.rdb = nil
	rec := m2mHTTP(f.handler, f.org.Slug, f.form(f.assertion(t, nil)), "", "", nil)
	assertM2MRejected(t, rec)
	require.Equal(t, 503, rec.Code)
	offline := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	require.NoError(t, offline.Close())
	f.handler.rdb = offline
	rec = m2mHTTP(f.handler, f.org.Slug, f.form(f.assertion(t, nil)), "", "", nil)
	assertM2MRejected(t, rec)
	require.Equal(t, 503, rec.Code)
	f.handler.rdb = original
	// Only the trust repository is unavailable; tenant resolution still works.
	closed, err := pgxpool.New(context.Background(), "postgres://clavex:test@127.0.0.1:1/test")
	require.NoError(t, err)
	closed.Close()
	trustedRepo := f.handler.jwtBearerIssuers
	f.handler.jwtBearerIssuers = repository.NewJWTBearerTrustedIssuerRepository(closed)
	rec = m2mHTTP(f.handler, f.org.Slug, f.form(f.assertion(t, nil)), "", "", nil)
	assertM2MRejected(t, rec)
	require.Equal(t, 503, rec.Code)
	f.handler.jwtBearerIssuers = trustedRepo
	assertion := f.assertion(t, nil)
	responses := make(chan *httptest.ResponseRecorder, 10)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); responses <- m2mHTTP(f.handler, f.org.Slug, f.form(assertion), "", "", nil) }()
	}
	wg.Wait()
	close(responses)
	successes := 0
	for response := range responses {
		if response.Code == 200 {
			successes++
		} else {
			assertM2MRejected(t, response)
		}
	}
	require.Equal(t, 1, successes)

}

func TestJWTBearerWorkloadIdentityCollisionAndTTL(t *testing.T) {
	f := newBearerFixture(t)
	assertion := f.assertion(t, func(tok jwt.Token) { require.NoError(t, tok.Set("exp", time.Now().Add(15*time.Second))) })
	rec := m2mHTTP(f.handler, f.org.Slug, f.form(assertion), "", "", nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.LessOrEqual(t, out.ExpiresIn, 15)
	tok, err := jwt.Parse([]byte(out.AccessToken), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	source, err := jwt.Parse([]byte(assertion), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	require.False(t, tok.Expiration().After(source.Expiration()))
	secondIssuer := "https://other-ci.example"
	raw := json.RawMessage(f.h.keys.JWKS())
	_, err = f.handler.jwtBearerIssuers.Create(context.Background(), f.org.ID, secondIssuer, &raw, nil, f.trust.ClaimMappings, []string{"read"}, "test", f.policy)
	require.NoError(t, err)
	assertion = f.assertion(t, func(tok jwt.Token) {
		require.NoError(t, tok.Set("iss", secondIssuer))
		require.NoError(t, tok.Set("jti", source.JwtID()))
	})
	rec = m2mHTTP(f.handler, f.org.Slug, f.form(assertion), "", "", nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	second, err := jwt.Parse([]byte(out.AccessToken), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	require.NotEqual(t, tok.Subject(), second.Subject())
	require.NoError(t, err)
}

func TestJWTBearerWorkloadConfidentialClientAuthentication(t *testing.T) {
	f := newBearerFixture(t)
	cl, secret, err := f.handler.clients.Create(context.Background(), f.org.ID, "confidential-"+uuid.NewString(), "Confidential workload", []string{}, nil, []string{jwtBearerGrantType}, nil, nil, false)
	require.NoError(t, err)
	f.policy.Bindings[0].ClientID = cl.ClientID
	_, err = f.pool.Exec(context.Background(), `UPDATE jwt_bearer_trusted_issuers SET workload_policy=$2 WHERE id=$1`, f.trust.ID, f.policy)
	require.NoError(t, err)
	_, err = f.pool.Exec(context.Background(), `UPDATE oidc_clients SET scopes=ARRAY['read'] WHERE client_id=$1`, cl.ClientID)
	require.NoError(t, err)
	form := f.form(f.assertion(t, nil))
	form.Set("client_id", cl.ClientID)
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, form, "", "", nil))
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, form, cl.ClientID, "wrong", nil))
	rec := m2mHTTP(f.handler, f.org.Slug, form, cl.ClientID, secret, nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	// The signature mismatch must be a cryptographic rejection, not only a malformed JWT.
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tok, err := jwt.Parse([]byte(f.assertion(t, nil)), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	bad, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, other))
	require.NoError(t, err)
	form.Set("assertion", string(bad))
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, form, cl.ClientID, secret, nil))
}

func TestJWTBearerStandardProfileCompatibility(t *testing.T) {
	f := newBearerFixture(t)
	_, err := f.pool.Exec(context.Background(), `UPDATE jwt_bearer_trusted_issuers SET workload_policy=NULL WHERE id=$1`, f.trust.ID)
	require.NoError(t, err)
	f.handler.rdb = nil
	// RFC 7523 permits a standard grant without client identification or jti.
	form := f.form(f.assertion(t, func(tok jwt.Token) { require.NoError(t, tok.Remove("jti")); require.NoError(t, tok.Remove("iat")) }))
	form.Del("client_id")
	rec := m2mHTTP(f.handler, f.org.Slug, form, "", "", nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	tok, err := jwt.Parse([]byte(out.AccessToken), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	require.Equal(t, []string{workloadSourceIssuer}, tok.Audience())
	require.Equal(t, workload.ExternalSubject(f.org.ID.String(), workloadSourceIssuer, workloadSourceSubject), tok.Subject())
	tc, err := f.handler.verificationTC(context.Background(), "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	_, _, _, err = tc.VerifyAccessToken(out.AccessToken)
	require.NoError(t, err)
	_, hasOwner := tok.Get(oidc.OAuthClientOwnerClaim)
	require.False(t, hasOwner, "external issuer is not an admitted OAuth client")
	_, _, _, err = tc.VerifyClientOwnedAccessToken(out.AccessToken)
	require.Error(t, err)
	// Identifying a client must no longer select an arbitrary token destination.
	form.Set("client_id", "arbitrary")
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, form, "", "", nil))
}

func TestJWTBearerWorkloadOrgTTLCapAndUnboundClient(t *testing.T) {
	f := newBearerFixture(t)
	ctx := context.Background()
	_, err := f.pool.Exec(ctx, `UPDATE organizations SET access_token_ttl=5 WHERE id=$1`, f.org.ID)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET access_token_ttl=600 WHERE client_id=$1`, f.client.ClientID)
	require.NoError(t, err)
	rec := m2mHTTP(f.handler, f.org.Slug, f.form(f.assertion(t, nil)), "", "", nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Equal(t, 5, out.ExpiresIn)
	client, _, err := f.handler.clients.Create(ctx, f.org.ID, "unbound-"+uuid.NewString(), "Unbound", []string{}, nil, []string{jwtBearerGrantType}, nil, nil, true)
	require.NoError(t, err)
	form := f.form(f.assertion(t, nil))
	form.Set("client_id", client.ClientID)
	assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, form, "", "", nil))
}
