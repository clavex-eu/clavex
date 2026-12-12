package server

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"github.com/clavex-eu/clavex/internal/federation"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestOpenIDFederationAuthorityTwoReplicas(t *testing.T) {
	dsn, cache := os.Getenv("FED02_TEST_DSN"), os.Getenv("FED02_TEST_REDIS")
	if dsn == "" || cache == "" {
		t.Skip("owned PostgreSQL schema 212 and Redis required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "clavex_fed02_final", db.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.True(t, strings.HasPrefix(cache, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	makeReplica := func(cfg *config.Config, signer oidc.Signer) (*Server, *pgxpool.Pool) {
		pool, err := pgxpool.NewWithConfig(ctx, db.Copy())
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		rdb := redis.NewClient(&redis.Options{Addr: cache})
		t.Cleanup(func() { _ = rdb.Close() })
		return New(cfg, pool, rdb, signer), pool
	}
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = rand.Text() + rand.Text()
	cfg.Auth.IssuerBase = "https://op.example"
	kek := sha256.Sum256([]byte(rand.Text()))
	cfg.Auth.KeyEncryptionKey = base64.RawURLEncoding.EncodeToString(kek[:])
	cfg.Federation.Enabled = true
	cfg.Federation.TrustAnchors = []string{"https://anchor.example"}
	signer, err := oidc.LoadKeySet(newSwedenTestKey(t, t.TempDir(), "signer", x509.KeyUsageDigitalSignature, false).keyPath)
	require.NoError(t, err)
	a, pool := makeReplica(cfg, signer)
	b, poolB := makeReplica(cfg, signer)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "FED-02 fixture", "fed-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	user, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "operator@example.test", nil, nil)
	require.NoError(t, err)

	actor := func(super bool) string {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"sub": user.ID.String(), "org_id": org.ID.String(), "is_admin": true,
			"is_super_admin": super, "exp": time.Now().Add(time.Hour).Unix(),
		}).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return raw
	}
	send := func(srv *Server, method, path, token, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, "https://op.example"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.echo.ServeHTTP(rec, req)
		require.Equal(t, want, rec.Code, "%s %s: %s", method, path, rec.Body.String())
		return rec.Body.String()
	}
	super := actor(true)
	platform := "/api/v1/superadmin/federation/openid-authority"
	tenant := "/api/v1/organizations/" + org.ID.String() + "/federation"
	other, err := repository.NewOrgRepository(pool).Create(ctx, "Federation isolation fixture", "fed-other-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	foreign := "/api/v1/organizations/" + other.ID.String()
	send(a, http.MethodGet, tenant+"/openid-authority", actor(false), "", 200)
	send(a, http.MethodGet, foreign+"/federation/openid-authority", actor(false), "", 403)
	send(a, http.MethodGet, foreign+"/federation-credentials", actor(false), "", 403)
	entity := "/" + org.Slug + "/.well-known/openid-federation"
	importBody := `{"platform_revision":0,"tenant_revision":0,"import_bootstrap":true}`
	send(a, http.MethodPut, platform, actor(false), importBody, 403)
	send(a, http.MethodPut, platform, super, importBody, 200)
	send(b, http.MethodPut, platform, super, importBody, 409)
	send(b, http.MethodGet, entity, "", "", 200)

	client, err := repository.NewClientRepository(pool).RegisterFederated(ctx, repository.FederationRegisterParams{
		OrgID: org.ID, EntityID: "https://rp.example/" + org.Slug, ClientID: "https://rp.example/" + org.Slug, Name: "RP",
		RedirectURIs: []string{"https://rp.example/cb"}, Scopes: []string{"openid"},
		TrustAnchor: "https://anchor.example", ExpiresAt: time.Now().Add(time.Minute).Unix(),
		RegistrationType: "automatic", AuthorityVersion: "1:0",
	})
	require.NoError(t, err)
	revision := "1:0"
	codes := repository.NewAuthCodeRepository(poolB)
	params := repository.CreateAuthCodeParams{
		ClientID: client.ClientID, OrgID: org.ID, UserID: user.ID, CodeHash: rand.Text(),
		RedirectURI: "https://rp.example/cb", Scope: "openid", ExpiresAt: time.Now().Add(time.Minute),
		OpenIDFederationRevision: &revision,
	}
	require.NoError(t, codes.Create(ctx, params))
	outstanding, err := codes.Consume(ctx, params.CodeHash)
	require.NoError(t, err)

	send(a, http.MethodPut, platform, super, `{"platform_revision":1,"tenant_revision":0,"settings":{
		"enabled":true,"automatic_registration":true,"explicit_registration":true,
		"anchors":[{"entity_id":"https://anchor.example","mode":"https_bootstrap","disabled":true}],
        "required_rp_trust_marks":["https://mark.example/platform"]}}`, 200)
	resolved, err := repository.NewFederationRepository(poolB).ReadOpenIDAuthority(ctx, org.ID)
	require.NoError(t, err)
	require.Equal(t, "2:0", resolved.Version())
	params.CodeHash = rand.Text()
	require.Error(t, codes.Create(ctx, params))
	require.Error(t, codes.SetRevocationData(ctx, outstanding.CodeHash, "blocked", outstanding.RefreshFamilyID))

	enc, err := federation.CredentialEncryptor(cfg.Auth.KeyEncryptionKey)
	require.NoError(t, err)
	managed, err := federation.GenerateCredential(enc, &org.ID, repository.OpenIDFederationSigning)
	require.NoError(t, err)
	signingKeys := repository.NewSigningKeyRepository(pool)
	require.NoError(t, signingKeys.InsertFederationCredential(ctx, managed))
	foreignKey, err := federation.GenerateCredential(enc, &other.ID, repository.OpenIDFederationSigning)
	require.NoError(t, err)
	require.NoError(t, signingKeys.InsertFederationCredential(ctx, foreignKey))
	send(a, http.MethodPut, tenant+"/openid-authority", super, `{"platform_revision":2,"tenant_revision":0,"settings":{
		"enabled":true,"signing_credential_id":"`+foreignKey.ID.String()+`"}}`, 422)
	send(a, http.MethodPut, tenant+"/openid-authority", super, `{"platform_revision":2,"tenant_revision":0,"settings":{
		"enabled":true,"trust_anchor_mode":true,"signing_credential_id":"`+managed.ID.String()+`",
        "required_rp_trust_marks":["https://mark.example/tenant"]}}`, 200)
	current, err := federation.ResolveAuthority(ctx, repository.NewFederationRepository(poolB), cfg.Federation, org.ID, org.Slug, false)
	require.NoError(t, err)
	require.Equal(t, []string{"https://mark.example/platform", "https://mark.example/tenant"}, current.RequiredRPMarks)
	sub := "https://sub.example"
	body := `{"entity_id":"` + sub + `","metadata_policy":{"openid_relying_party":{"scope":{"essential":true}}},"constraints":{"max_path_length":0}}`
	send(a, http.MethodPost, tenant+"/subordinates", super, body, 201)
	fetch := "/" + org.Slug + "/federation/fetch?sub=https%3A%2F%2Fsub.example"
	raw := send(b, http.MethodGet, fetch, "", "", 200)
	certificate, err := x509.ParseCertificate(managed.Certificate)
	require.NoError(t, err)
	parsed, err := jwt.Parse(raw, func(*jwt.Token) (any, error) { return certificate.PublicKey, nil })
	require.NoError(t, err)
	claims := parsed.Claims.(jwt.MapClaims)
	require.Contains(t, claims, "constraints")
	require.Contains(t, claims, "metadata_policy")
	mark := `{"trust_mark_id":"https://mark.example/verified","sub":"https://sub.example"}`
	send(a, http.MethodPost, tenant+"/trust-mark-types", super, mark, 201)
	send(a, http.MethodPost, tenant+"/trust-marks", super, mark, 200)
	markURL := "/" + org.Slug + "/federation/trust-mark?trust_mark_type=https%3A%2F%2Fmark.example%2Fverified&sub=https%3A%2F%2Fsub.example"
	send(b, http.MethodGet, markURL, "", "", 200)
	send(a, http.MethodDelete, tenant+"/trust-marks", super, mark, 204)
	send(b, http.MethodGet, markURL, "", "", 404)
	send(a, http.MethodDelete, tenant+"/subordinates?entity_id=https%3A%2F%2Fsub.example", super, "", 204)
	send(b, http.MethodGet, fetch, "", "", 404)
	require.NoError(t, signingKeys.TransitionFederationCredential(ctx, &org.ID, managed.ID, "revoked"))
	send(b, http.MethodGet, entity, "", "", 503)

	var audits int
	require.NoError(t, poolB.QueryRow(ctx, `SELECT count(*) FROM audit.audit_logs
		WHERE action='federation.openid.authority.update' AND (org_id=$1 OR org_id IS NULL)`, org.ID).Scan(&audits))
	require.GreaterOrEqual(t, audits, 3)
}
