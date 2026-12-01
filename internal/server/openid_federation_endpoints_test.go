package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestOpenIDFederationOptionalEndpoints(t *testing.T) {
	dsn, cache := os.Getenv("FED05_TEST_DSN"), os.Getenv("FED05_TEST_REDIS")
	if dsn == "" || cache == "" {
		t.Skip("isolated PostgreSQL schema 214 and Redis required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "clavex_fed05_owned", db.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.True(t, strings.HasPrefix(cache, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: cache})
	defer rdb.Close()

	upstream := http.NewServeMux()
	peer := httptest.NewTLSServer(upstream)
	defer peer.Close()
	federation.SetDefaultHTTPClient(peer.Client())
	defer federation.SetDefaultHTTPClient(nil)
	root, subject := peer.URL+"/anchor", peer.URL+"/rp"
	var fetchCount atomic.Int32
	newKey := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return k
	}
	rootKey, subjectKey := newKey(), newKey()
	makeStatement := func(sign, key *rsa.PrivateKey, iss, sub string, extra jwt.MapClaims) string {
		j, err := jwk.FromRaw(&key.PublicKey)
		require.NoError(t, err)
		require.NoError(t, j.Set(jwk.KeyIDKey, "fixture"))
		now := time.Now().Unix()
		claims := jwt.MapClaims{"iss": iss, "sub": sub, "iat": now, "exp": now + 300, "jwks": map[string]any{"keys": []jwk.Key{j}}}
		for k, v := range extra {
			claims[k] = v
		}
		token := jwt.NewWithClaims(jwt.SigningMethodPS256, claims)
		token.Header["kid"], token.Header["typ"] = "fixture", "entity-statement+jwt"
		raw, err := token.SignedString(sign)
		require.NoError(t, err)
		return raw
	}
	rootConfig := makeStatement(rootKey, rootKey, root, root, jwt.MapClaims{"metadata": map[string]any{
		"federation_entity": map[string]any{"federation_fetch_endpoint": peer.URL + "/fetch"}}})
	rpConfig := makeStatement(subjectKey, subjectKey, subject, subject, jwt.MapClaims{
		"authority_hints": []string{root}, "metadata": map[string]any{
			"federation_entity":    map[string]any{"organization_name": "Fixture"},
			"openid_relying_party": map[string]any{"redirect_uris": []string{"https://rp.example/cb"}, "scope": "openid profile"},
			"openid_provider":      map[string]any{"issuer": subject},
		}})
	subordinate := makeStatement(rootKey, subjectKey, root, subject, jwt.MapClaims{
		"constraints": map[string]any{"allowed_entity_types": []string{"openid_relying_party"}},
		"metadata_policy": map[string]any{"openid_relying_party": map[string]any{
			"scope": map[string]any{"subset_of": []string{"openid"}}}},
	})
	for path, body := range map[string]string{"/anchor/.well-known/openid-federation": rootConfig,
		"/rp/.well-known/openid-federation": rpConfig, "/fetch": subordinate} {
		upstream.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			fetchCount.Add(1)
			_, _ = w.Write([]byte(body))
		})
	}

	cfg := &config.Config{}
	cfg.Auth.AdminSecret = rand.Text() + rand.Text()
	cfg.Auth.IssuerBase = "https://op.example"
	kek := sha256.Sum256([]byte(rand.Text()))
	cfg.Auth.KeyEncryptionKey = base64.RawURLEncoding.EncodeToString(kek[:])
	cfg.Federation.Enabled = true
	cfg.Federation.TrustAnchors = []string{root}
	signer, err := oidc.LoadKeySet(newSwedenTestKey(t, t.TempDir(), "signer", x509.KeyUsageDigitalSignature, false).keyPath)
	require.NoError(t, err)
	srv := New(cfg, pool, rdb, signer)
	orgs := repository.NewOrgRepository(pool)
	org, err := orgs.Create(ctx, "Endpoint fixture", "fed-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	other, err := orgs.Create(ctx, "Other endpoint fixture", "fed-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	admin, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "op@example.test", nil, nil)
	require.NoError(t, err)
	auth := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": admin.ID.String(), "org_id": org.ID.String(), "is_admin": true,
		"is_super_admin": true, "exp": time.Now().Add(time.Hour).Unix()})
	token, err := auth.SignedString([]byte(cfg.Auth.AdminSecret))
	require.NoError(t, err)
	auth.Claims.(jwt.MapClaims)["is_super_admin"] = false
	tenantAdmin, err := auth.SignedString([]byte(cfg.Auth.AdminSecret))
	require.NoError(t, err)
	send := func(method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://op.example"+path, strings.NewReader(body))
		if strings.HasPrefix(path, "/api/") {
			bearer := token
			if strings.Contains(path, "/federation-credentials/") {
				bearer = tenantAdmin
			}
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.echo.ServeHTTP(rec, req)
		require.Equal(t, status, rec.Code, "%s %s: %s", method, path, rec.Body.String())
		return rec
	}
	platform := "/api/v1/superadmin/federation/openid-authority"
	send(http.MethodPut, platform, `{"platform_revision":0,"tenant_revision":0,"import_bootstrap":true}`, http.StatusOK)
	encryption, err := federation.CredentialEncryptor(cfg.Auth.KeyEncryptionKey)
	require.NoError(t, err)
	keysRepo := repository.NewSigningKeyRepository(pool)
	first, err := federation.GenerateCredential(encryption, &org.ID, repository.OpenIDFederationSigning)
	require.NoError(t, err)
	second, err := federation.GenerateCredential(encryption, &org.ID, repository.OpenIDFederationSigning)
	require.NoError(t, err)
	require.NoError(t, keysRepo.InsertFederationCredential(ctx, first))
	require.NoError(t, keysRepo.InsertFederationCredential(ctx, second))
	adminBase := "/api/v1/organizations/" + org.ID.String()
	configure := func(id uuid.UUID, revision int, status int) {
		body, err := json.Marshal(map[string]any{"platform_revision": 1, "tenant_revision": revision, "settings": federation.AuthoritySettings{
			Enabled: true, SharedAnchors: []string{root}, ResolveSubjects: []string{subject}, HistoricalKeys: true,
			SigningCredentialID: &id,
		}})
		require.NoError(t, err)
		send(http.MethodPut, adminBase+"/federation/openid-authority", string(body), status)
	}
	base := "/" + org.Slug
	historyPath := base + "/federation/historical-keys"
	q := url.Values{"sub": {subject}, "trust_anchor": {"https://not-selected.example", root}}
	resolvePath := base + "/federation/resolve?"
	send(http.MethodGet, historyPath, "", 404)
	send(http.MethodGet, resolvePath+q.Encode(), "", 404)
	configure(first.ID, 0, 200)

	type entityView struct {
		Issuer   string                    `json:"iss"`
		Keys     json.RawMessage           `json:"jwks"`
		Metadata map[string]map[string]any `json:"metadata"`
	}
	parseEntity := func(raw []byte) entityView {
		claims := jwt.MapClaims{}
		_, _, err := jwt.NewParser().ParseUnverified(string(raw), claims)
		require.NoError(t, err)
		var doc entityView
		data, err := json.Marshal(claims)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(data, &doc))
		return doc
	}
	oldEC := send(http.MethodGet, base+"/.well-known/openid-federation", "", 200).Body.Bytes()
	observed := time.Now()
	discovery := parseEntity(oldEC)
	require.Equal(t, "https://op.example"+historyPath, discovery.Metadata["federation_entity"]["federation_historical_keys_endpoint"])
	require.Equal(t, "https://op.example"+strings.TrimSuffix(resolvePath, "?"), discovery.Metadata["federation_entity"]["federation_resolve_endpoint"])
	firstCert, err := x509.ParseCertificate(first.Certificate)
	require.NoError(t, err)
	blocked := fetchCount.Load()
	send(http.MethodGet, "/"+other.Slug+"/federation/resolve?"+q.Encode(), "", 404)
	send(http.MethodGet, resolvePath+url.Values{"sub": {peer.URL + "/unapproved"}, "trust_anchor": {root}}.Encode(), "", 404)
	send(http.MethodGet, resolvePath+url.Values{"sub": {subject}, "trust_anchor": {"https://untrusted.example"}}.Encode(), "", 404)
	require.Equal(t, blocked, fetchCount.Load())

	parseSigned := func(rec *httptest.ResponseRecorder, typ string, cert *x509.Certificate) jwt.MapClaims {
		t.Helper()
		require.Equal(t, "application/"+typ, rec.Header().Get("Content-Type"))
		parsed, err := jwt.Parse(rec.Body.String(), func(tok *jwt.Token) (any, error) {
			require.Equal(t, typ, tok.Header["typ"])
			require.NotEmpty(t, tok.Header["kid"])
			return cert.PublicKey, nil
		}, jwt.WithIssuer(discovery.Issuer))
		require.NoError(t, err)
		return parsed.Claims.(jwt.MapClaims)
	}
	result := parseSigned(send(http.MethodGet, resolvePath+q.Encode(), "", 200), "resolve-response+jwt", firstCert)
	require.Equal(t, subject, result["sub"])
	require.NotContains(t, result, "aud")
	require.Len(t, result["trust_chain"], 3)
	meta := result["metadata"].(map[string]any)
	require.NotContains(t, meta, "openid_provider")
	require.Contains(t, meta, "federation_entity")
	require.Equal(t, "openid", meta["openid_relying_party"].(map[string]any)["scope"])
	q["entity_type"] = []string{"openid_relying_party"}
	filtered := parseSigned(send(http.MethodGet, resolvePath+q.Encode(), "", 200), "resolve-response+jwt", firstCert)
	require.Len(t, filtered["metadata"], 1)

	require.Eventually(t, func() bool { return time.Now().Unix() > observed.Unix() }, 2*time.Second, 20*time.Millisecond)
	configure(second.ID, 1, 200)
	currentEC := parseEntity(send(http.MethodGet, base+"/.well-known/openid-federation", "", 200).Body.Bytes())
	currentKeys, err := jwk.Parse(currentEC.Keys)
	require.NoError(t, err)
	secondCert, err := x509.ParseCertificate(second.Certificate)
	require.NoError(t, err)
	archive := send(http.MethodGet, historyPath, "", 200)
	k := parseSigned(archive, "jwk-set+jwt", secondCert)["keys"].([]any)
	require.Len(t, k, 1)
	old := k[0].(map[string]any)
	require.Equal(t, "federation:"+first.ID.String(), old["kid"])
	require.NotContains(t, old, "d")
	require.Equal(t, "superseded", old["revoked"].(map[string]any)["reason"])
	require.NoError(t, federation.VerifyHistoricalStatement(oldEC, archive.Body.Bytes(), discovery.Issuer, currentKeys, observed, time.Now()))
	require.Error(t, federation.VerifyHistoricalStatement(oldEC, archive.Body.Bytes(), discovery.Issuer, currentKeys, time.Now(), time.Now()))
	require.Error(t, federation.VerifyHistoricalStatement(oldEC, archive.Body.Bytes(), discovery.Issuer, currentKeys, observed, time.Now().Add(2*time.Minute)))
	configure(first.ID, 2, 422)
	send(http.MethodPost, adminBase+"/federation-credentials/"+first.ID.String()+"/state", `{"state":"revoked","reason":"compromised"}`, 204)
	denied := send(http.MethodGet, historyPath, "", 200)
	newArchive := parseSigned(denied, "jwk-set+jwt", secondCert)["keys"].([]any)[0].(map[string]any)
	require.Equal(t, "compromised", newArchive["revoked"].(map[string]any)["reason"])
	require.Error(t, federation.VerifyHistoricalStatement(oldEC, denied.Body.Bytes(), discovery.Issuer, currentKeys, observed, time.Now()))
	send(http.MethodGet, "/"+other.Slug+"/federation/historical-keys", "", 404)
}
