package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestOpenIDFederationFinalMounted(t *testing.T) {
	dsn, cache := os.Getenv("FED01_TEST_DSN"), os.Getenv("FED01_TEST_REDIS")
	if dsn == "" || cache == "" {
		t.Skip("owned public candidate schema and Redis required")
	}
	ctx := t.Context()
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "clavex_fed01_owned", db.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.True(t, strings.HasPrefix(cache, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	rdb := redis.NewClient(&redis.Options{Addr: cache})
	defer rdb.Close()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "OIDF fixture", "fed-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)

	mux := http.NewServeMux()
	peer := httptest.NewTLSServer(mux)
	defer peer.Close()
	federation.SetDefaultHTTPClient(peer.Client())
	t.Cleanup(func() { federation.SetDefaultHTTPClient(nil) })
	ta, rp, explicit := peer.URL+"/ta", peer.URL+"/rp", peer.URL+"/explicit"
	op := "https://op.example/" + org.Slug
	key := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return k
	}
	rootKey, entityKey, protocolKey := key(), key(), key()
	pub := func(k *rsa.PrivateKey) map[string]any {
		j, err := jwk.FromRaw(&k.PublicKey)
		require.NoError(t, err)
		require.NoError(t, j.Set(jwk.KeyIDKey, "fixture-key"))
		return map[string]any{"keys": []jwk.Key{j}}
	}
	callback := "https://rp.example/callback"
	signed := func(k *rsa.PrivateKey, typ string, claims jwt.MapClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		token.Header["typ"] = typ
		token.Header["kid"] = "fixture-key"
		raw, err := token.SignedString(k)
		require.NoError(t, err)
		return raw
	}
	now := time.Now().Unix()
	statement := func(k *rsa.PrivateKey, subjectKey *rsa.PrivateKey, issuer, subject string, update jwt.MapClaims) string {
		m := jwt.MapClaims{"iss": issuer, "sub": subject, "iat": now, "exp": now + 600, "jwks": pub(subjectKey)}
		for n, v := range update {
			m[n] = v
		}
		return signed(k, "entity-statement+jwt", m)
	}
	metadata := map[string]any{"openid_relying_party": map[string]any{
		"redirect_uris": []string{callback}, "scope": "openid profile", "jwks": pub(protocolKey),
	}}
	ee := jwt.MapClaims{"metadata": metadata, "authority_hints": []string{ta}}
	root := statement(rootKey, rootKey, ta, ta, jwt.MapClaims{"metadata": map[string]any{
		"federation_entity": map[string]any{"federation_fetch_endpoint": peer.URL + "/issue"},
	}})
	leaf := statement(entityKey, entityKey, rp, rp, ee)
	sub := func(id string) string {
		return statement(rootKey, entityKey, ta, id, jwt.MapClaims{"exp": now + 300,
			"metadata_policy": map[string]any{"openid_relying_party": map[string]any{"scope": map[string]any{"subset_of": []string{"openid"}}}}})
	}
	subs := map[string]string{rp: sub(rp), explicit: sub(explicit)}
	mux.HandleFunc("/ta/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(root)) })
	mux.HandleFunc("/rp/.well-known/openid-federation", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(leaf)) })
	mux.HandleFunc("/issue", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(subs[r.URL.Query().Get("sub")])) })

	keyFile := filepath.Join(t.TempDir(), "op-fixture.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key()),
	}), 0600))
	signer, err := oidc.LoadKeySet(keyFile)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = rand.Text() + rand.Text()
	cfg.Auth.IssuerBase = "https://op.example"
	cfg.Federation.Enabled = true
	cfg.Federation.TrustAnchors = []string{ta}
	srv := New(cfg, pool, rdb, signer)
	send := func(method, path, mediaType, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, op+path, strings.NewReader(body))
		req.Header.Set("Content-Type", mediaType)
		rec := httptest.NewRecorder()
		srv.echo.ServeHTTP(rec, req)
		return rec
	}

	t.Run("explicit signed response and stored scope policy", func(t *testing.T) {
		ee["aud"] = op
		candidate := statement(entityKey, entityKey, explicit, explicit, ee)
		chain, err := json.Marshal([]string{candidate, subs[explicit], root})
		require.NoError(t, err)
		rec := send("POST", "/federation/register", "application/trust-chain+json", string(chain))
		require.Equal(t, 200, rec.Code, rec.Body.String())
		require.Equal(t, "application/explicit-registration-response+jwt", rec.Header().Get("Content-Type"))
		payload, err := jws.Verify(rec.Body.Bytes(), jws.WithKey(jwa.RS256, &signer.PrivateKey().PublicKey))
		require.NoError(t, err)
		var response struct {
			Subject   string `json:"sub"`
			Audience  string `json:"aud"`
			ExpiresAt int64  `json:"exp"`
			Metadata  map[string]struct {
				ClientID string `json:"client_id"`
				Scope    string `json:"scope"`
			} `json:"metadata"`
		}
		require.NoError(t, json.Unmarshal(payload, &response))
		require.Equal(t, explicit, response.Subject)
		require.Equal(t, explicit, response.Audience)
		require.Equal(t, now+300, response.ExpiresAt)
		registered := response.Metadata["openid_relying_party"]
		require.Equal(t, "openid", registered.Scope)
		client, err := repository.NewClientRepository(pool).GetForOrg(ctx, registered.ClientID, org.ID)
		require.NoError(t, err)
		require.Equal(t, []string{"openid"}, client.Scopes)
	})
	t.Run("automatic registration at authenticated PAR", func(t *testing.T) {
		issuer := op + "/par"
		assertion := signed(protocolKey, "JWT", jwt.MapClaims{
			"iss": rp, "sub": rp, "aud": issuer, "jti": rand.Text(), "iat": now, "exp": now + 120,
		})
		form := url.Values{"client_id": {rp}, "client_assertion": {assertion},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"redirect_uri":          {callback}, "response_type": {"code"}, "scope": {"openid profile"}, "prompt": {"none"},
		}
		pushed := send("POST", "/par", "application/x-www-form-urlencoded", form.Encode())
		require.Equal(t, 201, pushed.Code, pushed.Body.String())
		var result struct {
			RequestURI string `json:"request_uri"`
		}
		require.NoError(t, json.Unmarshal(pushed.Body.Bytes(), &result))
		query := url.Values{"client_id": {rp}, "request_uri": {result.RequestURI}}
		resultPage := send("GET", "/authorize?"+query.Encode(), "", "")
		require.Equal(t, 302, resultPage.Code, resultPage.Body.String())
		require.Contains(t, resultPage.Header().Get("Location"), "error=login_required")
		_, err := pool.Exec(ctx, "UPDATE oidc_clients SET metadata=jsonb_set(metadata, '{federation_expires_at}', '0') WHERE client_id=$1", rp)
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "UPDATE oidc_clients SET is_active=false WHERE client_id=$1", rp)
		require.NoError(t, err)
		denied := send("POST", "/par", "application/x-www-form-urlencoded", form.Encode())
		require.NotEqual(t, 201, denied.Code)
	})
}
