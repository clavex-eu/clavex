package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestUpstreamFederationMounted(t *testing.T) {
	dsn, addr := os.Getenv("FED03_TEST_DSN"), os.Getenv("FED03_TEST_REDIS")
	if dsn == "" || addr == "" {
		t.Skip("isolated schema 213 PostgreSQL and Redis required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "clavex_fed03_owned", db.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.True(t, strings.HasPrefix(addr, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	cache := redis.NewClient(&redis.Options{Addr: addr})
	defer cache.Close()
	store := session.NewStore(cache)
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://local.example.test"
	cfg.Auth.EncryptionKey = rand.Text() + rand.Text()
	kek := sha256.Sum256([]byte(rand.Text()))
	cfg.Auth.KeyEncryptionKey = base64.RawURLEncoding.EncodeToString(kek[:])
	h := &OIDCHandler{cfg: cfg, pool: pool, store: store, orgs: repository.NewOrgRepository(pool),
		users: repository.NewUserRepository(pool), clients: repository.NewClientRepository(pool)}
	enc, err := federation.CredentialEncryptor(cfg.Auth.KeyEncryptionKey)
	require.NoError(t, err)
	org, err := h.orgs.Create(ctx, "FED-03 fixture", "fed-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	admin, err := h.users.Create(ctx, org.ID, "administrator@example.test", nil, nil)
	require.NoError(t, err)
	local, _, err := h.clients.Create(ctx, org.ID, "", "Local application", []string{"https://app.example.test/cb"}, nil, []string{"authorization_code"}, []string{"code"}, nil, true)
	require.NoError(t, err)
	credential, err := federation.GenerateCredential(enc, &org.ID, repository.OpenIDFederationSigning)
	require.NoError(t, err)
	require.NoError(t, repository.NewSigningKeyRepository(pool).InsertFederationCredential(ctx, credential))
	private, _, err := federation.OpenCredential(enc, credential)
	require.NoError(t, err)

	newKey := func() *rsa.PrivateKey { k, e := rsa.GenerateKey(rand.Reader, 2048); require.NoError(t, e); return k }
	rootKey, opKey, protocolKey, nextKey := newKey(), newKey(), newKey(), newKey()
	keys := func(k *rsa.PublicKey, id string) map[string]any {
		key, e := jwk.FromRaw(k)
		require.NoError(t, e)
		require.NoError(t, key.Set(jwk.KeyIDKey, id))
		return map[string]any{"keys": []jwk.Key{key}}
	}
	signed := func(k *rsa.PrivateKey, kid, typ string, values jwt.MapClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodPS256, values)
		token.Header["kid"], token.Header["typ"] = kid, typ
		raw, e := token.SignedString(k)
		require.NoError(t, e)
		return raw
	}
	stmt := func(k *rsa.PrivateKey, kid, iss, sub string, keyset map[string]any, extra jwt.MapClaims) string {
		now := time.Now().Unix()
		claims := jwt.MapClaims{"iss": iss, "sub": sub, "iat": now, "exp": now + 600, "jwks": keyset}
		for name, value := range extra {
			claims[name] = value
		}
		return signed(k, kid, "entity-statement+jwt", claims)
	}
	var rotated atomic.Bool
	var explicitCalls atomic.Int32
	var wrongAudience atomic.Bool
	for _, mode := range []string{"automatic", "explicit"} {
		t.Run(mode, func(t *testing.T) {
			mux := http.NewServeMux()
			peer := httptest.NewTLSServer(mux)
			defer peer.Close()
			federation.SetDefaultHTTPClient(peer.Client())
			defer federation.SetDefaultHTTPClient(nil)
			issuer, anchor := peer.URL+"/op", peer.URL+"/anchor"
			cfg.Federation = config.FederationConfig{Enabled: true, TrustAnchors: []string{anchor}, AuthorityHints: []string{anchor}}
			reg, err := repository.NewIDPRepository(pool).Create(ctx, &models.IdentityProvider{OrgID: org.ID, Name: mode, ProviderType: "oidc",
				ClientID: "fixture-" + mode, AuthorizationURL: "https://unused.example.test/auth", TokenURL: "https://unused.example.test/token",
				Scopes: "openid profile email", IsActive: true, EmailClaim: "email", RoleClaimMappings: map[string]string{}}, "unused")
			require.NoError(t, err)
			policy := repository.NationalBrokerPolicy{Policy: repository.FederationJIT, Issuer: issuer, Federation: &repository.UpstreamFederationPolicy{
				Mode: mode, Anchor: anchor, SigningCredentialID: credential.ID}}
			require.NoError(t, h.federationDB().ConfigureBrokerProvider(ctx, org.ID, reg.ID, admin.ID, "oidc", 0, policy,
				federationMAC(h.federationDigestKey(), []byte("clavex/federated-subject/key-check/v1"))))
			path := cfg.Auth.IssuerBase + "/" + org.Slug + "/idp/" + reg.ID.String()
			entity := path + "/federation"
			kid := "federation:" + credential.ID.String()
			clientID := entity
			if mode == "explicit" {
				clientID = "assigned-rp"
			}
			rootJWK, opJWK, rpJWK := keys(&rootKey.PublicKey, "root"), keys(&opKey.PublicKey, "op"), keys(&private.PublicKey, kid)
			mux.HandleFunc("/anchor/.well-known/openid-federation", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(stmt(rootKey, "root", anchor, anchor, rootJWK, jwt.MapClaims{"metadata": map[string]any{
					"federation_entity": map[string]any{"federation_fetch_endpoint": peer.URL + "/fetch"}}})))
			})
			mux.HandleFunc("/op/.well-known/openid-federation", func(w http.ResponseWriter, r *http.Request) {
				metadata := map[string]any{
					"issuer": issuer, "authorization_endpoint": peer.URL + "/auth", "token_endpoint": peer.URL + "/token",
					"userinfo_endpoint": peer.URL + "/userinfo", "jwks_uri": peer.URL + "/jwks",
					"federation_registration_endpoint":    peer.URL + "/register",
					"client_registration_types_supported": []string{mode}, "response_types_supported": []string{"code"},
					"token_endpoint_auth_methods_supported": []string{"private_key_jwt"}, "id_token_signing_alg_values_supported": []string{"PS256"},
					"scopes_supported": []string{"openid", "profile", "email"},
				}
				if mode == "automatic" {
					delete(metadata, "jwks_uri")
					metadata["signed_jwks_uri"] = peer.URL + "/signed-keys"
					metadata["pushed_authorization_request_endpoint"] = peer.URL + "/par"
					metadata["require_pushed_authorization_requests"] = true
				}
				_, _ = w.Write([]byte(stmt(opKey, "op", issuer, issuer, opJWK, jwt.MapClaims{
					"authority_hints": []string{anchor}, "metadata": map[string]any{"openid_provider": metadata}})))
			})
			mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
				switch sub := r.URL.Query().Get("sub"); sub {
				case entity:
					_, _ = w.Write([]byte(stmt(rootKey, "root", anchor, sub, rpJWK, nil)))
				case issuer:
					_, _ = w.Write([]byte(stmt(rootKey, "root", anchor, sub, opJWK, jwt.MapClaims{"metadata_policy": map[string]any{
						"openid_provider": map[string]any{"scopes_supported": map[string]any{"subset_of": []string{"openid", "email"}}}}})))
				default:
					w.WriteHeader(404)
				}
			})
			mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
				var registration strings.Builder
				_, _ = io.Copy(&registration, r.Body)
				raw, e := jwt.Parse(registration.String(), func(*jwt.Token) (any, error) { return &private.PublicKey, nil }, jwt.WithAudience(issuer))
				if e != nil || raw.Header["peer_trust_chain"] == nil || raw.Header["trust_chain"] == nil {
					w.WriteHeader(400)
					return
				}
				explicitCalls.Add(1)
				now := time.Now().Unix()
				audience := entity
				if wrongAudience.Load() {
					audience = issuer
				}
				w.Header().Set("Content-Type", "application/explicit-registration-response+jwt")
				response := jwt.NewWithClaims(jwt.SigningMethodPS256, jwt.MapClaims{
					"iss": issuer, "sub": entity, "aud": audience, "jwks": raw.Claims.(jwt.MapClaims)["jwks"], "exp": now + 150, "iat": now, "trust_anchor": anchor, "authority_hints": []string{anchor},
					"metadata": map[string]any{"openid_relying_party": map[string]any{"client_id": clientID, "redirect_uris": []string{path + "/callback"},
						"scope": "openid email", "jwks": rpJWK, "grant_types": []string{"authorization_code"}, "response_types": []string{"code"},
						"token_endpoint_auth_method": "private_key_jwt"}}})
				response.Header["kid"], response.Header["typ"] = "op", "explicit-registration-response+jwt"
				response.Header["trust_chain"], response.Header["peer_trust_chain"] = raw.Header["peer_trust_chain"], raw.Header["trust_chain"]
				reply, e := response.SignedString(opKey)
				if e != nil {
					t.Error(e)
					w.WriteHeader(500)
					return
				}
				_, _ = w.Write([]byte(reply))
			})
			mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/jwk-set+json")
				k, id := protocolKey, "id"
				if rotated.Load() {
					k, id = nextKey, "next"
				}
				_ = json.NewEncoder(w).Encode(keys(&k.PublicKey, id))
			})
			mux.HandleFunc("/signed-keys", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/jwk-set+jwt")
				k, id := protocolKey, "id"
				if rotated.Load() {
					k, id = nextKey, "next"
				}
				now := time.Now().Unix()
				_, _ = w.Write([]byte(signed(opKey, "op", "jwk-set+jwt", jwt.MapClaims{
					"iss": issuer, "sub": issuer, "iat": now, "exp": now + 60, "keys": keys(&k.PublicKey, id)["keys"],
				})))
			})
			var pushed sync.Map
			mux.HandleFunc("/par", func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				verify := func(*jwt.Token) (any, error) { return &private.PublicKey, nil }
				assertion, assertionErr := jwt.Parse(r.Form.Get("client_assertion"), verify, jwt.WithAudience(peer.URL+"/par"), jwt.WithIssuer(clientID), jwt.WithSubject(clientID))
				request, requestErr := jwt.Parse(r.Form.Get("request"), verify, jwt.WithAudience(issuer))
				if assertionErr != nil || !assertion.Valid || requestErr != nil || !request.Valid ||
					request.Header["trust_chain"] == nil || request.Header["peer_trust_chain"] == nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				uri := "urn:ietf:params:oauth:request_uri:" + rand.Text()
				pushed.Store(uri, r.Form.Get("request"))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(map[string]any{"request_uri": uri, "expires_in": 90})
			})
			type authState struct{ nonce, challenge string }
			var authorized sync.Map
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				_ = r.ParseForm()
				assertion, e := jwt.Parse(r.Form.Get("client_assertion"), func(*jwt.Token) (any, error) { return &private.PublicKey, nil },
					jwt.WithAudience(peer.URL+"/token"), jwt.WithIssuer(clientID), jwt.WithSubject(clientID))
				value, _ := authorized.LoadAndDelete(r.Form.Get("code"))
				a, _ := value.(authState)
				digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
				if e != nil || !assertion.Valid || r.Form.Get("client_id") != clientID || a.nonce == "" ||
					base64.RawURLEncoding.EncodeToString(digest[:]) != a.challenge {
					w.WriteHeader(400)
					return
				}
				k, id := protocolKey, "id"
				if rotated.Load() {
					k, id = nextKey, "next"
				}
				now := time.Now().Unix()
				_ = json.NewEncoder(w).Encode(map[string]string{"token_type": "Bearer", "access_token": "fixture",
					"id_token": signed(k, id, "JWT", jwt.MapClaims{"iss": issuer, "aud": clientID, "sub": "stable-fixture",
						"iat": now, "exp": now + 120, "nonce": a.nonce})})
			})
			mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture" {
					w.WriteHeader(401)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"sub": "stable-fixture", "email": mode + "@example.test"})
			})
			handler := NewIDPHandler(pool, store)
			handler.WithFederatedIdentity(h)
			server := echo.New()
			server.GET("/:org_slug/idp/:id", handler.StartSSO)
			server.GET("/:org_slug/idp/:id/callback", handler.CallbackSSO)
			server.GET("/:org_slug/idp/:id/federation/.well-known/openid-federation", h.UpstreamRPEntityConfiguration)
			metadata := httptest.NewRecorder()
			server.ServeHTTP(metadata, httptest.NewRequest(http.MethodGet, entity+"/.well-known/openid-federation", nil))
			require.Equal(t, 200, metadata.Code, metadata.Body.String())
			start := func() (string, *http.Request) {
				login := &session.LoginSession{ID: uuid.NewString(), OrgID: org.ID.String(), OrgSlug: org.Slug, ClientID: local.ClientID,
					RedirectURI: local.RedirectURIs[0], ResponseType: "code", Scope: "openid"}
				require.NoError(t, store.SaveLoginSession(ctx, login, time.Minute))
				otherTenant := httptest.NewRecorder()
				wrongPath := strings.Replace(path, "/"+org.Slug+"/idp/", "/other-tenant/idp/", 1)
				server.ServeHTTP(otherTenant, httptest.NewRequest(http.MethodGet, wrongPath+"?login_session_id="+login.ID, nil))
				require.Equal(t, http.StatusForbidden, otherTenant.Code)

				resp := httptest.NewRecorder()
				server.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, path+"?login_session_id="+login.ID, nil))
				require.Equal(t, 303, resp.Code, resp.Body.String())
				loc, e := url.Parse(resp.Header().Get("Location"))
				require.NoError(t, e)
				require.Equal(t, peer.URL+"/auth", loc.Scheme+"://"+loc.Host+loc.Path)
				compact := loc.Query().Get("request")
				if mode == "automatic" {
					got, exists := pushed.LoadAndDelete(loc.Query().Get("request_uri"))
					require.True(t, exists)
					require.Empty(t, compact)
					compact = got.(string)
				}
				request, e := jwt.Parse(compact, func(*jwt.Token) (any, error) { return &private.PublicKey, nil }, jwt.WithAudience(issuer))
				require.NoError(t, e)
				claims := request.Claims.(jwt.MapClaims)
				require.Equal(t, "openid email", claims["scope"])
				require.Equal(t, "S256", claims["code_challenge_method"])
				require.Equal(t, clientID, claims["client_id"])
				code := rand.Text()
				authorized.Store(code, authState{claims["nonce"].(string), claims["code_challenge"].(string)})
				q := url.Values{"code": {code}, "state": {claims["state"].(string)}, "iss": {issuer}}
				req := httptest.NewRequest(http.MethodGet, path+"/callback?"+q.Encode(), nil)
				for _, c := range resp.Result().Cookies() {
					req.AddCookie(c)
				}
				return login.ID, req
			}
			redeem := func(loginID string, req *http.Request) *session.LoginSession {
				back := httptest.NewRecorder()
				server.ServeHTTP(back, req)
				require.Equal(t, 303, back.Code, back.Body.String())
				saved, e := store.GetLoginSession(ctx, loginID)
				require.NoError(t, e)
				require.NotEmpty(t, saved.UserID)
				require.NotNil(t, saved.NationalSAMLAuthority.Broker.Federation)
				return saved
			}
			id, req := start()
			first := redeem(id, req)
			rotated.Store(true)
			id, req = start()
			second := redeem(id, req)
			require.Equal(t, first.UserID, second.UserID)
			rotated.Store(false)
			if mode == "explicit" {
				require.EqualValues(t, 1, explicitCalls.Load())
			}
			codes := repository.NewAuthCodeRepository(pool)
			proof := *second.NationalSAMLAuthority
			params := repository.CreateAuthCodeParams{OrgID: org.ID, ClientID: local.ClientID, UserID: uuid.MustParse(second.UserID), Scope: "openid",
				RedirectURI: local.RedirectURIs[0], CodeHash: rand.Text(), ExpiresAt: time.Now().Add(time.Minute)}
			require.NoError(t, codes.Create(repository.WithFederatedCode(ctx, proof), params))
			code, e := codes.Consume(ctx, params.CodeHash)
			require.NoError(t, e)
			require.NoError(t, codes.FinalizeFederatedCode(ctx, code, "fixture-token", uuid.Nil, func(_ context.Context) error { return nil }))
			if mode == "explicit" {
				_, e = pool.Exec(ctx, "UPDATE identity.openid_federation_upstream_registrations SET expires_at=clock_timestamp() WHERE provider_id=$1", proof.ProviderID)
				require.NoError(t, e)
				params.CodeHash = rand.Text()
				require.Error(t, codes.Create(repository.WithFederatedCode(ctx, proof), params))

				wrongAudience.Store(true)
				login := &session.LoginSession{ID: uuid.NewString(), OrgID: org.ID.String(), OrgSlug: org.Slug, ClientID: local.ClientID,
					RedirectURI: local.RedirectURIs[0], ResponseType: "code", Scope: "openid"}
				require.NoError(t, store.SaveLoginSession(ctx, login, time.Minute))
				rejected := httptest.NewRecorder()
				server.ServeHTTP(rejected, httptest.NewRequest(http.MethodGet, path+"?login_session_id="+login.ID, nil))
				require.Equal(t, http.StatusServiceUnavailable, rejected.Code)
				require.EqualValues(t, 2, explicitCalls.Load())
				_, e = pool.Exec(ctx, "UPDATE identity.openid_federation_upstream_registrations SET expires_at=$2,attempt_id=NULL,attempt_until=NULL WHERE provider_id=$1", proof.ProviderID, proof.Broker.Federation.ExpiresAt)
				require.NoError(t, e)

				params.CodeHash = rand.Text()
				require.NoError(t, codes.Create(repository.WithFederatedCode(ctx, proof), params))
				pending, e := codes.Consume(ctx, params.CodeHash)
				require.NoError(t, e)
				raw, e := json.Marshal(federation.AuthoritySettings{Enabled: true, AuthorityHints: []string{anchor}, Anchors: []federation.AnchorConfig{
					{EntityID: anchor, Mode: "https_bootstrap", Disabled: true},
				}})
				require.NoError(t, e)
				// Hold the revocation write open while another connection
				// tries to finalise issuance. The share lock must observe the
				// committed revision before allowing the persistence callback.
				revocation, e := pool.Begin(ctx)
				require.NoError(t, e)
				defer revocation.Rollback(ctx)
				_, e = revocation.Exec(ctx, "UPDATE identity.openid_federation_platform SET revision=revision+1,configuration=$1", raw)
				require.NoError(t, e)
				completed := make(chan error, 1)
				var committed atomic.Bool
				go func() {
					completed <- codes.FinalizeFederatedCode(ctx, pending, "must-not-issue", uuid.Nil, func(_ context.Context) error {
						committed.Store(true)
						return nil
					})
				}()
				require.Eventually(t, func() bool {
					var waiting bool
					e := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
                        AND wait_event_type='Lock' AND query LIKE '%openid_federation_platform%' AND pid<>pg_backend_pid())`).Scan(&waiting)
					return e == nil && waiting
				}, 2*time.Second, 10*time.Millisecond)
				require.NoError(t, revocation.Commit(ctx))
				require.Error(t, <-completed)
				require.False(t, committed.Load())
			}

		})
	}
}
