package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestNationalBrokerMountedCallback(t *testing.T) {
	dsn, addr := os.Getenv("FID05_NATIVE_DSN"), os.Getenv("FID05_NATIVE_REDIS")
	if dsn == "" || addr == "" {
		t.Skip("isolated schema 208 PostgreSQL and Redis required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "clavex_fid05_owned", db.ConnConfig.Database)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.True(t, strings.HasPrefix(addr, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	poolB, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer poolB.Close()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	rdbB := redis.NewClient(&redis.Options{Addr: addr})
	defer rdbB.Close()
	first, second := session.NewStore(rdb), session.NewStore(rdbB)
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://sp.example.test"
	cfg.Auth.EncryptionKey = rand.Text() + rand.Text()
	services := func(db *pgxpool.Pool, store *session.Store) *OIDCHandler {
		return &OIDCHandler{cfg: cfg, pool: db, store: store, users: repository.NewUserRepository(db), clients: repository.NewClientRepository(db),
			orgs: repository.NewOrgRepository(db)}
	}
	a, b := services(pool, first), services(poolB, second)
	org, err := a.orgs.Create(ctx, "Owned broker", "fid05-broker-"+uuid.NewString(), nil)
	require.NoError(t, err)
	user, err := a.users.Create(ctx, org.ID, "fixture@example.test", nil, nil)
	require.NoError(t, err)
	rp, _, err := a.clients.Create(ctx, org.ID, "", "broker fixture", []string{"https://rp.example.test/cb"}, nil, []string{"authorization_code"},
		[]string{"code"}, nil, true)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	previous := upstreamHTTPClient
	t.Cleanup(func() { SetUpstreamHTTPClient(previous) })

	for _, scheme := range []string{"cie", "bundid"} {
		t.Run(scheme, func(t *testing.T) {
			const subject = "fixture-subject"
			fixtureIssuer := "https://upstream.example.test/" + scheme
			started := time.Now().Truncate(time.Second)
			fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/token":
					if err := r.ParseForm(); err != nil || len(r.Form.Get("code_verifier")) < 43 {
						w.WriteHeader(400)
						return
					}
					signed, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": fixtureIssuer, "sub": subject,
						"aud": "upstream-rp", "nonce": r.Form.Get("code"), "exp": started.Add(2 * time.Minute).Unix(),
						"iat": started.Unix(), "auth_time": started.Unix(), "acr": "verified"}).SignedString(key)
					if err != nil {
						t.Error("sign fixture")
						w.WriteHeader(500)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"id_token": signed, "access_token": "fixture", "token_type": "Bearer"})
				case "/userinfo":
					_ = json.NewEncoder(w).Encode(map[string]string{"sub": subject, "email": user.Email})
				default:
					w.WriteHeader(404)
				}
			}))
			defer fixture.Close()
			SetUpstreamHTTPClient(fixture.Client())
			endpoint := fixture.URL + "/userinfo"
			p, err := repository.NewIDPRepository(pool).Create(ctx, &models.IdentityProvider{OrgID: org.ID, Name: scheme, ProviderType: scheme,
				ClientID: "upstream-rp", AuthorizationURL: fixture.URL + "/authorize", TokenURL: fixture.URL + "/token", UserinfoURL: &endpoint,
				Scopes: "openid", IsActive: true}, "fixture-client-secret")
			require.NoError(t, err)
			policy := repository.NationalBrokerPolicy{Policy: repository.FederationBindingOnly, Issuer: fixtureIssuer, Algorithm: "ES256", RequiredACR: "verified",
				PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
			require.NoError(t, a.federationDB().ConfigureBrokerProvider(ctx, org.ID, p.ID, user.ID, scheme, 0, policy,
				federationMAC(a.federationDigestKey(), []byte("clavex/federated-subject/key-check/v1"))))
			login := &session.LoginSession{ID: uuid.NewString(), OrgID: org.ID.String(), OrgSlug: org.Slug, ClientID: rp.ClientID, RedirectURI: rp.RedirectURIs[0],
				ResponseType: "code", Scope: "openid", AcrValues: "verified"}
			require.NoError(t, first.SaveLoginSession(ctx, login, time.Minute))
			startServer, callbackServer := echo.New(), echo.New()
			root := "/:org_slug/" + scheme + "/:idp_id"
			if scheme == "cie" {
				start, callback := NewCIEHandler(pool, first, cfg.Auth.IssuerBase), NewCIEHandler(poolB, second, cfg.Auth.IssuerBase)
				start.WithFederatedIdentity(a)
				callback.WithFederatedIdentity(b)
				startServer.GET(root, start.StartSSO)
				callbackServer.GET(root+"/callback", callback.CallbackSSO)
			} else {
				start, callback := NewBundIDHandler(pool, first), NewBundIDHandler(poolB, second)
				start.WithFederatedIdentity(a)
				callback.WithFederatedIdentity(b)
				startServer.GET(root, start.StartSSO)
				callbackServer.GET(root+"/callback", callback.CallbackSSO)
			}
			roundTrip := func(requireBinding bool) {
				path := cfg.Auth.IssuerBase + "/" + org.Slug + "/" + scheme + "/" + p.ID.String()
				req := httptest.NewRequest("GET", path+"?login_session_id="+login.ID, nil)
				resp := httptest.NewRecorder()
				startServer.ServeHTTP(resp, req)
				require.Equal(t, http.StatusSeeOther, resp.Code)
				loc, err := url.Parse(resp.Header().Get("Location"))
				require.NoError(t, err)
				require.Equal(t, "S256", loc.Query().Get("code_challenge_method"))
				require.Equal(t, path+"/callback", loc.Query().Get("redirect_uri"))
				q := url.Values{"state": {loc.Query().Get("state")}, "code": {loc.Query().Get("nonce")}, "iss": {fixtureIssuer}}
				cb := httptest.NewRequest("GET", path+"/callback?"+q.Encode(), nil)
				for _, cookie := range resp.Result().Cookies() {
					cb.AddCookie(cookie)
				}
				back := httptest.NewRecorder()
				callbackServer.ServeHTTP(back, cb)
				if requireBinding {
					require.Equal(t, http.StatusSeeOther, back.Code)
					saved, err := second.GetLoginSession(ctx, login.ID)
					require.NoError(t, err)
					require.Equal(t, user.ID.String(), saved.UserID)
					require.NotNil(t, saved.NationalSAMLAuthority.Broker)
				} else {
					require.Equal(t, http.StatusForbidden, back.Code)
				}
				replay := httptest.NewRecorder()
				callbackServer.ServeHTTP(replay, cb)
				require.Equal(t, http.StatusBadRequest, replay.Code)
			}
			roundTrip(false)
			active, _, err := a.federationDB().BrokerProvider(ctx, org.ID, p.ID, scheme)
			require.NoError(t, err)
			identity := repository.VerifiedFederatedIdentity{Issuer: fixtureIssuer, Protocol: "oidc", Format: "sub", Scope: p.ClientID,
				BrokerTrust: &models.BrokerCodeAuthority{RegistrationID: p.ID, SettingsAt: p.UpdatedAt, Issuer: fixtureIssuer, Scheme: scheme, Audience: p.ClientID}}
			require.NoError(t, identity.DigestSubject(a.federationDigestKey(), org.ID, active.ID, subject))
			enroll, err := a.federationDB().NewEnrollment(ctx, active, user.ID, user.ID, nil)
			require.NoError(t, err)
			_, err = b.federationDB().StartEnrollment(ctx, active, "fixture-request", enroll.Challenge, nil)
			require.NoError(t, err)
			_, err = b.federationDB().CompleteEnrollment(ctx, active, enroll.ID, "fixture-request", identity)
			require.NoError(t, err)
			require.NoError(t, a.federationDB().DecideEnrollment(ctx, active, enroll.ID, user.ID, nil, true, false))
			roundTrip(true)
		})
	}
}
