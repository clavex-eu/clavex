package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

// m2mHTTP exercises the real Echo token route, including error serialisation.
func m2mHTTP(h *OIDCHandler, slug string, form url.Values, id, secret string, tlsState *tls.ConnectionState) *httptest.ResponseRecorder {
	e := echo.New()
	e.POST("/:org_slug/token", h.Token)
	req := httptest.NewRequest(http.MethodPost, "https://attacker.invalid/"+slug+"/token", strings.NewReader(form.Encode()))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	req.Header.Set("X-Forwarded-Host", "attacker.invalid")
	req.Header.Set("X-Forwarded-Proto", "http")
	if id != "" {
		req.SetBasicAuth(id, secret)
	}
	req.TLS = tlsState
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func assertM2MRejected(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.GreaterOrEqual(t, rec.Code, 400)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	for _, field := range []string{"access_token", "id_token", "refresh_token", "token"} {
		require.NotContains(t, body, field, "a rejected request must not issue tokens")
	}
}

func assertM2MToken(t *testing.T, h *OIDCHandler, org *models.Organization, sub string, ttl int, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, "token request failed")
	var tokens oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tokens))
	require.NotEmpty(t, tokens.AccessToken)
	require.Empty(t, tokens.RefreshToken)
	require.Empty(t, tokens.IDToken)
	require.Equal(t, "Bearer", tokens.TokenType)
	require.Equal(t, ttl, tokens.ExpiresIn)
	issuer := "https://issuer.example/" + org.Slug
	tc, err := h.verificationTC(context.Background(), issuer, org.Slug)
	require.NoError(t, err)
	claims, _, _, err := tc.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	require.Equal(t, issuer, claims.Issuer(), "proxy headers must not override configured issuer")
	require.Equal(t, sub, claims.Subject())
	require.Equal(t, []string{sub}, claims.Audience())
	require.InDelta(t, ttl, claims.Expiration().Sub(claims.IssuedAt()).Seconds(), 1)
	wrong := *tc
	wrong.Issuer = issuer + "-other"
	_, _, _, err = wrong.VerifyAccessToken(tokens.AccessToken)
	require.Error(t, err, "the same key must not bypass issuer validation")
}

func TestM2MClientTenantAndGrantIsolation(t *testing.T) {
	f := vciFixture(t)
	h, _, _ := confidentialWallet(t, f)
	ctx := context.Background()
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{53}, h.tc.Keys)
	_, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	h.WithOrgSigners(cache)
	repo := repository.NewClientRepository(f.pool)
	other, err := h.orgs.Create(ctx, "M2M other", "m2m-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, other.ID)
		require.NoError(t, err)
	})
	type testCase struct {
		name             string
		public, disabled bool
		grant            string
		slug, secret     string
		conflict         bool
		ok               bool
	}
	cases := []testCase{
		{name: "own tenant", grant: "client_credentials", ok: true},
		{name: "foreign tenant", grant: "client_credentials", slug: other.Slug},
		{name: "unknown tenant", grant: "client_credentials", slug: "unknown-" + uuid.NewString()},
		{name: "public client", public: true, grant: "client_credentials"},
		{name: "grant not registered", grant: "authorization_code"},
		{name: "disabled client", disabled: true, grant: "client_credentials"},
		{name: "wrong secret", grant: "client_credentials", secret: "incorrect"},
		{name: "conflicting client id", grant: "client_credentials", conflict: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cl, secret, err := repo.Create(ctx, f.org.ID, "m2m-"+uuid.NewString(), "M2M", []string{}, nil, []string{test.grant}, nil, nil, test.public)
			require.NoError(t, err)
			if test.disabled {
				_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET is_active=false WHERE client_id=$1`, cl.ClientID)
				require.NoError(t, err)
			}
			_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET access_token_ttl=123 WHERE client_id=$1`, cl.ClientID)
			require.NoError(t, err)
			slug := test.slug
			if slug == "" {
				slug = f.org.Slug
			}
			if test.secret != "" {
				secret = test.secret
			}
			form := url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}
			id := cl.ClientID
			if test.public {
				form.Set("client_id", id)
				id = ""
			}
			if test.conflict {
				form.Set("client_id", "another-client")
			}
			rec := m2mHTTP(h, slug, form, id, secret, nil)
			if test.ok {
				assertM2MToken(t, h, f.org, cl.ClientID, 123, rec)
			} else {
				assertM2MRejected(t, rec)
			}
		})
	}
}

func TestM2MServiceAccountIsolationAndTTL(t *testing.T) {
	f := vciFixture(t)
	h, _, _ := confidentialWallet(t, f)
	ctx := context.Background()
	repo := repository.NewServiceAccountRepository(f.pool)
	h.WithServiceAccountRepository(repo)
	sa, secret, err := repo.Create(ctx, repository.CreateServiceAccountParams{OrgID: f.org.ID, Name: "A1 account", Scopes: []string{"read"}})
	require.NoError(t, err)
	other, err := h.orgs.Create(ctx, "M2M other", "m2m-sa-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, other.ID)
		require.NoError(t, err)
	})
	_, err = f.pool.Exec(ctx, `UPDATE organizations SET access_token_ttl=137 WHERE id=$1`, f.org.ID)
	require.NoError(t, err)
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"read forbidden"}}
	for _, slug := range []string{f.org.Slug, other.Slug} {
		rec := m2mHTTP(h, slug, form, sa.ClientID, secret, nil)
		if slug == f.org.Slug {
			assertM2MToken(t, h, f.org, "sa:"+sa.ID.String(), 137, rec)
			var ts oidc.TokenSet
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ts))
			require.Equal(t, "read", ts.Scope)
		} else {
			assertM2MRejected(t, rec)
		}
	}
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, form, sa.ClientID, "wrong", nil))
	// A scope miss must never be converted into a default api grant.
	denied := url.Values{"grant_type": {"client_credentials"}, "scope": {"other"}}
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, denied, sa.ClientID, secret, nil))
	legacy, oldSecret, err := repo.Create(ctx, repository.CreateServiceAccountParams{OrgID: f.org.ID, Name: "legacy empty"})
	require.NoError(t, err)
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, denied, legacy.ClientID, oldSecret, nil))
	denied.Del("scope")
	old := m2mHTTP(h, f.org.Slug, denied, legacy.ClientID, oldSecret, nil)
	assertM2MToken(t, h, f.org, "sa:"+legacy.ID.String(), 137, old)
	var result oidc.TokenSet
	require.NoError(t, json.Unmarshal(old.Body.Bytes(), &result))
	require.Equal(t, "api", result.Scope)
	form.Set("client_id", "conflicting")
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, form, sa.ClientID, secret, nil))
	form.Del("client_id")
	// Form transport remains supported, as does Basic-only service-account auth.
	form.Set("client_id", sa.ClientID)
	form.Set("client_secret", secret)
	assertM2MToken(t, h, f.org, "sa:"+sa.ID.String(), 137, m2mHTTP(h, f.org.Slug, form, "", "", nil))
	_, err = f.pool.Exec(ctx, `UPDATE service_accounts SET is_active=false WHERE id=$1`, sa.ID)
	require.NoError(t, err)
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, form, "", "", nil))
	_, err = f.pool.Exec(ctx, `UPDATE organizations SET is_active=false WHERE id=$1`, f.org.ID)
	require.NoError(t, err)
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, form, "", "", nil))
}

func TestM2MAsymmetricClientAuthentication(t *testing.T) {
	f := vciFixture(t)
	h, _, _ := confidentialWallet(t, f)
	ctx := context.Background()
	for _, method := range []string{"private_key_jwt", "tls_client_auth"} {
		t.Run(method, func(t *testing.T) {
			cl, _, err := h.clients.Create(ctx, f.org.ID, "m2m-asym-"+uuid.NewString(), "M2M", []string{}, nil, []string{"client_credentials"}, nil, nil, true)
			require.NoError(t, err)
			form := url.Values{"grant_type": {"client_credentials"}, "client_id": {cl.ClientID}}
			var connection *tls.ConnectionState
			if method == "private_key_jwt" {
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				require.NoError(t, err)
				public, err := jwk.FromRaw(&key.PublicKey)
				require.NoError(t, err)
				keys := jwk.NewSet()
				require.NoError(t, keys.AddKey(public))
				raw, err := json.Marshal(keys)
				require.NoError(t, err)
				_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET token_endpoint_auth_method=$2,jwks=$3 WHERE client_id=$1`, cl.ClientID, method, raw)
				require.NoError(t, err)
				assertion, err := jwt.NewBuilder().Issuer(cl.ClientID).Subject(cl.ClientID).Audience([]string{"https://issuer.example/" + f.org.Slug + "/token"}).JwtID(uuid.NewString()).IssuedAt(time.Now()).Expiration(time.Now().Add(time.Minute)).Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(assertion, jwt.WithKey(jwa.RS256, key))
				require.NoError(t, err)
				form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
				form.Set("client_assertion", string(signed))
			} else {
				cert := &x509.Certificate{Subject: pkix.Name{CommonName: "A1 M2M"}}
				_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET token_endpoint_auth_method=$2,tls_client_auth_subject_dn=$3 WHERE client_id=$1`, cl.ClientID, method, cert.Subject.String())
				require.NoError(t, err)
				connection = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
				assertM2MRejected(t, m2mHTTP(h, f.org.Slug, form, "", "", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}))
			}
			// The proof is necessary; no shared secret is required for these clients.
			assertM2MToken(t, h, f.org, cl.ClientID, 300, m2mHTTP(h, f.org.Slug, form, "", "", connection))
			form.Del("client_assertion")
			form.Del("client_assertion_type")
			assertM2MRejected(t, m2mHTTP(h, f.org.Slug, form, "", "", nil))
		})
	}
}

func TestM2MRepositoryErrorsFailClosed(t *testing.T) {
	f := vciFixture(t)
	h, id, secret := confidentialWallet(t, f)
	closed, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, err)
	closed.Close()
	h.orgs = repository.NewOrgRepository(closed)
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, url.Values{"grant_type": {"client_credentials"}}, id, secret, nil))
	h.orgs = repository.NewOrgRepository(f.pool)
	h.clients = repository.NewClientRepository(closed)
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, url.Values{"grant_type": {"client_credentials"}}, id, secret, nil))
	h.WithServiceAccountRepository(repository.NewServiceAccountRepository(closed))
	assertM2MRejected(t, m2mHTTP(h, f.org.Slug, url.Values{"grant_type": {"client_credentials"}}, "sa_missing", "secret", nil))
}
