package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	independent "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

// Uses real HTTP routes, password login, persisted codes and S256 PKCE. No
// IssueAccessToken/IssueAuthorizationCode shortcuts are used for source tokens.
type crossOrgHTTP struct {
	exchangeFixture
	server   *httptest.Server
	http     *http.Client
	other    *models.Organization
	b        *models.OIDCClient
	password string
}

func newCrossOrgHTTP(t *testing.T) crossOrgHTTP {
	t.Helper()
	f := newExchangeFixture(t)
	ctx := context.Background()
	other, err := f.handler.orgs.Create(ctx, "A2c B", "a2c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(ctx, `DELETE FROM organizations WHERE id=$1`, other.ID)
		require.NoError(t, err)
	})
	b, _, err := f.handler.clients.Create(ctx, other.ID, "a2c-b-"+uuid.NewString(), "B", []string{"https://rp.example/callback"}, nil, []string{"authorization_code", tokenExchangeGrantType, "refresh_token"}, nil, nil, true)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET redirect_uris=ARRAY['https://rp.example/callback'],grant_types=ARRAY['authorization_code','refresh_token',$2],scopes=ARRAY['openid','read','write'],allowed_audiences=ARRAY[$3] WHERE client_id=$1`, f.client.ClientID, tokenExchangeGrantType, b.ClientID)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET scopes=ARRAY['openid','read','write'] WHERE client_id=$1`, b.ClientID)
	require.NoError(t, err)
	password := "a2c-test-password-unique"
	require.NoError(t, f.handler.users.SetPassword(ctx, f.user.ID, password))
	// Same email in B is a distinct account; a trust must not link it implicitly.
	bu, err := f.handler.users.Create(ctx, other.ID, f.user.Email, nil, nil)
	require.NoError(t, err)
	require.NoError(t, f.handler.users.SetPassword(ctx, bu.ID, "different-b-password"))
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{91}, f.handler.tc.Keys)
	_, err = cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	_, err = cache.GenerateForOrg(ctx, other.ID)
	require.NoError(t, err)
	f.handler.WithOrgSigners(cache)
	e := echo.New()
	e.GET("/:org_slug/authorize", f.handler.Authorize)
	e.POST("/:org_slug/authorize", f.handler.AuthorizeSubmit)
	e.POST("/:org_slug/token", f.handler.Token)
	e.GET("/:org_slug/jwks", f.handler.JWKS)
	e.GET("/:org_slug/userinfo", f.handler.UserInfo)
	e.GET("/:org_slug/authorize/resume", f.handler.AuthorizeResume)
	idp := NewIDPHandler(f.pool, f.handler.store)
	e.GET("/:org_slug/idp/:id", idp.StartSSO)
	e.GET("/:org_slug/idp/:id/callback", idp.CallbackSSO)
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	hc := srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return crossOrgHTTP{f, srv, hc, other, b, password}
}
func (f crossOrgHTTP) call(t *testing.T, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if form != nil {
		reader = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, f.server.URL+path, reader)
	require.NoError(t, err)
	if form != nil {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	res, err := f.http.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	rec.Code = res.StatusCode
	rec.Body.Write(body)
	for k, v := range res.Header {
		rec.Header()[k] = v
	}
	return rec
}
func (f crossOrgHTTP) authorize(t *testing.T, org *models.Organization, client string, prompt string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	sum := sha256.Sum256([]byte(strings.Repeat("v", 64)))
	q := url.Values{"client_id": {client}, "redirect_uri": {"https://rp.example/callback"}, "response_type": {"code"}, "scope": {"openid read write"}, "state": {"state-a2c"}, "nonce": {"nonce-a2c"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	return f.call(t, "GET", "/"+org.Slug+"/authorize?"+q.Encode(), nil, cookies...)
}
func (f crossOrgHTTP) login(t *testing.T) (oidc.TokenSet, []*http.Cookie) {
	t.Helper()
	rec := f.authorize(t, f.org, f.client.ClientID, "")
	require.Equal(t, 200, rec.Code)
	marker := `name="login_session_id" value="`
	_, tail, ok := strings.Cut(rec.Body.String(), marker)
	require.True(t, ok)
	sid, _, _ := strings.Cut(tail, `"`)
	rec = f.call(t, "POST", "/"+f.org.Slug+"/authorize", url.Values{"login_session_id": {sid}, "email": {f.user.Email}, "password": {f.password}})
	require.Equal(t, 302, rec.Code, rec.Body.String())
	cookies := rec.Result().Cookies()
	loc, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	require.NotEmpty(t, loc.Query().Get("code"))
	rec = f.call(t, "POST", "/"+f.org.Slug+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {f.client.ClientID}, "redirect_uri": {"https://rp.example/callback"}, "code": {loc.Query().Get("code")}, "code_verifier": {strings.Repeat("v", 64)}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotEmpty(t, out.AccessToken)
	return out, cookies
}
func (f crossOrgHTTP) verified(t *testing.T, raw string, org *models.Organization, aud string) independent.MapClaims {
	t.Helper()
	rec := f.call(t, "GET", "/"+org.Slug+"/jwks", nil)
	require.Equal(t, 200, rec.Code)
	keys, err := jwk.Parse(rec.Body.Bytes())
	require.NoError(t, err)
	parsed, err := independent.Parse(raw, func(tok *independent.Token) (any, error) {
		key, ok := keys.LookupKeyID(tok.Header["kid"].(string))
		require.True(t, ok)
		var pub rsa.PublicKey
		require.NoError(t, key.Raw(&pub))
		return &pub, nil
	}, independent.WithValidMethods([]string{"PS256"}), independent.WithIssuer("https://issuer.example/"+org.Slug), independent.WithAudience(aud))
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	return parsed.Claims.(independent.MapClaims)
}
func TestCrossOrgCompatibilityRealLoginAndBoundary(t *testing.T) {
	f := newCrossOrgHTTP(t)
	ctx := context.Background()
	tokens, cookies := f.login(t)
	claims := f.verified(t, tokens.AccessToken, f.org, f.client.ClientID)
	require.Equal(t, f.user.ID.String(), claims["sub"])
	// A2b same-client exchange is reachable through an ordinary code/PKCE login.
	form := f.form(tokens.AccessToken)
	out := exchangeOutput(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	f.verified(t, out.AccessToken, f.org, f.client.ClientID)
	// Same-org cross-client SSO is a fresh user authorization, not token delegation.
	sibling, _, err := f.handler.clients.Create(ctx, f.org.ID, "sibling-"+uuid.NewString(), "sibling", []string{"https://rp.example/callback"}, nil, []string{"authorization_code", tokenExchangeGrantType}, nil, nil, true)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET scopes=ARRAY['openid','read','write'] WHERE client_id=$1`, sibling.ClientID)
	require.NoError(t, err)
	silent := f.authorize(t, f.org, sibling.ClientID, "none", cookies...)
	require.Equal(t, 302, silent.Code)
	loc, err := url.Parse(silent.Header().Get("Location"))
	require.NoError(t, err)
	require.NotEmpty(t, loc.Query().Get("code"))
	siblingToken := f.call(t, "POST", "/"+f.org.Slug+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {sibling.ClientID}, "redirect_uri": {"https://rp.example/callback"}, "code": {loc.Query().Get("code")}, "code_verifier": {strings.Repeat("v", 64)}})
	require.Equal(t, 200, siblingToken.Code, siblingToken.Body.String())
	var siblingSet oidc.TokenSet
	require.NoError(t, json.Unmarshal(siblingToken.Body.Bytes(), &siblingSet))
	f.verified(t, siblingSet.AccessToken, f.org, sibling.ClientID)
	// A session cannot silently cross an org, even with the same email in B.
	silent = f.authorize(t, f.other, f.b.ClientID, "none", cookies...)
	require.Equal(t, 302, silent.Code)
	loc, err = url.Parse(silent.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "login_required", loc.Query().Get("error"))
	require.Empty(t, loc.Query().Get("code"))
	// B's client cannot register itself implicitly with the source authorization endpoint.
	invalid := f.authorize(t, f.org, f.b.ClientID, "")
	require.NotContains(t, invalid.Header().Get("Location"), "code=")
	require.NotEqual(t, 302, invalid.Code)
	// Missing and reverse-only trust cannot authorise A -> B.
	cross := f.form(tokens.AccessToken)
	cross.Set("client_id", f.b.ClientID)
	cross.Set("resource", "urn:clavex:org:"+f.org.Slug)
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", cross))
	_, err = f.handler.crossOrgTrusts.Create(ctx, f.other.ID, f.org.ID, []string{"read"}, []string{f.client.ClientID}, nil, false, "reverse only")
	require.NoError(t, err)
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", cross))
	// Source A -> target B trust exists, but does not grant A-client -> B-client delegation.
	trust, err := f.handler.crossOrgTrusts.Create(ctx, f.org.ID, f.other.ID, []string{"read"}, []string{f.b.ClientID}, nil, false, "A2c test")
	require.NoError(t, err)
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", cross))
	// Even an explicitly retargeted JWT carries azp=A, so B does not inherit exchange authority.
	form.Set("audience", f.b.ClientID)
	addressed := exchangeOutput(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	targeted := f.verified(t, addressed.AccessToken, f.org, f.b.ClientID)
	require.Equal(t, f.client.ClientID, targeted["azp"])
	cross.Set("subject_token", addressed.AccessToken)
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", cross))
	// Disabling the client/tenant or revoking trust cannot restore delegation.
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET is_active=false WHERE client_id=$1`, f.b.ClientID)
	require.NoError(t, err)
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", cross))
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET is_active=true WHERE client_id=$1`, f.b.ClientID)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE organizations SET is_active=false WHERE id=$1`, f.org.ID)
	require.NoError(t, err)
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", cross))
	_, err = f.pool.Exec(ctx, `UPDATE organizations SET is_active=true WHERE id=$1`, f.org.ID)
	require.NoError(t, err)
	require.NoError(t, f.handler.crossOrgTrusts.Revoke(ctx, trust.ID, f.org.ID))
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", cross))
	// Another same-org client is not automatically entitled to exchange A's token.
	form.Set("client_id", sibling.ClientID)
	form.Del("audience")
	assertM2MRejected(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	// The source can narrow to a resource; that does not make it a local account in B.
	require.Equal(t, f.user.ID.String(), targeted["sub"])
	require.Equal(t, f.org.ID.String(), targeted["org_id"])
}
func TestCrossOrgCompatibilityRealSourceRevocationAndFailures(t *testing.T) {
	f := newCrossOrgHTTP(t)
	tokens, _ := f.login(t)
	ctx := context.Background()
	form := f.form(tokens.AccessToken)
	for _, mutate := range []func(url.Values){func(v url.Values) { v.Set("scope", "admin") }, func(v url.Values) { v.Set("audience", "arbitrary") }, func(v url.Values) {
		v.Set("actor_token", tokens.AccessToken)
		v.Set("actor_token_type", oidc.ExchangeAccessTokenType)
	}} {
		v := f.form(tokens.AccessToken)
		mutate(v)
		assertM2MRejected(t, f.call(t, "POST", "/"+f.org.Slug+"/token", v))
	}
	store := f.handler.store
	f.handler.store = nil
	assertM2MRejected(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	f.handler.store = store
	closed, err := pgxpool.New(ctx, "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, err)
	closed.Close()
	users := f.handler.users
	f.handler.users = repository.NewUserRepository(closed)
	assertM2MRejected(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	f.handler.users = users
	// Reuse of a bearer source is allowed until expiry/revocation, not replay bypass.
	exchangeOutput(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	exchangeOutput(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	// Rotating the source and destination key preserves in-grace tokens.
	_, err = f.handler.orgSigners.RotateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	out := exchangeOutput(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
	f.verified(t, out.AccessToken, f.org, f.client.ClientID)
	tc, err := f.handler.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	_, jti, _, err := tc.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	require.NoError(t, f.handler.store.RevokeToken(ctx, jti, time.Minute))
	assertM2MRejected(t, f.call(t, "POST", "/"+f.org.Slug+"/token", form))
}

func TestCrossOrgCompatibilityConfidentialExchange(t *testing.T) {
	for _, method := range []string{"private_key_jwt", "tls_client_auth"} {
		t.Run(method, func(t *testing.T) {
			f := newCrossOrgHTTP(t)
			tokens, _ := f.login(t)
			form := f.form(tokens.AccessToken)
			ctx := context.Background()
			var connection *tls.ConnectionState
			if method == "private_key_jwt" {
				key, err := rsa.GenerateKey(rand.Reader, 2048)
				require.NoError(t, err)
				pub, err := jwk.FromRaw(&key.PublicKey)
				require.NoError(t, err)
				set := jwk.NewSet()
				require.NoError(t, set.AddKey(pub))
				raw, err := json.Marshal(set)
				require.NoError(t, err)
				_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET token_endpoint_auth_method=$2,jwks=$3 WHERE client_id=$1`, f.client.ClientID, method, raw)
				require.NoError(t, err)
				assertion, err := jwt.NewBuilder().Issuer(f.client.ClientID).Subject(f.client.ClientID).Audience([]string{"https://issuer.example/" + f.org.Slug + "/token"}).JwtID(uuid.NewString()).IssuedAt(time.Now()).Expiration(time.Now().Add(time.Minute)).Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(assertion, jwt.WithKey(jwa.RS256, key))
				require.NoError(t, err)
				form.Set("client_assertion", string(signed))
				form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			} else {
				cert := &x509.Certificate{Subject: pkix.Name{CommonName: "A2c verified TLS client"}}
				_, err := f.pool.Exec(ctx, `UPDATE oidc_clients SET token_endpoint_auth_method=$2,tls_client_auth_subject_dn=$3 WHERE client_id=$1`, f.client.ClientID, method, cert.Subject.String())
				require.NoError(t, err)
				connection = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
			}
			// TLS fixture supplies a verified listener state; not a real CA/handshake test.
			out := exchangeOutput(t, m2mHTTP(f.handler, f.org.Slug, form, "", "", connection))
			f.verified(t, out.AccessToken, f.org, f.client.ClientID)
			form.Del("client_assertion")
			form.Del("client_assertion_type")
			assertM2MRejected(t, m2mHTTP(f.handler, f.org.Slug, form, "", "", nil))
		})
	}
}

func TestCrossOrgCompatibilityTrustAdministration(t *testing.T) {
	f := newCrossOrgHTTP(t)
	h := NewCrossOrgTrustHandler(f.pool)
	e := echo.New()
	// Outer admin permission middleware is tested separately; this tests the
	// actual scoped handler payload contract, not an unauthenticated admin API.
	e.POST("/organizations/:org_id/cross-org-trusts", h.Create)
	for _, tc := range []struct {
		name    string
		payload map[string]any
		ok      bool
	}{
		{"SDK legacy field", map[string]any{"trusted_org_slug": f.other.Slug}, false},
		{"empty clients", map[string]any{"target_org_slug": f.other.Slug}, false},
		{"foreign client", map[string]any{"target_org_slug": f.other.Slug, "allowed_client_ids": []string{f.client.ClientID}}, false},
		{"unknown client", map[string]any{"target_org_slug": f.other.Slug, "allowed_client_ids": []string{"unknown"}}, false},
		{"zero TTL", map[string]any{"target_org_slug": f.other.Slug, "allowed_client_ids": []string{f.b.ClientID}, "max_token_ttl": 0}, false},
		{"valid target", map[string]any{"target_org_slug": f.other.Slug, "allowed_client_ids": []string{f.b.ClientID}, "allowed_scopes": []string{"read"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.payload)
			require.NoError(t, err)
			req := httptest.NewRequest("POST", "/organizations/"+f.org.ID.String()+"/cross-org-trusts", strings.NewReader(string(b)))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if tc.ok {
				require.Equal(t, 201, rec.Code)
				trust, err := f.handler.crossOrgTrusts.GetTrust(context.Background(), f.org.ID, f.other.ID)
				require.NoError(t, err)
				require.Equal(t, []string{f.b.ClientID}, trust.AllowedClientIDs)
			} else {
				require.GreaterOrEqual(t, rec.Code, 400)
				require.NotContains(t, rec.Body.String(), "access_token")
			}
		})
	}
	// A dependency error must not become successful trust configuration.
	closed, err := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, err)
	closed.Close()
	h.clients = repository.NewClientRepository(closed)
	req := httptest.NewRequest("POST", "/organizations/"+f.org.ID.String()+"/cross-org-trusts", strings.NewReader(`{"target_org_slug":"`+f.other.Slug+`","allowed_client_ids":["`+f.b.ClientID+`"]}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	require.Equal(t, 503, rec.Code)
}

// Generic configured OAuth/OIDC identity-provider SSO is distinct from RFC8693.
// This uses A's real authorize/token/userinfo endpoints as B's upstream.
func TestCrossOrgCompatibilityFederatedSSO(t *testing.T) {
	f := newCrossOrgHTTP(t)
	ctx := context.Background()
	old := upstreamHTTPClient
	SetUpstreamHTTPClient(f.http) // test-only loopback fixture; restore below.
	t.Cleanup(func() { SetUpstreamHTTPClient(old) })
	id := uuid.New()
	callback := f.server.URL + "/" + f.other.Slug + "/idp/" + id.String() + "/callback"
	upstream, secret, err := f.handler.clients.Create(ctx, f.org.ID, "upstream-"+uuid.NewString(), "B federation upstream", []string{callback}, nil, []string{"authorization_code"}, nil, nil, false)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET scopes=ARRAY['openid','email','profile'] WHERE client_id=$1`, upstream.ClientID)
	require.NoError(t, err)
	// Repository generates provider UUID; resolve it before registering the callback.
	ui := f.server.URL + "/" + f.org.Slug + "/userinfo"
	provider, err := repository.NewIDPRepository(f.pool).Create(ctx, &models.IdentityProvider{OrgID: f.other.ID, Name: "explicit A upstream", ProviderType: "oidc", ClientID: upstream.ClientID, AuthorizationURL: f.server.URL + "/" + f.org.Slug + "/authorize", TokenURL: f.server.URL + "/" + f.org.Slug + "/token", UserinfoURL: &ui, Scopes: "openid email profile", EmailClaim: "email", FirstNameClaim: "given_name", LastNameClaim: "family_name", IsActive: true, AllowJIT: false}, secret)
	require.NoError(t, err)
	callback = f.server.URL + "/" + f.other.Slug + "/idp/" + provider.ID.String() + "/callback"
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET redirect_uris=ARRAY[$2] WHERE client_id=$1`, upstream.ClientID, callback)
	require.NoError(t, err)
	start := f.authorize(t, f.other, f.b.ClientID, "")
	require.Equal(t, 200, start.Code)
	_, tail, ok := strings.Cut(start.Body.String(), `name="login_session_id" value="`)
	require.True(t, ok)
	sid, _, _ := strings.Cut(tail, `"`)
	start = f.call(t, "GET", "/"+f.other.Slug+"/idp/"+provider.ID.String()+"?login_session_id="+sid, nil)
	require.Equal(t, 302, start.Code)
	loc, err := url.Parse(start.Header().Get("Location"))
	require.NoError(t, err)
	login := f.call(t, "GET", loc.RequestURI(), nil)
	require.Equal(t, 200, login.Code)
	_, tail, ok = strings.Cut(login.Body.String(), `name="login_session_id" value="`)
	require.True(t, ok)
	aSID, _, _ := strings.Cut(tail, `"`)
	authenticated := f.call(t, "POST", "/"+f.org.Slug+"/authorize", url.Values{"login_session_id": {aSID}, "email": {f.user.Email}, "password": {f.password}})
	require.Equal(t, 302, authenticated.Code, authenticated.Body.String())
	loc, err = url.Parse(authenticated.Header().Get("Location"))
	require.NoError(t, err)
	resumed := f.call(t, "GET", loc.RequestURI(), nil)
	require.Equal(t, 302, resumed.Code, resumed.Body.String())
	resumed = f.call(t, "GET", resumed.Header().Get("Location"), nil)
	require.Equal(t, 302, resumed.Code, resumed.Body.String())
	loc, err = url.Parse(resumed.Header().Get("Location"))
	require.NoError(t, err)
	require.NotEmpty(t, loc.Query().Get("code"))
	token := f.call(t, "POST", "/"+f.other.Slug+"/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {f.b.ClientID}, "redirect_uri": {"https://rp.example/callback"}, "code": {loc.Query().Get("code")}, "code_verifier": {strings.Repeat("v", 64)}})
	require.Equal(t, 200, token.Code, token.Body.String())
	var result oidc.TokenSet
	require.NoError(t, json.Unmarshal(token.Body.Bytes(), &result))
	claims := f.verified(t, result.AccessToken, f.other, f.b.ClientID)
	local, err := f.handler.users.GetByEmail(ctx, f.other.ID, f.user.Email)
	require.NoError(t, err)
	require.Equal(t, local.ID.String(), claims["sub"])
	require.NotEqual(t, f.user.ID.String(), claims["sub"])
	require.Equal(t, f.other.ID.String(), claims["org_id"])
	// SSO explicitly trusts the configured upstream email account-linking policy.
	// No CrossOrgTrust was needed; no source UUID or roles were imported.
}

func TestCrossOrgCompatibilityNormalRefresh(t *testing.T) {
	f := newCrossOrgHTTP(t)
	tokens, _ := f.login(t)
	require.NotEmpty(t, tokens.RefreshToken)
	// A refresh belonging to A cannot refresh at B, even if the clients trust.
	foreign := url.Values{"grant_type": {"refresh_token"}, "client_id": {f.b.ClientID}, "refresh_token": {tokens.RefreshToken}}
	assertM2MRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", foreign))
	normal := url.Values{"grant_type": {"refresh_token"}, "client_id": {f.client.ClientID}, "refresh_token": {tokens.RefreshToken}}
	rec := f.call(t, "POST", "/"+f.org.Slug+"/token", normal)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotEmpty(t, out.RefreshToken)
	require.NotEqual(t, tokens.RefreshToken, out.RefreshToken)
	f.verified(t, out.AccessToken, f.org, f.client.ClientID)
}
func TestSEC12CredentialBinding(t *testing.T) {
	pool := roleTestPool(t)
	ctx := t.Context()
	orgs := repository.NewOrgRepository(pool)
	org, err := orgs.Create(ctx, "binding", uuid.NewString(), nil)
	require.NoError(t, err)
	id := org.ID
	old, next := "https://first.example.invalid", "https://next.example.invalid"
	initial, fresh := uuid.NewString(), uuid.NewString()
	t.Run("enrichment", func(t *testing.T) {
		require.NoError(t, orgs.SetEnrichmentConfig(ctx, id, &old, &initial))
		put := func(url string, secret *string) error {
			body := map[string]any{"url": url}
			if secret != nil {
				body["secret"] = *secret
			}
			c, _ := createRoleCtx(t, id.String(), nil, body)
			return NewEnrichmentHandler(pool).Put(c)
		}
		require.NoError(t, put(old, nil))
		require.Equal(t, http.StatusConflict, httpErr(t, put(next, nil)).Code)
		require.NoError(t, put(old, nil))
		require.NoError(t, put(next, &fresh))
		require.NoError(t, put(next, nil))
		empty := ""
		require.NoError(t, put(old, &empty))
	})
	t.Run("scim", func(t *testing.T) {
		r := repository.NewScimPushRepository(pool)
		cfg, err := r.Create(ctx, id, "test", old, initial, []string{"user.created"})
		require.NoError(t, err)
		p := repository.UpdateScimPushParams{EndpointURL: &old}
		_, err = r.Update(ctx, id, cfg.ID, p)
		require.NoError(t, err)
		p.EndpointURL = &next
		_, err = r.Update(ctx, id, cfg.ID, p)
		require.ErrorIs(t, err, repository.ErrCredentialRebind)
		p.BearerToken = &fresh
		_, err = r.Update(ctx, id, cfg.ID, p)
		require.NoError(t, err)
	})
	t.Run("smtp", func(t *testing.T) {
		r := repository.NewSMTPRepository(pool)
		s := &models.SMTPSettings{OrgID: id, Host: "smtp.example.invalid", Port: 587, UseTLS: true, FromAddress: "sender@example.invalid", FromName: "Sender"}
		_, err := r.Upsert(ctx, s, initial)
		require.NoError(t, err)
		s.FromName = "changed"
		_, err = r.Upsert(ctx, s, "")
		require.NoError(t, err)
		s.Port = 465
		_, err = r.Upsert(ctx, s, "")
		require.ErrorIs(t, err, repository.ErrCredentialRebind)
		_, err = r.Upsert(ctx, s, fresh)
		require.NoError(t, err)
	})
	t.Run("ldap", func(t *testing.T) {
		r := repository.NewLDAPRepository(pool)
		a, err := r.Create(ctx, id, repository.CreateLDAPParams{Name: "test", Host: "ldap.example.invalid", Port: 636, UseTLS: true, BindPass: &initial, BaseDN: "dc=example,dc=invalid"})
		require.NoError(t, err)
		p := repository.UpdateLDAPParams{OrgID: id, Name: "rename", Host: a.Host, Port: a.Port, UseTLS: a.UseTLS, BaseDN: a.BaseDN}
		_, err = r.Update(ctx, a.ID, p)
		require.NoError(t, err)
		p.Host = "second.example.invalid"
		_, err = r.Update(ctx, a.ID, p)
		require.ErrorIs(t, err, repository.ErrCredentialRebind)
		p.BindPass = &fresh
		_, err = r.Update(ctx, a.ID, p)
		require.NoError(t, err)
	})
	t.Run("idp", func(t *testing.T) {
		r := repository.NewIDPRepository(pool)
		a, err := r.Create(ctx, &models.IdentityProvider{OrgID: id, Name: "example", ProviderType: "oidc", ClientID: "example", AuthorizationURL: old + "/authorize", TokenURL: old + "/token", Scopes: "openid", EmailClaim: "email", FirstNameClaim: "given_name", LastNameClaim: "family_name"}, initial)
		require.NoError(t, err)
		p := repository.UpdateIDPParams{ID: a.ID, OrgID: id, Name: "renamed", ProviderType: a.ProviderType, ClientID: a.ClientID, AuthURL: a.AuthorizationURL, TokenURL: a.TokenURL, Scopes: a.Scopes, EmailClaim: a.EmailClaim, FirstNameClaim: a.FirstNameClaim, LastNameClaim: a.LastNameClaim}
		_, err = r.Update(ctx, p)
		require.NoError(t, err)
		p.TokenURL = next + "/token"
		_, err = r.Update(ctx, p)
		require.ErrorIs(t, err, repository.ErrCredentialRebind)
		p.ClientSecret = fresh
		_, err = r.Update(ctx, p)
		require.NoError(t, err)
	})
}
