package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

type spiffeHTTPFixture struct {
	h       *OIDCHandler
	org     *models.Organization
	other   *models.Organization
	server  *httptest.Server
	signing *rsa.PrivateKey
}

func newSPIFFEHTTPFixture(t *testing.T) spiffeHTTPFixture {
	t.Helper()
	pool := hdlrPool(t)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = strings.Repeat("isolated-test-", 4)
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AccessTokenTTL = 300
	cfg.Auth.RefreshTokenTTL = 3600
	cfg.HTTP.TLSCertFile = "enabled-in-real-test-listener"
	cfg.HTTP.TLSKeyFile = "enabled-in-real-test-listener"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "signer.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	h := NewOIDCHandler(cfg, pool, vciTestRedis(t), keys)
	org, err := h.orgs.Create(context.Background(), "R1 SPIFFE", "r1-"+uuid.NewString(), nil)
	require.NoError(t, err)
	other, err := h.orgs.Create(context.Background(), "R1 wrong tenant", "r1-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), `DELETE FROM identity.organizations WHERE id=$1 OR id=$2`, org.ID, other.ID)
		require.NoError(t, err)
	})
	e := echo.New()
	e.POST("/:org_slug/register", h.Register)
	e.GET("/:org_slug/.well-known/openid-configuration", h.Discovery)
	e.POST("/:org_slug/token", func(c echo.Context) error {
		err := h.Token(c)
		if err == nil && c.Response().Status == 200 && c.Request().Context().Value(oauthCredentialKey{}) != nil {
			require.True(t, oauthCredentialAdmitted(c, org.ID, c.FormValue("client_id")))
			require.False(t, oauthCredentialAdmitted(c, other.ID, c.FormValue("client_id")))
			require.Nil(t, middleware.GetClaims(c))
		}
		return err
	})
	e.GET("/management", func(c echo.Context) error { return c.NoContent(204) }, middleware.RequireAdminJWT(cfg))
	srv := httptest.NewUnstartedServer(e)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return spiffeHTTPFixture{h: h, org: org, other: other, server: srv, signing: key}
}
func spiffeJSON(t *testing.T, client *http.Client, method, path string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, path, reader)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	var value map[string]any
	require.NoError(t, json.NewDecoder(res.Body).Decode(&value))
	return res.StatusCode, value
}
func (f spiffeHTTPFixture) register(t *testing.T, method, id string) string {
	t.Helper()
	code, data := spiffeJSON(t, f.server.Client(), http.MethodPost, f.server.URL+"/"+f.org.Slug+"/register", map[string]any{"client_name": "r1", "redirect_uris": []string{"https://rp.invalid/cb"}, "grant_types": []string{"client_credentials"}, "scope": "openid", "token_endpoint_auth_method": method, "spiffe_id": id}, nil)
	require.Equal(t, 201, code)
	require.NotContains(t, data, "client_secret")
	require.Equal(t, id, data["spiffe_id"])
	require.Equal(t, "openid", data["scope"])
	cid := data["client_id"].(string)
	// Reload from SQL, not the registration response: schema195 persistence/ownership.
	reloaded, err := repository.NewClientRepository(f.h.pool).GetByClientID(context.Background(), cid)
	require.NoError(t, err)
	require.Equal(t, f.org.ID, reloaded.OrgID)
	require.Equal(t, id, reloaded.Metadata["spiffe_id"])
	require.Equal(t, []string{"openid"}, reloaded.Scopes)
	return cid
}
func (f spiffeHTTPFixture) install(t *testing.T, p spiffe.Policy) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0600))
	digest := sha256.Sum256(raw)
	pin := hex.EncodeToString(digest[:])
	f.h.cfg.Auth.SPIFFEClientAuthFile = path
	f.h.cfg.Auth.SPIFFEClientAuthSHA256 = pin
	_, err = f.h.pool.Exec(context.Background(), `UPDATE identity.organizations SET settings=settings||jsonb_build_object('spiffe_client_auth_policy_sha256',$2::text) WHERE id=$1`, f.org.ID, pin)
	require.NoError(t, err)
	return path
}
func spiffeForm(t *testing.T, client *http.Client, path string, form url.Values, headers map[string]string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	var data map[string]any
	require.NoError(t, json.NewDecoder(res.Body).Decode(&data))
	return res.StatusCode, data
}
func (f spiffeHTTPFixture) verify(t *testing.T, data map[string]any, cid string) {
	t.Helper()
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(data["access_token"].(string), claims, func(*jwt.Token) (any, error) { return &f.signing.PublicKey, nil }, jwt.WithValidMethods([]string{"PS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer("https://issuer.example/"+f.org.Slug), jwt.WithAudience(cid))
	require.NoError(t, err)
	require.True(t, token.Valid)
	require.Equal(t, cid, claims["sub"])
	require.NotContains(t, claims, "cnf")
	require.NotContains(t, claims, "act")
	require.NotContains(t, claims, "agent_id")
	require.NotContains(t, claims, "roles")
}
func (f spiffeHTTPFixture) authority(t *testing.T) string {
	t.Helper()
	var counts string
	require.NoError(t, f.h.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM sessions.authorization_codes)::text||':'||(SELECT count(*) FROM sessions.refresh_tokens)::text||':'||(SELECT count(*) FROM identity.cross_org_trusts)::text||':'||(SELECT count(*) FROM identity.users)::text`).Scan(&counts))
	return counts
}
func TestPublicSPIFFEJWTHTTPAdmissionAndNegatives(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	id := "spiffe://r1.invalid/service/test"
	cid := f.register(t, spiffe.Method, id)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	k, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, k.Set(jwk.KeyIDKey, "r1-key"))
	require.NoError(t, k.Set(jwk.KeyUsageKey, "jwt-svid"))
	bundle, err := json.Marshal(map[string]any{"keys": []any{k}})
	require.NoError(t, err)
	p := spiffe.Policy{Version: 2, Revision: uuid.New(), IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Hour), MaxRemainingSeconds: 300, ReplayProfile: "bearer", Authorities: []spiffe.Authority{{ID: "lab", Domain: "r1.invalid", Bundle: bundle}}, Bindings: []spiffe.Binding{{OrganizationID: f.org.ID, ClientID: cid, SPIFFEID: id, AuthorityID: "lab", Enabled: true, AuthenticationMethods: []string{spiffe.Method}}}}
	svid := func(sub, aud string) string {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": sub, "aud": []string{aud}, "exp": time.Now().Add(time.Minute).Unix()})
		token.Header["kid"] = "r1-key"
		raw, e := token.SignedString(key)
		require.NoError(t, e)
		return raw
	}
	raw := svid(id, "https://issuer.example/"+f.org.Slug)
	valid := func() url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {cid}, "client_assertion_type": {spiffe.AssertionType}, "client_assertion": {raw}, "scope": {"openid"}}
	}
	endpoint := f.server.URL + "/" + f.org.Slug + "/token"
	before := f.authority(t)
	deny := func(form url.Values, path string, headers map[string]string) {
		code, data := spiffeForm(t, f.server.Client(), path, form, headers)
		require.NotEqual(t, 200, code)
		require.NotContains(t, data, "access_token")
		require.Equal(t, before, f.authority(t))
	}
	deny(valid(), endpoint, nil) // default disabled, registration alone never authorizes.
	_, discovery := spiffeJSON(t, f.server.Client(), "GET", f.server.URL+"/"+f.org.Slug+"/.well-known/openid-configuration", nil, nil)
	require.NotContains(t, discovery["token_endpoint_auth_methods_supported"], spiffe.Method)
	file := f.install(t, p)
	for i := 0; i < 2; i++ {
		code, data := spiffeForm(t, f.server.Client(), endpoint, valid(), nil)
		require.Equal(t, 200, code)
		f.verify(t, data, cid)
	} // legitimate bearer reuse, no jti.
	cases := []struct {
		name   string
		mutate func(url.Values)
	}{
		{"unknown client", func(v url.Values) { v.Set("client_id", "unknown") }},
		{"duplicate client", func(v url.Values) { v.Add("client_id", cid) }},
		{"wrong assertion type", func(v url.Values) {
			v.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		}},
		{"unknown assertion type", func(v url.Values) { v.Set("client_assertion_type", "unknown") }},
		{"wrong scope", func(v url.Values) { v.Set("scope", "unregistered") }},
		{"partial scope escalation", func(v url.Values) { v.Set("scope", "openid admin") }},
		{"empty scope", func(v url.Values) { v.Set("scope", "") }},
		{"duplicate scope", func(v url.Values) { v.Add("scope", "openid") }},
		{"wrong identity", func(v url.Values) { v.Set("client_assertion", svid(id+"2", "https://issuer.example/"+f.org.Slug)) }},
		{"wrong audience", func(v url.Values) { v.Set("client_assertion", svid(id, "https://issuer.example/"+f.org.Slug+"/token")) }},
		{"conflicting secret", func(v url.Values) { v.Set("client_secret", "") }},
		{"missing credential", func(v url.Values) { v.Del("client_assertion") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { v := valid(); tc.mutate(v); deny(v, endpoint, nil) })
	}
	for _, grant := range []string{"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange", "unsupported"} {
		t.Run(grant, func(t *testing.T) { v := valid(); v.Set("grant_type", grant); deny(v, endpoint, nil) })
	}
	deny(valid(), f.server.URL+"/"+f.other.Slug+"/token", nil)
	deny(url.Values{"grant_type": {"client_credentials"}, "client_id": {cid}, "scope": {"openid"}}, endpoint, map[string]string{"X-SPIFFE-ID": id})
	deny(valid(), endpoint, map[string]string{"Authorization": "Bearer " + raw})
	code, _ := spiffeJSON(t, f.server.Client(), "GET", f.server.URL+"/management", nil, map[string]string{"Authorization": "Bearer " + raw})
	require.Equal(t, 401, code)
	p.Bindings[0].OrganizationID = f.other.ID
	f.install(t, p)
	deny(valid(), endpoint, nil)
	p.Bindings[0].OrganizationID = f.org.ID
	p.Bindings[0].Enabled = false
	f.install(t, p)
	deny(valid(), endpoint, nil)
	p.Bindings[0].Enabled = true
	file = f.install(t, p)
	require.NoError(t, os.Remove(file))
	deny(valid(), endpoint, nil)
	f.install(t, p)
	_, err = f.h.pool.Exec(context.Background(), `UPDATE identity.oidc_clients SET is_active=false WHERE client_id=$1`, cid)
	require.NoError(t, err)
	deny(valid(), endpoint, nil)
}

func TestPublicSPIFFERegistrationValidation(t *testing.T) {
	base := dcrRequest{TokenEndpointAuthMethod: spiffe.Method, SPIFFEID: "spiffe://r1.invalid/service/test", GrantTypes: []string{"client_credentials"}, Scope: "openid"}
	require.NoError(t, validateSPIFFERegistration(base))
	tests := []dcrRequest{base, base, base, base, base, base, base, base, base}
	tests[0].SPIFFEID = "spiffe://wrong invalid/service"
	tests[1].GrantTypes = []string{"authorization_code"}
	tests[2].Scope = ""
	tests[3].DpopBoundAccessTokens = true
	tests[4].TLSClientCertBoundAccessTokens = true
	// Approved experimental registration syntax does not itself admit token use;
	// actual WIT authentication still requires the explicit pinned runtime policy.
	wit := base
	wit.TokenEndpointAuthMethod = "spiffe_wit"
	require.NoError(t, validateSPIFFERegistration(wit))
	tests[5].TokenEndpointAuthMethod = "spiffe_wit"
	tests[5].SPIFFEID = ""
	tests[6].TokenEndpointAuthMethod = "spiffe_unknown"
	tests[7].TokenEndpointAuthMethod = spiffe.X509Method
	tests[7].SPIFFEID = "spiffe://r1.invalid"
	tests[8].Scope = "openid  admin"
	for _, test := range tests {
		require.Error(t, validateSPIFFERegistration(test))
	}
}

func spiffeTestCertificate(t *testing.T, id string) (tls.Certificate, json.RawMessage) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "R1 isolated CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	uri, err := url.Parse(id)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "R1 test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, URIs: []*url.URL{uri}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
	require.NoError(t, err)
	bundle, err := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "use": "x509-svid", "x5c": []string{base64.StdEncoding.EncodeToString(rootDER)}}}})
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}, bundle
}
func TestPublicSPIFFEX509DirectTLSHTTPAndIsolation(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	id := "spiffe://r1.invalid/service/test"
	cid := f.register(t, spiffe.X509Method, id)
	cert, bundle := spiffeTestCertificate(t, id)
	p := spiffe.Policy{Version: 2, Revision: uuid.New(), IssuedAt: time.Now().Add(-time.Second), ExpiresAt: time.Now().Add(time.Hour), MaxRemainingSeconds: 300, ReplayProfile: "bearer", Authorities: []spiffe.Authority{{ID: "lab", Domain: "r1.invalid", Bundle: bundle}}, Bindings: []spiffe.Binding{{OrganizationID: f.org.ID, ClientID: cid, SPIFFEID: id, AuthorityID: "lab", Enabled: true, AuthenticationMethods: []string{spiffe.X509Method}}}}
	tr := f.server.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	endpoint := f.server.URL + "/" + f.org.Slug + "/token"
	valid := func() url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {cid}, "scope": {"openid"}}
	}
	before := f.authority(t)
	deny := func(cl *http.Client, v url.Values, headers map[string]string) {
		code, data := spiffeForm(t, cl, endpoint, v, headers)
		require.NotEqual(t, 200, code)
		require.NotContains(t, data, "access_token")
		require.Equal(t, before, f.authority(t))
	}
	deny(client, valid(), nil)
	file := f.install(t, p)
	code, data := spiffeForm(t, client, endpoint, valid(), nil)
	require.Equal(t, 200, code)
	f.verify(t, data, cid)
	deny(f.server.Client(), valid(), nil)
	deny(f.server.Client(), valid(), map[string]string{"X-Client-Cert": base64.StdEncoding.EncodeToString(cert.Certificate[0]), "X-Forwarded-Client-Cert": id, "X-SPIFFE-ID": id})
	code, _ = spiffeJSON(t, client, "GET", f.server.URL+"/management", nil, nil)
	require.Equal(t, 401, code)
	for _, field := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		v := valid()
		v.Set(field, "")
		deny(client, v, nil)
	}
	v := valid()
	v.Set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
	deny(client, v, nil)
	v = valid()
	v.Set("client_id", "unknown")
	deny(client, v, nil)
	// Actual TLS private-key possession: force a certificate with a missing signer.
	bad := tr.Clone()
	bad.TLSClientConfig = tr.TLSClientConfig.Clone()
	bad.TLSClientConfig.Certificates = nil
	noKey := cert
	noKey.PrivateKey = nil
	bad.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &noKey, nil }
	t.Cleanup(bad.CloseIdleConnections)
	req, err := http.NewRequest("POST", endpoint, strings.NewReader(valid().Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := (&http.Client{Transport: bad, Timeout: 5 * time.Second}).Do(req)
	if response != nil {
		response.Body.Close()
	}
	require.Error(t, err)
	require.Equal(t, before, f.authority(t))
	// Current material is rechecked even on an existing TLS keepalive connection.
	require.NoError(t, os.Remove(file))
	deny(client, valid(), nil)
	f.install(t, p)
	_, err = f.h.pool.Exec(context.Background(), `UPDATE identity.oidc_clients SET is_active=false WHERE client_id=$1`, cid)
	require.NoError(t, err)
	deny(client, valid(), nil)
}

// A real valid independent federation assertion must not let a SPIFFE-registered
// client bypass the CC boundary through a grant that has no client-auth dispatch.
func TestPublicSPIFFERejectsValidIndependentFederationGrant(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, public.Set(jwk.KeyIDKey, "federation"))
	keys, err := json.Marshal(map[string]any{"keys": []any{public}})
	require.NoError(t, err)
	rawKeys := json.RawMessage(keys)
	_, err = f.h.jwtBearerIssuers.Create(context.Background(), f.org.ID, "https://federation.r1.invalid", &rawKeys, nil, nil, []string{"openid"}, "r1-test")
	require.NoError(t, err)
	assertion := func() string {
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": "https://federation.r1.invalid", "sub": "external-test-subject", "aud": "https://issuer.example/" + f.org.Slug + "/token", "exp": time.Now().Add(time.Minute).Unix(), "jti": uuid.NewString()})
		token.Header["kid"] = "federation"
		signed, err := token.SignedString(key)
		require.NoError(t, err)
		return signed
	}
	endpoint := f.server.URL + "/" + f.org.Slug + "/token"
	// Existing generic authorization-grant behavior requires the registered client credential.
	legacy, secret, err := f.h.clients.RegisterClient(context.Background(), repository.RegisterClientParams{OrgID: f.org.ID, TokenEndpointAuthMethod: "client_secret_basic", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:jwt-bearer"}, RedirectURIs: []string{"https://rp.invalid/cb"}})
	require.NoError(t, err)
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "client_id": {legacy.ClientID}, "assertion": {assertion()}, "scope": {"openid"}}
	basic := base64.StdEncoding.EncodeToString([]byte(legacy.ClientID + ":" + secret))
	code, data := spiffeForm(t, f.server.Client(), endpoint, form, map[string]string{"Authorization": "Basic " + basic})
	require.Equal(t, 200, code)
	require.Contains(t, data, "access_token")
	for _, method := range []string{spiffe.Method, spiffe.X509Method} {
		cid := f.register(t, method, "spiffe://r1.invalid/service/test")
		form.Set("client_id", cid)
		form.Set("assertion", assertion())
		before := f.authority(t)
		code, data = spiffeForm(t, f.server.Client(), endpoint, form, nil)
		require.Equal(t, 400, code)
		require.Equal(t, "unauthorized_client", data["error"])
		require.NotContains(t, data, "access_token")
		require.Equal(t, before, f.authority(t))
	}
}

func TestPublicOAuthCredentialClosedAdmission(t *testing.T) {
	e := echo.New()
	c := e.NewContext(httptest.NewRequest("POST", "/r1/token", nil), httptest.NewRecorder())
	org := uuid.New()
	require.False(t, oauthCredentialAdmitted(c, org, "client"))
	require.False(t, admitOAuthCredential(c, &spiffe.Evidence{}, jwtSVIDCredential, org, "client", strings.Repeat("a", 64)))
	require.False(t, admitOAuthCredential(c, &spiffe.X509Evidence{}, jwtSVIDCredential, org, "client", strings.Repeat("a", 64)))
	forged := &oauthCredential{kind: 255, clientID: "client", organization: org, authority: "forged", workloadID: "spiffe://r1.invalid/test", keyReference: "forged", policyDigest: strings.Repeat("a", 64), expiresAt: time.Now().Add(time.Minute)}
	c.SetRequest(c.Request().WithContext(context.WithValue(c.Request().Context(), oauthCredentialKey{}, forged)))
	require.False(t, oauthCredentialAdmitted(c, org, "client"))
	require.Nil(t, middleware.GetClaims(c))
}

// The public service-account namespace is a separate credential path. A trusted
// registration collision must not turn a SPIFFE client into a secret principal.
func TestPublicSPIFFEReservedServiceAccountNamespaceDenied(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	for _, method := range []string{spiffe.Method, spiffe.X509Method} {
		cid := f.register(t, method, "spiffe://r1.invalid/service/test")
		reserved := "sa_" + uuid.NewString()
		_, err := f.h.pool.Exec(context.Background(), `UPDATE identity.oidc_clients SET client_id=$1 WHERE client_id=$2`, reserved, cid)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}, "client_id": {reserved}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		c := echo.New().NewContext(req, rec)
		require.Error(t, f.h.spiffeGrantBoundary(c, "client_credentials"))
	}
}
