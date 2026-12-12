package handler

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestSPIFFEX509DirectTLSHTTPAndAuthorityIsolation(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	e := f.server.Config.Handler.(*echo.Echo)
	e.POST("/:org_slug/register", f.handler.Register)
	e.POST("/svid-management/:org_id/:binding_id", f.handler.DelegationBindingChange, middleware.RequireAdminJWT(f.handler.cfg), middleware.RequireOrgAccess())
	id := "spiffe://x509.test.invalid/service/test"
	raw, _ := json.Marshal(map[string]any{"client_name": "x509-test", "redirect_uris": []string{"https://rp.invalid/callback"}, "grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": spiffe.X509Method, "spiffe_id": id})
	r, err := f.http.Post(f.server.URL+"/"+f.org.Slug+"/register", "application/json", strings.NewReader(string(raw)))
	require.NoError(t, err)
	var registered map[string]any
	require.NoError(t, json.NewDecoder(r.Body).Decode(&registered))
	require.NoError(t, r.Body.Close())
	require.Equal(t, 201, r.StatusCode)
	require.NotContains(t, registered, "client_secret")
	clientID := registered["client_id"].(string)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootT, rootT, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	makeCert := func(sub string, expired bool) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		uri, err := url.Parse(sub)
		require.NoError(t, err)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, URIs: []*url.URL{uri}}
		if expired {
			leaf.NotAfter = time.Now().Add(-time.Second)
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
		require.NoError(t, err)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	e.POST("/:org_slug/token", func(c echo.Context) error {
		err := f.handler.Token(c)
		if err == nil && c.Response().Status == 200 && c.FormValue("client_id") == clientID {
			require.True(t, middleware.SPIFFEClientAdmitted(c, f.org.ID, clientID))
			require.False(t, middleware.SPIFFEClientAdmitted(c, f.other.ID, clientID))
			require.Nil(t, middleware.GetClaims(c))
			require.False(t, middleware.IsHumanManagement(c))
			require.False(t, middleware.IsMachineManagement(c))
			require.False(t, middleware.AdmitManagementOperation(c, "P.approve", false))
		}
		return err
	})
	valid := makeCert(id, false)
	server := httptest.NewUnstartedServer(e)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert}
	server.StartTLS()
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport)
	client := func(cert *tls.Certificate) *http.Client {
		tr := transport.Clone()
		tr.TLSClientConfig = transport.TLSClientConfig.Clone()
		if cert != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
			if cert.PrivateKey == nil {
				tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
			}
		}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 10 * time.Second}
	}
	good := client(&valid)
	none := client(nil)
	form := func() url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "scope": {"openid"}}
	}
	request := func(cl *http.Client, slug string, v url.Values, headers map[string]string) (int, map[string]any) {
		req, err := http.NewRequest("POST", server.URL+"/"+slug+"/token", strings.NewReader(v.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := cl.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		var out map[string]any
		require.NoError(t, json.NewDecoder(res.Body).Decode(&out))
		return res.StatusCode, out
	}
	deny := func(cl *http.Client, slug string, v url.Values, headers map[string]string) {
		code, out := request(cl, slug, v, headers)
		require.NotEqual(t, 200, code)
		require.NotContains(t, out, "access_token")
	}
	policy := spiffe.Policy{Version: 2, Revision: uuid.New(), IssuedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), MaxRemainingSeconds: 300, ReplayProfile: "bearer", Authorities: []spiffe.Authority{{ID: "root", Domain: "x509.test.invalid", Bundle: json.RawMessage(`{"keys":[{"use":"x509-svid","kty":"EC","x5c":["` + base64.StdEncoding.EncodeToString(rootDER) + `"]}]}`)}}, Bindings: []spiffe.Binding{{OrganizationID: f.org.ID, ClientID: clientID, SPIFFEID: id, AuthorityID: "root", Enabled: true, AuthenticationMethods: []string{spiffe.X509Method}}}}
	path := filepath.Join(t.TempDir(), "policy.json")
	activate := func() {
		data, err := json.Marshal(policy)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, data, 0600))
		sum := sha256.Sum256(data)
		pin := hex.EncodeToString(sum[:])
		f.handler.cfg.Auth.SPIFFEClientAuthFile = path
		f.handler.cfg.Auth.SPIFFEClientAuthSHA256 = pin
		_, err = f.pool.Exec(ctx, `UPDATE identity.organizations SET settings=settings||jsonb_build_object($2::text,$3::text) WHERE id=$1`, f.org.ID, spiffe.TenantPin, pin)
		require.NoError(t, err)
	}
	deny(good, f.org.Slug, form(), nil) // disabled before operator/tenant activation
	activate()
	code, out := request(good, f.org.Slug, form(), nil)
	require.Equal(t, 200, code)
	legacyTLS := client(&valid)
	legacyTLS.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
	legacyCode, _ := request(legacyTLS, f.org.Slug, form(), nil)
	require.Equal(t, 200, legacyCode)
	parts := strings.Split(out["access_token"].(string), ".")
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(claimsRaw, &claims))
	require.NotContains(t, claims, "cnf")
	require.NotContains(t, claims, "agent_id")
	require.Equal(t, clientID, claims["sub"])
	// The same TLS connection is revalidated against current policy below.
	before := func() int {
		var n int
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&n))
		return n
	}()
	// Restoring old file plus process pin cannot bypass the newer tenant anchor.
	previousBytes, err := os.ReadFile(path)
	require.NoError(t, err)
	previousPin := f.handler.cfg.Auth.SPIFFEClientAuthSHA256
	policy.Revision = uuid.New()
	activate()
	currentBytes, err := os.ReadFile(path)
	require.NoError(t, err)
	currentPin := f.handler.cfg.Auth.SPIFFEClientAuthSHA256
	require.NoError(t, os.WriteFile(path, previousBytes, 0600))
	f.handler.cfg.Auth.SPIFFEClientAuthSHA256 = previousPin
	deny(good, f.org.Slug, form(), nil)
	require.NoError(t, os.WriteFile(path, currentBytes, 0600))
	f.handler.cfg.Auth.SPIFFEClientAuthSHA256 = currentPin
	code, _ = request(good, f.org.Slug, form(), nil)
	require.Equal(t, 200, code)
	deny(none, f.org.Slug, form(), nil)
	for _, header := range []string{"X-Client-Cert", "X-Forwarded-Client-Cert", "X-Forwarded-Tls-Client-Cert", "X-SSL-Client-Cert", "X-SPIFFE-ID"} {
		deny(none, f.org.Slug, form(), map[string]string{header: url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: valid.Certificate[0]})))})
	}
	wrong := makeCert(id+"2", false)
	deny(client(&wrong), f.org.Slug, form(), nil)
	expired := makeCert(id, true)
	deny(client(&expired), f.org.Slug, form(), nil)
	deny(good, f.other.Slug, form(), nil)
	for _, pair := range [][2]string{{"client_id", "unknown"}, {"grant_type", "authorization_code"}, {"grant_type", tokenExchangeGrantType}, {"scope", "unregistered-admin"}, {"client_assertion_type", spiffe.AssertionType}, {"client_secret", "not-a-fallback"}} {
		v := form()
		v.Set(pair[0], pair[1])
		deny(good, f.org.Slug, v, nil)
	}
	// No private key means the handshake cannot supply valid CertificateVerify.
	missingKey := valid
	missingKey.PrivateKey = nil
	_, err = client(&missingKey).Post(server.URL+"/"+f.org.Slug+"/token", "application/x-www-form-urlencoded", strings.NewReader(form().Encode()))
	require.Error(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET is_active=false WHERE client_id=$1`, clientID)
	require.NoError(t, err)
	deny(good, f.org.Slug, form(), nil)
	_, err = f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET is_active=true WHERE client_id=$1`, clientID)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='unknown-profile' WHERE client_id=$1`, clientID)
	require.NoError(t, err)
	deny(good, f.org.Slug, form(), nil)
	_, err = f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='spiffe_x509' WHERE client_id=$1`, clientID)
	require.NoError(t, err)
	policy.Bindings[0].AuthorityID = "unknown-authority"
	activate()
	deny(good, f.org.Slug, form(), nil)
	policy.Bindings[0].AuthorityID = "root"
	savedBindings := policy.Bindings
	policy.Bindings = nil
	activate()
	deny(good, f.org.Slug, form(), nil)
	policy.Bindings = savedBindings
	policy.Bindings[0].AuthenticationMethods = []string{spiffe.Method}
	activate()
	deny(good, f.org.Slug, form(), nil)
	policy.Bindings[0].AuthenticationMethods = []string{spiffe.X509Method}
	policy.Bindings[0].Enabled = false
	activate()
	deny(good, f.org.Slug, form(), nil)
	policy.Bindings[0].Enabled = true
	policy.Authorities[0].Bundle = json.RawMessage(`{"keys":[]}`)
	activate()
	deny(good, f.org.Slug, form(), nil)
	require.NoError(t, os.Remove(path))
	deny(good, f.org.Slug, form(), nil)
	res, err := good.Post(server.URL+"/svid-management/"+f.org.ID.String()+"/"+f.binding.ID.String(), "application/json", nil)
	require.NoError(t, err)
	require.Equal(t, 401, res.StatusCode)
	require.NoError(t, res.Body.Close())
	parent := f.source(t, "/delegation/intents", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {base64.StdEncoding.EncodeToString(valid.Certificate[0])}, "duration_seconds": {"600"}, "scope": {"read"}})
	require.NotEqual(t, 200, parent.Code)
	var n int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&n))
	require.Equal(t, before, n)
	for _, table := range []string{"delegation_grants", "delegation_consents", "delegation_proofs"} {
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.`+table+` WHERE binding_id=$1`, f.binding.ID).Scan(&n))
		require.Zero(t, n)
	}
	// T26: ordinary RFC8705 authentication retains its verified-chain/DN rule
	// and existing certificate-bound token format, independently of SVID policy.
	ordinary, _, err := f.handler.clients.Create(ctx, f.org.ID, "ordinary-mtls-"+uuid.NewString(), "ordinary mTLS", []string{"https://rp.invalid/callback"}, nil, []string{"client_credentials"}, nil, nil, true)
	require.NoError(t, err)
	peer, err := x509.ParseCertificate(valid.Certificate[0])
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='tls_client_auth',tls_client_auth_subject_dn=$2,scopes=ARRAY['openid'] WHERE client_id=$1`, ordinary.ClientID, peer.Subject.String())
	require.NoError(t, err)
	strict := httptest.NewUnstartedServer(e)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	strict.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	strict.StartTLS()
	t.Cleanup(strict.Close)
	ordinaryClient := strict.Client()
	ordinaryTransport := ordinaryClient.Transport.(*http.Transport)
	ordinaryTransport.TLSClientConfig.Certificates = []tls.Certificate{valid}
	ordinaryForm := url.Values{"client_id": {ordinary.ClientID}, "grant_type": {"client_credentials"}, "scope": {"openid"}}
	ordinaryResponse, err := ordinaryClient.PostForm(strict.URL+"/"+f.org.Slug+"/token", ordinaryForm)
	require.NoError(t, err)
	require.Equal(t, 200, ordinaryResponse.StatusCode)
	var ordinaryOut map[string]any
	require.NoError(t, json.NewDecoder(ordinaryResponse.Body).Decode(&ordinaryOut))
	require.NoError(t, ordinaryResponse.Body.Close())
	ordinaryClaimsRaw, err := base64.RawURLEncoding.DecodeString(strings.Split(ordinaryOut["access_token"].(string), ".")[1])
	require.NoError(t, err)
	var ordinaryClaims map[string]any
	require.NoError(t, json.Unmarshal(ordinaryClaimsRaw, &ordinaryClaims))
	sum := sha256.Sum256(valid.Certificate[0])
	require.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), ordinaryClaims["cnf"].(map[string]any)["x5t#S256"])

}
