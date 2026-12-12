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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/clavex-eu/clavex/internal/distribution"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/oidc"
	sdk "github.com/clavex-eu/clavex-sdk-go"
	independent "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

// Full Chromium proof, explicitly separate from the ordinary HTTP Go suite.
// Uses ONLY ephemeral TLS, localhost services and the isolated DB/Redis fixture.
func TestDelegationReferenceBrowserTLSProxy(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_BROWSER") != "isolated-only" {
		t.Skip("Chromium reference consumer requires explicit isolated-only opt-in; SKIP is not PASS")
	}
	sdkDist := os.Getenv("TEST_DELEGATION_NODE_DIST")
	if sdkDist == "" && !distribution.Public {
		sdkDist = "../../sdk/node/dist"
	}
	require.NotEmpty(t, sdkDist, "public browser acceptance requires an independently supplied public SDK build")
	python := os.Getenv("TEST_PLAYWRIGHT_PYTHON")
	if python == "" {
		t.Fatal("TEST_PLAYWRIGHT_PYTHON must select an environment with Playwright")
	}
	f := newDelegationFixture(t)
	ctx := context.Background()
	_, e := f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method='none',dpop_bound_access_tokens=true WHERE client_id=$1`, f.client.ClientID)
	require.NoError(t, e)
	spec := f.binding.Spec
	spec.SourceProfile = delegation.PublicDPoP
	r := f.adminCall(t, "update", f.adminA, f.org, 1, spec)
	require.Equal(t, 200, r.Code, r.Body.String())
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &f.binding))
	f.approve(t)
	cert, pin := delegationBrowserCert(t)
	var hit [2]atomic.Int64
	var upstreams [2]*url.URL
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(hit[0].Load()+hit[1].Load()) % 2
		hit[n].Add(1)
		rp := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstreams[n])
			r.Out.Host = r.In.Host
			r.Out.Header.Set("X-Forwarded-Host", "attacker.invalid")
			r.Out.Header.Set("X-Forwarded-Proto", "http")
		}}
		rp.ServeHTTP(w, r)
	}))
	proxy.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	proxy.StartTLS()
	defer proxy.Close()
	f.handler.cfg.Auth.IssuerBase = proxy.URL
	issuerA := proxy.URL + "/" + f.org.Slug
	issuerB := proxy.URL + "/" + f.other.Slug
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var appOrigin string
	for n := range 2 {
		replica := NewOIDCHandler(f.handler.cfg, f.handler.pool, f.handler.rdb, f.handler.tc.Keys)
		replica.WithOrgSigners(oidc.NewOrgSignerCacheFromKEK(f.handler.pool, [32]byte{91}, f.handler.tc.Keys))
		echoServer := echo.New()
		// Same explicit-origin policy as production browserCORSConfig; that function
		// is separately regression-tested in internal/server (avoids package cycle).
		echoServer.Use(echomw.CORSWithConfig(echomw.CORSConfig{AllowOriginFunc: func(origin string) (bool, error) { return origin == appOrigin, nil }, AllowMethods: []string{"GET", "POST"}, AllowHeaders: []string{"Content-Type", "DPoP"}, ExposeHeaders: []string{"DPoP-Nonce"}, AllowCredentials: true}))
		echoServer.GET("/:org_slug/authorize", replica.Authorize)
		echoServer.POST("/:org_slug/authorize", replica.AuthorizeSubmit)
		echoServer.POST("/:org_slug/token", replica.Token)
		echoServer.GET("/:org_slug/jwks", replica.JWKS)
		echoServer.POST("/:org_slug/delegation/intents", replica.DelegationIntentCreate)
		echoServer.GET("/:org_slug/delegation/consent/:intent_id", replica.DelegationConsent)
		echoServer.POST("/:org_slug/delegation/consent/:intent_id", replica.DelegationConsent)
		echoServer.POST("/:org_slug/delegation/intents/:intent_id/status", replica.DelegationIntentStatus)
		echoServer.POST("/:org_slug/delegation/grants/:grant_id/status", replica.DelegationGrantStatus)
		echoServer.POST("/:org_slug/delegation/assertions", replica.DelegationAssertion)
		echoServer.POST("/:org_slug/delegation/revoke", replica.DelegationGrantRevoke)
		echoServer.GET("/:org_slug/delegation/grants/:grant_id", replica.DelegationUserGrant)
		echoServer.POST("/:org_slug/delegation/grants/:grant_id", replica.DelegationUserGrant)
		srv := httptest.NewServer(echoServer)
		defer srv.Close()
		upstreams[n], e = url.Parse(srv.URL)
		require.NoError(t, e)
	}
	verify := func(raw, issuer, audience, typ string) (independent.MapClaims, error) {
		keyIssuer := strings.TrimSuffix(issuer, "/delegation")
		res, err := hc.Get(keyIssuer + "/jwks")
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 65536))
		res.Body.Close()
		if err != nil {
			return nil, err
		}
		set, err := jwk.Parse(data)
		if err != nil {
			return nil, err
		}
		token, err := independent.Parse(raw, func(tok *independent.Token) (any, error) {
			if tok.Header["typ"] != typ {
				return nil, errors.New("token type")
			}
			kid, _ := tok.Header["kid"].(string)
			key, ok := set.LookupKeyID(kid)
			if !ok {
				return nil, errors.New("kid")
			}
			var pub rsa.PublicKey
			if err := key.Raw(&pub); err != nil {
				return nil, err
			}
			return &pub, nil
		}, independent.WithValidMethods([]string{"PS256"}), independent.WithIssuer(issuer), independent.WithAudience(audience), independent.WithExpirationRequired())
		if err != nil {
			return nil, err
		}
		return token.Claims.(independent.MapClaims), nil
	}
	tuple, _ := json.Marshal([]string{f.org.ID.String(), issuerA, f.user.ID.String()})
	hash := sha256.Sum256(tuple)
	expectedSub := fmt.Sprintf("external:%x", hash)
	resource := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := verify(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), issuerB, f.b.ClientID, "at+jwt")
		if err != nil {
			w.WriteHeader(401)
			return
		}
		actor, _ := claims["act"].(map[string]any)
		if claims["sub"] != expectedSub || claims["org_id"] != f.other.ID.String() || claims["azp"] != f.b.ClientID || actor["sub"] != f.b.ClientID || claims["scope"] != "read" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(204)
	}))
	defer resource.Close()
	// Trust the independently generated resource test certificate as well.
	roots.AddCert(resource.Certificate())
	runtime, e := sdk.NewDelegationRuntime(issuerB, hc)
	require.NoError(t, e)
	auth := func(_ context.Context, _ string) (url.Values, error) {
		raw, e := independent.NewWithClaims(independent.SigningMethodPS256, independent.MapClaims{"iss": f.b.ClientID, "sub": f.b.ClientID, "aud": issuerB, "jti": uuid.NewString(), "iat": time.Now().Unix() - 1, "exp": time.Now().Unix() + 60}).SignedString(f.bKey)
		return url.Values{"client_id": {f.b.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {raw}}, e
	}
	cookie, csrf := uuid.NewString(), uuid.NewString()
	var mu sync.Mutex
	var sessionJKT, resourceToken string
	mux := http.NewServeMux()
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self' "+proxy.URL+"; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	}))
	app.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	app.StartTLS()
	defer app.Close()
	appOrigin = strings.Replace(app.URL, "127.0.0.1", "localhost", 1)
	callback := appOrigin + "/callback"
	_, e = f.pool.Exec(ctx, `UPDATE identity.oidc_clients SET redirect_uris=ARRAY[$2] WHERE client_id=$1`, f.client.ClientID, callback)
	require.NoError(t, e)
	// Browser gets only public configuration; no admin JWT/CB key/T_B.
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "__Host-delegation", Value: cookie, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteStrictMode})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuerA, "client_id": f.client.ClientID, "binding_id": f.binding.ID, "csrf": csrf})
	})
	validSession := func(w http.ResponseWriter, r *http.Request) bool {
		c, err := r.Cookie("__Host-delegation")
		if r.Method != "POST" || r.Header.Get("Origin") != appOrigin || r.Header.Get("X-CSRF-Token") != csrf || err != nil || c.Value != cookie {
			w.WriteHeader(403)
			return false
		}
		return true
	}
	mux.HandleFunc("/session", func(w http.ResponseWriter, r *http.Request) {
		if !validSession(w, r) {
			return
		}
		var in struct {
			JKT string `json:"jkt"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || len(in.JKT) != 43 {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		sessionJKT = in.JKT
		mu.Unlock()
		w.WriteHeader(204)
	})
	mux.HandleFunc("/consume", func(w http.ResponseWriter, r *http.Request) {
		if !validSession(w, r) {
			return
		}
		var in struct {
			D string `json:"delegation_assertion"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 40000)).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		claims, err := verify(in.D, issuerA+"/delegation", issuerB+"/token", delegation.ProofType)
		if err != nil || claims["sub"] != f.user.ID.String() {
			w.WriteHeader(403)
			return
		}
		snap, _ := json.Marshal(claims["delegation"])
		var proof delegation.Proof
		if json.Unmarshal(snap, &proof) != nil {
			w.WriteHeader(403)
			return
		}
		mu.Lock()
		key := sessionJKT
		mu.Unlock()
		if key == "" || proof.Parent.JKT != key || proof.Binding.ID != f.binding.ID || proof.Binding.Spec.ActorClient != f.b.ClientID {
			w.WriteHeader(403)
			return
		}
		tok, err := runtime.Redeem(r.Context(), f.b.ClientID, in.D, f.b.ClientID, "read", auth)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		resourceToken = tok.AccessToken
		mu.Unlock()
		req, _ := http.NewRequestWithContext(r.Context(), "GET", resource.URL, nil)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		res, err := hc.Do(req)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		res.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"resource_status": res.StatusCode})
	})
	mux.HandleFunc("/expired", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		raw := resourceToken
		mu.Unlock()
		req, _ := http.NewRequestWithContext(r.Context(), "GET", resource.URL, nil)
		req.Header.Set("Authorization", "Bearer "+raw)
		res, err := hc.Do(req)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		res.Body.Close()
		w.WriteHeader(res.StatusCode)
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if !validSession(w, r) {
			return
		}
		mu.Lock()
		sessionJKT = ""
		resourceToken = ""
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "__Host-delegation", Value: "", MaxAge: -1, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteStrictMode})
		w.WriteHeader(204)
	})
	for route, file := range map[string]string{"/": "index.html", "/callback": "callback.html", "/callback.js": "callback.js", "/app.js": "app.js", "/delegation-runtime.js": "../../sdk/node/dist/browser/delegation-runtime.js"} {
		file := filepath.Join("../../examples/delegation-public", file)
		if route == "/delegation-runtime.js" && os.Getenv("TEST_DELEGATION_NODE_DIST") != "" {
			file = filepath.Join(os.Getenv("TEST_DELEGATION_NODE_DIST"), "delegation-runtime.mjs")
		}
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, file) })
	}
	// Node uses the real management SDK against the same tenant-scoped HTTP handlers.
	mountDelegationIntegration(f)
	nodeCfg, _ := json.Marshal(map[string]string{"base": f.server.URL, "source": f.org.ID.String(), "target": f.other.ID.String(), "binding": f.binding.ID.String(), "trust": f.binding.TrustID.String(), "adminA": f.adminA, "adminB": f.adminB})
	node := exec.CommandContext(ctx, "node", "testdata/delegation-sdk-contract.cjs")
	node.Env = append(os.Environ(), "TEST_DELEGATION_NODE_DIST="+sdkDist)
	node.Stdin = strings.NewReader(string(nodeCfg))
	out, e := node.CombinedOutput()
	require.NoError(t, e, "Node contract: %s", out)
	browserCtx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(browserCtx, python, "../../examples/delegation-public/browser-test.py")
	cfg, _ := json.Marshal(map[string]string{"url": appOrigin, "spki": pin, "email": f.user.Email, "password": f.password})
	cmd.Stdin = strings.NewReader(string(cfg))
	out, e = cmd.CombinedOutput()
	require.NoError(t, e, "Chromium: %s", out)
	t.Log(strings.TrimSpace(string(out)))
	require.Positive(t, hit[0].Load())
	require.Positive(t, hit[1].Load())
	var consents int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_consents WHERE binding_id=$1`, f.binding.ID).Scan(&consents))
	require.Equal(t, 1, consents)
}
func delegationBrowserCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "isolated Clavex browser test"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, e)
	priv, e := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, e)
	cert, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
	require.NoError(t, e)
	cert.Leaf, e = x509.ParseCertificate(der)
	require.NoError(t, e)
	sum := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	return cert, base64.StdEncoding.EncodeToString(sum[:])
}
