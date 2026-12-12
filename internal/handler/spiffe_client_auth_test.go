package handler

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

func TestSPIFFEClientAuthenticationHTTPAndAuthorityIsolation(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	e := f.server.Config.Handler.(*echo.Echo)
	e.POST("/:org_slug/register", f.handler.Register)
	e.GET("/:org_slug/.well-known/openid-configuration", f.handler.Discovery)
	// Register via real DCR; secret-based authentication must not be emitted.
	id := "spiffe://a5b.lab.invalid/service/test"
	data, _ := json.Marshal(map[string]any{"client_name": "optional-spiffe-client", "redirect_uris": []string{"https://rp.example/callback"}, "grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": spiffe.Method, "spiffe_id": id, "scope": "openid"})
	r, err := f.http.Post(f.server.URL+"/"+f.org.Slug+"/register", "application/json", bytes.NewReader(data))
	require.NoError(t, err)
	var registered map[string]any
	require.NoError(t, json.NewDecoder(r.Body).Decode(&registered))
	require.NoError(t, r.Body.Close())
	require.Equal(t, 201, r.StatusCode)
	require.NotContains(t, registered, "client_secret")
	require.Equal(t, id, registered["spiffe_id"])
	clientID := registered["client_id"].(string)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	k, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, k.Set(jwk.KeyUsageKey, "jwt-svid"))
	require.NoError(t, k.Set(jwk.KeyIDKey, "shared"))
	bundle, err := json.Marshal(map[string]any{"keys": []any{k}})
	require.NoError(t, err)
	p := spiffe.Policy{Version: 1, Revision: uuid.New(), IssuedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), MaxRemainingSeconds: 300, ReplayProfile: "bearer", Authorities: []spiffe.Authority{{ID: "a5b-authority", Domain: "a5b.lab.invalid", Bundle: bundle}}, Bindings: []spiffe.Binding{{OrganizationID: f.org.ID, ClientID: clientID, SPIFFEID: id, AuthorityID: "a5b-authority", Enabled: true}}}
	path := filepath.Join(t.TempDir(), "spiffe-policy.json")
	activate := func() {
		raw, err := json.Marshal(p)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, raw, 0600))
		digest := sha256.Sum256(raw)
		pin := hex.EncodeToString(digest[:])
		f.handler.cfg.Auth.SPIFFEClientAuthFile = path
		f.handler.cfg.Auth.SPIFFEClientAuthSHA256 = pin
		_, err = f.pool.Exec(ctx, `UPDATE identity.organizations SET settings=settings||jsonb_build_object($2::text,$3::text) WHERE id=$1`, f.org.ID, spiffe.TenantPin, pin)
		require.NoError(t, err)
	}
	issuer := "https://issuer.example/" + f.org.Slug
	token := func(sub, aud string) string {
		j := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": sub, "aud": []string{aud}, "exp": time.Now().Add(time.Minute).Unix(), "agent_id": "non-authoritative-label"})
		j.Header["kid"] = "shared"
		raw, err := j.SignedString(key)
		require.NoError(t, err)
		return raw
	}
	valid := token(id, issuer)
	form := func() url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_assertion_type": {spiffe.AssertionType}, "client_assertion": {valid}, "scope": {"openid"}}
	}
	deny := func(recCode int, body string) {
		require.NotEqual(t, 200, recCode)
		require.False(t, strings.Contains(body, `"access_token"`), "denied request emitted a token")
	}
	before := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	deny(before.Code, before.Body.String()) // default disabled
	activate()
	first := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	require.Equal(t, 200, first.Code, first.Body.String())
	var output map[string]any
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &output))
	// Independent JWT verifier and public JWKS fetched over HTTP.
	response, err := f.http.Get(f.server.URL + "/" + f.org.Slug + "/jwks")
	require.NoError(t, err)
	keys, err := jwk.ParseReader(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	parsed, err := jwt.Parse(output["access_token"].(string), func(j *jwt.Token) (any, error) {
		k, ok := keys.LookupKeyID(j.Header["kid"].(string))
		if !ok {
			return nil, spiffe.ErrDenied
		}
		var raw any
		err := k.Raw(&raw)
		return raw, err
	}, jwt.WithValidMethods([]string{"PS256"}), jwt.WithIssuer(issuer), jwt.WithAudience(clientID))
	require.NoError(t, err)
	require.True(t, parsed.Valid)
	require.Equal(t, clientID, parsed.Claims.(jwt.MapClaims)["sub"])
	require.NotContains(t, parsed.Claims.(jwt.MapClaims), "agent_id")
	reused := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	require.Equal(t, 200, reused.Code) // legitimate cached SVID, no jti
	var eventsBefore int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&eventsBefore))
	for _, tc := range []struct {
		name   string
		mutate func(url.Values)
		org    string
	}{
		{name: "wrong tenant", org: f.other.Slug},
		{name: "missing scope", mutate: func(v url.Values) { v.Del("scope") }},
		{name: "unregistered scope", mutate: func(v url.Values) { v.Set("scope", "unregistered-admin-scope") }},
		{name: "unknown client", mutate: func(v url.Values) { v.Set("client_id", "unregistered") }},
		{name: "client identity mismatch", mutate: func(v url.Values) { v.Set("client_assertion", token(id+"2", issuer)) }},
		{name: "wrong trust domain", mutate: func(v url.Values) {
			v.Set("client_assertion", token("spiffe://other.lab.invalid/service/test", issuer))
		}},
		{name: "token endpoint is not audience", mutate: func(v url.Values) { v.Set("client_assertion", token(id, issuer+"/token")) }},
		{name: "unknown assertion type", mutate: func(v url.Values) { v.Set("client_assertion_type", "unregistered-profile") }},
		{name: "private key jwt confusion", mutate: func(v url.Values) {
			v.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		}},
		{name: "client secret fallback", mutate: func(v url.Values) { v.Set("client_secret", "not-a-substitute") }},
		{name: "unsupported grant", mutate: func(v url.Values) { v.Set("grant_type", "authorization_code"); v.Set("code", "not-issued") }},
		{name: "RFC8693 actor elevation", mutate: func(v url.Values) {
			v.Set("grant_type", tokenExchangeGrantType)
			v.Set("subject_token", valid)
			v.Set("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
		}},
		{name: "duplicate client ID", mutate: func(v url.Values) { v.Add("client_id", clientID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := form()
			if tc.mutate != nil {
				tc.mutate(v)
			}
			org := tc.org
			if org == "" {
				org = f.org.Slug
			}
			res := f.call(t, "POST", "/"+org+"/token", v)
			deny(res.Code, res.Body.String())
			var n int
			var a, b bool
			require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&n))
			require.Equal(t, eventsBefore, n)
			require.NoError(t, f.pool.QueryRow(ctx, `SELECT approved_a,approved_b FROM identity.delegation_binding_versions WHERE binding_id=$1 AND version=1`, f.binding.ID).Scan(&a, &b))
			require.False(t, a)
			require.False(t, b)
		})
	}
	// A header alone never authenticates the registered SVID client.
	headerRequest, err := http.NewRequest("POST", f.server.URL+"/"+f.org.Slug+"/token", strings.NewReader(url.Values{"client_id": {clientID}, "grant_type": {"client_credentials"}, "scope": {"openid"}}.Encode()))
	require.NoError(t, err)
	headerRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	headerRequest.Header.Set("X-SPIFFE-ID", id)
	headerResponse, err := f.http.Do(headerRequest)
	require.NoError(t, err)
	require.NotEqual(t, 200, headerResponse.StatusCode)
	require.NoError(t, headerResponse.Body.Close())
	// Management and source parent paths are not authenticated by this credential.
	e.POST("/svid-management/:org_id/:binding_id", f.handler.DelegationBindingChange, middleware.RequireAdminJWT(f.handler.cfg), middleware.RequireOrgAccess())
	req, err := http.NewRequest("POST", f.server.URL+"/svid-management/"+f.org.ID.String()+"/"+f.binding.ID.String(), nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+valid)
	req.Header.Set("X-SPIFFE-ID", id)
	res, err := f.http.Do(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	require.Equal(t, 401, res.StatusCode)
	// A registered confidential source still cannot use an SVID as user parent.
	parentDenied := f.source(t, "/delegation/intents", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {valid}, "duration_seconds": {"600"}, "scope": {"read"}})
	deny(parentDenied.Code, parentDenied.Body.String())
	// An unconfigured public issuer must not fall back to request/proxy headers.
	originalIssuer := f.handler.cfg.Auth.IssuerBase
	f.handler.cfg.Auth.IssuerBase = ""
	missingIssuer := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	deny(missingIssuer.Code, missingIssuer.Body.String())
	f.handler.cfg.Auth.IssuerBase = originalIssuer
	// Required trust unavailable; no stale copy retained.
	require.NoError(t, os.Remove(path))
	noTrust := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	deny(noTrust.Code, noTrust.Body.String())
	activate()
	// Other replica's mismatched pin cannot admit its local material.
	original := f.handler.cfg.Auth.SPIFFEClientAuthSHA256
	f.handler.cfg.Auth.SPIFFEClientAuthSHA256 = hex.EncodeToString(make([]byte, 32))
	badPin := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	deny(badPin.Code, badPin.Body.String())
	f.handler.cfg.Auth.SPIFFEClientAuthSHA256 = original
	p.Authorities[0].Bundle = json.RawMessage(`{"keys":[]}`)
	activate()
	removed := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	deny(removed.Code, removed.Body.String())
	p.Authorities[0].Bundle = bundle
	p.Bindings[0].Enabled = false
	activate()
	disabled := f.call(t, "POST", "/"+f.org.Slug+"/token", form())
	deny(disabled.Code, disabled.Body.String())
	var n int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_events WHERE binding_id=$1`, f.binding.ID).Scan(&n))
	require.Equal(t, eventsBefore, n)
	for _, table := range []string{"delegation_consents", "delegation_grants", "delegation_proofs"} {
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.`+table+` WHERE binding_id=$1`, f.binding.ID).Scan(&n))
		require.Zero(t, n)
	}
}
