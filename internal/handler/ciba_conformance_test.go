package handler

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// SP-02: actual client authentication, creation, automation, poll, and
// independent SQL reads. The issuer, tenant and harness are disposable.
func TestCIBAConformanceLifecycle(t *testing.T) {
	f := vciFixture(t)
	h, client, secret := confidentialWallet(t, f)
	ctx := t.Context()
	_, err := f.pool.Exec(ctx, `UPDATE oidc_clients SET grant_types=ARRAY[$1]::text[] WHERE client_id=$2`, cibaGrantType, client)
	require.NoError(t, err)
	user, err := h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	reader, err := f.pool.Acquire(ctx)
	require.NoError(t, err)
	defer reader.Release()
	h = NewOIDCHandler(h.cfg, securityRuntimePool(t, f.pool), f.h.rdb, f.h.keys)
	key := rand.Text() + rand.Text()
	call := func(fn echo.HandlerFunc, path, slug, credential string, form url.Values) *httptest.ResponseRecorder {
		return walletHTTP(t, f, func(c echo.Context) error {
			c.SetParamValues(slug)
			if credential != "" {
				c.Request().Header.Set(harnessHeader, credential)
			}
			if path != "ciba/automate" {
				c.Request().SetBasicAuth(client, secret)
			}
			return fn(c)
		}, path, form, nil, "", "", nil)
	}
	issue := func(credential string) string {
		t.Helper()
		rec := call(h.BackchannelAuthorize, "bc-authorize", f.org.Slug, credential, url.Values{"scope": {"openid"}, "login_hint": {user.Email}, "binding_message": {"confirmation"}})
		require.Equal(t, 200, rec.Code)
		var v map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &v))
		require.NotEmpty(t, v["auth_req_id"])
		return v["auth_req_id"].(string)
	}
	decide := func(id, slug, credential, action string) int {
		return call(h.ConformanceCIBAAutomate, "ciba/automate", slug, credential, url.Values{"auth_req_id": {id}, "action": {action}}).Code
	}
	observe := func(id, want string) {
		t.Helper()
		var status string
		require.NoError(t, reader.QueryRow(ctx, `SELECT status FROM identity.ciba_requests WHERE auth_req_id=$1 AND org_id=$2 AND client_id=$3 AND user_id=$4`, id, f.org.ID, client, user.ID).Scan(&status))
		require.Equal(t, want, status)
	}
	poll := func(id, want string) {
		t.Helper()
		r := call(h.Token, "token", f.org.Slug, "", url.Values{"grant_type": {cibaGrantType}, "auth_req_id": {id}})
		var result map[string]any
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &result))
		if want == "" {
			require.Equal(t, 200, r.Code, result["error"])
			require.NotEmpty(t, result["access_token"])
			return
		}
		require.Equal(t, want, result["error"])
		require.Empty(t, result["access_token"])
	}
	require.NoError(t, h.StartCIBAConformance(ctx))
	ordinary := issue("")
	require.Equal(t, 404, decide(ordinary, "conformance", key, "allow"))
	observe(ordinary, "pending")
	cfg := &h.cfg.Auth.CIBAConformance
	*cfg = config.CIBAConformanceConfig{Enabled: true, OrgID: uuid.NewString(), ClientIDs: []string{client}, HarnessSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(key))), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
	require.Error(t, h.StartCIBAConformance(ctx))
	cfg.OrgID = f.org.ID.String()
	require.NoError(t, h.StartCIBAConformance(ctx))
	defer h.StopCIBAConformance()
	for _, id := range []string{ordinary, issue("")} {
		require.Equal(t, 404, decide(id, f.org.Slug, key, "allow"))
		observe(id, "pending")
	}
	// The ordinary approval handler remains independent of automation.
	e := echo.New()
	e.POST("/:org_id/:auth_req_id", h.CIBAApprove)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest("POST", "/"+f.org.ID.String()+"/"+ordinary, nil))
	require.Equal(t, 200, rec.Code)
	observe(ordinary, "approved")
	poll(ordinary, "")
	test := issue(key)
	require.Equal(t, 404, decide(test, f.org.Slug, "", "allow"))
	require.Equal(t, 404, decide(test, f.org.Slug, rand.Text()+rand.Text(), "allow"))
	require.Equal(t, 404, decide(test, "conformance", key, "allow"))
	observe(test, "pending")
	require.Equal(t, 200, decide(test, f.org.Slug, key, "allow"))
	require.Equal(t, 404, decide(test, f.org.Slug, key, "deny"))
	observe(test, "approved")
	poll(test, "")
	denied := issue(key)
	require.Equal(t, 200, decide(denied, f.org.Slug, key, "deny"))
	observe(denied, "denied")
	poll(denied, "access_denied")
	expired := issue(key)
	_, err = f.pool.Exec(ctx, `UPDATE identity.ciba_requests SET expires_at=now()-interval '1 second' WHERE auth_req_id=$1`, expired)
	require.NoError(t, err)
	require.Equal(t, 404, decide(expired, f.org.Slug, key, "allow"))
	observe(expired, "pending")
	pending := issue(key)
	approved := issue(key)
	require.Equal(t, 200, decide(approved, f.org.Slug, key, "allow"))
	h.StopCIBAConformance()
	require.Equal(t, 404, decide(pending, f.org.Slug, key, "allow"))
	poll(approved, "invalid_grant")
	observe(approved, "approved")
	cfg.ExpiresAt = time.Now().Add(30 * time.Second).Format(time.RFC3339Nano)
	require.NoError(t, h.StartCIBAConformance(ctx))
	require.Equal(t, 404, decide(pending, f.org.Slug, key, "allow"))
	observe(pending, "pending")
	fresh := issue(key)
	count := func(event string) int {
		var n int
		require.NoError(t, reader.QueryRow(ctx, `SELECT count(*) FROM audit.audit_logs WHERE org_id=$1 AND action=$2 AND resource_id IS NOT NULL AND metadata ? 'harness_fingerprint' AND strpos(metadata::text,$3)=0 AND strpos(metadata::text,$4)=0`, f.org.ID, "ciba.conformance."+event, key, test).Scan(&n))
		return n
	}
	deadline := time.Now().Add(35 * time.Second)
	for count("expired") == 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	require.Equal(t, 1, count("expired"))
	require.Equal(t, 404, decide(fresh, f.org.Slug, key, "allow"))
	observe(fresh, "pending")
	for event, n := range map[string]int{"activated": 2, "admitted": 6, "approved": 2, "denied": 1, "disabled": 1, "refused": 8} {
		require.Equal(t, n, count(event), event)
	}
}

// Exercise signed CIBA requests and private_key_jwt polling. When provisioned,
// the unmodified OpenID callback condition sends the actual allow/deny POST.
func TestCIBASignedTestRun(t *testing.T) {
	f := vciFixture(t)
	h, client, _ := confidentialWallet(t, f)
	ctx := t.Context()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub, err := jwk.FromRaw(priv.PublicKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, "test"))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	keys, err := json.Marshal(set)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET grant_types=ARRAY[$1]::text[],token_endpoint_auth_method='private_key_jwt',jwks=$3 WHERE client_id=$2`, cibaGrantType, client, keys)
	require.NoError(t, err)
	user, err := h.users.Create(ctx, f.org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	h = NewOIDCHandler(h.cfg, securityRuntimePool(t, f.pool), f.h.rdb, f.h.keys)
	key := rand.Text() + rand.Text()
	h.cfg.Auth.CIBAConformance = config.CIBAConformanceConfig{Enabled: true, OrgID: f.org.ID.String(), ClientIDs: []string{client}, HarnessSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(key))), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
	require.NoError(t, h.StartCIBAConformance(ctx))
	defer h.StopCIBAConformance()
	issuer := "https://issuer.example/" + f.org.Slug
	signed := func(audience string, extra map[string]any) string {
		now := time.Now()
		claims := map[string]any{"iss": client, "sub": client, "aud": audience, "iat": now.Unix(), "nbf": now.Add(-time.Second).Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()}
		for k, v := range extra {
			claims[k] = v
		}
		body, err := json.Marshal(claims)
		require.NoError(t, err)
		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.KeyIDKey, "test"))
		raw, err := jws.Sign(body, jws.WithKey(jwa.PS256, priv, jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)
		return string(raw)
	}
	auth := func(path string) url.Values {
		return url.Values{"client_id": {client}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {signed(issuer+"/"+path, nil)}}
	}
	admit := func(fn echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error { c.Request().Header.Set(harnessHeader, key); return fn(c) }
	}
	for _, action := range []string{"allow", "deny"} {
		form := auth("bc-authorize")
		form.Set("request", signed(issuer, map[string]any{"scope": "openid", "client_id": client, "login_hint": user.Email, "binding_message": "test", "acr_values": "0"}))
		rec := walletHTTP(t, f, admit(h.BackchannelAuthorize), "bc-authorize", form, nil, "", "", nil)
		var response map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
		require.Equal(t, 200, rec.Code, response["error_description"])
		id := response["auth_req_id"].(string)
		if cp := os.Getenv("CIBA_SUITE_CP"); cp != "" {
			// A loopback-only test adapter models the isolated harness ingress.
			e := echo.New()
			route := "/" + uuid.NewString()
			e.POST(route+"/:org_slug/ciba/automate", admit(h.ConformanceCIBAAutomate))
			server := httptest.NewServer(e)
			defer server.Close()
			cmd := exec.CommandContext(ctx, "java", "-cp", cp, "Callback")
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
			cmd.Stdin = strings.NewReader(server.URL + route + "/" + f.org.Slug + "/ciba/automate\n" + id + "\n" + action + "\n")
			cmd.Stderr = os.Stderr
			require.NoError(t, cmd.Run())
			t.Log("OpenID CallAutomatedCibaApprovalEndpoint", action)
		} else {
			r := walletHTTP(t, f, admit(h.ConformanceCIBAAutomate), "ciba/automate", url.Values{"auth_req_id": {id}, "action": {action}}, nil, "", "", nil)
			require.Equal(t, 200, r.Code)
			t.Log("local form callback only, external condition not configured")
		}
		cr, err := h.cibaRequests.Get(ctx, id)
		require.NoError(t, err)
		require.Equal(t, map[string]string{"allow": "approved", "deny": "denied"}[action], cr.Status)
		poll := auth("token")
		poll.Set("grant_type", cibaGrantType)
		poll.Set("auth_req_id", id)
		rec = walletHTTP(t, f, h.Token, "token", poll, nil, "", "", nil)
		var result map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
		if action == "allow" {
			require.Equal(t, 200, rec.Code, result["error_description"])
			require.NotEmpty(t, result["access_token"])
			require.Equal(t, "0", cr.ACR)
			msg, err := jws.ParseString(result["id_token"].(string))
			require.NoError(t, err)
			var claims map[string]any
			require.NoError(t, json.Unmarshal(msg.Payload(), &claims))
			require.Equal(t, "0", claims["acr"])
			require.NotContains(t, claims, "verified_claims")
		} else {
			require.Empty(t, cr.ACR)
			require.Equal(t, "access_denied", result["error"])
			require.Empty(t, result["access_token"])
		}
	}
}
