package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	independent "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

type delegationFixture struct {
	crossOrgHTTP
	aKey, bKey     *rsa.PrivateKey
	gate           delegation.Gate
	binding        delegation.Binding
	adminA, adminB string
}

func newDelegationFixture(t *testing.T) *delegationFixture {
	t.Helper()
	return newRestrictedLoginFixture(t, true)
}

// A browser login needs the real restricted handler and client keys, but
// does not need a delegation binding or maintenance-owner teardown rights.
func newRestrictedLoginFixture(t *testing.T, withDelegation bool) *delegationFixture {
	t.Helper()
	// Admit the existing restricted-role fixture before creating organizations,
	// bcrypt passwords and keys. Missing authority must not consume resources
	// or mutate SQL only to reach the same existing skip later.
	runtimeDSN := os.Getenv("TEST_DATABASE_URL_RUNTIME")
	if runtimeDSN == "" {
		t.Skip("restricted delegation runtime login required; SKIP is not PASS")
	}
	f := &delegationFixture{crossOrgHTTP: newCrossOrgHTTP(t)}
	ctx := context.Background()
	if withDelegation {
		// Cleanup is scoped to this fixture; never touches other worktrees/services.
		t.Cleanup(func() {
			for _, table := range []string{"delegation_events", "delegation_proofs", "delegation_intents", "delegation_grants", "delegation_consents", "delegation_binding_versions"} {
				_, e := f.pool.Exec(ctx, `DELETE FROM identity.`+table+` WHERE binding_id IN (SELECT b.id FROM identity.delegation_bindings b JOIN identity.cross_org_trusts tr ON tr.id=b.trust_id WHERE tr.source_org_id=$1)`, f.org.ID)
				require.NoError(t, e)
			}
			_, e := f.pool.Exec(ctx, `DELETE FROM identity.delegation_bindings WHERE trust_id IN (SELECT id FROM identity.cross_org_trusts WHERE source_org_id=$1)`, f.org.ID)
			require.NoError(t, e)
		})
	}
	f.handler.cfg.Auth.AdminSecret = "a2d2-isolated-admin-test-signing-secret"
	f.gate = delegation.Gate{Enabled: true, InstallationID: uuid.New(), Lineage: uuid.New(), Epoch: uuid.NewString(), NotBefore: time.Now().Add(-time.Hour).Truncate(time.Second)}
	f.handler.cfg.Auth.DelegationGateFile = filepath.Join(t.TempDir(), "gate.json")
	runtimeConfig, err := pgxpool.ParseConfig(runtimeDSN)
	require.NoError(t, err)
	runtimeConfig.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	runtimePool, err := pgxpool.NewWithConfig(ctx, runtimeConfig)
	require.NoError(t, err)
	t.Cleanup(runtimePool.Close)
	runtimeHandler := NewOIDCHandler(f.handler.cfg, runtimePool, f.handler.rdb, f.handler.tc.Keys)
	runtimeHandler.WithOrgSigners(oidc.NewOrgSignerCacheFromKEK(runtimePool, [32]byte{91}, f.handler.tc.Keys))
	f.installHandler(runtimeHandler)
	if withDelegation {
		f.writeGate(t, f.gate)
	}

	for _, pair := range []struct {
		cl  *models.OIDCClient
		key **rsa.PrivateKey
	}{{f.client, &f.aKey}, {f.b, &f.bKey}} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		*pair.key = key
		public, err := jwk.FromRaw(&key.PublicKey)
		require.NoError(t, err)
		require.NoError(t, public.Set(jwk.KeyIDKey, "client-key"))
		require.NoError(t, public.Set(jwk.AlgorithmKey, jwa.PS256))
		set := jwk.NewSet()
		require.NoError(t, set.AddKey(public))
		data, err := json.Marshal(set)
		require.NoError(t, err)
		_, err = f.pool.Exec(ctx, `UPDATE oidc_clients SET token_endpoint_auth_method='private_key_jwt',jwks=$2,access_token_ttl=30,refresh_token_ttl=3600 WHERE client_id=$1`, pair.cl.ClientID, data)
		require.NoError(t, err)
	}
	if !withDelegation {
		return f
	}
	f.adminA = f.adminToken(t, f.org, false, nil)
	f.adminB = f.adminToken(t, f.other, false, nil)
	tr, err := f.handler.crossOrgTrusts.Create(ctx, f.org.ID, f.other.ID, []string{"read", "write"}, []string{f.b.ClientID}, nil, false, "test")
	require.NoError(t, err)
	spec := delegation.Spec{SourceClient: f.client.ClientID, ActorClient: f.b.ClientID, Resource: f.b.ClientID, Scopes: []string{"read"}, ExpiresAt: time.Now().Add(time.Hour).Truncate(time.Second), MaxTokenTTL: 4, ProofTTL: 30, MaxGrantTTL: 600, AuthorityMode: delegation.FreshParent, AuthorizationBasis: delegation.UserConsent}
	rec := f.adminCall(t, "", f.adminA, f.org, 0, map[string]any{"trust_id": tr.ID, "spec": spec})
	require.Equal(t, 201, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &f.binding))
	return f
}

// installHandler rebinds the fixture routes to a fresh handler rather than
// copying mutexes/caches from a live OIDCHandler. Call only during fixture setup.
func (f *delegationFixture) installHandler(h *OIDCHandler) {
	f.handler = h
	e := f.server.Config.Handler.(*echo.Echo)
	e.GET("/:org_slug/authorize", h.Authorize)
	e.POST("/:org_slug/authorize", h.AuthorizeSubmit)
	e.POST("/:org_slug/token", h.Token)
	e.GET("/:org_slug/jwks", h.JWKS)
	e.GET("/:org_slug/userinfo", h.UserInfo)
	e.GET("/:org_slug/authorize/resume", h.AuthorizeResume)
	e.POST("/:org_slug/delegation/intents", f.handler.DelegationIntentCreate)
	e.POST("/:org_slug/delegation/intents/:intent_id/status", f.handler.DelegationIntentStatus)
	e.GET("/:org_slug/delegation/consent/:intent_id", f.handler.DelegationConsent)
	e.POST("/:org_slug/delegation/consent/:intent_id", f.handler.DelegationConsent)
	e.POST("/:org_slug/delegation/assertions", f.handler.DelegationAssertion)
	e.POST("/:org_slug/delegation/revoke", f.handler.DelegationGrantRevoke)
	e.GET("/:org_slug/delegation/grants/:grant_id", f.handler.DelegationUserGrant)
	e.POST("/:org_slug/delegation/grants/:grant_id", f.handler.DelegationUserGrant)
	admin := e.Group("/api/v1/organizations/:org_id/delegation-bindings", middleware.RequireAdminJWT(f.handler.cfg), middleware.RequireOrgAccess(), middleware.RequireResourcePermission("security"))
	admin.POST("", f.handler.DelegationBindingCreate)
	admin.POST("/:binding_id/:action", f.handler.DelegationBindingChange)
}

func (f *delegationFixture) writeGate(t *testing.T, g delegation.Gate) {
	t.Helper()
	info, err := f.handler.rdb.Info(context.Background(), "server").Result()
	require.NoError(t, err)
	run := ""
	for _, line := range strings.Split(info, "\n") {
		if strings.HasPrefix(line, "run_id:") {
			run = strings.TrimSpace(strings.TrimPrefix(line, "run_id:"))
		}
	}
	marker := run + ":" + g.InstallationID.String()
	require.NoError(t, f.handler.rdb.Set(context.Background(), "delegation:continuity:"+g.InstallationID.String(), marker, 0).Err())
	state := "ACTIVE"
	if !g.Enabled {
		state = "CLOSING"
	}
	_, err = f.pool.Exec(context.Background(), `INSERT INTO identity.delegation_fences(installation_id,security_domain,lineage,epoch,state,not_before,redis_marker) VALUES($1,'cross-org-delegation',$2,$3,$4,$5,$6) ON CONFLICT(installation_id) DO UPDATE SET lineage=excluded.lineage,epoch=excluded.epoch,state=excluded.state,not_before=excluded.not_before,redis_marker=excluded.redis_marker`, g.InstallationID, g.Lineage, g.Epoch, state, g.NotBefore, marker)
	require.NoError(t, err)
	b, e := json.Marshal(g)
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(f.handler.cfg.Auth.DelegationGateFile, b, 0600))
}
func (f *delegationFixture) adminToken(t *testing.T, org *models.Organization, super bool, permissions []string) string {
	t.Helper()
	claims := middleware.Claims{RegisteredClaims: independent.RegisteredClaims{Subject: uuid.NewString(), ExpiresAt: independent.NewNumericDate(time.Now().Add(time.Hour))}, OrgID: org.ID.String(), IsAdmin: true, IsSuperAdmin: super, Permissions: permissions}
	raw, e := independent.NewWithClaims(independent.SigningMethodHS256, claims).SignedString([]byte(f.handler.cfg.Auth.AdminSecret))
	require.NoError(t, e)
	return raw
}
func (f *delegationFixture) adminCall(t *testing.T, action, token string, org *models.Organization, version int, body any) *httptest.ResponseRecorder {
	t.Helper()
	path := "/api/v1/organizations/" + org.ID.String() + "/delegation-bindings"
	if action != "" {
		path += "/" + f.binding.ID.String() + "/" + action
	}
	data, e := json.Marshal(body)
	require.NoError(t, e)
	req, e := http.NewRequest("POST", f.server.URL+path, bytes.NewReader(data))
	require.NoError(t, e)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if version > 0 {
		req.Header.Set("If-Match", fmt.Sprintf(`"%d"`, version))
	}
	res, e := f.http.Do(req)
	require.NoError(t, e)
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	require.NoError(t, e)
	out := httptest.NewRecorder()
	out.Code = res.StatusCode
	out.Body.Write(b)
	out.Header().Set("ETag", res.Header.Get("ETag"))
	return out
}
func (f *delegationFixture) authForm(t *testing.T, org *models.Organization, cl *models.OIDCClient, form url.Values) url.Values {
	t.Helper()
	key := f.aKey
	if org.ID == f.other.ID {
		key = f.bKey
	}
	assertion, e := jwt.NewBuilder().Issuer(cl.ClientID).Subject(cl.ClientID).Audience([]string{"https://issuer.example/" + org.Slug}).IssuedAt(time.Now().Add(-time.Second)).Expiration(time.Now().Add(60 * time.Second)).JwtID(uuid.NewString()).Build()
	require.NoError(t, e)
	raw, e := jwt.Sign(assertion, jwt.WithKey(jwa.PS256, key))
	require.NoError(t, e)
	form.Set("client_id", cl.ClientID)
	form.Set("client_assertion", string(raw))
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	return form
}
func (f *delegationFixture) source(t *testing.T, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	return f.call(t, "POST", "/"+f.org.Slug+path, f.authForm(t, f.org, f.client, form), cookies...)
}
func (f *delegationFixture) loginConfidential(t *testing.T) (oidc.TokenSet, []*http.Cookie) {
	t.Helper()
	rec := f.authorize(t, f.org, f.client.ClientID, "")
	require.Equal(t, 200, rec.Code)
	_, tail, ok := strings.Cut(rec.Body.String(), `name="login_session_id" value="`)
	require.True(t, ok)
	sid, _, _ := strings.Cut(tail, `"`)
	rec = f.call(t, "POST", "/"+f.org.Slug+"/authorize", url.Values{"login_session_id": {sid}, "email": {f.user.Email}, "password": {f.password}})
	require.Equal(t, 302, rec.Code, rec.Body.String())
	cookies := rec.Result().Cookies()
	loc, e := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, e)
	rec = f.source(t, "/token", url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {"https://rp.example/callback"}, "code": {loc.Query().Get("code")}, "code_verifier": {strings.Repeat("v", 64)}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var tok oidc.TokenSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tok))
	return tok, cookies
}
func (f *delegationFixture) approve(t *testing.T) {
	t.Helper()
	for _, a := range []struct {
		o     *models.Organization
		token string
	}{{f.org, f.adminA}, {f.other, f.adminB}} {
		rec := f.adminCall(t, "approve", a.token, a.o, f.binding.Version, nil)
		require.Equal(t, 200, rec.Code, rec.Body.String())
	}
}
func (f *delegationFixture) consent(t *testing.T, parent string, cookies []*http.Cookie) uuid.UUID {
	t.Helper()
	rec := f.source(t, "/delegation/intents", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {parent}, "duration_seconds": {"600"}, "scope": {"read"}})
	require.Equal(t, 201, rec.Code, rec.Body.String())
	var out struct {
		IntentID uuid.UUID `json:"intent_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	path := "/" + f.org.Slug + "/delegation/consent/" + out.IntentID.String()
	rec = f.call(t, "GET", path, nil, cookies...)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	_, tail, ok := strings.Cut(rec.Body.String(), `name="csrf" value="`)
	require.True(t, ok)
	csrf, _, _ := strings.Cut(tail, `"`)
	rec = f.call(t, "POST", path, url.Values{"csrf": {csrf}, "decision": {"approve"}}, cookies...)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	rec = f.source(t, "/delegation/intents/"+out.IntentID.String()+"/status", url.Values{})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var status struct {
		GrantID uuid.UUID `json:"grant_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &status))
	require.NotEqual(t, uuid.Nil, status.GrantID)
	return status.GrantID
}
func (f *delegationFixture) proof(t *testing.T, parent string, grant uuid.UUID) string {
	t.Helper()
	rec := f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {parent}, "scope": {"read"}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	var out struct {
		Assertion string `json:"delegation_assertion"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.NotEmpty(t, out.Assertion)
	f.independentProof(t, out.Assertion)
	return out.Assertion
}
func (f *delegationFixture) redeem(t *testing.T, proof string) *httptest.ResponseRecorder {
	form := url.Values{"grant_type": {tokenExchangeGrantType}, "subject_token_type": {delegation.SubjectTokenType}, "subject_token": {proof}, "audience": {f.b.ClientID}, "scope": {"read"}}
	return f.call(t, "POST", "/"+f.other.Slug+"/token", f.authForm(t, f.other, f.b, form))
}
func TestDelegationFreshParentRealHTTPAndRenewal(t *testing.T) {
	f := newDelegationFixture(t)
	tokens, cookies := f.loginConfidential(t)
	f.verified(t, tokens.AccessToken, f.org, f.client.ClientID)
	// Legacy trust is insufficient until both approvals and explicit consent.
	denied := f.source(t, "/delegation/intents", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {tokens.AccessToken}, "duration_seconds": {"600"}, "scope": {"read"}})
	assertDelegationRejected(t, denied)
	f.approve(t)
	assertDelegationRejected(t, f.source(t, "/delegation/intents?scope=read", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {tokens.AccessToken}, "duration_seconds": {"600"}}))
	grant := f.consent(t, tokens.AccessToken, cookies)
	var originalGrantExpiry, originalConsentExpiry time.Time
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT h.expires_at,g.expires_at FROM identity.delegation_grants h JOIN identity.delegation_consents g ON g.id=h.consent_id WHERE h.id=$1`, grant).Scan(&originalGrantExpiry, &originalConsentExpiry))
	proof := f.proof(t, tokens.AccessToken, grant)
	out := exchangeOutput(t, f.redeem(t, proof))
	claims := f.verified(t, out.AccessToken, f.other, f.b.ClientID)
	require.Equal(t, f.expectedExternalSubject(), claims["sub"])
	require.Equal(t, f.other.ID.String(), claims["org_id"])
	require.Equal(t, f.b.ClientID, claims["azp"])
	require.Equal(t, f.b.ClientID, claims["act"].(map[string]any)["sub"])
	require.NotContains(t, claims, "realm_access")
	require.NotContains(t, claims, "email")
	require.NotContains(t, claims, "groups")
	// Real HTTP resource boundary checks independent signature/JWKS, actor,
	// external subject, issuer, audience and scope, not just an issuance response.
	resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		c := f.verifyResource(raw)
		if c == nil {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(204)
	}))
	defer resource.Close()
	callResource := func(raw string) int {
		req, e := http.NewRequest("GET", resource.URL, nil)
		require.NoError(t, e)
		req.Header.Set("Authorization", "Bearer "+raw)
		res, e := http.DefaultClient.Do(req)
		require.NoError(t, e)
		res.Body.Close()
		return res.StatusCode
	}
	require.Equal(t, 204, callResource(out.AccessToken))
	require.Equal(t, 401, callResource(tokens.AccessToken))
	assertDelegationRejected(t, f.redeem(t, proof))
	// Normal refresh changes parent JTI, does not change the consent/H deadline.
	time.Sleep(5 * time.Second)
	require.Equal(t, 401, callResource(out.AccessToken))
	refreshed := f.source(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}})
	require.Equal(t, 200, refreshed.Code, refreshed.Body.String())
	var next oidc.TokenSet
	require.NoError(t, json.Unmarshal(refreshed.Body.Bytes(), &next))
	old := f.verified(t, tokens.AccessToken, f.org, f.client.ClientID)
	newClaims := f.verified(t, next.AccessToken, f.org, f.client.ClientID)
	require.NotEqual(t, old["jti"], newClaims["jti"])
	proof2 := f.proof(t, next.AccessToken, grant)
	out2 := exchangeOutput(t, f.redeem(t, proof2))
	require.Equal(t, 204, callResource(out2.AccessToken))
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_consents WHERE binding_id=$1`, f.binding.ID).Scan(&count))
	require.Equal(t, 1, count)
	var renewedGrantExpiry, renewedConsentExpiry time.Time
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT h.expires_at,g.expires_at FROM identity.delegation_grants h JOIN identity.delegation_consents g ON g.id=h.consent_id WHERE h.id=$1`, grant).Scan(&renewedGrantExpiry, &renewedConsentExpiry))
	require.Equal(t, originalGrantExpiry, renewedGrantExpiry)
	require.Equal(t, originalConsentExpiry, renewedConsentExpiry)
	// Proof issuer namespace cannot enter the normal API token verifier.
	tc, e := f.handler.verificationTC(context.Background(), "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, e)
	_, _, _, e = tc.VerifyAccessToken(proof2)
	require.Error(t, e)
	// Concurrent redemption consumes exactly once, with no tokens on losers.
	proof3 := f.proof(t, next.AccessToken, grant)
	var wg sync.WaitGroup
	codes := make(chan int, 4)
	for n := 0; n < 4; n++ {
		form := f.authForm(t, f.other, f.b, url.Values{"grant_type": {tokenExchangeGrantType}, "subject_token_type": {delegation.SubjectTokenType}, "subject_token": {proof3}, "audience": {f.b.ClientID}, "scope": {"read"}})
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := f.call(t, "POST", "/"+f.other.Slug+"/token", form)
			if rec.Code != 200 {
				require.NotContains(t, rec.Body.String(), "access_token")
			}
			codes <- rec.Code
		}()
	}
	wg.Wait()
	close(codes)
	success := 0
	for code := range codes {
		if code == 200 {
			success++
		}
	}
	require.Equal(t, 1, success)
}
func (f *delegationFixture) expectedExternalSubject() string {
	tuple, _ := json.Marshal([]string{f.org.ID.String(), "https://issuer.example/" + f.org.Slug, f.user.ID.String()})
	sum := sha256.Sum256(tuple)
	return fmt.Sprintf("external:%x", sum)
}
func (f *delegationFixture) verifyResource(raw string) independent.MapClaims {
	// Fetch actual HTTP JWKS each time; no test emitter private key is used.
	res, e := f.http.Get(f.server.URL + "/" + f.other.Slug + "/jwks")
	if e != nil {
		return nil
	}
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	if e != nil {
		return nil
	}
	set, e := jwk.Parse(b)
	if e != nil {
		return nil
	}
	tok, e := independent.Parse(raw, func(t *independent.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k, ok := set.LookupKeyID(kid)
		if !ok {
			return nil, fmt.Errorf("kid unavailable")
		}
		var public rsa.PublicKey
		if e := k.Raw(&public); e != nil {
			return nil, e
		}
		return &public, nil
	}, independent.WithValidMethods([]string{"PS256"}), independent.WithIssuer("https://issuer.example/"+f.other.Slug), independent.WithAudience(f.b.ClientID), independent.WithExpirationRequired())
	if e != nil || !tok.Valid {
		return nil
	}
	c := tok.Claims.(independent.MapClaims)
	act, ok := c["act"].(map[string]any)
	if !ok || act["sub"] != f.b.ClientID || c["azp"] != f.b.ClientID || c["org_id"] != f.other.ID.String() || fmt.Sprint(c["sub"]) != f.expectedExternalSubject() || c["scope"] != "read" {
		return nil
	}
	return c
}

func TestDelegationAdministrationAndVersionLifecycle(t *testing.T) {
	f := newDelegationFixture(t)
	assertDelegationRejected(t, f.adminCall(t, "approve", f.adminA, f.other, 1, nil))
	assertDelegationRejected(t, f.adminCall(t, "approve", f.adminToken(t, f.org, true, nil), f.org, 1, nil))
	assertDelegationRejected(t, f.adminCall(t, "approve", f.adminToken(t, f.org, false, []string{"security:read"}), f.org, 1, nil))
	require.Equal(t, 428, f.adminCall(t, "approve", f.adminA, f.org, 0, nil).Code)
	f.approve(t)
	require.Equal(t, 412, f.adminCall(t, "approve", f.adminA, f.org, 999, nil).Code)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	proof := f.proof(t, tokens.AccessToken, gid)
	require.Equal(t, 200, f.adminCall(t, "revoke", f.adminB, f.other, 1, nil).Code)
	assertDelegationRejected(t, f.redeem(t, proof))
	assertDelegationRejected(t, f.adminCall(t, "approve", f.adminA, f.org, 1, nil))
	rec := f.adminCall(t, "update", f.adminA, f.org, 1, f.binding.Spec)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &f.binding))
	require.Equal(t, 2, f.binding.Version)
	require.False(t, f.binding.ApprovedA)
	require.False(t, f.binding.ApprovedB)
	// No delete/recreate, same binding/trust IDs and complete version history.
	f.approve(t)
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_binding_versions WHERE binding_id=$1`, f.binding.ID).Scan(&count))
	require.Equal(t, 2, count)
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {gid.String()}, "parent_token": {tokens.AccessToken}, "scope": {"read"}}))
	// Unimplemented future values are errors, never aliases/defaults.
	spec := f.binding.Spec
	spec.AuthorityMode = "grant_backed_offline"
	assertDelegationRejected(t, f.adminCall(t, "update", f.adminA, f.org, 2, spec))
	spec = f.binding.Spec
	spec.AuthorizationBasis = "admin_pre_authorized"
	assertDelegationRejected(t, f.adminCall(t, "update", f.adminA, f.org, 2, spec))
}
func TestDelegationConsentDoesNotFollowLoginAndCSRF(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	rec := f.source(t, "/delegation/intents", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {tokens.AccessToken}, "duration_seconds": {"600"}, "scope": {"read"}})
	require.Equal(t, 201, rec.Code, rec.Body.String())
	var body struct {
		ID uuid.UUID `json:"intent_id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	path := "/" + f.org.Slug + "/delegation/consent/" + body.ID.String()
	originalStore := f.handler.store
	for _, bad := range []*session.Store{nil, session.NewStore(nil)} {
		f.handler.store = bad
		assertDelegationRejected(t, f.call(t, "GET", path, nil, cookies...))
	}
	f.handler.store = originalStore
	assertDelegationRejected(t, f.call(t, "GET", path, nil))
	assertDelegationRejected(t, f.call(t, "POST", path, url.Values{"decision": {"approve"}, "csrf": {"invented"}}, cookies...))
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_grants WHERE binding_id=$1`, f.binding.ID).Scan(&count))
	require.Zero(t, count)
	rec = f.call(t, "GET", path, nil, cookies...)
	require.Equal(t, 200, rec.Code)
	_, tail, ok := strings.Cut(rec.Body.String(), `name="csrf" value="`)
	require.True(t, ok)
	csrf, _, _ := strings.Cut(tail, `"`)
	rec = f.call(t, "POST", path, url.Values{"decision": {"deny"}, "csrf": {csrf}}, cookies...)
	require.Equal(t, 200, rec.Code)
	assertDelegationRejected(t, f.call(t, "POST", path, url.Values{"decision": {"approve"}, "csrf": {csrf}}, cookies...))
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_grants WHERE binding_id=$1`, f.binding.ID).Scan(&count))
	require.Zero(t, count)
}
func TestDelegationRedemptionNegativeBoundaries(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	for _, tc := range []struct {
		name   string
		modify func(url.Values)
	}{
		{"wrong audience", func(v url.Values) { v.Set("audience", f.client.ClientID) }},
		{"scope escalation", func(v url.Values) { v.Set("scope", "read write") }},
		{"actor supplied", func(v url.Values) { v.Set("actor_token", "anything") }},
		{"actor type supplied", func(v url.Values) { v.Set("actor_token_type", "anything") }},
		{"resource substitution", func(v url.Values) { v.Set("resource", "urn:clavex:org:"+f.org.Slug) }},
		{"unsupported output", func(v url.Values) { v.Set("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token") }},
		{"multiple audiences", func(v url.Values) { v.Add("audience", f.client.ClientID) }},
		{"offline mode", func(v url.Values) { v.Set("authority_mode", "grant_backed_offline") }},
		{"admin basis", func(v url.Values) { v.Set("authorization_basis", "admin_pre_authorized") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.proof(t, tokens.AccessToken, gid)
			v := url.Values{"grant_type": {tokenExchangeGrantType}, "subject_token_type": {delegation.SubjectTokenType}, "subject_token": {p}, "audience": {f.b.ClientID}, "scope": {"read"}}
			tc.modify(v)
			assertDelegationRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", f.authForm(t, f.other, f.b, v)))
		})
	}
	for _, tc := range []struct {
		name, query, restore string
		args                 []any
	}{
		{"user disabled", `UPDATE users SET is_active=false WHERE id=$1`, `UPDATE users SET is_active=true WHERE id=$1`, []any{f.user.ID}},
		{"source tenant disabled", `UPDATE organizations SET is_active=false WHERE id=$1`, `UPDATE organizations SET is_active=true WHERE id=$1`, []any{f.org.ID}},
		{"target tenant disabled", `UPDATE organizations SET is_active=false WHERE id=$1`, `UPDATE organizations SET is_active=true WHERE id=$1`, []any{f.other.ID}},
		{"source client disabled", `UPDATE oidc_clients SET is_active=false WHERE client_id=$1`, `UPDATE oidc_clients SET is_active=true WHERE client_id=$1`, []any{f.client.ClientID}},
		{"actor disabled", `UPDATE oidc_clients SET is_active=false WHERE client_id=$1`, `UPDATE oidc_clients SET is_active=true WHERE client_id=$1`, []any{f.b.ClientID}},
		{"grant revoked", `UPDATE identity.delegation_grants SET revoked_at=now() WHERE id=$1`, `UPDATE identity.delegation_grants SET revoked_at=NULL WHERE id=$1`, []any{gid}},
		{"consent revoked", `UPDATE identity.delegation_consents SET revoked_at=now() WHERE id=(SELECT consent_id FROM identity.delegation_grants WHERE id=$1)`, `UPDATE identity.delegation_consents SET revoked_at=NULL WHERE id=(SELECT consent_id FROM identity.delegation_grants WHERE id=$1)`, []any{gid}},
		{"trust revoked", `UPDATE cross_org_trusts SET is_active=false WHERE id=$1`, `UPDATE cross_org_trusts SET is_active=true WHERE id=$1`, []any{f.binding.TrustID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := f.proof(t, tokens.AccessToken, gid)
			_, e := f.pool.Exec(context.Background(), tc.query, tc.args...)
			require.NoError(t, e)
			defer func() { _, e := f.pool.Exec(context.Background(), tc.restore, tc.args...); require.NoError(t, e) }()
			assertDelegationRejected(t, f.redeem(t, p))
		})
	}
	// Unauthorised caller A cannot redeem B's proof on A's endpoint.
	p := f.proof(t, tokens.AccessToken, gid)
	assertDelegationRejected(t, f.source(t, "/token", url.Values{"grant_type": {tokenExchangeGrantType}, "subject_token_type": {delegation.SubjectTokenType}, "subject_token": {p}, "audience": {f.b.ClientID}}))
	// Same proof forwarded under the legacy type remains rejected by A2b.
	v := f.authForm(t, f.other, f.b, url.Values{"grant_type": {tokenExchangeGrantType}, "subject_token_type": {oidc.ExchangeAccessTokenType}, "subject_token": {p}, "resource": {"urn:clavex:org:" + f.org.Slug}, "audience": {f.b.ClientID}})
	assertDelegationRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", v))
	// Expiry and revocation of the current parent prevent both new proof issuance
	// and redemption, even though G/H remain valid.
	rawTC, e := f.handler.verificationTC(context.Background(), "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, e)
	_, jti, expiry, e := rawTC.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, e)
	require.NoError(t, f.handler.store.RevokeToken(context.Background(), jti, time.Until(expiry)))
	assertDelegationRejected(t, f.redeem(t, p))
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {gid.String()}, "parent_token": {tokens.AccessToken}, "scope": {"read"}}))
}
func TestDelegationRecoveryEpochAndRotation(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	proof := f.proof(t, tokens.AccessToken, gid)
	_, e := f.handler.orgSigners.RotateForOrg(context.Background(), f.org.ID)
	require.NoError(t, e)
	_, e = f.handler.orgSigners.RotateForOrg(context.Background(), f.other.ID)
	require.NoError(t, e)
	out := exchangeOutput(t, f.redeem(t, proof))
	f.verified(t, out.AccessToken, f.other, f.b.ClientID)
	beforeRestore := f.proof(t, tokens.AccessToken, gid)
	quarantine := f.gate
	quarantine.Enabled = false
	f.writeGate(t, quarantine)
	assertDelegationRejected(t, f.redeem(t, beforeRestore))
	// Simulate restored SQL retaining original epoch, unrevoked G/H/approvals and
	// an unconsumed proof: independent epoch, not restored SQL, rejects it.
	recovered := f.gate
	recovered.Epoch = uuid.NewString()
	recovered.NotBefore = time.Now().Add(time.Second).Truncate(time.Second)
	time.Sleep(2 * time.Second)
	f.writeGate(t, recovered)
	assertDelegationRejected(t, f.redeem(t, beforeRestore))
	assertDelegationRejected(t, f.adminCall(t, "approve", f.adminA, f.org, 1, nil))
	rec := f.adminCall(t, "update", f.adminA, f.org, 1, f.binding.Spec)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &f.binding))
	f.approve(t)
	// New iat from an old refresh grant is not a post-recovery authentication.
	refreshed := f.source(t, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.RefreshToken}})
	require.Equal(t, 200, refreshed.Code, refreshed.Body.String())
	var next oidc.TokenSet
	require.NoError(t, json.Unmarshal(refreshed.Body.Bytes(), &next))
	assertDelegationRejected(t, f.source(t, "/delegation/intents", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {next.AccessToken}, "duration_seconds": {"600"}, "scope": {"read"}}))
	fresh, newCookies := f.loginConfidential(t)
	newGrant := f.consent(t, fresh.AccessToken, newCookies)
	exchangeOutput(t, f.redeem(t, f.proof(t, fresh.AccessToken, newGrant)))
}

func assertDelegationRejected(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assertM2MRejected(t, rec)
	require.NotContains(t, rec.Body.String(), `"delegation_assertion"`)
}
func (f *delegationFixture) independentProof(t *testing.T, raw string) {
	t.Helper()
	rec := f.call(t, "GET", "/"+f.org.Slug+"/jwks", nil)
	require.Equal(t, 200, rec.Code)
	set, e := jwk.Parse(rec.Body.Bytes())
	require.NoError(t, e)
	tok, e := independent.Parse(raw, func(tok *independent.Token) (any, error) {
		if tok.Header["typ"] != delegation.ProofType {
			return nil, fmt.Errorf("wrong typ")
		}
		kid, _ := tok.Header["kid"].(string)
		k, ok := set.LookupKeyID(kid)
		if !ok {
			return nil, fmt.Errorf("unknown kid")
		}
		var key rsa.PublicKey
		if e := k.Raw(&key); e != nil {
			return nil, e
		}
		return &key, nil
	}, independent.WithIssuer("https://issuer.example/"+f.org.Slug+"/delegation"), independent.WithAudience("https://issuer.example/"+f.other.Slug+"/token"), independent.WithValidMethods([]string{"PS256"}), independent.WithExpirationRequired())
	require.NoError(t, e)
	require.True(t, tok.Valid)
}
func TestDelegationUserCanRevokeWithoutApplication(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	proof := f.proof(t, tokens.AccessToken, gid)
	path := "/" + f.org.Slug + "/delegation/grants/" + gid.String()
	assertDelegationRejected(t, f.call(t, "GET", path, nil))
	rec := f.call(t, "GET", path, nil, cookies...)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	_, tail, ok := strings.Cut(rec.Body.String(), `name="csrf" value="`)
	require.True(t, ok)
	csrf, _, _ := strings.Cut(tail, `"`)
	assertDelegationRejected(t, f.call(t, "POST", path, url.Values{"kind": {"consent"}, "csrf": {"wrong"}}, cookies...))
	rec = f.call(t, "POST", path, url.Values{"kind": {"consent"}, "csrf": {csrf}}, cookies...)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	assertDelegationRejected(t, f.redeem(t, proof))
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {gid.String()}, "parent_token": {tokens.AccessToken}, "scope": {"read"}}))
}
func TestDelegationDependencyAndAuditFailuresDoNotEmit(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	proof := f.proof(t, tokens.AccessToken, gid)
	issuer := f.handler.cfg.Auth.IssuerBase
	f.handler.cfg.Auth.IssuerBase = ""
	assertDelegationRejected(t, f.redeem(t, proof))
	f.handler.cfg.Auth.IssuerBase = issuer
	original := f.handler.store
	for _, store := range []*session.Store{nil, session.NewStore(nil)} {
		f.handler.store = store
		assertDelegationRejected(t, f.redeem(t, proof))
	}
	f.handler.store = original
	closed, e := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, e)
	closed.Close()
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(closed, f.handler.tc.Keys, nil))
	assertDelegationRejected(t, f.redeem(t, proof))
	f.handler.SetTenantKeys(nil)
	// Audit failure occurs after signing but before commit; no token is exposed,
	// and consumption is rolled back. The denied-attempt audit still succeeds.
	name := "fail_delegation_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	sql := fmt.Sprintf(`CREATE FUNCTION identity.%s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.binding_id='%s'::uuid AND NEW.action='proof.redeemed' THEN RAISE EXCEPTION 'isolated audit failure'; END IF; RETURN NEW; END; $$; CREATE TRIGGER %s BEFORE INSERT ON identity.delegation_events FOR EACH ROW EXECUTE FUNCTION identity.%s();`, name, f.binding.ID, name, name)
	_, e = f.pool.Exec(context.Background(), sql)
	require.NoError(t, e)
	assertDelegationRejected(t, f.redeem(t, proof))
	_, e = f.pool.Exec(context.Background(), fmt.Sprintf(`DROP TRIGGER %s ON identity.delegation_events; DROP FUNCTION identity.%s();`, name, name))
	require.NoError(t, e)
	exchangeOutput(t, f.redeem(t, proof))
	proofCommit := f.proof(t, tokens.AccessToken, gid)
	name = "fail_commit_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	sql = fmt.Sprintf(`CREATE FUNCTION identity.%s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.binding_id='%s'::uuid AND NEW.action='proof.redeemed' THEN RAISE EXCEPTION 'isolated commit failure'; END IF; RETURN NEW; END; $$; CREATE CONSTRAINT TRIGGER %s AFTER INSERT ON identity.delegation_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.%s();`, name, f.binding.ID, name, name)
	_, e = f.pool.Exec(context.Background(), sql)
	require.NoError(t, e)
	assertDelegationRejected(t, f.redeem(t, proofCommit))
	_, e = f.pool.Exec(context.Background(), fmt.Sprintf(`DROP TRIGGER %s ON identity.delegation_events; DROP FUNCTION identity.%s();`, name, name))
	require.NoError(t, e)
	exchangeOutput(t, f.redeem(t, proofCommit))
	// Source/actor public method is rejected despite a known client identifier.
	_, e = f.pool.Exec(context.Background(), `UPDATE oidc_clients SET token_endpoint_auth_method='none' WHERE client_id=$1`, f.client.ClientID)
	require.NoError(t, e)
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {gid.String()}, "parent_token": {tokens.AccessToken}, "scope": {"read"}}))
	// Closed SQL pool: do not touch the real fixture pool or any cluster service.
	pool := f.handler.pool
	f.handler.pool = closed
	assertDelegationRejected(t, f.redeem(t, proof))
	f.handler.pool = pool
}

func TestDelegationRejectsNonUserAndChainedParents(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	for _, tc := range []struct {
		name   string
		mutate func(*oidc.UserClaims)
	}{
		{"machine", func(u *oidc.UserClaims) { u.ExtraClaims["client_id"] = f.client.ClientID }},
		{"agent", func(u *oidc.UserClaims) { u.ExtraClaims["agent_id"] = uuid.NewString() }},
		{"delegated", func(u *oidc.UserClaims) { u.ExtraClaims["act"] = map[string]any{"sub": f.client.ClientID} }},
		{"may act", func(u *oidc.UserClaims) { u.ExtraClaims["may_act"] = map[string]any{"sub": f.client.ClientID} }},
		{"sender constrained", func(u *oidc.UserClaims) { u.ExtraClaims["cnf"] = map[string]any{"jkt": "test"} }},
		{"workload", func(u *oidc.UserClaims) { u.UserID = "external:workload" }},
		{"foreign subject", func(u *oidc.UserClaims) { u.UserID = uuid.NewString() }},
		{"foreign org", func(u *oidc.UserClaims) { u.OrgID = f.other.ID.String() }},
		{"azp substitution", func(u *oidc.UserClaims) { u.ExtraClaims["azp"] = f.b.ClientID }},
		{"aud substitution", func(u *oidc.UserClaims) { u.ExtraClaims["aud"] = []string{f.b.ClientID} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := f.issue(t, tc.mutate)
			assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {gid.String()}, "parent_token": {parent}, "scope": {"read"}}))
		})
	}
	proof := f.proof(t, tokens.AccessToken, gid)
	parts := strings.Split(proof, ".")
	require.Len(t, parts, 3)
	payload, e := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, e)
	var object map[string]any
	require.NoError(t, json.Unmarshal(payload, &object))
	object["aud"] = []string{"https://attacker.example/token"}
	changed, e := json.Marshal(object)
	require.NoError(t, e)
	parts[1] = base64.RawURLEncoding.EncodeToString(changed)
	assertDelegationRejected(t, f.redeem(t, strings.Join(parts, ".")))
	// Distinct token categories stay distinct even if they use the same RSA keys.
	tc, e := f.handler.verificationTC(context.Background(), "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, e)
	_, e = tc.ParseTrustedIDToken(proof)
	require.Error(t, e)
}

func TestDelegationDirectionalTrustReactivationRequiresBothNewApprovals(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	oldProof := f.proof(t, tokens.AccessToken, gid)
	// Preserve another binding to prove reactivating this one cannot restore it.
	rec := f.adminCall(t, "", f.adminA, f.org, 0, map[string]any{"trust_id": f.binding.TrustID, "spec": f.binding.Spec})
	require.Equal(t, 201, rec.Code, rec.Body.String())
	var sibling delegation.Binding
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sibling))
	require.NoError(t, f.handler.crossOrgTrusts.Revoke(context.Background(), f.binding.TrustID, f.org.ID))
	assertDelegationRejected(t, f.redeem(t, oldProof))
	assertDelegationRejected(t, f.adminCall(t, "approve", f.adminA, f.org, 1, nil))
	rec = f.adminCall(t, "reactivate", f.adminA, f.org, 1, f.binding.Spec)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &f.binding))
	require.Equal(t, 2, f.binding.Version)
	require.False(t, f.binding.TrustActive)
	require.True(t, f.binding.Spec.ReactivateRelation)
	rec = f.adminCall(t, "approve", f.adminA, f.org, 2, nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.NotContains(t, rec.Body.String(), `"trust_active":true`)
	assertDelegationRejected(t, f.source(t, "/delegation/intents", url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {tokens.AccessToken}, "duration_seconds": {"600"}, "scope": {"read"}}))
	rec = f.adminCall(t, "approve", f.adminB, f.other, 2, nil)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"trust_active":true`)
	var revoked bool
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT revoked FROM identity.delegation_bindings WHERE id=$1`, sibling.ID).Scan(&revoked))
	require.True(t, revoked)
	assertDelegationRejected(t, f.redeem(t, oldProof))
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {gid.String()}, "parent_token": {tokens.AccessToken}}))
	newGrant := f.consent(t, tokens.AccessToken, cookies)
	exchangeOutput(t, f.redeem(t, f.proof(t, tokens.AccessToken, newGrant)))
}

func TestDelegationSingleConnectionPoolDoesNotStarve(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	gid := f.consent(t, tokens.AccessToken, cookies)
	cfg, e := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL_RUNTIME"))
	require.NoError(t, e)
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	single, e := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, e)
	defer single.Close()
	originalPool, originalOrgs, originalClients := f.handler.pool, f.handler.orgs, f.handler.clients
	defer func() {
		f.handler.pool = originalPool
		f.handler.orgs = originalOrgs
		f.handler.clients = originalClients
		f.handler.SetTenantKeys(nil)
	}()
	f.handler.pool = single
	f.handler.orgs = repository.NewOrgRepository(single)
	f.handler.clients = repository.NewClientRepository(single)
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(single, f.handler.tc.Keys, oidc.NewOrgSignerCacheFromKEK(single, [32]byte{91}, f.handler.tc.Keys)))
	// A short client deadline turns a nested-pool deadlock into a test failure,
	// without relying on the suite's much larger aggregate timeout.
	oldTimeout := f.http.Timeout
	f.http.Timeout = 10 * time.Second
	defer func() { f.http.Timeout = oldTimeout }()
	proof := f.proof(t, tokens.AccessToken, gid)
	exchangeOutput(t, f.redeem(t, proof))
}

// Missing restricted authority must be detected before ordinary SQL fixture
// construction; no production password cost or authentication path is changed.
func TestDelegationFixtureAdmissionBeforeDatabaseAndCustody(t *testing.T) {
	t.Setenv("TEST_DATABASE_URL_RUNTIME", "")
	t.Setenv("TEST_DATABASE_URL", "deliberately-invalid-fixture-dsn")
	skipped := false
	reached := false
	t.Run("missing_restricted_authority", func(t *testing.T) {
		t.Cleanup(func() { skipped = t.Skipped() })
		_ = newDelegationFixture(t)
		reached = true
	})
	require.True(t, skipped, "the preexisting missing-authority skip must occur before SQL parsing")
	require.False(t, reached)
}
