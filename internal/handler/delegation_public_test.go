package handler

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/oidc"
	independent "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

type publicDelegationFixture struct {
	*delegationFixture
	key     *ecdsa.PrivateKey
	jkt     string
	nonce   string
	parent  oidc.TokenSet
	cookies []*http.Cookie
	intent  uuid.UUID
	grant   uuid.UUID
}

func newPublicDelegationFixture(t *testing.T) *publicDelegationFixture {
	t.Helper()
	f := &publicDelegationFixture{delegationFixture: newDelegationFixture(t)}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	f.key = key
	pub, e := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, e)
	tp, e := pub.Thumbprint(crypto.SHA256)
	require.NoError(t, e)
	f.jkt = base64.RawURLEncoding.EncodeToString(tp)
	_, e = f.pool.Exec(context.Background(), `UPDATE identity.oidc_clients SET token_endpoint_auth_method='none',require_pkce=false,dpop_bound_access_tokens=true WHERE client_id=$1`, f.client.ClientID)
	require.NoError(t, e)
	spec := f.binding.Spec
	spec.SourceProfile = delegation.PublicDPoP
	r := f.adminCall(t, "update", f.adminA, f.org, f.binding.Version, spec)
	require.Equal(t, 200, r.Code, r.Body.String())
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &f.binding))
	f.approve(t)
	f.parent, f.cookies = f.loginPublic(t, key)
	claims := f.verified(t, f.parent.AccessToken, f.org, f.client.ClientID)
	require.Equal(t, f.jkt, claims["cnf"].(map[string]any)["jkt"])
	return f
}
func publicDPoP(t *testing.T, key *ecdsa.PrivateKey, endpoint, parent, nonce string, changes map[string]any) string {
	t.Helper()
	pub, e := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, e)
	data, e := json.Marshal(pub)
	require.NoError(t, e)
	var jw map[string]any
	require.NoError(t, json.Unmarshal(data, &jw))
	claims := independent.MapClaims{"jti": uuid.NewString(), "iat": time.Now().Unix(), "htm": "POST", "htu": endpoint}
	if parent != "" {
		h := sha256.Sum256([]byte(parent))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(h[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	for k, v := range changes {
		claims[k] = v
	}
	tok := independent.NewWithClaims(independent.SigningMethodES256, claims)
	tok.Header["typ"] = "dpop+jwt"
	tok.Header["jwk"] = jw
	raw, e := tok.SignedString(key)
	require.NoError(t, e)
	return raw
}
func (f *publicDelegationFixture) callProof(t *testing.T, path string, form url.Values, proof string) *httptest.ResponseRecorder {
	t.Helper()
	req, e := http.NewRequest("POST", f.server.URL+"/"+f.org.Slug+path, strings.NewReader(form.Encode()))
	require.NoError(t, e)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	// An attacker-controlled forwarded origin must not change the expected HTU.
	req.Header.Set("X-Forwarded-Host", "attacker.invalid")
	req.Header.Set("X-Forwarded-Proto", "http")
	res, e := f.http.Do(req)
	require.NoError(t, e)
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	require.NoError(t, e)
	out := httptest.NewRecorder()
	out.Code = res.StatusCode
	out.Body.Write(b)
	for k, v := range res.Header {
		out.Header()[k] = v
	}
	return out
}
func (f *publicDelegationFixture) request(t *testing.T, path, parent string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form.Set("client_id", f.client.ClientID)
	if parent != "" {
		form.Set("parent_token", parent)
	}
	endpoint := "https://issuer.example/" + f.org.Slug + path
	proof := publicDPoP(t, f.key, endpoint, parent, f.nonce, nil)
	out := f.callProof(t, path, form, proof)
	if out.Header().Get("DPoP-Nonce") != "" {
		require.Equal(t, 400, out.Code, out.Body.String())
		require.Contains(t, out.Body.String(), "use_dpop_nonce")
		require.NotContains(t, out.Body.String(), "delegation_assertion")
		f.nonce = out.Header().Get("DPoP-Nonce")
		out = f.callProof(t, path, form, publicDPoP(t, f.key, endpoint, parent, f.nonce, nil))
	}
	return out
}
func (f *publicDelegationFixture) loginPublic(t *testing.T, key *ecdsa.PrivateKey) (oidc.TokenSet, []*http.Cookie) {
	t.Helper()
	sum := sha256.Sum256([]byte(strings.Repeat("v", 64)))
	pub, e := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, e)
	tp, e := pub.Thumbprint(crypto.SHA256)
	require.NoError(t, e)
	q := url.Values{"client_id": {f.client.ClientID}, "redirect_uri": {"https://rp.example/callback"}, "response_type": {"code"}, "scope": {"openid read write"}, "state": {"public-delegation"}, "nonce": {"oidc-nonce"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "dpop_jkt": {base64.RawURLEncoding.EncodeToString(tp)}}
	r := f.call(t, "GET", "/"+f.org.Slug+"/authorize?"+q.Encode(), nil)
	require.Equal(t, 200, r.Code, r.Body.String())
	_, tail, ok := strings.Cut(r.Body.String(), `name="login_session_id" value="`)
	require.True(t, ok)
	sid, _, _ := strings.Cut(tail, `"`)
	r = f.call(t, "POST", "/"+f.org.Slug+"/authorize", url.Values{"login_session_id": {sid}, "email": {f.user.Email}, "password": {f.password}})
	require.Equal(t, 302, r.Code, r.Body.String())
	cookies := r.Result().Cookies()
	loc, e := url.Parse(r.Header().Get("Location"))
	require.NoError(t, e)
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {f.client.ClientID}, "redirect_uri": {"https://rp.example/callback"}, "code": {loc.Query().Get("code")}, "code_verifier": {strings.Repeat("v", 64)}}
	r = f.callProof(t, "/token", form, publicDPoP(t, key, "https://issuer.example/"+f.org.Slug+"/token", "", "", nil))
	require.Equal(t, 200, r.Code, r.Body.String())
	var out oidc.TokenSet
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &out))
	require.Equal(t, "DPoP", out.TokenType)
	return out, cookies
}
func (f *publicDelegationFixture) bootstrap(t *testing.T) { f.bootstrapScope(t, "read") }
func (f *publicDelegationFixture) bootstrapScope(t *testing.T, scope string) {
	t.Helper()
	r := f.request(t, "/delegation/intents", f.parent.AccessToken, url.Values{"binding_id": {f.binding.ID.String()}, "scope": {scope}, "duration_seconds": {"600"}})
	require.Equal(t, 201, r.Code, r.Body.String())
	var i struct {
		ID uuid.UUID `json:"intent_id"`
	}
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &i))
	f.intent = i.ID
	path := "/" + f.org.Slug + "/delegation/consent/" + i.ID.String()
	r = f.call(t, "GET", path, nil, f.cookies...)
	require.Equal(t, 200, r.Code, r.Body.String())
	require.Contains(t, r.Body.String(), f.jkt)
	_, tail, ok := strings.Cut(r.Body.String(), `name="csrf" value="`)
	require.True(t, ok)
	csrf, _, _ := strings.Cut(tail, `"`)
	r = f.call(t, "POST", path, url.Values{"csrf": {csrf}, "decision": {"approve"}}, f.cookies...)
	require.Equal(t, 200, r.Code, r.Body.String())
	r = f.request(t, "/delegation/intents/"+i.ID.String()+"/status", f.parent.AccessToken, url.Values{})
	require.Equal(t, 200, r.Code, r.Body.String())
	var st struct {
		ID uuid.UUID `json:"grant_id"`
	}
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &st))
	f.grant = st.ID
}
func (f *publicDelegationFixture) assertion(t *testing.T, parent string) string {
	t.Helper()
	r := f.request(t, "/delegation/assertions", parent, url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {f.grant.String()}, "scope": {"read"}})
	require.Equal(t, 200, r.Code, r.Body.String())
	var out struct {
		Assertion string `json:"delegation_assertion"`
	}
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &out))
	require.NotEmpty(t, out.Assertion)
	f.independentProof(t, out.Assertion)
	return out.Assertion
}
func TestDelegationPublicDPoPEndToEndAndRefresh(t *testing.T) {
	f := newPublicDelegationFixture(t)
	f.bootstrap(t)
	d := f.assertion(t, f.parent.AccessToken)
	out := exchangeOutput(t, f.redeem(t, d))
	require.NotNil(t, f.verifyResource(out.AccessToken))
	resource := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.verifyResource(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) == nil {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(204)
	}))
	defer resource.Close()
	access := func(raw string) int {
		req, e := http.NewRequest("GET", resource.URL, nil)
		require.NoError(t, e)
		req.Header.Set("Authorization", "Bearer "+raw)
		res, e := http.DefaultClient.Do(req)
		require.NoError(t, e)
		res.Body.Close()
		return res.StatusCode
	}
	require.Equal(t, 204, access(out.AccessToken))
	require.Equal(t, 401, access(f.parent.AccessToken))
	assertDelegationRejected(t, f.redeem(t, d))
	time.Sleep(5 * time.Second)
	require.Equal(t, 401, access(out.AccessToken))
	// Wrong-key and missing proof refresh must not consume the original token.
	other, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	form := url.Values{"client_id": {f.client.ClientID}, "grant_type": {"refresh_token"}, "refresh_token": {f.parent.RefreshToken}}
	wrong := publicDPoP(t, other, "https://issuer.example/"+f.org.Slug+"/token", "", "", nil)
	assertDelegationRejected(t, f.callProof(t, "/token", form, wrong))
	assertDelegationRejected(t, f.callProof(t, "/token", form, ""))
	r := f.callProof(t, "/token", form, publicDPoP(t, f.key, "https://issuer.example/"+f.org.Slug+"/token", "", "", nil))
	require.Equal(t, 200, r.Code, r.Body.String())
	var next oidc.TokenSet
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &next))
	require.Equal(t, "DPoP", next.TokenType)
	claims := f.verified(t, next.AccessToken, f.org, f.client.ClientID)
	require.Equal(t, f.jkt, claims["cnf"].(map[string]any)["jkt"])
	out2 := exchangeOutput(t, f.redeem(t, f.assertion(t, next.AccessToken)))
	require.Equal(t, 204, access(out2.AccessToken))
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_consents WHERE binding_id=$1`, f.binding.ID).Scan(&count))
	require.Equal(t, 1, count)
}
func TestDelegationPublicDPoPNegativeProofsAndKeyIsolation(t *testing.T) {
	f := newPublicDelegationFixture(t)
	f.bootstrap(t)
	path := "/delegation/assertions"
	endpoint := "https://issuer.example/" + f.org.Slug + path
	form := url.Values{"client_id": {f.client.ClientID}, "binding_id": {f.binding.ID.String()}, "grant_id": {f.grant.String()}, "parent_token": {f.parent.AccessToken}}
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"ath", map[string]any{"ath": "wrong"}}, {"htu", map[string]any{"htu": "https://attacker.invalid/endpoint"}}, {"htm", map[string]any{"htm": "GET"}}, {"case-sensitive-method", map[string]any{"htm": "post"}}, {"expired", map[string]any{"iat": time.Now().Add(-2 * time.Minute).Unix()}}, {"future", map[string]any{"iat": time.Now().Add(time.Minute).Unix()}}, {"missing-jti", map[string]any{"jti": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertDelegationRejected(t, f.callProof(t, path, form, publicDPoP(t, f.key, endpoint, f.parent.AccessToken, f.nonce, tc.claims)))
		})
	}
	assertDelegationRejected(t, f.callProof(t, path, form, ""))
	for _, n := range []string{"", "wrong-nonce"} {
		r := f.callProof(t, path, form, publicDPoP(t, f.key, endpoint, f.parent.AccessToken, n, nil))
		assertDelegationRejected(t, r)
		require.Contains(t, r.Body.String(), "use_dpop_nonce")
	}
	proof := publicDPoP(t, f.key, endpoint, f.parent.AccessToken, f.nonce, nil)
	r := f.callProof(t, path, form, proof)
	require.Equal(t, 200, r.Code, r.Body.String())
	assertDelegationRejected(t, f.callProof(t, path, form, proof))
	other, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, e)
	assertDelegationRejected(t, f.callProof(t, path, form, publicDPoP(t, other, endpoint, f.parent.AccessToken, f.nonce, nil)))
	// A new legitimate login of the same client/user with another key cannot
	// reuse the existing consent, H, or intent-status endpoint.
	next, _ := f.loginPublic(t, other)
	oldkey := f.key
	f.key = other
	oldnonce := f.nonce
	f.nonce = ""
	assertDelegationRejected(t, f.request(t, path, next.AccessToken, form))
	assertDelegationRejected(t, f.request(t, "/delegation/intents/"+f.intent.String()+"/status", next.AccessToken, url.Values{}))
	assertDelegationRejected(t, f.request(t, "/delegation/revoke", next.AccessToken, url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {f.grant.String()}, "kind": {"consent"}}))
	f.key = oldkey
	f.nonce = oldnonce
	revoke := url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {f.grant.String()}, "kind": {"consent"}}
	r = f.request(t, "/delegation/revoke", f.parent.AccessToken, revoke)
	require.Less(t, r.Code, 300, r.Body.String())
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form))
}

func TestDelegationPublicDPoPDependenciesRecoveryAndRotation(t *testing.T) {
	f := newPublicDelegationFixture(t)
	f.bootstrap(t)
	path := "/delegation/assertions"
	form := func() url.Values {
		return url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {f.grant.String()}, "scope": {"read"}}
	}
	// Cryptographic possession alone cannot substitute for mandatory dependencies.
	rdb := f.handler.rdb
	closedRedis := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 50 * time.Millisecond})
	require.NoError(t, closedRedis.Close())
	for _, unavailable := range []redis.UniversalClient{nil, closedRedis} {
		f.handler.rdb = unavailable
		assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form()))
	}
	f.handler.rdb = rdb
	oldStore := f.handler.store
	f.handler.store = session.NewStore(nil)
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form()))
	f.handler.store = oldStore
	closed, e := pgxpool.New(context.Background(), "postgres://unused:unused@127.0.0.1:1/unused")
	require.NoError(t, e)
	closed.Close()
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(closed, f.handler.tc.Keys, nil))
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form()))
	f.handler.SetTenantKeys(nil)
	pool := f.handler.pool
	f.handler.pool = closed
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form()))
	f.handler.pool = pool
	d := f.assertion(t, f.parent.AccessToken)
	_, e = f.handler.orgSigners.RotateForOrg(context.Background(), f.org.ID)
	require.NoError(t, e)
	_, e = f.handler.orgSigners.RotateForOrg(context.Background(), f.other.ID)
	require.NoError(t, e)
	out := exchangeOutput(t, f.redeem(t, d))
	require.NotNil(t, f.verifyResource(out.AccessToken))
	next := f.assertion(t, f.parent.AccessToken)
	gate := f.gate
	gate.Enabled = false
	f.writeGate(t, gate)
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form()))
	assertDelegationRejected(t, f.redeem(t, next))
	gate = f.gate
	gate.Epoch = uuid.NewString()
	f.writeGate(t, gate)
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form()))
	assertDelegationRejected(t, f.redeem(t, next))
	f.writeGate(t, f.gate)
	claims := f.verified(t, f.parent.AccessToken, f.org, f.client.ClientID)
	require.NoError(t, f.handler.store.RevokeToken(context.Background(), claims["jti"].(string), time.Minute))
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form()))
	assertDelegationRejected(t, f.redeem(t, next))
}

func TestDelegationPublicDPoPAuthorityBoundaries(t *testing.T) {
	f := newPublicDelegationFixture(t)
	f.bootstrap(t)
	path := "/delegation/assertions"
	base := func() url.Values {
		return url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {f.grant.String()}, "scope": {"read"}}
	}
	// A correctly signed ordinary Bearer token must not enter public delegation.
	bearer := f.issue(t, nil)
	assertDelegationRejected(t, f.request(t, path, bearer, base()))
	for _, tc := range []struct{ name, value string }{{"scope", "read write"}, {"client_id", f.b.ClientID}, {"grant_id", uuid.NewString()}, {"client_secret", "not-a-client-credential"}} {
		form := base()
		form.Set(tc.name, tc.value)
		if tc.name == "client_id" {
			form.Set("parent_token", f.parent.AccessToken)
			assertDelegationRejected(t, f.callProof(t, path, form, publicDPoP(t, f.key, "https://issuer.example/"+f.org.Slug+path, f.parent.AccessToken, f.nonce, nil)))
		} else {
			assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, form))
		}
	}
	for _, item := range []struct {
		table, key string
		id         any
	}{{"identity.oidc_clients", "client_id", f.client.ClientID}, {"identity.oidc_clients", "client_id", f.b.ClientID}, {"identity.organizations", "id", f.org.ID}, {"identity.organizations", "id", f.other.ID}} {
		_, err := f.pool.Exec(context.Background(), "UPDATE "+item.table+" SET is_active=false WHERE "+item.key+"=$1", item.id)
		require.NoError(t, err)
		assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, base()))
		_, err = f.pool.Exec(context.Background(), "UPDATE "+item.table+" SET is_active=true WHERE "+item.key+"=$1", item.id)
		require.NoError(t, err)
	}

	// A missing key binding in persisted consent is never silently backfilled.
	_, e := f.pool.Exec(context.Background(), `UPDATE identity.delegation_consents SET evidence=evidence-'source_jkt' WHERE id=(SELECT consent_id FROM identity.delegation_grants WHERE id=$1)`, f.grant)
	require.NoError(t, e)
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, base()))
	_, e = f.pool.Exec(context.Background(), `UPDATE identity.delegation_consents SET evidence=evidence||jsonb_build_object('source_jkt',$2::text) WHERE id=(SELECT consent_id FROM identity.delegation_grants WHERE id=$1)`, f.grant, f.jkt)
	require.NoError(t, e)
	d := f.assertion(t, f.parent.AccessToken)
	// Actor authentication and target selectors are still mandatory at B.
	_, e = f.pool.Exec(context.Background(), `UPDATE identity.oidc_clients SET token_endpoint_auth_method='none' WHERE client_id=$1`, f.b.ClientID)
	require.NoError(t, e)
	assertDelegationRejected(t, f.redeem(t, d))
	_, e = f.pool.Exec(context.Background(), `UPDATE identity.oidc_clients SET token_endpoint_auth_method='private_key_jwt' WHERE client_id=$1`, f.b.ClientID)
	require.NoError(t, e)
	for _, tc := range []struct{ name, value string }{{"audience", f.client.ClientID}, {"scope", "read write"}, {"actor_token", "unexpected"}, {"resource", f.b.ClientID}} {
		form := url.Values{"grant_type": {tokenExchangeGrantType}, "subject_token_type": {delegation.SubjectTokenType}, "subject_token": {d}, "audience": {f.b.ClientID}, "scope": {"read"}}
		form.Set(tc.name, tc.value)
		assertDelegationRejected(t, f.call(t, "POST", "/"+f.other.Slug+"/token", f.authForm(t, f.other, f.b, form)))
	}
	exchangeOutput(t, f.redeem(t, d))
	// Same proof/JTI can authorise at most one source operation, including races.
	form := base()
	form.Set("client_id", f.client.ClientID)
	form.Set("parent_token", f.parent.AccessToken)
	proof := publicDPoP(t, f.key, "https://issuer.example/"+f.org.Slug+path, f.parent.AccessToken, f.nonce, nil)
	var wg sync.WaitGroup
	codes := make(chan int, 4)
	for n := 0; n < 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := f.callProof(t, path, form, proof)
			if r.Code != 200 {
				assertDelegationRejected(t, r)
			}
			codes <- r.Code
		}()
	}
	wg.Wait()
	close(codes)
	count := 0
	for code := range codes {
		if code == 200 {
			count++
		}
	}
	require.Equal(t, 1, count)
	// Update invalidates both approvals, old G/H and proofs; no public auto-upgrade.
	r := f.adminCall(t, "update", f.adminA, f.org, f.binding.Version, f.binding.Spec)
	require.Equal(t, 200, r.Code, r.Body.String())
	assertDelegationRejected(t, f.request(t, path, f.parent.AccessToken, base()))
}

func TestDelegationPublicRefreshRecoveryRetainsOriginalKey(t *testing.T) {
	f := newPublicDelegationFixture(t)
	form := func(refresh string) url.Values {
		return url.Values{"client_id": {f.client.ClientID}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	}
	refresh := func(refresh string) *httptest.ResponseRecorder {
		return f.callProof(t, "/token", form(refresh), publicDPoP(t, f.key, "https://issuer.example/"+f.org.Slug+"/token", "", "", nil))
	}
	r := refresh(f.parent.RefreshToken)
	require.Equal(t, 200, r.Code, r.Body.String())
	var next oidc.TokenSet
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &next))
	// A mismatched successor (e.g. produced before the fix) is not an authority
	// to rebind a public refresh family through lost-response recovery.
	_, e := f.pool.Exec(context.Background(), `UPDATE sessions.refresh_tokens SET dpop_jkt='another-instance' WHERE token_hash=$1`, oidc.HashToken(next.RefreshToken))
	require.NoError(t, e)
	assertDelegationRejected(t, refresh(f.parent.RefreshToken))
	var revoked bool
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM sessions.refresh_tokens WHERE token_hash=$1`, oidc.HashToken(next.RefreshToken)).Scan(&revoked))
	require.False(t, revoked)
	_, e = f.pool.Exec(context.Background(), `UPDATE sessions.refresh_tokens SET dpop_jkt=$2 WHERE token_hash=$1`, oidc.HashToken(next.RefreshToken), f.jkt)
	require.NoError(t, e)
	// Legitimate same-key lost-response recovery still works.
	r = refresh(f.parent.RefreshToken)
	require.Equal(t, 200, r.Code, r.Body.String())
	var recovered oidc.TokenSet
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &recovered))
	claims := f.verified(t, recovered.AccessToken, f.org, f.client.ClientID)
	require.Equal(t, f.jkt, claims["cnf"].(map[string]any)["jkt"])
}

func TestDelegationPublicBootstrapRequiresActualPKCEKeyProvenance(t *testing.T) {
	f := newPublicDelegationFixture(t)
	claims := f.verified(t, f.parent.AccessToken, f.org, f.client.ClientID)
	form := func() url.Values {
		return url.Values{"binding_id": {f.binding.ID.String()}, "scope": {"read"}, "duration_seconds": {"600"}}
	}
	for _, change := range []string{"pkce_method='plain'", "dpop_jkt='another-key'"} {
		_, e := f.pool.Exec(context.Background(), `UPDATE sessions.authorization_codes SET `+change+` WHERE access_token_jti=$1`, claims["jti"])
		require.NoError(t, e)
		assertDelegationRejected(t, f.request(t, "/delegation/intents", f.parent.AccessToken, form()))
		_, e = f.pool.Exec(context.Background(), `UPDATE sessions.authorization_codes SET pkce_method='S256',dpop_jkt=$2 WHERE access_token_jti=$1`, claims["jti"], f.jkt)
		require.NoError(t, e)
	}
	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_intents WHERE binding_id=$1`, f.binding.ID).Scan(&count))
	require.Zero(t, count)
	f.bootstrap(t)
}

func TestDelegationConfidentialSourceStillAcceptsAssertionClientIdentity(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, _ := f.loginConfidential(t)
	form := f.authForm(t, f.org, f.client, url.Values{"binding_id": {f.binding.ID.String()}, "parent_token": {tokens.AccessToken}, "duration_seconds": {"600"}, "scope": {"read"}})
	form.Del("client_id")
	r := f.call(t, "POST", "/"+f.org.Slug+"/delegation/intents", form)
	require.Equal(t, 201, r.Code, r.Body.String())
}

func TestDelegationPublicRegistrationRequiresNoInternalPKCEFlag(t *testing.T) {
	f := newPublicDelegationFixture(t)
	f.server.Config.Handler.(*echo.Echo).POST("/:org_slug/register", f.handler.Register)
	// Register the actual source through the existing public registration handler;
	// no SQL metadata update, nonstandard PKCE flag, or source secret follows.
	req, e := http.NewRequest("POST", f.server.URL+"/"+f.org.Slug+"/register", strings.NewReader(`{"client_name":"Public delegation source","redirect_uris":["https://rp.example/callback"],"token_endpoint_auth_method":"none","dpop_bound_access_tokens":true,"grant_types":["authorization_code","refresh_token"],"response_types":["code"]}`))
	require.NoError(t, e)
	req.Header.Set("Content-Type", "application/json")
	res, e := f.http.Do(req)
	require.NoError(t, e)
	defer res.Body.Close()
	require.Equal(t, 201, res.StatusCode)
	var registration map[string]any
	require.NoError(t, json.NewDecoder(res.Body).Decode(&registration))
	require.NotContains(t, registration, "client_secret")
	cl, e := f.handler.clients.GetForOrg(context.Background(), registration["client_id"].(string), f.org.ID)
	require.NoError(t, e)
	require.Equal(t, "none", cl.TokenEndpointAuthMethod)
	require.True(t, cl.DpopBoundAccessTokens)
	require.False(t, cl.RequirePKCE)
	f.client = cl
	// The fixture's legacy trust originally caps scopes to read/write. The
	// DCR client retains default OIDC scopes, so explicitly authorise openid in
	// this test trust before proposing the new bilaterally approved P version.
	_, e = f.pool.Exec(context.Background(), `UPDATE identity.cross_org_trusts SET allowed_scopes=ARRAY['read','write','openid'] WHERE id=$1`, f.binding.TrustID)
	require.NoError(t, e)
	spec := f.binding.Spec
	spec.SourceClient = cl.ClientID
	spec.Scopes = []string{"openid"}
	r := f.adminCall(t, "update", f.adminA, f.org, f.binding.Version, spec)
	require.Equal(t, 200, r.Code, r.Body.String())
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &f.binding))
	f.approve(t)
	f.parent, f.cookies = f.loginPublic(t, f.key)
	// An internal DCR hash is not permission to use a client_secret for none.
	badRefresh := url.Values{"client_id": {cl.ClientID}, "grant_type": {"refresh_token"}, "refresh_token": {f.parent.RefreshToken}, "client_secret": {"not-public-authentication"}}
	assertDelegationRejected(t, f.callProof(t, "/token", badRefresh, publicDPoP(t, f.key, "https://issuer.example/"+f.org.Slug+"/token", "", "", nil)))
	f.bootstrapScope(t, "openid")
	r = f.request(t, "/delegation/assertions", f.parent.AccessToken, url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {f.grant.String()}, "scope": {"openid"}})
	require.Equal(t, 200, r.Code, r.Body.String())
	var d struct {
		Assertion string `json:"delegation_assertion"`
	}
	require.NoError(t, json.Unmarshal(r.Body.Bytes(), &d))
	f.independentProof(t, d.Assertion)
	form := url.Values{"grant_type": {tokenExchangeGrantType}, "subject_token_type": {delegation.SubjectTokenType}, "subject_token": {d.Assertion}, "audience": {f.b.ClientID}, "scope": {"openid"}}
	out := exchangeOutput(t, f.call(t, "POST", "/"+f.other.Slug+"/token", f.authForm(t, f.other, f.b, form)))
	claims := f.verified(t, out.AccessToken, f.other, f.b.ClientID)
	require.Equal(t, "openid", claims["scope"])
}
