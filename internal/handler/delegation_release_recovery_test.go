package handler

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	independent "github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v2/jwk"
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
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/stretchr/testify/require"
)

// The actual signer pauses an authorised operation before SQL commit and before
// admission to the HTTP output path. Drain completes; the later commit cannot
// start a token write. Q_commit itself is unchanged and is closed separately.
func TestDelegationDrainSuppressesInFlightPostCommitWrite(t *testing.T) {
	f := newDelegationFixture(t)
	ctx := context.Background()
	_, err := f.pool.Exec(ctx, `DELETE FROM identity.signing_keys WHERE org_id=$1 OR org_id=$2`, f.org.ID, f.other.ID)
	require.NoError(t, err)
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(f.handler.pool, f.handler.tc.Keys, nil))
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	grant := f.consent(t, parent.AccessToken, cookies)
	blocker := &fenceBlockingSigner{Signer: f.handler.tc.Keys, entered: make(chan struct{}), release: make(chan struct{})}
	f.handler.SetTenantKeys(oidc.NewTenantKeyResolver(f.handler.pool, blocker, nil))
	var once sync.Once
	defer once.Do(func() { close(blocker.release) })
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		result <- f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}})
	}()
	select {
	case <-blocker.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("sign not reached")
	}
	require.NoError(t, f.handler.DrainDelegationRelease(ctx))
	once.Do(func() { close(blocker.release) })
	rec := <-result
	assertDelegationRejected(t, rec)
	var state string
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT o.release_state FROM identity.delegation_operations o JOIN identity.delegation_events e ON e.request_id=o.request_id::text WHERE e.binding_id=$1 AND e.action='proof.issued'`, f.binding.ID).Scan(&state))
	require.Equal(t, "SUPPRESSED", state)
	require.Equal(t, delegation.ReleaseSnapshot{Draining: true}, f.handler.DelegationReleaseSnapshot())
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(ctx, f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
}

type pausedTokenWriter struct {
	http.ResponseWriter
	entered chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (w *pausedTokenWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.resume })
	return w.ResponseWriter.Write(p)
}
func TestDelegationBlockedHTTPWritePreventsDrainConfirmation(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	grant := f.consent(t, parent.AccessToken, cookies)
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(resume) })
	original := f.server.Config.Handler
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original.ServeHTTP(&pausedTokenWriter{ResponseWriter: w, entered: entered, resume: resume}, r)
	}))
	defer server.Close()
	source := *f
	source.server = server
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		result <- source.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("write not reached")
	}
	// SQL commit happened; HTTP write attempt is blocked, so CLOSE alone cannot
	// certify drain. No SQL transaction is held during this blocked network write.
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(context.Background(), f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.Error(t, f.handler.DrainDelegationRelease(ctx))
	require.Equal(t, 1, f.handler.DelegationReleaseSnapshot().ActiveWrites)
	once.Do(func() { close(resume) })
	rec := <-result
	require.Equal(t, 200, rec.Code)
	require.NoError(t, f.handler.DrainDelegationRelease(context.Background()))
	t.Log("Pre-drain admitted write completed after SQL CLOSE. Drain could not confirm until completion; no network recall claimed.")
}

// Counterexample: proxy has already received the token, then delays its bytes.
// Completed local drain and CLOSE cannot stop the later client receipt. An
// independently verifying offline resource still accepts the unexpired T_B.
func TestDelegationProxyDelayAndOfflineResourceBoundary(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	grant := f.consent(t, parent.AccessToken, cookies)
	proof := f.proof(t, parent.AccessToken, grant)
	upstream := f.server.URL
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(resume) })
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, e := http.NewRequestWithContext(r.Context(), r.Method, upstream+r.URL.RequestURI(), r.Body)
		if e != nil {
			http.Error(w, "request", http.StatusBadGateway)
			return
		}
		req.Header = r.Header.Clone()
		res, e := http.DefaultClient.Do(req)
		if e != nil {
			http.Error(w, "upstream", http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(res.Body)
		if e != nil {
			http.Error(w, "read", http.StatusBadGateway)
			return
		}
		close(entered)
		<-resume
		w.WriteHeader(res.StatusCode)
		_, _ = w.Write(raw)
	}))
	defer proxy.Close()
	receiver := *f
	receiver.server = proxy
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- receiver.redeem(t, proof) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy not reached")
	}
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(context.Background(), f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
	require.NoError(t, f.handler.DrainDelegationRelease(context.Background()))
	once.Do(func() { close(resume) })
	out := exchangeOutput(t, <-result)
	claims := f.verifyResource(out.AccessToken)
	require.NotNil(t, claims)
	require.True(t, strings.HasPrefix(claims["sub"].(string), "external:"))
	t.Log("COUNTEREXAMPLE retained: late transport delivery and offline acceptance after CLOSE/local drain; strong delivery/Q_resource property is NOT satisfied.")
}

type failedTokenWriter struct{ http.ResponseWriter }

func (w failedTokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestDelegationHTTPWriteFailureIsUnknownNotReplayAuthority(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	parent, cookies := f.loginConfidential(t)
	grant := f.consent(t, parent.AccessToken, cookies)
	original := f.server.Config.Handler
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { original.ServeHTTP(failedTokenWriter{w}, r) }))
	defer server.Close()
	form := f.authForm(t, f.org, f.client, url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}})
	req, err := http.NewRequest("POST", server.URL+"/"+f.org.Slug+"/delegation/assertions", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	require.NoError(t, err)
	require.NotContains(t, string(body), "delegation_assertion")
	var state string
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT o.release_state FROM identity.delegation_operations o JOIN identity.delegation_events e ON e.request_id=o.request_id::text WHERE e.binding_id=$1 AND e.action='proof.issued'`, f.binding.ID).Scan(&state))
	require.Equal(t, "UNKNOWN", state)
	// Confirmed SQL effect with UNKNOWN output is never a credential cache.
	require.NoError(t, f.handler.DrainDelegationRelease(context.Background()))
}

// Independent verifier with a cached HTTP JWKS and an explicitly advanced
// verifier clock. This proves the leeway boundary, not elapsed wall time or a
// production consumer's historical token coverage.
func TestDelegationResourceExpiryAndCachedJWKSContract(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	p, c := f.loginConfidential(t)
	g := f.consent(t, p.AccessToken, c)
	out := exchangeOutput(t, f.redeem(t, f.proof(t, p.AccessToken, g)))
	claims := f.verified(t, out.AccessToken, f.other, f.b.ClientID)
	expires := time.Unix(int64(claims["exp"].(float64)), 0)
	res, e := f.http.Get(f.server.URL + "/" + f.other.Slug + "/jwks")
	require.NoError(t, e)
	raw, e := io.ReadAll(res.Body)
	_ = res.Body.Close()
	require.NoError(t, e)
	cached, e := jwk.Parse(raw)
	require.NoError(t, e)
	keyfunc := func(tok *independent.Token) (any, error) {
		kid, _ := tok.Header["kid"].(string)
		key, ok := cached.LookupKeyID(kid)
		if !ok {
			return nil, fmt.Errorf("unknown key")
		}
		var pub rsa.PublicKey
		e := key.Raw(&pub)
		return &pub, e
	}
	parse := func(now time.Time) error {
		_, e := independent.Parse(out.AccessToken, keyfunc, independent.WithValidMethods([]string{"PS256"}), independent.WithIssuer("https://issuer.example/"+f.other.Slug), independent.WithAudience(f.b.ClientID), independent.WithExpirationRequired(), independent.WithLeeway(2*time.Second), independent.WithTimeFunc(func() time.Time { return now }))
		return e
	}
	require.NoError(t, parse(expires.Add(time.Second)), "verifier leeway extends acceptance beyond exp")
	require.Error(t, parse(expires.Add(3*time.Second)), "cached key does not bypass expiration enforcement")
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(context.Background(), f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
	require.NoError(t, parse(expires.Add(time.Second)), "CLOSE does not invalidate a cached-key offline JWT")
}

func TestDelegationMultiProcessLocalDrainIsNotFleetQuarantine(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_MULTIPROCESS") != "isolated-only" {
		t.Skip("two OS processes opt-in required; SKIP is not PASS")
	}
	f := newDelegationFixture(t)
	f.approve(t)
	key := filepath.Join(t.TempDir(), "synthetic.pem")
	require.NoError(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.handler.tc.Keys.PrivateKey())}), 0600))
	au, stopA := startDelegationProcess(t, key, f.handler.cfg.Auth.DelegationGateFile)
	bu, stopB := startDelegationProcess(t, key, f.handler.cfg.Auth.DelegationGateFile)
	a, b := *f, *f
	a.server = &httptest.Server{URL: au}
	b.server = &httptest.Server{URL: bu}
	parent, cookies := a.loginConfidential(t)
	grant := a.consent(t, parent.AccessToken, cookies)
	drain := func(base string) {
		res, e := http.Post(base+"/__test/drain", "application/json", strings.NewReader("{}"))
		require.NoError(t, e)
		defer res.Body.Close()
		require.Equal(t, 200, res.StatusCode)
	}
	drain(au)
	assertDelegationRejected(t, a.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}}))
	// Unobserved B is still active. Local A drain is intentionally insufficient.
	proof := b.proof(t, parent.AccessToken, grant)
	exchangeOutput(t, b.redeem(t, proof))
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(context.Background(), f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
	assertDelegationRejected(t, b.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {parent.AccessToken}, "scope": {"read"}}))
	drain(bu)
	stopA()
	stopB()
	t.Log("Two OS processes independently drained and waited for exit. Before B isolation, A's local drain was not a fleet barrier; not actual two-VM operational acceptance.")
}
