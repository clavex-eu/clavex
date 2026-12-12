package handler

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// This child is a separate OS process running production OIDC/delegation HTTP
// handlers with its own pool, Redis client and signer cache. It is not cmd/server
// and does not claim to validate the complete production middleware stack.
func TestDelegationProcessWorker(t *testing.T) {
	if os.Getenv("CLAVEX_TEST_DELEGATION_PROCESS") != "isolated-only" {
		t.Skip("subprocess helper only")
	}
	ctx := context.Background()
	pc, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL_RUNTIME"))
	require.NoError(t, err)
	pc.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	require.NoError(t, err)
	defer pool.Close()
	ro, err := redis.ParseURL(os.Getenv("TEST_REDIS_URL"))
	require.NoError(t, err)
	rdb := redis.NewClient(ro)
	defer rdb.Close()
	keys, err := oidc.LoadKeySet(os.Getenv("CLAVEX_TEST_PROCESS_KEYS"))
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AccessTokenTTL = 300
	cfg.Auth.RefreshTokenTTL = 3600
	cfg.Auth.AdminSecret = "a2d2-isolated-admin-test-signing-secret"
	cfg.Auth.DelegationGateFile = os.Getenv("CLAVEX_TEST_PROCESS_GATE")
	if os.Getenv("CLAVEX_TEST_PROCESS_NO_GATE") == "1" {
		cfg.Auth.DelegationGateFile = ""
	}
	h := NewOIDCHandler(cfg, pool, rdb, keys)
	h.WithOrgSigners(oidc.NewOrgSignerCacheFromKEK(pool, [32]byte{91}, keys))
	e := echo.New()
	// Isolated child-test control only; these routes do not exist in cmd/server.
	e.POST("/__test/drain", func(c echo.Context) error {
		if err := h.DrainDelegationRelease(c.Request().Context()); err != nil {
			return err
		}
		return c.JSON(200, h.DelegationReleaseSnapshot())
	})
	e.GET("/:org_slug/authorize", h.Authorize)
	e.POST("/:org_slug/authorize", h.AuthorizeSubmit)
	e.POST("/:org_slug/token", h.Token)
	e.POST("/:org_slug/revoke", h.Revoke)
	e.GET("/:org_slug/jwks", h.JWKS)
	e.POST("/:org_slug/delegation/intents", h.DelegationIntentCreate)
	e.POST("/:org_slug/delegation/intents/:intent_id/status", h.DelegationIntentStatus)
	e.GET("/:org_slug/delegation/consent/:intent_id", h.DelegationConsent)
	e.POST("/:org_slug/delegation/consent/:intent_id", h.DelegationConsent)
	e.POST("/:org_slug/delegation/assertions", h.DelegationAssertion)
	e.POST("/:org_slug/delegation/revoke", h.DelegationGrantRevoke)
	e.GET("/:org_slug/delegation/grants/:grant_id", h.DelegationUserGrant)
	e.POST("/:org_slug/delegation/grants/:grant_id", h.DelegationUserGrant)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ready, err := json.Marshal(map[string]any{"url": "http://" + ln.Addr().String(), "pid": os.Getpid()})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(os.Getenv("CLAVEX_TEST_PROCESS_READY"), ready, 0600))
	require.NoError(t, http.Serve(ln, e))
}

func delegationProcess(t *testing.T, keyPath, gate string) string {
	url, _ := startDelegationProcess(t, keyPath, gate)
	return url
}
func startDelegationProcess(t *testing.T, keyPath, gate string) (string, func()) {
	t.Helper()
	ready := filepath.Join(t.TempDir(), "ready.json")
	log, err := os.Create(filepath.Join(t.TempDir(), "worker.log"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, log.Close()) })
	cmd := exec.Command(os.Args[0], "-test.run=^TestDelegationProcessWorker$", "-test.timeout=180s")
	cmd.Env = append(os.Environ(), "CLAVEX_TEST_DELEGATION_PROCESS=isolated-only", "CLAVEX_TEST_PROCESS_KEYS="+keyPath, "CLAVEX_TEST_PROCESS_GATE="+gate, "CLAVEX_TEST_PROCESS_READY="+ready)
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	var once sync.Once
	stop := func() { once.Do(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }) }
	t.Cleanup(stop)
	var result struct {
		URL string `json:"url"`
		PID int    `json:"pid"`
	}
	require.Eventually(t, func() bool { b, err := os.ReadFile(ready); return err == nil && json.Unmarshal(b, &result) == nil }, 20*time.Second, 20*time.Millisecond)
	require.NotEqual(t, os.Getpid(), result.PID)
	require.Equal(t, cmd.Process.Pid, result.PID)
	t.Logf("production-handler process pid=%d ready (independent connections/cache)", result.PID)
	return result.URL, stop
}

func TestDelegationMultiProcessReplayAndRecoveryGap(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_MULTIPROCESS") != "isolated-only" {
		t.Skip("two-process isolated integration opt-in required")
	}
	f := newDelegationFixture(t)
	f.approve(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "synthetic.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.handler.tc.Keys.PrivateKey())}), 0600))
	gateA, gateB := filepath.Join(dir, "gate-a.json"), filepath.Join(dir, "gate-b.json")
	write := func(path string, g delegation.Gate) {
		b, err := json.Marshal(g)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, b, 0600))
	}
	write(gateA, f.gate)
	write(gateB, f.gate)
	a, b := *f, *f
	a.server = &httptest.Server{URL: delegationProcess(t, keyPath, gateA)}
	b.server = &httptest.Server{URL: delegationProcess(t, keyPath, gateB)}
	tokens, cookies := a.loginConfidential(t)
	grant := a.consent(t, tokens.AccessToken, cookies)
	proof := a.proof(t, tokens.AccessToken, grant)
	out := exchangeOutput(t, b.redeem(t, proof))
	f.verified(t, out.AccessToken, f.other, f.b.ClientID)
	// Independent PostgreSQL connections serialize the same D across processes.
	proof = a.proof(t, tokens.AccessToken, grant)
	var wg sync.WaitGroup
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, replica := range []*delegationFixture{&a, &b} {
		wg.Add(1)
		go func(r *delegationFixture) { defer wg.Done(); results <- r.redeem(t, proof) }(replica)
	}
	wg.Wait()
	close(results)
	successes := 0
	for result := range results {
		if result.Code == 200 {
			successes++
		} else {
			assertDelegationRejected(t, result)
		}
	}
	require.Equal(t, 1, successes)
	// Both process caches have already observed the old keys. Rotate through the
	// real repository/cache primitive, then redeem across processes with grace.
	proof = a.proof(t, tokens.AccessToken, grant)
	_, err := f.handler.orgSigners.RotateForOrg(context.Background(), f.org.ID)
	require.NoError(t, err)
	_, err = f.handler.orgSigners.RotateForOrg(context.Background(), f.other.ID)
	require.NoError(t, err)
	out = exchangeOutput(t, b.redeem(t, proof))
	f.verified(t, out.AccessToken, f.other, f.b.ClientID)
	proof = a.proof(t, tokens.AccessToken, grant) // unconsumed at CLOSE
	// h0 counterexample is preserved in source history ea9ca961. Here the
	// operator closes SQL while BOTH processes retain ACTIVE local pins.
	form := url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {tokens.AccessToken}, "scope": {"read"}}
	store := delegation.Store{Pool: f.pool}
	require.NoError(t, store.Close(context.Background(), f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
	assertDelegationRejected(t, a.source(t, "/delegation/assertions", form))
	assertDelegationRejected(t, b.source(t, "/delegation/assertions", form))
	assertDelegationRejected(t, b.redeem(t, proof))
	// Test-only maintenance reopening, not an operational recovery attestation.
	f.writeGate(t, f.gate)
	// Concurrent revocation and redemption are serialized by the root lock.
	// A winner before revocation may receive a token; after confirmed revocation
	// neither new D nor another redemption is allowed (no child revocation claim).
	write(gateB, f.gate)
	proof = b.proof(t, tokens.AccessToken, grant)
	redemption := make(chan *httptest.ResponseRecorder, 1)
	go func() { redemption <- b.redeem(t, proof) }()
	require.NoError(t, f.handler.crossOrgTrusts.Revoke(context.Background(), f.binding.TrustID, f.org.ID))
	result := <-redemption
	if result.Code == 200 {
		f.verified(t, exchangeOutput(t, result).AccessToken, f.other, f.b.ClientID)
	} else {
		assertDelegationRejected(t, result)
	}
	assertDelegationRejected(t, b.redeem(t, proof))
	assertDelegationRejected(t, b.source(t, "/delegation/assertions", form))
	t.Log("Q_commit SQL fencing verified across distinct handler processes; operational VM recovery remains unverified")
}

func TestDelegationMultiProcessPublicNonceReplay(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_MULTIPROCESS") != "isolated-only" {
		t.Skip("two-process isolated integration opt-in required")
	}
	f := newPublicDelegationFixture(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "synthetic.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.handler.tc.Keys.PrivateKey())}), 0600))
	gateData, err := json.Marshal(f.gate)
	require.NoError(t, err)
	gate := filepath.Join(dir, "gate.json")
	require.NoError(t, os.WriteFile(gate, gateData, 0600))
	a, b := *f.delegationFixture, *f.delegationFixture
	a.server = &httptest.Server{URL: delegationProcess(t, keyPath, gate)}
	b.server = &httptest.Server{URL: delegationProcess(t, keyPath, gate)}
	pa, pb := *f, *f
	pa.delegationFixture = &a
	pb.delegationFixture = &b
	// Login is through an independent process; use the same explicit public JKT.
	pa.parent, pa.cookies = pa.loginPublic(t, pa.key)
	pb.parent = pa.parent
	path := "/delegation/intents"
	form := url.Values{"client_id": {pa.client.ClientID}, "binding_id": {pa.binding.ID.String()}, "parent_token": {pa.parent.AccessToken}, "duration_seconds": {"600"}, "scope": {"read"}}
	endpoint := "https://issuer.example/" + pa.org.Slug + path
	challenge := pa.callProof(t, path, form, publicDPoP(t, pa.key, endpoint, pa.parent.AccessToken, "", nil))
	assertDelegationRejected(t, challenge)
	nonce := challenge.Header().Get("DPoP-Nonce")
	require.NotEmpty(t, nonce)
	proof := publicDPoP(t, pa.key, endpoint, pa.parent.AccessToken, nonce, nil)
	var wg sync.WaitGroup
	results := make(chan *httptest.ResponseRecorder, 2)
	for _, replica := range []*publicDelegationFixture{&pa, &pb} {
		wg.Add(1)
		go func(r *publicDelegationFixture) { defer wg.Done(); results <- r.callProof(t, path, form, proof) }(replica)
	}
	wg.Wait()
	close(results)
	successes := 0
	for result := range results {
		if result.Code == 201 {
			successes++
		} else {
			assertDelegationRejected(t, result)
		}
	}
	require.Equal(t, 1, successes)
	// Redis shared namespace accepts a fresh proof using the first process nonce.
	require.Equal(t, 201, pb.callProof(t, path, form, publicDPoP(t, pb.key, endpoint, pb.parent.AccessToken, nonce, nil)).Code)
}
