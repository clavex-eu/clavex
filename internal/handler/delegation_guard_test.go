package handler

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestDelegationOldBinaryDMLIsRejected(t *testing.T) {
	binary := os.Getenv("TEST_DELEGATION_OLD_BINARY")
	if binary == "" {
		t.Skip("pre-h binary required; SKIP is not PASS")
	}
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	grant := f.consent(t, tokens.AccessToken, cookies)
	proof := f.proof(t, tokens.AccessToken, grant)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.pem")
	gate := filepath.Join(dir, "legacy-pin.json")
	ready := filepath.Join(dir, "ready.json")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.handler.tc.Keys.PrivateKey())}), 0600))
	data, err := json.Marshal(map[string]any{"enabled": true, "epoch": f.gate.Epoch, "not_before": f.gate.NotBefore})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(gate, data, 0600))
	cmd := exec.Command(binary, "-test.run=^TestDelegationProcessWorker$", "-test.timeout=90s")
	cmd.Env = append(os.Environ(), "TEST_DATABASE_URL="+os.Getenv("TEST_DATABASE_URL_RUNTIME"), "CLAVEX_TEST_DELEGATION_PROCESS=isolated-only", "CLAVEX_TEST_PROCESS_KEYS="+keyPath, "CLAVEX_TEST_PROCESS_GATE="+gate, "CLAVEX_TEST_PROCESS_READY="+ready)
	log, err := os.Create(filepath.Join(dir, "worker.log"))
	require.NoError(t, err)
	defer log.Close()
	cmd.Stdout = log
	cmd.Stderr = log
	require.NoError(t, cmd.Start())
	var once sync.Once
	defer once.Do(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var result struct {
		URL string `json:"url"`
	}
	require.Eventually(t, func() bool { b, e := os.ReadFile(ready); return e == nil && json.Unmarshal(b, &result) == nil }, 15e9, 20e6)
	stale := *f
	stale.server = &httptest.Server{URL: result.URL}
	form := url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {tokens.AccessToken}, "scope": {"read"}}
	assertDelegationRejected(t, stale.source(t, "/delegation/assertions", form))
	assertDelegationRejected(t, stale.redeem(t, proof))
	// A conforming process still succeeds; rejection was not a broken fixture.
	exchangeOutput(t, f.redeem(t, proof))
	pending := f.proof(t, tokens.AccessToken, grant)
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(context.Background(), f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
	assertDelegationRejected(t, stale.source(t, "/delegation/assertions", form))
	assertDelegationRejected(t, stale.redeem(t, pending))
}

func TestDelegationRedisHistoryLossDoesNotReopenOnPing(t *testing.T) {
	f := newDelegationFixture(t)
	opts, err := redis.ParseURL(os.Getenv("TEST_REDIS_URL"))
	require.NoError(t, err)
	require.Contains(t, opts.Addr, "127.0.0.1:")
	opts.DB = 13
	isolated := redis.NewClient(opts)
	defer isolated.Close()
	require.NoError(t, isolated.FlushDB(context.Background()).Err())
	f.handler.rdb = isolated
	f.handler.store = session.NewStore(isolated)
	f.writeGate(t, f.gate)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	grant := f.consent(t, tokens.AccessToken, cookies)
	proof := f.proof(t, tokens.AccessToken, grant)
	require.NoError(t, isolated.FlushDB(context.Background()).Err())
	require.NoError(t, isolated.Ping(context.Background()).Err())
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {tokens.AccessToken}}))
	assertDelegationRejected(t, f.redeem(t, proof))
	// Do not automatically recreate the lost continuity marker.
	require.Equal(t, int64(0), isolated.Exists(context.Background(), "delegation:continuity:"+f.gate.InstallationID.String()).Val())
}
func TestDelegationSuppressesPostCloseResponseBestEffort(t *testing.T) {
	f := newDelegationFixture(t)
	gate, err := f.handler.delegationStore().CurrentGate(context.Background())
	require.NoError(t, err)
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(context.Background(), gate.InstallationID, gate.Lineage, gate.Epoch))
	e := echo.New()
	rec := httptest.NewRecorder()
	c := e.NewContext(httptest.NewRequest("POST", "/", strings.NewReader("")), rec)
	c.Set("delegation_operation_id", uuid.NewString())
	c.Set("delegation_sql_gate", gate)
	require.Error(t, f.handler.delegationRespond(c, map[string]string{"access_token": "must-not-be-written"}))
	require.NotContains(t, rec.Body.String(), "must-not-be-written")
}

func TestDelegationSQLGuardCannotCrossInstallation(t *testing.T) {
	f := newDelegationFixture(t)
	other := f.gate
	other.InstallationID = uuid.New()
	other.Lineage = uuid.New()
	other.Epoch = uuid.NewString()
	_, err := f.pool.Exec(context.Background(), `INSERT INTO identity.delegation_fences(installation_id,security_domain,lineage,epoch,state,not_before,redis_marker) VALUES($1,'cross-org-delegation',$2,$3,'ACTIVE',$4,'test')`, other.InstallationID, other.Lineage, other.Epoch, other.NotBefore)
	require.NoError(t, err)
	err = (delegation.Store{Pool: f.handler.pool}).Transaction(context.Background(), other, uuid.NewString(), func(tx *delegation.Tx) error {
		_, e := tx.Exec(tx.Context(), `UPDATE identity.delegation_bindings SET epoch=$2 WHERE id=$1`, f.binding.ID, other.Epoch)
		return e
	})
	require.Error(t, err)
}

func TestDelegationHTTPStableOperationDoesNotReplayOutput(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	grant := f.consent(t, tokens.AccessToken, cookies)
	id := uuid.NewString()
	for n := 0; n < 2; n++ {
		form := f.authForm(t, f.org, f.client, url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {tokens.AccessToken}, "scope": {"read"}})
		req, err := http.NewRequest("POST", f.server.URL+"/"+f.org.Slug+"/delegation/assertions", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Idempotency-Key", id)
		res, err := f.http.Do(req)
		require.NoError(t, err)
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		require.NoError(t, err)
		if n == 0 {
			require.Equal(t, 200, res.StatusCode)
			require.Contains(t, string(body), "delegation_assertion")
		} else {
			require.GreaterOrEqual(t, res.StatusCode, 400)
			require.NotContains(t, string(body), "delegation_assertion")
			require.NotContains(t, string(body), "access_token")
		}
	}
	var kind, owner, digest, release string
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT operation_kind,authenticated_owner,binding_digest,release_state FROM identity.delegation_operations WHERE request_id=$1`, id).Scan(&kind, &owner, &digest, &release))
	require.Equal(t, "proof.issued", kind)
	require.Equal(t, f.client.ClientID, owner)
	require.Len(t, digest, 64)
	require.Equal(t, "ATTEMPT_COMPLETE", release)
}

// The original h counterexample is retained in baseline source and evidence.
// h1 serialises the same real deferred-trigger interleaving with SQL revocation.
func TestDelegationRevocationCommitOrdering(t *testing.T) {
	f := newDelegationFixture(t)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	grant := f.consent(t, tokens.AccessToken, cookies)
	proof := f.proof(t, tokens.AccessToken, grant)
	tc, err := f.handler.verificationTC(context.Background(), "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	_, jti, expiry, err := tc.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	name := "h_race_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	key := time.Now().UnixNano()
	sql := fmt.Sprintf(`CREATE FUNCTION identity.%s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.binding_id='%s'::uuid AND NEW.action='proof.redeemed' THEN PERFORM pg_advisory_xact_lock(%d); END IF; RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER %s AFTER INSERT ON identity.delegation_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.%s();`, name, f.binding.ID, key, name, name)
	_, err = f.pool.Exec(context.Background(), sql)
	require.NoError(t, err)
	defer func() {
		_, e := f.pool.Exec(context.Background(), fmt.Sprintf(`DROP TRIGGER %s ON identity.delegation_events; DROP FUNCTION identity.%s()`, name, name))
		require.NoError(t, e)
	}()
	conn, err := f.pool.Acquire(context.Background())
	require.NoError(t, err)
	defer conn.Release()
	_, err = conn.Exec(context.Background(), `SELECT pg_advisory_lock($1)`, key)
	require.NoError(t, err)
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key) //nolint:errcheck
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- f.redeem(t, proof) }()
	require.Eventually(t, func() bool {
		var n int
		err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename='h_runtime' AND wait_event='advisory'`).Scan(&n)
		return err == nil && n > 0
	}, 3*time.Second, 10*time.Millisecond)
	revoked := make(chan error, 1)
	go func() { revoked <- f.handler.store.RevokeToken(context.Background(), jti, time.Until(expiry)) }()
	select {
	case err := <-revoked:
		t.Fatalf("revocation confirmed before issuance released source lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_, err = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key)
	require.NoError(t, err)
	select {
	case rec := <-result:
		require.Equal(t, 200, rec.Code, "issuance commits before the waiting revocation")
		require.Contains(t, rec.Body.String(), "access_token")
	case <-time.After(5 * time.Second):
		t.Fatal("race reproducer did not finish")
	}
	require.NoError(t, <-revoked)
	var n int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT count(*) FROM identity.delegation_proofs WHERE assertion_hash=$1 AND consumed_at IS NOT NULL`, delegation.Hash(proof)).Scan(&n))
	require.Equal(t, 1, n)
	assertDelegationRejected(t, f.redeem(t, proof))
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"binding_id": {f.binding.ID.String()}, "grant_id": {grant.String()}, "parent_token": {tokens.AccessToken}}))
	t.Log("I commits before R; after confirmed R, no further D/T_B authority is issued. Already emitted JWT resource acceptance is separate.")
}
