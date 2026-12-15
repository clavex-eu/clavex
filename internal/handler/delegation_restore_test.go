package handler

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Real SQL restore, two stopped OS workers, external fresh pin, isolated sink.
// This proves the test fleet's recovery, not inventory/fencing of real VM fleets.
func TestDelegationRealSQLRestoreRequiresExternalQuarantine(t *testing.T) {
	if os.Getenv("TEST_DELEGATION_SQL_RESTORE") != "isolated-only" {
		t.Skip("real SQL restore opt-in required; SKIP is not PASS")
	}
	cfg, e := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, e)
	require.True(t, strings.HasPrefix(cfg.ConnConfig.Database, "a2d2_restore_"))
	require.Equal(t, "127.0.0.1", cfg.ConnConfig.Host)
	container := os.Getenv("TEST_DELEGATION_PG_CONTAINER")
	require.True(t, strings.HasPrefix(container, "clavex-a2d2-"))
	name := cfg.ConnConfig.Database
	require.Regexp(t, "^a2d2_restore_[a-z0-9_]{1,32}$", name)
	mode, err := exec.Command("docker", "inspect", "--format", "{{.HostConfig.NetworkMode}}", container).Output()
	require.NoError(t, err)
	require.Equal(t, "none", strings.TrimSpace(string(mode)))
	owner := pgx.Identifier{cfg.ConnConfig.User}.Sanitize()
	f := newDelegationFixture(t)
	f.approve(t)
	keyPath := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(f.handler.tc.Keys.PrivateKey())}), 0600))
	a, stopA := startDelegationProcess(t, keyPath, f.handler.cfg.Auth.DelegationGateFile)
	b, stopB := startDelegationProcess(t, keyPath, f.handler.cfg.Auth.DelegationGateFile)
	source, receiver := *f, *f
	source.server = &httptest.Server{URL: a}
	receiver.server = &httptest.Server{URL: b}
	tokens, cookies := source.loginConfidential(t)
	grant := source.consent(t, tokens.AccessToken, cookies)
	proof := source.proof(t, tokens.AccessToken, grant)
	check, err := exec.Command("docker", "exec", container, "psql", "-XAt", "-U", "postgres", "-d", name, "-c", "SELECT installation_id FROM identity.delegation_fences WHERE installation_id='"+f.gate.InstallationID.String()+"'").Output()
	require.NoError(t, err)
	require.Equal(t, f.gate.InstallationID.String(), strings.TrimSpace(string(check)))
	dump := exec.Command("docker", "exec", container, "pg_dump", "-U", "postgres", "-d", cfg.ConnConfig.Database)
	backup, e := dump.Output()
	require.NoError(t, e)
	exchangeOutput(t, receiver.redeem(t, proof))
	jti, exp := parentJTI(t, f, tokens.AccessToken)
	require.NoError(t, f.handler.store.RevokeToken(context.Background(), jti, time.Until(exp)))
	_, e = f.pool.Exec(context.Background(), `UPDATE identity.delegation_grants SET revoked_at=clock_timestamp() WHERE id=$1`, grant)
	require.NoError(t, e)
	require.NoError(t, (delegation.Store{Pool: f.pool}).Close(context.Background(), f.gate.InstallationID, f.gate.Lineage, f.gate.Epoch))
	assertDelegationRejected(t, receiver.redeem(t, proof))
	// Actual child exit is waited for; listener removal alone would not suffice.
	stopA()
	stopB()
	parentHandler := f.server.Config.Handler
	f.server.Close()
	fresh := f.gate
	fresh.Lineage = uuid.New()
	fresh.Epoch = fresh.Lineage.String()
	fresh.NotBefore = time.Now().Truncate(time.Second)
	pin, e := json.Marshal(fresh)
	require.NoError(t, e)
	require.NoError(t, os.WriteFile(f.handler.cfg.Auth.DelegationGateFile, pin, 0600))
	// Full restore into a NEW database. Preserve the interrupted copy.
	f.pool.Reset()
	f.handler.pool.Reset()
	for _, q := range []string{"ALTER DATABASE " + name + " RENAME TO " + name + "_retained", "CREATE DATABASE " + name + " OWNER " + owner} {
		out, err := exec.Command("docker", "exec", container, "psql", "-U", "postgres", "-X", "-v", "ON_ERROR_STOP=1", "-c", q).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	restore := exec.Command("docker", "exec", "-i", container, "psql", "-U", "postgres", "-d", cfg.ConnConfig.Database, "-v", "ON_ERROR_STOP=1")
	restore.Stdin = bytes.NewReader(backup)
	var restoreLog bytes.Buffer
	restore.Stdout = &restoreLog
	restore.Stderr = &restoreLog
	require.NoError(t, restore.Run(), restoreLog.String())
	var oldState string
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT state FROM identity.delegation_fences WHERE installation_id=$1`, f.gate.InstallationID).Scan(&oldState))
	require.Equal(t, "ACTIVE", oldState, "actual SQL rollback includes old active fence")
	// Fresh external lineage denies the restored SQL authority, including new
	// processes. No automatic recovery based on SQL ACTIVE or Redis PING.
	restarted, stopRestarted := startDelegationProcess(t, keyPath, f.handler.cfg.Auth.DelegationGateFile)
	receiver.server = &httptest.Server{URL: restarted}
	assertDelegationRejected(t, receiver.redeem(t, proof))
	stopRestarted()
	receipt := map[string]any{"profile": "standard-stop-world-v1", "all_writers_isolated": true, "restart_blocked": true, "q_release_verified": true, "unknown_writers": false, "barrier_sha256": strings.Repeat("a", 64), "inventory_sha256": strings.Repeat("b", 64), "lineage_record_sha256": delegation.Hash(string(pin))}
	var marker string
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT redis_marker FROM identity.delegation_fences WHERE installation_id=$1`, fresh.InstallationID).Scan(&marker))
	_, e = f.pool.Exec(context.Background(), `SELECT identity.delegation_recover($1,$2,$3,$4,$5)`, fresh.InstallationID, fresh.Lineage, fresh.Epoch, marker, receipt)
	require.NoError(t, e)
	_, e = f.handler.delegationStore().CurrentGate(context.Background())
	require.Error(t, e)
	// Missing Q_resource evidence cannot reopen even though the DB is healthy.
	_, e = f.pool.Exec(context.Background(), `SELECT identity.delegation_reopen($1,$2,$3,'{}')`, fresh.InstallationID, fresh.Lineage, fresh.Epoch)
	require.Error(t, e)
	receipt["q_resource_verified"] = true
	receipt["pins_installed"] = true
	receipt["redis_continuity_verified"] = true
	_, e = f.pool.Exec(context.Background(), `SELECT identity.delegation_reopen($1,$2,$3,$4)`, fresh.InstallationID, fresh.Lineage, fresh.Epoch, receipt)
	require.NoError(t, e)
	recovered, _ := startDelegationProcess(t, keyPath, f.handler.cfg.Auth.DelegationGateFile)
	receiver.server = &httptest.Server{URL: recovered}
	f.server = httptest.NewServer(parentHandler)
	t.Cleanup(f.server.Close)
	assertDelegationRejected(t, receiver.redeem(t, proof))
	assertDelegationRejected(t, f.adminCall(t, "approve", f.adminA, f.org, 1, nil))
	// Positive recovery requires a new binding version, both approvals, a real
	// login after cutoff and new consent. Old SQL authority is never promoted.
	// Ensure NumericDate issuance is strictly after the SQL recovery cutoff.
	time.Sleep(1100 * time.Millisecond)
	f.gate = fresh
	rec := f.adminCall(t, "update", f.adminA, f.org, 1, f.binding.Spec)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &f.binding))
	f.approve(t)
	newParent, newCookies := f.loginConfidential(t)
	newGrant := f.consent(t, newParent.AccessToken, newCookies)
	require.NotEqual(t, grant, newGrant)
	newProof := f.proof(t, newParent.AccessToken, newGrant)
	out := exchangeOutput(t, receiver.redeem(t, newProof))
	f.verified(t, out.AccessToken, f.other, f.b.ClientID)
	// Receipt booleans are synthetic test-fleet evidence; no production or VM
	// resource-side acceptance/expiry claim is inferred from this positive test.
}
