package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/url"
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
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestSignedReceipt(t *testing.T) {
	sign, public := reviewer(t)
	pin := delegation.Gate{InstallationID: uuid.New(), Lineage: uuid.New()}
	f := fence{Lineage: pin.Lineage, Epoch: uuid.NewString(), State: "CLOSING", ChangedAt: time.Now().UTC().Add(-time.Minute)}
	r := attestation("quarantine", pin, f)
	raw := sign(r)
	verified, err := readReceipt(raw, public)
	require.NoError(t, err)
	require.NoError(t, verified.validate("quarantine", pin, f, time.Now().UTC()))
	var env envelope
	require.NoError(t, json.Unmarshal(raw, &env))
	env.Payload = bytes.ReplaceAll(env.Payload, []byte("quarantine"), []byte("prepare"))
	modified, err := json.Marshal(env)
	require.NoError(t, err)
	_, err = readReceipt(modified, public)
	require.ErrorIs(t, err, errReceipt)
	_, unrelated := reviewer(t)
	_, err = readReceipt(raw, unrelated)
	require.ErrorIs(t, err, errReceipt)
	require.ErrorIs(t, verified.validate("quarantine", pin, f, time.Now().UTC().Add(time.Hour)), errReceipt)
	f.ChangedAt = f.ChangedAt.Add(time.Second)
	require.ErrorIs(t, verified.validate("quarantine", pin, f, time.Now().UTC()), errReceipt)
}

func reviewer(t *testing.T) (func(receipt) []byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return func(r receipt) []byte {
		raw, err := json.Marshal(r)
		require.NoError(t, err)
		signed, err := json.Marshal(envelope{raw, ed25519.Sign(key, append([]byte(receiptDomain), raw...))})
		require.NoError(t, err)
		return signed
	}, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func attestation(action string, pin delegation.Gate, f fence) receipt {
	unknown := false
	now := time.Now().UTC()
	return receipt{Profile: recoveryProfile, ID: uuid.New(), Action: action, Installation: pin.InstallationID, Lineage: pin.Lineage, Epoch: f.Epoch, State: f.State, FenceChangedAt: f.ChangedAt, ObservedAt: now, ExpiresAt: now.Add(time.Minute), AllWritersIsolated: true, RestartBlocked: true, ReleaseVerified: true, UnknownWriters: &unknown, Barrier: strings.Repeat("a", 64), Inventory: strings.Repeat("b", 64), Backup: strings.Repeat("c", 64)}
}

func TestRestrictedOperatorRecovery(t *testing.T) {
	dsn := os.Getenv("A2D_TEST_OPERATOR_DSN")
	runtimeDSN := os.Getenv("TEST_DATABASE_URL_RUNTIME")
	redisURL := os.Getenv("TEST_REDIS_URL")
	if dsn == "" || runtimeDSN == "" || redisURL == "" {
		t.Skip("isolated PostgreSQL and Redis and separate runtime/operator logins required")
	}
	ctx := t.Context()
	for _, s := range []string{dsn, runtimeDSN} {
		cfg, err := pgx.ParseConfig(s)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", cfg.Host)
		require.Equal(t, "clavex_rel03_delegation", cfg.Database)
	}
	options, err := redis.ParseURL(redisURL)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(options.Addr, "127.0.0.1:"))
	rd := redis.NewClient(options)
	t.Cleanup(func() { rd.Close() })
	info, err := rd.Info(ctx, "server").Result()
	require.NoError(t, err)
	pin := delegation.Gate{InstallationID: uuid.New()}
	var marker string
	for _, line := range strings.Split(info, "\n") {
		if id, ok := strings.CutPrefix(line, "run_id:"); ok {
			marker = strings.TrimSpace(id) + ":" + uuid.NewString()
			break
		}
	}
	require.NotEmpty(t, marker)
	require.NoError(t, rd.Set(ctx, "delegation:continuity:"+pin.InstallationID.String(), marker, time.Hour).Err())
	t.Setenv("CLAVEX_DELEGATION_OPERATOR_DSN", dsn)
	t.Setenv("CLAVEX_DELEGATION_RECOVERY_REDIS_URL", redisURL)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	sign, public := reviewer(t)
	write := func(name string, raw []byte) string {
		t.Helper()
		file := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(file, raw, 0600))
		return file
	}
	publicFile := write("reviewer.pem", public)
	pinFile := func(g delegation.Gate) string {
		raw, err := json.Marshal(g)
		require.NoError(t, err)
		return write("pin.json", raw)
	}
	invoke := func(action string, r *receipt) (string, error) {
		t.Helper()
		var out bytes.Buffer
		args := []string{"-action", action, "-pin", pinFile(pin), "-reviewer-key", publicFile, "-journal", dir}
		if r != nil {
			args = append(args, "-receipt", write("input.json", sign(*r)))
		}
		err := run(args, &out)
		return out.String(), err
	}
	status := func() fence {
		t.Helper()
		raw, err := invoke("status", nil)
		require.NoError(t, err)
		var f fence
		require.NoError(t, json.Unmarshal([]byte(raw), &f))
		return f
	}
	require.Equal(t, "UNINITIALISED", status().State)
	prepare := attestation("prepare", pin, status())
	prepare.NextLineage = uuid.New()
	prepare.Marker = marker
	raw, err := invoke("prepare", &prepare)
	require.NoError(t, err)
	_, err = invoke("prepare", &prepare)
	require.Error(t, err)
	require.NoError(t, json.Unmarshal([]byte(raw), &pin))
	f := status()
	require.Equal(t, "RECOVERING", f.State)
	reopen := attestation("reopen", pin, f)
	reopen.Marker = marker
	_, err = invoke("reopen", &reopen)
	require.ErrorIs(t, err, errReceipt)
	reopen.PinsInstalled, reopen.RedisVerified, reopen.ResourceVerified = true, true, true
	reopen.ResourceStrategy = "verified_invalidation"
	reopen.ResourceEvidence = strings.Repeat("d", 64)
	_, err = invoke("reopen", &reopen)
	require.NoError(t, err)
	require.Equal(t, "ACTIVE", status().State)
	_, err = invoke("reopen", &reopen)
	require.Error(t, err)
	_, err = invoke("close", nil)
	require.NoError(t, err)
	quarantine := attestation("quarantine", pin, status())
	_, err = invoke("quarantine", &quarantine)
	require.NoError(t, err)
	require.Equal(t, "QUARANTINED", status().State)
	// The optional fixture keeps the external pin and replay journal unchanged
	// while PostgreSQL is restored into a separate disposable database.
	backupDigest := ""
	previousPin := pin
	var revokedBinding uuid.UUID
	if os.Getenv("A2D_TEST_BACKUP_RESTORE") == "1" {
		restoredName := "clavex_rel03_receipt_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		docker := func(args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "docker", append([]string{"exec", "-i", "clavex-rel03-pg"}, args...)...)
		}
		row, err := docker("psql", "-U", "postgres", "-At", "-d", "clavex_rel03_delegation", "-c",
			"SELECT b.id FROM identity.delegation_bindings b JOIN identity.cross_org_trusts tr ON tr.id=b.trust_id JOIN identity.organizations o ON o.id=tr.source_org_id WHERE b.revoked AND o.slug LIKE 'rel03-source-%' ORDER BY b.id LIMIT 1").Output()
		require.NoError(t, err)
		revokedBinding, err = uuid.Parse(strings.TrimSpace(string(row)))
		require.NoError(t, err, "run the mounted delegation consent and revocation fixture before the restore exercise")
		archivePath := filepath.Join(dir, "quarantined.dump")
		archive, err := os.OpenFile(archivePath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		require.NoError(t, err)
		defer archive.Close()
		dump := docker("pg_dump", "-U", "postgres", "-Fc", "-d", "clavex_rel03_delegation")
		dump.Stdout = archive
		require.NoError(t, dump.Run())
		require.NoError(t, archive.Sync())
		_, err = archive.Seek(0, io.SeekStart)
		require.NoError(t, err)
		hash := sha256.New()
		_, err = io.Copy(hash, archive)
		require.NoError(t, err)
		backupDigest = hex.EncodeToString(hash.Sum(nil))
		require.NoError(t, docker("createdb", "-U", "postgres", restoredName).Run())
		t.Cleanup(func() {
			require.NoError(t, exec.Command("docker", "exec", "clavex-rel03-pg", "dropdb", "-U", "postgres", restoredName).Run())
		})
		_, err = archive.Seek(0, io.SeekStart)
		require.NoError(t, err)
		restore := docker("pg_restore", "-U", "postgres", "--exit-on-error", "-d", restoredName)
		restore.Stdin = archive
		require.NoError(t, restore.Run())
		for _, entry := range []struct{ env, dsn string }{
			{"CLAVEX_DELEGATION_OPERATOR_DSN", dsn}, {"TEST_DATABASE_URL_RUNTIME", runtimeDSN},
		} {
			target, err := url.Parse(entry.dsn)
			require.NoError(t, err)
			target.Path = "/" + restoredName
			t.Setenv(entry.env, target.String())
		}
		runtimeDSN = os.Getenv("TEST_DATABASE_URL_RUNTIME")
		require.Equal(t, "QUARANTINED", status().State)
		_, err = invoke("quarantine", &quarantine)
		require.Error(t, err)
		t.Log("verified PostgreSQL archive restored with operator/runtime privileges and external journal retained")
	}
	replace := attestation("prepare", pin, status())
	marker = strings.SplitN(marker, ":", 2)[0] + ":" + uuid.NewString()
	replace.NextLineage, replace.Marker = uuid.New(), marker
	require.NoError(t, rd.Set(ctx, "delegation:continuity:"+pin.InstallationID.String(), marker, time.Hour).Err())
	if backupDigest != "" {
		replace.Backup = backupDigest
	}
	reused := replace
	reused.ID = quarantine.ID
	_, err = invoke("prepare", &reused)
	require.ErrorContains(t, err, "reserve one-use receipt")
	raw, err = invoke("prepare", &replace)
	require.NoError(t, err)
	_, err = invoke("status", nil)
	require.ErrorContains(t, err, "SQL lineage differ")
	require.NoError(t, json.Unmarshal([]byte(raw), &pin))
	require.Equal(t, "RECOVERING", status().State)
	recovered := attestation("reopen", pin, status())
	recovered.Marker = marker
	recovered.PinsInstalled, recovered.RedisVerified, recovered.ResourceVerified = true, true, true
	recovered.ResourceStrategy = "verified_invalidation"
	recovered.ResourceEvidence = strings.Repeat("a", 64)
	_, err = invoke("reopen", &recovered)
	require.NoError(t, err)
	runtime, err := pgxpool.New(ctx, runtimeDSN)
	require.NoError(t, err)
	defer runtime.Close()
	store := delegation.Store{Pool: runtime, GatePath: pinFile(pin)}
	current, err := store.CurrentGate(ctx)
	require.NoError(t, err)
	require.Equal(t, pin.Lineage, current.Lineage)
	require.Equal(t, pin.Lineage.String(), current.Epoch)
	if revokedBinding != uuid.Nil {
		err = store.Transaction(ctx, current, uuid.NewString(), func(tx *delegation.Tx) error {
			binding, err := tx.Binding(revokedBinding)
			require.NoError(t, err)
			require.True(t, binding.Revoked)
			require.Equal(t, delegation.ErrDenied, tx.Live(binding))
			return delegation.ErrDenied
		})
		require.ErrorIs(t, err, delegation.ErrDenied)
		old := delegation.Store{Pool: runtime, GatePath: pinFile(previousPin)}
		_, err = old.CurrentGate(ctx)
		require.Error(t, err)
		t.Log("recovered SQL retained mounted fixture revocation and rejected the previous external pin")
	}
	t.Setenv("CLAVEX_DELEGATION_OPERATOR_DSN", runtimeDSN)
	err = run([]string{"-pin", pinFile(pin)}, io.Discard)
	require.ErrorContains(t, err, "dedicated non-owner")
}
