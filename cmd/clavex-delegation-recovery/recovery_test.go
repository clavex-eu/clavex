package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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
	replace := attestation("prepare", pin, status())
	replace.NextLineage, replace.Marker = uuid.New(), marker
	raw, err = invoke("prepare", &replace)
	require.NoError(t, err)
	_, err = invoke("status", nil)
	require.ErrorContains(t, err, "SQL lineage differ")
	require.NoError(t, json.Unmarshal([]byte(raw), &pin))
	require.Equal(t, "RECOVERING", status().State)
	t.Setenv("CLAVEX_DELEGATION_OPERATOR_DSN", runtimeDSN)
	err = run([]string{"-pin", pinFile(pin)}, io.Discard)
	require.ErrorContains(t, err, "dedicated non-owner")
}
