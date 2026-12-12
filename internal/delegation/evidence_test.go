package delegation

import (
	"encoding/json"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryReceiptContract(t *testing.T) {
	now := time.Now().UTC()
	no := false
	pin := Gate{InstallationID: uuid.New(), Lineage: uuid.New()}
	valid := RecoveryReceipt{Profile: "standard-stop-world-v1", ReceiptID: uuid.New(), InstallationID: pin.InstallationID, Lineage: pin.Lineage, Epoch: "epoch", Action: "reopen", Actor: "laboratory-only", ObservedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), Classification: "OPERATOR_ATTESTED", AllWritersIsolated: true, RestartBlocked: true, ReleaseVerified: true, UnknownWriters: &no, BarrierDigest: strings.Repeat("a", 64), InventoryDigest: strings.Repeat("b", 64), PinsInstalled: true, RedisVerified: true, ResourceVerified: true, ResourceStrategy: "verified_expiry", ResourceDigest: strings.Repeat("c", 64), ResourceNotBefore: now.Add(-time.Second)}
	check := func(r RecoveryReceipt) error {
		raw, e := json.Marshal(r)
		require.NoError(t, e)
		_, e = ParseRecoveryReceipt(raw, "reopen", pin, "epoch", now.Add(-2*time.Minute), now)
		return e
	}
	require.NoError(t, check(valid))
	for name, mutate := range map[string]func(*RecoveryReceipt){
		"other-installation": func(r *RecoveryReceipt) { r.InstallationID = uuid.New() },
		"stale-lineage":      func(r *RecoveryReceipt) { r.Lineage = uuid.New() },
		"stale-epoch":        func(r *RecoveryReceipt) { r.Epoch = "old" },
		"wrong-action":       func(r *RecoveryReceipt) { r.Action = "prepare" },
		"future-observation": func(r *RecoveryReceipt) { r.ObservedAt = now.Add(time.Second) },
		"before-transition":  func(r *RecoveryReceipt) { r.ObservedAt = now.Add(-3 * time.Minute) },
		"expired":            func(r *RecoveryReceipt) { r.ExpiresAt = now },
		"overlong":           func(r *RecoveryReceipt) { r.ExpiresAt = now.Add(time.Hour) },
		"false-auto-proof":   func(r *RecoveryReceipt) { r.Classification = "AUTOMATICALLY_VERIFIED" },
		"missing-inventory":  func(r *RecoveryReceipt) { r.InventoryDigest = "" },
		"malformed-digest":   func(r *RecoveryReceipt) { r.BarrierDigest = strings.Repeat("x", 64) },
		"unknown-writers":    func(r *RecoveryReceipt) { r.UnknownWriters = nil },
		"expiry-not-reached": func(r *RecoveryReceipt) { r.ResourceNotBefore = now.Add(time.Second) },
		"resource-unknown":   func(r *RecoveryReceipt) { r.ResourceStrategy = "UNKNOWN" },
	} {
		t.Run(name, func(t *testing.T) { r := valid; mutate(&r); require.Error(t, check(r)) })
	}
	raw, _ := json.Marshal(valid)
	_, e := ParseRecoveryReceipt(append(raw, []byte(" {}")...), "reopen", pin, "epoch", now.Add(-2*time.Minute), now)
	require.Error(t, e)
	raw = []byte(strings.Replace(string(raw), `"profile":`, `"unsupported":true,"profile":`, 1))
	_, e = ParseRecoveryReceipt(raw, "reopen", pin, "epoch", now.Add(-2*time.Minute), now)
	require.Error(t, e)
}
func TestRecoveryEvidencePrivateFilesAndOneUse(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	path := filepath.Join(dir, "receipt.json")
	require.NoError(t, os.WriteFile(path, []byte("receipt"), 0600))
	_, err := ReadPrivateFile(path, 16)
	require.NoError(t, err)
	_, err = ReadPrivateFile(path, 2)
	require.Error(t, err)
	require.NoError(t, os.Chmod(path, 0644))
	_, err = ReadPrivateFile(path, 16)
	require.Error(t, err)
	require.NoError(t, os.Chmod(path, 0600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(path, link))
	_, err = ReadPrivateFile(link, 16)
	require.Error(t, err)
	parent := filepath.Join(t.TempDir(), "linked-parent")
	require.NoError(t, os.Symlink(dir, parent))
	_, err = ReadPrivateFile(filepath.Join(parent, "receipt.json"), 16)
	require.Error(t, err)
	_, err = ReadPrivateFile("relative", 16)
	require.Error(t, err)
	r := RecoveryReceipt{ReceiptID: uuid.New()}
	require.NoError(t, BurnReceipt(dir, r, []byte("synthetic lab receipt")))
	require.Error(t, BurnReceipt(dir, r, []byte("retry")))
	require.Error(t, BurnReceipt(parent, RecoveryReceipt{ReceiptID: uuid.New()}, nil))
}
