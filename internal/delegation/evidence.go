package delegation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
)

// ReadPrivateFile refuses symlinks in every path component, follows no links
// during open, and requires a private regular file. Descriptor-relative traversal confines resolution
// even if a parent is concurrently replaced. This checks filesystem properties,
// not whether the operator actually placed it outside the backup domain.
func ReadPrivateFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("absolute private file required")
	}
	path = filepath.Clean(path)
	current := string(filepath.Separator)
	parts := splitPath(path)
	for _, part := range parts {
		current = filepath.Join(current, part)
		st, err := os.Lstat(current)
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink or inaccessible evidence path")
		}
	}
	f, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > limit {
		return nil, fmt.Errorf("private bounded regular file required")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, fmt.Errorf("invalid evidence size")
	}
	return raw, nil
}

func splitPath(path string) []string {
	var out []string
	for path != string(filepath.Separator) && path != "." {
		out = append([]string{filepath.Base(path)}, out...)
		path = filepath.Dir(path)
	}
	return out
}

// RecoveryReceipt statements are trusted human assertions, NOT cryptographic
// evidence of the fleet. The original raw bytes are retained externally.
type RecoveryReceipt struct {
	Profile            string    `json:"profile"`
	ReceiptID          uuid.UUID `json:"receipt_id"`
	InstallationID     uuid.UUID `json:"installation_id"`
	Lineage            uuid.UUID `json:"lineage"`
	Epoch              string    `json:"epoch"`
	Action             string    `json:"action"`
	Actor              string    `json:"actor"`
	ObservedAt         time.Time `json:"observed_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	Classification     string    `json:"classification"`
	AllWritersIsolated bool      `json:"all_writers_isolated"`
	RestartBlocked     bool      `json:"restart_blocked"`
	ReleaseVerified    bool      `json:"q_release_verified"`
	UnknownWriters     *bool     `json:"unknown_writers"`
	BarrierDigest      string    `json:"barrier_sha256"`
	InventoryDigest    string    `json:"inventory_sha256"`
	PinsInstalled      bool      `json:"pins_installed,omitempty"`
	RedisVerified      bool      `json:"redis_continuity_verified,omitempty"`
	ResourceVerified   bool      `json:"q_resource_verified,omitempty"`
	ResourceStrategy   string    `json:"resource_strategy,omitempty"`
	ResourceDigest     string    `json:"resource_evidence_sha256,omitempty"`
	ResourceNotBefore  time.Time `json:"resource_not_before,omitempty"`
}

func ParseRecoveryReceipt(raw []byte, action string, pin Gate, epoch string, changedAt, now time.Time) (RecoveryReceipt, error) {
	var r RecoveryReceipt
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) > 16384 || d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF {
		return r, ErrDenied
	}
	if r.Profile != "standard-stop-world-v1" || r.ReceiptID == uuid.Nil || r.InstallationID != pin.InstallationID || r.Lineage != pin.Lineage || r.Epoch != epoch || r.Action != action || r.Classification != "OPERATOR_ATTESTED" || len(r.Actor) < 1 || len(r.Actor) > 256 || r.ObservedAt.Before(changedAt) || r.ObservedAt.After(now) || !r.ExpiresAt.After(now) || r.ExpiresAt.Sub(r.ObservedAt) > 15*time.Minute || !r.AllWritersIsolated || !r.RestartBlocked || !r.ReleaseVerified || r.UnknownWriters == nil || *r.UnknownWriters || !digestValid(r.BarrierDigest) || !digestValid(r.InventoryDigest) {
		return r, ErrDenied
	}
	if action != "quarantine" && action != "prepare" && action != "reopen" {
		return r, ErrDenied
	}
	if action == "reopen" {
		if !r.PinsInstalled || !r.RedisVerified || !r.ResourceVerified || !digestValid(r.ResourceDigest) {
			return r, ErrDenied
		}
		switch r.ResourceStrategy {
		case "verified_invalidation":
		case "verified_expiry":
			if r.ResourceNotBefore.IsZero() || r.ResourceNotBefore.After(now) {
				return r, ErrDenied
			}
		default:
			return r, ErrDenied
		}
	}
	return r, nil
}
func digestValid(v string) bool { b, e := hex.DecodeString(v); return e == nil && len(b) == 32 }

// BurnReceipt durably reserves a receipt before SQL. Failure/ambiguous SQL needs
// a new operator observation and receipt, never automatic reuse of authority.
func BurnReceipt(dir string, r RecoveryReceipt, raw []byte) error {
	if r.ReceiptID == uuid.Nil {
		return ErrDenied
	}
	return persistEvidence(dir, "receipt-"+r.ReceiptID.String()+".json", raw)
}

func BurnLineage(dir string, lineage uuid.UUID, raw []byte) error {
	if lineage == uuid.Nil {
		return ErrDenied
	}
	return persistEvidence(dir, lineage.String()+".json", raw)
}

func persistEvidence(dir, name string, raw []byte) error {
	if !filepath.IsAbs(dir) {
		return ErrDenied
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return ErrDenied
	}
	// Reject symlink parents too. Descriptor-relative open prevents parent replacement from redirecting the write.
	current := string(filepath.Separator)
	for _, p := range splitPath(filepath.Clean(dir)) {
		current = filepath.Join(current, p)
		s, e := os.Lstat(current)
		if e != nil || s.Mode()&os.ModeSymlink != 0 {
			return ErrDenied
		}
	}
	d, err := openNoFollow(dir, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	st, err = d.Stat()
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return ErrDenied
	}
	f, err := createAt(d, name)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return d.Sync()
}
