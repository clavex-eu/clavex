package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
)

const receiptDomain = "clavex:a2d:self-hosted-recovery:v1\n"
const recoveryProfile = "standard-stop-world-v1"

var errReceipt = errors.New("recovery receipt rejected")

type envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type receipt struct {
	Profile            string    `json:"profile"`
	ID                 uuid.UUID `json:"receipt_id"`
	Action             string    `json:"action"`
	Installation       uuid.UUID `json:"installation_id"`
	Lineage            uuid.UUID `json:"lineage"`
	Epoch              string    `json:"epoch"`
	State              string    `json:"state"`
	FenceChangedAt     time.Time `json:"fence_changed_at"`
	ObservedAt         time.Time `json:"observed_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	AllWritersIsolated bool      `json:"all_writers_isolated"`
	RestartBlocked     bool      `json:"restart_blocked"`
	ReleaseVerified    bool      `json:"q_release_verified"`
	UnknownWriters     *bool     `json:"unknown_writers"`
	Barrier            string    `json:"barrier_sha256"`
	Inventory          string    `json:"inventory_sha256"`
	Backup             string    `json:"backup_sha256,omitempty"`
	NextLineage        uuid.UUID `json:"next_lineage,omitempty"`
	Marker             string    `json:"redis_marker,omitempty"`
	PinsInstalled      bool      `json:"pins_installed,omitempty"`
	RedisVerified      bool      `json:"redis_continuity_verified,omitempty"`
	ResourceVerified   bool      `json:"q_resource_verified,omitempty"`
	ResourceStrategy   string    `json:"resource_strategy,omitempty"`
	ResourceEvidence   string    `json:"resource_evidence_sha256,omitempty"`
	ResourceNotBefore  time.Time `json:"resource_not_before,omitempty"`
}

func decode(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errReceipt
	}
	return nil
}

func readFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute operator file path required")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return nil, errors.New("regular operator file with restricted writes required")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return nil, errors.New("operator file changed during open")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(raw)) > limit {
		return nil, errors.New("operator file exceeds size limit")
	}
	return raw, err
}

func readReceipt(raw, publicPEM []byte) (receipt, error) {
	var r receipt
	block, tail := pem.Decode(publicPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(tail)) != 0 {
		return r, errReceipt
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := key.(ed25519.PublicKey)
	var signed envelope
	if err != nil || !ok || decode(raw, &signed) != nil || len(signed.Payload) > 16384 || !ed25519.Verify(pub, append([]byte(receiptDomain), signed.Payload...), signed.Signature) || decode(signed.Payload, &r) != nil {
		return r, errReceipt
	}
	return r, nil
}

func isDigest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32
}

func (r receipt) validate(action string, pin delegation.Gate, f fence, now time.Time) error {
	if r.Profile != recoveryProfile || r.ID == uuid.Nil || r.Action != action || r.Installation != pin.InstallationID || r.Lineage != pin.Lineage || r.Epoch != f.Epoch || r.State != f.State || !r.FenceChangedAt.Equal(f.ChangedAt) || r.ObservedAt.Before(f.ChangedAt) || r.ObservedAt.After(now) || !now.Before(r.ExpiresAt) || r.ExpiresAt.Sub(r.ObservedAt) > 15*time.Minute || !r.AllWritersIsolated || !r.RestartBlocked || !r.ReleaseVerified || r.UnknownWriters == nil || *r.UnknownWriters || !isDigest(r.Barrier) || !isDigest(r.Inventory) {
		return errReceipt
	}
	switch action {
	case "quarantine":
		if f.State != "CLOSING" {
			return errReceipt
		}
	case "prepare":
		if r.NextLineage == uuid.Nil || r.NextLineage == pin.Lineage || (f.State != "UNINITIALISED" && !isDigest(r.Backup)) || f.State == "RECOVERING" {
			return errReceipt
		}
	case "reopen":
		if f.State != "RECOVERING" || !r.PinsInstalled || !r.RedisVerified || !r.ResourceVerified || !isDigest(r.ResourceEvidence) {
			return errReceipt
		}
		switch r.ResourceStrategy {
		case "verified_invalidation":
		case "verified_expiry":
			if r.ResourceNotBefore.IsZero() || r.ResourceNotBefore.After(now) {
				return errReceipt
			}
		default:
			return errReceipt
		}
	default:
		return errReceipt
	}
	return nil
}

// Persist before the SQL transition so ambiguous commits never permit replay.
func reserve(root *os.Root, name string, raw []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	if err = errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
