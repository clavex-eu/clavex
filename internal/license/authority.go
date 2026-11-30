package license

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// This exact, non-JWT value is an internal SQL state, never an uploaded credential.
const clearedToken = "clavex:license-state:cleared:v1"
const observationBudget = 10 * time.Second

var (
	ErrAuthorityUnavailable = errors.New("license authority unavailable or commit outcome unconfirmed")
	ErrConflict             = errors.New("license authority is already initialized with a different state")
	ErrInvalidToken         = errors.New("invalid license credential")
	ErrBindingMismatch      = errors.New("license installation binding mismatch")
)

type transactionDB interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}
type authorityRecord struct {
	uuid string
	raw  *string
}

func (r authorityRecord) kind() string {
	if r.raw == nil {
		return "legacy"
	}
	if *r.raw == "" {
		return "community"
	}
	if *r.raw == clearedToken {
		return "cleared"
	}
	return "licensed"
}
func (r authorityRecord) token() string {
	if r.kind() != "licensed" {
		return ""
	}
	return strings.TrimSpace(*r.raw)
}
func (r authorityRecord) fingerprint() string {
	raw := ""
	if r.raw != nil {
		raw = *r.raw
	}
	sum := sha256.Sum256([]byte(r.kind() + ":" + raw))
	return hex.EncodeToString(sum[:])
}
func beginAuthority(ctx context.Context, pool complianceDB) (pgx.Tx, authorityRecord, error) {
	db, ok := pool.(transactionDB)
	if !ok {
		return nil, authorityRecord{}, ErrAuthorityUnavailable
	}
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, authorityRecord{}, ErrAuthorityUnavailable
	}
	var r authorityRecord
	var recovery bool
	var readOnly string
	err = tx.QueryRow(ctx, `SELECT installation_uuid::text, license_token, pg_is_in_recovery(), current_setting('transaction_read_only') FROM installation WHERE id=1 FOR UPDATE`).Scan(&r.uuid, &r.raw, &recovery, &readOnly)
	if err != nil || recovery || readOnly != "off" {
		_ = tx.Rollback(ctx)
		return nil, authorityRecord{}, ErrAuthorityUnavailable
	}
	return tx, r, nil
}
func rollback(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}

// observe computes existing compliance using the same locked authoritative row.
// Signature errors are restrictive observations, not a fallback to an old file.
func (c *Checker) observe(ctx context.Context, tx pgx.Tx, r authorityRecord) (*License, State, error) {
	kind := r.kind()
	var lic *License
	if kind == "licensed" {
		parsed, err := ParseLicenseToken(r.token())
		if err == nil {
			lic = parsed
		} else {
			kind = "invalid"
		}
	}
	// Use the UUID from the same locked authority row. A second binding
	// query must not mask a mismatch already observed before a later SQL error.
	mismatch := lic != nil && c.enforceBinding && !licenseBindingOK(lic.InstallationID, r.uuid)
	effective := lic
	if mismatch {
		effective = nil
	}
	observer := &Checker{pool: tx}
	s, err := observer.computeState(ctx, effective)
	if mismatch {
		s.Valid = false
		s.InstallationMismatch = true
		s.LicenseExpiresAt = lic.ExpiresAt
		s.WarningMessage = "License is bound to a different installation; reverting to community tier."
	}
	if kind == "invalid" {
		s.Valid = false
	}
	s.Authority = kind
	s.TokenFingerprint = r.fingerprint()
	return lic, s, err
}

// refresh is the production five-minute ticker path, also directly invoked by
// owned integration tests. It never reads a configured licence file.
func (c *Checker) refresh(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, observationBudget)
	defer cancel()
	c.transition.Lock()
	defer c.transition.Unlock()
	previous := c.snapshot.Load()
	tx, r, err := beginAuthority(ctx, c.pool)
	if err != nil {
		c.publishResult(previous, previous.lic, previous.rawToken, State{}, err, false)
		return
	}
	defer rollback(tx)
	lic, s, err := c.observe(ctx, tx, r)
	changed := s.TokenFingerprint != previous.state.TokenFingerprint || s.Authority != previous.state.Authority
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err == nil {
		s.ObservedAt = time.Now()
	} else {
		s.ObservedAt = previous.state.ObservedAt
	}
	// A confirmed restrictive authority observation dominates a previously paid cache.
	restrictive := s.Authority == "invalid" || s.Authority == "cleared" || s.Authority == "community" || s.Authority == "legacy" || s.InstallationMismatch
	raw := ""
	if lic != nil {
		raw = r.token()
	}
	c.publishResult(previous, lic, raw, s, err, changed || restrictive)
}

// Reload validates and durably commits an authorized operator upload before
// publishing it locally. Authorization belongs to the existing management API.
func (c *Checker) Reload(ctx context.Context, raw string) error {
	return c.mutate(ctx, "upload", raw, false)
}

// Bootstrap explicitly initializes legacy NULL only, or idempotently repeats the
// same initialized value. A licence file is submitted by an authorized operator.
func (c *Checker) Bootstrap(ctx context.Context, raw string, community bool) error {
	return c.mutate(ctx, "bootstrap", raw, community)
}

// Clear preserves a durable tombstone, never NULL or permission to bootstrap.
func (c *Checker) Clear(ctx context.Context) error { return c.mutate(ctx, "clear", "", false) }

func (c *Checker) mutate(parent context.Context, mode, raw string, community bool) (result error) {
	raw = strings.TrimSpace(raw)
	var lic *License
	if mode != "clear" && !community {
		parsed, err := ParseLicenseToken(raw)
		if err != nil {
			return ErrInvalidToken
		}
		lic = parsed
	} else if mode == "bootstrap" && raw != "" {
		return ErrInvalidToken
	}
	if mode == "upload" && community {
		return ErrInvalidToken
	}
	target := raw
	if mode == "clear" {
		target = clearedToken
	}
	ctx, cancel := context.WithTimeout(parent, observationBudget)
	defer cancel()
	c.transition.Lock()
	defer c.transition.Unlock()
	defer func() {
		if errors.Is(result, ErrAuthorityUnavailable) {
			p := c.snapshot.Load()
			c.publishResult(p, p.lic, p.rawToken, State{}, result, false)
		}
	}()
	tx, r, err := beginAuthority(ctx, c.pool)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	defer rollback(tx)
	if lic != nil && !licenseBindingOK(lic.InstallationID, r.uuid) {
		return ErrBindingMismatch
	}
	// Parsing can precede lock contention, so recheck signed expiry after locking.
	if lic != nil && !time.Now().Before(lic.ExpiresAt) {
		return ErrInvalidToken
	}
	if mode == "bootstrap" && r.raw != nil && *r.raw != target {
		return ErrConflict
	}
	candidate := authorityRecord{uuid: r.uuid, raw: &target}
	// The newly submitted token has already passed the fixed production verifier.
	observer := &Checker{pool: tx}
	s, err := observer.computeState(ctx, lic)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	s.Authority = candidate.kind()
	s.TokenFingerprint = candidate.fingerprint()
	if lic != nil && !time.Now().Before(lic.ExpiresAt) {
		return ErrInvalidToken
	}
	tag, err := tx.Exec(ctx, `UPDATE installation SET license_token=$1 WHERE id=1`, target)
	if err != nil || tag.RowsAffected() != 1 {
		return ErrAuthorityUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrAuthorityUnavailable
	}
	s.ObservedAt = time.Now()
	// No SQL or other fallible operation is needed between commit and publication.
	c.publishResult(c.snapshot.Load(), lic, candidate.token(), s, nil, true)
	return nil
}
