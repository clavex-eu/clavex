package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const signingKeyGracePeriod = 24 * time.Hour

// SigningKeyRow represents a row from the signing_keys table.
type SigningKeyRow struct {
	ID        uuid.UUID
	KID       string
	Algorithm string
	KeyEnc    []byte     // AES-256-GCM encrypted PKCS#8 DER: nonce(12) || ciphertext+tag
	Status    string     // "active" | "retired" | "expired"
	OrgID     *uuid.UUID // NULL = global installation key; NOT NULL = org-specific (BYOK)
	CreatedAt time.Time
	RetiredAt *time.Time
	ExpiresAt *time.Time
}

// SigningKeyRepository manages signing key persistence.
type SigningKeyRepository struct {
	pool *pgxpool.Pool
}

func NewSigningKeyRepository(pool *pgxpool.Pool) *SigningKeyRepository {
	return &SigningKeyRepository{pool: pool}
}

// GetActive returns the single global active signing key (org_id IS NULL),
// or pgx.ErrNoRows if none exists.
func (r *SigningKeyRepository) GetActive(ctx context.Context) (*SigningKeyRow, error) {
	const q = `
		SELECT id, kid, algorithm, key_enc, status, org_id, created_at, retired_at, expires_at
		FROM signing_keys
		WHERE status = 'active' AND org_id IS NULL AND key_use = 'sig' AND pqc_algorithm IS NULL
		LIMIT 1`

	row := queryForContext(ctx, r.pool).QueryRow(ctx, q)
	var k SigningKeyRow
	err := row.Scan(&k.ID, &k.KID, &k.Algorithm, &k.KeyEnc, &k.Status, &k.OrgID,
		&k.CreatedAt, &k.RetiredAt, &k.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// GetJWKSKeys returns all global keys (org_id IS NULL) that should appear in
// the public JWKS: the active key plus any retired keys within the grace window.
func (r *SigningKeyRepository) GetJWKSKeys(ctx context.Context) ([]*SigningKeyRow, error) {
	const q = `
		SELECT id, kid, algorithm, key_enc, status, org_id, created_at, retired_at, expires_at
		FROM signing_keys
		WHERE org_id IS NULL AND key_use = 'sig' AND pqc_algorithm IS NULL
		  AND (status = 'active' OR (status = 'retired' AND expires_at > NOW()))
		ORDER BY created_at DESC`

	rows, err := queryForContext(ctx, r.pool).Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []*SigningKeyRow
	for rows.Next() {
		var k SigningKeyRow
		if err := rows.Scan(&k.ID, &k.KID, &k.Algorithm, &k.KeyEnc, &k.Status, &k.OrgID,
			&k.CreatedAt, &k.RetiredAt, &k.ExpiresAt); err != nil {
			return nil, err
		}
		keys = append(keys, &k)
	}
	return keys, rows.Err()
}

// Insert stores a new global (org_id IS NULL) key as active.
func (r *SigningKeyRepository) Insert(ctx context.Context, kid, algorithm string, keyEnc []byte) error {
	const q = `
		INSERT INTO signing_keys (kid, algorithm, key_enc, status, org_id)
		VALUES ($1, $2, $3, 'active', NULL)`
	_, err := r.pool.Exec(ctx, q, kid, algorithm, keyEnc)
	return err
}

// RetireActive marks the current global active key as retired.
func (r *SigningKeyRepository) RetireActive(ctx context.Context) error {
	const q = `
		UPDATE signing_keys
		SET status     = 'retired',
		    retired_at = NOW(),
		    expires_at = NOW() + $1
		WHERE status = 'active' AND org_id IS NULL AND key_use = 'sig' AND pqc_algorithm IS NULL`
	_, err := r.pool.Exec(ctx, q, signingKeyGracePeriod)
	return err
}

// ExpireOldRetired transitions retired keys past their grace window to 'expired'.
// Call this periodically (e.g. once per hour) to keep the table tidy.
func (r *SigningKeyRepository) ExpireOldRetired(ctx context.Context) error {
	const q = `
		UPDATE signing_keys
		SET status = 'expired'
		WHERE status = 'retired' AND expires_at <= NOW()`
	_, err := r.pool.Exec(ctx, q)
	return err
}

// ── Per-org (BYOK) methods ────────────────────────────────────────────────────

// GetActiveForOrg returns the org-specific active signing key,
// or pgx.ErrNoRows if the org has not registered its own key.
func (r *SigningKeyRepository) GetActiveForOrg(ctx context.Context, orgID uuid.UUID) (*SigningKeyRow, error) {
	const q = `
		SELECT id, kid, algorithm, key_enc, status, org_id, created_at, retired_at, expires_at
		FROM signing_keys
		WHERE status = 'active' AND org_id = $1 AND key_use = 'sig' AND pqc_algorithm IS NULL
		LIMIT 1`

	row := queryForContext(ctx, r.pool).QueryRow(ctx, q, orgID)
	var k SigningKeyRow
	err := row.Scan(&k.ID, &k.KID, &k.Algorithm, &k.KeyEnc, &k.Status, &k.OrgID,
		&k.CreatedAt, &k.RetiredAt, &k.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// GetJWKSKeysForOrg returns all org-specific JWKS-eligible keys (active + retired
// within the grace window). The caller should fall back to GetJWKSKeys if the
// result is empty.
// GetJWKSKeysForOrg returns the classical signing keys published in an org's
// JWKS: the org's own active + retired-within-grace keys, PLUS the global
// (org_id IS NULL) active + retired-within-grace keys.
//
// Including the global key is what preserves token continuity across the switch
// to per-org keys: before the switch every org's issuer JWKS served the shared
// global key, so tokens still in flight carry the global kid. A global UNIQUE
// constraint on kid means that kid lives in exactly one row and cannot be copied
// per-org, so the org JWKS must surface the global row itself. The migration
// retires the global key with a grace window, after which it drops out here.
func (r *SigningKeyRepository) GetJWKSKeysForOrg(ctx context.Context, orgID uuid.UUID) ([]*SigningKeyRow, error) {
	return r.getSigningKeysForOrg(ctx, orgID, false)
}

// GetAuditKeysForOrg includes historical public-key sources for offline audit
// proofs. These keys must never be used as the live OAuth verification set.
func (r *SigningKeyRepository) GetAuditKeysForOrg(ctx context.Context, orgID uuid.UUID) ([]*SigningKeyRow, error) {
	return r.getSigningKeysForOrg(ctx, orgID, true)
}
func (r *SigningKeyRepository) getSigningKeysForOrg(ctx context.Context, orgID uuid.UUID, historical bool) ([]*SigningKeyRow, error) {
	const q = `
		SELECT id, kid, algorithm, key_enc, status, org_id, created_at, retired_at, expires_at
		FROM signing_keys
		WHERE (org_id = $1 OR org_id IS NULL)
		  AND key_use = 'sig'
		  AND pqc_algorithm IS NULL
		  AND ($2 OR status = 'active' OR (status = 'retired' AND expires_at > NOW()))
		ORDER BY created_at DESC`

	rows, err := queryForContext(ctx, r.pool).Query(ctx, q, orgID, historical)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []*SigningKeyRow
	for rows.Next() {
		var k SigningKeyRow
		if err := rows.Scan(&k.ID, &k.KID, &k.Algorithm, &k.KeyEnc, &k.Status, &k.OrgID,
			&k.CreatedAt, &k.RetiredAt, &k.ExpiresAt); err != nil {
			return nil, err
		}
		keys = append(keys, &k)
	}
	return keys, rows.Err()
}

// InsertForOrg stores a new org-specific key as active for the given org.
// key_source defaults to 'generated' (server-held material, auto-rotatable).
func (r *SigningKeyRepository) InsertForOrg(ctx context.Context, orgID uuid.UUID, kid, algorithm string, keyEnc []byte) error {
	const q = `
		INSERT INTO signing_keys (kid, algorithm, key_enc, status, org_id)
		VALUES ($1, $2, $3, 'active', $4)`
	_, err := r.pool.Exec(ctx, q, kid, algorithm, keyEnc, orgID)
	return err
}

// InsertImportedForOrg stores a new org-specific key as active, tagged
// key_source='imported' (BYOK / external custody). The scheduled rotation
// worker never regenerates imported keys.
func (r *SigningKeyRepository) InsertImportedForOrg(ctx context.Context, orgID uuid.UUID, kid, algorithm string, keyEnc []byte) error {
	const q = `
		INSERT INTO signing_keys (kid, algorithm, key_enc, status, org_id, key_source)
		VALUES ($1, $2, $3, 'active', $4, 'imported')`
	_, err := r.pool.Exec(ctx, q, kid, algorithm, keyEnc, orgID)
	return err
}

// RetireActiveGlobalOIDCWithGrace retires the global (org_id IS NULL) classical
// OIDC signing key with a caller-chosen grace window, so it keeps appearing in
// every org's JWKS (via GetJWKSKeysForOrg) for `grace` and then drops out. Used
// by the per-org key migration to end the transition period. Scoped to the
// classical sig key so it never touches the global PQC or request-object enc key.
func (r *SigningKeyRepository) RetireActiveGlobalOIDCWithGrace(ctx context.Context, grace time.Duration) error {
	const q = `
		UPDATE signing_keys
		SET status     = 'retired',
		    retired_at = NOW(),
		    expires_at = NOW() + $1
		WHERE status = 'active' AND org_id IS NULL AND pqc_algorithm IS NULL`
	_, err := r.pool.Exec(ctx, q, grace)
	return err
}

// GetActiveKeySourceForOrg returns the key_source ('generated' | 'imported') of
// the org's active signing key, or pgx.ErrNoRows if the org has no active key.
func (r *SigningKeyRepository) GetActiveKeySourceForOrg(ctx context.Context, orgID uuid.UUID) (string, error) {
	const q = `
		SELECT key_source FROM signing_keys
		WHERE status = 'active' AND org_id = $1 AND key_use = 'sig' AND pqc_algorithm IS NULL
		LIMIT 1`
	var source string
	err := queryForContext(ctx, r.pool).QueryRow(ctx, q, orgID).Scan(&source)
	return source, err
}

// RetireActiveForOrg marks the org's current active key as retired (grace 24 h).
func (r *SigningKeyRepository) RetireActiveForOrg(ctx context.Context, orgID uuid.UUID) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "clavex:signing:"+orgID.String()); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE signing_keys SET status='retired', retired_at=NOW(), expires_at=NOW()+$1 WHERE status='active' AND org_id=$2 AND key_use='sig' AND pqc_algorithm IS NULL`, signingKeyGracePeriod, orgID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DeleteAllForOrg hard-deletes every signing key for an org (use only when
// removing BYOK entirely; the org reverts to the global key).
func (r *SigningKeyRepository) DeleteAllForOrg(ctx context.Context, orgID uuid.UUID) error {
	const q = `DELETE FROM signing_keys WHERE org_id = $1 AND key_use = 'sig' AND pqc_algorithm IS NULL`
	_, err := r.pool.Exec(ctx, q, orgID)
	return err
}

// ensure pgx.ErrNoRows is used directly by callers
var _ = pgx.ErrNoRows

// ── PQC signing keys (migration 000162) ──────────────────────────────────────

// PQCSigningKeyRow represents a PQC signing key row (pqc_algorithm IS NOT NULL).
type PQCSigningKeyRow struct {
	ID                           uuid.UUID
	KID                          string
	Algorithm, KeyUse, KeyFormat string
	PQCAlgorithm                 string // 'ml-dsa-65' | 'slh-dsa-sha2-128s'
	KeyEnc                       []byte // AES-256-GCM encrypted raw private key bytes
	PQCPublicKey                 []byte // raw public key bytes (JWKS cache)
	Status                       string
	CreatedAt                    time.Time
}

// GetActivePQC returns the global active PQC signing key, or pgx.ErrNoRows if none.
func (r *SigningKeyRepository) GetActivePQC(ctx context.Context) (*PQCSigningKeyRow, error) {
	const q = `
		SELECT id, kid, pqc_algorithm, key_enc, pqc_public_key, status, created_at, algorithm, key_use, COALESCE(pqc_key_format,'')
		FROM signing_keys
		WHERE status = 'active' AND org_id IS NULL AND pqc_algorithm IS NOT NULL
		LIMIT 1`

	row := queryForContext(ctx, r.pool).QueryRow(ctx, q)
	var k PQCSigningKeyRow
	err := row.Scan(&k.ID, &k.KID, &k.PQCAlgorithm, &k.KeyEnc, &k.PQCPublicKey,
		&k.Status, &k.CreatedAt, &k.Algorithm, &k.KeyUse, &k.KeyFormat)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// InsertPQC stores a new global PQC key as active.
// algorithm is the JWA-style algorithm string (e.g. "CV-ML-DSA-65").
// pqcAlgorithm is the NIST name (e.g. "ml-dsa-65").
func (r *SigningKeyRepository) InsertPQC(ctx context.Context, kid, algorithm, pqcAlgorithm string, keyEnc, pqcPublicKey []byte) error {
	const q = `
		INSERT INTO signing_keys (kid, algorithm, key_enc, status, org_id, pqc_algorithm, pqc_public_key)
		VALUES ($1, $2, $3, 'active', NULL, $4, $5)`
	_, err := r.pool.Exec(ctx, q, kid, algorithm, keyEnc, pqcAlgorithm, pqcPublicKey)
	return err
}

// RetireActivePQC marks the current global active PQC key as retired (grace 24 h).
func (r *SigningKeyRepository) RetireActivePQC(ctx context.Context) error {
	const q = `
		UPDATE signing_keys
		SET status     = 'retired',
		    retired_at = NOW(),
		    expires_at = NOW() + $1
		WHERE status = 'active' AND org_id IS NULL AND pqc_algorithm IS NOT NULL`
	_, err := r.pool.Exec(ctx, q, signingKeyGracePeriod)
	return err
}

// ── Per-org PQC signing keys ──────────────────────────────────────────────────
//
// PQC keys share the signing_keys table (pqc_algorithm IS NOT NULL) and the same
// org_id column as classical keys — no separate table. The per-scope active
// index (migration 000169) keys on (org_id, key_use, pqc_algorithm, status), so
// an org may hold one active classical 'sig' key AND one active PQC key at once
// without collision. These mirror the OIDC per-org methods above.

// GetActivePQCForOrg returns the org-specific active PQC signing key, or
// pgx.ErrNoRows if the org has not registered its own PQC key.
func (r *SigningKeyRepository) GetActivePQCForOrg(ctx context.Context, orgID uuid.UUID) (*PQCSigningKeyRow, error) {
	const q = `
		SELECT id, kid, pqc_algorithm, key_enc, pqc_public_key, status, created_at, algorithm, key_use, COALESCE(pqc_key_format,'')
		FROM signing_keys
		WHERE status = 'active' AND org_id = $1 AND pqc_algorithm IS NOT NULL
		LIMIT 1`

	row := queryForContext(ctx, r.pool).QueryRow(ctx, q, orgID)
	var k PQCSigningKeyRow
	err := row.Scan(&k.ID, &k.KID, &k.PQCAlgorithm, &k.KeyEnc, &k.PQCPublicKey,
		&k.Status, &k.CreatedAt, &k.Algorithm, &k.KeyUse, &k.KeyFormat)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// InsertPQCForOrg stores a new org-specific PQC key as active for the given org.
func (r *SigningKeyRepository) InsertPQCForOrg(ctx context.Context, orgID uuid.UUID, kid, algorithm, pqcAlgorithm string, keyEnc, pqcPublicKey []byte) error {
	const q = `
		INSERT INTO signing_keys (kid, algorithm, key_enc, status, org_id, pqc_algorithm, pqc_public_key)
		VALUES ($1, $2, $3, 'active', $4, $5, $6)`
	_, err := r.pool.Exec(ctx, q, kid, algorithm, keyEnc, orgID, pqcAlgorithm, pqcPublicKey)
	return err
}

// RetireActivePQCForOrg marks the org's current active PQC key as retired
// (grace 24 h). Scoped to PQC rows so it never touches the org's classical key.
func (r *SigningKeyRepository) RetireActivePQCForOrg(ctx context.Context, orgID uuid.UUID) error {
	const q = `
		UPDATE signing_keys
		SET status     = 'retired',
		    retired_at = NOW(),
		    expires_at = NOW() + $1
		WHERE status = 'active' AND org_id = $2 AND pqc_algorithm IS NOT NULL`
	_, err := r.pool.Exec(ctx, q, signingKeyGracePeriod, orgID)
	return err
}

// ── Request-object encryption keys (migration 000168, key_use = 'enc') ────────
//
// Encryption keys share the signing_keys table and SigningKeyRow shape but are
// discriminated by key_use = 'enc'. algorithm holds the JWE key-management alg
// (e.g. 'RSA-OAEP-256'). Retired enc keys are kept within the grace window so a
// request object an RP encrypted to the previously published key can still be
// decrypted until the RP re-fetches the OP JWKS.

// GetActiveEnc returns the global active encryption key, or pgx.ErrNoRows if none.
func (r *SigningKeyRepository) GetActiveEnc(ctx context.Context) (*SigningKeyRow, error) {
	const q = `
		SELECT id, kid, algorithm, key_enc, status, org_id, created_at, retired_at, expires_at
		FROM signing_keys
		WHERE status = 'active' AND org_id IS NULL AND key_use = 'enc'
		LIMIT 1`

	row := queryForContext(ctx, r.pool).QueryRow(ctx, q)
	var k SigningKeyRow
	err := row.Scan(&k.ID, &k.KID, &k.Algorithm, &k.KeyEnc, &k.Status, &k.OrgID,
		&k.CreatedAt, &k.RetiredAt, &k.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// GetEncJWKSKeys returns all global encryption keys that should be usable: the
// active key plus any retired keys within the grace window (still decryptable
// and still published with use=enc so in-flight request objects verify).
func (r *SigningKeyRepository) GetEncJWKSKeys(ctx context.Context) ([]*SigningKeyRow, error) {
	const q = `
		SELECT id, kid, algorithm, key_enc, status, org_id, created_at, retired_at, expires_at
		FROM signing_keys
		WHERE org_id IS NULL AND key_use = 'enc'
		  AND (status = 'active' OR (status = 'retired' AND expires_at > NOW()))
		ORDER BY created_at DESC`

	rows, err := queryForContext(ctx, r.pool).Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []*SigningKeyRow
	for rows.Next() {
		var k SigningKeyRow
		if err := rows.Scan(&k.ID, &k.KID, &k.Algorithm, &k.KeyEnc, &k.Status, &k.OrgID,
			&k.CreatedAt, &k.RetiredAt, &k.ExpiresAt); err != nil {
			return nil, err
		}
		keys = append(keys, &k)
	}
	return keys, rows.Err()
}

// InsertEnc stores a new global encryption key as active.
// algorithm is the JWE key-management alg (e.g. "RSA-OAEP-256").
func (r *SigningKeyRepository) InsertEnc(ctx context.Context, kid, algorithm string, keyEnc []byte) error {
	const q = `
		INSERT INTO signing_keys (kid, algorithm, key_enc, status, org_id, key_use)
		VALUES ($1, $2, $3, 'active', NULL, 'enc')`
	_, err := r.pool.Exec(ctx, q, kid, algorithm, keyEnc)
	return err
}

// RetireActiveEnc marks the current global active encryption key as retired (grace 24 h).
func (r *SigningKeyRepository) RetireActiveEnc(ctx context.Context) error {
	const q = `
		UPDATE signing_keys
		SET status     = 'retired',
		    retired_at = NOW(),
		    expires_at = NOW() + $1
		WHERE status = 'active' AND org_id IS NULL AND key_use = 'enc'`
	_, err := r.pool.Exec(ctx, q, signingKeyGracePeriod)
	return err
}

// ErrImportedSigningKey prevents generated rotation from replacing BYOK material.
var ErrImportedSigningKey = errors.New("imported signing keys require explicit key replacement")

// OrgKeyReplacement describes one key category; classical and PQC rotations
// acquire the same scope lock but never retire one another's keys.
type OrgKeyReplacement struct {
	KID, Algorithm, PQCAlgorithm, Source           string
	KeyEnc, PQCPublicKey                           []byte
	ProvisionOnly, RejectImported, RequireExisting bool
	CompleteLegacyReset                            bool
}

// ReplaceForOrg commits retirement and insertion together. The scope lock also
// serialises first-use provisioning with imports and scheduled/manual rotation.
func (r *SigningKeyRepository) ReplaceForOrg(ctx context.Context, orgID uuid.UUID, key OrgKeyReplacement) (bool, error) {
	return r.replaceSigningKey(ctx, &orgID, key)
}

// ReplaceInstallationKey applies the same atomic replacement to global keys.
func (r *SigningKeyRepository) ReplaceInstallationKey(ctx context.Context, key OrgKeyReplacement) (bool, error) {
	return r.replaceSigningKey(ctx, nil, key)
}

func (r *SigningKeyRepository) replaceSigningKey(ctx context.Context, orgID *uuid.UUID, key OrgKeyReplacement) (bool, error) {
	scope := "installation"
	if orgID != nil {
		scope = orgID.String()
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "clavex:signing:"+scope); err != nil {
		return false, err
	}
	if key.CompleteLegacyReset {
		var pending bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM signing_keys WHERE org_id IS NOT DISTINCT FROM $1 AND pqc_replacement_pending)`, orgID).Scan(&pending); err != nil {
			return false, err
		}
		if !pending {
			return false, tx.Commit(ctx)
		}
		if _, err = tx.Exec(ctx, `UPDATE signing_keys SET pqc_replacement_pending=false WHERE org_id IS NOT DISTINCT FROM $1 AND pqc_replacement_pending`, orgID); err != nil {
			return false, err
		}
	}
	var source string
	err = tx.QueryRow(ctx, `SELECT key_source FROM signing_keys WHERE org_id IS NOT DISTINCT FROM $1 AND key_use='sig' AND status='active' AND COALESCE(pqc_algorithm,'')=$2 FOR UPDATE`, orgID, key.PQCAlgorithm).Scan(&source)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if errors.Is(err, pgx.ErrNoRows) && key.RequireExisting {
		return false, pgx.ErrNoRows
	}
	if err == nil && key.ProvisionOnly {
		return false, tx.Commit(ctx)
	}
	if err == nil && key.RejectImported && source == "imported" {
		return false, ErrImportedSigningKey
	}
	if _, err = tx.Exec(ctx, `UPDATE signing_keys SET status='retired', retired_at=NOW(), expires_at=NOW()+$3 WHERE org_id IS NOT DISTINCT FROM $1 AND key_use='sig' AND status='active' AND COALESCE(pqc_algorithm,'')=$2`, orgID, key.PQCAlgorithm, signingKeyGracePeriod); err != nil {
		return false, err
	}
	if key.Source == "" {
		key.Source = "generated"
	}
	var pqc any
	if key.PQCAlgorithm != "" {
		pqc = key.PQCAlgorithm
	}
	if _, err = tx.Exec(ctx, `INSERT INTO signing_keys (kid,algorithm,key_enc,status,org_id,key_use,key_source,pqc_algorithm,pqc_public_key,pqc_key_format) VALUES ($1,$2,$3,'active',$4,'sig',$5,$6,$7,CASE WHEN $6::text IS NULL THEN NULL ELSE 'mldsa65-seed-v1' END)`, key.KID, key.Algorithm, key.KeyEnc, orgID, key.Source, pqc, key.PQCPublicKey); err != nil {
		return false, fmt.Errorf("insert replacement key: %w", err)
	}
	return true, tx.Commit(ctx)
}

// InvalidateLegacyPQC serialises upgrade authentication, invalidation and audit.
// A table-level transaction lock also excludes concurrent old/new key writers.
// No key material or external identifiers enter the audit metadata.
func (r *SigningKeyRepository) InvalidateLegacyPQC(ctx context.Context, validate func(*PQCSigningKeyRow) error) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `LOCK TABLE signing_keys IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id,kid,pqc_algorithm,key_enc,pqc_public_key,status,created_at,algorithm,key_use,COALESCE(pqc_key_format,'') FROM signing_keys WHERE pqc_algorithm IS NOT NULL ORDER BY id`)
	if err != nil {
		return err
	}
	var legacy []PQCSigningKeyRow
	for rows.Next() {
		var k PQCSigningKeyRow
		if err = rows.Scan(&k.ID, &k.KID, &k.PQCAlgorithm, &k.KeyEnc, &k.PQCPublicKey, &k.Status, &k.CreatedAt, &k.Algorithm, &k.KeyUse, &k.KeyFormat); err != nil {
			rows.Close()
			return err
		}
		if err = validate(&k); err != nil {
			rows.Close()
			return fmt.Errorf("PQC upgrade record %s: %w", k.ID, err)
		}
		if k.KeyFormat == "circl-expanded-v0" {
			legacy = append(legacy, k)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, k := range legacy {
		if _, err = tx.Exec(ctx, `UPDATE signing_keys SET status='expired', retired_at=COALESCE(retired_at,NOW()), expires_at=NOW(),pqc_replacement_pending=(status='active'),pqc_key_format='circl-invalidated-v0' WHERE id=$1`, k.ID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO audit.audit_logs (org_id,action,resource_type,resource_id,status,metadata,event_id,spec_version,event_source,event_type) SELECT org_id,'key.pqc.experimental_invalidated','signing_key',id::text,'success','{"reason":"native-seed-transition","previous_format":"circl-expanded-v0"}'::jsonb,$2,'1.0','clavex','clavex.key.pqc.experimental_invalidated' FROM signing_keys WHERE id=$1`, k.ID, uuid.NewString()); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// PendingPQCResetScopes retains explicit overrides across a disabled upgrade.
func (r *SigningKeyRepository) PendingPQCResetScopes(ctx context.Context) ([]*uuid.UUID, error) {
	rows, err := r.pool.Query(ctx, `SELECT DISTINCT org_id FROM signing_keys WHERE pqc_replacement_pending`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var scopes []*uuid.UUID
	for rows.Next() {
		var id *uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		scopes = append(scopes, id)
	}
	return scopes, rows.Err()
}

// ReplaceInstallationEncryptionKey serialises JAR encryption bootstrap/rotation
// with the existing installation custody lock. Retirement and insertion commit
// together; a failed insert cannot remove the currently usable key.
func (r *SigningKeyRepository) ReplaceInstallationEncryptionKey(ctx context.Context, kid, algorithm string, encrypted []byte, provisionOnly bool) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('clavex:signing:installation',0))`); err != nil {
		return err
	}
	var current string
	err = tx.QueryRow(ctx, `SELECT kid FROM signing_keys WHERE org_id IS NULL AND key_use='enc' AND pqc_algorithm IS NULL AND status='active' FOR UPDATE`).Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err == nil && provisionOnly {
		return tx.Commit(ctx)
	}
	if _, err = tx.Exec(ctx, `UPDATE signing_keys SET status='retired',retired_at=NOW(),expires_at=NOW()+$1 WHERE org_id IS NULL AND key_use='enc' AND pqc_algorithm IS NULL AND status='active'`, signingKeyGracePeriod); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO signing_keys(kid,algorithm,key_enc,status,org_id,key_use) VALUES($1,$2,$3,'active',NULL,'enc')`, kid, algorithm, encrypted); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
