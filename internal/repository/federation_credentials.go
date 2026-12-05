package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type FederationKeyPurpose string

const (
	OpenIDFederationSigning FederationKeyPurpose = "openid-federation-signing"
	SAMLRequestSigning      FederationKeyPurpose = "saml-request-signing"
	SAMLAssertionSigning    FederationKeyPurpose = "saml-assertion-signing"
	SAMLDecryption          FederationKeyPurpose = "saml-decryption"
	SAMLMetadataSigning     FederationKeyPurpose = "saml-metadata-signing"
	// BundIDLegacyPair is only imported from the existing BundID SAML
	// registration, which uses the same registered certificate for both operations.
	BundIDLegacyPair       FederationKeyPurpose = "saml-bundid-legacy-pair"
	SPIDPlatformCredential FederationKeyPurpose = "saml-spid-platform"
)

func (p FederationKeyPurpose) Valid() bool {
	switch p {
	case OpenIDFederationSigning, SAMLRequestSigning, SAMLAssertionSigning, SAMLDecryption, SAMLMetadataSigning, BundIDLegacyPair, SPIDPlatformCredential:
		return true
	}
	return false
}

type FederationCredential struct {
	ID              uuid.UUID            `json:"id"`
	OrgID           *uuid.UUID           `json:"org_id"`
	Purpose         FederationKeyPurpose `json:"purpose"`
	Source          string               `json:"source"`
	State           string               `json:"state"`
	Certificate     []byte               `json:"certificate_der"`
	Fingerprint     string               `json:"certificate_sha256"`
	NotBefore       time.Time            `json:"not_before"`
	NotAfter        time.Time            `json:"not_after"`
	ChangedAt       time.Time            `json:"changed_at"`
	References      json.RawMessage      `json:"references,omitempty"`
	EncryptedKey    []byte               `json:"-"`
	PublicKeyDigest []byte               `json:"-"`
}

const federationCredentialCols = `k.id,k.org_id,k.key_use,k.key_source,k.federation_state,k.certificate_der,
	k.certificate_sha256,k.certificate_not_before,k.certificate_not_after,k.federation_changed_at`

func (c *FederationCredential) fields() []any {
	return []any{&c.ID, &c.OrgID, &c.Purpose, &c.Source, &c.State, &c.Certificate, &c.Fingerprint, &c.NotBefore, &c.NotAfter, &c.ChangedAt}
}

func (r *SigningKeyRepository) ListFederationCredentials(ctx context.Context, owner *uuid.UUID, provider *uuid.UUID) ([]FederationCredential, error) {
	rows, err := queryForContext(ctx, r.pool).Query(ctx, `SELECT `+federationCredentialCols+`,
	COALESCE((SELECT jsonb_agg(jsonb_build_object('provider_id',r.provider_id,'slot',r.slot)) FROM (
	SELECT p.id AS provider_id,v.slot FROM federation_providers p
	CROSS JOIN LATERAL jsonb_each_text(p.configuration) v(slot,ref)
	WHERE ($1::uuid IS NULL OR p.org_id=$1) AND ($2::uuid IS NULL OR p.id=$2)
	AND v.ref='managed:'||k.id::text AND v.slot IN ('signing_ref','encryption_ref','next_signing_ref','next_encryption_ref','previous_signing_ref','previous_encryption_ref')
	UNION ALL
	SELECT e.id,'signing_ref' FROM eidas_configs e
	WHERE e.org_id=$1 AND $2::uuid IS NULL AND e.managed_signing_id=k.id
	UNION ALL
	SELECT b.org_id,'bundid_saml_registration' FROM bundid_saml_configs b
	WHERE b.org_id=$1 AND $2::uuid IS NULL AND b.managed_credential_id=k.id
	UNION ALL
	SELECT sp.id,'spid_platform_registration' FROM spid_instance_config sp
	WHERE $1::uuid IS NULL AND $2::uuid IS NULL AND sp.managed_credential_id=k.id
	) r),'[]')
	FROM signing_keys k WHERE federation_state IS NOT NULL AND
	(k.org_id IS NOT DISTINCT FROM $1 OR ($2::uuid IS NOT NULL AND k.org_id IS NULL AND
	 EXISTS (SELECT 1 FROM federation_credential_grants g JOIN federation_providers p ON p.id=g.provider_id WHERE g.credential_id=k.id AND g.provider_id=$2 AND p.org_id=$1)))
	ORDER BY k.created_at DESC,k.id`, owner, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]FederationCredential, 0)
	for rows.Next() {
		var k FederationCredential
		if err := rows.Scan(append(k.fields(), &k.References)...); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (r *SigningKeyRepository) InsertFederationCredential(ctx context.Context, c FederationCredential) error {
	algorithm := "RSA-SHA256"
	if c.Purpose == SAMLDecryption {
		algorithm = "RSA-OAEP"
	}
	_, err := queryForContext(ctx, r.pool).Exec(ctx, `INSERT INTO signing_keys
	(id,kid,org_id,key_use,key_source,status,algorithm,key_enc,federation_state,certificate_der,
	 certificate_sha256,public_key_sha256,certificate_not_before,certificate_not_after,federation_changed_at)
	 VALUES($1,$2,$3,$4,$5,'expired',$6,$7,'ready',$8,$9,$10,$11,$12,clock_timestamp())`, c.ID,
		"federation:"+c.ID.String(), c.OrgID, c.Purpose, c.Source, algorithm, c.EncryptedKey, c.Certificate,
		c.Fingerprint, c.PublicKeyDigest, c.NotBefore, c.NotAfter)
	return err
}

func (r *SigningKeyRepository) ResolveFederationCredential(ctx context.Context, org, provider, id uuid.UUID, purpose FederationKeyPurpose) (FederationCredential, error) {
	var c FederationCredential
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT `+federationCredentialCols+`,k.key_enc
	FROM signing_keys k WHERE k.id=$1 AND k.key_use=$2 AND k.federation_state='ready'
	AND k.certificate_not_before<=statement_timestamp() AND k.certificate_not_after>statement_timestamp()
	AND (k.org_id=$3 OR (k.org_id IS NULL AND EXISTS
	(SELECT 1 FROM federation_credential_grants g JOIN federation_providers p ON p.id=g.provider_id WHERE g.credential_id=k.id AND g.provider_id=$4 AND p.org_id=$3)))`, id, purpose, org, provider).
		Scan(append(c.fields(), &c.EncryptedKey)...)
	return c, err
}

// ResolveSPIDCredential uses the singleton platform registration as the
// authority, independent of per-provider tenant credential grants.
func (r *SigningKeyRepository) ResolveSPIDCredential(ctx context.Context, registration, id uuid.UUID) (FederationCredential, error) {
	var key FederationCredential
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT `+federationCredentialCols+`,k.key_enc
		FROM signing_keys k JOIN spid_instance_config sp ON sp.managed_credential_id=k.id
		WHERE sp.id=$1 AND k.id=$2 AND k.key_use=$3 AND k.org_id IS NULL AND k.federation_state='ready'
		AND NOT pg_is_in_recovery()
		AND k.certificate_not_before<=statement_timestamp() AND k.certificate_not_after>statement_timestamp()`,
		registration, id, SPIDPlatformCredential).Scan(append(key.fields(), &key.EncryptedKey)...)
	return key, err
}

// SPIDPlatformCredentialUsable protects legacy resume and federated session
// reuse after a managed key is revoked while preserving pre-import behaviour.
func (r *SigningKeyRepository) SPIDPlatformCredentialUsable(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var allowed bool
	err := r.pool.QueryRow(ctx, `SELECT NOT pg_is_in_recovery() AND NOT EXISTS (
		SELECT 1 FROM spid_instance_config sp WHERE sp.managed_credential_id IS NOT NULL AND NOT EXISTS (
			SELECT 1 FROM signing_keys k WHERE k.id=sp.managed_credential_id AND k.org_id IS NULL
			  AND k.key_use=$1 AND k.federation_state='ready'
			  AND k.certificate_not_before<=statement_timestamp()
			  AND k.certificate_not_after>statement_timestamp()
		))`, SPIDPlatformCredential).Scan(&allowed)
	return allowed, err
}

// LockFederationCredential orders grant/key revocation against issuance.
// The provider lock is taken before this lock by issuance and assignment.
func LockFederationCredential(ctx context.Context, tx pgx.Tx, org, provider, id uuid.UUID, purpose FederationKeyPurpose, fingerprint string) (bool, error) {
	var keyOwner *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT org_id FROM signing_keys WHERE id=$1 AND key_use=$2
	AND federation_state='ready' AND certificate_sha256=$3
	AND certificate_not_before<=clock_timestamp() AND certificate_not_after>clock_timestamp()
	FOR SHARE`, id, purpose, fingerprint).Scan(&keyOwner)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if keyOwner != nil {
		return *keyOwner == org, nil
	}
	var grant uuid.UUID
	err = tx.QueryRow(ctx, `SELECT g.credential_id FROM federation_credential_grants g JOIN federation_providers p ON p.id=g.provider_id
	WHERE g.credential_id=$1 AND g.provider_id=$2 AND p.org_id=$3 FOR SHARE OF g`, id, provider, org).Scan(&grant)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (r *SigningKeyRepository) TransitionFederationCredential(ctx context.Context, owner *uuid.UUID, id uuid.UUID, state string, reasons ...string) error {
	reason := ""
	if len(reasons) != 0 {
		reason = reasons[0]
	}
	if state != "revoked" && state != "retired" ||
		reason != "" && (state != "revoked" || reason != "compromised" && reason != "unspecified") {
		return fmt.Errorf("invalid credential transition")
	}
	var changed int
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `WITH changed AS (
        UPDATE identity.signing_keys SET federation_state=$3,federation_changed_at=clock_timestamp()
        WHERE id=$1 AND org_id IS NOT DISTINCT FROM $2
        AND (federation_state='ready' OR (federation_state='revoked' AND $3='retired')
             OR (key_use='openid-federation-signing' AND federation_state IN ('retired','revoked') AND $3='revoked' AND $4='compromised'))
        AND ($3='revoked' OR certificate_not_after<=clock_timestamp())
        AND ($4='' OR key_use='openid-federation-signing')
        RETURNING id
    ), recorded AS (
        UPDATE identity.openid_federation_key_history h
        SET revoked_at=COALESCE(h.revoked_at,clock_timestamp()),
            revocation_reason=CASE WHEN $4='compromised' THEN 'compromised' ELSE COALESCE(h.revocation_reason,'unspecified') END,
            ended_at=COALESCE(h.ended_at,clock_timestamp())
        FROM changed WHERE $3='revoked' AND h.credential_id=changed.id
    ) SELECT count(*) FROM changed`, id, owner, state, reason).Scan(&changed)
	if err != nil {
		return err
	}
	if changed != 1 {
		return pgx.ErrNoRows
	}
	return nil
}

func ManagedCredentialID(ref string) (uuid.UUID, bool) {
	const prefix = "managed:"
	if len(ref) != len(prefix)+36 || ref[:len(prefix)] != prefix {
		return uuid.Nil, false
	}
	id, err := uuid.Parse(ref[len(prefix):])
	return id, err == nil && id != uuid.Nil && prefix+id.String() == ref
}

// LockFederationIssuanceKeys is called while holding the provider row lock.
func LockFederationIssuanceKeys(ctx context.Context, tx pgx.Tx, org, provider uuid.UUID, signing, encryption string) error {
	var currentSign, currentEnc, currentSignFP, currentEncFP, previousSign, previousEnc, previousSignFP, previousEncFP string
	var signingOverlap, encryptionOverlap bool
	err := tx.QueryRow(ctx, `SELECT configuration->>'signing_ref',configuration->>'encryption_ref',
	configuration->>'signing_sha256',configuration->>'encryption_sha256',
	COALESCE(configuration->>'previous_signing_ref',''),COALESCE(configuration->>'previous_encryption_ref',''),
	COALESCE(configuration->>'previous_signing_sha256',''),COALESCE(previous_encryption_fingerprint,''),
	COALESCE((configuration->>'previous_signing_retire_at')::timestamptz>clock_timestamp(),false),
	COALESCE(previous_encryption_until>clock_timestamp(),false)
	FROM federation_providers WHERE id=$1 AND org_id=$2`, provider, org).
		Scan(&currentSign, &currentEnc, &currentSignFP, &currentEncFP, &previousSign, &previousEnc, &previousSignFP, &previousEncFP, &signingOverlap, &encryptionOverlap)
	if err != nil {
		return err
	}
	check := func(ref string, purpose FederationKeyPurpose, fp string) error {
		if id, managed := ManagedCredentialID(ref); managed {
			ok, err := LockFederationCredential(ctx, tx, org, provider, id, purpose, fp)
			if err != nil {
				return err
			}
			if !ok {
				return ErrFederationAuthority
			}
		}
		return nil
	}
	if err := check(currentSign, SAMLRequestSigning, currentSignFP); err != nil {
		return err
	}
	if err := check(currentEnc, SAMLDecryption, currentEncFP); err != nil {
		return err
	}
	if signing != currentSignFP {
		if !signingOverlap || signing != previousSignFP {
			return ErrFederationAuthority
		}
		if err := check(previousSign, SAMLRequestSigning, previousSignFP); err != nil {
			return err
		}
	}
	if encryption != currentEncFP {
		if !encryptionOverlap || encryption != previousEncFP {
			return ErrFederationAuthority
		}
		if err := check(previousEnc, SAMLDecryption, previousEncFP); err != nil {
			return err
		}
	}
	return nil
}

func (r *SigningKeyRepository) ResolveOpenIDFederationSigner(ctx context.Context, owner *uuid.UUID, id uuid.UUID) (FederationCredential, error) {
	var key FederationCredential
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT `+federationCredentialCols+`,k.key_enc
		FROM signing_keys k WHERE k.id=$1 AND k.key_use=$2 AND k.org_id IS NOT DISTINCT FROM $3
		AND k.federation_state='ready' AND NOT pg_is_in_recovery()
		AND k.certificate_not_before<=statement_timestamp() AND k.certificate_not_after>statement_timestamp()`,
		id, OpenIDFederationSigning, owner).Scan(append(key.fields(), &key.EncryptedKey)...)
	return key, err
}
