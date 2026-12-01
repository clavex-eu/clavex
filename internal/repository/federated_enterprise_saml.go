package repository

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const EnterpriseSAMLPrefix = "enterprise-saml:"

type EnterpriseSAMLConfig struct {
	Name                  string                  `json:"name"`
	Issuer                string                  `json:"issuer"`
	MetadataURL           string                  `json:"metadata_url,omitempty"`
	MetadataPin           string                  `json:"metadata_sha256"`
	SigningRef            string                  `json:"signing_ref"`
	EncryptionRef         string                  `json:"encryption_ref"`
	SigningFingerprint    string                  `json:"signing_sha256"`
	EncryptionFingerprint string                  `json:"encryption_sha256"`
	AuthnContext          string                  `json:"authn_context"`
	RequireEncryption     bool                    `json:"require_encryption"`
	Policy                FederatedIdentityPolicy `json:"identity_policy"`
	SelfService           bool                    `json:"self_service_linking"`
	AttributeMappings     map[string]string       `json:"attribute_mappings,omitempty"`
}

func EnterpriseSAMLSelector(org, id uuid.UUID) string {
	return EnterpriseSAMLPrefix + org.String() + ":" + id.String()
}

func (r *FederatedIdentityRepository) EnterpriseSAMLProvider(ctx context.Context, org, id uuid.UUID) (*FederationProvider, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var primary bool
	p := &FederationProvider{OrgID: org, ID: id, Selector: EnterpriseSAMLSelector(org, id)}
	err := r.pool.QueryRow(ctx, `SELECT NOT pg_is_in_recovery(), client_id,enabled,tombstoned,revision,security_epoch,
		configuration, metadata,metadata_digest,metadata_valid_until,digest_key_check FROM federation_providers
		WHERE org_id=$1 AND id=$2 AND selector=$3`, org, id, p.Selector).
		Scan(&primary, &p.ClientID, &p.Enabled, &p.Tombstoned, &p.Revision, &p.SecurityEpoch, &p.Configuration, &p.Metadata, &p.MetadataDigest, &p.ValidUntil, &p.DigestKeyCheck)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !primary {
		return nil, ErrFederationAuthority
	}
	return p, nil
}

type EnterpriseSAMLProviderItem struct {
	ID       uuid.UUID `json:"id"`
	ClientID string    `json:"client_id"`
	Enabled  bool      `json:"enabled"`
	Revision int64     `json:"revision"`
	Name     string    `json:"name"`
}

func (r *FederatedIdentityRepository) EnterpriseSAMLProviders(ctx context.Context, org uuid.UUID, client string) ([]EnterpriseSAMLProviderItem, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rows, err := r.pool.Query(ctx, `SELECT id,client_id,enabled,revision,configuration->>'name'
		FROM federation_providers WHERE org_id=$1 AND NOT tombstoned
		AND selector LIKE 'enterprise-saml:%' AND NOT pg_is_in_recovery()
		AND ($2='' OR (enabled AND client_id=$2 AND metadata_valid_until>clock_timestamp()))
		ORDER BY configuration->>'name',id`, org, client)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[EnterpriseSAMLProviderItem])
}

func (r *FederatedIdentityRepository) PutEnterpriseSAML(ctx context.Context, p *FederationProvider, config EnterpriseSAMLConfig, actor uuid.UUID, signers []string) error {
	cfg, err := json.Marshal(config)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(p.Metadata)
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		if p.Revision == 0 {
			err = tx.QueryRow(ctx, `INSERT INTO federation_providers
			(id,org_id,client_id,selector,enabled,configuration,metadata,metadata_digest,metadata_valid_until,idp_signers,digest_key_check)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`, p.ID, p.OrgID, p.ClientID, p.Selector, p.Enabled, cfg, p.Metadata, digest[:], p.ValidUntil, signers, p.DigestKeyCheck).Scan(&id)
		} else {
			err = tx.QueryRow(ctx, `UPDATE federation_providers SET enabled=$5,configuration=$6,metadata=$7,metadata_digest=$8,
			metadata_valid_until=$9,idp_signers=$10,refreshed_at=clock_timestamp(),revision=revision+1,security_epoch=security_epoch+1,
			metadata_revision=metadata_revision+1 WHERE id=$1 AND org_id=$2 AND client_id=$3 AND selector=$4 AND revision=$11
			AND NOT tombstoned RETURNING id`, p.ID, p.OrgID, p.ClientID, p.Selector, p.Enabled, cfg, p.Metadata, digest[:], p.ValidUntil, signers, p.Revision).Scan(&id)
		}
		if err != nil {
			return err
		}
		if err = LockFederationIssuanceKeys(ctx, tx, p.OrgID, id, config.SigningFingerprint, config.EncryptionFingerprint); err != nil {
			return err
		}
		return r.Audit(ctx, p.OrgID, actor, id, "provider.updated")
	})
}

func (r *FederatedIdentityRepository) DisableEnterpriseSAML(ctx context.Context, p *FederationProvider, actor uuid.UUID, revision int64) error {
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `UPDATE federation_providers SET enabled=false,revision=revision+1,security_epoch=security_epoch+1
			WHERE id=$1 AND org_id=$2 AND selector=$3 AND revision=$4 AND NOT tombstoned RETURNING id`,
			p.ID, p.OrgID, p.Selector, revision).Scan(&id)
		if err != nil {
			return err
		}
		return r.Audit(ctx, p.OrgID, actor, id, "provider.disabled")
	})
}

func lockEnterpriseSAMLEvidence(ctx context.Context, tx pgx.Tx, p *FederationProvider, identity VerifiedFederatedIdentity) error {
	proof := identity.EnterpriseSAMLTrust
	if identity.Protocol != "enterprise-saml2" || proof == nil || identity.Issuer != proof.Issuer || proof.ResponseSigner == "" || proof.AssertionSigner == "" {
		return ErrFederationAuthority
	}
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT configuration->>'issuer'=$3 AND $4=ANY(idp_signers) AND $5=ANY(idp_signers)
		FROM federation_providers WHERE id=$1 AND org_id=$2`, p.ID, p.OrgID, proof.Issuer, proof.ResponseSigner, proof.AssertionSigner).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrFederationAuthority
	}
	return LockFederationIssuanceKeys(ctx, tx, p.OrgID, p.ID, proof.SigningFingerprint, proof.EncryptionFingerprint)
}
