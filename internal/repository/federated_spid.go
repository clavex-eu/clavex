package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/clavex-eu/clavex/internal/models"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const FederationCompatibility FederatedIdentityPolicy = "compatibility"

type FederationResolutionSettings struct {
	IdentityPolicy            FederatedIdentityPolicy `json:"identity_policy"`
	SelfService               bool                    `json:"self_service_linking"`
	VerifiedAttributeMatching bool                    `json:"verified_attribute_matching"`
}

func (r *FederatedIdentityRepository) SPIDProvider(ctx context.Context, org uuid.UUID) (*FederationProvider, FederatedIdentityPolicy, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var primary, active bool
	var policy FederatedIdentityPolicy
	p := &FederationProvider{OrgID: org, Selector: "spid:" + org.String()}
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT NOT pg_is_in_recovery(),p.id,p.enabled,p.tombstoned,
		p.revision,p.security_epoch,p.digest_key_check,p.configuration,p.configuration->>'identity_policy',s.is_active
		FROM federation_providers p JOIN spid_configs s ON s.org_id=p.org_id
		WHERE p.org_id=$1 AND p.selector='spid:'||$1::uuid::text`, org).Scan(&primary, &p.ID, &p.Enabled, &p.Tombstoned,
		&p.Revision, &p.SecurityEpoch, &p.DigestKeyCheck, &p.Configuration, &policy, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, FederationCompatibility, nil
	}
	if err != nil {
		return nil, "", err
	}
	if !primary || (policy != FederationCompatibility && policy != FederationBindingOnly) {
		return nil, "", ErrFederationAuthority
	}
	p.Enabled = p.Enabled && active
	return p, policy, nil
}

func (r *FederatedIdentityRepository) ConfigureSPIDProvider(ctx context.Context, org, actor uuid.UUID, revision int64,
	settings FederationResolutionSettings, digestKeyCheck []byte) error {
	if settings.IdentityPolicy != FederationCompatibility && settings.IdentityPolicy != FederationBindingOnly {
		return ErrFederationAuthority
	}
	cfg, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		var err error
		if revision == 0 {
			err = tx.QueryRow(ctx, `INSERT INTO federation_providers
			  (org_id, selector, enabled, configuration, idp_signers, digest_key_check)
			  SELECT $1,'spid:'||$1::uuid::text,true,$2::jsonb,
			    ARRAY['spid_registry'], $3
			  WHERE EXISTS (SELECT 1 FROM spid_configs WHERE org_id=$1)
			  ON CONFLICT (selector) DO NOTHING RETURNING id`, org, cfg, digestKeyCheck).Scan(&id)
		} else {
			err = tx.QueryRow(ctx, `UPDATE federation_providers SET
			  configuration=$2::jsonb,
			  revision=revision+1,
			  security_epoch=security_epoch+CASE WHEN configuration=$2::jsonb THEN 0 ELSE 1 END
			  WHERE org_id=$1 AND selector='spid:'||$1::uuid::text AND revision=$4 AND digest_key_check=$3
			  RETURNING id`, org, cfg, digestKeyCheck, revision).Scan(&id)
		}
		if err != nil {
			return err
		}
		return r.Audit(ctx, org, actor, id, "provider.updated")
	})
}

func lockSPIDProvider(ctx context.Context, tx pgx.Tx, org, provider uuid.UUID, epoch int64) error {
	var locked uuid.UUID
	err := tx.QueryRow(ctx, `SELECT p.id FROM federation_providers p JOIN spid_configs s ON s.org_id=p.org_id
		WHERE p.id=$1 AND p.org_id=$2 AND p.selector='spid:'||$2::uuid::text
		  AND p.enabled AND NOT p.tombstoned AND p.security_epoch=$3 AND s.is_active
		FOR UPDATE OF p FOR SHARE OF s`, provider, org, epoch).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	return err
}

func lockSPIDIssuance(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, client string, p FederatedCodeProvenance) error {
	if err := lockSPIDProvider(ctx, tx, org, p.ProviderID, p.SecurityEpoch); err != nil {
		return err
	}
	var binding uuid.UUID
	err := tx.QueryRow(ctx, `SELECT b.id FROM federated_identity_bindings b
		JOIN users u ON (u.org_id,u.id)=(b.org_id,b.user_id)
		JOIN organizations o ON o.id=b.org_id
		JOIN oidc_clients c ON c.org_id=b.org_id AND c.client_id=$5
		JOIN spid_configs s ON s.org_id=b.org_id
		JOIN spid_idp_registry i ON i.entity_id=b.issuer
		JOIN spid_instance_config sp ON sp.entity_id=b.sp_scope
		WHERE b.id=$1 AND b.org_id=$2 AND b.provider_id=$3 AND b.user_id=$4 AND b.revoked_at IS NULL
		  AND b.protocol='spid-saml2' AND b.issuer=$6 AND b.sp_scope=$7
		  AND i.is_active AND encode(digest(i.metadata_xml,'sha256'),'hex')=$8
		  AND s.updated_at=$9 AND sp.updated_at=$10
		  AND u.is_active AND o.is_active AND c.is_active AND c.created_at=$11
		  AND NOT u.mfa_required AND NOT o.mfa_required AND NOT c.mfa_required
		  AND COALESCE(cardinality(u.required_actions),0)=0
		  AND (cardinality(c.enabled_login_providers)=0 OR 'spid'=ANY(c.enabled_login_providers))
		FOR UPDATE OF b FOR SHARE OF i,sp`,
		p.BindingID, org, p.ProviderID, user, client, p.SPID.Issuer, p.SPID.EntityID, p.SPID.MetadataSHA256,
		p.SPID.SettingsAt, p.SPID.RegistrationAt, p.ClientCreatedAt).Scan(&binding)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	if err != nil {
		return err
	}
	return lockSPIDCredential(ctx, tx, *p.SPID)
}

func (r *FederatedIdentityRepository) HasProviderBinding(ctx context.Context, org, provider, user uuid.UUID) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var found bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM federated_identity_bindings
		WHERE org_id=$1 AND provider_id=$2 AND user_id=$3)`, org, provider, user).Scan(&found)
	return found, err
}

func lockSPIDTrust(ctx context.Context, tx pgx.Tx, org uuid.UUID, proof models.SPIDCodeAuthority) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT true FROM spid_configs s
		JOIN spid_instance_config sp ON sp.entity_id=$3
		JOIN spid_idp_registry i ON i.entity_id=$2
		WHERE s.org_id=$1 AND s.is_active AND s.updated_at=$5
		  AND i.is_active AND encode(digest(i.metadata_xml,'sha256'),'hex')=$4
		  AND sp.updated_at=$6 FOR SHARE OF s,i,sp`, org, proof.Issuer, proof.EntityID, proof.MetadataSHA256, proof.SettingsAt, proof.RegistrationAt).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	if err != nil {
		return err
	}
	return lockSPIDCredential(ctx, tx, proof)
}

func lockSPIDCredential(ctx context.Context, tx pgx.Tx, proof models.SPIDCodeAuthority) error {
	var current *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT managed_credential_id FROM spid_instance_config
		WHERE entity_id=$1 AND updated_at=$2 FOR SHARE`, proof.EntityID, proof.RegistrationAt).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	if err != nil {
		return err
	}
	if current == nil && proof.CredentialID == nil {
		return nil
	}
	if current == nil || proof.CredentialID == nil || *current != *proof.CredentialID {
		return ErrFederationAuthority
	}
	var ready bool
	err = tx.QueryRow(ctx, `SELECT true FROM signing_keys WHERE id=$1 AND org_id IS NULL AND
		key_use=$2 AND federation_state='ready'
		AND certificate_not_before<=clock_timestamp() AND certificate_not_after>clock_timestamp()
		FOR SHARE`, *current, SPIDPlatformCredential).Scan(&ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	return err
}

// LegacySPIDCollision can only deny fallback. Legacy profile metadata cannot
// prove who controls an account and is never used to select one.
func (r *FederatedIdentityRepository) LegacySPIDCollision(ctx context.Context, org uuid.UUID, candidate uuid.UUID, email, fiscal string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var exists bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE org_id=$1 AND id<>$2
		AND (($3<>'' AND lower(email)=lower($3)) OR
		     ($4<>'' AND upper(metadata->>'spid_fiscal_number')=upper($4))))`, org, candidate, email, fiscal).Scan(&exists)
	return exists, err
}
