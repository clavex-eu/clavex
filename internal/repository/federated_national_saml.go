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

type NationalSAMLPolicy struct {
	Policy                FederatedIdentityPolicy `json:"policy"`
	SelfService           bool                    `json:"self_service_linking"`
	Issuer                string                  `json:"issuer"`
	IdpSigningFingerprint string                  `json:"idp_signing_sha256,omitempty"`
}

// The supported schemes retain their existing registration stores.
func nationalSAMLRegistration(scheme string) (table, key string) {
	switch scheme {
	case "eidas":
		return "eidas_configs", "id"
	case "bundid-saml":
		return "bundid_saml_configs", "org_id"
	default:
		return "", ""
	}
}

func (r *FederatedIdentityRepository) EidasProvider(ctx context.Context, org uuid.UUID) (*FederationProvider, NationalSAMLPolicy, error) {
	return r.NationalSAMLProvider(ctx, org, "eidas")
}

func (r *FederatedIdentityRepository) NationalSAMLProvider(ctx context.Context, org uuid.UUID, scheme string) (*FederationProvider, NationalSAMLPolicy, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var primary, active bool
	table, _ := nationalSAMLRegistration(scheme)
	if table == "" {
		return nil, NationalSAMLPolicy{}, ErrFederationAuthority
	}
	p := &FederationProvider{OrgID: org, Selector: scheme + ":" + org.String()}
	var policy NationalSAMLPolicy
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT NOT pg_is_in_recovery(),p.id,p.enabled,p.tombstoned,
		p.revision,p.security_epoch,p.configuration,p.digest_key_check,c.is_active
		FROM federation_providers p JOIN `+table+` c ON c.org_id=p.org_id
		WHERE p.org_id=$1 AND p.selector=$2`, org, p.Selector).Scan(&primary, &p.ID, &p.Enabled, &p.Tombstoned,
		&p.Revision, &p.SecurityEpoch, &p.Configuration, &p.DigestKeyCheck, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, NationalSAMLPolicy{Policy: FederationCompatibility}, nil
	}
	if err != nil {
		return nil, policy, err
	}
	if !primary || json.Unmarshal(p.Configuration, &policy) != nil ||
		(policy.Policy != FederationCompatibility && policy.Policy != FederationBindingOnly) || policy.Issuer == "" {
		return nil, policy, ErrFederationAuthority
	}
	p.Enabled = p.Enabled && active
	return p, policy, nil
}

func (r *FederatedIdentityRepository) ConfigureNationalSAMLProvider(ctx context.Context, org, actor uuid.UUID, scheme string, revision int64, policy NationalSAMLPolicy, digestCheck []byte) error {
	if (policy.Policy != FederationCompatibility && policy.Policy != FederationBindingOnly) || policy.Issuer == "" {
		return ErrFederationAuthority
	}
	table, key := nationalSAMLRegistration(scheme)
	if table == "" || (scheme == "bundid-saml" && len(policy.IdpSigningFingerprint) != 64) {
		return ErrFederationAuthority
	}
	selector := scheme + ":" + org.String()
	cfg, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		var err error
		if revision == 0 {
			var registration uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT `+key+` FROM `+table+` WHERE org_id=$1 FOR UPDATE`, org).Scan(&registration); err != nil {
				return err
			}
			err = tx.QueryRow(ctx, `INSERT INTO federation_providers(org_id,selector,enabled,configuration,idp_signers,digest_key_check)
				VALUES ($1,$4,true,$2,ARRAY['national_saml_registration'],$3)
				ON CONFLICT(selector) DO NOTHING RETURNING id`, org, cfg, digestCheck, selector).Scan(&id)
		} else {
			err = tx.QueryRow(ctx, `UPDATE federation_providers SET configuration=$2,revision=revision+1,
				security_epoch=security_epoch+CASE WHEN configuration=$2::jsonb THEN 0 ELSE 1 END
				WHERE org_id=$1 AND selector=$5 AND digest_key_check=$3 AND revision=$4
				RETURNING id`, org, cfg, digestCheck, revision, selector).Scan(&id)
		}
		if err != nil {
			return err
		}
		return r.Audit(ctx, org, actor, id, "provider.updated")
	})
}

func lockNationalSAMLProvider(ctx context.Context, tx pgx.Tx, org, provider uuid.UUID, epoch int64, scheme string) error {
	table, _ := nationalSAMLRegistration(scheme)
	if table == "" {
		return ErrFederationAuthority
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT p.id FROM federation_providers p JOIN `+table+` c ON c.org_id=p.org_id
		WHERE p.id=$1 AND p.org_id=$2 AND p.selector=$4
		  AND p.enabled AND NOT p.tombstoned AND p.security_epoch=$3 AND c.is_active FOR UPDATE OF p FOR SHARE OF c`,
		provider, org, epoch, scheme+":"+org.String()).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	return err
}

func lockNationalSAMLTrust(ctx context.Context, tx pgx.Tx, org uuid.UUID, proof models.NationalSAMLCodeAuthority) error {
	table, key := nationalSAMLRegistration(proof.Scheme)
	if table == "" {
		return ErrFederationAuthority
	}
	var id uuid.UUID
	q := `SELECT ` + key + ` FROM ` + table + ` WHERE ` + key + `=$1 AND org_id=$2 AND updated_at=$3 AND is_active AND entity_id=$4`
	args := []any{proof.RegistrationID, org, proof.SettingsAt, proof.EntityID}
	if proof.Scheme == "eidas" {
		q += ` AND managed_signing_id IS NOT DISTINCT FROM $5`
		args = append(args, proof.SigningID)
	} else if proof.Scheme == "bundid-saml" {
		q += ` AND managed_credential_id IS NOT DISTINCT FROM $5`
		args = append(args, proof.SigningID)
	}
	err := tx.QueryRow(ctx, q+` FOR SHARE`, args...).Scan(&id)

	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	if err != nil || proof.SigningID == nil {
		return err
	}
	purpose := SAMLRequestSigning
	if proof.Scheme == "bundid-saml" {
		purpose = BundIDLegacyPair
	}
	ok, err := LockFederationCredential(ctx, tx, org, uuid.Nil, *proof.SigningID, purpose, proof.SigningFingerprint)
	if err == nil && !ok {
		return ErrFederationAuthority
	}
	return err
}

func lockNationalSAMLIssuance(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, client string, p FederatedCodeProvenance) error {
	if p.ProviderID != uuid.Nil {
		if err := lockNationalSAMLProvider(ctx, tx, org, p.ProviderID, p.SecurityEpoch, p.NationalSAML.Scheme); err != nil {
			return err
		}
	}
	if err := lockNationalSAMLTrust(ctx, tx, org, *p.NationalSAML); err != nil {
		return err
	}
	var ok bool
	err := tx.QueryRow(ctx, `SELECT u.is_active AND o.is_active AND c.is_active
		AND NOT u.mfa_required AND NOT o.mfa_required AND NOT c.mfa_required
		AND COALESCE(cardinality(u.required_actions),0)=0
		AND (cardinality(c.enabled_login_providers)=0 OR $5=ANY(c.enabled_login_providers))
		FROM users u JOIN organizations o ON o.id=u.org_id
		JOIN oidc_clients c ON c.org_id=u.org_id AND c.client_id=$3 AND c.created_at=$4
		WHERE u.org_id=$1 AND u.id=$2`, org, user, client, p.ClientCreatedAt, nationalLoginProvider(p.NationalSAML.Scheme)).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !ok {
		return ErrFederationAuthority
	}
	if err != nil {
		return err
	}

	if p.ProviderID == uuid.Nil {
		// An activation after authentication started cannot be bypassed.
		err = tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM federation_providers p
			WHERE p.org_id=$1 AND p.selector=$2)`, org, p.NationalSAML.Scheme+":"+org.String()).Scan(&ok)
	} else if p.BindingID == uuid.Nil {
		err = tx.QueryRow(ctx, `SELECT (p.configuration->>'policy'='compatibility') AND NOT EXISTS(
			SELECT 1 FROM federated_identity_bindings WHERE org_id=$1 AND provider_id=$2 AND user_id=$3)
			FROM federation_providers p WHERE p.org_id=$1 AND p.id=$2`, org, p.ProviderID, user).Scan(&ok)
	} else {
		err = tx.QueryRow(ctx, `SELECT b.revoked_at IS NULL AND b.issuer=$5 AND b.sp_scope=$6 AND p.configuration->>'issuer'=$5
 AND COALESCE(p.configuration->>'idp_signing_sha256','')=$8
			FROM federated_identity_bindings b JOIN federation_providers p ON p.id=b.provider_id AND p.org_id=b.org_id
			WHERE b.id=$1 AND b.org_id=$2 AND b.provider_id=$3 AND b.user_id=$4 AND b.protocol=$7
			FOR UPDATE OF b`, p.BindingID, org, p.ProviderID, user, p.NationalSAML.Issuer, p.NationalSAML.EntityID, nationalSAMLProtocol(p.NationalSAML.Scheme), p.NationalSAML.IdpSigningFingerprint).Scan(&ok)
	}
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !ok {
		return ErrFederationAuthority
	}
	return err
}

func nationalLoginProvider(scheme string) string {
	if scheme == "bundid-saml" {
		return "bundidsaml"
	}
	return scheme
}

func nationalSAMLProtocol(scheme string) string {
	if scheme == "bundid-saml" {
		return "bundid-saml2"
	}
	return scheme + "-saml2"
}
