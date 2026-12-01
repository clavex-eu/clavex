package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type NationalBrokerPolicy struct {
	Federation                *UpstreamFederationPolicy `json:"federation,omitempty"`
	Policy                    FederatedIdentityPolicy   `json:"policy"`
	VerifiedAttributeMatching bool                      `json:"verified_attribute_matching"`
	MapRoles                  bool                      `json:"map_roles,omitempty"`
	SelfService               bool                      `json:"self_service_linking"`
	Issuer                    string                    `json:"issuer"`
	PublicKeyPEM              string                    `json:"public_key_pem"`
	Algorithm                 string                    `json:"algorithm"`
	RequiredACR               string                    `json:"required_acr,omitempty"`
}

func (r *FederatedIdentityRepository) BrokerProvider(ctx context.Context, org, registration uuid.UUID, scheme string) (*FederationProvider, NationalBrokerPolicy, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	p := &FederationProvider{OrgID: org, UpstreamRegistrationID: registration, Selector: scheme + ":" + org.String() + ":" + registration.String()}
	var primary, active bool
	var cfg NationalBrokerPolicy
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT NOT pg_is_in_recovery(), p.id,p.enabled,p.tombstoned,
		p.revision,p.security_epoch,p.configuration,p.digest_key_check,i.is_active
		FROM federation_providers p JOIN identity_providers i ON i.id=p.upstream_registration_id AND i.org_id=p.org_id
		WHERE p.org_id=$1 AND p.upstream_registration_id=$2 AND i.provider_type=$3 AND p.selector=$4`,
		org, registration, scheme, p.Selector).Scan(&primary, &p.ID, &p.Enabled, &p.Tombstoned, &p.Revision, &p.SecurityEpoch, &p.Configuration, &p.DigestKeyCheck, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, NationalBrokerPolicy{Policy: FederationCompatibility}, nil
	}
	if err != nil {
		return nil, cfg, err
	}
	if !primary || json.Unmarshal(p.Configuration, &cfg) != nil || (cfg.Policy != FederationCompatibility && !cfg.Policy.Valid()) {
		return nil, cfg, ErrFederationAuthority
	}
	p.Enabled = p.Enabled && active
	return p, cfg, nil
}

func (r *FederatedIdentityRepository) ConfigureBrokerProvider(ctx context.Context, org, registration, actor uuid.UUID, scheme string, revision int64, cfg NationalBrokerPolicy, keyCheck []byte) error {
	if cfg.Policy != FederationCompatibility && !cfg.Policy.Valid() {
		return ErrFederationAuthority
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	selector := scheme + ":" + org.String() + ":" + registration.String()
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var id uuid.UUID
		var err error
		if revision == 0 {
			// Serialize first adoption with issuance based on a legacy callback.
			if err := tx.QueryRow(ctx, `SELECT id FROM identity_providers
				WHERE org_id=$1 AND id=$2 AND provider_type=$3 FOR UPDATE`, org, registration, scheme).Scan(&id); err != nil {
				return err
			}
			err = tx.QueryRow(ctx, `INSERT INTO federation_providers(org_id,selector,enabled,configuration,idp_signers,digest_key_check,upstream_registration_id)
			SELECT $1,$4,true,$2,ARRAY['pinned_oidc_public_key'],$3,id FROM identity_providers
			WHERE org_id=$1 AND id=$5 AND provider_type=$6
			ON CONFLICT(selector) DO NOTHING RETURNING id`, org, raw, keyCheck, selector, registration, scheme).Scan(&id)
		} else {
			err = tx.QueryRow(ctx, `UPDATE federation_providers SET configuration=$2, revision=revision+1,
				security_epoch=security_epoch+CASE WHEN configuration=$2::jsonb THEN 0 ELSE 1 END
				WHERE org_id=$1 AND upstream_registration_id=$6 AND selector=$4 AND digest_key_check=$3 AND revision=$5
				RETURNING id`, org, raw, keyCheck, selector, revision, registration).Scan(&id)
		}
		if err != nil {
			return err
		}
		return r.Audit(ctx, org, actor, id, "provider.updated")
	})
}

func lockBrokerProvider(ctx context.Context, tx pgx.Tx, org, provider, registration uuid.UUID, epoch int64) error {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT p.id FROM federation_providers p
		JOIN identity_providers i ON i.org_id=p.org_id AND i.id=p.upstream_registration_id
		WHERE p.id=$1 AND p.org_id=$2 AND i.id=$3 AND p.security_epoch=$4
		 AND p.enabled AND NOT p.tombstoned AND i.is_active
		 AND p.selector=i.provider_type||':'||p.org_id::text||':'||i.id::text
		FOR UPDATE OF p FOR SHARE OF i`, provider, org, registration, epoch).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	return err
}

func lockBrokerTrust(ctx context.Context, tx pgx.Tx, org, provider uuid.UUID, proof models.BrokerCodeAuthority) error {
	var id uuid.UUID
	var key *uuid.UUID
	mode := ""
	if proof.Federation != nil {
		key = &proof.Federation.SigningCredentialID
		mode = proof.Federation.Mode
	}
	err := tx.QueryRow(ctx, `SELECT i.id FROM identity_providers i JOIN federation_providers p ON p.org_id=i.org_id AND p.upstream_registration_id=i.id
		WHERE p.id=$1 AND i.org_id=$2 AND i.id=$3 AND i.updated_at=$4 AND i.provider_type=$5
		 AND i.client_id=$6 AND p.configuration->>'issuer'=$7
   AND CASE WHEN $8::uuid IS NULL THEN NOT (p.configuration ? 'federation')
       ELSE p.configuration->'federation'->>'signing_credential_id'=$8::text AND p.configuration->'federation'->>'mode'=$9 END
   FOR SHARE OF i`,
		provider, org, proof.RegistrationID, proof.SettingsAt, proof.Scheme, proof.Audience, proof.Issuer, key, mode).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	if err != nil {
		return err
	}
	return LockUpstreamProof(ctx, tx, org, provider, proof)
}

func lockBrokerIssuance(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, client string, p FederatedCodeProvenance) error {
	if p.Broker.Legacy {
		return lockLegacyBrokerIssuance(ctx, tx, org, user, p.Broker)
	}
	if err := lockBrokerProvider(ctx, tx, org, p.ProviderID, p.Broker.RegistrationID, p.SecurityEpoch); err != nil {
		return err
	}
	if err := lockBrokerTrust(ctx, tx, org, p.ProviderID, *p.Broker); err != nil {
		return err
	}
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT u.is_active AND o.is_active AND c.is_active
		AND NOT u.mfa_required AND NOT o.mfa_required AND NOT c.mfa_required
		AND COALESCE(cardinality(u.required_actions),0)=0
		AND (cardinality(c.enabled_login_providers)=0 OR $5=ANY(c.enabled_login_providers))
		FROM users u JOIN organizations o ON o.id=u.org_id
		JOIN oidc_clients c ON c.org_id=u.org_id AND c.client_id=$3 AND c.created_at=$4
		WHERE u.org_id=$1 AND u.id=$2 FOR SHARE OF u,o,c`, org, user, client, p.ClientCreatedAt, p.Broker.Scheme).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !allowed {
		return ErrFederationAuthority
	}
	if err != nil {
		return err
	}
	if p.BindingID == uuid.Nil {
		err = tx.QueryRow(ctx, `SELECT (p.configuration->>'policy'='compatibility') AND NOT EXISTS(
			SELECT 1 FROM federated_identity_bindings WHERE org_id=$1 AND provider_id=$2 AND user_id=$3)
			FROM federation_providers p WHERE p.org_id=$1 AND p.id=$2`, org, p.ProviderID, user).Scan(&allowed)
	} else {
		err = tx.QueryRow(ctx, `SELECT revoked_at IS NULL AND issuer=$5 AND sp_scope=$6 AND protocol=$7
			FROM federated_identity_bindings WHERE org_id=$1 AND provider_id=$2 AND id=$3 AND user_id=$4
			FOR UPDATE`, org, p.ProviderID, p.BindingID, user, p.Broker.Issuer, p.Broker.Audience, p.Broker.IdentityProtocol()).Scan(&allowed)
	}
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !allowed {
		return ErrFederationAuthority
	}
	return err
}

func lockLegacyBrokerIssuance(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, proof *models.BrokerCodeAuthority) error {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT i.id FROM identity_providers i
		JOIN users u ON u.org_id=i.org_id AND u.id=$3 JOIN organizations o ON o.id=i.org_id
		WHERE i.org_id=$1 AND i.id=$2 AND i.is_active AND u.is_active AND o.is_active
		AND i.updated_at=$4 AND i.provider_type=$5 AND i.client_id=$6
		FOR SHARE OF i,u,o`, org, proof.RegistrationID, user, proof.SettingsAt, proof.Scheme, proof.Audience).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrFederationAuthority
	}
	if err != nil {
		return err
	}
	var configured bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM federation_providers WHERE org_id=$1 AND upstream_registration_id=$2)`, org, id).Scan(&configured)
	if err == nil && configured {
		return ErrFederationAuthority
	}
	return err
}

func applyBrokerRoleGrants(ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx, code CreateAuthCodeParams, proof FederatedCodeProvenance, names []string) error {
	if proof.BindingID == uuid.Nil || proof.Broker.IdentityProtocol() != "oidc" || len(names) > 32 {
		return ErrFederationAuthority
	}
	rows, err := tx.Query(ctx, `SELECT r.id FROM roles r JOIN federation_providers p ON p.org_id=r.org_id
		WHERE r.org_id=$1 AND p.id=$2 AND p.configuration @> '{"map_roles":true}'
		AND NOT r.is_system AND r.name=ANY($3)
		AND NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id=$4 AND ur.role_id=r.id)
		ORDER BY r.id FOR SHARE OF r`, code.OrgID, proof.ProviderID, names, code.UserID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	users := NewUserRepository(pool)
	for _, role := range ids {
		if err := users.assignRole(ctx, tx, code.UserID, role); err != nil {
			return err
		}
	}
	return nil
}
