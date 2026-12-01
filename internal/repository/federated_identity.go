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

var ErrFederationAuthority = errors.New("federated issuance no longer authorized")

type FederationProvider struct {
	UpstreamRegistrationID                    uuid.UUID
	Selector                                  string
	ID, OrgID                                 uuid.UUID
	ClientID                                  string
	Enabled, Tombstoned                       bool
	Revision, SecurityEpoch, MetadataRevision int64
	Configuration                             json.RawMessage
	Metadata, MetadataDigest, DigestKeyCheck  []byte
	ValidUntil, RefreshedAt                   time.Time
}

type FederatedCodeProvenance = models.FederatedCodeProvenance

type federationCodeContextKey struct{}

func WithFederatedCode(ctx context.Context, p FederatedCodeProvenance) context.Context {
	return context.WithValue(ctx, federationCodeContextKey{}, p)
}

type FederatedIdentityRepository struct {
	pool *pgxpool.Pool
}

func NewFederatedIdentityRepository(pool *pgxpool.Pool) *FederatedIdentityRepository {
	return &FederatedIdentityRepository{pool: pool}
}

func (r *FederatedIdentityRepository) Transaction(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		return fn(WithQueryTransaction(ctx, r.pool, tx), tx)
	})
}

// Runtime reads the mode and provider from one primary statement. An activated
// installation with no valid provider must never fall back to a mounted file.
func (r *FederatedIdentityRepository) Runtime(ctx context.Context) (bool, *FederationProvider, error) {
	return r.RuntimeWithCache(ctx, nil)
}

func (r *FederatedIdentityRepository) RuntimeWithCache(ctx context.Context, cached *FederationProvider) (bool, *FederationProvider, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var primary, active bool
	var id, org *uuid.UUID
	p := &FederationProvider{Selector: "sweden-connect"}
	var cachedID uuid.UUID
	var cachedRevision int64
	var cachedDigest []byte
	if cached != nil {
		cachedID, cachedRevision, cachedDigest = cached.ID, cached.Revision, cached.MetadataDigest
	}
	err := r.pool.QueryRow(ctx, `
		SELECT NOT pg_is_in_recovery(), EXISTS (SELECT 1 FROM federation_authority),
		p.id, p.org_id, COALESCE(p.client_id,''), COALESCE(p.enabled,false),
		COALESCE(p.tombstoned,false), COALESCE(p.revision,0), COALESCE(p.security_epoch,0),
		COALESCE(p.metadata_revision,0), p.configuration,
		CASE WHEN p.id=$1 AND p.revision=$2 AND p.metadata_digest=$3 THEN NULL ELSE p.metadata END,
		p.metadata_digest, p.digest_key_check, COALESCE(p.metadata_valid_until,'epoch'),
		COALESCE(p.refreshed_at,'epoch')
		FROM (SELECT 1) root LEFT JOIN federation_providers p ON p.selector='sweden-connect'
	`, cachedID, cachedRevision, cachedDigest).Scan(&primary, &active, &id, &org, &p.ClientID, &p.Enabled, &p.Tombstoned,
		&p.Revision, &p.SecurityEpoch, &p.MetadataRevision, &p.Configuration, &p.Metadata,
		&p.MetadataDigest, &p.DigestKeyCheck, &p.ValidUntil, &p.RefreshedAt)
	if err != nil {
		return false, nil, err
	}
	if !primary {
		return false, nil, ErrFederationAuthority
	}
	if id == nil {
		return active, nil, nil
	}
	p.ID, p.OrgID = *id, *org
	if p.Metadata == nil && cached != nil {
		p.Metadata = cached.Metadata
	}
	return active, p, nil
}

func LockFederationProvider(ctx context.Context, tx pgx.Tx, org, provider uuid.UUID, client string, epoch int64) error {
	var ok bool
	err := tx.QueryRow(ctx, `
	SELECT enabled AND NOT tombstoned AND security_epoch=$4 AND metadata_valid_until>clock_timestamp()
	    AND (selector LIKE 'enterprise-saml:%' OR EXISTS (SELECT 1 FROM federation_authority))
	FROM federation_providers WHERE id=$1 AND org_id=$2 AND client_id=$3 FOR UPDATE
	`, provider, org, client, epoch).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !ok {
		return ErrFederationAuthority
	}
	return err
}

func lockFederatedBinding(ctx context.Context, tx pgx.Tx, org, user uuid.UUID, client string, p FederatedCodeProvenance) error {
	if p.Broker != nil {
		return lockBrokerIssuance(ctx, tx, org, user, client, p)
	}
	if p.NationalSAML != nil {
		return lockNationalSAMLIssuance(ctx, tx, org, user, client, p)
	}
	if p.SPID != nil {
		return lockSPIDIssuance(ctx, tx, org, user, client, p)
	}
	if err := LockFederationProvider(ctx, tx, org, p.ProviderID, client, p.SecurityEpoch); err != nil {
		return err
	}
	if err := LockFederationIssuanceKeys(ctx, tx, org, p.ProviderID, p.SigningFingerprint, p.EncryptionFingerprint); err != nil {
		return err
	}
	var ok bool
	err := tx.QueryRow(ctx, `
	SELECT COALESCE(b.revoked_at IS NULL
	AND $5=ANY(p.idp_signers) AND ($6='' OR $6=ANY(p.idp_signers))
	AND (p.selector NOT LIKE 'enterprise-saml:%' OR
		(b.protocol='enterprise-saml2' AND b.issuer=p.configuration->>'issuer' AND $6<>''))
	AND EXISTS (SELECT 1 FROM users u JOIN organizations o ON o.id=u.org_id
		WHERE u.id=b.user_id AND u.org_id=b.org_id AND u.is_active AND o.is_active
		AND NOT u.mfa_required AND NOT o.mfa_required AND COALESCE(cardinality(u.required_actions),0)=0
		AND NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id=u.id))
	AND EXISTS (SELECT 1 FROM oidc_clients c WHERE c.client_id=p.client_id AND c.org_id=p.org_id
		AND c.created_at=$7 AND c.is_active AND c.require_pkce AND NOT c.mfa_required
		AND (p.selector NOT LIKE 'enterprise-saml:%' OR cardinality(c.enabled_login_providers)=0
		    OR 'enterprise-saml'=ANY(c.enabled_login_providers)) FOR SHARE OF c),false)
	FROM federated_identity_bindings b JOIN federation_providers p ON p.id=b.provider_id AND p.org_id=b.org_id
	WHERE b.id=$1 AND b.org_id=$2 AND b.provider_id=$3 AND b.user_id=$4 FOR UPDATE OF b
	`, p.BindingID, org, p.ProviderID, user, p.IdPSigningFingerprint, p.IdPAssertionFingerprint, p.ClientCreatedAt).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !ok {
		return ErrFederationAuthority
	}
	return err
}

func (r *FederatedIdentityRepository) Audit(ctx context.Context, org, actor, entity uuid.UUID, action string) error {
	var user *uuid.UUID
	if actor != uuid.Nil {
		user = &actor
	}
	kind, id := "federation", entity.String()
	return NewAuditRepository(r.pool).Record(ctx, &models.AuditLog{
		OrgID: &org, UserID: user, Action: "federation." + action, ResourceType: &kind,
		ResourceID: &id, Status: "success",
	})
}

type legacyFederationContextKey struct{}

func WithLegacyFederation(ctx context.Context) context.Context {
	return context.WithValue(ctx, legacyFederationContextKey{}, true)
}

// LockFederationCutover orders legacy code creation and authority activation.
func LockFederationCutover(ctx context.Context, tx pgx.Tx) (bool, error) {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(487813222, 203)"); err != nil {
		return false, err
	}
	var active bool
	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM federation_authority)").Scan(&active)
	return active, err
}

func (r *FederatedIdentityRepository) OwnsApplication(ctx context.Context, org uuid.UUID, client string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var found bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM federation_authority)
		AND EXISTS (SELECT 1 FROM federation_providers WHERE org_id=$1 AND client_id=$2 AND selector='sweden-connect')`, org, client).Scan(&found)
	return found, err
}

func (r *FederatedIdentityRepository) EligibleUser(ctx context.Context, org, user uuid.UUID) (bool, error) {
	var eligible bool
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM users u WHERE u.id=$2 AND u.org_id=$1 AND u.is_active
		AND NOT u.mfa_required AND COALESCE(cardinality(u.required_actions),0)=0
		AND NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id=u.id))`, org, user).Scan(&eligible)
	return eligible, err
}
