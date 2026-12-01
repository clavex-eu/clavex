package repository

import (
	"context"
	"errors"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type UpstreamFederationPolicy struct {
	Mode                string    `json:"mode"`
	Anchor              string    `json:"anchor"`
	SigningCredentialID uuid.UUID `json:"signing_credential_id"`
	RequiredTrustMarks  []string  `json:"required_trust_marks,omitempty"`
}

type UpstreamFederationLease struct {
	ClientID         string    `json:"client_id"`
	Digest           string    `json:"metadata_digest"`
	Scope            string    `json:"scope"`
	AuthorityVersion string    `json:"authority_version"`
	Epoch            int64     `json:"epoch"`
	Expires          time.Time `json:"expires_at"`
}

func (r *FederatedIdentityRepository) UpstreamFederationLease(ctx context.Context, p *FederationProvider) (UpstreamFederationLease, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var lease UpstreamFederationLease
	err := queryForContext(ctx, r.pool).QueryRow(ctx, `SELECT client_id,metadata_digest,scope,authority_version,security_epoch,expires_at
		FROM identity.openid_federation_upstream_registrations WHERE provider_id=$1 AND client_id IS NOT NULL`, p.ID).
		Scan(&lease.ClientID, &lease.Digest, &lease.Scope, &lease.AuthorityVersion, &lease.Epoch, &lease.Expires)
	return lease, err
}

func (r *FederatedIdentityRepository) ReserveUpstreamRegistration(ctx context.Context, p *FederationProvider, version string) (uuid.UUID, error) {
	attempt := uuid.New()
	err := r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockBrokerProvider(ctx, tx, p.OrgID, p.ID, p.UpstreamRegistrationID, p.SecurityEpoch); err != nil {
			return err
		}
		if err := LockOpenIDAuthority(ctx, tx, p.OrgID, version); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO identity.openid_federation_upstream_registrations(provider_id,attempt_id,attempt_until)
			VALUES($1,$2,clock_timestamp()+interval '30 seconds')
			ON CONFLICT(provider_id) DO UPDATE SET attempt_id=excluded.attempt_id,attempt_until=excluded.attempt_until
			WHERE openid_federation_upstream_registrations.attempt_until IS NULL
			OR openid_federation_upstream_registrations.attempt_until<=clock_timestamp()`, p.ID, attempt)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrFederationAuthority
		}
		return err
	})
	return attempt, err
}

func (r *FederatedIdentityRepository) CompleteUpstreamRegistration(ctx context.Context, p *FederationProvider, attempt uuid.UUID, lease UpstreamFederationLease) error {
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockBrokerProvider(ctx, tx, p.OrgID, p.ID, p.UpstreamRegistrationID, p.SecurityEpoch); err != nil {
			return err
		}
		if err := LockOpenIDAuthority(ctx, tx, p.OrgID, lease.AuthorityVersion); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE identity.openid_federation_upstream_registrations SET client_id=$3,metadata_digest=$4,
			scope=$5,authority_version=$6,security_epoch=$7,expires_at=$8,attempt_id=NULL,attempt_until=NULL
			WHERE provider_id=$1 AND attempt_id=$2 AND attempt_until>clock_timestamp()
			AND (client_id IS NULL OR client_id=$3)`,
			p.ID, attempt, lease.ClientID, lease.Digest, lease.Scope, lease.AuthorityVersion, p.SecurityEpoch, lease.Expires)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrFederationAuthority
		}
		return err
	})
}

// VerifyUpstreamProof checks the admitting authority and the managed key in the
// same transaction as binding enrollment, code persistence, or redemption.
func LockUpstreamProof(ctx context.Context, tx pgx.Tx, org, provider uuid.UUID, proof models.BrokerCodeAuthority) error {
	upstream := proof.Federation
	if upstream == nil {
		return nil
	}
	if !upstream.ExpiresAt.After(time.Now()) {
		return ErrFederationAuthority
	}
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT k.federation_state='ready' AND k.certificate_not_before<=clock_timestamp() AND
		k.certificate_not_after>clock_timestamp() AND k.key_use='openid-federation-signing'
		FROM identity.signing_keys k WHERE k.id=$1 AND k.org_id=$2 FOR SHARE`,
		upstream.SigningCredentialID, org).Scan(&allowed)
	if err != nil || !allowed {
		return ErrFederationAuthority
	}
	if err = LockOpenIDAuthority(ctx, tx, org, upstream.AuthorityVersion); err != nil {
		return err
	}
	if upstream.Mode != "explicit" {
		return nil
	}
	err = tx.QueryRow(ctx, `SELECT expires_at>clock_timestamp() AND attempt_id IS NULL
		FROM identity.openid_federation_upstream_registrations
		WHERE provider_id=$1 AND client_id=$2 AND metadata_digest=$3 AND authority_version=$4 AND security_epoch=$5 FOR SHARE`,
		provider, upstream.ClientID, upstream.MetadataDigest, upstream.AuthorityVersion, upstream.SecurityEpoch).Scan(&allowed)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !allowed {
		return ErrFederationAuthority
	}
	return err
}
