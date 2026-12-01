package repository

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type FederationEnrollment struct {
	ID        uuid.UUID `json:"id"`
	Challenge string    `json:"challenge"`
	ExpiresAt time.Time `json:"expires_at"`
}

func lockEnrollmentProvider(ctx context.Context, tx pgx.Tx, p *FederationProvider) error {
	if p.ClientID == "" {
		return lockSPIDProvider(ctx, tx, p.OrgID, p.ID, p.SecurityEpoch)
	}
	return LockFederationProvider(ctx, tx, p.OrgID, p.ID, p.ClientID, p.SecurityEpoch)
}

func (r *FederatedIdentityRepository) NewEnrollment(ctx context.Context, p *FederationProvider, user, actor uuid.UUID, proof []byte) (FederationEnrollment, error) {
	row := FederationEnrollment{Challenge: rand.Text() + rand.Text()}
	digest := sha256.Sum256([]byte(row.Challenge))
	err := r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockEnrollmentProvider(ctx, tx, p); err != nil {
			return err
		}
		eligible, err := r.EligibleUser(ctx, p.OrgID, user)
		if err != nil {
			return err
		}
		if !eligible {
			return ErrFederationAuthority
		}
		if len(proof) != 0 && user != actor {
			return ErrFederationAuthority
		}
		if _, err := tx.Exec(ctx, `UPDATE federated_identity_enrollments SET evidence=NULL
			WHERE org_id=$1 AND provider_id=$2 AND evidence IS NOT NULL AND expires_at<=clock_timestamp()`, p.OrgID, p.ID); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO federated_identity_enrollments
			(org_id,provider_id,user_id,security_epoch,challenge_digest,created_by,local_proof_digest)
			SELECT $1,$2,$3,$4,$5,$6,$7 FROM federation_providers
			WHERE id=$2 AND ($7::bytea IS NULL OR configuration @> '{"self_service_linking":true}')
			RETURNING id,expires_at`, p.OrgID, p.ID, user, p.SecurityEpoch, digest[:], actor, proof).Scan(&row.ID, &row.ExpiresAt)
		if err != nil {
			return err
		}
		return r.Audit(ctx, p.OrgID, actor, row.ID, "enrollment.created")
	})
	return row, err
}

func (r *FederatedIdentityRepository) StartEnrollment(ctx context.Context, p *FederationProvider, login, challenge string, proof []byte) (uuid.UUID, error) {
	if len(challenge) != 52 || login == "" {
		return uuid.Nil, ErrFederationAuthority
	}
	challengeHash, loginHash := sha256.Sum256([]byte(challenge)), sha256.Sum256([]byte(login))
	var id uuid.UUID
	err := r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockEnrollmentProvider(ctx, tx, p); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `UPDATE federated_identity_enrollments SET state='started',login_digest=$5
			WHERE org_id=$1 AND provider_id=$2 AND security_epoch=$3 AND challenge_digest=$4
			AND (local_proof_digest IS NULL OR local_proof_digest=$6)
			AND state='new' AND expires_at>clock_timestamp() RETURNING id`,
			p.OrgID, p.ID, p.SecurityEpoch, challengeHash[:], loginHash[:], proof).Scan(&id)
	})
	return id, err
}

func (r *FederatedIdentityRepository) CompleteEnrollment(ctx context.Context, p *FederationProvider, id uuid.UUID, login string, evidence VerifiedFederatedIdentity) (bool, error) {
	if !evidence.validBindingSubject() {
		return false, ErrFederationAuthority
	}
	hash := sha256.Sum256([]byte(login))
	data, err := json.Marshal(evidence)
	if err != nil {
		return false, err
	}
	var self bool
	err = r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockEnrollmentProvider(ctx, tx, p); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `UPDATE federated_identity_enrollments SET state='verified',evidence=$6
			WHERE id=$1 AND org_id=$2 AND provider_id=$3 AND security_epoch=$4 AND login_digest=$5
			AND state='started' AND expires_at>clock_timestamp() RETURNING local_proof_digest IS NOT NULL`,
			id, p.OrgID, p.ID, p.SecurityEpoch, hash[:], data).Scan(&self)
		if err != nil {
			return err
		}
		return r.Audit(ctx, p.OrgID, uuid.Nil, id, "enrollment.verified")
	})
	return self, err
}

func (r *FederatedIdentityRepository) DecideEnrollment(ctx context.Context, p *FederationProvider, id, actor uuid.UUID, proof []byte, approve, attribute bool) error {
	if len(proof) != 0 && attribute {
		return ErrFederationAuthority
	}
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockEnrollmentProvider(ctx, tx, p); err != nil {
			return err
		}
		var user uuid.UUID
		var evidence []byte
		state := "rejected"
		if approve {
			state = "approved"
		}
		err := tx.QueryRow(ctx, `UPDATE federated_identity_enrollments SET state=$6,decided_by=$5,
			decided_at=clock_timestamp(),evidence=NULL
			FROM (SELECT id,evidence AS verified_evidence FROM federated_identity_enrollments WHERE id=$1) v
			WHERE federated_identity_enrollments.id=v.id AND org_id=$2 AND provider_id=$3 AND security_epoch=$4
			AND local_proof_digest IS NOT DISTINCT FROM $7::bytea AND ($7::bytea IS NULL OR user_id=$5)
			AND state='verified' AND expires_at>clock_timestamp()
			RETURNING user_id,v.verified_evidence`, id, p.OrgID, p.ID, p.SecurityEpoch, actor, state, proof).Scan(&user, &evidence)
		if err != nil {
			return err
		}
		if approve {
			eligible, err := r.EligibleUser(ctx, p.OrgID, user)
			if err != nil {
				return err
			}
			if !eligible {
				return ErrFederationAuthority
			}
			var identity VerifiedFederatedIdentity
			if err := json.Unmarshal(evidence, &identity); err != nil {
				return ErrFederationAuthority
			}
			if len(proof) != 0 {
				var allowed bool
				err := tx.QueryRow(ctx, `SELECT p.configuration @> '{"self_service_linking":true}'
					AND NOT o.mfa_required
					AND NOT EXISTS (SELECT 1 FROM mfa_credentials m WHERE m.user_id=$3)
					FROM federation_providers p JOIN organizations o ON o.id=p.org_id
					WHERE p.id=$1 AND p.org_id=$2`, p.ID, p.OrgID, user).Scan(&allowed)
				if err != nil {
					return err
				}
				if !allowed {
					return ErrFederationAuthority
				}
			}
			if p.ClientID == "" {
				if identity.SPIDTrust == nil || identity.Protocol != "spid-saml2" || identity.SPIDTrust.Issuer != identity.Issuer || identity.SPIDTrust.EntityID != identity.Scope {
					return ErrFederationAuthority
				}
				if err := lockSPIDTrust(ctx, tx, p.OrgID, *identity.SPIDTrust); err != nil {
					return err
				}
			}
			if !attribute {
				identity.VerifiedAttributeDigest = nil
			} else {
				var allowed bool
				err := tx.QueryRow(ctx, `SELECT configuration @> '{"verified_attribute_matching":true}' FROM federation_providers WHERE id=$1`, p.ID).Scan(&allowed)
				if err != nil {
					return err
				}
				if !allowed || len(identity.VerifiedAttributeDigest) != sha256.Size {
					return ErrFederationAuthority
				}
			}
			if _, err := InsertFederatedBinding(ctx, tx, p.OrgID, p.ID, user, actor, identity); err != nil {
				return err
			}
		}
		return r.Audit(ctx, p.OrgID, actor, id, "enrollment."+state)
	})
}

func (r *FederatedIdentityRepository) RevokeBinding(ctx context.Context, p *FederationProvider, id, actor uuid.UUID) error {
	return r.Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM federation_providers WHERE id=$1 AND org_id=$2 FOR UPDATE`, p.ID, p.OrgID).Scan(&locked); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE federated_identity_bindings SET revoked_at=clock_timestamp(),revoked_by=$4
			WHERE id=$1 AND org_id=$2 AND provider_id=$3 AND revoked_at IS NULL`, id, p.OrgID, p.ID, actor)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return r.Audit(ctx, p.OrgID, actor, id, "binding.revoked")
	})
}

func (r *FederatedIdentityRepository) CheckLinkProof(ctx context.Context, p *FederationProvider, user uuid.UUID, proof []byte, id uuid.UUID) error {
	var ok bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM federated_identity_enrollments WHERE id=$1 AND org_id=$2 AND provider_id=$3 AND user_id=$4
		 AND local_proof_digest=$5 AND state='verified' AND expires_at>clock_timestamp())`, id, p.OrgID, p.ID, user, proof).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !ok {
		return ErrFederationAuthority
	}
	return err
}

func (r *FederatedIdentityRepository) SelfServiceSchemes(ctx context.Context, org uuid.UUID) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rows, err := r.pool.Query(ctx, `SELECT CASE WHEN p.selector='sweden-connect' THEN p.selector ELSE 'spid' END
		FROM federation_providers p WHERE p.org_id=$1 AND p.enabled AND NOT p.tombstoned
		AND p.configuration @> '{"self_service_linking":true}'
		AND ((p.selector='sweden-connect' AND p.metadata_valid_until>statement_timestamp()
		   AND EXISTS(SELECT 1 FROM federation_authority))
		   OR (p.selector='spid:'||$1::uuid::text AND EXISTS(SELECT 1 FROM spid_configs WHERE org_id=$1 AND is_active)))
		ORDER BY p.selector`, org)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
