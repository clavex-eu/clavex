package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var ErrWAGAdmission = errors.New("workload authorization grant not admitted")

// WAGIssuer includes disabled and revoked registrations so their namespace
// cannot fall back to another grant interpretation, including in other orgs.
func (r *JWTBearerTrustedIssuerRepository) WAGIssuer(ctx context.Context, issuer string) (*models.JWTBearerTrustedIssuer, error) {
	return scanJWTBearerTrustedIssuer(r.pool.QueryRow(ctx, `
		SELECT `+jwtBearerTrustedIssuerCols+` FROM identity.jwt_bearer_trusted_issuers
		WHERE issuer=$1 AND wag_policy IS NOT NULL`, issuer))
}

func (r *JWTBearerTrustedIssuerRepository) WAGEnabled(ctx context.Context, org uuid.UUID) (bool, error) {
	var enabled bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1
		FROM identity.jwt_bearer_trusted_issuers
		WHERE org_id=$1 AND is_active AND wag_enabled AND wag_policy IS NOT NULL
			AND wag_db_started_at=pg_postmaster_start_time())
		AND EXISTS (SELECT 1 FROM identity.signing_keys WHERE org_id=$1
			AND status='active' AND key_use='sig' AND algorithm='PS256' AND pqc_algorithm IS NULL
			AND (expires_at IS NULL OR expires_at>statement_timestamp()))`, org).Scan(&enabled)
	return enabled, err
}

// WAGRegistration contains only administrator-admitted keys and policy.
type WAGRegistration struct {
	JWKS    json.RawMessage
	JWKSURI *string
	Policy  *models.WAGPolicy
	Enabled bool
}

func (r *JWTBearerTrustedIssuerRepository) CreateWAG(ctx context.Context, org uuid.UUID, issuer, actor string, reg WAGRegistration) (*models.JWTBearerTrustedIssuer, error) {
	return scanJWTBearerTrustedIssuer(r.pool.QueryRow(ctx, `
		INSERT INTO identity.jwt_bearer_trusted_issuers (org_id, issuer, jwks, jwks_uri, created_by, wag_policy, wag_enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+jwtBearerTrustedIssuerCols,
		org, issuer, reg.JWKS, reg.JWKSURI, actor, reg.Policy, reg.Enabled))
}

func (r *JWTBearerTrustedIssuerRepository) WAGRegistration(ctx context.Context, org, id uuid.UUID) (*models.JWTBearerTrustedIssuer, error) {
	return scanJWTBearerTrustedIssuer(r.pool.QueryRow(ctx, `
		SELECT `+jwtBearerTrustedIssuerCols+` FROM identity.jwt_bearer_trusted_issuers
		WHERE org_id=$1 AND id=$2 AND wag_policy IS NOT NULL AND is_active`, org, id))
}

func (r *JWTBearerTrustedIssuerRepository) UpdateWAG(ctx context.Context, org, id uuid.UUID, revision int64, reg WAGRegistration) (*models.JWTBearerTrustedIssuer, error) {
	return scanJWTBearerTrustedIssuer(r.pool.QueryRow(ctx, `
		UPDATE identity.jwt_bearer_trusted_issuers SET jwks=$4, jwks_uri=$5, wag_policy=$6, wag_enabled=$7
		WHERE org_id=$1 AND id=$2 AND wag_revision=$3 AND is_active RETURNING `+jwtBearerTrustedIssuerCols,
		org, id, revision, reg.JWKS, reg.JWKSURI, reg.Policy, reg.Enabled))
}

type WAGRedemption struct {
	Org, Provider       uuid.UUID
	Revision            int64
	KID, TenantSlug     string
	IssuedAt, ExpiresAt time.Time
	JTIHash             [32]byte
	MaxTTL              time.Duration
}

// RedeemWAG keeps current policy and signing authority locked through signing
// and commit. An ambiguous commit discards the candidate response.
func (r *JWTBearerTrustedIssuerRepository) RedeemWAG(ctx context.Context, p WAGRedemption, sign func(time.Time) (string, error)) (string, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var raw string
	var expiry *time.Time
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout='2s'; SET LOCAL statement_timeout='4s'; SET LOCAL idle_in_transaction_session_timeout='6s'"); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT identity.wag_consume($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			p.Org, p.TenantSlug, p.Provider, p.Revision, p.KID, p.IssuedAt, p.ExpiresAt, p.JTIHash[:],
			pgtype.Interval{Microseconds: p.MaxTTL.Microseconds(), Valid: true}).Scan(&expiry); err != nil {
			return err
		}
		if expiry == nil || !expiry.After(time.Now()) {
			return ErrWAGAdmission
		}
		var err error
		raw, err = sign(*expiry)
		return err
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return raw, *expiry, nil
}
