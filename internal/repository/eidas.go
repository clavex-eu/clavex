package repository

import (
	"context"
	"errors"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EidasRepository handles persistence for eIDAS SP configurations.
type EidasRepository struct{ pool *pgxpool.Pool }

func NewEidasRepository(pool *pgxpool.Pool) *EidasRepository {
	return &EidasRepository{pool: pool}
}

// GetConfig returns the eIDAS config for orgID, or (nil, nil) if not found.
func (r *EidasRepository) GetConfig(ctx context.Context, orgID uuid.UUID) (*models.EidasConfig, error) {
	const q = `SELECT id, org_id, entity_id, eidas_node_url, acs_url,
	                   idp_cert_pem, sp_cert_pem, sp_key_pem, requested_loa,
	                   org_name, org_display_name, org_url, contact_email,
	                   is_active, created_at, updated_at, managed_signing_id
	             FROM eidas_configs WHERE org_id = $1`
	row := r.pool.QueryRow(ctx, q, orgID)
	cfg := &models.EidasConfig{}
	err := row.Scan(
		&cfg.ID, &cfg.OrgID, &cfg.EntityID, &cfg.EidasNodeURL, &cfg.ACSURL,
		&cfg.IdpCertPem, &cfg.SpCertPem, &cfg.SpKeyPem, &cfg.RequestedLoA,
		&cfg.OrgName, &cfg.OrgDisplayName, &cfg.OrgURL, &cfg.ContactEmail,
		&cfg.IsActive, &cfg.CreatedAt, &cfg.UpdatedAt, &cfg.ManagedSigningID,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return cfg, err
}

// Upsert creates or fully replaces the eIDAS config for an org.
func (r *EidasRepository) Upsert(ctx context.Context, cfg *models.EidasConfig) (*models.EidasConfig, error) {
	const q = `INSERT INTO eidas_configs
	               (org_id, entity_id, eidas_node_url, acs_url,
	                idp_cert_pem, sp_cert_pem, sp_key_pem, requested_loa,
	                org_name, org_display_name, org_url, contact_email, is_active)
	           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
	           ON CONFLICT (org_id) DO UPDATE SET
	               entity_id        = EXCLUDED.entity_id,
	               eidas_node_url   = EXCLUDED.eidas_node_url,
	               acs_url          = EXCLUDED.acs_url,
	               idp_cert_pem     = COALESCE(NULLIF(EXCLUDED.idp_cert_pem, ''), eidas_configs.idp_cert_pem),
	               sp_cert_pem      = CASE WHEN EXCLUDED.sp_cert_pem = '' THEN eidas_configs.sp_cert_pem ELSE EXCLUDED.sp_cert_pem END,
	               sp_key_pem       = CASE WHEN EXCLUDED.sp_key_pem  = '' THEN eidas_configs.sp_key_pem  ELSE EXCLUDED.sp_key_pem  END,
	               requested_loa    = EXCLUDED.requested_loa,
	               org_name         = EXCLUDED.org_name,
	               org_display_name = EXCLUDED.org_display_name,
	               org_url          = EXCLUDED.org_url,
	               contact_email    = EXCLUDED.contact_email,
	               is_active        = EXCLUDED.is_active,
	               updated_at       = NOW()
	           WHERE eidas_configs.managed_signing_id IS NULL
	             OR (EXCLUDED.sp_cert_pem = '' AND EXCLUDED.sp_key_pem = '')
	           RETURNING id, org_id, entity_id, eidas_node_url, acs_url,
	                     idp_cert_pem, sp_cert_pem, sp_key_pem, requested_loa,
	                     org_name, org_display_name, org_url, contact_email,
	                     is_active, created_at, updated_at, managed_signing_id`
	row := r.pool.QueryRow(ctx, q,
		cfg.OrgID, cfg.EntityID, cfg.EidasNodeURL, cfg.ACSURL,
		cfg.IdpCertPem, cfg.SpCertPem, cfg.SpKeyPem, cfg.RequestedLoA,
		cfg.OrgName, cfg.OrgDisplayName, cfg.OrgURL, cfg.ContactEmail, cfg.IsActive,
	)
	out := &models.EidasConfig{}
	err := row.Scan(
		&out.ID, &out.OrgID, &out.EntityID, &out.EidasNodeURL, &out.ACSURL,
		&out.IdpCertPem, &out.SpCertPem, &out.SpKeyPem, &out.RequestedLoA,
		&out.OrgName, &out.OrgDisplayName, &out.OrgURL, &out.ContactEmail,
		&out.IsActive, &out.CreatedAt, &out.UpdatedAt, &out.ManagedSigningID,
	)
	return out, err
}

// ImportManagedSigning switches custody and records the change in the same
// transaction. The config revision prevents a stale certificate import.
func (r *EidasRepository) ImportManagedSigning(ctx context.Context, org, registration, actor uuid.UUID, revision time.Time, key FederationCredential) error {
	if key.OrgID == nil || *key.OrgID != org || key.Purpose != SAMLRequestSigning {
		return ErrFederationAuthority
	}
	return NewFederatedIdentityRepository(r.pool).Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM eidas_configs
			WHERE org_id=$1 AND id=$2 AND updated_at=$3 AND managed_signing_id IS NULL
			  AND sp_key_pem <> '' FOR UPDATE`, org, registration, revision).Scan(&locked); err != nil {
			return err
		}
		if err := NewSigningKeyRepository(r.pool).InsertFederationCredential(ctx, key); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE eidas_configs
			SET managed_signing_id=$2, sp_key_pem='', updated_at=clock_timestamp()
			WHERE id=$1`, locked, key.ID); err != nil {
			return err
		}
		kind, resource := "federation_credential", key.ID.String()
		return NewAuditRepository(r.pool).Record(ctx, &models.AuditLog{
			OrgID: &org, UserID: &actor, Action: "federation.credential.imported",
			ResourceType: &kind, ResourceID: &resource, Status: "success",
		})
	})
}
