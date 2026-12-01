package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type OpenIDFederationAuthority struct {
	PlatformRevision int64           `json:"platform_revision"`
	TenantRevision   int64           `json:"tenant_revision"`
	Platform         json.RawMessage `json:"platform,omitempty"`
	Tenant           json.RawMessage `json:"tenant,omitempty"`
}

func (v OpenIDFederationAuthority) Version() string {
	if v.PlatformRevision == 0 && v.TenantRevision == 0 {
		return ""
	}
	return fmt.Sprintf("%d:%d", v.PlatformRevision, v.TenantRevision)
}

var ErrOpenIDFederationRevision = errors.New("OpenID Federation authority changed")

func readOpenIDFederationAuthority(ctx context.Context, q Querier, orgID uuid.UUID) (OpenIDFederationAuthority, error) {
	var v OpenIDFederationAuthority
	err := q.QueryRow(ctx, `
		SELECT p.revision, COALESCE(t.revision,0), p.configuration, t.configuration
		FROM identity.openid_federation_platform p
		LEFT JOIN identity.openid_federation_tenants t ON t.org_id=$1
		WHERE p.singleton AND NOT pg_is_in_recovery()`, orgID).Scan(&v.PlatformRevision, &v.TenantRevision, &v.Platform, &v.Tenant)
	return v, err
}

func (r *FederationRepository) ReadOpenIDAuthority(ctx context.Context, orgID uuid.UUID) (OpenIDFederationAuthority, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return readOpenIDFederationAuthority(ctx, queryForContext(ctx, r.pool), orgID)
}

func (r *FederationRepository) UpdateOpenIDAuthority(ctx context.Context, orgID uuid.UUID, expected OpenIDFederationAuthority, configuration json.RawMessage, actor string) (OpenIDFederationAuthority, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var result OpenIDFederationAuthority
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM identity.openid_federation_platform WHERE singleton FOR UPDATE`); err != nil {
			return err
		}
		current, err := readOpenIDFederationAuthority(ctx, tx, orgID)
		if err != nil {
			return err
		}
		if current.Version() != expected.Version() {
			return ErrOpenIDFederationRevision
		}
		var auditOrg *uuid.UUID
		if orgID == uuid.Nil {
			_, err = tx.Exec(ctx, `UPDATE identity.openid_federation_platform SET revision=revision+1,configuration=$1 WHERE singleton`, configuration)
		} else {
			auditOrg = &orgID
			_, err = tx.Exec(ctx, `
				INSERT INTO identity.openid_federation_tenants(org_id,revision,configuration) VALUES ($1,1,$2)
				ON CONFLICT (org_id) DO UPDATE SET revision=openid_federation_tenants.revision+1,configuration=excluded.configuration`, orgID, configuration)
		}
		if err != nil {
			return err
		}
		result, err = readOpenIDFederationAuthority(ctx, tx, orgID)
		if err != nil {
			return err
		}
		return NewAuditRepository(r.pool).Record(WithQueryTransaction(ctx, r.pool, tx), &models.AuditLog{
			OrgID: auditOrg, Action: "federation.openid.authority.update", Status: "success",
			Metadata: map[string]any{"actor": actor, "previous_revision": current.Version(), "revision": result.Version()},
		})
	})
	return result, err
}

// LockOpenIDAuthority serializes short SQL decisions with trust mutations.
func LockOpenIDAuthority(ctx context.Context, q Querier, orgID uuid.UUID, expected string) error {
	if _, err := q.Exec(ctx, `SELECT 1 FROM identity.openid_federation_platform WHERE singleton FOR SHARE`); err != nil {
		return err
	}
	current, err := readOpenIDFederationAuthority(ctx, q, orgID)
	if err != nil {
		return err
	}
	if current.Version() != expected {
		return ErrOpenIDFederationRevision
	}
	return nil
}

// MutateOpenIDFederation records the existing subordinate and Trust Mark
// operations in the same authority transaction as their audit event.
func (r *FederationRepository) MutateOpenIDFederation(ctx context.Context, orgID uuid.UUID, actor, action, resource string, invalidate bool, mutate func(context.Context) error) error {
	return NewFederatedIdentityRepository(r.pool).Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM identity.openid_federation_platform WHERE singleton FOR UPDATE`); err != nil {
			return err
		}
		if err := mutate(ctx); err != nil {
			return err
		}
		if invalidate {
			if _, err := tx.Exec(ctx, `
				INSERT INTO identity.openid_federation_tenants(org_id, revision) VALUES ($1,1)
				ON CONFLICT (org_id) DO UPDATE SET revision=openid_federation_tenants.revision+1`, orgID); err != nil {
				return err
			}
		}
		return NewAuditRepository(r.pool).Record(ctx, &models.AuditLog{
			OrgID: &orgID, Action: action, ResourceID: &resource, Status: "success",
			Metadata: map[string]any{"actor": actor},
		})
	})
}

// CommitOpenIDRefresh orders refresh-token rotation with authority changes.
func (r *FederationRepository) CommitOpenIDRefresh(ctx context.Context, orgID uuid.UUID, clientID, version string, persist func(context.Context) error) error {
	return NewFederatedIdentityRepository(r.pool).Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := LockOpenIDAuthority(ctx, tx, orgID, version); err != nil {
			return err
		}
		var allowed bool
		err := tx.QueryRow(ctx, `
			SELECT is_active AND 'refresh_token'=ANY(grant_types)
			AND coalesce(metadata->>'federation_authority_version','')=$3
			AND coalesce((metadata->>'federation_expires_at')::bigint,0)>extract(epoch FROM clock_timestamp())
			FROM identity.oidc_clients
			WHERE org_id=$1 AND client_id=$2 AND metadata ? 'federation_entity_id' FOR SHARE`,
			orgID, clientID, version).Scan(&allowed)
		if err != nil || !allowed {
			return ErrOpenIDFederationRevision
		}
		return persist(ctx)
	})
}
