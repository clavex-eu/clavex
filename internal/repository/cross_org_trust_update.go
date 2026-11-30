package repository

import (
	"context"
	"errors"
	"strings"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
)

var ErrTrustRevision = errors.New("trust revision conflict")
var ErrTrustPolicy = errors.New("invalid trust policy")

type UpdateCrossOrgTrustParams struct {
	AllowedClientIDs []string `json:"allowed_client_ids"`
	AllowedScopes    []string `json:"allowed_scopes"`
	MaxTokenTTL      *int     `json:"max_token_ttl"`
	RequireMFA       bool     `json:"require_mfa"`
	IsActive         bool     `json:"is_active"`
}

// Update is a full replacement of legacy limits. Same tuple/history is retained.
// The migration records the revision and actor in the same SQL transaction.
func (r *CrossOrgTrustRepository) Update(ctx context.Context, id, source uuid.UUID, revision int64, p UpdateCrossOrgTrustParams, actor string) (*models.CrossOrgTrust, error) {
	if revision < 1 || (p.IsActive && len(p.AllowedClientIDs) == 0) || (p.MaxTokenTTL != nil && *p.MaxTokenTTL < 1) {
		return nil, ErrTrustPolicy
	}
	for _, v := range append(append([]string{}, p.AllowedClientIDs...), p.AllowedScopes...) {
		if v == "" || len(v) > 512 || strings.ContainsAny(v, "* \r\n\t") {
			return nil, ErrTrustPolicy
		}
	}
	tx, e := r.pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	old, e := scanCrossOrgTrust(tx.QueryRow(ctx, `SELECT `+crossOrgTrustCols+` FROM identity.cross_org_trusts WHERE id=$1 AND source_org_id=$2 FOR UPDATE`, id, source))
	if e != nil {
		return nil, e
	}
	if old.Revision != revision {
		return nil, ErrTrustRevision
	}
	var active bool
	for _, org := range []uuid.UUID{old.SourceOrgID, old.TargetOrgID} {
		if e = tx.QueryRow(ctx, `SELECT is_active FROM identity.organizations WHERE id=$1 FOR SHARE`, org).Scan(&active); e != nil {
			return nil, e
		}
		if p.IsActive && !active {
			return nil, ErrTrustPolicy
		}
	}
	for _, cl := range p.AllowedClientIDs {
		if e = tx.QueryRow(ctx, `SELECT is_active FROM identity.oidc_clients WHERE client_id=$1 AND org_id=$2 FOR SHARE`, cl, old.TargetOrgID).Scan(&active); e != nil {
			return nil, e
		}
		if p.IsActive && !active {
			return nil, ErrTrustPolicy
		}
	}
	if _, e = tx.Exec(ctx, `SELECT set_config('clavex.trust_actor',$1,true)`, actor); e != nil {
		return nil, e
	}
	out, e := scanCrossOrgTrust(tx.QueryRow(ctx, `UPDATE identity.cross_org_trusts SET allowed_client_ids=$3,allowed_scopes=$4,max_token_ttl=$5,require_mfa=$6,is_active=$7 WHERE id=$1 AND source_org_id=$2 RETURNING `+crossOrgTrustCols, id, source, toNullableTextArray(p.AllowedClientIDs), toNullableTextArray(p.AllowedScopes), p.MaxTokenTTL, p.RequireMFA, p.IsActive))
	if e != nil {
		return nil, e
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, e
	}
	return out, nil
}
