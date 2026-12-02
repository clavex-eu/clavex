package repository

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type WalletFederationGrant struct {
	Revision  string    `json:"revision"`
	Provider  string    `json:"provider"`
	IssuerKey string    `json:"issuer_key"`
	Expires   time.Time `json:"expires"`
}

// FenceWalletGrant is used on the existing issuance transaction. It also
// rejects legacy grants if the tenant starts requiring federation.
func (r *OID4WRepository) FenceWalletGrant(ctx context.Context, org uuid.UUID, proof *WalletFederationGrant) error {
	if _, err := r.pool.Exec(ctx, `SELECT 1 FROM identity.openid_federation_platform WHERE singleton FOR SHARE`); err != nil {
		return err
	}
	view, err := readOpenIDFederationAuthority(ctx, r.pool, org)
	if err != nil {
		return err
	}
	var policy struct {
		Wallet *struct {
			Providers []string `json:"wallet_providers"`
		} `json:"wallet_federation"`
	}
	if len(view.Tenant) != 0 {
		if err = json.Unmarshal(view.Tenant, &policy); err != nil {
			return err
		}
	}
	required := policy.Wallet != nil && len(policy.Wallet.Providers) != 0
	if proof == nil && !required {
		return nil
	}
	if proof == nil || !required || proof.Revision != view.Version() || !proof.Expires.After(time.Now()) {
		return ErrFederationAuthority
	}
	return nil
}

func (r *FederationRepository) CheckOpenIDAuthority(ctx context.Context, org uuid.UUID, revision string) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error { return LockOpenIDAuthority(ctx, tx, org, revision) })
}
