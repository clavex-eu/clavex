package repository

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// BeginIssuance starts a request-local transaction. Callers use the returned
// repository for every issuance write and commit before releasing credentials.
func (r *OID4WRepository) BeginIssuance(ctx context.Context) (*OID4WRepository, pgx.Tx, error) {
	beginner, ok := r.pool.(interface {
		Begin(context.Context) (pgx.Tx, error)
	})
	if !ok {
		return nil, nil, fmt.Errorf("issuance transaction is unavailable")
	}
	tx, err := beginner.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	return NewOID4WRepository(tx), tx, nil
}

// LockIssuanceOffer serialises consumption across nodes and rechecks state after
// obtaining the lock. NOWAIT avoids holding HTTP requests behind slow signers.
func (r *OID4WRepository) LockIssuanceOffer(ctx context.Context, id, orgID uuid.UUID, tokenHash string, reserved bool) error {
	// As for deferred approval, a committed reservation must be able to
	// outlast a competing eligibility check before signing. Bound the
	// entire recheck, including any wait for a wallet grant.
	if reserved {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	grant, err := r.LockWalletGrant(ctx, id, orgID)
	if err != nil {
		return err
	}
	var status string
	var expires time.Time
	var actual *string
	query := `SELECT status,expires_at,access_token_hash FROM credential_offers
	 WHERE id=$1 AND org_id=$2 FOR UPDATE`
	if !reserved {
		query += " NOWAIT"
	}
	err = r.pool.QueryRow(ctx, query, id, orgID).Scan(&status, &expires, &actual)
	if err != nil {
		return err
	}
	if status != "pending" || !time.Now().Before(expires) {
		return pgx.ErrNoRows
	}
	if grant == nil {
		var valid bool
		if err := r.pool.QueryRow(ctx, `SELECT access_token_expires_at>clock_timestamp() FROM credential_offers WHERE id=$1`, id).Scan(&valid); err != nil {
			return err
		}
		if !valid || actual == nil || *actual != tokenHash {
			return pgx.ErrNoRows
		}
	} else {
		current, err := r.GetOfferByAccessToken(ctx, tokenHash)
		if err != nil {
			return err
		}
		if current.ID != id {
			return pgx.ErrNoRows
		}
		if err := r.CheckWalletEligibility(ctx, grant, current); err != nil {
			return err
		}
	}
	return nil
}

func (r *OID4WRepository) LockDeferredIssuance(ctx context.Context, transactionID string, orgID uuid.UUID, reserved bool) error {
	var status string
	var expires time.Time
	// New contenders must not queue behind a signer. The durable owner,
	// however, must get past a short-lived competing eligibility check
	// between reservation commit and signing. Recheck state after waiting.
	query := `SELECT status,expires_at FROM deferred_credentials
	 WHERE transaction_id=$1 AND org_id=$2 FOR UPDATE`
	if !reserved {
		query += " NOWAIT"
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	err := r.pool.QueryRow(ctx, query, transactionID, orgID).Scan(&status, &expires)
	if err != nil {
		return err
	}
	if status != "pending" || !time.Now().Before(expires) {
		return pgx.ErrNoRows
	}
	return nil
}
