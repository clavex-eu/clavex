package repository

import (
	"context"
	"errors"
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Legacy trust edits invalidate authority; they never activate a delegation.
// Acquire the fence before the root lock, matching delegation's lock order.
func guardTrustMutation(ctx context.Context, tx pgx.Tx, trust uuid.UUID) (bool, error) {
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='8s'; SET LOCAL idle_in_transaction_session_timeout='10s'`); err != nil {
		return false, err
	}
	var i, l uuid.UUID
	var epoch string
	err := tx.QueryRow(ctx, `SELECT f.installation_id,f.lineage,f.epoch FROM identity.delegation_fences f WHERE f.installation_id IN (SELECT b.installation_id FROM identity.delegation_bindings b WHERE b.trust_id=$1) AND f.state='ACTIVE'`, trust).Scan(&i, &l, &epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `SELECT identity.delegation_begin($1,$2,$3,$4,'trust.invalidate',clock_timestamp()+interval '5 seconds')`, i, l, epoch, uuid.New())
	return err == nil, err
}
func finishTrustMutation(ctx context.Context, tx pgx.Tx, guarded bool, trust uuid.UUID, actor string) error {
	if !guarded {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT identity.delegation_finish($1,$2,clock_timestamp()+interval '2 seconds')`, actor, delegation.Hash(trust.String()))
	return err
}
