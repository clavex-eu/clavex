package delegation

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// CurrentGate reads SQL authority, pinned to externally governed installation
// and lineage. The file is an opt-in/pin, never an ACTIVE epoch authority.
func (s Store) CurrentGate(ctx context.Context) (Gate, error) {
	pin, err := ReadGate(s.GatePath)
	if err != nil || s.Pool == nil {
		return Gate{}, ErrDenied
	}
	g := pin
	var state string
	err = s.Pool.QueryRow(ctx, `SELECT epoch,not_before,redis_marker,state FROM identity.delegation_fences WHERE installation_id=$1 AND lineage=$2 AND security_domain='cross-org-delegation'`, pin.InstallationID, pin.Lineage).Scan(&g.Epoch, &g.NotBefore, &g.RedisMarker, &state)
	if err != nil {
		return Gate{}, err
	}
	if state != "ACTIVE" || g.NotBefore.After(time.Now()) {
		return Gate{}, ErrDenied
	}
	return g, nil
}

// Close serialises with the exact same row locked by issuance, and confirms
// Q_commit only. It does not confirm quarantine, drain or resource revocation.
func (s Store) Close(ctx context.Context, installation, lineage uuid.UUID, epoch string) error {
	if s.Pool == nil {
		return ErrDenied
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err = tx.Exec(ctx, `SET LOCAL lock_timeout='5s'`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET LOCAL statement_timeout='10s'`); err != nil {
		return err
	}
	var state string
	if err = tx.QueryRow(ctx, `SELECT identity.delegation_close($1,$2,$3)`, installation, lineage, epoch).Scan(&state); err != nil {
		return err
	}
	if state != "CLOSING" {
		return ErrDenied
	}
	return tx.Commit(ctx)
}
