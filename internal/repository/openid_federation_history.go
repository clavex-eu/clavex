package repository

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type FederationHistoricalKey struct {
	ID          uuid.UUID
	Certificate []byte
	Published   time.Time
	Expires     time.Time
	Ended       *time.Time
	Revoked     *time.Time
	Reason      *string
}

// CommitOpenIDPublication fences a signed result against the exact authority
// and signer that prepared it. History records contain public evidence only.
func (r *FederationRepository) CommitOpenIDPublication(ctx context.Context, org uuid.UUID, version, entity string, credential *uuid.UUID, trackHistory, listHistory bool) ([]FederationHistoricalKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	keys := make([]FederationHistoricalKey, 0)
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		var cert []byte
		var expires time.Time
		if credential != nil {
			err := tx.QueryRow(ctx, `SELECT certificate_der,certificate_not_after
				FROM identity.signing_keys WHERE id=$1 AND org_id=$2 AND key_use=$3
				AND federation_state='ready' AND certificate_not_before<=clock_timestamp()
				AND certificate_not_after>clock_timestamp() FOR SHARE`, *credential, org, OpenIDFederationSigning).Scan(&cert, &expires)
			if err != nil {
				return err
			}
		}
		if err := LockOpenIDAuthority(ctx, tx, org, version); err != nil {
			return err
		}
		if !trackHistory {
			return nil
		}
		if credential == nil {
			return ErrFederationAuthority
		}
		// Serialize only publications for this exact tenant and entity.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, org.String()+" "+entity); err != nil {
			return err
		}
		var ended bool
		err := tx.QueryRow(ctx, `SELECT ended_at IS NOT NULL OR revoked_at IS NOT NULL
			FROM identity.openid_federation_key_history WHERE org_id=$1 AND entity_id=$2 AND credential_id=$3`, org, entity, *credential).Scan(&ended)
		if err == nil && ended {
			return ErrFederationAuthority
		}
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		if err == pgx.ErrNoRows {
			if _, err := tx.Exec(ctx, `UPDATE identity.openid_federation_key_history SET ended_at=clock_timestamp()
				WHERE org_id=$1 AND entity_id=$2 AND ended_at IS NULL`, org, entity); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO identity.openid_federation_key_history
				(org_id,entity_id,credential_id,certificate_der,published_at,expires_at)
				VALUES ($1,$2,$3,$4,clock_timestamp(),$5)`, org, entity, *credential, cert, expires); err != nil {
				return err
			}
		}
		if !listHistory {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT credential_id,certificate_der,published_at,expires_at,ended_at,revoked_at,revocation_reason
			FROM identity.openid_federation_key_history WHERE org_id=$1 AND entity_id=$2
			AND (ended_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at<=clock_timestamp())
			ORDER BY published_at,credential_id FOR SHARE`, org, entity)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key FederationHistoricalKey
			if err := rows.Scan(&key.ID, &key.Certificate, &key.Published, &key.Expires, &key.Ended, &key.Revoked, &key.Reason); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		return rows.Err()
	})
	return keys, err
}

func (r *FederationRepository) OpenIDPublicationKeyEnded(ctx context.Context, org uuid.UUID, id uuid.UUID) (bool, error) {
	var ended bool
	err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM identity.openid_federation_key_history
		WHERE org_id=$1 AND credential_id=$2 AND (ended_at IS NOT NULL OR revoked_at IS NOT NULL))`, org, id).Scan(&ended)
	return ended, err
}
