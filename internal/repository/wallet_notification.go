package repository

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CreateWalletNotification binds a response before its issuance transaction commits.
// Historical credentials receive no retrospective notification authority.
func (r *OID4WRepository) CreateWalletNotification(ctx context.Context, org uuid.UUID, offer *uuid.UUID, notificationHash, accessHash string, credentialHashes []string) error {
	if _, ok := r.pool.(pgx.Tx); !ok {
		return fmt.Errorf("notification binding requires an issuance transaction")
	}
	_, err := r.pool.Exec(ctx, `INSERT INTO identity.wallet_notification_grants
      (notification_hash,org_id,offer_id,access_token_hash,credential_hashes) VALUES($1,$2,$3,$4,$5)`, notificationHash, org, offer, accessHash, credentialHashes)
	return err
}

// RecordWalletNotification authorises and records in one statement. Unknown
// credential_id extensions never select a credential or change credential status.
// Repeated identical recognised parameters succeed without adding audit rows.
func (r *OID4WRepository) RecordWalletNotification(ctx context.Context, org uuid.UUID, offer *uuid.UUID, accessHash, notificationHash, notificationID, event, description, requestHash string, payload []byte) (bool, error) {
	var authorised bool
	err := r.pool.QueryRow(ctx, `WITH authorised AS (
      SELECT n.* FROM identity.wallet_notification_grants n
      WHERE n.org_id=$1 AND n.notification_hash=$2
        AND ((n.offer_id IS NULL AND n.access_token_hash=$3) OR n.offer_id=$4)
    ), recorded AS (
      INSERT INTO identity.oid4vci_credential_notifications
        (org_id,notification_id,event,event_description,issued_credential_id,raw_payload,request_hash)
      SELECT org_id,$5,$6,NULLIF($7,''),
        (SELECT id FROM identity.issued_credentials i WHERE i.org_id=$1
           AND cardinality(a.credential_hashes)=1 AND i.sd_jwt_hash=a.credential_hashes[1]),$8,$9
      FROM authorised a
      ON CONFLICT(org_id,notification_id,request_hash) WHERE request_hash IS NOT NULL DO NOTHING
      RETURNING id
    ) SELECT EXISTS(SELECT 1 FROM authorised)`, org, notificationHash, accessHash, offer, notificationID, event, description, payload, requestHash).Scan(&authorised)
	return authorised, err
}
