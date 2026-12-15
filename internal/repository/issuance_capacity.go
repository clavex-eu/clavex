package repository

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CapacityCodePrefix versions only newly authorized repeatable offers. The
// previous random base64url codes cannot contain a dot. The stored offer
// remains authoritative even if a ledger root is missing during recovery.
const CapacityCodePrefix = "cap1."

// AuthorizeCapacity is called only inside the issuer's offer creation transaction.
// The data digest is calculated from the stored representation, never from a wallet.
func (r *OID4WRepository) AuthorizeCapacity(ctx context.Context, org, offer, config uuid.UUID, capacity int32) error {
	tag, err := r.pool.Exec(ctx, `WITH a AS (
 INSERT INTO identity.issuance_authorities(org_id,id,user_id,offer_id,policy_revision,expires_at)
 SELECT o.org_id,gen_random_uuid(),o.user_id,o.id,'issuer-decision-v1',o.expires_at
 FROM identity.credential_offers o JOIN identity.credential_configs c ON c.org_id=o.org_id AND c.vct=o.vct
 WHERE o.org_id=$1 AND o.id=$2 AND c.id=$3 AND NOT c.deferred_issuance AND c.is_active
 RETURNING id,org_id,offer_id)
 INSERT INTO identity.issuance_terms(org_id,authority_id,term_id,configuration_id,dataset_ref,capacity)
 SELECT a.org_id,a.id,gen_random_uuid(),$3,sha256(convert_to(jsonb_build_array(o.vct,o.user_id,o.payload)::text,'UTF8')),$4
 FROM a JOIN identity.credential_offers o ON o.id=a.offer_id`, org, offer, config, capacity)
	if err == nil && tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return err
}

func (r *OID4WRepository) bindCapacity(ctx context.Context, g *WalletIssuanceGrant, hash string) error {
	_, err := r.pool.Exec(ctx, `WITH a AS (
 UPDATE identity.issuance_authorities SET wallet_grant_id=$3,activated_at=coalesce(activated_at,clock_timestamp())
 WHERE org_id=$1 AND offer_id=$2 AND (wallet_grant_id IS NULL OR wallet_grant_id=$3)
 RETURNING org_id,id,expires_at)
 INSERT INTO identity.issuance_access(org_id,binding_hash,authority_id,expires_at)
 SELECT a.org_id,sha256(convert_to(t.token_hash,'UTF8')),a.id,least(t.expires_at,a.expires_at)
 FROM a JOIN identity.wallet_issuance_tokens t ON t.grant_id=$3 AND t.kind='access' AND t.token_hash=$4`, g.OrgID, g.OfferID, g.ID, hash)
	return err
}

type CapacityHold struct {
	org, authority, term, request uuid.UUID
	count                         int32
	deferred                      *uuid.UUID
}

// Caller has locked the existing offer and grant. No root denotes the original
// one-response contract. A present root without a matching term is never legacy.
func (r *OID4WRepository) ReserveCapacity(ctx context.Context, org, offer, config uuid.UUID, hash, mode string, digest []byte, count int32, deferred bool) (*CapacityHold, error) {
	var enabled bool
	if err := r.pool.QueryRow(ctx, `SELECT starts_with(o.pre_auth_code,$3) OR EXISTS(
 SELECT FROM identity.issuance_authorities WHERE org_id=$1 AND offer_id=$2 AND policy_revision<>'single-response-v1')
 FROM identity.credential_offers o WHERE o.org_id=$1 AND o.id=$2`, org, offer, CapacityCodePrefix).Scan(&enabled); err != nil || (!enabled && deferred) {
		return nil, err
	}
	if count < 1 || deferred {
		return nil, pgx.ErrNoRows
	}
	if !enabled {
		return r.ReserveResponse(ctx, org, offer, config, mode, digest, count, nil)
	}
	h := &CapacityHold{org: org, request: uuid.New(), count: count}
	err := r.pool.QueryRow(ctx, `SELECT a.id,t.term_id FROM identity.issuance_authorities a
 JOIN identity.issuance_access b ON (b.org_id,b.authority_id)=(a.org_id,a.id)
 JOIN identity.issuance_terms t ON (t.org_id,t.authority_id)=(a.org_id,a.id)
 JOIN identity.credential_offers o ON (o.org_id,o.id)=(a.org_id,a.offer_id)
 JOIN identity.wallet_issuance_grants g ON (g.org_id,g.offer_id,g.id)=(a.org_id,o.id,a.wallet_grant_id)
 WHERE a.org_id=$1 AND a.offer_id=$2 AND t.configuration_id=$3 AND g.configuration_id=$3
 AND a.user_id IS NOT DISTINCT FROM o.user_id AND g.user_id IS NOT DISTINCT FROM o.user_id
 AND t.dataset_ref=sha256(convert_to(jsonb_build_array(o.vct,o.user_id,o.payload)::text,'UTF8'))
 AND b.binding_hash=sha256(convert_to($4::text,'UTF8')) AND least(a.expires_at,b.expires_at)>clock_timestamp()
 AND a.revoked_at IS NULL AND a.exhausted_at IS NULL AND a.activated_at IS NOT NULL
 AND t.capacity-t.fulfilled-t.reserved >= $5 FOR UPDATE OF a,t`, org, offer, config, hash, count).Scan(&h.authority, &h.term)
	if err != nil {
		return nil, err
	}
	if _, err = r.pool.Exec(ctx, `UPDATE identity.issuance_terms SET reserved=reserved+$4 WHERE org_id=$1 AND authority_id=$2 AND term_id=$3`, org, h.authority, h.term, count); err != nil {
		return nil, err
	}
	return r.insertRequest(ctx, h, mode, digest)
}

// ReserveResponse snapshots the size of one accepted request. Deferred offers
// have already been consumed and are subject to the persisted pickup deadline.
func (r *OID4WRepository) ReserveResponse(ctx context.Context, org, offer, config uuid.UUID, mode string, digest []byte, count int32, deferred *uuid.UUID) (*CapacityHold, error) {
	h := &CapacityHold{org: org, request: uuid.New(), term: uuid.New(), count: count, deferred: deferred}
	err := r.pool.QueryRow(ctx, `WITH a AS (
 INSERT INTO identity.issuance_authorities(org_id,id,user_id,offer_id,policy_revision,expires_at,activated_at)
 SELECT o.org_id,gen_random_uuid(),o.user_id,o.id,'single-response-v1',coalesce(d.expires_at,o.expires_at),clock_timestamp()
 FROM identity.credential_offers o LEFT JOIN identity.deferred_credentials d
 ON d.org_id=o.org_id AND d.offer_id=o.id AND d.id=$4 AND d.status='pending'
 WHERE o.org_id=$1 AND o.id=$2 AND ($4::uuid IS NULL OR d.id IS NOT NULL)
 AND NOT starts_with(coalesce(o.pre_auth_code,''),'cap1.')
 ON CONFLICT DO NOTHING RETURNING org_id,id,offer_id)
 INSERT INTO identity.issuance_terms(org_id,authority_id,term_id,configuration_id,dataset_ref,capacity,reserved)
 SELECT a.org_id,a.id,$5,$3,sha256(convert_to(jsonb_build_array(o.vct,o.user_id,o.payload)::text,'UTF8')),$6,$6
 FROM a JOIN identity.credential_offers o ON o.id=a.offer_id RETURNING authority_id`, org, offer, config, deferred, h.term, count).Scan(&h.authority)
	// A proven unsigned attempt can retry its original term, never mint a second
	// one. The offer lock is held by the caller, including for deferred approval.
	if err == pgx.ErrNoRows {
		err = r.pool.QueryRow(ctx, `UPDATE identity.issuance_terms t SET reserved=$5
 FROM identity.issuance_authorities a JOIN identity.credential_offers o ON (o.org_id,o.id)=(a.org_id,a.offer_id)
 WHERE (t.org_id,t.authority_id)=(a.org_id,a.id) AND a.org_id=$1 AND a.offer_id=$2
 AND a.policy_revision='single-response-v1' AND a.expires_at>clock_timestamp()
 AND a.exhausted_at IS NULL AND a.revoked_at IS NULL AND a.user_id IS NOT DISTINCT FROM o.user_id
 AND t.configuration_id=$3 AND t.reserved=0 AND t.fulfilled=0 AND t.capacity=$5
 AND t.dataset_ref=sha256(convert_to(jsonb_build_array(o.vct,o.user_id,o.payload)::text,'UTF8'))
 AND EXISTS (SELECT FROM identity.issuance_requests q WHERE q.org_id=a.org_id AND q.authority_id=a.id
 AND q.state='cancelled' AND q.deferred_id IS NOT DISTINCT FROM $4::uuid AND q.mode=$6)
 RETURNING t.authority_id,t.term_id`, org, offer, config, deferred, count, mode).Scan(&h.authority, &h.term)
	}

	if err != nil {
		return nil, err
	}
	return r.insertRequest(ctx, h, mode, digest)
}

// ReserveCodeResponse uses the durable source authorization across token
// rotation. For an unmapped token or an older hold without provenance we
// conservatively interlock the subject/configuration until reconciliation.
// This exclusion boundary never confers entitlement.
func (r *OID4WRepository) ReserveCodeResponse(ctx context.Context, org, user, config uuid.UUID, expires time.Time, jti string, binding, digest []byte, count int32) (*CapacityHold, error) {
	h := &CapacityHold{org: org, request: uuid.New(), term: uuid.New(), authority: uuid.New(), count: count}
	if _, err := r.pool.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, org.String()+user.String()+config.String()); err != nil {
		return nil, err
	}
	var origin []byte
	if err := r.pool.QueryRow(ctx, `SELECT identity.issuance_origin($1,$2,$3)`, org, user, jti).Scan(&origin); err != nil {
		return nil, err
	}
	policy := "code-response-v1"
	if len(origin) > 0 {
		binding = origin
		policy = "code-source-v2"
	}
	tag, err := r.pool.Exec(ctx, `WITH a AS (
 INSERT INTO identity.issuance_authorities(org_id,id,user_id,code_id,policy_revision,expires_at,activated_at)
 SELECT $1,$2,$3,gen_random_uuid(),$10,$4,clock_timestamp()
 WHERE NOT EXISTS (SELECT FROM identity.issuance_terms t JOIN identity.issuance_requests q USING(org_id,authority_id)
 JOIN identity.issuance_authorities prior ON (prior.org_id,prior.id)=(t.org_id,t.authority_id)
 WHERE t.org_id=$1 AND t.configuration_id=$5 AND prior.user_id=$3 AND prior.code_id IS NOT NULL
 AND (q.resolved_at IS NULL AND (prior.policy_revision<>'code-source-v2' OR $10<>'code-source-v2' OR t.dataset_ref=$6)
 OR q.state='committed' AND q.replay_digest=$7))
 RETURNING org_id,id)
 INSERT INTO identity.issuance_terms(org_id,authority_id,term_id,configuration_id,dataset_ref,capacity,reserved)
 SELECT org_id,id,$8,$5,$6,$9,$9 FROM a`, org, h.authority, user, expires, config, binding, digest, h.term, count, policy)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, pgx.ErrNoRows
	}
	mode := "immediate"
	if count > 1 {
		mode = "final_batch"
	}
	return r.insertRequest(ctx, h, mode, digest)
}

// LockReservation excludes concurrent operator reconciliation during signing.
func (r *OID4WRepository) LockReservation(ctx context.Context, h *CapacityHold) error {
	var id uuid.UUID
	return r.pool.QueryRow(ctx, `SELECT q.request_id FROM identity.issuance_requests q JOIN identity.issuance_authorities a
 ON (a.org_id,a.id)=(q.org_id,q.authority_id)
 LEFT JOIN identity.credential_offers o ON (o.org_id,o.id)=(a.org_id,a.offer_id)
 JOIN identity.issuance_terms t ON (t.org_id,t.authority_id)=(a.org_id,a.id)
 WHERE q.org_id=$1 AND a.id=$2 AND q.request_id=$3 AND q.state='reserved' AND t.term_id=$4
 AND (a.code_id IS NOT NULL OR (o.id IS NOT NULL AND t.dataset_ref=sha256(convert_to(jsonb_build_array(o.vct,o.user_id,o.payload)::text,'UTF8'))))
 AND a.expires_at>clock_timestamp() AND a.revoked_at IS NULL AND a.exhausted_at IS NULL FOR UPDATE OF a,t,q`, h.org, h.authority, h.request, h.term).Scan(&id)
}

func (r *OID4WRepository) insertRequest(ctx context.Context, h *CapacityHold, mode string, digest []byte) (*CapacityHold, error) {
	org, count := h.org, h.count
	tag, err := r.pool.Exec(ctx, `INSERT INTO identity.issuance_requests(org_id,authority_id,request_id,mode,replay_digest,state,deferred_id) VALUES($1,$2,$3,$4,$5,'reserved',$6) ON CONFLICT DO NOTHING`, org, h.authority, h.request, mode, digest, h.deferred)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, pgx.ErrNoRows
	}
	_, err = r.pool.Exec(ctx, `INSERT INTO identity.issuance_slots(org_id,authority_id,request_id,ordinal,term_id)
 SELECT $1,$2,$3,n,$4 FROM generate_series(1,$5::integer) n`, org, h.authority, h.request, h.term, count)
	return h, err
}

// Resolve in the transaction containing the signed credential rows. Until that
// transaction commits, process loss or ambiguous signer outcomes retain capacity.
func (r *OID4WRepository) CompleteCapacity(ctx context.Context, h *CapacityHold, offer uuid.UUID, hashes []string) error {
	if h == nil {
		return r.MarkOfferUsed(ctx, offer)
	}
	if len(hashes) != int(h.count) {
		return pgx.ErrNoRows
	}
	for i, hash := range hashes {
		tag, err := r.pool.Exec(ctx, `UPDATE identity.issuance_slots s SET issued_id=(
 SELECT id FROM identity.issued_credentials WHERE org_id=$1 AND sd_jwt_hash=$5)
 WHERE s.org_id=$1 AND authority_id=$2 AND request_id=$3 AND ordinal=$4 AND issued_id IS NULL
 AND EXISTS(SELECT FROM identity.issued_credentials WHERE org_id=$1 AND sd_jwt_hash=$5)`, h.org, h.authority, h.request, i+1, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
	}
	tag, err := r.pool.Exec(ctx, `UPDATE identity.issuance_requests SET state='committed',resolved_at=clock_timestamp()
 WHERE org_id=$1 AND authority_id=$2 AND request_id=$3 AND state='reserved'`, h.org, h.authority, h.request)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	var full bool
	err = r.pool.QueryRow(ctx, `UPDATE identity.issuance_terms SET reserved=reserved-$4,fulfilled=fulfilled+$4
 WHERE org_id=$1 AND authority_id=$2 AND term_id=$3 RETURNING fulfilled=capacity`, h.org, h.authority, h.term, h.count).Scan(&full)
	if err != nil {
		return err
	}
	tag, err = r.pool.Exec(ctx, `UPDATE identity.issuance_authorities SET exhausted_at=CASE WHEN $4 THEN clock_timestamp() END
 WHERE org_id=$1 AND id=$2 AND offer_id IS NOT DISTINCT FROM $3 AND revoked_at IS NULL AND exhausted_at IS NULL AND expires_at>clock_timestamp()`, h.org, h.authority, uuid.NullUUID{UUID: offer, Valid: offer != uuid.Nil}, full)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	if full && h.deferred == nil && offer != uuid.Nil {
		return r.MarkOfferUsed(ctx, offer)
	}
	return nil
}

// A process crash can leave a reserved request. Neither it nor an explicitly
// uncertain outcome can be reused by an automatic retry.
func (r *OID4WRepository) FlagUncertain(ctx context.Context, h *CapacityHold) error {
	_, err := r.pool.Exec(ctx, `UPDATE identity.issuance_requests SET state='uncertain' WHERE org_id=$1 AND authority_id=$2 AND request_id=$3 AND state='reserved'`, h.org, h.authority, h.request)
	return err
}
