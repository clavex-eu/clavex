package repository

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type HumanOrigin struct {
	Pending string
	Lineage uuid.UUID
}
type humanOriginKey struct{}

func WithHumanOrigin(ctx context.Context, o HumanOrigin) context.Context {
	return context.WithValue(ctx, humanOriginKey{}, o)
}

// Tickets are allocated before authentication, not after successful completion.
func StartHuman(ctx context.Context, q Querier, org uuid.UUID, client, handle string, ttl time.Duration) error {
	if handle == "" || org == uuid.Nil || client == "" || ttl <= 0 {
		return pgx.ErrNoRows
	}
	d := sha256.Sum256([]byte(handle))
	_, err := q.Exec(ctx, `INSERT INTO sessions.pending_human_authorities(org_id,client_id,handle_digest,ticket,expires_at)
 VALUES($1,$2,$3,nextval('sessions.human_fence_ticket'),clock_timestamp()+$4::interval)`, org, client, d[:], ttl.String())
	return err
}

func lockHuman(ctx context.Context, q Querier, org, user uuid.UUID) (int64, error) {
	var floor int64
	if _, err := q.Exec(ctx, `INSERT INTO sessions.human_fences(org_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, org, user); err != nil {
		return 0, err
	}
	err := q.QueryRow(ctx, `SELECT interactive_floor FROM sessions.human_fences WHERE org_id=$1 AND user_id=$2 FOR UPDATE`, org, user).Scan(&floor)
	return floor, err
}

// Migration 204 serializes source mutations with a BEFORE STATEMENT trigger,
// including statements affecting zero rows. Take that lock before the subject
// fence in transactions that will write tokens. Otherwise code creation can
// hold the source lock while finalization holds the fence. This requires no
// direct access to the delegation authority and touches no refresh record.
func lockHumanSource(ctx context.Context, q Querier) error {
	_, err := q.Exec(ctx, `UPDATE sessions.refresh_tokens SET revoked_at=revoked_at WHERE false`)
	return err
}

func AdvanceHuman(ctx context.Context, q Querier, org, user uuid.UUID, all bool) error {
	if err := lockHumanSource(ctx, q); err != nil {
		return err
	}
	if _, err := lockHuman(ctx, q, org, user); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `WITH fence AS MATERIALIZED(SELECT nextval('sessions.human_fence_ticket') AS n)
 UPDATE sessions.human_fences SET interactive_floor=n,all_floor=CASE WHEN $3 THEN n ELSE all_floor END FROM fence WHERE org_id=$1 AND user_id=$2`, org, user, all)
	if err != nil {
		return err
	}
	if _, err = q.Exec(ctx, `UPDATE sessions.browser_lineages SET revoked_at=clock_timestamp() WHERE org_id=$1 AND user_id=$2 AND revoked_at IS NULL`, org, user); err != nil {
		return err
	}
	if _, err = q.Exec(ctx, `UPDATE sessions.human_authorizations SET revoked_at=clock_timestamp() WHERE org_id=$1 AND user_id=$2 AND revoked_at IS NULL AND ($3 OR kind<>'independent_offline')`, org, user, all); err != nil {
		return err
	}
	if !all {
		_, err = q.Exec(ctx, `UPDATE sessions.refresh_tokens t SET revoked_at=clock_timestamp() WHERE t.org_id=$1 AND t.user_id=$2 AND t.revoked_at IS NULL
 AND NOT EXISTS (SELECT FROM sessions.human_family_bindings b JOIN sessions.human_authorizations a
 ON (a.org_id,a.user_id,a.client_id,a.id)=(b.org_id,b.user_id,b.client_id,b.authorization_id)
 WHERE (b.org_id,b.user_id,b.client_id,b.family_id)=(t.org_id,t.user_id,t.client_id,t.family_id)
 AND t.human_binding_version=1 AND a.kind='independent_offline' AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp())`, org, user)
	}
	return err
}

// Start and idle cutoff use database time. No Redis TTL can lengthen either.
func CompleteHuman(ctx context.Context, q Querier, org, user uuid.UUID, client string, o HumanOrigin, ttl time.Duration) (int64, error) {
	floor, err := lockHuman(ctx, q, org, user)
	if err != nil {
		return 0, err
	}
	if o.Lineage == uuid.Nil {
		return 0, pgx.ErrNoRows
	}
	var ticket int64
	if o.Pending == "" {
		err = q.QueryRow(ctx, `SELECT ticket FROM sessions.browser_lineages WHERE org_id=$1 AND user_id=$2 AND id=$3
 AND revoked_at IS NULL AND ticket>$4 AND least(expires_at,idle_expires_at)>clock_timestamp() FOR UPDATE`, org, user, o.Lineage, floor).Scan(&ticket)
		return ticket, err
	}
	d := sha256.Sum256([]byte(o.Pending))
	err = q.QueryRow(ctx, `UPDATE sessions.pending_human_authorities SET finished_at=clock_timestamp(),user_id=$3
 WHERE org_id=$1 AND client_id=$2 AND (user_id IS NULL OR user_id=$3) AND handle_digest=$4 AND ticket>$5
 AND finished_at IS NULL AND expires_at>clock_timestamp() RETURNING ticket`, org, client, user, d[:], floor).Scan(&ticket)
	if err != nil {
		return 0, err
	}
	_, err = q.Exec(ctx, `INSERT INTO sessions.browser_lineages(org_id,user_id,id,ticket,last_verified_at,expires_at,idle_expires_at)
 VALUES($1,$2,$3,$4,statement_timestamp(),statement_timestamp()+$5::interval,statement_timestamp()+$5::interval)`, org, user, o.Lineage, ticket, ttl.String())
	if err != nil {
		return 0, err
	}
	_, err = q.Exec(ctx, `UPDATE sessions.pending_human_authorities SET lineage_id=$3 WHERE org_id=$1 AND handle_digest=$2`, org, d[:], o.Lineage)
	return ticket, err
}

func VerifyBrowser(ctx context.Context, q Querier, org, user string, id uuid.UUID) error {
	if id == uuid.Nil {
		return pgx.ErrNoRows
	}
	tag, err := q.Exec(ctx, `UPDATE sessions.browser_lineages l SET last_verified_at=greatest(l.last_verified_at,statement_timestamp())
 FROM sessions.human_fences f WHERE (l.org_id,l.user_id)=(f.org_id,f.user_id) AND l.org_id=$1 AND l.user_id=$2 AND l.id=$3
 AND l.revoked_at IS NULL AND l.ticket>f.interactive_floor AND least(l.expires_at,l.idle_expires_at)>clock_timestamp()`, org, user, id)
	if err == nil && tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return err
}

func RevokeBrowser(ctx context.Context, q Querier, org, user string, id uuid.UUID) error {
	if id == uuid.Nil {
		return nil
	}
	return pgx.BeginFunc(ctx, q, func(tx pgx.Tx) error {
		if err := lockHumanSource(ctx, tx); err != nil {
			return err
		}
		var floor int64
		if err := tx.QueryRow(ctx, `SELECT interactive_floor FROM sessions.human_fences WHERE org_id=$1 AND user_id=$2 FOR UPDATE`, org, user).Scan(&floor); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE sessions.browser_lineages SET revoked_at=coalesce(revoked_at,clock_timestamp()) WHERE org_id=$1 AND user_id=$2 AND id=$3`, org, user, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `WITH revoked AS (UPDATE sessions.human_authorizations SET revoked_at=coalesce(revoked_at,clock_timestamp())
 WHERE org_id=$1 AND user_id=$2 AND lineage_id=$3 AND kind='interactive' RETURNING id)
 UPDATE sessions.refresh_tokens t SET revoked_at=clock_timestamp() FROM sessions.human_family_bindings b
 WHERE b.org_id=$1 AND b.user_id=$2 AND b.authorization_id IN (SELECT id FROM revoked)
 AND (t.org_id,t.user_id,t.client_id,t.family_id)=(b.org_id,b.user_id,b.client_id,b.family_id) AND t.revoked_at IS NULL`, org, user, id)
		return err
	})
}

func attachHumanCode(ctx context.Context, q Querier, p CreateAuthCodeParams, id uuid.UUID) error {
	origin, ok := ctx.Value(humanOriginKey{}).(HumanOrigin)
	if !ok {
		return pgx.ErrNoRows
	}
	ticket, err := CompleteHuman(ctx, q, p.OrgID, p.UserID, p.ClientID, origin, 12*time.Hour)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO sessions.human_authorizations(org_id,user_id,client_id,id,kind,lineage_id,origin_code_id,ticket,expires_at)
 SELECT org_id,user_id,$3,gen_random_uuid(),'interactive',id,$5,$6,expires_at FROM sessions.browser_lineages
 WHERE org_id=$1 AND user_id=$2 AND id=$4`, p.OrgID, p.UserID, p.ClientID, origin.Lineage, id, ticket)
	return err
}

func bindHumanCode(ctx context.Context, q Querier, a *AuthCode, family uuid.UUID) error {
	if _, err := lockHuman(ctx, q, a.OrgID, a.UserID); err != nil {
		return err
	}
	var auth uuid.UUID
	err := q.QueryRow(ctx, `SELECT a.id FROM sessions.human_authorizations a
 JOIN sessions.authorization_codes c ON c.id=a.origin_code_id AND c.human_binding_version=1
 JOIN sessions.human_fences f ON (f.org_id,f.user_id)=(a.org_id,a.user_id)
 JOIN sessions.browser_lineages l ON (l.org_id,l.user_id,l.id)=(a.org_id,a.user_id,a.lineage_id)
 WHERE a.org_id=$1 AND a.user_id=$2 AND a.client_id=$3 AND a.origin_code_id=$4
 AND l.revoked_at IS NULL AND a.revoked_at IS NULL AND a.ticket>f.interactive_floor AND l.ticket>f.interactive_floor
 AND least(a.expires_at,l.expires_at,l.idle_expires_at)>clock_timestamp() FOR UPDATE OF a,l`, a.OrgID, a.UserID, a.ClientID, a.ID).Scan(&auth)
	if err != nil || family == uuid.Nil {
		return err
	}
	return bindHumanFamily(ctx, q, a.OrgID, a.UserID, a.ClientID, family, auth)
}
func bindHumanFamily(ctx context.Context, q Querier, org, user uuid.UUID, client string, family, auth uuid.UUID) error {
	_, err := q.Exec(ctx, `INSERT INTO sessions.human_family_bindings(org_id,user_id,client_id,family_id,authorization_id) VALUES($1,$2,$3,$4,$5)`, org, user, client, family, auth)
	return err
}

func validateHumanFamily(ctx context.Context, q Querier, rt *RefreshToken) error {
	if rt.UserID == nil {
		return nil
	}
	if _, err := lockHuman(ctx, q, rt.OrgID, *rt.UserID); err != nil {
		return err
	}
	var version *int16
	err := q.QueryRow(ctx, `SELECT human_binding_version FROM sessions.refresh_tokens
 WHERE id=$1 AND org_id=$2 AND user_id=$3 AND client_id=$4 AND family_id=$5 AND revoked_at IS NULL
 AND expires_at>clock_timestamp() FOR UPDATE`, rt.ID, rt.OrgID, *rt.UserID, rt.ClientID, rt.FamilyID).Scan(&version)
	if err != nil {
		return err
	}
	if version == nil {
		// A live pre-cutover family may be adopted only once, without extending expiry.
		auth := uuid.New()
		_, err = q.Exec(ctx, `INSERT INTO sessions.human_authorizations(org_id,user_id,client_id,id,kind,ticket,expires_at)
 VALUES($1,$2,$3,$4,'legacy_unclassified',nextval('sessions.human_fence_ticket'),$5)`, rt.OrgID, *rt.UserID, rt.ClientID, auth, rt.ExpiresAt)
		if err != nil {
			return err
		}
		return bindHumanFamily(ctx, q, rt.OrgID, *rt.UserID, rt.ClientID, rt.FamilyID, auth)
	}
	if *version != 1 {
		return pgx.ErrNoRows
	}
	var ok bool
	return q.QueryRow(ctx, `SELECT true FROM sessions.human_family_bindings b
 JOIN sessions.human_authorizations a ON (a.org_id,a.user_id,a.client_id,a.id)=(b.org_id,b.user_id,b.client_id,b.authorization_id)
 JOIN sessions.human_fences f ON (f.org_id,f.user_id)=(a.org_id,a.user_id)
 LEFT JOIN sessions.browser_lineages l ON (l.org_id,l.user_id,l.id)=(a.org_id,a.user_id,a.lineage_id)
 WHERE b.org_id=$1 AND b.user_id=$2 AND b.client_id=$3 AND b.family_id=$4
 AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp()
 AND a.ticket>CASE WHEN a.kind='independent_offline' THEN f.all_floor ELSE f.interactive_floor END
 AND (a.kind<>'interactive' OR (l.id IS NOT NULL AND l.revoked_at IS NULL
 AND least(l.expires_at,l.idle_expires_at)>clock_timestamp() AND l.ticket>f.interactive_floor))
 FOR UPDATE OF a`, rt.OrgID, *rt.UserID, rt.ClientID, rt.FamilyID).Scan(&ok)
}

func (r *RefreshTokenRepository) issuePending(ctx context.Context, p CreateRefreshTokenParams) error {
	if p.UserID == nil || p.ReplacesID != nil {
		return pgx.ErrNoRows
	}
	return pgx.BeginFunc(ctx, queryForContext(ctx, r.pool), func(tx pgx.Tx) error {
		if err := lockHumanSource(ctx, tx); err != nil {
			return err
		}
		origin := HumanOrigin{Pending: p.Pending, Lineage: uuid.New()}
		var ticket int64
		if p.Device {
			if _, err := lockHuman(ctx, tx, p.OrgID, *p.UserID); err != nil {
				return err
			}
			d := sha256.Sum256([]byte(p.Pending))
			err := tx.QueryRow(ctx, `UPDATE sessions.pending_human_authorities p SET finished_at=clock_timestamp()
 FROM sessions.human_fences f WHERE p.org_id=$1 AND p.user_id=$2 AND p.client_id=$3 AND p.handle_digest=$4
 AND (p.org_id,p.user_id)=(f.org_id,f.user_id) AND p.ticket>f.interactive_floor AND p.finished_at IS NULL
 AND p.expires_at>clock_timestamp() RETURNING p.lineage_id`, p.OrgID, *p.UserID, p.ClientID, d[:]).Scan(&origin.Lineage)
			if err != nil {
				return err
			}
			origin.Pending = ""
		}
		ticket, err := CompleteHuman(ctx, tx, p.OrgID, *p.UserID, p.ClientID, origin, time.Until(p.ExpiresAt))
		if err != nil {
			return err
		}
		id := uuid.New()
		_, err = tx.Exec(ctx, `INSERT INTO sessions.human_authorizations(org_id,user_id,client_id,id,kind,lineage_id,ticket,expires_at)
 VALUES($1,$2,$3,$4,'interactive',$5,$6,$7)`, p.OrgID, *p.UserID, p.ClientID, id, origin.Lineage, ticket, p.ExpiresAt)
		if err != nil {
			return err
		}
		if err = bindHumanFamily(ctx, tx, p.OrgID, *p.UserID, p.ClientID, p.FamilyID, id); err != nil {
			return err
		}
		p.Pending = ""
		return r.Create(WithQueryTransaction(ctx, r.pool, tx), p)
	})
}
