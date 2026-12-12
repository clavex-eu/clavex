package repository

import (
	"context"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// subjectSnapshot is the tenant-bound input to the existing wire serializers.
// It is read once at the release boundary. Only its digest is stored with work.
const subjectSnapshot = `
	CASE WHEN left($3, 5) = 'user.' THEN
		(SELECT jsonb_build_object(
		    'email', u.email, 'first_name', u.first_name, 'last_name', u.last_name,
		    'is_active', u.is_active, 'revision', u.scim_revision)
		 FROM identity.users u WHERE u.org_id=$1 AND u.id=$2)
	ELSE
		(SELECT jsonb_build_object('name', g.name, 'members', ARRAY(
		     SELECT u.id FROM identity.group_members gm
		     JOIN identity.users u ON u.id=gm.user_id
		     WHERE gm.group_id=g.id AND u.org_id=g.org_id
		     ORDER BY u.email, u.id
		 ))
		 FROM identity.groups g WHERE g.org_id=$1 AND g.id=$2)
	END
`

// enqueueSCIM binds the destination and current subject in the transaction
// that admits the mutation. Strict authority wins when intents coalesce.
func enqueueSCIM(ctx context.Context, tx pgx.Tx, orgID, subjectID uuid.UUID, event string, operatorHTTPPolicy bool) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO identity.scim_push_pending
		    (config_id, subject_id, event, use_operator_http_policy, recipient_revision, payload_binding)
		SELECT id, $2, $3, $4, delivery_revision,
		       sha256(convert_to(COALESCE((`+subjectSnapshot+`)::text,'null'),'UTF8'))
		FROM identity.scim_push_configs
		WHERE org_id = $1 AND is_active AND $3 = ANY(enabled_events)
		ORDER BY id
		ON CONFLICT (config_id, subject_id, event) DO UPDATE SET
		    revision = EXCLUDED.revision, attempts = 0, due_at = EXCLUDED.due_at,
		    recipient_revision = EXCLUDED.recipient_revision,
		    payload_binding = EXCLUDED.payload_binding,
		    use_operator_http_policy = scim_push_pending.use_operator_http_policy AND EXCLUDED.use_operator_http_policy
	`, orgID, subjectID, event, operatorHTTPPolicy)
	return err
}

type SCIMPending struct {
	ConfigID, OrgID, SubjectID, Revision uuid.UUID
	Event                                string
	QueuedAt                             time.Time
	Attempts                             int
}

// NextPending is called under the fleet sender lock. Selecting a slot doesn't
// authorise a send: the independent release statement must still match it.
func (r *ScimPushRepository) NextPending(ctx context.Context, tx pgx.Tx) (SCIMPending, error) {
	var p SCIMPending
	err := tx.QueryRow(ctx, `
		SELECT p.config_id, c.org_id, p.subject_id, p.revision, p.event, p.attempts, p.queued_at
		FROM identity.scim_push_pending p
		JOIN identity.scim_push_configs c ON c.id = p.config_id
		WHERE p.attempts < 6 AND p.due_at <= now()
		ORDER BY p.due_at LIMIT 1
	`).Scan(&p.ConfigID, &p.OrgID, &p.SubjectID, &p.Revision, &p.Event, &p.Attempts, &p.QueuedAt)
	return p, err
}

// SCIMRelease contains only the material an authorised sender needs. A
// destination that changed after admission is terminal until explicit retry.
type SCIMRelease struct {
	Config            models.ScimPushConfig
	Subject           []byte
	Operator          bool
	Unavailable       bool
	Changed           bool
	InvalidCredential bool
}

// ReleasePending is the last authorisation read. All fields are chosen from
// one READ COMMITTED statement snapshot. No config, key or subject is reloaded
// by the sender. Mutations committed after this point cannot recall this send.
func (r *ScimPushRepository) ReleasePending(ctx context.Context, tx pgx.Tx, p SCIMPending) (SCIMRelease, error) {
	var out SCIMRelease
	err := tx.QueryRow(ctx, `
		WITH subject AS (SELECT `+subjectSnapshot+` AS body)
		SELECT c.endpoint_url, c.bearer_token, s.body,
		       p.use_operator_http_policy AND COALESCE(
		         p.payload_binding = sha256(convert_to(COALESCE(s.body::text,'null'),'UTF8')), false)
		         AND NOT EXISTS (
		            SELECT 1 FROM identity.scim_push_pending strict
		            WHERE strict.config_id=p.config_id AND strict.subject_id=p.subject_id
		              AND NOT strict.use_operator_http_policy
		              AND strict.recipient_revision = c.delivery_revision
		              AND (strict.payload_binding IS NULL OR strict.payload_binding = p.payload_binding)
		         ),
		       NOT (c.is_active AND $3=ANY(c.enabled_events)),
		       c.delivery_revision IS DISTINCT FROM p.recipient_revision
		FROM identity.scim_push_pending p
		JOIN identity.scim_push_configs c
		     ON c.id=p.config_id AND c.org_id=$1
		CROSS JOIN subject s
		WHERE p.subject_id=$2 AND p.event=$3 AND p.config_id=$4 AND p.revision=$5
	`, p.OrgID, p.SubjectID, p.Event, p.ConfigID, p.Revision).Scan(
		&out.Config.EndpointURL, &out.Config.BearerToken, &out.Subject, &out.Operator,
		&out.Unavailable, &out.Changed,
	)
	if err != nil {
		return out, err
	}
	out.Config.ID, out.Config.OrgID = p.ConfigID, p.OrgID
	if !out.Unavailable && !out.Changed && r.enc != nil {
		out.Config.BearerToken, err = r.enc.Decrypt(out.Config.BearerToken)
		out.InvalidCredential = err != nil
	}
	return out, nil
}

// CompletePending uses the admission revision so finishing a send cannot
// discard a concurrent mutation, even when it uses the same slot.
func (r *ScimPushRepository) CompletePending(ctx context.Context, tx pgx.Tx, p SCIMPending, attempts int, delaySeconds int) error {
	if attempts == 0 {
		_, err := tx.Exec(ctx, `
			DELETE FROM identity.scim_push_pending
			WHERE config_id=$1 AND subject_id=$2 AND event=$3 AND revision=$4
		`, p.ConfigID, p.SubjectID, p.Event, p.Revision)
		return err
	}
	_, err := tx.Exec(ctx, `
		UPDATE identity.scim_push_pending SET attempts=$5, due_at=clock_timestamp()+make_interval(secs => $6::integer)
		WHERE config_id=$1 AND subject_id=$2 AND event=$3 AND revision=$4
	`, p.ConfigID, p.SubjectID, p.Event, p.Revision, attempts, delaySeconds)
	return err
}

// QueueRetry scopes the replay to the existing delivery's destination. An
// operator can revive an exhausted slot but cannot replace current work.
func (r *ScimPushRepository) QueueRetry(ctx context.Context, orgID, configID, subjectID uuid.UUID, event string) error {
	var eligible bool
	err := r.pool.QueryRow(ctx, `
		WITH destination AS (
		    SELECT id, delivery_revision FROM identity.scim_push_configs
		    WHERE id=$1 AND org_id=$2 AND is_active AND $4=ANY(enabled_events)
		), admitted AS (
		    INSERT INTO identity.scim_push_pending (config_id, subject_id, event, use_operator_http_policy, recipient_revision)
		    SELECT id,$3,$4,false,delivery_revision FROM destination
		    ON CONFLICT (config_id, subject_id, event) DO UPDATE SET
		        revision=EXCLUDED.revision, attempts=0, due_at=EXCLUDED.due_at,
		        recipient_revision=EXCLUDED.recipient_revision, payload_binding=NULL, use_operator_http_policy=false
		    WHERE scim_push_pending.attempts=6
		)
		SELECT EXISTS (SELECT 1 FROM destination)
	`, configID, orgID, subjectID, event).Scan(&eligible)
	if err == nil && !eligible {
		return pgx.ErrNoRows
	}
	return err
}
