package repository

// EntityEventsRepository provides write and read access to the entity_events
// table — Clavex's lightweight event store.
//
// # Design
//
// The key correctness property is that entity_events rows are written INSIDE
// the same database transaction as the mutation they record. If the mutation
// rolls back, the event disappears with it. If the mutation commits, the event
// is guaranteed to exist. This closes the audit gap in the existing audit_logs
// approach, where the mutation and the log write are two separate round-trips.
//
// # Usage pattern (in a repository method)
//
//	func (r *UserRepository) ChangePassword(ctx context.Context, userID uuid.UUID, newHash string) error {
//	    tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
//	    if err != nil { return err }
//	    defer tx.Rollback(ctx)
//
//	    if _, err = tx.Exec(ctx,
//	        "UPDATE users SET password_hash=$1 WHERE id=$2", newHash, userID); err != nil {
//	        return err
//	    }
//
//	    if err = EntityEvents.AppendTx(ctx, tx, AppendParams{
//	        OrgID:      orgID,
//	        EntityType: "user",
//	        EntityID:   userID.String(),
//	        EventType:  "user.password_changed",
//	        ActorID:    actorID,
//	        Payload:    map[string]any{"password_hash_updated": true},
//	    }); err != nil {
//	        return err
//	    }
//
//	    return tx.Commit(ctx)
//	}
//
// # Critical event types
//
// Not every mutation needs an entity_event — only those relevant to compliance
// and security forensics. Recommended minimum set:
//
//	user.password_changed
//	user.role_assigned / user.role_removed
//	user.suspended / user.restored / user.deleted
//	user.mfa_enabled / user.mfa_disabled
//	org.policy_changed
//	client.secret_rotated / client.scope_changed
//	pam.break_glass_used / pam.credential_rotated
//	admin.role_assigned / admin.role_removed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EntityEventsRepository provides append and query access to entity_events.
type EntityEventsRepository struct {
	pool *pgxpool.Pool
}

// NewEntityEventsRepository constructs a repository backed by pool.
func NewEntityEventsRepository(pool *pgxpool.Pool) *EntityEventsRepository {
	return &EntityEventsRepository{pool: pool}
}

// ── AppendParams ──────────────────────────────────────────────────────────────

// AppendParams carries the data for a single entity event.
type AppendParams struct {
	OrgID      uuid.UUID
	EntityType string // e.g. "user", "client", "org", "policy"
	EntityID   string // UUID or other stable identifier of the affected entity
	EventType  string // e.g. "user.password_changed"
	ActorID    *uuid.UUID
	ActorEmail *string
	// Payload is the "after" state delta — only the fields that changed.
	// For creates: full initial state. For deletes: {"deleted": true}.
	Payload  map[string]any
	Metadata map[string]any // optional: {request_id, session_id, ip, user_agent}
	// OccurredAt defaults to time.Now() if zero.
	OccurredAt time.Time
}

// ── Write API ─────────────────────────────────────────────────────────────────

// AppendTx writes a single entity event inside an existing transaction.
// This is the preferred method: it guarantees ACID — the event is written
// atomically with the mutation that triggered it.
func (r *EntityEventsRepository) AppendTx(ctx context.Context, tx pgx.Tx, p AppendParams) error {
	return appendEvent(ctx, tx, p)
}

// Append writes a single entity event outside a transaction.
// Use this only when no transaction is available (e.g. in background workers).
// Prefer AppendTx when the event accompanies a mutation.
func (r *EntityEventsRepository) Append(ctx context.Context, p AppendParams) error {
	conn, err := r.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	return appendEvent(ctx, conn, p)
}

// pgxExecutor matches the Exec method shared by pgx.Tx, *pgx.Conn, and *pgxpool.Conn.
type pgxExecutor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// appendEvent is the shared implementation used by both AppendTx and Append.
func appendEvent(ctx context.Context, q pgxExecutor, p AppendParams) error {
	if p.OccurredAt.IsZero() {
		p.OccurredAt = time.Now().UTC()
	}

	payloadJSON, err := json.Marshal(p.Payload)
	if err != nil {
		payloadJSON = []byte("{}")
	}
	metaJSON, err := json.Marshal(p.Metadata)
	if err != nil {
		metaJSON = []byte("{}")
	}

	_, err = q.Exec(ctx, `
		INSERT INTO entity_events
		    (org_id, entity_type, entity_id, event_type,
		     actor_id, actor_email, payload, metadata, occurred_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
	`,
		p.OrgID, p.EntityType, p.EntityID, p.EventType,
		p.ActorID, p.ActorEmail, payloadJSON, metaJSON, p.OccurredAt,
	)
	return err
}

// ── EntityEvent (read model) ──────────────────────────────────────────────────

// EntityEvent is a single row from entity_events, decoded.
type EntityEvent struct {
	ID         int64
	OrgID      uuid.UUID
	EntityType string
	EntityID   string
	EventType  string
	ActorID    *uuid.UUID
	ActorEmail *string
	Payload    map[string]any
	Metadata   map[string]any
	OccurredAt time.Time
}

// ── Read API ──────────────────────────────────────────────────────────────────

// ListEntityEvents returns all events for a specific entity in chronological
// order, optionally capped at the given point in time.
//
//   - upTo: if zero, all events are returned.
func (r *EntityEventsRepository) ListEntityEvents(
	ctx context.Context,
	orgID uuid.UUID,
	entityType, entityID string,
	upTo time.Time,
) ([]*EntityEvent, error) {
	var rows pgx.Rows
	var err error

	if upTo.IsZero() {
		rows, err = r.pool.Query(ctx, `
			SELECT id, org_id, entity_type, entity_id, event_type,
			       actor_id, actor_email, payload, metadata, occurred_at
			FROM entity_events
			WHERE org_id=$1 AND entity_type=$2 AND entity_id=$3
			ORDER BY id ASC
		`, orgID, entityType, entityID)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT id, org_id, entity_type, entity_id, event_type,
			       actor_id, actor_email, payload, metadata, occurred_at
			FROM entity_events
			WHERE org_id=$1 AND entity_type=$2 AND entity_id=$3
			  AND occurred_at <= $4
			ORDER BY id ASC
		`, orgID, entityType, entityID, upTo)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEntityEvents(rows)
}

// scanEntityEvents is the shared row scanner for all query results.
func scanEntityEvents(rows pgx.Rows) ([]*EntityEvent, error) {
	var events []*EntityEvent
	for rows.Next() {
		e := &EntityEvent{}
		var payloadRaw, metaRaw []byte
		if err := rows.Scan(
			&e.ID, &e.OrgID, &e.EntityType, &e.EntityID, &e.EventType,
			&e.ActorID, &e.ActorEmail, &payloadRaw, &metaRaw, &e.OccurredAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(payloadRaw, &e.Payload)
		_ = json.Unmarshal(metaRaw, &e.Metadata)
		events = append(events, e)
	}
	return events, rows.Err()
}

// ── Projection read/write ─────────────────────────────────────────────────────

// EntityProjection is an eventual read model for retained entity events.
// LastEventID describes the fold, while revisions track coverage for this key.
type EntityProjection struct {
	OrgID             uuid.UUID
	EntityType        string
	EntityID          string
	State             map[string]any
	LastEventID       int64
	ProjectedAt       time.Time
	CheckpointVersion int16
	SourceRevision    int64
	CompletedRevision int64
}

const (
	entityCheckpointVersion = 2
	projectionPageSize      = 256
)

type projectionClaim struct {
	orgID             uuid.UUID
	entityType        string
	entityID          string
	sourceRevision    int64
	processedRevision int64
	rebuildThrough    int64
	rebuildGeneration int64
	pageLimit         int64
	lastEventID       int64
	state             []byte
	fieldEventIDs     []byte
}

// ProjectNextEntity processes one bounded page under the same row ownership
// used by admission and rebuild. A failed fold leaves the page pending.
func (r *EntityEventsRepository) ProjectNextEntity(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '4s'; SET LOCAL idle_in_transaction_session_timeout = '11s'"); err != nil {
		return false, err
	}

	var claim projectionClaim
	err = tx.QueryRow(ctx, `
		SELECT org_id, entity_type, entity_id, source_revision, processed_revision,
		       rebuild_through, rebuild_generation, page_limit, last_event_id, state, field_event_ids
		FROM identity.entity_events_projection_v2
		WHERE completed_revision < source_revision AND due_at <= statement_timestamp()
		  AND checkpoint_version=$1
		ORDER BY due_at, org_id, entity_type, entity_id
		LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED
	`, entityCheckpointVersion).Scan(&claim.orgID, &claim.entityType, &claim.entityID,
		&claim.sourceRevision, &claim.processedRevision, &claim.rebuildThrough,
		&claim.rebuildGeneration, &claim.pageLimit, &claim.lastEventID, &claim.state, &claim.fieldEventIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	// Admission has to touch the same row before it can commit. A fresh
	// READ COMMITTED statement sees every journal entry covered by the claim.
	foldTx, err := tx.Begin(ctx)
	if err != nil {
		return false, err
	}
	_, foldErr := foldTx.Exec(ctx, "SET LOCAL statement_timeout = '1s'")
	if foldErr == nil {
		foldErr = foldProjectionPage(ctx, foldTx, claim)
	}
	if foldErr != nil {
		if err := foldTx.Rollback(ctx); err != nil {
			return false, errors.Join(foldErr, err)
		}
		var pgError *pgconn.PgError
		shrink := claim.pageLimit > 1 && errors.As(foldErr, &pgError) && pgError.Code == "57014"
		// A smaller page can run on a later claim without keeping writers
		// behind the failed transaction. A singleton failure stays pending.
		if _, err := tx.Exec(ctx, `
			UPDATE identity.entity_events_projection_v2
			SET page_limit = CASE WHEN $5 THEN greatest(page_limit / 2, 1) ELSE page_limit END,
			    due_at = CASE WHEN $5 THEN clock_timestamp()
			                  ELSE clock_timestamp() + interval '5 minutes' END
			WHERE org_id=$1 AND entity_type=$2 AND entity_id=$3 AND rebuild_generation=$4
		`, claim.orgID, claim.entityType, claim.entityID, claim.rebuildGeneration, shrink); err != nil {
			return false, errors.Join(foldErr, err)
		}
	} else if err := foldTx.Commit(ctx); err != nil {
		return false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, foldErr
}

// The journal ordinal is exact admission coverage. Event IDs still decide
// precedence per field, including when a lower ID is admitted later.
func foldProjectionPage(ctx context.Context, tx pgx.Tx, claim projectionClaim) error {
	through := claim.processedRevision + min(claim.sourceRevision-claim.processedRevision, claim.pageLimit)
	// Reduce the page to its winning values in SQL. The exact ordinal range
	// and scoped join guarantee coverage when its row count matches.
	var count, pageLastID int64
	var unsupportedVersion *int
	var invalidPayload bool
	var pageValues map[string]json.RawMessage
	var pageIDs map[string]int64
	err := tx.QueryRow(ctx, `
		WITH page AS (
			SELECT entry.revision, event.id, event.event_version, event.payload
			FROM identity.entity_projection_work entry
			JOIN identity.entity_events event ON event.id=entry.event_id
			  AND (event.org_id,event.entity_type,event.entity_id)=(entry.org_id,entry.entity_type,entry.entity_id)
			WHERE entry.org_id=$1 AND entry.entity_type=$2 AND entry.entity_id=$3
			  AND entry.revision > $4 AND entry.revision <= $5
		), latest AS (
			SELECT DISTINCT ON (field.key COLLATE "C") field.key, field.value, page.id
			FROM page CROSS JOIN LATERAL jsonb_each(
				CASE WHEN jsonb_typeof(page.payload)='object' THEN page.payload ELSE '{}' END
			) field
			ORDER BY field.key COLLATE "C", page.id DESC
		)
		SELECT count(*), coalesce(max(id), 0), max(event_version) FILTER (WHERE event_version<>1),
		       coalesce(bool_or(jsonb_typeof(payload) NOT IN ('object','null')), false),
		       (SELECT jsonb_object_agg(key,value) FROM latest),
		       (SELECT jsonb_object_agg(key,id) FROM latest)
		FROM page
	`, claim.orgID, claim.entityType, claim.entityID, claim.processedRevision, through).
		Scan(&count, &pageLastID, &unsupportedVersion, &invalidPayload, &pageValues, &pageIDs)
	if err != nil {
		return err
	}
	if count != through-claim.processedRevision || count == 0 {
		return errors.New("entity projection journal page incomplete")
	}
	if unsupportedVersion != nil {
		return fmt.Errorf("unsupported entity event version %d", *unsupportedVersion)
	}
	if invalidPayload {
		return errors.New("entity projection event payload must be a JSON object or null")
	}

	// Raw JSON values avoid float64 coercion and preserve top-level nulls.
	var state map[string]json.RawMessage
	var fieldEventIDs map[string]int64
	if err := json.Unmarshal(claim.state, &state); err != nil || state == nil {
		return errors.New("invalid entity projection state")
	}
	if err := json.Unmarshal(claim.fieldEventIDs, &fieldEventIDs); err != nil || fieldEventIDs == nil {
		return errors.New("invalid entity projection field provenance")
	}
	if len(state) != len(fieldEventIDs) {
		return errors.New("incomplete entity projection field provenance")
	}
	for name := range state {
		if _, ok := fieldEventIDs[name]; !ok {
			return errors.New("incomplete entity projection field provenance")
		}
	}
	for name, value := range pageValues {
		eventID := pageIDs[name]
		if previous, ok := fieldEventIDs[name]; !ok || eventID > previous {
			fieldEventIDs[name] = eventID
			state[name] = value
		}
	}
	processed, lastID := through, max(claim.lastEventID, pageLastID)

	// During rebuild, the staged fold becomes readable only after it covers
	// the finite boundary captured by the rebuild request.
	published := processed
	if processed < claim.rebuildThrough {
		published = 0
	}
	tag, err := tx.Exec(ctx, `
		UPDATE identity.entity_events_projection_v2
		SET state=$1, field_event_ids=$2, last_event_id=$3, processed_revision=$4,
		    completed_revision=$5, projected_at=clock_timestamp(), due_at=clock_timestamp(),
		    page_limit=CASE WHEN $4=source_revision THEN $13 ELSE page_limit END
		WHERE org_id=$6 AND entity_type=$7 AND entity_id=$8 AND checkpoint_version=$9
		  AND source_revision=$10 AND rebuild_generation=$11 AND processed_revision=$12
		  AND completed_revision <= $5 AND last_event_id <= $3
	`, state, fieldEventIDs, lastID, processed, published, claim.orgID, claim.entityType, claim.entityID,
		entityCheckpointVersion, claim.sourceRevision, claim.rebuildGeneration, claim.processedRevision, projectionPageSize)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("entity projection claim is stale")
	}
	return nil
}

// GetProjection returns the last completed revision along with the source
// revision. A nil result indicates no revision has completed for this entity.
func (r *EntityEventsRepository) GetProjection(
	ctx context.Context,
	orgID uuid.UUID,
	entityType, entityID string,
) (*EntityProjection, error) {
	p := &EntityProjection{OrgID: orgID, EntityType: entityType, EntityID: entityID}
	var raw []byte
	err := r.pool.QueryRow(ctx, `
		SELECT state, last_event_id, projected_at, checkpoint_version, source_revision, completed_revision
		FROM identity.entity_events_projection_v2
		WHERE org_id=$1 AND entity_type=$2 AND entity_id=$3
		  AND completed_revision > 0 AND checkpoint_version=$4
	`, orgID, entityType, entityID, entityCheckpointVersion).
		Scan(&raw, &p.LastEventID, &p.ProjectedAt, &p.CheckpointVersion, &p.SourceRevision, &p.CompletedRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&p.State); err != nil {
		return nil, err
	}
	return p, nil
}

// ── Time-travel snapshot ──────────────────────────────────────────────────────

// SnapshotFromEvents replays entity_events for the given entity up to atTime
// and returns the deterministic reconstructed state.
//
// Unlike AuditRepository.SnapshotEntity (which folds audit_logs metadata),
// this function uses entity_events as the source of truth. Every payload field
// is applied in event order using JSON merge-patch semantics (later fields
// overwrite earlier ones). The result is always consistent with the actual DB
// mutations because events are written inside the same transaction.
//
// Returns nil state (empty map) if no events exist before atTime — the entity
// did not exist at that point in time.
func (r *EntityEventsRepository) SnapshotFromEvents(
	ctx context.Context,
	orgID uuid.UUID,
	entityType, entityID string,
	atTime time.Time,
) (*EntitySnapshot, error) {
	events, err := r.ListEntityEvents(ctx, orgID, entityType, entityID, atTime)
	if err != nil {
		return nil, err
	}

	snap := &EntitySnapshot{
		OrgID:           orgID,
		EntityType:      entityType,
		EntityID:        entityID,
		ReconstructedAt: atTime,
		State:           make(map[string]any),
	}

	if len(events) == 0 {
		return snap, nil
	}

	// Fold all events in chronological order (JSON merge-patch semantics).
	for _, e := range events {
		// Track first/last timestamps.
		if snap.FirstSeenAt == nil {
			t := e.OccurredAt
			snap.FirstSeenAt = &t
		}
		t := e.OccurredAt
		snap.LastModifiedAt = &t

		// Apply payload delta.
		for k, v := range e.Payload {
			snap.State[k] = v
		}

		// Add to change log.
		entry := ChangeEntry{
			At:         e.OccurredAt,
			Action:     e.EventType,
			Status:     "success",
			ActorID:    e.ActorID,
			ActorEmail: e.ActorEmail,
			After:      e.Payload,
		}
		snap.ChangeLog = append(snap.ChangeLog, entry)
	}

	return snap, nil
}
