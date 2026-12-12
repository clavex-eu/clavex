-- The journal assigns a dense ordinal within each entity in the source
-- transaction. Historical rows enter a new checkpoint version as a single
-- retained baseline. Event IDs still define field precedence, never coverage.
LOCK TABLE identity.entity_events IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE identity.entity_events_projection_v2 IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE identity.entity_projection_work (
    event_id bigint PRIMARY KEY REFERENCES identity.entity_events(id) ON DELETE CASCADE,
    org_id uuid NOT NULL,
    entity_type text NOT NULL,
    entity_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    UNIQUE (org_id, entity_type, entity_id, revision)
);

INSERT INTO identity.entity_projection_work (event_id, org_id, entity_type, entity_id, revision)
SELECT id, org_id, entity_type, entity_id,
       row_number() OVER (PARTITION BY org_id, entity_type, entity_id ORDER BY id)
FROM identity.entity_events;

ALTER TABLE identity.entity_events_projection_v2
    DROP CONSTRAINT entity_events_projection_v2_checkpoint_version_check,
    ALTER COLUMN checkpoint_version SET DEFAULT 2,
    ADD COLUMN processed_revision bigint NOT NULL DEFAULT 0,
    ADD COLUMN rebuild_through bigint NOT NULL DEFAULT 0,
    ADD COLUMN rebuild_generation bigint NOT NULL DEFAULT 1,
    ADD COLUMN page_limit smallint NOT NULL DEFAULT 256 CHECK (page_limit BETWEEN 1 AND 256),
    ADD COLUMN field_event_ids jsonb NOT NULL DEFAULT '{}';

INSERT INTO identity.entity_events_projection_v2
    (org_id, entity_type, entity_id, checkpoint_version, source_revision, rebuild_through)
SELECT org_id, entity_type, entity_id, 2, max(revision), max(revision)
FROM identity.entity_projection_work GROUP BY org_id, entity_type, entity_id
ON CONFLICT (org_id, entity_type, entity_id) DO UPDATE
SET checkpoint_version = 2,
    source_revision = EXCLUDED.source_revision,
    completed_revision = 0,
    rebuild_through = EXCLUDED.rebuild_through,
    last_event_id = 0,
    state = '{}',
    due_at = clock_timestamp();

-- Only the retained source can populate a cache in the new format.
DELETE FROM identity.entity_events_projection_v2 WHERE checkpoint_version = 1;

ALTER TABLE identity.entity_events_projection_v2
    ADD CONSTRAINT projection_checkpoint_format CHECK (checkpoint_version = 2),
    ADD CONSTRAINT projection_journal_progress CHECK (
        processed_revision BETWEEN completed_revision AND source_revision
        AND rebuild_through BETWEEN 0 AND source_revision AND rebuild_generation > 0
        AND (completed_revision = processed_revision OR (completed_revision = 0 AND processed_revision < rebuild_through))
    );

-- Statement-level admission allocates an entire contiguous range per key
-- with one checkpoint update, including during bulk source ingestion.
CREATE FUNCTION identity.admit_entity_projection_work() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
    WITH batches AS (
        SELECT org_id, entity_type, entity_id, count(*) AS size
        FROM inserted_events GROUP BY org_id, entity_type, entity_id
    ), allocated AS (
        INSERT INTO identity.entity_events_projection_v2 AS checkpoint
            (org_id, entity_type, entity_id, source_revision)
        SELECT org_id, entity_type, entity_id, size
        FROM batches ORDER BY org_id, entity_type, entity_id
        ON CONFLICT (org_id, entity_type, entity_id) DO UPDATE
        SET source_revision = checkpoint.source_revision + EXCLUDED.source_revision,
            due_at = CASE WHEN checkpoint.processed_revision = checkpoint.source_revision
                          THEN clock_timestamp() ELSE checkpoint.due_at END
        RETURNING org_id, entity_type, entity_id, source_revision
    )
    INSERT INTO identity.entity_projection_work (event_id, org_id, entity_type, entity_id, revision)
    SELECT e.id, e.org_id, e.entity_type, e.entity_id, a.source_revision - b.size
        + row_number() OVER (PARTITION BY e.org_id, e.entity_type, e.entity_id ORDER BY e.id)
    FROM inserted_events e
    JOIN batches b USING (org_id, entity_type, entity_id)
    JOIN allocated a USING (org_id, entity_type, entity_id);
    RETURN NULL;
END
$fn$;
REVOKE ALL ON FUNCTION identity.admit_entity_projection_work() FROM PUBLIC;

DROP TRIGGER entity_projection_pending ON identity.entity_events;
CREATE TRIGGER entity_projection_pending
AFTER INSERT ON identity.entity_events REFERENCING NEW TABLE AS inserted_events
FOR EACH STATEMENT EXECUTE FUNCTION identity.admit_entity_projection_work();

-- Rebuilds replay the same immutable journal. They hide the cache until the
-- worker covers the finite source boundary captured by this request.
CREATE FUNCTION identity.request_entity_projection_rebuild(tenant uuid, kind text, subject text) RETURNS boolean
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    UPDATE identity.entity_events_projection_v2
    SET state = '{}', field_event_ids = '{}', last_event_id = 0,
        completed_revision = 0, processed_revision = 0,
        rebuild_through = source_revision, rebuild_generation = rebuild_generation + 1,
        page_limit = 256,
        due_at = clock_timestamp()
    WHERE org_id = tenant AND entity_type = kind AND entity_id = subject;
    RETURN FOUND;
END
$fn$;
