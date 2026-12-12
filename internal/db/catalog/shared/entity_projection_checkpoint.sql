-- Restart from the retained event source. Old cache rows can omit committed
-- events. The renamed table also fences the pre-221 worker's SQL.
LOCK TABLE identity.entity_events IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE identity.entity_events_projection RENAME TO entity_events_projection_v2;
TRUNCATE identity.entity_events_projection_v2;
DROP INDEX identity.idx_entity_events_projection_watermark;

ALTER TABLE identity.entity_events_projection_v2
    ADD COLUMN checkpoint_version smallint NOT NULL DEFAULT 1 CHECK (checkpoint_version = 1),
    ADD COLUMN source_revision bigint NOT NULL DEFAULT 1,
    ADD COLUMN completed_revision bigint NOT NULL DEFAULT 0,
    ADD COLUMN due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD CONSTRAINT projection_revision_order
        CHECK (source_revision > 0 AND completed_revision BETWEEN 0 AND source_revision),
    ADD FOREIGN KEY (org_id) REFERENCES identity.organizations(id) ON DELETE CASCADE;

CREATE INDEX entity_projection_pending ON identity.entity_events_projection_v2
    (due_at, org_id, entity_type, entity_id) WHERE completed_revision < source_revision;

INSERT INTO identity.entity_events_projection_v2 (org_id, entity_type, entity_id)
SELECT DISTINCT org_id, entity_type, entity_id FROM identity.entity_events;

CREATE FUNCTION identity.mark_entity_projection_pending() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    INSERT INTO identity.entity_events_projection_v2 AS checkpoint (org_id, entity_type, entity_id)
    VALUES (NEW.org_id, NEW.entity_type, NEW.entity_id)
    ON CONFLICT (org_id, entity_type, entity_id) DO UPDATE
    SET source_revision = checkpoint.source_revision + 1,
        due_at = CASE WHEN checkpoint.completed_revision = checkpoint.source_revision
                      THEN clock_timestamp() ELSE checkpoint.due_at END;
    RETURN NULL;
END
$fn$;

CREATE TRIGGER entity_projection_pending
AFTER INSERT ON identity.entity_events FOR EACH ROW
EXECUTE FUNCTION identity.mark_entity_projection_pending();
