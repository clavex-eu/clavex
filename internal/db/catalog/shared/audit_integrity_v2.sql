-- V2 is an explicit per-organization profile. Legacy checkpoints remain
-- independent. The captured organization survives the existing SET NULL FK.
CREATE TABLE audit.integrity_chains (
    org_id uuid PRIMARY KEY,
    lineage uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    enabled_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE audit.integrity_checkpoints (
    org_id uuid NOT NULL REFERENCES audit.integrity_chains(org_id),
    sequence bigint NOT NULL CHECK (sequence > 0),
    envelope bytea NOT NULL,
    checkpoint_hash bytea NOT NULL CHECK (octet_length(checkpoint_hash) = 32),
    signature bytea NOT NULL,
    public_key bytea NOT NULL,
    seal_transaction xid8 NOT NULL DEFAULT pg_current_xact_id(),
    PRIMARY KEY (org_id, sequence)
);

CREATE TABLE audit.integrity_members (
    event_id bigint PRIMARY KEY,
    org_id uuid NOT NULL REFERENCES audit.integrity_chains(org_id),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    captured_at_cutover boolean NOT NULL,
    checkpoint_sequence bigint,
    position integer,
    UNIQUE (org_id, checkpoint_sequence, position),
    FOREIGN KEY (org_id, checkpoint_sequence) REFERENCES audit.integrity_checkpoints(org_id, sequence),
    CHECK ((checkpoint_sequence IS NULL) = (position IS NULL)),
    CHECK (position >= 0)
);

CREATE FUNCTION audit.integrity_bind_checkpoint() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    NEW.seal_transaction := pg_current_xact_id();
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_bind_checkpoint() FROM PUBLIC;
CREATE TRIGGER integrity_checkpoint_transaction BEFORE INSERT ON audit.integrity_checkpoints
FOR EACH ROW EXECUTE FUNCTION audit.integrity_bind_checkpoint();

CREATE FUNCTION audit.integrity_bind_member() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
    IF OLD.checkpoint_sequence IS NOT NULL OR NEW.checkpoint_sequence IS NULL
       OR ROW(OLD.event_id,OLD.org_id,OLD.digest,OLD.captured_at_cutover)
          IS DISTINCT FROM ROW(NEW.event_id,NEW.org_id,NEW.digest,NEW.captured_at_cutover)
       OR NOT EXISTS (
           SELECT 1 FROM audit.integrity_checkpoints c WHERE c.org_id=NEW.org_id
               AND c.sequence=NEW.checkpoint_sequence AND c.seal_transaction=pg_current_xact_id()
       ) THEN
        RAISE EXCEPTION 'audit membership requires its live checkpoint transaction';
    END IF;
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_bind_member() FROM PUBLIC;
CREATE TRIGGER integrity_member_transaction BEFORE UPDATE ON audit.integrity_members
FOR EACH ROW EXECUTE FUNCTION audit.integrity_bind_member();

CREATE INDEX integrity_members_pending ON audit.integrity_members (org_id, event_id)
WHERE checkpoint_sequence IS NULL;

-- Keep existing retention roles working without new table privileges.
CREATE FUNCTION audit.integrity_legacy_expiry_allowed(tenant uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
    SELECT NOT EXISTS (SELECT 1 FROM audit.integrity_chains WHERE org_id = tenant)
$fn$;

CREATE FUNCTION audit.integrity_claim(tenant uuid) RETURNS uuid
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
    SELECT lineage FROM audit.integrity_chains WHERE org_id=tenant FOR NO KEY UPDATE SKIP LOCKED
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_claim(uuid) FROM PUBLIC;

CREATE FUNCTION audit.integrity_frame(value text) RETURNS bytea
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $fn$
    SELECT int4send(COALESCE(octet_length(convert_to(value, 'UTF8')), -1))
        || COALESCE(convert_to(value, 'UTF8'), ''::bytea)
$fn$;

CREATE FUNCTION audit.integrity_event_digest(event audit.audit_logs, tenant uuid) RETURNS bytea
LANGUAGE sql STABLE SET search_path = pg_catalog AS $fn$
    SELECT sha256(convert_to('clavex-audit-event-v2', 'UTF8')
        || uuid_send(tenant) || int8send(event.id)
        || int8send((extract(epoch FROM event.created_at) * 1000000)::bigint)
        || audit.integrity_frame(event.event_id) || audit.integrity_frame(event.action)
        || audit.integrity_frame(event.status) || audit.integrity_frame(event.resource_type)
        || audit.integrity_frame(event.resource_id))
$fn$;

CREATE FUNCTION audit.integrity_admit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
    INSERT INTO audit.integrity_members (event_id, org_id, digest, captured_at_cutover)
    SELECT NEW.id, c.org_id, audit.integrity_event_digest(NEW, c.org_id), false
    FROM audit.integrity_chains c WHERE c.org_id = NEW.org_id;
    RETURN NULL;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_admit() FROM PUBLIC;

CREATE TRIGGER integrity_admit AFTER INSERT ON audit.audit_logs
FOR EACH ROW EXECUTE FUNCTION audit.integrity_admit();

CREATE FUNCTION audit.integrity_activate(tenant uuid) RETURNS uuid
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
DECLARE
    activated uuid;
BEGIN
    -- Wait for source transactions already in progress, then seed and enable
    -- in the same transaction. Ordinary sealing never takes this table lock.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'audit integrity activation requires read committed';
    END IF;
    LOCK TABLE audit.audit_logs IN SHARE ROW EXCLUSIVE MODE;
    INSERT INTO audit.integrity_chains (org_id)
        SELECT id FROM identity.organizations WHERE id = tenant
        RETURNING lineage INTO STRICT activated;
    INSERT INTO audit.integrity_members (event_id, org_id, digest, captured_at_cutover)
        SELECT e.id, tenant, audit.integrity_event_digest(e, tenant), true
        FROM audit.audit_logs e WHERE e.org_id = tenant;
    RETURN activated;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_activate(uuid) FROM PUBLIC;

CREATE FUNCTION audit.integrity_guard_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE
    member audit.integrity_members%ROWTYPE;
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (SELECT 1 FROM audit.integrity_chains) THEN
            RAISE EXCEPTION 'audit integrity events require governed retention';
        END IF;
        RETURN NULL;
    END IF;
    SELECT * INTO member FROM audit.integrity_members WHERE event_id = OLD.id;
    IF NOT FOUND THEN
        IF EXISTS (SELECT 1 FROM audit.integrity_chains WHERE org_id = OLD.org_id) THEN
            RAISE EXCEPTION 'audit integrity admission missing';
        END IF;
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit integrity event requires guarded purge';
    END IF;
    IF NEW.org_id IS DISTINCT FROM OLD.org_id AND NOT (OLD.org_id = member.org_id AND NEW.org_id IS NULL
       AND NOT EXISTS (SELECT 1 FROM identity.organizations WHERE id=OLD.org_id)) THEN
        RAISE EXCEPTION 'audit integrity tenant cannot change';
    END IF;
    IF audit.integrity_event_digest(NEW, member.org_id) IS DISTINCT FROM member.digest THEN
        RAISE EXCEPTION 'audit integrity protected fields cannot change';
    END IF;
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_guard_event() FROM PUBLIC;

CREATE TRIGGER integrity_event_guard BEFORE DELETE OR UPDATE ON audit.audit_logs
FOR EACH ROW EXECUTE FUNCTION audit.integrity_guard_event();
CREATE TRIGGER integrity_truncate_guard BEFORE TRUNCATE ON audit.audit_logs
FOR EACH STATEMENT EXECUTE FUNCTION audit.integrity_guard_event();
