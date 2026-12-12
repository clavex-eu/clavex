-- Operators control V2 retention. Normal service roles need neither write
-- privileges on holds and purge permits nor execute permission on these APIs.
CREATE SCHEMA audit_integrity_control;
REVOKE ALL ON SCHEMA audit_integrity_control FROM PUBLIC;

CREATE TABLE audit_integrity_control.retention_fences (
    org_id uuid PRIMARY KEY REFERENCES audit.integrity_chains(org_id),
    fence uuid NOT NULL DEFAULT gen_random_uuid(),
    full_evidence_days integer NOT NULL DEFAULT 0 CHECK (full_evidence_days BETWEEN 0 AND 3650)
);
INSERT INTO audit_integrity_control.retention_fences (org_id) SELECT org_id FROM audit.integrity_chains;

CREATE FUNCTION audit_integrity_control.initialize_fence() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
    INSERT INTO audit_integrity_control.retention_fences (org_id) VALUES (NEW.org_id);
    RETURN NULL;
END
$fn$;
REVOKE ALL ON FUNCTION audit_integrity_control.initialize_fence() FROM PUBLIC;
CREATE TRIGGER initialize_integrity_fence AFTER INSERT ON audit.integrity_chains
FOR EACH ROW EXECUTE FUNCTION audit_integrity_control.initialize_fence();

CREATE TABLE audit_integrity_control.purged_members (
    event_id bigint PRIMARY KEY REFERENCES audit.integrity_members(event_id),
    permit xid8 NOT NULL,
    purged_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE audit_integrity_control.holds (
    org_id uuid NOT NULL REFERENCES audit.integrity_chains(org_id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    reference text NOT NULL CHECK (length(reference) BETWEEN 1 AND 160),
    placed_by name NOT NULL,
    placed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    released_by name,
    released_at timestamptz,
    PRIMARY KEY (org_id, id),
    CHECK ((released_by IS NULL) = (released_at IS NULL))
);
CREATE INDEX integrity_holds_open ON audit_integrity_control.holds (org_id) WHERE released_at IS NULL;

CREATE FUNCTION audit.integrity_hold_place(tenant uuid, case_reference text) RETURNS uuid
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
DECLARE
    hold uuid;
BEGIN
    PERFORM 1 FROM audit.integrity_chains WHERE org_id=tenant FOR NO KEY UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'audit integrity profile is absent'; END IF;
    UPDATE audit_integrity_control.retention_fences SET fence=gen_random_uuid() WHERE org_id=tenant;
    INSERT INTO audit_integrity_control.holds (org_id, reference, placed_by)
        VALUES (tenant, case_reference, current_user) RETURNING id INTO hold;
    RETURN hold;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_hold_place(uuid, text) FROM PUBLIC;

CREATE FUNCTION audit.integrity_hold_release(tenant uuid, hold uuid) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    PERFORM 1 FROM audit.integrity_chains WHERE org_id=tenant FOR NO KEY UPDATE;
    UPDATE audit_integrity_control.retention_fences SET fence=gen_random_uuid() WHERE org_id=tenant;
    UPDATE audit_integrity_control.holds SET released_at=clock_timestamp(), released_by=current_user
        WHERE org_id=tenant AND id=hold AND released_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'applicable audit integrity hold is absent'; END IF;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_hold_release(uuid, uuid) FROM PUBLIC;

-- An explicitly selected, bounded full-evidence horizon extends body
-- retention. Commitments and checkpoints survive after that horizon.
CREATE FUNCTION audit.integrity_set_evidence_days(tenant uuid, days integer) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    PERFORM 1 FROM audit.integrity_chains WHERE org_id=tenant FOR NO KEY UPDATE;
    UPDATE audit_integrity_control.retention_fences
        SET full_evidence_days=days, fence=gen_random_uuid() WHERE org_id=tenant;
    IF NOT FOUND THEN RAISE EXCEPTION 'audit integrity profile is absent'; END IF;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_set_evidence_days(uuid, integer) FROM PUBLIC;

CREATE FUNCTION audit.integrity_retention_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        PERFORM 1 FROM audit.integrity_chains WHERE org_id=OLD.org_id FOR NO KEY UPDATE;
        UPDATE audit_integrity_control.retention_fences SET fence=gen_random_uuid() WHERE org_id=OLD.org_id;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    IF TG_OP = 'INSERT' OR OLD.org_id IS DISTINCT FROM NEW.org_id THEN
        PERFORM 1 FROM audit.integrity_chains WHERE org_id=NEW.org_id FOR NO KEY UPDATE;
        UPDATE audit_integrity_control.retention_fences SET fence=gen_random_uuid() WHERE org_id=NEW.org_id;
    END IF;
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_retention_change() FROM PUBLIC;

CREATE TRIGGER integrity_retention_change BEFORE INSERT OR UPDATE OR DELETE ON identity.audit_retention
FOR EACH ROW EXECUTE FUNCTION audit.integrity_retention_change();

CREATE OR REPLACE FUNCTION audit.integrity_guard_event() RETURNS trigger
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
        IF NEW.org_id IS DISTINCT FROM OLD.org_id AND
           EXISTS (SELECT 1 FROM audit.integrity_chains WHERE org_id = NEW.org_id) THEN
            RAISE EXCEPTION 'audit integrity tenant cannot change';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF NOT EXISTS (SELECT 1 FROM audit_integrity_control.purged_members p
                       WHERE p.event_id=member.event_id AND p.permit=pg_current_xact_id_if_assigned())
           OR audit.integrity_event_digest(OLD, member.org_id) IS DISTINCT FROM member.digest THEN
            RAISE EXCEPTION 'audit integrity event requires guarded purge';
        END IF;
        RETURN OLD;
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

-- Recompute the signed membership commitment from retained ordered digests.
-- Verification of the RSA signatures and trusted key history is an operator
-- prerequisite for the independently pinned head supplied to purge.
CREATE FUNCTION audit_integrity_control.membership_matches(tenant uuid, checkpoint bigint, envelope bytea)
RETURNS boolean
LANGUAGE plpgsql STABLE SET search_path = pg_catalog AS $fn$
DECLARE
    metadata jsonb := convert_from(envelope,'UTF8')::jsonb;
    nodes bytea[];
    parent_nodes bytea[];
    n integer;
    cutover integer;
    first_position integer;
    last_position integer;
    i integer;
BEGIN
    SELECT array_agg(sha256(convert_to('clavex-audit-member-v2','UTF8') || int8send(event_id)
                         || CASE WHEN captured_at_cutover THEN '\x01'::bytea ELSE '\x00'::bytea END || digest)
                     ORDER BY position),
           count(*) FILTER (WHERE captured_at_cutover), min(position), max(position)
    INTO nodes, cutover, first_position, last_position
    FROM audit.integrity_members WHERE org_id=tenant AND checkpoint_sequence=checkpoint;
    n := cardinality(nodes);
    IF n IS NULL OR n NOT BETWEEN 1 AND 100 OR first_position <> 0 OR last_position <> n-1
       OR n IS DISTINCT FROM (metadata->>'member_count')::integer
       OR cutover IS DISTINCT FROM (metadata->>'cutover_member_count')::integer THEN
        RETURN false;
    END IF;
    WHILE n > 1 LOOP
        parent_nodes := ARRAY[]::bytea[];
        FOR i IN 1..n BY 2 LOOP
            parent_nodes := array_append(parent_nodes, sha256(nodes[i] || nodes[least(i+1,n)]));
        END LOOP;
        nodes := parent_nodes;
        n := cardinality(nodes);
    END LOOP;
    RETURN encode(nodes[1],'hex') IS NOT DISTINCT FROM metadata->>'member_root';
END
$fn$;
REVOKE ALL ON FUNCTION audit_integrity_control.membership_matches(uuid, bigint, bytea) FROM PUBLIC;

-- A caller supplies the last independently retained authorized head and
-- retention fence. A restored copy cannot establish eligibility by itself.
CREATE FUNCTION audit.integrity_purge(
    tenant uuid, expected_lineage uuid, expected_head bytea, expected_fence uuid, batch_limit integer
) RETURNS integer
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
DECLARE
    chain audit.integrity_chains%ROWTYPE;
    head bytea;
    current_fence uuid;
    evidence_days integer;
    days integer;
    ids bigint[];
    removed integer;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' OR
       batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'audit integrity purge requires read committed and a bounded batch';
    END IF;
    SELECT * INTO STRICT chain FROM audit.integrity_chains WHERE org_id=tenant FOR NO KEY UPDATE;
    SELECT checkpoint_hash INTO head FROM audit.integrity_checkpoints
        WHERE org_id=tenant ORDER BY sequence DESC LIMIT 1;
    SELECT fence, full_evidence_days INTO STRICT current_fence, evidence_days FROM audit_integrity_control.retention_fences WHERE org_id=tenant;
    IF chain.lineage IS DISTINCT FROM expected_lineage OR head IS NULL
       OR head IS DISTINCT FROM expected_head OR current_fence IS DISTINCT FROM expected_fence THEN
        RAISE EXCEPTION 'audit integrity recovery pin differs';
    END IF;
    IF EXISTS (SELECT 1 FROM audit_integrity_control.holds WHERE org_id=tenant AND released_at IS NULL) THEN
        RAISE EXCEPTION 'audit integrity legal hold blocks purge';
    END IF;
    IF EXISTS (
        SELECT 1 FROM (
            SELECT sequence, envelope, checkpoint_hash, signature, public_key,
                   row_number() OVER (ORDER BY sequence) AS expected_sequence,
                   lag(checkpoint_hash) OVER (ORDER BY sequence) AS predecessor
            FROM audit.integrity_checkpoints WHERE org_id=tenant
        ) links
        CROSS JOIN LATERAL (SELECT convert_from(links.envelope,'UTF8')::jsonb AS data) envelope
        WHERE sequence <> expected_sequence OR checkpoint_hash <> sha256(links.envelope)
          OR envelope.data->>'organization' IS DISTINCT FROM tenant::text
          OR envelope.data->>'lineage' IS DISTINCT FROM chain.lineage::text
          OR envelope.data->>'sequence' IS DISTINCT FROM sequence::text
          OR envelope.data->>'predecessor' IS DISTINCT FROM COALESCE(encode(predecessor,'hex'),'')
    ) THEN
        RAISE EXCEPTION 'audit integrity checkpoint chain differs';
    END IF;
    SELECT COALESCE((SELECT retention_days FROM identity.audit_retention WHERE org_id=tenant), 90) INTO days;
    WITH eligible AS (
        SELECT e.id, m.checkpoint_sequence, c.envelope FROM audit.integrity_members m
        JOIN audit.integrity_checkpoints c ON c.org_id=m.org_id AND c.sequence=m.checkpoint_sequence
        JOIN audit.audit_logs e ON e.id=m.event_id
        WHERE m.org_id=tenant
          AND NOT EXISTS (SELECT 1 FROM audit_integrity_control.purged_members p WHERE p.event_id=m.event_id)
          AND e.created_at < statement_timestamp() - make_interval(days => greatest(days,evidence_days))
          AND c.checkpoint_hash=sha256(c.envelope) AND octet_length(c.signature)>0 AND octet_length(c.public_key)>0
          AND m.digest=audit.integrity_event_digest(e,tenant)
        ORDER BY e.created_at, e.id LIMIT batch_limit FOR UPDATE OF e SKIP LOCKED
    ), checked AS MATERIALIZED (
        SELECT DISTINCT checkpoint_sequence, envelope FROM eligible
    ), verified AS MATERIALIZED (
        SELECT checkpoint_sequence FROM checked
        WHERE audit_integrity_control.membership_matches(tenant,checkpoint_sequence,envelope)
    ), marked AS (
        INSERT INTO audit_integrity_control.purged_members (event_id,permit)
        SELECT e.id,pg_current_xact_id() FROM eligible e JOIN verified v USING (checkpoint_sequence)
        RETURNING event_id
    )
    SELECT array_agg(event_id) INTO ids FROM marked;
    IF ids IS NULL THEN RETURN 0; END IF;
    DELETE FROM audit.audit_logs WHERE id=ANY(ids);
    GET DIAGNOSTICS removed = ROW_COUNT;
    IF removed <> cardinality(ids) THEN RAISE EXCEPTION 'audit integrity purge lost protected members'; END IF;
    UPDATE audit_integrity_control.retention_fences SET fence=gen_random_uuid() WHERE org_id=tenant;
    RETURN removed;
END
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_purge(uuid, uuid, bytea, uuid, integer) FROM PUBLIC;

-- Tenant-scoped operator view. Evidence bytes are shared storage across tenants.
CREATE FUNCTION audit.integrity_maintenance_status(tenant uuid) RETURNS TABLE (
    pending bigint, oldest_pending_at timestamptz, expired_unsealed bigint,
    expired_evidence_unavailable bigint, active_hold boolean, evidence_bytes bigint
)
LANGUAGE sql STABLE SET search_path = pg_catalog AS $fn$
    SELECT count(*) FILTER (WHERE m.checkpoint_sequence IS NULL),
           min(e.created_at) FILTER (WHERE m.checkpoint_sequence IS NULL),
           count(*) FILTER (WHERE m.checkpoint_sequence IS NULL AND e.created_at < policy.cutoff),
           count(*) FILTER (
               WHERE m.checkpoint_sequence IS NOT NULL AND e.created_at < policy.cutoff
                 AND (c.sequence IS NULL OR c.checkpoint_hash <> sha256(c.envelope)
                   OR octet_length(c.signature)=0 OR octet_length(c.public_key)=0
                   OR m.digest<>audit.integrity_event_digest(e,tenant))
           ),
           EXISTS (SELECT 1 FROM audit_integrity_control.holds WHERE org_id=tenant AND released_at IS NULL),
           pg_total_relation_size('audit.integrity_members')
               + pg_total_relation_size('audit.integrity_checkpoints')
               + pg_total_relation_size('audit_integrity_control.purged_members')
    FROM audit.integrity_members m
    LEFT JOIN audit.audit_logs e ON e.id=m.event_id
    LEFT JOIN audit.integrity_checkpoints c ON c.org_id=m.org_id AND c.sequence=m.checkpoint_sequence
    CROSS JOIN LATERAL (
        SELECT statement_timestamp() - make_interval(days =>
            greatest(COALESCE((SELECT retention_days FROM identity.audit_retention WHERE org_id=tenant),90),
                     COALESCE((SELECT full_evidence_days FROM audit_integrity_control.retention_fences WHERE org_id=tenant),0))) AS cutoff
    ) policy
    WHERE m.org_id=tenant
$fn$;
REVOKE ALL ON FUNCTION audit.integrity_maintenance_status(uuid) FROM PUBLIC;
