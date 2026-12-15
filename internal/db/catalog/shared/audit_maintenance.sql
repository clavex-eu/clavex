-- 231. Inert until a DBA installs a dedicated executor in this database.
-- Never create a cluster role, or elevate a migration login, at startup.
CREATE TABLE audit_integrity_control.operators (
    login regrole NOT NULL, org_id uuid NOT NULL, PRIMARY KEY(login, org_id)
);
-- Independent verification principal records the exact verified chain and
-- externally retained recovery receipt. Never grant the caller write access.
CREATE TABLE audit_integrity_control.verified_heads (
    org_id uuid PRIMARY KEY, lineage uuid NOT NULL, head bytea NOT NULL,
    fence uuid NOT NULL, evidence bytea NOT NULL CHECK(octet_length(evidence)=32),
    verified_by name NOT NULL DEFAULT session_user
);
CREATE TABLE audit_integrity_control.retention_runs (
    org_id uuid NOT NULL, performed_by name NOT NULL, performed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    removed integer NOT NULL, fence uuid, head bytea
);
REVOKE ALL ON audit_integrity_control.operators, audit_integrity_control.verified_heads,
 audit_integrity_control.retention_runs FROM PUBLIC;

-- Serialize changes even when no legacy retention override exists yet.
CREATE FUNCTION audit_integrity_control.policy_lock() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP <> 'INSERT' THEN
   PERFORM pg_advisory_xact_lock(231,hashtext(OLD.org_id::text));
 END IF;
 IF TG_OP <> 'DELETE' THEN
   PERFORM pg_advisory_xact_lock(231,hashtext(NEW.org_id::text));
   RETURN NEW;
 END IF;
 RETURN OLD;
END $$;
REVOKE ALL ON FUNCTION audit_integrity_control.policy_lock() FROM PUBLIC;
CREATE TRIGGER audit_policy_serial BEFORE INSERT OR UPDATE OR DELETE ON identity.audit_retention
FOR EACH ROW EXECUTE FUNCTION audit_integrity_control.policy_lock();

CREATE FUNCTION audit.maintain_retention(tenant uuid) RETURNS integer
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog SET timezone='UTC' AS $$
DECLARE
    receipt audit_integrity_control.verified_heads%ROWTYPE;
    removed_count integer;
    fingerprint bytea;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed'
      OR current_setting('role') <> 'none' OR current_user = session_user
      OR NOT EXISTS (SELECT FROM audit_integrity_control.operators
                     WHERE login=session_user::regrole AND org_id=tenant) THEN
        RAISE EXCEPTION 'unauthorized audit maintenance context' USING ERRCODE='42501';
    END IF;
    PERFORM pg_advisory_xact_lock(231,hashtext(tenant::text));
    PERFORM FROM audit.integrity_chains WHERE org_id=tenant FOR NO KEY UPDATE;
    IF FOUND THEN
        SELECT * INTO STRICT receipt FROM audit_integrity_control.verified_heads WHERE org_id=tenant;
        -- A held chain lock excludes normal checkpoint writers. Compare
        -- exact signed bytes, not just the envelope hash or signature length.
        SELECT sha256(string_agg(sha256(envelope)||sha256(signature)||sha256(public_key),
                    ''::bytea ORDER BY sequence)) INTO fingerprint
        FROM audit.integrity_checkpoints WHERE org_id=tenant;
        IF fingerprint IS DISTINCT FROM receipt.evidence OR receipt.verified_by=session_user
          OR EXISTS(SELECT FROM audit.integrity_checkpoints WHERE org_id=tenant
            AND (octet_length(signature)=0 OR octet_length(public_key)=0)) THEN
            RAISE EXCEPTION 'independent signed audit evidence required';
        END IF;
        removed_count := audit.integrity_purge(tenant,receipt.lineage,receipt.head,receipt.fence,500);
    ELSE
        WITH expired AS (
            SELECT e.id FROM audit.audit_logs e JOIN identity.organizations o ON o.id=e.org_id
            LEFT JOIN identity.audit_retention r ON r.org_id=e.org_id
            WHERE e.org_id=tenant AND audit.integrity_legacy_expiry_allowed(tenant)
             AND e.created_at < statement_timestamp()-make_interval(days=>coalesce(r.retention_days,90))
            ORDER BY e.created_at,e.id LIMIT 500 FOR UPDATE OF e SKIP LOCKED
        )
        DELETE FROM audit.audit_logs e USING expired WHERE e.org_id=tenant AND e.id=expired.id;
        GET DIAGNOSTICS removed_count=ROW_COUNT;
    END IF;
    INSERT INTO audit_integrity_control.retention_runs(org_id,performed_by,removed,fence,head)
       VALUES(tenant,session_user,removed_count,receipt.fence,receipt.head);
    RETURN removed_count;
END $$;
REVOKE ALL ON FUNCTION audit.maintain_retention(uuid) FROM PUBLIC;

-- Run once as the cluster provisioning authority with a freshly created
-- database-specific role. No CREATEROLE requirement for the normal migrator.
CREATE FUNCTION audit.install_retention_executor(executor regrole) RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    r name;
BEGIN
    SELECT rolname INTO STRICT r FROM pg_roles WHERE oid=executor AND NOT
      (rolsuper OR rolcanlogin OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication);
    IF EXISTS (SELECT FROM pg_auth_members WHERE roleid=executor OR member=executor)
       OR EXISTS (SELECT FROM pg_proc WHERE oid='audit.maintain_retention(uuid)'::regprocedure AND prosecdef)
       OR has_schema_privilege(executor,'audit','CREATE') THEN
        RAISE EXCEPTION 'a fresh isolated maintenance owner is required';
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA audit,identity,audit_integrity_control TO %I',r);
    EXECUTE format('GRANT SELECT ON audit.integrity_chains,audit.integrity_members,audit.integrity_checkpoints,
        audit_integrity_control.retention_fences,audit_integrity_control.holds,audit_integrity_control.purged_members,
        audit_integrity_control.operators,audit_integrity_control.verified_heads TO %I',r);
    EXECUTE format('GRANT SELECT(id) ON identity.organizations TO %I',r);
    EXECUTE format('GRANT SELECT(org_id,retention_days) ON identity.audit_retention TO %I',r);
    -- PostgreSQL row locking requires UPDATE on at least one column.
    EXECUTE format('GRANT SELECT,DELETE,UPDATE(id) ON audit.audit_logs TO %I',r);
    EXECUTE format('GRANT UPDATE(enabled_at) ON audit.integrity_chains TO %I',r);
    EXECUTE format('GRANT UPDATE(fence) ON audit_integrity_control.retention_fences TO %I',r);
    EXECUTE format('GRANT INSERT ON audit_integrity_control.purged_members,audit_integrity_control.retention_runs TO %I',r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION audit.integrity_purge(uuid,uuid,bytea,uuid,integer),
        audit_integrity_control.membership_matches(uuid,bigint,bytea),audit.integrity_legacy_expiry_allowed(uuid),
        audit.integrity_event_digest(audit.audit_logs,uuid) TO %I',r);
    ALTER FUNCTION audit.maintain_retention(uuid) SECURITY DEFINER;
    EXECUTE format('ALTER FUNCTION audit.maintain_retention(uuid) OWNER TO %I',r);
END $$;
REVOKE ALL ON FUNCTION audit.install_retention_executor(regrole) FROM PUBLIC;
