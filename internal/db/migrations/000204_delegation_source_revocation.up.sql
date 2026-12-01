-- A2d.2h1: one database-wide source-authority serialization domain.
-- Coarse shared/exclusive locking is deliberate; no absent-row locking protocol.
-- This does not replace the per-installation lineage/epoch fence.
CREATE TABLE IF NOT EXISTS identity.delegation_source_authority (
 id boolean PRIMARY KEY DEFAULT true CHECK(id),
 revision bigint NOT NULL DEFAULT 0
);
INSERT INTO identity.delegation_source_authority(id) VALUES(true) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS identity.delegation_parent_revocations (
 jti text PRIMARY KEY CHECK(length(jti) BETWEEN 1 AND 256),
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 request_id uuid NOT NULL DEFAULT gen_random_uuid(),
 runtime_login name NOT NULL DEFAULT session_user
);
REVOKE ALL ON identity.delegation_source_authority,identity.delegation_parent_revocations FROM PUBLIC,clavex,clavex_delegation_runtime;

-- A source authorization survives transient authorization-code garbage collection.
CREATE TABLE IF NOT EXISTS identity.delegation_source_tokens (
 jti text PRIMARY KEY,
 source_authorization uuid NOT NULL,
 org_id uuid NOT NULL,
 client_id text NOT NULL,
 subject uuid NOT NULL,
 family_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS delegation_source_tokens_family ON identity.delegation_source_tokens(family_id);
CREATE TABLE IF NOT EXISTS identity.delegation_family_revocations (
 family_id uuid PRIMARY KEY,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 runtime_login name NOT NULL DEFAULT session_user
);
REVOKE ALL ON identity.delegation_source_tokens,identity.delegation_family_revocations FROM PUBLIC,clavex,clavex_delegation_runtime;
ALTER TABLE sessions.refresh_tokens ADD COLUMN IF NOT EXISTS delegation_rotation_consumed boolean NOT NULL DEFAULT false;

-- Statement-level acquisition precedes row locks, including old SQL writers.
-- This coarse exclusive lock is on source mutations only; delegation shares it.
CREATE FUNCTION identity.delegation_source_mutation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 PERFORM id FROM identity.delegation_source_authority WHERE id=true FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'source authority unavailable'; END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER delegation_source_mutation BEFORE INSERT OR UPDATE OR DELETE ON sessions.authorization_codes
 FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_source_mutation();
ALTER TABLE sessions.authorization_codes ENABLE ALWAYS TRIGGER delegation_source_mutation;
CREATE TRIGGER delegation_source_mutation BEFORE INSERT OR UPDATE OR DELETE ON sessions.refresh_tokens
 FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_source_mutation();
ALTER TABLE sessions.refresh_tokens ENABLE ALWAYS TRIGGER delegation_source_mutation;

-- Acquire before identity row locks too: user/client/org DELETE may cascade
-- into sessions. Without these statement triggers that cascade would invert
-- source-authority -> identity-row ordering against a guarded delegation.
CREATE TRIGGER delegation_source_mutation BEFORE INSERT OR UPDATE OR DELETE ON identity.users
 FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_source_mutation();
ALTER TABLE identity.users ENABLE ALWAYS TRIGGER delegation_source_mutation;
CREATE TRIGGER delegation_source_mutation BEFORE INSERT OR UPDATE OR DELETE ON identity.oidc_clients
 FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_source_mutation();
ALTER TABLE identity.oidc_clients ENABLE ALWAYS TRIGGER delegation_source_mutation;
CREATE TRIGGER delegation_source_mutation BEFORE INSERT OR UPDATE OR DELETE ON identity.organizations
 FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_source_mutation();
ALTER TABLE identity.organizations ENABLE ALWAYS TRIGGER delegation_source_mutation;

CREATE FUNCTION identity.delegation_register_code() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF NEW.used_at IS NOT NULL AND NEW.access_token_jti IS NOT NULL AND NEW.access_token_jti<>'' AND
    NEW.refresh_family_id IS NOT NULL THEN
  INSERT INTO identity.delegation_source_tokens(jti,source_authorization,org_id,client_id,subject,family_id)
   VALUES(NEW.access_token_jti,NEW.id,NEW.org_id,NEW.client_id,NEW.user_id,NEW.refresh_family_id)
   ON CONFLICT DO NOTHING;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER delegation_register_code AFTER UPDATE ON sessions.authorization_codes
 FOR EACH ROW EXECUTE FUNCTION identity.delegation_register_code();
ALTER TABLE sessions.authorization_codes ENABLE ALWAYS TRIGGER delegation_register_code;

CREATE FUNCTION identity.delegation_refresh_revocation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 -- Normal refresh rotation explicitly marks consumption in the same UPDATE.
 -- An explicit session/refresh revocation ends that family's delegation authority,
 -- without changing the ordinary access-token/refresh validation contract.
 IF NEW.revoked_at IS NOT NULL AND NOT NEW.delegation_rotation_consumed AND
    (OLD.revoked_at IS NULL OR OLD.delegation_rotation_consumed) THEN
  INSERT INTO identity.delegation_family_revocations(family_id) VALUES(NEW.family_id) ON CONFLICT DO NOTHING;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER delegation_refresh_revocation AFTER UPDATE ON sessions.refresh_tokens
 FOR EACH ROW EXECUTE FUNCTION identity.delegation_refresh_revocation();
ALTER TABLE sessions.refresh_tokens ENABLE ALWAYS TRIGGER delegation_refresh_revocation;

CREATE FUNCTION identity.delegation_register_refresh(j text,h text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 PERFORM id FROM identity.delegation_source_authority WHERE id=true FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'source authority unavailable'; END IF;
 INSERT INTO identity.delegation_source_tokens(jti,source_authorization,org_id,client_id,subject,family_id)
 SELECT j,src.source_authorization,rt.org_id,rt.client_id,rt.user_id,rt.family_id
 FROM sessions.refresh_tokens rt JOIN LATERAL
  (SELECT source_authorization FROM identity.delegation_source_tokens st WHERE st.family_id=rt.family_id AND st.org_id=rt.org_id AND st.client_id=rt.client_id AND st.subject=rt.user_id LIMIT 1) src ON true
 WHERE rt.token_hash=h AND rt.user_id IS NOT NULL AND rt.revoked_at IS NULL;
END $$;
CREATE FUNCTION identity.delegation_revoke_family(f uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 PERFORM id FROM identity.delegation_source_authority WHERE id=true FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'source authority unavailable'; END IF;
 INSERT INTO identity.delegation_family_revocations(family_id) VALUES(f) ON CONFLICT DO NOTHING;
END $$;
CREATE FUNCTION identity.delegation_source_guard() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF NOT pg_has_role(session_user,'clavex_delegation_runtime','USAGE') THEN
  RAISE EXCEPTION 'source authority requires runtime role' USING ERRCODE='42501';
 END IF;
 IF EXISTS (SELECT FROM (VALUES
  ('identity.delegation_source_authority'),('identity.delegation_parent_revocations'),
  ('identity.delegation_source_tokens'),('identity.delegation_family_revocations')) AS objects(t)
  WHERE has_table_privilege(session_user,t,'INSERT') OR has_table_privilege(session_user,t,'UPDATE') OR
        has_table_privilege(session_user,t,'DELETE') OR has_table_privilege(session_user,t,'TRUNCATE') OR
        has_table_privilege(session_user,t,'TRIGGER')) THEN
  RAISE EXCEPTION 'unsafe source authority privileges' USING ERRCODE='42501';
 END IF;
 PERFORM id FROM identity.delegation_source_authority WHERE id=true FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'source authority unavailable'; END IF;
END $$;

-- Only additive denial is exposed. This API cannot remove a revocation or
-- grant authority, choose another tenant, or change a fence/lineage.
CREATE FUNCTION identity.delegation_revoke_parent(j text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF (NOT pg_has_role(session_user,'clavex_delegation_runtime','USAGE') AND NOT pg_has_role(session_user,'clavex','USAGE')) OR j IS NULL OR length(j) NOT BETWEEN 1 AND 256 THEN
  RAISE EXCEPTION 'invalid revocation authority' USING ERRCODE='42501';
 END IF;
 PERFORM id FROM identity.delegation_source_authority WHERE id=true FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'source authority unavailable'; END IF;
 INSERT INTO identity.delegation_parent_revocations(jti) VALUES(j) ON CONFLICT DO NOTHING;
 UPDATE identity.delegation_source_authority SET revision=revision+1 WHERE id=true;
END $$;

CREATE FUNCTION identity.delegation_parent_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
DECLARE parent_jti text;
BEGIN
 -- Governed maintenance import is outside the runtime writer boundary, exactly
 -- as for the h sink. The owner can disable this trigger in any case. Runtime
 -- begin rejects owner/inherited-owner credentials; no runtime bypass is added.
 -- This permits data-only restore before source tables are copied. It does NOT
 -- attest stop-world, activate the fence, or approve restored authority.
 IF session_user=current_user THEN RETURN NEW; END IF;

 -- The existing ALWAYS sink trigger independently requires an exact registered
 -- installation operation. This additional guard is mandatory for old writers.
 IF session_user<>current_user THEN
  PERFORM identity.delegation_source_guard();
 END IF;
 PERFORM id FROM identity.delegation_source_authority WHERE id=true FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'source authority unavailable'; END IF;
 parent_jti := NEW.snapshot->'parent'->>'jti';
 IF parent_jti IS NULL OR length(parent_jti) NOT BETWEEN 1 AND 256 OR EXISTS
  (SELECT FROM identity.delegation_parent_revocations WHERE jti=parent_jti) OR NOT EXISTS
  (SELECT FROM identity.delegation_source_tokens st
   WHERE st.jti=parent_jti AND st.source_authorization=(NEW.snapshot->'grant'->>'source_authorization')::uuid
    AND st.org_id=(NEW.snapshot->'binding'->>'source_org')::uuid
    AND st.subject=(NEW.snapshot->'parent'->>'subject')::uuid
    AND st.client_id=NEW.snapshot->'binding'->'spec'->>'source_client'
    AND NOT EXISTS(SELECT FROM identity.delegation_family_revocations f WHERE f.family_id=st.family_id)) THEN
  RAISE EXCEPTION 'parent authority revoked or unavailable' USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER delegation_parent_guard BEFORE INSERT OR UPDATE ON identity.delegation_proofs
 FOR EACH ROW EXECUTE FUNCTION identity.delegation_parent_guard();
ALTER TABLE identity.delegation_proofs ENABLE ALWAYS TRIGGER delegation_parent_guard;
CREATE CONSTRAINT TRIGGER delegation_parent_commit_guard AFTER INSERT OR UPDATE ON identity.delegation_proofs
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_parent_guard();
ALTER TABLE identity.delegation_proofs ENABLE ALWAYS TRIGGER delegation_parent_commit_guard;
REVOKE ALL ON FUNCTION identity.delegation_source_guard(),identity.delegation_revoke_parent(text),identity.delegation_parent_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.delegation_source_guard() TO clavex_delegation_runtime;
GRANT EXECUTE ON FUNCTION identity.delegation_revoke_parent(text) TO clavex_delegation_runtime,clavex;

CREATE FUNCTION identity.delegation_parent_revoked(j text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
 SELECT j IS NULL OR EXISTS(SELECT FROM identity.delegation_parent_revocations WHERE jti=j)
 OR NOT EXISTS(SELECT FROM identity.delegation_source_tokens st WHERE st.jti=j AND NOT EXISTS(SELECT FROM identity.delegation_family_revocations f WHERE f.family_id=st.family_id))
$$;
REVOKE ALL ON FUNCTION identity.delegation_parent_revoked(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.delegation_parent_revoked(text) TO clavex_delegation_runtime;

REVOKE ALL ON FUNCTION identity.delegation_source_mutation(),identity.delegation_register_code(),identity.delegation_refresh_revocation(),identity.delegation_register_refresh(text,text),identity.delegation_revoke_family(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.delegation_register_refresh(text,text),identity.delegation_revoke_family(uuid) TO clavex_delegation_runtime,clavex;

-- Bulk/session revocation must cover durable source families even if transient
-- refresh rows were rotated, expired or collected. A missing row is not a lock.
CREATE FUNCTION identity.delegation_revoke_sources(o uuid,u uuid,c text,x uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
DECLARE keep_family uuid;
BEGIN
 PERFORM id FROM identity.delegation_source_authority WHERE id=true FOR UPDATE;
 IF NOT FOUND OR o IS NULL OR u IS NULL THEN RAISE EXCEPTION 'source authority unavailable'; END IF;
 IF x IS NOT NULL THEN
  SELECT family_id INTO STRICT keep_family FROM sessions.refresh_tokens WHERE id=x AND org_id=o AND user_id=u;
 END IF;
 INSERT INTO identity.delegation_family_revocations(family_id)
 SELECT DISTINCT st.family_id FROM identity.delegation_source_tokens st
 WHERE st.org_id=o AND st.subject=u AND (c IS NULL OR st.client_id=c)
  AND (keep_family IS NULL OR st.family_id<>keep_family)
 ON CONFLICT DO NOTHING;
END $$;
REVOKE ALL ON FUNCTION identity.delegation_revoke_sources(uuid,uuid,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.delegation_revoke_sources(uuid,uuid,text,uuid) TO clavex_delegation_runtime,clavex;
