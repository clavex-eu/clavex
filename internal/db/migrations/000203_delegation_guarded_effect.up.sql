-- A2d.2h STANDARD. Activation is opt-in and CLOSED; migration is not activation.
-- Maintenance owner/superusers are outside the application-writer threat model.
-- Application logins must NOT own these objects, inherit their owner, or have
-- TRIGGER/TRUNCATE/DDL/role-administration privileges. begin rejects unsafe roles.
DO $$ BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='clavex_delegation_runtime') THEN
  CREATE ROLE clavex_delegation_runtime NOLOGIN;
 END IF;
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='clavex_delegation_operator') THEN
  CREATE ROLE clavex_delegation_operator NOLOGIN;
 END IF;
END $$;
CREATE TABLE identity.delegation_fences (
 installation_id uuid PRIMARY KEY,
 security_domain text NOT NULL CHECK(security_domain='cross-org-delegation'),
 lineage uuid NOT NULL,
 epoch text NOT NULL UNIQUE CHECK(length(epoch) BETWEEN 16 AND 128),
 state text NOT NULL CHECK(state IN ('ACTIVE','CLOSING','QUARANTINED','RECOVERING')),
 not_before timestamptz NOT NULL,
 redis_marker text NOT NULL,
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- Legacy bindings remain unapproved/inert until an explicit new version.
ALTER TABLE identity.delegation_bindings ADD COLUMN installation_id uuid REFERENCES identity.delegation_fences;
CREATE TABLE identity.delegation_operations (
 xid xid8 PRIMARY KEY,
 request_id uuid NOT NULL UNIQUE,
 installation_id uuid NOT NULL REFERENCES identity.delegation_fences,
 lineage uuid NOT NULL,
 epoch text NOT NULL,
 operation_kind text NOT NULL,
 authenticated_owner text,
 binding_digest text,
 deadline timestamptz NOT NULL,
 finalized boolean NOT NULL DEFAULT false,
 runtime_login name NOT NULL DEFAULT session_user,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE identity.delegation_fence_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 installation_id uuid,
 action text NOT NULL,
 actor text NOT NULL DEFAULT session_user,
 metadata jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON identity.delegation_fences,identity.delegation_operations,identity.delegation_fence_events FROM PUBLIC,clavex,clavex_delegation_runtime;
GRANT USAGE ON SCHEMA identity TO clavex_delegation_runtime,clavex_delegation_operator;
GRANT SELECT ON identity.delegation_fences TO clavex_delegation_runtime,clavex_delegation_operator;

CREATE FUNCTION identity.delegation_begin(i uuid,l uuid,e text,r uuid,k text,d timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
DECLARE f identity.delegation_fences; t regclass;
BEGIN
 IF NOT pg_has_role(session_user,'clavex_delegation_runtime','USAGE') OR pg_has_role(session_user,'clavex_delegation_operator','MEMBER') OR EXISTS
  (SELECT FROM pg_roles WHERE pg_has_role(session_user,oid,'MEMBER') AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)) THEN
  RAISE EXCEPTION 'unsafe delegation runtime role' USING ERRCODE='42501';
 END IF;
 FOREACH t IN ARRAY ARRAY['identity.delegation_fences'::regclass,'identity.delegation_operations'::regclass,
  'identity.delegation_bindings'::regclass,'identity.delegation_binding_versions'::regclass,
  'identity.delegation_consents'::regclass,'identity.delegation_grants'::regclass,
  'identity.delegation_intents'::regclass,'identity.delegation_proofs'::regclass,'identity.delegation_events'::regclass] LOOP
  IF pg_has_role(session_user,(SELECT relowner FROM pg_class WHERE oid=t),'MEMBER') OR
    has_table_privilege(session_user,t,'TRUNCATE') OR has_table_privilege(session_user,t,'TRIGGER') THEN
   RAISE EXCEPTION 'unsafe delegation object privileges' USING ERRCODE='42501';
  END IF;
 END LOOP;
 IF has_schema_privilege(session_user,'identity','CREATE') THEN
  RAISE EXCEPTION 'unsafe delegation schema privileges' USING ERRCODE='42501';
 END IF;
 SELECT * INTO STRICT f FROM identity.delegation_fences WHERE installation_id=i FOR SHARE;
 IF f.state<>'ACTIVE' OR f.lineage<>l OR f.epoch<>e OR f.security_domain<>'cross-org-delegation'
  OR d<=clock_timestamp() OR d>clock_timestamp()+interval '20 seconds' OR length(k) NOT BETWEEN 1 AND 256 THEN
  RAISE EXCEPTION 'delegation fence closed or stale' USING ERRCODE='42501';
 END IF;
 INSERT INTO identity.delegation_operations(xid,request_id,installation_id,lineage,epoch,operation_kind,deadline)
 VALUES(pg_current_xact_id(),r,i,l,e,k,d);
END $$;

ALTER TABLE identity.delegation_operations ADD COLUMN release_state text NOT NULL DEFAULT 'NOT_APPLICABLE' CHECK(release_state IN ('NOT_APPLICABLE','PENDING','ATTEMPT_COMPLETE','SUPPRESSED','UNKNOWN'));
CREATE FUNCTION identity.delegation_release(r uuid,s text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF s NOT IN ('ATTEMPT_COMPLETE','SUPPRESSED','UNKNOWN') THEN RAISE EXCEPTION 'invalid release observation'; END IF;
 UPDATE identity.delegation_operations SET release_state=s WHERE request_id=r AND release_state='PENDING' AND runtime_login=session_user;
END $$;
REVOKE ALL ON FUNCTION identity.delegation_release(uuid,text) FROM PUBLIC,clavex;
GRANT EXECUTE ON FUNCTION identity.delegation_release(uuid,text) TO clavex_delegation_runtime;

CREATE FUNCTION identity.delegation_finish(o text,b text,d timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF length(o) NOT BETWEEN 1 AND 512 OR length(b)<>64 THEN RAISE EXCEPTION 'invalid operation identity'; END IF;
 UPDATE identity.delegation_operations SET authenticated_owner=o,binding_digest=b,deadline=least(deadline,d),finalized=true,
 operation_kind=COALESCE((SELECT ev.action FROM identity.delegation_events ev WHERE ev.request_id=identity.delegation_operations.request_id::text ORDER BY ev.id DESC LIMIT 1),operation_kind),
 release_state=CASE WHEN EXISTS(SELECT FROM identity.delegation_events ev WHERE ev.request_id=identity.delegation_operations.request_id::text AND ev.action IN ('proof.issued','proof.redeemed')) THEN 'PENDING' ELSE 'NOT_APPLICABLE' END
 WHERE xid=pg_current_xact_id() AND NOT finalized;
 IF NOT FOUND THEN RAISE EXCEPTION 'missing operation'; END IF;
END $$;

CREATE FUNCTION identity.delegation_enforce() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
DECLARE op identity.delegation_operations; f identity.delegation_fences; owner_oid oid;
BEGIN
 -- Maintenance owners already have the power to disable/drop triggers. They
 -- must be excluded from application credentials at governed activation.
 SELECT relowner INTO owner_oid FROM pg_class WHERE oid=TG_RELID;
 IF pg_has_role(session_user,owner_oid,'USAGE') THEN
  IF TG_OP='DELETE' THEN RETURN OLD; ELSIF TG_OP='TRUNCATE' THEN RETURN NULL; ELSE RETURN NEW; END IF;
 END IF;
 IF TG_OP='TRUNCATE' THEN RAISE EXCEPTION 'delegation truncate forbidden' USING ERRCODE='42501'; END IF;
 SELECT * INTO STRICT op FROM identity.delegation_operations WHERE xid=pg_current_xact_id();
 SELECT * INTO STRICT f FROM identity.delegation_fences WHERE installation_id=op.installation_id FOR SHARE;
 IF f.state<>'ACTIVE' OR f.lineage<>op.lineage OR f.epoch<>op.epoch OR op.deadline<=clock_timestamp() THEN
  RAISE EXCEPTION 'stale delegation effect' USING ERRCODE='42501';
 END IF;
 IF TG_OP<>'DELETE' AND to_jsonb(NEW)?'epoch' AND (to_jsonb(NEW)->>'epoch') IS DISTINCT FROM op.epoch AND NOT
  (TG_TABLE_NAME='delegation_bindings' AND TG_OP='UPDATE' AND (to_jsonb(NEW)->>'revoked')='true' AND (to_jsonb(NEW)-'revoked')=(to_jsonb(OLD)-'revoked')) THEN
  RAISE EXCEPTION 'effect epoch mismatch' USING ERRCODE='42501';
 END IF;
 IF TG_TABLE_NAME='delegation_bindings' THEN
  IF TG_OP<>'INSERT' AND OLD.installation_id IS NOT NULL AND OLD.installation_id<>op.installation_id THEN RAISE EXCEPTION 'installation mismatch'; END IF;
  IF TG_OP<>'DELETE' AND TG_WHEN='BEFORE' THEN NEW.installation_id:=op.installation_id; END IF;
 ELSIF COALESCE(to_jsonb(NEW)->>'binding_id',to_jsonb(OLD)->>'binding_id') IS NOT NULL AND NOT EXISTS
  (SELECT FROM identity.delegation_bindings b WHERE b.id=COALESCE(to_jsonb(NEW)->>'binding_id',to_jsonb(OLD)->>'binding_id')::uuid AND b.installation_id=op.installation_id) THEN
  RAISE EXCEPTION 'binding installation mismatch';
 END IF;
 IF TG_WHEN='AFTER' AND NOT op.finalized THEN RAISE EXCEPTION 'unfinalized delegation operation'; END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END $$;
REVOKE ALL ON identity.delegation_bindings FROM PUBLIC,clavex;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity.delegation_bindings TO clavex_delegation_runtime;
CREATE TRIGGER delegation_guard BEFORE INSERT OR UPDATE OR DELETE ON identity.delegation_bindings FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_bindings ENABLE ALWAYS TRIGGER delegation_guard;
CREATE TRIGGER delegation_no_truncate BEFORE TRUNCATE ON identity.delegation_bindings FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_bindings ENABLE ALWAYS TRIGGER delegation_no_truncate;
CREATE CONSTRAINT TRIGGER delegation_commit_guard AFTER INSERT OR UPDATE OR DELETE ON identity.delegation_bindings DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_bindings ENABLE ALWAYS TRIGGER delegation_commit_guard;
REVOKE ALL ON identity.delegation_binding_versions FROM PUBLIC,clavex;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity.delegation_binding_versions TO clavex_delegation_runtime;
CREATE TRIGGER delegation_guard BEFORE INSERT OR UPDATE OR DELETE ON identity.delegation_binding_versions FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_binding_versions ENABLE ALWAYS TRIGGER delegation_guard;
CREATE TRIGGER delegation_no_truncate BEFORE TRUNCATE ON identity.delegation_binding_versions FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_binding_versions ENABLE ALWAYS TRIGGER delegation_no_truncate;
CREATE CONSTRAINT TRIGGER delegation_commit_guard AFTER INSERT OR UPDATE OR DELETE ON identity.delegation_binding_versions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_binding_versions ENABLE ALWAYS TRIGGER delegation_commit_guard;
REVOKE ALL ON identity.delegation_consents FROM PUBLIC,clavex;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity.delegation_consents TO clavex_delegation_runtime;
CREATE TRIGGER delegation_guard BEFORE INSERT OR UPDATE OR DELETE ON identity.delegation_consents FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_consents ENABLE ALWAYS TRIGGER delegation_guard;
CREATE TRIGGER delegation_no_truncate BEFORE TRUNCATE ON identity.delegation_consents FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_consents ENABLE ALWAYS TRIGGER delegation_no_truncate;
CREATE CONSTRAINT TRIGGER delegation_commit_guard AFTER INSERT OR UPDATE OR DELETE ON identity.delegation_consents DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_consents ENABLE ALWAYS TRIGGER delegation_commit_guard;
REVOKE ALL ON identity.delegation_grants FROM PUBLIC,clavex;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity.delegation_grants TO clavex_delegation_runtime;
CREATE TRIGGER delegation_guard BEFORE INSERT OR UPDATE OR DELETE ON identity.delegation_grants FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_grants ENABLE ALWAYS TRIGGER delegation_guard;
CREATE TRIGGER delegation_no_truncate BEFORE TRUNCATE ON identity.delegation_grants FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_grants ENABLE ALWAYS TRIGGER delegation_no_truncate;
CREATE CONSTRAINT TRIGGER delegation_commit_guard AFTER INSERT OR UPDATE OR DELETE ON identity.delegation_grants DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_grants ENABLE ALWAYS TRIGGER delegation_commit_guard;
REVOKE ALL ON identity.delegation_intents FROM PUBLIC,clavex;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity.delegation_intents TO clavex_delegation_runtime;
CREATE TRIGGER delegation_guard BEFORE INSERT OR UPDATE OR DELETE ON identity.delegation_intents FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_intents ENABLE ALWAYS TRIGGER delegation_guard;
CREATE TRIGGER delegation_no_truncate BEFORE TRUNCATE ON identity.delegation_intents FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_intents ENABLE ALWAYS TRIGGER delegation_no_truncate;
CREATE CONSTRAINT TRIGGER delegation_commit_guard AFTER INSERT OR UPDATE OR DELETE ON identity.delegation_intents DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_intents ENABLE ALWAYS TRIGGER delegation_commit_guard;
REVOKE ALL ON identity.delegation_proofs FROM PUBLIC,clavex;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity.delegation_proofs TO clavex_delegation_runtime;
CREATE TRIGGER delegation_guard BEFORE INSERT OR UPDATE OR DELETE ON identity.delegation_proofs FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_proofs ENABLE ALWAYS TRIGGER delegation_guard;
CREATE TRIGGER delegation_no_truncate BEFORE TRUNCATE ON identity.delegation_proofs FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_proofs ENABLE ALWAYS TRIGGER delegation_no_truncate;
CREATE CONSTRAINT TRIGGER delegation_commit_guard AFTER INSERT OR UPDATE OR DELETE ON identity.delegation_proofs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_proofs ENABLE ALWAYS TRIGGER delegation_commit_guard;
REVOKE ALL ON identity.delegation_events FROM PUBLIC,clavex;
GRANT SELECT,INSERT,UPDATE,DELETE ON identity.delegation_events TO clavex_delegation_runtime;
CREATE TRIGGER delegation_guard BEFORE INSERT OR UPDATE OR DELETE ON identity.delegation_events FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_events ENABLE ALWAYS TRIGGER delegation_guard;
CREATE TRIGGER delegation_no_truncate BEFORE TRUNCATE ON identity.delegation_events FOR EACH STATEMENT EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_events ENABLE ALWAYS TRIGGER delegation_no_truncate;
CREATE CONSTRAINT TRIGGER delegation_commit_guard AFTER INSERT OR UPDATE OR DELETE ON identity.delegation_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION identity.delegation_enforce();
ALTER TABLE identity.delegation_events ENABLE ALWAYS TRIGGER delegation_commit_guard;
GRANT USAGE,SELECT ON SEQUENCE identity.delegation_events_id_seq TO clavex_delegation_runtime;
CREATE FUNCTION identity.delegation_record_denial(i uuid,r uuid,m jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF octet_length(m::text)>16384 THEN RAISE EXCEPTION 'oversized denial'; END IF;
 INSERT INTO identity.delegation_fence_events(installation_id,action,metadata) VALUES(i,'request.denied',jsonb_build_object('request_id',r,'details',m));
END $$;
-- CLOSE confirms only Q_commit; later states require explicit external evidence.
CREATE FUNCTION identity.delegation_close(i uuid,l uuid,e text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
DECLARE f identity.delegation_fences;
BEGIN
 SELECT * INTO STRICT f FROM identity.delegation_fences WHERE installation_id=i FOR UPDATE;
 IF f.lineage<>l OR f.epoch<>e OR f.state<>'ACTIVE' THEN RAISE EXCEPTION 'stale close'; END IF;
 UPDATE identity.delegation_fences SET state='CLOSING',epoch=gen_random_uuid()::text,changed_at=clock_timestamp() WHERE installation_id=i;
 INSERT INTO identity.delegation_fence_events(installation_id,action,metadata) VALUES(i,'fence.closing',jsonb_build_object('lineage',l,'previous_epoch',e));
 RETURN 'CLOSING';
END $$;
REVOKE ALL ON FUNCTION identity.delegation_begin(uuid,uuid,text,uuid,text,timestamptz),identity.delegation_finish(text,text,timestamptz),identity.delegation_enforce(),identity.delegation_record_denial(uuid,uuid,jsonb),identity.delegation_close(uuid,uuid,text) FROM PUBLIC,clavex;
GRANT EXECUTE ON FUNCTION identity.delegation_begin(uuid,uuid,text,uuid,text,timestamptz),identity.delegation_finish(text,text,timestamptz),identity.delegation_record_denial(uuid,uuid,jsonb) TO clavex_delegation_runtime;
GRANT EXECUTE ON FUNCTION identity.delegation_close(uuid,uuid,text) TO clavex_delegation_operator;
-- Operator statements are not a proof of fleet isolation. The caller must
-- retain the external evidence and new lineage outside the restore domain.
CREATE FUNCTION identity.delegation_recover(i uuid,l uuid,e text,m text,receipt jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
DECLARE previous uuid;
BEGIN
 IF (receipt->>'profile') IS DISTINCT FROM 'standard-stop-world-v1' OR
  (receipt->>'all_writers_isolated') IS DISTINCT FROM 'true' OR (receipt->>'restart_blocked') IS DISTINCT FROM 'true' OR
  (receipt->>'q_release_verified') IS DISTINCT FROM 'true' OR (receipt->>'unknown_writers') IS DISTINCT FROM 'false' OR
  length(COALESCE(receipt->>'barrier_sha256',''))<>64 OR
  length(COALESCE(receipt->>'inventory_sha256',''))<>64 OR
  length(COALESCE(receipt->>'lineage_record_sha256',''))<>64 OR
  l IS NULL OR e IS DISTINCT FROM l::text OR e IS NULL OR length(e) NOT BETWEEN 16 AND 128 OR length(m)<40 THEN
  RAISE EXCEPTION 'recovery evidence incomplete';
 END IF;
 SELECT lineage INTO previous FROM identity.delegation_fences WHERE installation_id=i FOR UPDATE;
 IF previous=l THEN RAISE EXCEPTION 'lineage reuse'; END IF;
 INSERT INTO identity.delegation_fences(installation_id,security_domain,lineage,epoch,state,not_before,redis_marker)
 VALUES(i,'cross-org-delegation',l,e,'RECOVERING',clock_timestamp(),m)
 ON CONFLICT(installation_id) DO UPDATE SET lineage=l,epoch=e,state='RECOVERING',not_before=clock_timestamp(),redis_marker=m,changed_at=clock_timestamp();
 INSERT INTO identity.delegation_fence_events(installation_id,action,metadata) VALUES(i,'fence.recovering',receipt||jsonb_build_object('new_lineage',l));
END $$;
CREATE FUNCTION identity.delegation_reopen(i uuid,l uuid,e text,receipt jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF (receipt->>'profile') IS DISTINCT FROM 'standard-stop-world-v1' OR
 (receipt->>'all_writers_isolated') IS DISTINCT FROM 'true' OR (receipt->>'pins_installed') IS DISTINCT FROM 'true' OR
 (receipt->>'q_release_verified') IS DISTINCT FROM 'true' OR (receipt->>'q_resource_verified') IS DISTINCT FROM 'true' OR
 (receipt->>'redis_continuity_verified') IS DISTINCT FROM 'true' OR (receipt->>'unknown_writers') IS DISTINCT FROM 'false' OR
 length(COALESCE(receipt->>'barrier_sha256',''))<>64 THEN RAISE EXCEPTION 'reopen evidence incomplete'; END IF;
 UPDATE identity.delegation_fences SET state='ACTIVE',changed_at=clock_timestamp()
 WHERE installation_id=i AND lineage=l AND epoch=e AND state='RECOVERING';
 IF NOT FOUND THEN RAISE EXCEPTION 'stale reopen'; END IF;
 INSERT INTO identity.delegation_fence_events(installation_id,action,metadata) VALUES(i,'fence.active',receipt);
END $$;
CREATE FUNCTION identity.delegation_quarantine(i uuid,l uuid,e text,receipt jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 IF (receipt->>'all_writers_isolated') IS DISTINCT FROM 'true' OR (receipt->>'restart_blocked') IS DISTINCT FROM 'true' OR
 (receipt->>'q_release_verified') IS DISTINCT FROM 'true' OR (receipt->>'unknown_writers') IS DISTINCT FROM 'false' OR
 length(COALESCE(receipt->>'barrier_sha256',''))<>64 THEN RAISE EXCEPTION 'drain not verified'; END IF;
 UPDATE identity.delegation_fences SET state='QUARANTINED',changed_at=clock_timestamp()
 WHERE installation_id=i AND lineage=l AND epoch=e AND state='CLOSING';
 IF NOT FOUND THEN RAISE EXCEPTION 'stale quarantine'; END IF;
 INSERT INTO identity.delegation_fence_events(installation_id,action,metadata) VALUES(i,'fence.quarantined',receipt);
END $$;
REVOKE ALL ON FUNCTION identity.delegation_recover(uuid,uuid,text,text,jsonb),identity.delegation_reopen(uuid,uuid,text,jsonb),identity.delegation_quarantine(uuid,uuid,text,jsonb) FROM PUBLIC,clavex;
GRANT EXECUTE ON FUNCTION identity.delegation_recover(uuid,uuid,text,text,jsonb),identity.delegation_reopen(uuid,uuid,text,jsonb),identity.delegation_quarantine(uuid,uuid,text,jsonb) TO clavex_delegation_operator;

GRANT SELECT ON identity.delegation_operations,identity.delegation_fence_events TO clavex_delegation_operator;
