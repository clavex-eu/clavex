SET LOCAL lock_timeout='3s';

-- Only a proven negative decision permits a new attempt on the same operation.
ALTER TABLE identity.issuance_requests
 DROP CONSTRAINT issuance_requests_deferred_id_key,
 DROP CONSTRAINT issuance_requests_org_id_authority_id_replay_digest_key;
CREATE UNIQUE INDEX live_deferred_attempt ON identity.issuance_requests(deferred_id) WHERE state <> 'cancelled';
CREATE UNIQUE INDEX live_replay_attempt ON identity.issuance_requests(org_id,authority_id,replay_digest) WHERE state <> 'cancelled';

CREATE TABLE identity.issuance_operators (
 org_id uuid REFERENCES identity.organizations(id) ON DELETE CASCADE,
 principal name NOT NULL,
 PRIMARY KEY(org_id,principal)
);
CREATE TABLE identity.issuance_resolutions (
 org_id uuid, authority_id uuid, request_id uuid,
 evidence_sha256 bytea NOT NULL CHECK(octet_length(evidence_sha256)=32),
 operator_name name NOT NULL,
 decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(org_id,authority_id,request_id),
 FOREIGN KEY(org_id,authority_id,request_id) REFERENCES identity.issuance_requests ON DELETE CASCADE
);
CREATE TRIGGER retain_resolution BEFORE DELETE ON identity.issuance_resolutions
 FOR EACH ROW EXECUTE FUNCTION identity.guard_issuance_child();

CREATE FUNCTION identity.reconcile_proven_unsigned(o uuid,a uuid,q uuid,evidence bytea)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE k uuid; n integer;
BEGIN
 PERFORM FROM identity.issuance_operators WHERE org_id=o AND principal=session_user FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'operator denied' USING ERRCODE='42501'; END IF;
 IF evidence IS NULL OR octet_length(evidence)<>32 THEN RAISE EXCEPTION 'missing evidence'; END IF;
 PERFORM FROM identity.issuance_authorities WHERE org_id=o AND id=a FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'no authority'; END IF;
 PERFORM FROM identity.issuance_requests WHERE org_id=o AND authority_id=a AND request_id=q
   AND state IN ('uncertain','reserved') AND resolved_at IS NULL FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'request no longer pending'; END IF;
 SELECT term_id,count(*) INTO STRICT k,n FROM identity.issuance_slots
 WHERE org_id=o AND authority_id=a AND request_id=q GROUP BY term_id HAVING count(issued_id)=0;
 IF EXISTS (SELECT FROM identity.issuance_slots WHERE org_id=o AND authority_id=a AND request_id=q AND term_id<>k)
 THEN RAISE EXCEPTION 'multiple terms require review'; END IF;
 UPDATE identity.issuance_terms SET reserved=reserved-n WHERE org_id=o AND authority_id=a AND term_id=k AND reserved>=n;
 IF NOT FOUND THEN RAISE EXCEPTION 'reservation mismatch'; END IF;
 INSERT INTO identity.issuance_resolutions(org_id,authority_id,request_id,evidence_sha256,operator_name)
 VALUES(o,a,q,evidence,session_user);
 UPDATE identity.issuance_requests SET state='cancelled',resolved_at=clock_timestamp()
 WHERE org_id=o AND authority_id=a AND request_id=q;
END $$;
REVOKE ALL ON FUNCTION identity.reconcile_proven_unsigned(uuid,uuid,uuid,bytea) FROM PUBLIC;

CREATE FUNCTION identity.require_unsigned_resolution() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.state IN ('committed','cancelled') THEN
   RAISE EXCEPTION 'immutable issuance decision';
 END IF;
 IF NEW.state='cancelled' AND NOT EXISTS (SELECT FROM identity.issuance_resolutions
   WHERE org_id=NEW.org_id AND authority_id=NEW.authority_id AND request_id=NEW.request_id)
 THEN RAISE EXCEPTION 'unsigned resolution required'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER check_resolution BEFORE INSERT OR UPDATE ON identity.issuance_requests
 FOR EACH ROW EXECUTE FUNCTION identity.require_unsigned_resolution();

-- The 228 guard independently rechecks eligibility on each delete.
CREATE FUNCTION identity.purge_retired_issuance() RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 WITH eligible AS (
 SELECT a.org_id,a.id FROM identity.issuance_authorities a
 LEFT JOIN identity.audit_retention p ON p.org_id=a.org_id
 WHERE coalesce(p.retention_days,90)>0 AND
 greatest(a.expires_at,a.revoked_at,a.exhausted_at,
 (SELECT max(resolved_at) FROM identity.issuance_requests WHERE org_id=a.org_id AND authority_id=a.id))
 < statement_timestamp()-make_interval(days=>coalesce(p.retention_days,90))
 AND NOT EXISTS (SELECT FROM identity.issuance_terms WHERE org_id=a.org_id AND authority_id=a.id AND reserved>0)
 AND NOT EXISTS (SELECT FROM identity.issuance_requests WHERE org_id=a.org_id AND authority_id=a.id AND resolved_at IS NULL)
 AND NOT EXISTS (SELECT FROM identity.issuance_slots s JOIN identity.issued_credentials c ON (c.org_id,c.id)=(s.org_id,s.issued_id)
 WHERE s.org_id=a.org_id AND s.authority_id=a.id AND c.expires_at>statement_timestamp())
 ORDER BY a.expires_at LIMIT 500 FOR UPDATE OF a SKIP LOCKED
 ), removed AS (
 DELETE FROM identity.issuance_authorities a USING eligible e
 WHERE a.org_id=e.org_id AND a.id=e.id RETURNING 1)
 SELECT count(*) FROM removed
$$;
REVOKE ALL ON FUNCTION identity.purge_retired_issuance() FROM PUBLIC;
