SET LOCAL lock_timeout = '3s';

-- Tenant retirement must purge eligible roots explicitly. An erased subject
-- can leave a pseudonymous receipt, but cannot abandon an active operation.
ALTER TABLE identity.issuance_authorities
 DROP CONSTRAINT issuance_authorities_org_id_fkey,
 ADD FOREIGN KEY (org_id) REFERENCES identity.organizations(id) ON DELETE RESTRICT,
 DROP CONSTRAINT issuance_authorities_org_id_user_id_fkey,
 ADD FOREIGN KEY (org_id,user_id) REFERENCES identity.users(org_id,id) ON DELETE SET NULL (user_id);

CREATE FUNCTION identity.guard_issuance_retention() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE days integer;
BEGIN
 IF (OLD.expires_at > clock_timestamp() AND OLD.revoked_at IS NULL AND OLD.exhausted_at IS NULL)
 OR EXISTS (SELECT FROM identity.issuance_requests WHERE org_id=OLD.org_id AND authority_id=OLD.id AND resolved_at IS NULL)
 OR EXISTS (SELECT FROM identity.issuance_terms WHERE org_id=OLD.org_id AND authority_id=OLD.id AND reserved>0)
 THEN RAISE EXCEPTION 'active issuance authority' USING ERRCODE='23503'; END IF;
 IF TG_OP='UPDATE' THEN
   IF NEW.user_id IS NOT NULL THEN RAISE EXCEPTION 'issuance subject immutable' USING ERRCODE='23503'; END IF;
   RETURN NEW;
 END IF;
 SELECT retention_days INTO days FROM identity.audit_retention WHERE org_id=OLD.org_id;
 days := coalesce(days,90);
 IF days<=0 OR greatest(OLD.expires_at,OLD.exhausted_at,OLD.revoked_at,
   (SELECT max(resolved_at) FROM identity.issuance_requests WHERE org_id=OLD.org_id AND authority_id=OLD.id))
   > clock_timestamp()-make_interval(days=>days)
 OR EXISTS (SELECT FROM identity.issuance_slots s JOIN identity.issued_credentials c ON (c.org_id,c.id)=(s.org_id,s.issued_id)
   WHERE s.org_id=OLD.org_id AND s.authority_id=OLD.id AND c.expires_at>clock_timestamp())
 THEN RAISE EXCEPTION 'issuance evidence retained' USING ERRCODE='23503'; END IF;
 RETURN OLD;
END $$;
CREATE TRIGGER retain_authority BEFORE UPDATE OF user_id OR DELETE ON identity.issuance_authorities
 FOR EACH ROW EXECUTE FUNCTION identity.guard_issuance_retention();

CREATE FUNCTION identity.guard_issuance_child() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
 IF EXISTS (SELECT FROM identity.issuance_authorities WHERE org_id=OLD.org_id AND id=OLD.authority_id)
 THEN RAISE EXCEPTION 'purge through issuance authority only' USING ERRCODE='23503'; END IF;
 RETURN OLD;
END $$;
CREATE TRIGGER retain_request BEFORE DELETE ON identity.issuance_requests FOR EACH ROW EXECUTE FUNCTION identity.guard_issuance_child();
CREATE TRIGGER retain_slot BEFORE DELETE ON identity.issuance_slots FOR EACH ROW EXECUTE FUNCTION identity.guard_issuance_child();
CREATE TRIGGER retain_term BEFORE DELETE ON identity.issuance_terms FOR EACH ROW EXECUTE FUNCTION identity.guard_issuance_child();

CREATE FUNCTION sessions.guard_human_fence() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
 IF EXISTS (SELECT FROM identity.users WHERE org_id=OLD.org_id AND id=OLD.user_id)
 THEN RAISE EXCEPTION 'subject fence still required' USING ERRCODE='23503'; END IF;
 RETURN OLD;
END $$;
CREATE TRIGGER retain_fence BEFORE DELETE ON sessions.human_fences FOR EACH ROW EXECUTE FUNCTION sessions.guard_human_fence();
