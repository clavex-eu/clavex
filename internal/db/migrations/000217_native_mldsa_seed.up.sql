-- Experimental PQC reset. No ciphertext conversion and no key generation in SQL.
ALTER TABLE identity.signing_keys ADD COLUMN pqc_key_format text,
 ADD COLUMN pqc_replacement_pending boolean NOT NULL DEFAULT false;
UPDATE identity.signing_keys SET pqc_key_format='circl-expanded-v0'
 WHERE pqc_algorithm='ml-dsa-65' AND algorithm='CV-ML-DSA-65' AND key_use='sig';

-- Old binaries cannot insert legacy keys, reinterpret native records or reactivate
-- invalidated keys. Runtime authenticates legacy ciphertext before invalidation.
CREATE FUNCTION identity.guard_pqc_key_format() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.pqc_key_format='circl-invalidated-v0' THEN
   IF (to_jsonb(NEW)-'pqc_replacement_pending') IS DISTINCT FROM (to_jsonb(OLD)-'pqc_replacement_pending') OR (NOT OLD.pqc_replacement_pending AND NEW.pqc_replacement_pending) THEN RAISE EXCEPTION 'invalidated experimental PQC key is immutable'; END IF;
   RETURN NEW;
 END IF;
 IF TG_OP='UPDATE' AND OLD.pqc_algorithm IS NOT NULL AND NEW.pqc_algorithm IS DISTINCT FROM OLD.pqc_algorithm THEN RAISE EXCEPTION 'PQC family immutable'; END IF;
 IF NEW.pqc_algorithm IS NULL THEN
   IF NEW.pqc_key_format IS NOT NULL THEN RAISE EXCEPTION 'classical key has PQC format'; END IF;
   RETURN NEW;
 END IF;
 IF NEW.pqc_algorithm <> 'ml-dsa-65' OR NEW.key_use <> 'sig' THEN
   RAISE EXCEPTION 'unsupported PQC family or purpose';
 END IF;
 IF TG_OP='UPDATE' AND OLD.pqc_key_format='circl-expanded-v0'
    AND NEW.pqc_key_format='circl-invalidated-v0' AND NEW.status='expired'
    AND NEW.algorithm=OLD.algorithm AND NEW.key_enc=OLD.key_enc
    AND NEW.kid=OLD.kid AND NEW.org_id IS NOT DISTINCT FROM OLD.org_id THEN
   RETURN NEW;
 END IF;
 IF NEW.pqc_key_format IS DISTINCT FROM 'mldsa65-seed-v1' OR NEW.algorithm <> 'ML-DSA-65' THEN
   RAISE EXCEPTION 'native seed-based PQC key required; legacy writer/rollback unsupported';
 END IF;
 IF TG_OP='UPDATE' AND OLD.pqc_key_format IS DISTINCT FROM 'mldsa65-seed-v1' THEN
   RAISE EXCEPTION 'PQC format conversion forbidden';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER signing_keys_pqc_format BEFORE INSERT OR UPDATE ON identity.signing_keys
 FOR EACH ROW EXECUTE FUNCTION identity.guard_pqc_key_format();
