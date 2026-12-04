-- Roll back only an unused transition schema. Restoring a pre-upgrade backup is
-- required once experimental keys have been invalidated or native keys created.
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM identity.signing_keys WHERE pqc_key_format IN ('mldsa65-seed-v1','circl-invalidated-v0')) THEN
  RAISE EXCEPTION 'PQC reset is irreversible: restore the pre-upgrade backup for binary rollback';
 END IF;
END $$;
DROP TRIGGER signing_keys_pqc_format ON identity.signing_keys;
DROP FUNCTION identity.guard_pqc_key_format();
ALTER TABLE identity.signing_keys DROP COLUMN pqc_key_format, DROP COLUMN pqc_replacement_pending;
