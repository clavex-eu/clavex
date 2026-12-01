-- Restore is the recovery path after importing live keys. Refuse loss of custody.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM signing_keys WHERE federation_state IS NOT NULL) THEN
    RAISE EXCEPTION 'federation credentials exist; restore or migrate custody before downgrading';
  END IF;
END $$;
DROP TABLE federation_credential_grants;
DROP INDEX signing_keys_federation_material;
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_federation_shape,
 DROP CONSTRAINT signing_keys_key_use_check,
 DROP COLUMN federation_state, DROP COLUMN certificate_der, DROP COLUMN certificate_sha256,
 DROP COLUMN public_key_sha256, DROP COLUMN certificate_not_before, DROP COLUMN certificate_not_after,
 DROP COLUMN federation_changed_at;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN ('sig','enc'));
