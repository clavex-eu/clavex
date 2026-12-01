DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM identity.signing_keys WHERE key_use='saml-spid-platform') THEN
  RAISE EXCEPTION 'managed SPID keys require explicit custody recovery before downgrading';
 END IF;
END $$;
ALTER TABLE identity.spid_instance_config DROP COLUMN managed_credential_id;
ALTER TABLE identity.signing_keys DROP CONSTRAINT spid_credential_platform_only;
ALTER TABLE identity.signing_keys DROP CONSTRAINT signing_keys_key_use_check;
ALTER TABLE identity.signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN (
 'sig','enc','saml-request-signing','saml-assertion-signing','saml-decryption','saml-metadata-signing',
 'saml-bundid-legacy-pair'
));
