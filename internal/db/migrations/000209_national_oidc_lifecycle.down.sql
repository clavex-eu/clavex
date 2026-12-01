-- Legacy key material is cleared after import. Downgrade requires an explicit
-- custody recovery operation.
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM identity.bundid_saml_configs WHERE managed_credential_id IS NOT NULL) THEN
  RAISE EXCEPTION 'managed BundID credentials require an explicit custody recovery';
 END IF;
END $$;
ALTER TABLE identity.bundid_saml_configs DROP COLUMN managed_credential_id;
ALTER TABLE identity.signing_keys DROP CONSTRAINT signing_keys_key_use_check;
ALTER TABLE identity.signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN (
 'sig','enc','saml-request-signing','saml-assertion-signing','saml-decryption','saml-metadata-signing'
));

-- Reject rollback if a broker has adopted the lifecycle.
ALTER TABLE identity.federation_providers
    DROP CONSTRAINT federation_provider_scheme,
    ADD CONSTRAINT federation_provider_scheme CHECK (
      upstream_registration_id IS NULL AND (
      (selector = 'sweden-connect' AND client_id IS NOT NULL AND metadata IS NOT NULL
       AND metadata_digest IS NOT NULL AND metadata_valid_until IS NOT NULL)
      OR
      ((selector = 'spid:' || org_id::text OR selector = 'eidas:' || org_id::text
          OR selector = 'bundid-saml:' || org_id::text)
       AND client_id IS NULL AND metadata IS NULL AND metadata_digest IS NULL AND metadata_valid_until IS NULL))
    );

ALTER TABLE identity.federation_providers
    DROP CONSTRAINT federation_provider_scheme,
    DROP CONSTRAINT national_oidc_registration_fk,
    DROP COLUMN upstream_scheme,
    DROP COLUMN upstream_registration_id,
    ADD CONSTRAINT federation_provider_scheme CHECK (
      (selector = 'sweden-connect' AND client_id IS NOT NULL AND metadata IS NOT NULL
       AND metadata_digest IS NOT NULL AND metadata_valid_until IS NOT NULL)
      OR
      ((selector = 'spid:' || org_id::text OR selector = 'eidas:' || org_id::text
          OR selector = 'bundid-saml:' || org_id::text)
       AND client_id IS NULL AND metadata IS NULL AND metadata_digest IS NULL AND metadata_valid_until IS NULL)
    );
ALTER TABLE identity.identity_providers DROP CONSTRAINT national_oidc_registration_scope;
