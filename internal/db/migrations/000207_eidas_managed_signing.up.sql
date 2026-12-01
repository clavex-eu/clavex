ALTER TABLE eidas_configs
    ADD COLUMN managed_signing_id uuid REFERENCES identity.signing_keys(id) ON DELETE RESTRICT,
    ADD CONSTRAINT eidas_single_signing_custody
      CHECK (managed_signing_id IS NULL OR (sp_key_pem = '' AND sp_cert_pem <> ''));

ALTER TABLE identity.federation_providers
    DROP CONSTRAINT federation_provider_scheme,
    ADD CONSTRAINT federation_provider_scheme CHECK (
      (selector = 'sweden-connect' AND client_id IS NOT NULL AND metadata IS NOT NULL
       AND metadata_digest IS NOT NULL AND metadata_valid_until IS NOT NULL)
      OR
      ((selector = 'spid:' || org_id::text OR selector = 'eidas:' || org_id::text)
       AND client_id IS NULL AND metadata IS NULL AND metadata_digest IS NULL AND metadata_valid_until IS NULL)
    );
