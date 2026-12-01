ALTER TABLE identity.federation_providers
    DROP CONSTRAINT federation_provider_scheme,
    ADD CONSTRAINT federation_provider_scheme CHECK (
      (selector = 'sweden-connect' AND client_id IS NOT NULL AND metadata IS NOT NULL
       AND metadata_digest IS NOT NULL AND metadata_valid_until IS NOT NULL)
      OR
      ((selector = 'spid:' || org_id::text OR selector = 'eidas:' || org_id::text
          OR selector = 'bundid-saml:' || org_id::text)
       AND client_id IS NULL AND metadata IS NULL AND metadata_digest IS NULL AND metadata_valid_until IS NULL)
    );
