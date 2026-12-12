ALTER TABLE identity.federation_providers DROP CONSTRAINT federation_provider_scheme;
ALTER TABLE identity.federation_providers ADD CONSTRAINT federation_provider_scheme CHECK (
      (selector = 'sweden-connect' AND upstream_registration_id IS NULL AND client_id IS NOT NULL
       AND metadata IS NOT NULL AND metadata_digest IS NOT NULL AND metadata_valid_until IS NOT NULL)
      OR
      (client_id IS NULL AND metadata IS NULL AND metadata_digest IS NULL AND metadata_valid_until IS NULL AND
       ((upstream_registration_id IS NULL AND selector IN
         ('spid:' || org_id::text, 'eidas:' || org_id::text, 'bundid-saml:' || org_id::text))
        OR (upstream_registration_id IS NOT NULL AND selector IN
         ('cie:' || org_id::text || ':' || upstream_registration_id::text,
          'bundid:' || org_id::text || ':' || upstream_registration_id::text))))
    );
