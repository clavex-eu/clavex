ALTER TABLE identity.identity_providers
    ADD CONSTRAINT national_oidc_registration_scope UNIQUE (org_id, id, provider_type);

ALTER TABLE identity.federation_providers
    ADD COLUMN upstream_registration_id uuid,
    ADD COLUMN upstream_scheme text GENERATED ALWAYS AS
        (CASE WHEN upstream_registration_id IS NOT NULL THEN split_part(selector, ':', 1) END) STORED,
    ADD CONSTRAINT national_oidc_registration_fk FOREIGN KEY (org_id, upstream_registration_id, upstream_scheme)
        REFERENCES identity.identity_providers(org_id, id, provider_type) ON DELETE CASCADE,
    DROP CONSTRAINT federation_provider_scheme,
    ADD CONSTRAINT federation_provider_scheme CHECK (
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

CREATE UNIQUE INDEX national_oidc_single_lifecycle ON identity.federation_providers (org_id,upstream_registration_id)
    WHERE upstream_registration_id IS NOT NULL;

ALTER TABLE identity.signing_keys DROP CONSTRAINT signing_keys_key_use_check;
ALTER TABLE identity.signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN (
 'sig','enc','saml-request-signing','saml-assertion-signing','saml-decryption','saml-metadata-signing',
 'saml-bundid-legacy-pair'
));
ALTER TABLE identity.bundid_saml_configs
 ADD COLUMN managed_credential_id uuid REFERENCES identity.signing_keys(id),
 ADD CONSTRAINT bundid_managed_credential_shape CHECK (
    managed_credential_id IS NULL OR (sp_cert_pem IS NOT NULL AND sp_key_pem IS NULL)
 );
