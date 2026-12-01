ALTER TABLE identity.signing_keys DROP CONSTRAINT signing_keys_key_use_check;
ALTER TABLE identity.signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN (
 'sig','enc','saml-request-signing','saml-assertion-signing','saml-decryption','saml-metadata-signing',
 'saml-bundid-legacy-pair','saml-spid-platform'
));
ALTER TABLE identity.signing_keys ADD CONSTRAINT spid_credential_platform_only CHECK (
 key_use <> 'saml-spid-platform' OR (org_id IS NULL AND key_source = 'imported')
);
ALTER TABLE identity.spid_instance_config
 ADD COLUMN managed_credential_id uuid REFERENCES identity.signing_keys(id),
 ADD CONSTRAINT spid_managed_credential_shape CHECK (
    managed_credential_id IS NULL OR (sp_cert_pem IS NOT NULL AND sp_key_pem IS NULL)
 );
