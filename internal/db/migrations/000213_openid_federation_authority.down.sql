DROP TRIGGER invalidate_openid_federation_signer ON identity.signing_keys;
DROP FUNCTION identity.invalidate_openid_federation_signer();
DROP TRIGGER openid_federation_code_finalize ON sessions.authorization_codes;
DROP TRIGGER openid_federation_code_insert ON sessions.authorization_codes;
DROP FUNCTION sessions.check_openid_federation_code();
ALTER TABLE sessions.authorization_codes DROP COLUMN openid_federation_revision;
ALTER TABLE federation_subordinates DROP COLUMN constraints;
DROP TABLE identity.openid_federation_tenants;
DROP TABLE identity.openid_federation_platform;
ALTER TABLE identity.signing_keys DROP CONSTRAINT signing_keys_key_use_check;
ALTER TABLE identity.signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN (
 'sig','enc','saml-request-signing','saml-assertion-signing','saml-decryption','saml-metadata-signing',
 'saml-bundid-legacy-pair','saml-spid-platform'
));
