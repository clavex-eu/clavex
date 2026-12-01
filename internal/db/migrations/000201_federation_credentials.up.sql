ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_key_use_check;
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN (
 'sig','enc','saml-request-signing','saml-assertion-signing','saml-decryption','saml-metadata-signing'
));
ALTER TABLE signing_keys
 ADD COLUMN federation_state text,
 ADD COLUMN certificate_der bytea,
 ADD COLUMN certificate_sha256 text,
 ADD COLUMN public_key_sha256 bytea,
 ADD COLUMN certificate_not_before timestamptz,
 ADD COLUMN certificate_not_after timestamptz,
 ADD COLUMN federation_changed_at timestamptz,
 ADD CONSTRAINT signing_keys_federation_shape CHECK (
   (key_use IN ('sig','enc') AND federation_state IS NULL) OR
   (key_use NOT IN ('sig','enc') AND status='expired' AND pqc_algorithm IS NULL
    AND federation_state IS NOT NULL AND federation_state IN ('ready','revoked','retired')
    AND certificate_der IS NOT NULL AND certificate_sha256 IS NOT NULL
    AND length(certificate_sha256)=64 AND octet_length(public_key_sha256)=32 AND public_key_sha256 IS NOT NULL
    AND certificate_not_before IS NOT NULL AND certificate_not_after IS NOT NULL AND octet_length(key_enc)>28
    AND certificate_not_after > certificate_not_before AND federation_changed_at IS NOT NULL)
 );
-- SAML versions use their own lifecycle, leaving OIDC/PQC indexes and workers intact.
CREATE UNIQUE INDEX signing_keys_federation_material ON signing_keys(public_key_sha256) WHERE federation_state IS NOT NULL;

CREATE TABLE federation_credential_grants (
 credential_id uuid NOT NULL REFERENCES signing_keys(id) ON DELETE CASCADE,
 provider_id uuid NOT NULL REFERENCES federation_providers(id) ON DELETE CASCADE,
 PRIMARY KEY (credential_id, provider_id)
);
GRANT SELECT, INSERT, DELETE ON federation_credential_grants TO clavex;
