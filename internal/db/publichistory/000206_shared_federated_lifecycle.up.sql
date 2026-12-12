-- SPID is tenant-wide, while Sweden Connect has a dedicated RP and signed feed.
ALTER TABLE identity.federation_providers
    DROP CONSTRAINT federation_providers_selector_check,
    ALTER COLUMN client_id DROP NOT NULL,
    ALTER COLUMN metadata DROP NOT NULL,
    ALTER COLUMN metadata_digest DROP NOT NULL,
    ALTER COLUMN metadata_valid_until DROP NOT NULL,
    ADD CONSTRAINT federation_provider_scheme CHECK (
      (selector = 'sweden-connect' AND client_id IS NOT NULL AND metadata IS NOT NULL
       AND metadata_digest IS NOT NULL AND metadata_valid_until IS NOT NULL)
      OR
      (selector = 'spid:' || org_id::text AND client_id IS NULL AND metadata IS NULL
       AND metadata_digest IS NULL AND metadata_valid_until IS NULL)
    );

ALTER TABLE identity.federated_identity_enrollments ADD COLUMN local_proof_digest bytea
    CHECK (local_proof_digest IS NULL OR octet_length(local_proof_digest) = 32);
ALTER TABLE identity.federated_identity_bindings ADD COLUMN verified_attribute_digest bytea
    CHECK (verified_attribute_digest IS NULL OR octet_length(verified_attribute_digest) = 32);
CREATE UNIQUE INDEX federated_identity_verified_attribute ON identity.federated_identity_bindings
    (org_id, provider_id, digest_version, verified_attribute_digest)
    WHERE verified_attribute_digest IS NOT NULL;
