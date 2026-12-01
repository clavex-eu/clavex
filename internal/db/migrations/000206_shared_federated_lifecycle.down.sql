ALTER TABLE identity.federated_identity_enrollments DROP COLUMN local_proof_digest;
ALTER TABLE identity.federated_identity_bindings DROP COLUMN verified_attribute_digest;

-- Refuse to remove the schema if it contains a configured SPID identity lifecycle.
ALTER TABLE identity.federation_providers
    DROP CONSTRAINT federation_provider_scheme,
    ALTER COLUMN client_id SET NOT NULL,
    ALTER COLUMN metadata SET NOT NULL,
    ALTER COLUMN metadata_digest SET NOT NULL,
    ALTER COLUMN metadata_valid_until SET NOT NULL,
    ADD CONSTRAINT federation_providers_selector_check CHECK (selector = 'sweden-connect');
