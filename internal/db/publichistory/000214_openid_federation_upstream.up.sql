CREATE TABLE identity.openid_federation_upstream_registrations (
    provider_id uuid PRIMARY KEY REFERENCES federation_providers(id) ON DELETE CASCADE,
    client_id text,
    authority_version text,
    security_epoch bigint,
    metadata_digest text,
    scope text,
    expires_at timestamptz,
    attempt_id uuid,
    attempt_until timestamptz
);
GRANT SELECT, INSERT, UPDATE ON identity.openid_federation_upstream_registrations TO clavex;
