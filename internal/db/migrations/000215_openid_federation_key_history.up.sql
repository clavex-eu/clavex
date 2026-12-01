CREATE TABLE identity.openid_federation_key_history (
    org_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE CASCADE,
    entity_id text NOT NULL,
    credential_id uuid NOT NULL,
    certificate_der bytea NOT NULL,
    published_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    ended_at timestamptz,
    revoked_at timestamptz,
    revocation_reason text CHECK (revocation_reason IN ('unspecified', 'compromised')),
    PRIMARY KEY (org_id, entity_id, credential_id),
    CHECK (published_at < expires_at),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL))
);
CREATE UNIQUE INDEX openid_federation_current_public_key
    ON identity.openid_federation_key_history(org_id, entity_id)
    WHERE ended_at IS NULL;
CREATE INDEX openid_federation_key_history_credential
    ON identity.openid_federation_key_history(credential_id);
GRANT SELECT, INSERT, UPDATE ON identity.openid_federation_key_history TO clavex;
