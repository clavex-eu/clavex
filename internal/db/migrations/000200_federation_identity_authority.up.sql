ALTER TABLE oidc_clients ADD CONSTRAINT federated_client_scope UNIQUE (org_id, client_id);
ALTER TABLE users ADD CONSTRAINT federated_user_scope UNIQUE (org_id, id);

CREATE TABLE federation_providers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  client_id text NOT NULL,
  selector text NOT NULL UNIQUE CHECK (selector = 'sweden-connect'),
  enabled boolean NOT NULL,
  tombstoned boolean NOT NULL DEFAULT false CHECK (NOT tombstoned OR NOT enabled),
  revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
  security_epoch bigint NOT NULL DEFAULT 1 CHECK (security_epoch > 0),
  configuration jsonb NOT NULL,
  metadata_revision bigint NOT NULL DEFAULT 1 CHECK (metadata_revision > 0),
  metadata bytea NOT NULL CHECK (octet_length(metadata) BETWEEN 1 AND 5242880),
  metadata_digest bytea NOT NULL CHECK (octet_length(metadata_digest) = 32),
  metadata_valid_until timestamptz NOT NULL,
  refreshed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  idp_signers text[] NOT NULL CHECK (cardinality(idp_signers) > 0),
  previous_encryption_fingerprint text,
  previous_encryption_until timestamptz,
  CHECK ((previous_encryption_fingerprint IS NULL) = (previous_encryption_until IS NULL)),
  digest_key_check bytea NOT NULL CHECK (octet_length(digest_key_check) = 32),
  FOREIGN KEY (org_id, client_id) REFERENCES oidc_clients(org_id, client_id),
  UNIQUE (org_id, id)
);

CREATE TABLE federation_authority (
  singleton boolean PRIMARY KEY CHECK (singleton),
  activated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE federated_identity_bindings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  provider_id uuid NOT NULL,
  user_id uuid NOT NULL,
  issuer text NOT NULL,
  protocol text NOT NULL,
  subject_format text NOT NULL,
  sp_scope text NOT NULL,
  name_qualifier text NOT NULL,
  sp_name_qualifier text NOT NULL,
  digest_version smallint NOT NULL CHECK (digest_version = 1),
  subject_digest bytea NOT NULL CHECK (octet_length(subject_digest) = 32),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  created_by uuid NOT NULL,
  revoked_at timestamptz,
  revoked_by uuid,
  FOREIGN KEY (org_id, provider_id) REFERENCES federation_providers(org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE,
  UNIQUE (org_id, provider_id, digest_version, subject_digest)
);

CREATE TABLE federated_identity_enrollments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id uuid NOT NULL,
  provider_id uuid NOT NULL,
  user_id uuid NOT NULL,
  security_epoch bigint NOT NULL,
  challenge_digest bytea NOT NULL UNIQUE CHECK (octet_length(challenge_digest) = 32),
  evidence jsonb,
  state text NOT NULL DEFAULT 'new' CHECK (state IN ('new','started','verified','approved','rejected')),
  created_by uuid NOT NULL,
  login_digest bytea CHECK (octet_length(login_digest) = 32),
  expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '10 minutes',
  decided_at timestamptz,
  decided_by uuid,
  FOREIGN KEY (org_id, provider_id) REFERENCES federation_providers(org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE
);
CREATE INDEX federated_enrollment_provider_expiry ON federated_identity_enrollments (org_id, provider_id, expires_at);

ALTER TABLE authorization_codes ADD COLUMN federation_provenance jsonb;

GRANT SELECT, INSERT, UPDATE ON federation_providers, federated_identity_enrollments, federated_identity_bindings TO clavex;
GRANT SELECT, INSERT ON federation_authority TO clavex;
