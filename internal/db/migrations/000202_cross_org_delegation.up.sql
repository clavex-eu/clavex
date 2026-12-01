-- A2d.2: explicit bilateral user delegation. No legacy trust is activated.
-- The public directional-trust, wallet and workload policy migrations are prerequisites.
CREATE TABLE identity.delegation_bindings (
 id uuid PRIMARY KEY,
 trust_id uuid NOT NULL REFERENCES identity.cross_org_trusts(id),
 version integer NOT NULL CHECK (version>0),
 epoch text NOT NULL,
 revoked boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE identity.delegation_binding_versions (
 binding_id uuid NOT NULL REFERENCES identity.delegation_bindings(id),
 version integer NOT NULL CHECK (version>0),
 spec jsonb NOT NULL CHECK (jsonb_typeof(spec)='object')
   CHECK (COALESCE(spec->>'authority_mode','')='fresh_parent')
   CHECK (COALESCE(spec->>'authorization_basis','')='user_consent'),
 approved_a boolean NOT NULL DEFAULT false,
 approved_b boolean NOT NULL DEFAULT false,
 created_by text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(binding_id,version)
);
CREATE TABLE identity.delegation_consents (
 id uuid PRIMARY KEY,
 binding_id uuid NOT NULL,
 version integer NOT NULL,
 subject uuid NOT NULL REFERENCES identity.users(id),
 scopes text NOT NULL CHECK (scopes<>''),
 authorization_basis text NOT NULL CHECK (authorization_basis='user_consent'),
 evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence)='object'),
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 epoch text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(binding_id,version) REFERENCES identity.delegation_binding_versions(binding_id,version)
);
CREATE TABLE identity.delegation_grants (
 id uuid PRIMARY KEY,
 -- Optional authority reference: future E must not be modelled as user consent.
 consent_id uuid REFERENCES identity.delegation_consents(id),
 profile_version integer NOT NULL CHECK (profile_version=1),
 authorization_basis text NOT NULL CHECK (authorization_basis='user_consent'),
 CHECK (authorization_basis<>'user_consent' OR consent_id IS NOT NULL),
 binding_id uuid NOT NULL,
 version integer NOT NULL,
 subject uuid NOT NULL REFERENCES identity.users(id),
 scopes text NOT NULL CHECK (scopes<>''),
 authority_mode text NOT NULL CHECK (authority_mode='fresh_parent'),
 -- Provenance, not a one-parent runtime binding. H is not tied to a parent JTI.
 -- Do not FK to transient authorization_codes: normal code GC is not revocation.
 source_authorization uuid NOT NULL,
 revoke_csrf_hash text,
 revoke_session_hash text,
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 epoch text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(binding_id,version) REFERENCES identity.delegation_binding_versions(binding_id,version)
);
CREATE TABLE identity.delegation_intents (
 id uuid PRIMARY KEY,
 binding_id uuid NOT NULL,
 version integer NOT NULL,
 data jsonb NOT NULL CHECK (jsonb_typeof(data)='object'),
 csrf_hash text,
 grant_id uuid REFERENCES identity.delegation_grants(id),
 revoked boolean NOT NULL DEFAULT false,
 expires_at timestamptz NOT NULL,
 epoch text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(binding_id,version) REFERENCES identity.delegation_binding_versions(binding_id,version)
);
CREATE TABLE identity.delegation_proofs (
 id uuid PRIMARY KEY,
 binding_id uuid NOT NULL REFERENCES identity.delegation_bindings(id),
 grant_id uuid NOT NULL REFERENCES identity.delegation_grants(id),
 snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot)='object'),
 assertion_hash text NOT NULL UNIQUE,
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 revoked_at timestamptz,
 epoch text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX delegation_proofs_grant ON identity.delegation_proofs(grant_id);
CREATE TABLE identity.delegation_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 request_id text NOT NULL,
 binding_id uuid REFERENCES identity.delegation_bindings(id),
 action text NOT NULL,
 actor text NOT NULL,
 metadata jsonb NOT NULL,
 epoch text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);

-- The existing application role owns directional-trust administration. The
-- delegation fence locks these same rows and must use the same runtime grants.
GRANT SELECT, INSERT, UPDATE ON identity.cross_org_trusts TO clavex;
GRANT SELECT, INSERT ON identity.cross_org_trust_versions TO clavex;
