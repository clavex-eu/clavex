SET LOCAL lock_timeout = '3s';
CREATE TABLE identity.issuance_authorities (
 org_id uuid NOT NULL,
 id uuid NOT NULL,
 user_id uuid,
 offer_id uuid,
 wallet_grant_id uuid UNIQUE,
 code_id uuid UNIQUE,
 policy_revision text NOT NULL CHECK (policy_revision <> ''),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 activated_at timestamptz,
 revoked_at timestamptz,
 exhausted_at timestamptz,
 PRIMARY KEY (org_id,id),
 UNIQUE (org_id,offer_id),
 FOREIGN KEY (org_id,user_id) REFERENCES identity.users(org_id,id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
 FOREIGN KEY (org_id) REFERENCES identity.organizations(id) ON DELETE CASCADE,
 CHECK (offer_id IS NOT NULL OR code_id IS NOT NULL),
 CHECK (wallet_grant_id IS NULL OR offer_id IS NOT NULL),
 CHECK (expires_at > issued_at)
);
CREATE INDEX issuance_authorities_expiry ON identity.issuance_authorities(expires_at);
CREATE INDEX issuance_authorities_subject ON identity.issuance_authorities(org_id,user_id);

CREATE TABLE identity.issuance_access (
 org_id uuid NOT NULL,
 binding_hash bytea NOT NULL CHECK (octet_length(binding_hash)=32),
 authority_id uuid NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY (org_id,binding_hash),
 FOREIGN KEY (org_id,authority_id) REFERENCES identity.issuance_authorities ON DELETE CASCADE
);
CREATE INDEX issuance_access_owner ON identity.issuance_access(org_id,authority_id);
CREATE INDEX issuance_access_expiry ON identity.issuance_access(expires_at);

CREATE TABLE identity.issuance_terms (
 org_id uuid NOT NULL,
 authority_id uuid NOT NULL,
 term_id uuid NOT NULL,
 configuration_id uuid NOT NULL,
 dataset_ref bytea NOT NULL CHECK (octet_length(dataset_ref)=32),
 credential_identifier text,
 capacity integer NOT NULL CHECK (capacity > 0),
 reserved integer NOT NULL DEFAULT 0 CHECK (reserved >= 0),
 fulfilled integer NOT NULL DEFAULT 0 CHECK (fulfilled >= 0),
 PRIMARY KEY (org_id,authority_id,term_id),
 UNIQUE (org_id,authority_id,configuration_id,dataset_ref),
 UNIQUE (org_id,authority_id,credential_identifier),
 FOREIGN KEY (org_id,authority_id) REFERENCES identity.issuance_authorities ON DELETE CASCADE,
 CHECK (fulfilled <= capacity - reserved),
 CHECK (credential_identifier IS NULL OR credential_identifier <> '')
);

CREATE TABLE identity.issuance_requests (
 org_id uuid NOT NULL,
 authority_id uuid NOT NULL,
 request_id uuid NOT NULL,
 mode text NOT NULL CHECK (mode IN ('immediate','final_batch','legacy_batch','deferred')),
 replay_digest bytea NOT NULL CHECK (octet_length(replay_digest)=32),
 deferred_id uuid UNIQUE,
 state text NOT NULL CHECK (state IN ('reserved','committed','cancelled','uncertain')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 resolved_at timestamptz,
 PRIMARY KEY (org_id,authority_id,request_id),
 UNIQUE (org_id,authority_id,replay_digest),
 FOREIGN KEY (org_id,authority_id) REFERENCES identity.issuance_authorities ON DELETE CASCADE,
 CHECK ((mode='deferred') = (deferred_id IS NOT NULL)),
 CHECK ((state IN ('committed','cancelled')) = (resolved_at IS NOT NULL))
);
CREATE INDEX issuance_requests_recovery ON identity.issuance_requests(created_at)
 WHERE state IN ('reserved','uncertain');

CREATE TABLE identity.issuance_slots (
 org_id uuid NOT NULL,
 authority_id uuid NOT NULL,
 request_id uuid NOT NULL,
 ordinal integer NOT NULL CHECK (ordinal > 0),
 term_id uuid NOT NULL,
 issued_id uuid UNIQUE,
 PRIMARY KEY (org_id,authority_id,request_id,ordinal),
 FOREIGN KEY (org_id,authority_id,request_id) REFERENCES identity.issuance_requests ON DELETE CASCADE,
 FOREIGN KEY (org_id,authority_id,term_id) REFERENCES identity.issuance_terms ON DELETE CASCADE
);
CREATE INDEX issuance_slots_term ON identity.issuance_slots(org_id,authority_id,term_id);
