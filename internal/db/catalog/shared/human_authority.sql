SET LOCAL lock_timeout = '3s';
CREATE SEQUENCE sessions.human_fence_ticket AS bigint NO CYCLE CACHE 1;

CREATE TABLE sessions.human_fences (
 org_id uuid NOT NULL,
 user_id uuid NOT NULL,
 all_floor bigint NOT NULL DEFAULT 0 CHECK (all_floor >= 0),
 interactive_floor bigint NOT NULL DEFAULT 0 CHECK (interactive_floor >= all_floor),
 PRIMARY KEY (org_id,user_id),
 FOREIGN KEY (org_id,user_id) REFERENCES identity.users(org_id,id) ON DELETE CASCADE
);

CREATE TABLE sessions.browser_lineages (
 org_id uuid NOT NULL,
 user_id uuid NOT NULL,
 id uuid NOT NULL,
 ticket bigint NOT NULL CHECK (ticket > 0),
 -- expires_at is the immutable absolute ceiling. Only verified activity can move idle expiry.
 expires_at timestamptz NOT NULL,
 last_verified_at timestamptz NOT NULL,
 idle_expires_at timestamptz NOT NULL,
 CHECK (last_verified_at < idle_expires_at AND idle_expires_at <= expires_at),
 revoked_at timestamptz,
 PRIMARY KEY (org_id,user_id,id),
 FOREIGN KEY (org_id,user_id) REFERENCES sessions.human_fences ON DELETE CASCADE
);
CREATE INDEX browser_lineages_expiry ON sessions.browser_lineages(expires_at);

CREATE INDEX browser_lineages_idle ON sessions.browser_lineages(idle_expires_at) WHERE revoked_at IS NULL;

CREATE TABLE sessions.human_authorizations (
 org_id uuid NOT NULL,
 user_id uuid NOT NULL,
 id uuid NOT NULL,
 client_id text NOT NULL CHECK (client_id <> ''),
 kind text NOT NULL CHECK (kind IN ('interactive','independent_offline','legacy_unclassified')),
 lineage_id uuid,
 origin_code_id uuid UNIQUE,
 ticket bigint NOT NULL CHECK (ticket > 0),
 consent_ref uuid,
 contract_revision text,
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 PRIMARY KEY (org_id,user_id,id),
 UNIQUE (org_id,user_id,id,client_id),
 FOREIGN KEY (org_id,user_id) REFERENCES sessions.human_fences ON DELETE CASCADE,
 FOREIGN KEY (org_id,user_id,lineage_id) REFERENCES sessions.browser_lineages ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
 CHECK ((kind='interactive') = (lineage_id IS NOT NULL)),
 CHECK (kind <> 'independent_offline' OR
        (consent_ref IS NOT NULL AND COALESCE(contract_revision,'') <> ''))
);
CREATE INDEX human_authorizations_session ON sessions.human_authorizations(org_id,user_id,lineage_id);
CREATE INDEX human_authorizations_expiry ON sessions.human_authorizations(expires_at);

CREATE TABLE sessions.human_family_bindings (
 org_id uuid NOT NULL,
 user_id uuid NOT NULL,
 client_id text NOT NULL,
 family_id uuid NOT NULL,
 authorization_id uuid NOT NULL,
 PRIMARY KEY (org_id,user_id,client_id,family_id),
 FOREIGN KEY (org_id,user_id,authorization_id,client_id)
 REFERENCES sessions.human_authorizations(org_id,user_id,id,client_id) ON DELETE CASCADE
);
CREATE INDEX human_binding_authority ON sessions.human_family_bindings(org_id,user_id,authorization_id,client_id);

CREATE TABLE sessions.pending_human_authorities (
 org_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE CASCADE,
 handle_digest bytea NOT NULL CHECK (octet_length(handle_digest)=32),
 ticket bigint NOT NULL CHECK (ticket > 0),
 client_id text NOT NULL,
 user_id uuid,
 lineage_id uuid,
 expires_at timestamptz NOT NULL,
 finished_at timestamptz,
 PRIMARY KEY (org_id,handle_digest),
 FOREIGN KEY (org_id,user_id) REFERENCES sessions.human_fences ON DELETE CASCADE,
 FOREIGN KEY (org_id,user_id,lineage_id) REFERENCES sessions.browser_lineages ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
 CHECK (lineage_id IS NULL OR user_id IS NOT NULL)
);
CREATE INDEX pending_human_expiry ON sessions.pending_human_authorities(expires_at);
CREATE INDEX pending_human_lineage ON sessions.pending_human_authorities(org_id,user_id,lineage_id);

ALTER TABLE sessions.authorization_codes ADD COLUMN human_binding_version smallint;
ALTER TABLE sessions.authorization_codes ALTER COLUMN human_binding_version SET DEFAULT 1;
ALTER TABLE sessions.refresh_tokens ADD COLUMN human_binding_version smallint;
ALTER TABLE sessions.refresh_tokens ALTER COLUMN human_binding_version SET DEFAULT 1;
