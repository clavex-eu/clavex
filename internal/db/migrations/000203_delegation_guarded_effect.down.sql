DROP FUNCTION identity.delegation_quarantine(uuid,uuid,text,jsonb);
DROP FUNCTION identity.delegation_recover(uuid,uuid,text,text,jsonb);
DROP FUNCTION identity.delegation_reopen(uuid,uuid,text,jsonb);
-- Offline downgrade only: stop and isolate ALL writers first.
-- Removing enforcement must not leave its runtime DML grants behind.
REVOKE ALL ON identity.delegation_bindings FROM clavex_delegation_runtime;
REVOKE ALL ON identity.delegation_binding_versions FROM clavex_delegation_runtime;
REVOKE ALL ON identity.delegation_consents FROM clavex_delegation_runtime;
REVOKE ALL ON identity.delegation_grants FROM clavex_delegation_runtime;
REVOKE ALL ON identity.delegation_intents FROM clavex_delegation_runtime;
REVOKE ALL ON identity.delegation_proofs FROM clavex_delegation_runtime;
REVOKE ALL ON identity.delegation_events FROM clavex_delegation_runtime;
DROP TRIGGER delegation_guard ON identity.delegation_bindings;
DROP TRIGGER delegation_no_truncate ON identity.delegation_bindings;
DROP TRIGGER delegation_commit_guard ON identity.delegation_bindings;
DROP TRIGGER delegation_guard ON identity.delegation_binding_versions;
DROP TRIGGER delegation_no_truncate ON identity.delegation_binding_versions;
DROP TRIGGER delegation_commit_guard ON identity.delegation_binding_versions;
DROP TRIGGER delegation_guard ON identity.delegation_consents;
DROP TRIGGER delegation_no_truncate ON identity.delegation_consents;
DROP TRIGGER delegation_commit_guard ON identity.delegation_consents;
DROP TRIGGER delegation_guard ON identity.delegation_grants;
DROP TRIGGER delegation_no_truncate ON identity.delegation_grants;
DROP TRIGGER delegation_commit_guard ON identity.delegation_grants;
DROP TRIGGER delegation_guard ON identity.delegation_intents;
DROP TRIGGER delegation_no_truncate ON identity.delegation_intents;
DROP TRIGGER delegation_commit_guard ON identity.delegation_intents;
DROP TRIGGER delegation_guard ON identity.delegation_proofs;
DROP TRIGGER delegation_no_truncate ON identity.delegation_proofs;
DROP TRIGGER delegation_commit_guard ON identity.delegation_proofs;
DROP TRIGGER delegation_guard ON identity.delegation_events;
DROP TRIGGER delegation_no_truncate ON identity.delegation_events;
DROP TRIGGER delegation_commit_guard ON identity.delegation_events;
DROP FUNCTION identity.delegation_close(uuid,uuid,text);
DROP FUNCTION identity.delegation_record_denial(uuid,uuid,jsonb);
DROP FUNCTION identity.delegation_enforce();
DROP FUNCTION identity.delegation_release(uuid,text);
DROP FUNCTION identity.delegation_finish(text,text,timestamptz);
DROP FUNCTION identity.delegation_begin(uuid,uuid,text,uuid,text,timestamptz);
ALTER TABLE identity.delegation_bindings DROP COLUMN installation_id;
DROP TABLE identity.delegation_operations,identity.delegation_fences,identity.delegation_fence_events;
-- Roles intentionally retained: they may have memberships in other databases.
-- Legacy grants are NOT restored automatically; a downgrade is not permission
-- to reactivate the old unsafe distributed-delegation profile.
