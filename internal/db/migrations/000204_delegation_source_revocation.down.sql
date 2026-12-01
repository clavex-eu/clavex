-- Offline downgrade only, under the existing stop-world runbook. Revocation
-- history is deliberately retained; downgrading does NOT authorize delegation.
REVOKE EXECUTE ON FUNCTION identity.delegation_source_guard(),identity.delegation_revoke_parent(text) FROM clavex_delegation_runtime;
DROP TRIGGER delegation_parent_guard ON identity.delegation_proofs;
DROP TRIGGER delegation_parent_commit_guard ON identity.delegation_proofs;
DROP FUNCTION identity.delegation_parent_guard();
DROP FUNCTION identity.delegation_parent_revoked(text);
DROP FUNCTION identity.delegation_source_guard();
DROP FUNCTION identity.delegation_revoke_parent(text);
-- Tables retained as durable security evidence. Re-upgrade needs explicit
-- maintenance reconciliation; no automatic deletion of revocation history.

DROP TRIGGER delegation_source_mutation ON sessions.authorization_codes;
DROP TRIGGER delegation_source_mutation ON sessions.refresh_tokens;
DROP TRIGGER delegation_register_code ON sessions.authorization_codes;
DROP TRIGGER delegation_refresh_revocation ON sessions.refresh_tokens;
DROP TRIGGER delegation_source_mutation ON identity.users;
DROP TRIGGER delegation_source_mutation ON identity.oidc_clients;
DROP TRIGGER delegation_source_mutation ON identity.organizations;
DROP FUNCTION identity.delegation_source_mutation();
DROP FUNCTION identity.delegation_register_code();
DROP FUNCTION identity.delegation_refresh_revocation();
DROP FUNCTION identity.delegation_register_refresh(text,text);
DROP FUNCTION identity.delegation_revoke_family(uuid);
-- Keep source lineage, family revocations and rotation provenance as evidence.

DROP FUNCTION identity.delegation_revoke_sources(uuid,uuid,text,uuid);
