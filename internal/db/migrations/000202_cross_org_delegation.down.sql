-- Destructive rollback removes authorisation history. Quarantine first and
-- invalidate/wait out all issued resource tokens; never restore as active.
DROP TABLE identity.delegation_events;
DROP TABLE identity.delegation_proofs;
DROP TABLE identity.delegation_intents;
DROP TABLE identity.delegation_grants;
DROP TABLE identity.delegation_consents;
DROP TABLE identity.delegation_binding_versions;
DROP TABLE identity.delegation_bindings;
