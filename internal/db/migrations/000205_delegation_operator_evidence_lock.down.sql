-- Offline operator-tool rollback only; runtime guards and denial history remain.
REVOKE ALL ON FUNCTION identity.delegation_operator_lock(uuid) FROM clavex_delegation_operator;
DROP FUNCTION identity.delegation_operator_lock(uuid);
