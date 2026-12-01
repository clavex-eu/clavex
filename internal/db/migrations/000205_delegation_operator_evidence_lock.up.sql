-- Operator receipt validation and transition must observe the same locked
-- fence. Do not grant direct UPDATE on private control tables to operators.
CREATE FUNCTION identity.delegation_operator_lock(i uuid)
RETURNS TABLE(lineage uuid, epoch text, state text, changed_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,identity,pg_temp AS $$
BEGIN
 RETURN QUERY SELECT f.lineage,f.epoch,f.state,f.changed_at
 FROM identity.delegation_fences f WHERE f.installation_id=i FOR UPDATE;
END $$;
REVOKE ALL ON FUNCTION identity.delegation_operator_lock(uuid) FROM PUBLIC,clavex,clavex_delegation_runtime;
GRANT EXECUTE ON FUNCTION identity.delegation_operator_lock(uuid) TO clavex_delegation_operator;
