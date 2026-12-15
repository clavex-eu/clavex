SET LOCAL lock_timeout='3s';
-- Return a one-way correlation key only for a verified access-token tuple.
-- Keep runtime out of delegation_source_tokens, including family IDs.
CREATE FUNCTION identity.issuance_origin(o uuid,u uuid,j text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT sha256(uuid_send(source_authorization)) FROM identity.delegation_source_tokens
 WHERE jti=j AND org_id=o AND subject=u
$$;
REVOKE ALL ON FUNCTION identity.issuance_origin(uuid,uuid,text) FROM PUBLIC;
