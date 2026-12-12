-- Shared prerequisite: trusted pg_trgm, installed by a migration authority.
-- An administrator may preinstall it in a dedicated extension schema instead.
-- Runtime roles need neither database CREATE nor extension ownership.
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;

-- Keep the existing ILIKE predicates, ordering and tenant filters unchanged.
-- One multicolumn GiST services all three OR branches; retain existing B-trees.
-- Ordinary transactional CREATE INDEX intentionally blocks writers until commit.
DO $search_index$
DECLARE
    extension_schema name;
BEGIN
    SELECT n.nspname INTO STRICT extension_schema
      FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pg_trgm';
    EXECUTE format(
        'CREATE INDEX idx_users_search_trgm ON identity.users USING gist (email %1$I.gist_trgm_ops(siglen=64), first_name %1$I.gist_trgm_ops(siglen=64), last_name %1$I.gist_trgm_ops(siglen=64))',
        extension_schema);
END
$search_index$;
