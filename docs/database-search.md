# PostgreSQL substring search prerequisite (3.1 candidate)

The owner selected one multicolumn GiST index with `gist_trgm_ops(siglen=64)`
over user email, first name and last name for M2.2 validation. Shared migration
`shared/user_substring_search` is mapped to218 independently in both current
plans. It is not a stable3.0.x change. Integration remains subject to M2.2 review.
Existing ILIKE predicates, tenant filters, wildcard behaviour, ordering and cursors
remain unchanged. Short/nonselective terms can use a sequential or ordered scan;
not every search is expected to use GiST.

Install the PostgreSQL `pg_trgm` extension package matching the server version
before migration. Managed PostgreSQL must permit this trusted extension. The
migration authority needs ownership of `identity.users` and schema DDL privileges.
If the extension is absent, it also needs database CREATE and CREATE on public;
no superuser grant is required for trusted pg_trgm. Alternatively an administrator
may preinstall pg_trgm in an approved schema; the migration resolves that schema
and qualifies its operator classes (the migrator needs USAGE on that schema). Do not relocate an existing extension just
for Clavex. Restricted runtime roles retain their existing privileges; do not grant
runtime superuser, database CREATE or migration ownership.

Use the selected distribution's normal migration/admission procedure. Historical
SQL and schema-217 baseline profiles are unchanged. Drain old application writers
and schedule a maintenance window: ordinary transactional CREATE INDEX holds a
write-blocking SHARE lock until the migration commits. Reads can continue. Its
storage, WAL, duration and lock wait depend on population and hardware. Provision
index/WAL headroom and monitor locks before upgrade. CREATE INDEX CONCURRENTLY is
not supported by this transactional catalog; do not substitute it manually.

GiST has no GIN pending list. Index insertions/splits and later VACUUM cleanup
add WAL and storage costs; the alternative GIN experiment is not the selected
implementation. Inserts,
search-field updates, bulk SCIM/directory provisioning and index cleanup
have storage/WAL/maintenance costs. Monitor them with existing PostgreSQL tooling;
no runtime retention, autovacuum, durability or pool setting is changed here.

Missing extension files, denied privileges, index collisions or interrupted SQL
fail the migration closed. Preserve the supported snapshot/configuration/KEK and
use the normal transactional receipt recovery/retry procedure; never force a clean
ledger or run old migration writers concurrently. A failed transactional payload
must not leave a usable partial search index. This change is not a 3.0.x backport.
