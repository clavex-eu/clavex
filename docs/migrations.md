# Public migration admission for Clavex 3.2.0

Read the [upgrade and authorization changes](release/3.2.0.md) first. Public history is frozen through 217 and retains
its independent numbering, audit triggers and privileges. It is not the private
migration chain and must not be converted to one.

Drain old replicas and retain the supported complete pre-upgrade snapshot,
configuration and key-encryption keys before an upgrade. Do not mix migration or
serving versions. Apply migrations with the installation migrator role, then
start matching runtimes. Native experimental PQC transition rules from 217 remain
in force: no forced down after transition; rollback restores matching complete
software/data/configuration/KEKs, accounting for intervening writes.

The candidate `migrate plan` reports public lineage, frozen history SHA256 and
schema head without opening the database. For an existing clean 3.0.4/schema 217
installation, use its matching candidate migrator:

```
migrate up --admit-lineage public --from-version 217 --history-sha256 76e4315781b343008fbdff3541267430a34eeed97be502b492531f5b8311a307
```

The fingerprint identifies the public source history, not proof of what an old
installation executed. Admission also checks actual schema/profile invariants
under the migration lock. Older supported direct paths require their verified
fixtures; otherwise upgrade through the latest supported 3.0.x patch. Unknown or drifted predecessor states
require diagnosis. Fresh empty databases are recognized without legacy options.

With startup migrations disabled, runtime performs read-only admission. A
segregated runtime role needs existing application privileges plus SELECT on
public.schema_migrations, public.clavex_schema_lineage and
public.clavex_schema_changes and the profile-probe objects. Existing role clavex
receives journal SELECT; custom installation roles require explicit equivalent
grants by the operator. Do not grant journal writes or migration authority merely
to start a runtime. Run the migrator/admission step before starting the runtime.

Future shared SQL/contracts have one canonical definition and immutable numeric
mappings. Do not edit historical SQL or released plan entries. Only transactional
future changes are supported. A future change commits its receipt with its SQL;
engine dirty bookkeeping remains separate, so interruptions stop fail-closed.

After diagnosis with the exact selected plan and migration writers stopped:

* `migrate recover <version> <contract-sha256>` acknowledges only an exact dirty
  future entry whose committed receipt and postconditions prove completion.
* `migrate retry <version> <contract-sha256>` resets only an exact uncommitted
  future transaction, with no receipt and satisfied preconditions, to its prior
  mapped position. Rerun `migrate up` after addressing the failure cause.
* Historical dirty states have no atomic receipts: diagnose or restore a
  supported snapshot. Never copy a clean ledger over dirty state, use force or
  manually clear dirty flags.

Recovery actions retain actor, versions, contract hash and time. Once admitted,
the engine refuses rollback below 217. This infrastructure does not alter token,
key-custody, licensing, delegation or external recovery authority contracts.

## 3.1 user search prerequisite

See [PostgreSQL substring search prerequisites](database-search.md) for pg_trgm,
restricted migration/runtime roles, transactional index locking and recovery.
