# Clavex Legacy Upgrade and Migration Guide

**Public distribution · 21 December 2026**

Use this guide for the listed public server releases only. For patch upgrades within a maintained line, see [Choosing a Clavex server release](https://github.com/clavex-eu/clavex/blob/main/docs/release/maintenance.md). If your installation cannot follow a tested path, contact support for an individual assessment before making changes. The [support policy](https://github.com/clavex-eu/clavex/blob/main/SECURITY.md) and existing commitments remain unchanged.

## Choose the route

For the public distribution, prefer the direct route to [Clavex 3.2.3](https://github.com/clavex-eu/clavex/releases/tag/v3.2.3) when the installation matches the tested profile below. Each tag in a row had its own installation, populated database, backup, restore, end-to-end migration and application checks. Shared schema numbers are only a reading aid. The database version is insufficient to identify a distribution or release.

| Source release | Clean source schema | Preferred target | Alternative tested on a separate restore |
|---|---:|---|---|
| 1.0.0, 1.1.0 | 169 | 3.2.3 | 1.8.0 → 2.0.0 → 3.2.3 |
| 1.2.0, 1.2.1, 1.2.2 | 171 | 3.2.3 | 1.8.0 → 2.0.0 → 3.2.3 |
| 1.3.0, 1.4.0, 1.4.1, 1.4.2 | 172 | 3.2.3 | 1.8.0 → 2.0.0 → 3.2.3 |
| 1.5.0 | 176 | 3.2.3 | 1.8.0 → 2.0.0 → 3.2.3 |
| 1.6.0 | 180 | 3.2.3 | 1.8.0 → 2.0.0 → 3.2.3 |
| 1.7.0, 1.7.1, 1.7.2 | 181 | 3.2.3 | 1.8.0 → 2.0.0 → 3.2.3 |
| 1.8.0 | 182 | 3.2.3 | 2.0.0 → 3.2.3 |
| 2.0.0 | 195 | 3.2.3 | 3.0.6 → 3.2.3 |

The 1.8.0 and 2.0.0 hops are optional technical steps. Never use withdrawn 3.2.0. Do not select an intermediate version as a substitute for the target security controls. The 3.0.6 hop was tested only within the listed 2.0.0 route. Keep intermediate databases isolated and run only the required migrators.

## Eligibility and preparation

1. Confirm the exact original tag and build, public lineage, clean migration ledgers, compatible extensions and grants. Resolve split, dirty, locally modified or unknown history before proceeding. Never force a version or change distribution lineage. The public history has a reserved gap at 170. Conversions between lineages are excluded.
2. Obtain the matching 3.2.3 server, migrator and verification materials. Verify checksums and signatures. Expect build 8237a585 and distribution tag 9d4c9ac8. Use the retained 3.2.1 console and the release image overlay if using RC chart 0.3.2-rc.323. Do not use the installation script over an existing deployment.
3. Rehearse on an isolated copy with equivalent data and protected configuration. Inventory policy settings, clients, key custody, active grants, external providers, audit retention, queues, licensing and entitlements. Determine the maintenance window from this rehearsal. Large installations can require significant backfill time.
4. Drain requests, stop writers and delivery workers, and record outstanding deliveries. Back up PostgreSQL, cluster roles, configuration, signing material and external secrets under separate custody. Restore into an empty isolated database and compare application data and role assignments before migration. Keep the original backup immutable.

## Controlled migration

Migration 217 invalidates legacy experimental PQC keys. Review signing configuration and key recovery before crossing this boundary. Do not mix old and new replicas. Use the approved migration identity and retain the runtime identity separately. Run one migration at a time per PostgreSQL cluster during provisioning of shared roles. Provision the expected extensions including pg_trgm. Inspect the 3.2.3 migrator's plan and independently compare the public history hash against the approved plan. Supply the database through protected configuration. Set VERIFIED_CLEAN_SCHEMA from the clean ledger and VERIFIED_PUBLIC_HISTORY_SHA256 from the verified 3.2.3 public migration plan. The expected history digest is `76e4315781b343008fbdff3541267430a34eeed97be502b492531f5b8311a307`. Use the following command forms for the 3.2.3 step.

```sh
migrate plan
migrate up --admit-lineage public --from-version "$VERIFIED_CLEAN_SCHEMA" --history-sha256 "$VERIFIED_PUBLIC_HISTORY_SHA256"
```

Set the admission position to the actual verified predecessor. For the direct path use the original schema. For the alternative use the migrator from each listed intermediate release with its ordinary up operation, verify a clean ledger and compare data after every step. Expect 182 after 1.8.0, 195 after 2.0.0 and 217 after 3.0.6. Use the explicit admission form for the first 3.2.3 upgrade of a pre-lineage database. Stop on any mismatch.

## Acceptance and recovery

Require clean schema 231, public lineage, admission boundary 217 and 14 completed contracts for 218–231. Recheck that an ordinary migration run has no work left. Compare organization settings, identity and credential records, role grants, delegated permissions, clients and audit records. Provision runtime grants using the reviewed release configuration. Use the same keys and issuer. Verify health and readiness separately, discovery, ordinary sign-in, client authorization, representative permissions, audit delivery and integration-specific operations before admitting traffic.

If any check fails, keep writers stopped. Preserve the failed state separately. Restore the original backup into a clean database, verify its original ledger and fingerprints, restore the matching configuration and keys and revalidate the original application before reopening service. Never point an older server at an upgraded database. Reconcile external effects and revocations separately. No reverse schema migration was qualified.

## Scope

Linux amd64, PostgreSQL 16.13, synthetic public data. Each sample covered an organization, a user, an administrative assignment, a custom permission, two registered clients, settings and a historical audit event. Application checks included discovery, opening the existing public client's authorization form, and ordinary login with a cookie and positive lifetime. Confidential client settings were compared at rest. Full token flows, production identity providers, external secret recovery, historical session continuity, complete audit archives, real delivery queues, load, cross-distribution conversions and zero downtime require additional installation-specific validation. The tests covered application data and selected functions. Validate your own integrations on an isolated restore before cutover.
