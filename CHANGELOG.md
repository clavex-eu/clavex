# Changelog

## 3.0.5 — Maintenance

See [compatibility and upgrade notes](docs/release/3.0.5.md). Clavex 3.2.2 remains recommended.

## 3.0.3 — Security maintenance candidate

- Update the server to Go 1.27.5 and x/net v0.64.0 for CVE-2026-97044,
  CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 and
  CVE-2026-97053. The x/net update requires x/crypto v0.60.0.
- Update Gorilla WebSocket to the upstream fix for GO-2026-6278
  (GHSA-w67g-5rqw-f597), which applies to MQTT audit sinks using WebSockets.

For an upgrade from 3.0.2, preserve the normal configuration, signing keys and
recovery snapshot, stop older migration writers, and replace the backend with the
published 3.0.3 artifact when available. Schema 217 and historical migrations are
unchanged. Helm 0.2.1 installations may select the 3.0.3 backend explicitly. Keep
the currently installed frontend when replacing only the backend.

The 3.0.3 migration driver and split-ledger reconciliation now share the
PostgreSQL advisory lock for the pinned ledger. Before upgrading, stop all
older server replicas, migration jobs and seed jobs that can write the
migration ledger. Keep those writers stopped until the patched migration
finishes. Older reconciliation code used a different lock and cannot safely
run alongside this upgrade.

## 3.0.2 — 2026-12-07

### Maintenance and upgrade precautions
- Reconcile historical split migration ledgers only under the existing migration
  advisory lock. Refuse either dirty ledger, contradictory rows and unsupported
  positions; never replace dirty state with a clean historical snapshot.
- Preserve clean forward reconciliation, explicit operator recovery behavior and
  SELECT-only no-change startup. Cancellation cannot leave a late repair running.
- Quiesce unpatched migration/startup processes before adoption. Do not clear dirty
  flags automatically or run old migration writers concurrently; investigate failed
  SQL and use the supported consistent snapshot recovery procedure when required.
- Historical migrations and schema 217, protocols, signing, licensing and tenant
  boundaries are unchanged. This does not backport the 3.1 M1 migration architecture.
- Public frontend dependency pins are unchanged: minimatch 11.0.10 was already
  included in 3.0.1; no dependency update is required for these advisories.
- Source installer and minimal Compose target backend 3.0.2 at the original public
  GHCR name. Helm 0.2.1 users select `image.tag=3.0.2`; no chart, SDK/provider or
  operator release is included.

## 3.0.1 — 2026-12-06

### Security
- Extend the existing outbound SSRF destination guard to reject non-global
  special-purpose IPv4/IPv6 ranges, including shared-address metadata targets.
  Apply the same restriction after DNS resolution and to mapped/NAT64 addresses;
  preserve globally reachable IANA exceptions and the explicit operator opt-in.
- OAuth/OIDC signing, federation trust, tenant permissions, licensing and
  database migration behavior are unchanged (schema 217).

### Installation
- Pin the source installer and minimal Compose backend image to 3.0.1.
- Existing Helm chart 0.2.0 is compatible: select `image.tag=3.0.1` and, when
  enabled, `frontend.image.tag=3.0.1`. No SDK, Terraform or Operator release.

## 3.0.0

See the [3.0.0 release notes](https://github.com/clavex-eu/clavex/releases/tag/v3.0.0).
