# Changelog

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
