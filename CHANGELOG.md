# Changelog

## 3.1.2 — Maintenance

See [compatibility and upgrade notes](docs/release/3.1.2.md). Clavex 3.2.2 remains recommended.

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
