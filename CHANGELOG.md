# Changelog

## 3.2.2 maintenance candidate

See [upgrade notes](docs/release/3.2.2.md) for self-service profile validation, scoped audit analysis, tenant traffic classes and CIE interoperability. Public schema remains 231.

## 3.2.0 candidate

Review the [upgrade procedure](docs/release/3.2.0.md) before rollout.

- Bind credential fulfillment to durable issuance authority and preserve unresolved signing operations.
- Isolate CIBA test automation and require explicit delegation for machine permissions.
- Fence interactive human authorizations on revocation and require fresh sign-in after password changes.
- Validate login presentation on the server and require explicit confirmation of access reviews.
- Harden signing, request processing and identity binding. Preserve native Go PQC and existing AuthZEN behavior.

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
