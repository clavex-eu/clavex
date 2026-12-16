# Choosing a Clavex server release

[Clavex 3.2.2](https://github.com/clavex-eu/clavex/releases/tag/v3.2.2) is the recommended release for new deployments and upgrades. The server image channels latest and stable continue to select 3.2.2. Use a versioned digest for a controlled rollout.

| Server release | Use | Public schema | Upgrade notes |
|---|---|---|---|
| 3.2.2 | Active, recommended | 231 | [Current installation and upgrade guide](https://github.com/clavex-eu/clavex/blob/v3.2.2/docs/release/3.2.2.md) |
| [3.1.2](https://github.com/clavex-eu/clavex/releases/tag/v3.1.2) | Active line, for deployments remaining on 3.1.x | 225 | [From 3.1.1](https://github.com/clavex-eu/clavex/blob/v3.1.2/docs/release/3.1.2.md) |
| [3.0.5](https://github.com/clavex-eu/clavex/releases/tag/v3.0.5) | Security maintenance for deployments remaining on 3.0.x | 217 | [From 3.0.4](https://github.com/clavex-eu/clavex/blob/v3.0.5/docs/release/3.0.5.md) |

## Staying on a maintenance line

1. Download the matching server, migrator and verification instructions from that release. Verify the signed checksums, statement and OCI manifest bundles. Match the architecture and source revision.
2. Check the existing public schema, database health and migration history against that line. Take a consistent backup and protect the configuration and signing keys. Drain workers. The two patch upgrades above require no new migration. Use the existing migration authority separately from the runtime role.
3. For Helm chart 0.2.1, apply the release's helm-images file to pin the matching backend and retained frontend. Do not mix the 3.2.x chart and its migration tooling into a maintenance installation. Use the signed checksum manifest to verify the matching Compose file and installer before use. For container installations, provision the signing key so that only the operator and the non-root service identity have the required access. Keep the existing key during upgrades.
4. Check configured issuer and proxy ranges, HTTPS sign-in, session continuity, profile editing and analytics. Verify maintenance, licensing and retention tasks independently of readiness. In case of failure drain the candidate workers and restore the preceding matching binary and configuration on the unchanged schema.

Self-service updates accept first_name and last_name only. Administrative edits stay in the administrative workflow. Audit analysis uses bounded read models for the current tenant. Keep ingress protections in place during Redis outages. External CIE provider interoperability requires separate qualification.

## Moving to the recommended line

Moving between lines is a separate upgrade. Do not restart older workers against a newer schema. Verify a supported starting version, serialized migration, backups, audit maintenance commissioning and forward recovery before switching lines. Do not assume a direct upgrade from every earlier version.

The [security policy](../../SECURITY.md) retains the original per-release transition windows, contractual commitments, ongoing handling of previously received reports and the 90-day retirement notice requirement. This update announces no retirement. Separately versioned components retain their own maintenance schedules.
