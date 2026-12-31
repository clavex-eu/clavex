# Choosing a Clavex server release

[Clavex 3.3.0](https://github.com/clavex-eu/clavex/releases/tag/v3.3.0) is the recommended stable release for new deployments. GitHub Latest and the server image channels latest and stable select this version. Pin the verified digest for deployment. Clavex 4.0 is in development and has no published release.

Community SCIM adds read-only inventory. Access reviews distinguish zero from unavailable counts and preserve drafts after a failed refresh. Data exports can report coverage and truncation per source. Legacy projections remain the default.

[Coordinated deployment](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/COORDINATED-DEPLOYMENT.md) covers the separately signed Linux AMD64 console and the IAM multi-platform index. The console overrides are supplemental files outside the signed IAM manifest. Linux ARM64 server binaries were tested under emulation. Helm remains RC with rendering checks only.

| Server release | Support | Public schema | Upgrade guide | Helm chart (RC) |
|---|---|---|---|---|
| [3.3.0](https://github.com/clavex-eu/clavex/releases/tag/v3.3.0) | Active, recommended | 231 | [From 3.2.6](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/UPGRADE.md) | 0.3.3-rc.330 |
| [3.2.6](https://github.com/clavex-eu/clavex/releases/tag/v3.2.6) | Maintenance | 231 | [From 3.2.5](https://github.com/clavex-eu/clavex/releases/download/v3.2.6/UPGRADE.md) | 0.3.2-rc.325 |
| [3.1.4](https://github.com/clavex-eu/clavex/releases/tag/v3.1.4) | Active | 225 | [From 3.1.3](https://github.com/clavex-eu/clavex/releases/download/v3.1.4/UPGRADE.md) | 0.2.2-rc.314 |
| [3.0.8](https://github.com/clavex-eu/clavex/releases/tag/v3.0.8) | Security maintenance | 217 | [From 3.0.7](https://github.com/clavex-eu/clavex/releases/download/v3.0.8/UPGRADE.md) | 0.2.2-rc.307 |

On 3.0.8, allow for the historical shutdown exit code 1 when evaluating termination logs.

## Staying on a maintenance line

1. Download the matching server, migrator and verification instructions from that release. Verify the signed checksums, statement and OCI manifest bundles. Match the architecture and source revision.
2. Check the existing public schema, database health and migration history against that line. Take a consistent backup and protect the configuration and signing keys. Drain workers. The patch upgrades listed above require no new migration. Use the existing migration authority separately from the runtime role.
3. For the matching Helm release candidate, apply the release's helm-images file to pin the matching backend. Do not mix the 3.2.x chart and its migration tooling into a maintenance installation. Use the signed checksum manifest to verify the matching Compose file and installer before use. For container installations, provision the signing key so that only the operator and the non-root service identity have the required access. Keep the existing key during upgrades.
4. Check configured issuer and proxy ranges, HTTPS sign-in, session continuity, profile editing and analytics. Verify maintenance, licensing and retention tasks independently of readiness. In case of failure drain the candidate workers and restore the preceding matching binary and configuration on the unchanged schema.

Self-service updates accept first_name and last_name only. Administrative edits stay in the administrative workflow. Audit analysis uses bounded read models for the current tenant. Keep ingress protections in place during Redis outages. External CIE provider interoperability requires separate qualification.

## Moving to the recommended line

For the listed 1.x releases and 2.0.0, use the [Clavex Legacy Upgrade and Migration Guide](https://docs.clavex.eu/releases/legacy-upgrade.html). It covers public installations, restore checks and migration to 3.2.3. Contact support for an individual assessment if your deployment falls outside the tested profile. From the qualified 3.2.3 checkpoint, apply the [3.2.4 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.2.4/UPGRADE.md). Then follow the [3.2.5 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.2.5/UPGRADE.md). Then follow the [3.2.6 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.2.6/UPGRADE.md). Then follow the [3.3.0 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/UPGRADE.md).

Moving between lines is a separate upgrade. Do not restart older workers against a newer schema. Verify a supported starting version, serialized migration, backups, audit maintenance commissioning and forward recovery before switching lines. Do not assume a direct upgrade from every earlier version.

The [security policy](../../SECURITY.md) retains the original per-release transition windows, contractual commitments, ongoing handling of previously received reports and the 90-day retirement notice requirement. This update announces no retirement. Separately versioned components retain their own maintenance schedules.
