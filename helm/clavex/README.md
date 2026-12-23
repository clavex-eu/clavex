# Clavex Helm Chart

Self-hosted Identity & Access Management — OIDC, OAuth 2.0, SAML 2.0, SCIM 2.0,
FAPI 2.0, and the eIDAS 2.0 / EU Digital Identity Wallet stack.

Use chart 0.3.2-rc.324 with the matching helm-images-3.2.4.yaml overlay and verified 3.2.4 artifacts only after release approval. Pin the server and console separately. For retained values, apply the probe upgrade procedure in UPGRADE.md before admitting traffic.

For a matching candidate image, default init containers coordinate concurrent up operations through PostgreSQL. Use a direct database session. A waiting process needs a dedicated connection until admission. The existing migration driver still validates lineage, integrity and the clean version. Stop old writers before upgrading.

For least privilege, run one separate job with the migration owner and wait for successful completion. Set externalMigrator=true and use existingSecret with a restricted runtime DSN. Remove any conflicting CLAVEX_RUN_MIGRATIONS override. Never expose the migration DSN to restricted pods. Check rendered values before upgrading, especially if reusing existing probe overrides.

Startup checks that the HTTP server is listening after admission. Liveness uses /healthz. Readiness uses /readyz with SQL and Redis. Resume consumers only after a separate reconciliation of revocations and custody.

See [`values.yaml`](values.yaml) for the full, commented configuration surface.

## Post-Quantum TLS Transport

Clavex negotiates the hybrid post-quantum key-exchange group **`X25519MLKEM768`**
(classical X25519 + ML-KEM-768, NIST FIPS 203) for TLS 1.3, pinned explicitly in
`internal/crypto/tls.BuildServerTLSConfig`. This is the transport-layer
counterpart to the ML-DSA-65 token-signature work; the two are independent. See
[`docs/PQC-ROADMAP.md`](../../docs/PQC-ROADMAP.md) for the full picture.

**The TLS termination point determines whether PQC transport is active
end-to-end.** When an ingress/reverse proxy terminates TLS in front of Clavex,
the client-facing hop uses the *proxy's* TLS stack — so the proxy, not just
Clavex, must support the hybrid group.

### Recommended for PQC-ready deployments (Traefik)

- **Traefik Proxy ≥ v3.5** — `X25519MLKEM768` support was introduced in Traefik
  Proxy v3.5; earlier 3.x releases do not offer the hybrid group. The requirement
  that matters is the **proxy** version, not the Helm chart version.

  Verify the Traefik Proxy version actually running, independent of the Helm
  chart number:

  ```bash
  kubectl exec -it <traefik-pod> -- traefik version
  # or inspect the installed chart's bundled proxy version:
  helm show chart traefik/traefik | grep appVersion
  ```

  > **Note:** the Traefik Helm chart version (`traefik/traefik-helm-chart`, or a
  > repackaged `bitnami/traefik`) changes far more frequently than the Traefik
  > Proxy it bundles. Do not trust a chart number written in static documentation —
  > always confirm `appVersion` or the output of `traefik version` before
  > deployment.
- **Allow TLS 1.3 in the ingress `TLSOption`.** `X25519MLKEM768` is a TLS
  1.3-only group. A `TLSOption` with `maxVersion: VersionTLS12` **disables**
  post-quantum key exchange at the edge, regardless of Clavex's own
  configuration. For PQC-ready end-to-end transport, ensure the `TLSOption`
  serving the Clavex route permits TLS 1.3.

Without both conditions, Clavex still runs correctly — clients simply fall back
to classical key exchange at the edge, with no post-quantum protection on the
client-facing hop.

### Console runtime API origin

The console image defaults to relative `/api/v1` on its own origin. With the
chart Gateway routes, `/api/v1` on the console hostname routes to the backend;
assets and browser routes route to the frontend. An external ingress must apply
the same split. No host is compiled into the image.

For a separate API origin set `frontend.apiOrigin: https://api.example.test`
(container `CLAVEX_API_ORIGIN`). This is public configuration, never a secret.
Configure the backend's exact console CORS allowlist and appropriate secure
session cookies; the frontend setting grants no CORS or authentication authority.
HTTPS consoles reject HTTP API origins. Runtime configuration is external script
content from the same origin, not inline JavaScript; existing CSP must permit
`script-src 'self'` and explicitly allow any separate API in `connect-src`.
No wildcard CORS or CSP relaxation is introduced. Changing the environment
requires only a container start with the same image, not a rebuild.

## Schema 231 and audit operations

Drain old writers before upgrading. Keep the existing signing keys, enable a consistent PostgreSQL backup and retain the independent V2 lineage, head and retention fence. Use a single migration job with a separate owner DSN. For a database without a lineage record, validate the original public migration history before explicit admission. Verify clean version 231 before enabling runtime workers. Recover forward or restore a consistent database and external receipts with all writers stopped.

For Helm use an existingSecret with a restricted runtime DSN, disable startup migrations and set CLAVEX_RUN_MIGRATIONS=false. Keep provisioning, verifier and maintenance credentials out of pods and operator-managed application secrets. The minimal Compose installer generates a separate hexadecimal CLAVEX_RUNTIME_PASSWORD. For manual Compose upgrades add this secret to the protected .env, stop old writers, run the migrate service once, then runtime-init and the application. Do not start prior Compose files again. The isolated database must have no other users of the reserved clavex_app login.

The DBA provisions a fresh dedicated owner per database and a separate direct maintenance login. Commission exactly once in a trusted administration session using an unused role name. Never grant membership of the executor to anyone.

```sql
BEGIN;
CREATE ROLE audit_retention_executor NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
SELECT audit.install_retention_executor('audit_retention_executor');
GRANT USAGE ON SCHEMA audit TO audit_maintenance;
GRANT EXECUTE ON FUNCTION audit.maintain_retention(uuid) TO audit_maintenance;
INSERT INTO audit_integrity_control.operators VALUES ('audit_maintenance', :'tenant'::uuid);
COMMIT;
```

Use a dedicated verifier login with USAGE on audit and audit_integrity_control, SELECT on audit.integrity_checkpoints and SELECT, INSERT, UPDATE on audit_integrity_control.verified_heads only. The trusted verifier calls merkle.RecordVerifiedRetention with independently retained pins and trusted key history. Never derive trust from the snapshot itself. Restrict verifier access to the approved verification process. Never give either login access to change retention policy, holds or evidence source rows. Remove operator mappings before retiring a login.

Schedule SELECT audit.maintain_retention(:'tenant'::uuid) using a direct authorized login at READ COMMITTED without SET ROLE. This removes up to 500 eligible records per transaction. Legacy expiry uses organization policy. V2 additionally requires independently verified evidence and consumes the fence on successful deletion. Retain the new fence externally and reverify before another batch. Review audit_integrity_control.retention_runs for caller and committed counts. On a refusal check holds, signatures, recovery pins and pending sealing before retrying. Never bypass these controls. A pending legacy backlog is a maintenance alert independent of application readiness. Provision V2 sealing privileges separately where activated.
### Runtime credentials and upgrades

Prefer an independently managed namespace Secret via `existingSecret`. Supply the
same environment variable names used by the server, migration and seed jobs.
Keep sensitive inline settings empty. An inline AbuseIPDB key still creates
a supplemental Secret and the external Secret takes precedence for duplicate keys.
Reserve the name `<fullname>-runtime` for the chart when using inline credentials.

Inline credentials now render into a Kubernetes Secret. They remain in Helm
release state. Restrict access to Secrets and release history and enable encryption
at rest. Review prior ConfigMaps, retained revisions and rollback plans with
the custodian before upgrading. An upgrade does not rotate credentials or
erase old copies. Restart consumers after external Secret changes.
