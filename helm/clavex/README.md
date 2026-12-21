# Clavex Helm Chart

Self-hosted Identity & Access Management — OIDC, OAuth 2.0, SAML 2.0, SCIM 2.0,
FAPI 2.0, and the eIDAS 2.0 / EU Digital Identity Wallet stack.

```bash
helm upgrade --install clavex https://github.com/clavex-eu/clavex/releases/download/v3.0.1/clavex-0.2.1.tgz -f my-values.yaml
```

Chart 0.2.1 defaults backend and frontend tags to appVersion **3.0.1**.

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
