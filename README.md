# Clavex

<!-- Historical profile counts are generated from the named snapshot in CONFORMANCE.md. -->
**Historical OpenID Foundation suite snapshot** (3 November 2026, 20 selected plans): 609 automatic passes, 72 manual approvals, 6 warnings, 30 upstream skips, 0 failures and 0 not run. See the [versioned results](CONFORMANCE.md) and [3.1.0 capability scope](https://docs.clavex.eu/reference/verification.html#release-310). The suite run predates 3.1.0 and establishes no official certification.

[![Historical Suite snapshot](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-badge.json)](CONFORMANCE.md#summary)
[![Historical Baseline DPoP](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-fapi-badge.json)](CONFORMANCE.md#summary)
[![Historical Baseline mTLS](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-mtls-badge.json)](CONFORMANCE.md#summary)
[![Historical Baseline JARM](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-jarm-badge.json)](CONFORMANCE.md#summary)
[![Historical FAPI Final DPoP](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-fapi-final-dpop-badge.json)](CONFORMANCE.md#summary)
[![Historical FAPI Final mTLS](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-fapi-final-mtls-badge.json)](CONFORMANCE.md#summary)
[![Historical FAPI Message Signing Final](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-fapi-message-signing-final-badge.json)](CONFORMANCE.md#summary)
[![Historical FAPI-CIBA Poll](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-ciba-badge.json)](CONFORMANCE.md#summary)
[![Historical HAIP SD-JWT issuer](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-haip-badge.json)](CONFORMANCE.md#summary)
[![Historical OID4VCI issuer](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-oid4vci-badge.json)](CONFORMANCE.md#summary)
[![Historical Federation OP (alpha suite)](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fclavex-eu%2Fclavex%2Fmain%2Fconformance-federation-badge.json)](CONFORMANCE.md#summary)

The separate [29 October OID4VP and pre-authorized OID4VCI evaluation](docs/reviews/wallet-conformance-2026-10-29.json) used selected SD-JWT VC cases. The combined record contains 17 PASSED, 1 REVIEW and 2 FAILED. It is outside this badge baseline.

**Inspect version-scoped conformance results (not a blanket certification claim):** [versioned procedure and evidence](conformance/REPRODUCIBILITY.md).

**Clavex** is self-hosted, source-available identity and trust infrastructure for people, applications, workloads and digital credentials. The [Clavex 3.2.0 candidate](docs/release/3.2.0.md) combines OAuth 2.0 / OpenID Connect, SAML, passkeys, SCIM, privileged access and device identity with European national identity integration, OpenID Federation and explicitly governed machine and cross-organization flows.

> Built in Go. Operate the identity plane under your control, with explicit tenant boundaries, trusted counterparties and signing custody. External identity providers, delivery services and selected integrations retain their own operational dependencies.

**[Clavex 3.3.0](https://github.com/clavex-eu/clavex/releases/tag/v3.3.0)** is the recommended stable release. [Choose a maintenance line](docs/release/maintenance.md) · 3.1.4 active · 3.0.8 security maintenance.

---

## What's new in 3.1

- Outbound SCIM records durable delivery intents and checks the resource revision, recipient and outbound policy before each attempt. Recipients should handle duplicates after a lost response.
- Incremental projections account for late commits and use journal-backed checkpoints for replay and recovery. Core, Edge and Worker responsibilities remain in one standalone runtime.
- Audit V2 offers opt-in signed checkpoints, exact event membership, legal holds and guarded purge. Activation requires restricted roles, verification-key history, independently retained receipts, monitoring and reviewed operating procedures.
- The experimental WAG draft 02 receiver is opt-in and disabled by default. Scoped AgentRegistrar interoperability used an independent resource verifier. One-use SQL receipts limit replay. A stolen bearer assertion can still win its first redemption, and resource servers need dedicated verification. Production activation requires a separate security decision.
- Future shared migrations come from one canonical catalog and deterministic public export. Each distribution retains its own immutable history. The 3.1 upgrade reaches schema 225 and requires the safeguards below.

## Quick Start

Verify the [signed checksum manifest](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/SHA256SUMS) before using the [installer](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/install.sh) or [Compose file](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/docker-compose.minimal.yml). Review scripts before execution. Configure PostgreSQL, Redis, TLS, the public issuer and persistent key custody.

Official images are `ghcr.io/clavex-eu/clavex:3.3.0` and `ghcr.io/clavex-eu/clavex-frontend:3.3.0`. The console uses same-origin API URLs by default.

Community SCIM adds read-only inventory. Access reviews distinguish zero from unavailable counts and preserve drafts after a failed refresh. Data exports can report coverage and truncation per source. Legacy projections remain the default.

[Coordinated deployment](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/COORDINATED-DEPLOYMENT.md) covers the separately signed Linux AMD64 console and the IAM multi-platform index. The console overrides are supplemental files outside the signed IAM manifest. Linux ARM64 server binaries were tested under emulation. Helm remains RC with rendering checks only.

For the update from 3.2.6, follow the [upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/UPGRADE.md). Avoid mixed versions. Restart interrupted SAML logins at the service provider. Drain writers and back up the database, configuration and keys. Verify clean schema 231 before restoring traffic. For earlier lines, review their separate migration requirements. For Helm, inspect the rendered probes and apply the probe overlay together with retained values during the same upgrade.

Integrating an application? Follow the [OIDC and PKCE guide](https://docs.clavex.eu/quickstart/oidc.html). Existing application scaffolds are separate from server installation and still require an appropriately registered client.

Upgrading a listed public 1.x release or 2.0.0? Follow the [Clavex Legacy Upgrade and Migration Guide](https://docs.clavex.eu/releases/legacy-upgrade.html) to 3.2.3. Migration 217 invalidates legacy experimental PQC keys only. Drain old replicas. Mixed-version serving and forced schema rollback after native transition are unsupported. Snapshot recovery requires the matching configuration and KEK. Classical signing remains unchanged. From the qualified 3.2.3 checkpoint, apply the [3.2.4 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.2.4/UPGRADE.md). Then follow the [3.2.5 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.2.5/UPGRADE.md). Then follow the [3.2.6 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.2.6/UPGRADE.md). Then follow the [3.3.0 upgrade guide](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/UPGRADE.md).

---

## Features

### 🔐 Core IAM
| Feature | Notes |
|---|---|
| **OIDC / OAuth 2.0** | Auth Code + PKCE, Client Credentials, Device Flow, Refresh Token, Introspection, Revocation |
| **SAML 2.0** | SP-initiated SSO/SLO, IdP-initiated flow, JIT provisioning, encrypted assertions |
| **SCIM 2.0** | User/group provisioning and supported outbound SCIM synchronization; provider-specific mappings and permissions apply |
| **Multi-tenancy** | Organization-scoped issuers, client registries, identities and authorization; multi-organization production use requires a commercial licence |
| **Social / OIDC Federation** | Configured enterprise and social OAuth/OIDC providers, with explicit issuer, callback and lifecycle policy |
| **MFA** | TOTP (RFC 6238, QR endpoint) · SMS OTP · Email OTP · Passkeys · 10 one-time backup codes |
| **Passkeys + FIDO2** | WebAuthn Conditional UI (MediationConditional), FIDO MDS3 attestation catalog, per-org policy |
| **Groups & Roles** | Composite roles, group-to-role mapping, custom protocol mappers, admin delegation |
| **Session management** | Redis-backed sessions, concurrent session limit, device list, remote revocation |
| **Forward Auth Proxy** | Drop-in auth layer for nginx / Traefik / Caddy |
| **Impersonation** | Permission-controlled administrative impersonation with audit and existing restrictions |
| **Bulk Import** | CSV / JSON user import with password hashing |
| **LDAP** | Read-only LDAP directory connector with attribute mapping |

### 🇪🇺 EU Digital Identity
| Feature | Notes |
|---|---|
| **SPID** | SAML and registered-provider integration, stable local subjects and configured assurance; scheme registration requirements apply |
| **CIE** | Supported CIE OIDC integration, explicit enrollment/linking and opt-in JIT under tenant policy |
| **FranceConnect** | Configured national identity integration; scheme registration, assurance and attribute rules apply |
| **BundID** | German identity integration with configured provider registration and lifecycle policy |
| **Cl@ve** | Spanish identity integration using configured provider endpoints and approved registration |
| **DigiD** | Dutch identity integration; Logius admission and lawful use of attributes remain operator responsibilities |
| **itsme®** | Configured OIDC integration; provider agreement and actual assurance profile apply |
| **Sweden Connect** | SAML federation registration, metadata, signing custody and assurance policy |
| **OID4VCI** | OpenID4VCI 1.0 Final supported issuance profiles, proof and credential-format controls |
| **OID4VP** | OpenID4VP 1.0 Final supported DCQL, request/response, encryption and credential-validation profiles |
| **OpenID IDA** | Configured verified-identity claims and evidence; disclosure depends on the provider, requested claims and policy |
| **OpenID Federation** | Supported 1.1 Final OP/RP profiles, SQL trust authority, metadata policies, peer chains, Trust Marks, Resolve and Historical Keys |

### EU Identity Provider — Production Requirements

National adapters are implemented capabilities, not official approval to operate a service or an assertion that every national wallet is interoperable. Development and production access depend on each scheme's current registration process, approved metadata, certificates, assurance profile and permitted attributes. Do not assume that a sandbox is approval-free or that one provider's assurance labels map directly to another's.

SPID/CIE, FranceConnect, BundID, Cl@ve, DigiD, itsme and Sweden Connect retain their own authority and contractual requirements. See the [EuroID overview](https://clavex.eu/euroid.html) and [identity/federation guide](https://docs.clavex.eu/guides/federation.html). Internal credential issuance does not confer EUDI, national-wallet, PID-provider or qualified-trust-service status.

### 🏦 FAPI 2.0 / Open Banking
| Feature | Notes |
|---|---|
| **JAR** (RFC 9101) | Signed request objects; PAR endpoint |
| **PAR** (RFC 9126) | Pushed Authorization Requests; mandatory for FAPI 2.0 |
| **DPoP** (RFC 9449) | Sender-constrained access tokens; Redis jti anti-replay |
| **JARM** | JWT-secured authorization responses (signed + encrypted) |
| **mTLS** | Mutual TLS client authentication; certificate-bound tokens |
| **PKCE** | S256 code challenge; enforced for public clients |
| **CIBA Core Poll** | Configured client and approval channel. The client polls the token endpoint. |
| **FAPI-CIBA Poll** | Configured high-assurance Poll profile. Its historical suite result covers Poll only. |
| **HAIP issuer** | The historical HAIP plan evaluated a configured SD-JWT issuer. Generic mdoc issuance has separate evidence and does not qualify every HAIP/ISO mdoc requirement. |
| **Conformance** | See [CONFORMANCE.md](CONFORMANCE.md) for selected historical OIDF suite results |

### 🛡️ Threat Intelligence & Risk
| Feature | Notes |
|---|---|
| **Clavex Shield** | Composite 0–100 risk score: IP reputation, impossible travel, new country, datacenter ASN, new device, unusual hour |
| **Clavex Guard** | Adaptive lockout — low-risk fat-finger → 30 s; Tor exit node in new country → 60 min; per-org thresholds |
| **Breached Passwords** | HIBP k-anonymity check at login + per-org breach report |
| **Captcha** | hCaptcha / Cloudflare Turnstile per org; triggered by risk score |
| **GeoIP** | Country + ASN enrichment on every login event |
| **Login Intelligence** | Per-user login timeline; anomaly surface; impossible travel alerts |

### 🔑 Privileged Access (PAM)
| Feature | Notes |
|---|---|
| **JIT Access** | Time-boxed access requests with approval workflow |
| **Credential Vault** | AES-256-GCM encrypted secrets; one-shot checkout with audit |
| **Vault SSH CA** | HashiCorp Vault integration — ephemeral SSH certificates; no agent on endpoints |
| **Session Audit** | Privileged session audit events; not a claim of full terminal/video recording |

### 🔌 Device Identity (mTLS)
| Feature | Notes |
|---|---|
| **Device CA** | Vault PKI-backed mTLS certificate authority for IoT/machine fleets — separate CA and Vault mount from the SSH CA above |
| **Per-Device Bootstrap Secret** | One-time enrollment secret scoped to a single device, not a fleet-wide shared credential |
| **Self-Service Renewal** | Devices renew their own certificate over a dedicated mTLS listener; no operator or bootstrap secret involved |
| **Per-Certificate Revocation** | Revoke one compromised device's certificate instantly, independent of CA rotation |
| **Staged CA Rotation** | Dual-CA grace period rotation, mirroring the SSH CA's rotation workflow |

### ⚖️ Authorization
| Feature | Notes |
|---|---|
| **AuthZEN** | Tenant-scoped evaluation, ordered batches and subject attributes. PEPs must deny access on HTTP 503, timeout or indeterminate responses. Never reuse a previous allow or cached attributes to bypass a failed check. |
| **Fine-Grained AuthZ** | Built-in RBAC and policy evaluation. Optional relationship-based authorization uses a separately operated OpenFGA service for tuple, model and check operations. |
| **RBAC** | Role-based access control with composite roles and group mappings |
| **Policy Engine** | CEL-based policy expressions; visual policy editor; batch simulation |

### 📋 Compliance
| Feature | Notes |
|---|---|
| **GDPR Art.30 RoPA** | Article 30 Records of Processing Activities — REST API + admin UI |
| **NIS2 Art.21** | Evidence package export for incident reporting |
| **DSAR** | Complete personal data export per user (Data Subject Access Request) |
| **ACID Event Store** | Append-only `entity_events` table; actor attribution; point-in-time reconstruction |
| **Clavex Ledger** | SHA-256 Merkle-hash chain over audit batches; RS256-signed; offline verifiable |
| **Lifecycle Rules** | Automated user lifecycle: dormancy → warning → disable → delete |
| **Access Reviews** | Scheduled campaign review of role/group assignments with approve/revoke decisions |
| **Entity Review** | Periodic review campaigns for clients, groups, and roles |

### 🏢 B2B / ISV / Multi-tenant SaaS
| Feature | Notes |
|---|---|
| **Cross-Org Trust** | Directional trust and restricted/governed token exchange between organizations in one installation; approvals, ownership, audiences and scopes remain enforced |
| **App Families** | Group apps for shared SSO session across a product suite |
| **Domain Enrollment** | `@company.com` email auto-joins users to the right org |
| **Self-Serve Admin Portal** | IT admins configure SSO, SCIM, domains, MFA autonomously |
| **Custom Login** | Per-org branded HTML login page; live preview; instant revert |
| **Per-Tenant Rate Limits** | Redis sliding-window rate limits per org on login + token endpoints |
| **SCIM Push** | Push user/group changes to downstream SaaS apps |
| **WS-Federation** | Supported WS-Fed integration; Business/Enterprise entitlement required for new authentication and issuance |

### 🤖 AI-Ready / Agentic Identity
| Feature | Notes |
|---|---|
| **Agent Tokens** | Supported user-delegated agent profiles carry documented delegated_by / agent_id attribution; not a claim about all OAuth or machine tokens |
| **MCP OAuth AS** | OAuth 2.0 Authorization Server for Model Context Protocol servers |
| **AI flow step** | `ai_decision` step injects real-time AI risk scoring into any login flow |
| **Service Accounts** | First-class M2M identities with `last_used_at` tracking and scope constraints |

### Workload Identity and Governed Delegation

| Feature | Notes |
|---|---|
| **NHI / workload federation** | Typed machine principals, service accounts, constrained credentials and configured external workload trust; no implicit administrative authority |
| **SPIFFE / SPIRE** | JWT-SVID and X.509-SVID client authentication under explicit policies; SPIRE remains external infrastructure. See [supported OAuth flows](https://clavex.eu/blog/spiffe-oauth-workload-api-authorization.html) |
| **Governed delegation** | Explicit bilateral approval, user consent, durable revocation and segregated recovery within the supported profile. See [trust boundaries](https://clavex.eu/blog/cross-organization-federation-trust.html) |
| **Experimental profiles** | SPIFFE WIT and Wallet Federation draft 06 are opt-in and default-disabled; they are not blanket interoperability or certification claims |

### 📡 Event Streaming
| Feature | Notes |
|---|---|
| **SSF / CAEP / RISC** | Push `session.revoked`, `credential-change`, `token-claims-change` to connected apps in real time |
| **CAE Token Push** | Continuous-access event delivery; receiving applications must enforce the supported events and their local session policy |
| **Webhooks** | Async HTTP fan-out with retry + delivery log |
| **MQTT** | Native IoT/embedded event sink |
| **Kafka** | Direct Kafka producer for SIEM and analytics pipelines |
| **SIEM sinks** | Native Splunk HEC, Elastic ECS and Microsoft Sentinel integrations under Business/Enterprise entitlement; other external consumers may use supported webhooks |

### 🧰 Developer Experience
| Feature | Notes |
|---|---|
| **create-clavex-app** | Next.js / React application scaffold; configure the registered client, callback and deployment |
| **Prometheus / OTel** | Per-org login counters, token-issue rates, risk-score histograms, HTTP latency |
| **SBOM** | Published release-specific SBOMs and notices; a software inventory does not establish CRA certification or regulatory compliance |
| **Login Flows** | Visual no-code login flow builder — attribute checks, MFA gates, IP risk, claim enrichment |
| **Actions V2** | Event hooks (JavaScript) on any user / auth API event |
| **Onboarding Wizard** | Step-by-step guided setup for new orgs |

---

## Architecture

```
cmd/server/          — binary entrypoint (Echo)
internal/
  config/            — YAML + env config loader
  db/migrations/     — ordered SQL migrations (golang-migrate)
  handler/           — Echo HTTP handlers (one file per domain)
  middleware/        — JWT auth, per-org rate limiting, request logging
  models/            — shared Go structs (no ORM)
  oidc/              — OIDC/OAuth 2.0 protocol logic (JAR, PAR, DPoP, JARM, PKCE)
  oid4w/             — SD-JWT-VC, OID4VCI, OID4VP (eIDAS 2.0)
  repository/        — pgx query layer (one file per domain)
  saml/              — SAML 2.0 SP/IdP helpers
  spid/              — SPID SP (SAML2 + XML-DSig, configured providers)
  cie/ bundid/ franceconnect/ digid/ itsme/ eidas/  — EU eID connectors
  session/           — Redis session store
  audit/             — CloudEvents dispatcher + retention worker
  fga/               — Fine-Grained Authorization (OpenFGA-compatible)
  shield/            — Risk scoring engine
  gdpr/              — Art.30 RoPA + DSAR
  federation/        — OpenID Federation resolution, policy and trust evidence
  ssf/               — SSF / CAEP / RISC streams
  webhook/           — Async webhook fan-out
  scim/              — SCIM 2.0 server
  scimpush/          — SCIM Push to downstream apps
  forwardauth/       — Reverse proxy forward-auth
  worker/            — background jobs (PAM credential rotation, MDS3 sync)
frontend/            — Vite + React + Tailwind admin console
keys/                — RSA signing keys (gitignored)
```

---

## Ecosystem

Published companion components retain their own versioning and licences:

| Component | Version | Source / distribution |
|---|---|---|
| Server / console | 3.3.0 / 3.3.0 | Recommended stable |
| Go SDK | 0.5.0 | [clavex-sdk-go](https://github.com/clavex-eu/clavex-sdk-go) |
| Node SDK | 2.0.0 | [@clavex/sdk](https://www.npmjs.com/package/@clavex/sdk) |
| React SDK | 1.1.1 | [@clavex/react](https://www.npmjs.com/package/@clavex/react) |
| Terraform provider | 0.4.0 | [Registry](https://registry.terraform.io/providers/clavex-eu/clavex/latest) · [source](https://github.com/clavex-eu/terraform-provider-clavex) |
| Helm chart | 0.3.3-rc.330 | [Release candidate](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/clavex-0.3.3-rc.330.tgz) |
| Kubernetes Operator | 0.2.0 | [clavex-operator](https://github.com/clavex-eu/clavex-operator) |
| Examples | Repository-specific | [clavex-examples](https://github.com/clavex-eu/clavex-examples); inspect each example's requirements and licence |

Management SDKs and Terraform use independently authorized management credentials. Ordinary OAuth access tokens and SPIFFE credentials are not automatically administrator credentials. See [automation authentication](https://docs.clavex.eu/reference/automation.html).

---

## Configuration

Bootstrap configuration is described in `config.example.yaml` and the [installation guide](https://docs.clavex.eu/quickstart/docker.html). Use the actual keys, including `database.mode`, `database.dsn`, `redis.addr`, `auth.issuer_base`, `auth.signing_key_file` and a securely provisioned `auth.admin_secret`. Production needs a stable issuer, TLS, durable database/Redis state and preserved signing/KEK custody. Do not reuse example passwords or change custody settings casually.

Configuration is not exclusively a startup YAML file: supported administration policies, provider registrations and federation trust authority also live in SQL and are changed through authorized APIs. Preserve inherited versus organization-specific configuration and revision checks. Use the documented environment overrides for the selected settings.

---

## Development

```bash
go test ./...                         # run tests
air                                   # hot reload (requires github.com/air-verse/air)
cd frontend && npm install && npm run build
make build                            # Go binary → bin/clavex

make migrate-up                       # apply all pending migrations
make migrate-down                     # roll back one migration
make migrate-status                   # show current state
```

---

## Deployment

### Docker Compose (recommended for staging)

```bash
docker compose up -d
```

### Containers

Use the official versioned backend and frontend images listed above with the documented database, Redis, configuration and persistent key mounts. The public Compose path can also build from source; it is not evidence that every historical installation required a registry pull. Avoid unqualified `clavex-eu/clavex` references, which resolve to Docker Hub rather than the official GHCR package.

### Kubernetes

A Helm chart is in `helm/clavex/`. For managed deployments contact [sales@clavex.eu](mailto:sales@clavex.eu).

Use the [Helm image overlay](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/helm-images-3.3.0.yaml) with the matching RC chart. For the AMD64 console, use the [separate console override](https://github.com/clavex-eu/clavex/releases/download/v3.3.0/COORDINATED-DEPLOYMENT.md). Check the release provenance for the build revision and its correspondence to the tagged source.

The distroless backend has no in-container healthcheck executable. Probe `/healthz` (liveness) and `/readyz` (database readiness) from the host or monitoring system, for example `curl --fail http://127.0.0.1:8080/readyz` where the service is bound locally. Compose container state alone is not readiness. The installer retains its host-side liveness wait; Helm uses Kubernetes HTTP probes. No shell or HTTP client is added to the backend image.


---

## Service Status

Live uptime monitoring: **[status.clavex.eu](https://status.clavex.eu)**

Powered by [Upptime](https://upptime.js.org) — checks every 5 minutes, incidents tracked as GitHub Issues in [clavex-eu/upptime](https://github.com/clavex-eu/upptime).

---

## Contributing

For the public distribution, use the [issue tracker](https://github.com/clavex-eu/clavex/issues) to report defects or discuss a proposed change, and submit pull requests to that repository. Accepted product changes are reviewed in the canonical upstream before downstream adaptation. Repository-specific contribution guidance applies where supplied.

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/my-feature`)
3. Commit your changes ([Conventional Commits](https://www.conventionalcommits.org/))
4. Open a pull request against `main`

---

## License

Clavex is licensed under the **[Business Source License 1.1](./LICENSE)** (BSL 1.1).

| Scenario | Commercial license required? |
|---|---|
| Local development, staging, CI | ❌ No — always free |
| Production with **1 organisation** | ❌ No |
| Production with **2+ organisations** | ✅ Yes |

Contact [sales@clavex.eu](mailto:sales@clavex.eu) or see [clavex.eu/pricing](https://clavex.eu/pricing).

BSL 1.1 includes an "Additional Use Grant Date": **4 years after each version's release date** the code becomes Apache 2.0 automatically.

---

## API Reference

The management API is rooted at `/api/v1`. Browser administration uses its supported session and CSRF controls; automation uses separately authorized management credentials under route-specific permissions and tenant scope. Public discovery and OAuth/credential protocol endpoints have their own authentication contracts. An ordinary application access token is not automatically an administrator credential.

### Tenant-scoped public endpoints (`/:org_slug/...`)

| Method | Path | Description |
|---|---|---|
| GET | `/:slug/.well-known/openid-configuration` | OIDC discovery |
| GET | `/:slug/.well-known/jwks.json` | Public JWK Set |
| GET/POST | `/:slug/authorize` | Authorization endpoint; request/profile requirements apply |
| POST | `/:slug/token` | Token endpoint |
| POST | `/:slug/introspect` | Token introspection |
| POST | `/:slug/revoke` | Token revocation |
| GET/POST | `/:slug/userinfo` | UserInfo endpoint |
| GET | `/:slug/.well-known/openid-credential-issuer` | OID4VCI issuer metadata |
| POST | `/:slug/oid4vci/token` | Pre-authorized code token exchange |
| POST | `/:slug/oid4vci/credential` | Credential issuance (SD-JWT-VC) |
| POST | `/:slug/wallet/request` | Create OID4VP presentation request |
| GET | `/:slug/wallet/request/:id` | Fetch OID4VP request object |
| POST | `/:slug/wallet/response` | Submit OID4VP vp_token |

Full API documentation is available via the OpenAPI spec at `/api/v1/openapi.json`.

---

## Security

Please report vulnerabilities responsibly. See [SECURITY.md](SECURITY.md).

### Experimental post-quantum foundation

Clavex 3.1.1 uses Go 1.27.5 native `crypto/mldsa` for ML-DSA-65, encrypted seed custody and RFC 9964 AKP public JWKs. PQC is disabled by default; OAuth/OIDC signing remains classical. Historical experimental PQC keys are deliberately invalidated during the documented upgrade; classical keys are unaffected. Mixed-JWKS consumers require explicit compatibility testing.

Native HTTPS separately prefers TLS 1.3 `X25519MLKEM768` with classical fallback. This does not configure external ingress TLS or establish FIPS module validation, certification or regulatory compliance. See [PQC scope, upgrade and rollback limitations](docs/PQC-ROADMAP.md).
