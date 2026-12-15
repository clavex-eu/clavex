# CIBA Poll test automation (SP-02)

Only the deployment operator can commission a run. Use an isolated test organization, synthetic accounts, confidential Poll clients and one trusted test harness. No tenant name, organization role, client registration or admin session activates automation. Do not mix real identities into the test organization.

## Provision a run

1. Seed the Core or FAPI-CIBA Poll plan as before. Record the test organization's UUID and the explicit CIBA client IDs, including the second client where used. Preserve client authentication, signed request objects, certificate binding and the original issuer.
2. Generate a fresh high-entropy secret (at least 32 random bytes, encoded as base64url). Put only the SHA-256 hex of the exact header text in operator-controlled YAML. Protect the original in the harness secret store. Use an absolute RFC3339 deadline within 24 hours. The following values are placeholders.

```yaml
auth:
  ciba_conformance:
    enabled: true
    org_id: "<test organization UUID>"
    client_ids: ["<first client>", "<second client>"]
    harness_sha256: "<64 hex characters>"
    expires_at: "<UTC deadline>"
```

3. Start the server with that configuration. An invalid enabled configuration, unavailable activation audit or unregistered client prevents activation and server startup. An omitted or disabled block is the ordinary default. Check the activation record before starting the suite.
4. Send `X-Clavex-CIBA-Harness` only over authenticated confidential transport on test `POST /{org_slug}/bc-authorize` and `POST /{org_slug}/ciba/automate` requests. Preserve the suite approval URL substitutions `auth_req_id` and `action`. The pinned suite sends no custom harness header itself. Use a test-only ingress that independently authenticates the isolated suite workload, strips inbound copies and injects the secret only on these two requests. Never inject by URL, tenant name or caller-supplied forwarding headers alone. Disable query, header and payload logging. Do not change mTLS or assertion validation. If no such ingress is available, leave automation off.
5. Route creation, callback and polling to the same process. Each activation gets a fresh identifier in the opaque test request ID. Never rely on replica failover for a test run. Keep ordinary CIBA traffic unmarked.

| Mode | Admission and effect |
|---|---|
| Ordinary, with or without active run | Without the header, normal client authentication and user approval continue. The simulator cannot decide these requests. |
| Test | Normal client authentication plus the configured harness and tenant/client binding creates a marked request. Only that live activation can automate a pending unexpired request. Approval requires a resolved active local account. Simulator approval records and returns `acr="0"` (no assurance of user presence). For the second FAPI Poll client configure `acr_value` as the advertised string `0`. Forward the FAPI interaction ID unchanged. |
| Refused | Missing or invalid callback authority, wrong organization, stale run, used or expired request cannot commit a decision. |
| Closed | Marked transactions cannot be automated or redeemed under another activation. Existing issued tokens retain their ordinary lifetime. Ordinary requests remain independent. |

## Expire, disable or renew

Expiry closes admission automatically. To disable early, close the harness ingress, drain and stop every activated process, remove the block and restart with the default. File edits alone do not revoke a live run. In-flight operations admitted before shutdown drain before closure. Rotate the secret and configure a new deadline for renewal. Start fresh test transactions. Never import outstanding requests. Cleanup follows normal request expiration.

Use the existing audit retention policy for `ciba.conformance.*` events. Match activation, decision, refusal and closure by run ID and harness fingerprint. The decision audit commits with the database update. Refusals without a run, rejected startup and fallback records when audit storage fails use operational logs. Abrupt process loss can leave no graceful close record. Correlate with process history and the recorded deadline. No secret, raw request ID or login hint belongs in audit records.

## Local fault-injection regression

For TestCIBAWalletConcurrentAndTransactionalApproval only, set TEST_DATABASE_URL_FAULT_DDL to a disposable table-owner connection on the same isolated database. The test verifies its unique transaction before creating its scoped failure trigger. Use TEST_DATABASE_URL for setup and independent observation and TEST_DATABASE_URL_RUNTIME for application submission. Avoid exposing the DDL DSN to ordinary applications. Without a separate DDL connection the existing fixture must own its test table.
