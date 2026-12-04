# Experimental post-quantum foundation — Clavex 3.0

PQC is **experimental and disabled by default** (`auth.pqc_enabled: false`).
Clavex uses Go **1.27.4** `crypto/mldsa` for ML-DSA-65 (FIPS 204), hedged raw-message signatures with empty context, and encrypted 32-byte seed custody. This is implementation of a standardized algorithm, **not FIPS module validation or product certification**.

## Supported scope

With PQC explicitly enabled and a valid installation KEK, the server bootstraps a database-backed installation key and publishes its public JWK alongside classical keys. The sole external format is [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html): `kty=AKP`, `alg=ML-DSA-65`, unpadded base64url `pub`. New KIDs are SHA-256 AKP thumbprints over canonical `alg,kty,pub`. Private seeds are never published or exported as JWKs.

OAuth/OIDC token issuance, discovery algorithm lists, federation credentials and signing defaults remain classical. Registration in IANA does not imply client compatibility, negotiated use, or a protocol profile permitting ML-DSA. Some consumers (including jwx v2.1.6/v2.1.7) reject an entire JWKS containing AKP. Test all consumers before enabling PQC; there is no legacy public format switch or permissive parser workaround.

Keys use the existing `signing_keys` repository and AES-256-GCM installation KEK. Global bootstrap and scoped rotation use transactional authority locks. Public tenant resolution auto-provisions an organization key on first use by default; the existing disabled-auto-provision setting retains global fallback. This distribution policy is unchanged by the native transition. Rotation publishes only the current PQC public key; retired records do not imply signature-verification overlap. Private-key import/export, ML-DSA token signing, dual signing, negotiation, PQC X.509 product features and COSE profiles are outside this release.

```yaml
auth:
  pqc_enabled: false
  pqc_algorithm: ml-dsa-65
  # key_encryption_key: <existing secure installation KEK configuration>
```

PostgreSQL and the existing valid 32-byte KEK are required for enabled PQC; the classical backend need not itself be `db`.

## Incompatible experimental-key reset

This release deliberately invalidates historical experimental expanded ML-DSA keys. This exception does **not** apply to classical or other production credentials.

1. Back up the database and retain the original installation KEK securely. Drain **all old replicas** before migration/startup. A mixed-version serving rollout is unsupported.
2. Apply the native-seed migration. `pqc_key_format` distinguishes historical expanded records, invalidated tombstones and native seed records. No expanded-key-to-seed conversion exists.
3. Startup authenticates legacy encrypted material using the existing KEK, checks exact legacy family/purpose/format and expected length, and atomically expires it with an audit event. Unknown metadata, malformed material or authentication failure aborts; native corruption is never an auto-replacement request.
4. Even with PQC disabled, legacy invalidation runs, **without key generation**. The original KEK is required if historical legacy rows remain. Already invalidated records do not require re-decryption.
5. When enabled, native replacements are provisioned atomically for formerly active global/tenant scopes. Remembered pending scopes survive a disabled upgrade. Valid native records retain their keys, ciphertext and KIDs on repeated startup. Ordinary distribution-specific missing-tenant policies are unchanged.
6. Legacy KIDs, public keys and signatures cease to be usable. Historical ciphertext remains protected for provenance; it is neither selected nor published. SQL guards reject legacy writers and reactivation.

There is **no binary-only rollback** after invalidation/native creation. The down migration refuses this state. Restore a complete pre-upgrade database backup with its matching binary/configuration/KEK in an isolated recovery procedure if rollback is required; that deliberately restores pre-upgrade state. Never manually clear format guards, force migration numbers or reactivate tombstones. An unused migration (no invalidation or native creation) may be rolled back normally. No live installation transition is performed by implementation acceptance.

## FIPS execution settings

The Go API supports the current Go cryptographic module and the v1.26.0-or-later module selection. Its documented v1.0.0 module does **not** support ML-DSA; enabled PQC must fail rather than disabling FIPS restrictions. Verify the selected toolchain/module and `GODEBUG=fips140` setting in the deployment. No CMVP validation claim follows from these tests. The full current server/package initialization is not supported in `fips140=only`: Redis script initialization hashes scripts with SHA-1 and panics before OIDC initialization. This inherited application limitation is separate from the isolated native ML-DSA checks; do not claim full-server FIPS-only compatibility.

## Hybrid TLS is separate

Native HTTPS prefers TLS 1.3 `X25519MLKEM768` (IANA group 4588, RFC 10024), with classical fallback. This setting is independent of `pqc_enabled`, and does not configure an external ingress. Native negotiation tests do not establish an external proxy's group, universal browser interoperability, or post-quantum certificate authentication. TLS 1.2 remains the configured minimum.

## Future scope

Selected-profile ML-DSA token issuance requires separate algorithm policy, discovery/registration integration, signer/verifier dispatch, client/resource-server acceptance, transport-size budgets and downgrade protections. It is not enabled by changing a JOSE name. No delivery dates, regulatory compliance or EUDI certification are promised here.
