# Registered-client revocation contract

Maintainer-approved on 2026-12-02. This explicitly supersedes the historical B4 blanket no-effect rule for authenticated owners. It does not introduce another sender-proof protocol or ownership profile.

The URL tenant, active registration, token signature/issuer, issuer-owned OAuth client profile and stored refresh ownership remain authoritative. Resource audience, email, arbitrary claims and browser sessions do not establish ownership. Reserved NHI credentials and unsupported client authentication profiles remain separate.

| Registered admission method | Owned bearer tokens | Owned sender-constrained tokens |
| --- | --- | --- |
| client_secret_basic, including the legacy default | Revoke after successful registered authentication | Revoke; no additional token-bound proof |
| client_secret_post | Revoke after successful registered authentication | Revoke; no additional token-bound proof |
| private_key_jwt | Revoke after registered signature, audience and replay validation | Revoke; no additional token-bound proof |
| tls_client_auth | Revoke after verified TLS chain and registered certificate identity | Revoke; no additional token-bound proof |
| public none | Existing registered ownership behavior | Empty 200 with no effect on access or refresh authority |

A public client identifier alone proves no control over a sender key. Its sender-constrained revocation profile remains unsupported; the 200 response is not evidence that such a token was revoked. No unconditional RFC7009 compliance claim is made for that profile. Attestation and SPIFFE credentials are not additional revocation admission methods. mTLS admission requires an actual verified TLS peer; untrusted forwarded certificate headers are insufficient.

DPoP, mTLS and applicable attestation constraints during normal token use, refresh and resource access remain enforced independently. Registered client authentication and token-bound proof are distinct authorities. No keys, users or registrations are deleted by this policy.

Unknown, foreign, legacy-unowned or unsupported credentials have non-disclosing no-effect responses. Positive introspection caches never override current revocation authority. Unknown revocation state denies active introspection and UserInfo. Failed or unconfirmed authoritative mutations return failure, even if part of the revocation may already be durable; retry and reconcile rather than treating an error as proof of no mutation. Connector/SSF notifications remain best-effort, without an exactly-once or atomic distributed delivery guarantee.

The mounted API contract is [OpenAPI](../../internal/handler/spec/openapi.json). Applicable delegation source/family revocation fences and already-issued-token semantics are preserved. No new access-token registry is introduced.

References: [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html), [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html), [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html). This contract replaces the historical sender policy; it does not retroactively label unexecuted B4 fault or external interoperability tests PASS.

## Registration incarnation

The existing protected owner profile now also stamps `clavex_oauth_registration`
from the immutable authoritative SQL client creation time, at full precision.
It is assigned after mappers and reserved from override. It must equal the current
registered client's stamp. This fixes same-`client_id` reuse through the Admin API,
including recreation within the same second. It adds no competing ownership
profile or access-token registry. Legacy owner-profile tokens without the stamp
have no effect; normal token usage and expiry are unchanged. SQL-backed refresh
records must not predate the current registration. Sender rules above are unchanged.
