# Human session lifecycle

SP-04 distinguishes browser handles in shared Redis from refresh sessions in PostgreSQL. All nodes must use the same authoritative stores. Changes apply to the authenticated tenant and human subject. No blanket switch disables revocation.

| Operation | Browser and online enforcement | Refresh state |
|---|---|---|
| Verified voluntary change | Sign in again on every device, including this one. The portal returns to login. No current-session exception is enabled. | Revoke interactive and legacy human families. Preserve independently consented offline authority where allowed. |
| Administrative password replacement | Invalidate preceding account and SSO handles | Revoke associated human refresh rows and source delegation through the same SQL transaction |
| Recovery, required password update, existing account password replacement on invitation | Same as administrative replacement. A first invitation creates a new account. | Same as administrative replacement |
| Ordinary portal logout | Delete the current account and presented SSO handles. Other devices remain signed in. OIDC logout follows its separate confirmation and session rules. | Revoke linked interactive authority only. Preserve other sessions and independent grants. Unbound legacy families cannot be selectively identified. |
| All sessions for this subject, including the local session step in compromise response | Invalidate all tenant and subject browser generations | Revoke all associated human refresh rows and source delegation |
| Selected administrative or self-service revocation | A listed refresh session ID does not select a browser cookie. | Revoke the selected refresh record. The existing except operation selects refresh records only. |

During compromise response also revoke known exposed access credentials through their supported revocation operations. Review affected relying parties, other authentication factors and further credentials separately. This table does not promise a single operation that enumerates every live bearer token. Service accounts, Agent Tokens, API keys and workloads require separate authority.

A browser lookup must match the subject's current random generation. Missing generations or pre-upgrade cookies require sign-in. A scoped Redis marker blocks new browser saves during the final commit window, normally until cleanup and for at most one minute if cleanup fails. Redis failure while installing the marker aborts the SQL change. A SQL failure after invalidation can require another sign-in. Redis eviction can also cause sign-in. Do not restore stale sessions from a backup. Drain old processes and in-flight logins before switching versions. Rollback to readers unaware of generations requires first invalidating affected browser handles. Plan for reauthentication load.

Refresh rotation serializes predecessor consumption, successor creation and source lineage with reset and full subject revocation. A revoked family cannot be renewed through the ordinary online refresh flow. This does not cancel requests that have already passed authorization. Local handle invalidation takes effect at the next lookup. Cookies may remain on other devices. Offline JWTs can remain usable to expiry. Online revocation depends on checks for the particular credential. SSF and CAEP propagation, RP-initiated or back-channel logout, SAML and external IdP state depend on configuration and recipient processing. A local success is not a remote acknowledgement.


## Interactive refresh binding and upgrade boundary

Shared migration 227 adds durable subject fences, non-bearer browser lineages, pending handles stored as digests, authorization records and family bindings. PostgreSQL orders completion and revocation by subject. Redis still stores the live browser session. Both must validate on lookup. Database availability is required. There is no cross-store atomic commit. Require reauthentication when either record is absent. A restored Redis entry cannot replace the database check.

For account and SSO browser lineages the initial idle deadline equals the absolute one-hour and twelve-hour cutoff respectively. SQL checks both deadlines and tracks verified activity without extending the absolute limit. Do not infer a configurable sliding idle window. A code with obsolete authority cannot establish a fresh human family.

New human families require a binding. There is no independent offline grant creation path enabled by this change. A scope string does not prove consent. Legacy refresh credentials retain their remaining authority. The first valid rotation binds an unclassified family with a ceiling at the old expiry. Explicit offline grants require durable consent and a policy revision. Administrative replacement, recovery and full sign-out include all applicable human classes.

Drain every old reader, writer and pending login before applying migrations 226 through 230. Back up the authoritative database and verify restoration with the issuer keys. Check restricted grants, stop on dirty migration state and follow the migration recovery procedure. Start only compatible workers. Old browser handles require sign-in. Drain outstanding code exchanges before cutover. Notify unattended clients about the legacy password-change rule. No historical scope-based backfill is supported.

Do not roll back to an older enforcer on live upgraded data. Prefer forward recovery. Keep traffic isolated after restoring data until the latest revocations, outstanding holds, pending operations and sequence high-water marks have been reconciled. Discard unverifiable browser state and require sign-in. Do not infer refresh revocation from Redis deletion.

The IdP omits its placeholder SingleLogoutService from newly generated metadata. Refresh cached metadata and review SP logout settings before rollout. Existing SP endpoint configuration and the compatibility route remain. Do not infer remote logout from the route returning success.
