# Delegating machine access (SP-03)

The administrator approves a machine grant on behalf of an organization. Personal operational scopes of the administrator are irrelevant. A human platform superadministrator is the administrative root. Use that identity to assign these protected permissions via tenant admin roles or an explicitly tenant-scoped management API key. A delegated publisher or delegate cannot regrant protected permissions. Legacy blanket administration and unscoped machine keys do not confer these powers. Assign the complete ordinary role as well when moving a legacy administrator to delegated roles.

| Operation | Authority | Enforcement |
| --- | --- | --- |
| Agent Token issuance | users:write and agent_delegation:write | Active local owner, agent ID, tenant audience policy and delegated scope ceiling |
| Service Account creation, activation or explicit scopes | clients:write and service_delegation:write | Tenant and service scope ceiling |
| Service Account metadata, deactivation, rotation or deletion | clients:write | Omit scopes and activation when editing metadata. Rotation preserves principal and grant. Treat rotation as sensitive because the holder obtains the existing authority. |
| Local PAM and device CA agent operations | Valid tenant token and live record | Require matching owner, agent ID, issuer audience, local resource scope in both records, expiry and no revocation or external MCP binding |
| Other services | Resource owner | Verify signature, issuer, expiry, intended audience, principal, rights and resource policy. Keep tenant ACL and AuthZEN decisions separate from token requests. |
| Workload federation and registered OAuth clients | Existing trusted registration, client and assertion policies | No new grants through agent or service management. Keep assertion trust and replay checks. No human session inheritance. |

At issuance the current active human role assignments must explicitly cover both tokens, or the tenant key must carry both. Each class grant allows the class within its tenant unless further bounded by the organization's settings. The optional JSON arrays `agent_delegable_scopes` and `service_delegable_scopes` contain exact scope tokens. Empty arrays permit no scopes. Configure these through trusted organization provisioning. External agent audiences additionally require the tenant's agent-token-audiences policy. A grant decision writes `nhi.agent.delegation` or `nhi.service.delegation` with its actor and scope ceiling. Approval precedes and is distinct from credential persistence.

## Cutover

Inventory automation, owners, grants and external resource bindings before draining old workers. Test explicit role and API-key assignments in staging. Reissue administrative integrations with both permissions where needed. No backfill, bulk revocation or human logout is required. Existing records keep their recorded authority. Empty Service Account scope lists permit only the historical default `api`. An empty list supplied on write explicitly requests that default. A disjoint exchange returns invalid_scope. Mixed requests retain only allowed scopes. Check clients that used empty lists as wildcard, or submit the entire Service Account on each edit. External audience or MCP-bound tokens cannot perform local CA changes. Use separately authorized local credentials.

Removing a delegation role or changing a ceiling constrains future decisions. It does not recall accepted grants or undo in-flight decisions. For immediate containment also revoke the Agent Token, withdraw resource permissions or deactivate the Service Account. Rotation invalidates the old secret for future exchanges. Previously issued offline-validated access JWTs can survive until expiry. Keep external policy enforcement and machine revocation separate from human session changes. Drain all old writers before cutover. Roll forward if authority enforcement must be retained.
