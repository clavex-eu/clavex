# Microsoft Sentinel with Azure Monitor Logs Ingestion

New Sentinel sinks use the Azure Monitor Logs Ingestion API. Configure a Data Collection Rule (DCR), an input stream and an application with permission to send to that rule. Its input columns must match the audit event mapping from the previous integration. The following example uses placeholders.

```json
{
  "delivery": "logs_ingestion",
  "ingestion_endpoint": "https://example.northeurope.ingest.monitor.azure.com",
  "dcr_immutable_id": "dcr-0123456789abcdef0123456789abcdef",
  "stream": "Custom-ClavexAudit",
  "credential_ref": "azure-audit-writer"
}
```

The deployment operator supplies the credential outside the Admin API, Terraform state and database. Mount a protected read-only directory at the absolute path configured by `CLAVEX_SENTINEL_CREDENTIAL_DIRECTORY`. Use the Clavex organization UUID as the directory name and `<credential_ref>.json` as the filename. The JSON file contains `org_id`, the three destination fields above, `tenant_id` and `client_id` (Entra UUIDs), and `client_secret`. Scope the Entra principal to the approved DCR. The server verifies the organization and destination before exchanging the client credential. Rotate the secret in deployment custody under the same reference for subsequent deliveries. Hosted public Azure endpoints are supported.

For an existing workspace-key sink, keep the same sink ID and update its configuration explicitly to the example profile while the entitlement is valid. Validate the reference and send a synthetic event using the existing Test Sink operation. The stored legacy parameters remain available for controlled recovery and the dispatcher uses only the chosen mode. Historical workspace-key configurations continue to use their existing mode, including authorized retries after expiry. New sink creation and destination or scope changes require entitlement. Local audit logging remains independent.

The Logs Ingestion API expects a JSON record array. Configure the DCR input stream for the Clavex audit fields, including `TimeGenerated`, `EventId`, `EventType`, `EventSource`, `OrgId`, `Action`, `Status`, actor and resource fields, network fields, and session/request correlation. Verify the destination transform and ingestion in the approved workspace before migrating production delivery. [Azure Monitor Logs Ingestion API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview)
