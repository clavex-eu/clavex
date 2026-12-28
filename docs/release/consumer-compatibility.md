# Upgrading a 3.x consumer

Record the current server release, deployment profile, API document checksum, generator version, SDK version and operations used. Compare the versioned documents for that profile. Keep the existing generated package until you have tested its replacement in isolation.

| Consumer | Compare | Stop when |
|---|---|---|
| Generated clients | Method and path, operation IDs including aliases, required parameters, nullability, response types and enums | A referenced method disappears, changes meaning or fails to compile |
| Administrative console and automation | Tenant scope, caller, expected errors and persisted outcome | A write is uncertain or the caller needs additional authority |
| OIDC applications | Issuer, redirect URI, audience and supported authentication profile | Login, callback, renewal or logout differs from the approved flow |

Regenerate in a clean directory with the original generator options. Compile the actual consumers. Compare request and response fixtures using synthetic identities. Confirm authorization errors and explicit recovery from conflicts. An OpenAPI alias does not establish a second HTTP route. Keep the 3.x alias and never redirect to another operation on the basis of its name. Revert to the previously verified SDK on incompatibility and record the affected call.

Run the optional offline checklist from frontend with observed values only.

```sh
node scripts/probe-check.mjs startup=ok health=ok ready=failed admission=unknown
```

Exit 0 means the supplied observations are positive. Exit 1 requires review. Exit 2 indicates invalid input. No network request or admission change occurs. Use the existing upgrade-check.mjs for the separate single-writer checklist.

## Partial observations and recovery

Run the offline helper from frontend. Only report observed states.

    node scripts/probe-check.mjs health=ok ready=failed admission=unknown

Missing startup evidence and explicitly unknown admission are both unresolved. An HTTP response from a live process does not establish database readiness or authorize a restored consumer. Keep the affected replica out of traffic until its prerequisites and the current revocation record are reconciled. The tool neither contacts the issuer nor submits a request. Exit 0 means the supplied checks were all positive, 1 means incomplete or failed, and 2 means invalid input.

On a provisioning conflict the console retains the form until navigation. Use Return to form to review input. Review organizations leaves the form. Reconcile the original request, resulting objects and audit record before resubmitting. A destination conflict requires separate credential review. Preserve existing client error handling and never replay either mutation automatically.
