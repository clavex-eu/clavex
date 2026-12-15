# Confirming a role review (SP-06)

An invitation is a bearer capability. Send it only to the assigned reviewer. Treat URLs as sensitive and omit query strings from infrastructure logs. Both the original root and organization links display a proposed choice. Opening the page does not record a decision. Check the user and role and press the confirmation button. No local login is required. The reviewer record must still resolve in the campaign tenant. Existing sessions grant no additional authority here.

Serve over HTTPS. Allow secure cookies. The returned form posts to the tenant endpoint with the invitation, choice and matching browser nonce. Reopen a valid invitation to refresh the ten-minute cookie. The campaign must be active and within its window. A completed, expired or mismatched invitation cannot be used. Clients that previously expected a decision on GET must switch to interactive confirmation.

Approval records a decision. Revocation removes the direct local assignment in the same commit as the decision and audit record. Neither promises removal of inherited permissions, external sessions or previously issued tokens. Email and worker notifications are subsequent best-effort effects. After an interrupted response check campaign history before retrying. A rolled-back operation leaves the item pending, subject to campaign expiry. A missing invitation alone does not establish a successful decision.

For the optional browser test install Playwright for Python and set CHROME to a local Chromium executable. Its TLS exception applies only to the synthetic loopback server. Use the restricted fixture setup described in restricted-sso.md.
