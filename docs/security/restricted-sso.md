# Restricted SSO regression profile

Use disposable, isolated PostgreSQL and Redis instances. Run the normal migrator as a separate owner first. Supply TEST_DATABASE_URL for a non-owner fixture setup login with test data DML and no delegation runtime membership. Supply TEST_DATABASE_URL_RUNTIME for a distinct, non-owner delegation runtime login with the restricted grants and revocations from scripts/release-candidate/lab.py. Use the same migrated database for both. Supply TEST_REDIS_URL for the isolated cache. Never use production logins or store DSNs in receipts.

Run `bash scripts/check-restricted-sso.sh new-result.jsonl` from the repository root with Go, race support and jq. A missing test, missing authority, failed check or skip fails this profile. Ordinary test runs retain the existing explicit fixture skip. This checks separation of browser state and session credentials only. It does not evaluate password-change revocation.
