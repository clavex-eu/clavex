-- Final section 11: issuer-generated notification IDs belong to one response
-- and its access token / stable wallet issuance grant. Existing audit rows stay intact.
CREATE TABLE identity.wallet_notification_grants (
    notification_hash TEXT PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES identity.organizations(id) ON DELETE CASCADE,
    offer_id UUID REFERENCES identity.credential_offers(id) ON DELETE CASCADE,
    access_token_hash TEXT NOT NULL,
    credential_hashes TEXT[] NOT NULL CHECK (cardinality(credential_hashes) > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX wallet_notification_grants_org_idx ON identity.wallet_notification_grants(org_id);
ALTER TABLE identity.oid4vci_credential_notifications ADD COLUMN request_hash TEXT;
CREATE UNIQUE INDEX wallet_notification_receipt_idempotency
    ON identity.oid4vci_credential_notifications(org_id, notification_id, request_hash)
    WHERE request_hash IS NOT NULL;
