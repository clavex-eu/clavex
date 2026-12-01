-- Dropping a live managed reference would leave the registration without a key.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM eidas_configs WHERE managed_signing_id IS NOT NULL) THEN
        RAISE EXCEPTION 'eIDAS managed signing credentials require explicit recovery before rollback';
    END IF;
END $$;
ALTER TABLE eidas_configs
    DROP CONSTRAINT eidas_single_signing_custody,
    DROP COLUMN managed_signing_id;

ALTER TABLE identity.federation_providers
    DROP CONSTRAINT federation_provider_scheme,
    ADD CONSTRAINT federation_provider_scheme CHECK (
      (selector = 'sweden-connect' AND client_id IS NOT NULL AND metadata IS NOT NULL
       AND metadata_digest IS NOT NULL AND metadata_valid_until IS NOT NULL)
      OR
      (selector = 'spid:' || org_id::text AND client_id IS NULL AND metadata IS NULL
       AND metadata_digest IS NULL AND metadata_valid_until IS NULL)
    );
