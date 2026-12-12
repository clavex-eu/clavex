ALTER TABLE identity.jwt_bearer_trusted_issuers
    ADD COLUMN wag_policy jsonb,
    ADD COLUMN wag_revision bigint,
    ADD COLUMN wag_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN wag_activated_at timestamptz,
    ADD COLUMN wag_db_started_at timestamptz,
    ADD CONSTRAINT wag_profile_shape CHECK (
        (wag_policy IS NULL AND NOT wag_enabled AND wag_revision IS NULL
            AND wag_activated_at IS NULL AND wag_db_started_at IS NULL)
        OR (wag_policy IS NOT NULL AND jsonb_typeof(wag_policy) = 'object' AND wag_revision IS NOT NULL AND wag_revision > 0
            AND wag_activated_at IS NOT NULL AND wag_db_started_at IS NOT NULL
            AND claim_mappings = '{}' AND workload_policy IS NULL
            AND allowed_scopes IS NULL AND jwks IS NOT NULL)
    );

CREATE INDEX wag_issuer_namespace ON identity.jwt_bearer_trusted_issuers (issuer);
CREATE UNIQUE INDEX wag_dedicated_issuer ON identity.jwt_bearer_trusted_issuers (issuer)
    WHERE wag_policy IS NOT NULL;

CREATE FUNCTION identity.guard_wag_registration() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF current_setting('transaction_isolation') <> 'read committed' THEN
            RAISE feature_not_supported USING MESSAGE = 'issuer registration requires read committed isolation';
        END IF;
        -- Serialise reservation against generic registrations in any tenant.
        PERFORM pg_advisory_xact_lock(hashtextextended(NEW.issuer, 682754601));
        IF EXISTS (
            SELECT 1 FROM identity.jwt_bearer_trusted_issuers AS existing
            WHERE existing.issuer = NEW.issuer
                AND (existing.wag_policy IS NOT NULL OR NEW.wag_policy IS NOT NULL)
        ) THEN
            RAISE unique_violation USING MESSAGE = 'issuer already registered with an incompatible profile';
        END IF;
        IF NEW.wag_policy IS NULL THEN
            RETURN NEW;
        END IF;
        PERFORM pg_advisory_xact_lock(hashtextextended(NEW.org_id::text, 682754602));
        IF (SELECT count(*) FROM identity.jwt_bearer_trusted_issuers
            WHERE org_id = NEW.org_id AND wag_policy IS NOT NULL) >= 16 THEN
            RAISE check_violation USING MESSAGE = 'organization workload issuer limit reached';
        END IF;
        NEW.wag_revision := 1;
    ELSE
        IF OLD.wag_policy IS NULL AND NEW.wag_policy IS NULL AND NEW.issuer = OLD.issuer THEN
            RETURN NEW;
        END IF;
        IF (OLD.wag_policy IS NULL) <> (NEW.wag_policy IS NULL)
           OR NEW.issuer <> OLD.issuer OR NEW.id <> OLD.id OR NEW.org_id <> OLD.org_id
           OR (NOT OLD.is_active AND NEW.is_active) THEN
            RAISE check_violation USING MESSAGE = 'workload issuer identity and revocation are immutable';
        END IF;
        NEW.wag_revision := OLD.wag_revision + 1;
    END IF;
    NEW.wag_activated_at := clock_timestamp();
    NEW.wag_db_started_at := pg_postmaster_start_time();
    RETURN NEW;
END
$fn$;
REVOKE ALL ON FUNCTION identity.guard_wag_registration() FROM PUBLIC;
CREATE TRIGGER wag_registration_guard BEFORE INSERT OR UPDATE ON identity.jwt_bearer_trusted_issuers
FOR EACH ROW EXECUTE FUNCTION identity.guard_wag_registration();

CREATE TABLE identity.wag_assertion_receipts (
    org_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE CASCADE,
    provider_id uuid NOT NULL REFERENCES identity.jwt_bearer_trusted_issuers(id) ON DELETE CASCADE,
    jti_hash bytea NOT NULL CHECK (octet_length(jti_hash) = 32),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (org_id, provider_id, jti_hash)
);
CREATE INDEX wag_receipt_expiry ON identity.wag_assertion_receipts (org_id, provider_id, expires_at);
REVOKE ALL ON TABLE identity.wag_assertion_receipts FROM PUBLIC;

-- Admission owns the same rows as disablement, policy edits and signer retirement
-- until commit. Direct receipt table writes are unnecessary for runtime roles.
CREATE FUNCTION identity.wag_consume(
    tenant uuid, tenant_slug text, provider uuid, revision bigint, signer_kid text, assertion_iat timestamptz,
    assertion_exp timestamptz, jti_digest bytea, server_ttl interval
) RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $fn$
DECLARE
    org_ttl integer;
    cutover timestamptz;
    key_expiry timestamptz;
    observed_at timestamptz;
BEGIN
    SELECT access_token_ttl INTO org_ttl FROM identity.organizations
        WHERE id = tenant AND slug = tenant_slug AND is_active FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT wag_activated_at INTO cutover FROM identity.jwt_bearer_trusted_issuers
        WHERE id = provider AND org_id = tenant AND is_active AND wag_enabled
          AND wag_policy IS NOT NULL AND wag_revision = revision
          AND wag_db_started_at = pg_postmaster_start_time()
        FOR NO KEY UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    SELECT expires_at INTO key_expiry FROM identity.signing_keys
        WHERE org_id = tenant AND kid = signer_kid AND status = 'active'
          AND key_use = 'sig' AND algorithm = 'PS256' AND pqc_algorithm IS NULL
        FOR SHARE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    observed_at := clock_timestamp();
    IF assertion_iat < cutover OR assertion_iat > observed_at OR assertion_exp <= observed_at
       OR assertion_exp - assertion_iat > interval '60 seconds'
       OR (key_expiry IS NOT NULL AND key_expiry <= observed_at)
       OR server_ttl <= interval '0 seconds' THEN
        RETURN NULL;
    END IF;

    -- Proportional work and a hard bound per provider, including while disabled.
    -- There is no positive clock skew in verification beyond assertion expiry.
    DELETE FROM identity.wag_assertion_receipts
        WHERE org_id = tenant AND provider_id = provider AND expires_at <= observed_at;
    IF (SELECT count(*) FROM identity.wag_assertion_receipts
        WHERE org_id = tenant AND provider_id = provider) >= 512 THEN RETURN NULL; END IF;
    INSERT INTO identity.wag_assertion_receipts (org_id, provider_id, jti_hash, expires_at)
        VALUES (tenant, provider, jti_digest, assertion_exp) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN NULL; END IF;
    RETURN least(assertion_exp, key_expiry, observed_at + interval '60 seconds',
                 observed_at + server_ttl,
                 observed_at + make_interval(secs => NULLIF(greatest(org_ttl, 0), 0)));
END
$fn$;
REVOKE ALL ON FUNCTION identity.wag_consume(uuid, text, uuid, bigint, text, timestamptz, timestamptz, bytea, interval) FROM PUBLIC;
