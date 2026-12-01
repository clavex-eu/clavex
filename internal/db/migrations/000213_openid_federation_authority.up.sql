CREATE TABLE identity.openid_federation_platform (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    configuration jsonb,
    CHECK ((revision = 0) = (configuration IS NULL))
);

INSERT INTO identity.openid_federation_platform DEFAULT VALUES;

CREATE TABLE identity.openid_federation_tenants (
    org_id uuid PRIMARY KEY REFERENCES identity.organizations(id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision > 0),
    configuration jsonb
);

ALTER TABLE federation_subordinates ADD COLUMN constraints jsonb;

ALTER TABLE sessions.authorization_codes ADD COLUMN openid_federation_revision text;

CREATE FUNCTION sessions.check_openid_federation_code() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    current_revision text;
    platform_revision bigint;
    tenant_revision bigint;
    client identity.oidc_clients%ROWTYPE;
BEGIN
    SELECT * INTO client FROM identity.oidc_clients
      WHERE client_id = NEW.client_id AND org_id = NEW.org_id;
    IF NOT FOUND OR NOT (client.metadata ? 'federation_entity_id') THEN
        IF NEW.openid_federation_revision IS NOT NULL THEN
            RAISE EXCEPTION 'Federation registration unavailable' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    SELECT revision INTO STRICT platform_revision
      FROM identity.openid_federation_platform WHERE singleton FOR SHARE;
    SELECT revision INTO tenant_revision FROM identity.openid_federation_tenants WHERE org_id = NEW.org_id;
    IF platform_revision <> 0 OR coalesce(tenant_revision, 0) <> 0 THEN
        current_revision := platform_revision::text || ':' || coalesce(tenant_revision, 0)::text;
    ELSE
        current_revision := '';
    END IF;
    SELECT * INTO STRICT client FROM identity.oidc_clients
      WHERE client_id = NEW.client_id AND org_id = NEW.org_id FOR SHARE;
    IF NOT client.is_active
       OR coalesce(client.metadata->>'federation_authority_version','') <> current_revision
       OR coalesce((client.metadata->>'federation_expires_at')::bigint, 0) <= extract(epoch FROM clock_timestamp())
       OR NOT coalesce(NEW.redirect_uri = ANY(client.redirect_uris), false)
       OR NOT coalesce(string_to_array(NEW.scope, ' ') <@ client.scopes, false)
       OR NEW.openid_federation_revision IS DISTINCT FROM current_revision THEN
        RAISE EXCEPTION 'Federation registration no longer authorizes issuance' USING ERRCODE = '23514';
    END IF;
    NEW.openid_federation_revision := current_revision;
    RETURN NEW;
END
$$;

CREATE TRIGGER openid_federation_code_insert
    BEFORE INSERT ON sessions.authorization_codes
    FOR EACH ROW EXECUTE FUNCTION sessions.check_openid_federation_code();

CREATE TRIGGER openid_federation_code_finalize
    BEFORE UPDATE OF access_token_jti ON sessions.authorization_codes
    FOR EACH ROW WHEN (NEW.access_token_jti IS NOT NULL AND NEW.access_token_jti <> '')
    EXECUTE FUNCTION sessions.check_openid_federation_code();

GRANT SELECT, INSERT, UPDATE ON identity.openid_federation_platform, identity.openid_federation_tenants TO clavex;
ALTER TABLE identity.signing_keys DROP CONSTRAINT signing_keys_key_use_check;
ALTER TABLE identity.signing_keys ADD CONSTRAINT signing_keys_key_use_check CHECK (key_use IN (
 'sig','enc','saml-request-signing','saml-assertion-signing','saml-decryption','saml-metadata-signing',
 'saml-bundid-legacy-pair','saml-spid-platform','openid-federation-signing'
));

CREATE FUNCTION identity.invalidate_openid_federation_signer() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.key_use = 'openid-federation-signing'
       AND OLD.federation_state = 'ready' AND NEW.federation_state <> 'ready' THEN
        PERFORM 1 FROM identity.openid_federation_platform WHERE singleton FOR UPDATE;
        UPDATE identity.openid_federation_platform SET revision=revision+1
          WHERE singleton AND configuration->>'signing_credential_id'=OLD.id::text;
        UPDATE identity.openid_federation_tenants SET revision=revision+1
          WHERE configuration->>'signing_credential_id'=OLD.id::text;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER invalidate_openid_federation_signer
    BEFORE UPDATE OF federation_state ON identity.signing_keys
    FOR EACH ROW EXECUTE FUNCTION identity.invalidate_openid_federation_signer();
