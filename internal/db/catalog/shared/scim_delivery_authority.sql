-- Bind pending delivery to the intended destination and payload. Older work
-- has no destination proof and must be explicitly re-admitted by an operator.
ALTER TABLE identity.users ADD COLUMN scim_revision uuid;
ALTER TABLE identity.scim_push_configs ADD COLUMN delivery_revision uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE identity.scim_push_pending ADD COLUMN recipient_revision uuid, ADD COLUMN payload_binding bytea;

CREATE FUNCTION identity.scim_config_advance_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    IF ROW(OLD.org_id, OLD.endpoint_url, OLD.bearer_token, OLD.enabled_events, OLD.is_active)
       IS DISTINCT FROM ROW(NEW.org_id, NEW.endpoint_url, NEW.bearer_token, NEW.enabled_events, NEW.is_active) THEN
        NEW.delivery_revision := gen_random_uuid();
    ELSE
        NEW.delivery_revision := OLD.delivery_revision;
    END IF;
    RETURN NEW;
END
$fn$;

CREATE TRIGGER scim_config_delivery_revision
BEFORE UPDATE ON identity.scim_push_configs FOR EACH ROW
EXECUTE FUNCTION identity.scim_config_advance_revision();
