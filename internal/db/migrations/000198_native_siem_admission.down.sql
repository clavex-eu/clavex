-- PostgreSQL refuses this narrowing while ECS rows exist. Keep the rows and
-- recover through the protected backup or an explicit operator migration.
ALTER TABLE identity.audit_sinks
    DROP CONSTRAINT audit_sinks_sink_type_check,
    ADD CONSTRAINT audit_sinks_sink_type_check
        CHECK (sink_type IN ('webhook','http','mqtt','kafka','splunk_hec','sentinel'));

ALTER TABLE identity.audit_sinks DROP COLUMN native_authorized_at;
