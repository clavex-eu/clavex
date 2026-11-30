ALTER TABLE identity.audit_sinks
    DROP CONSTRAINT audit_sinks_sink_type_check,
    ADD CONSTRAINT audit_sinks_sink_type_check
        CHECK (sink_type IN ('webhook','http','mqtt','kafka','splunk_hec','sentinel','elastic_ecs'));

ALTER TABLE identity.audit_sinks ADD COLUMN native_authorized_at timestamptz;
