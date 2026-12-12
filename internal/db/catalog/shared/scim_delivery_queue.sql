-- Delivery intent contains identifiers only. Credentials and the current
-- desired resource are resolved at send time.
CREATE TABLE identity.scim_push_pending (
    config_id uuid NOT NULL REFERENCES identity.scim_push_configs(id) ON DELETE CASCADE,
    subject_id uuid NOT NULL,
    event text NOT NULL CHECK (event IN (
        'user.created', 'user.updated', 'user.deactivated',
        'group.created', 'group.updated', 'group.deleted'
    )),
    use_operator_http_policy boolean NOT NULL DEFAULT false,
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 6),
    queued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (config_id, subject_id, event)
);

CREATE INDEX scim_push_pending_due ON identity.scim_push_pending (due_at)
    WHERE attempts < 6;
