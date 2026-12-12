-- 196 is reserved by the independently pending notification hardening change.
ALTER TABLE identity.jwt_bearer_trusted_issuers
 ADD COLUMN workload_policy JSONB DEFAULT NULL,
 ADD CONSTRAINT jwt_bearer_workload_policy_object CHECK
 (workload_policy IS NULL OR jsonb_typeof(workload_policy) = 'object');
