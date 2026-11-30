DROP TRIGGER cross_org_trust_update_history ON identity.cross_org_trusts;
DROP TRIGGER cross_org_trust_insert_history ON identity.cross_org_trusts;
DROP FUNCTION identity.record_cross_org_trust_revision();
DROP FUNCTION identity.record_cross_org_trust_insert();
DROP TABLE identity.cross_org_trust_versions;
ALTER TABLE identity.cross_org_trusts DROP COLUMN revision;
