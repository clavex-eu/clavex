-- A2d.2i: durable optimistic concurrency/history for the existing directional trust.
-- Continue the public ledger and record the saved directional trust policy.
ALTER TABLE identity.cross_org_trusts ADD COLUMN revision bigint NOT NULL DEFAULT 1 CHECK(revision>0);
CREATE TABLE identity.cross_org_trust_versions (
 trust_id uuid NOT NULL REFERENCES identity.cross_org_trusts(id) ON DELETE CASCADE,
 revision bigint NOT NULL,
 snapshot jsonb NOT NULL,
 actor text NOT NULL DEFAULT 'legacy/system',
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(trust_id,revision)
);
INSERT INTO identity.cross_org_trust_versions(trust_id,revision,snapshot)
 SELECT id,revision,to_jsonb(t) FROM identity.cross_org_trusts t;
CREATE FUNCTION identity.record_cross_org_trust_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' THEN
  IF (to_jsonb(NEW)-'revision')=(to_jsonb(OLD)-'revision') THEN NEW.revision:=OLD.revision; RETURN NEW; END IF;
  NEW.revision:=OLD.revision+1;
 END IF;
 INSERT INTO identity.cross_org_trust_versions(trust_id,revision,snapshot,actor) VALUES(NEW.id,NEW.revision,to_jsonb(NEW),COALESCE(NULLIF(current_setting('clavex.trust_actor',true),''),'legacy/system'));
 RETURN NEW;
END $$;
-- AFTER INSERT records the referenced row; BEFORE UPDATE records the next immutable snapshot.
CREATE FUNCTION identity.record_cross_org_trust_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO identity.cross_org_trust_versions(trust_id,revision,snapshot,actor) VALUES(NEW.id,NEW.revision,to_jsonb(NEW),COALESCE(NULLIF(current_setting('clavex.trust_actor',true),''),NULLIF(NEW.created_by,''),'legacy/system')); RETURN NEW;
END $$;
CREATE TRIGGER cross_org_trust_insert_history AFTER INSERT ON identity.cross_org_trusts FOR EACH ROW EXECUTE FUNCTION identity.record_cross_org_trust_insert();
CREATE TRIGGER cross_org_trust_update_history BEFORE UPDATE ON identity.cross_org_trusts FOR EACH ROW EXECUTE FUNCTION identity.record_cross_org_trust_revision();
