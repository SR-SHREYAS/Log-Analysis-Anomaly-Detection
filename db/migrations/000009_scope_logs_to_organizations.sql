ALTER TABLE logs ADD (
  organization_id RAW(16),
  CONSTRAINT logs_organization_fk FOREIGN KEY (organization_id) REFERENCES organizations (organization_id)
)
/

CREATE INDEX logs_org_newest_ix ON logs (organization_id, timestamp_log DESC, log_id DESC)
/
