CREATE TABLE audit_events (
  event_id        RAW(16) NOT NULL,
  organization_id RAW(16) NOT NULL,
  actor_user_id   RAW(16) NOT NULL,
  action          VARCHAR2(64 CHAR) NOT NULL,
  resource_type   VARCHAR2(32 CHAR) NOT NULL,
  resource_id     VARCHAR2(128 CHAR) NOT NULL,
  outcome         VARCHAR2(16 CHAR) NOT NULL,
  metadata        CLOB,
  created_at      TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  CONSTRAINT audit_events_pk PRIMARY KEY (event_id),
  CONSTRAINT audit_events_id_length_ck CHECK (LENGTH(RAWTOHEX(event_id)) = 32),
  CONSTRAINT audit_events_org_fk FOREIGN KEY (organization_id) REFERENCES organizations (organization_id),
  CONSTRAINT audit_events_actor_fk FOREIGN KEY (actor_user_id) REFERENCES users (user_id),
  CONSTRAINT audit_events_outcome_ck CHECK (outcome IN ('SUCCESS', 'DENIED')),
  CONSTRAINT audit_events_metadata_ck CHECK (metadata IS JSON STRICT)
)
/

CREATE INDEX audit_events_org_created_ix ON audit_events (organization_id, created_at DESC, event_id DESC)
/

CREATE INDEX audit_events_denials_ix ON audit_events (organization_id, action, outcome, created_at)
/
