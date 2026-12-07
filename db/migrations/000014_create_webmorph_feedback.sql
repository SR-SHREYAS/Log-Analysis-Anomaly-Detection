CREATE TABLE webmorph_feedback (
  user_id RAW(16) NOT NULL,
  organization_id RAW(16) NOT NULL,
  intent VARCHAR2(32 CHAR) NOT NULL,
  component_id VARCHAR2(40 CHAR) NOT NULL,
  positive_count NUMBER(4,0) NOT NULL,
  negative_count NUMBER(4,0) NOT NULL,
  interaction_count NUMBER(4,0) NOT NULL,
  updated_at TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  CONSTRAINT wm_feedback_pk PRIMARY KEY (user_id, organization_id, intent, component_id),
  CONSTRAINT wm_feedback_user_fk FOREIGN KEY (user_id) REFERENCES users (user_id),
  CONSTRAINT wm_feedback_org_fk FOREIGN KEY (organization_id) REFERENCES organizations (organization_id),
  CONSTRAINT wm_feedback_intent_ck CHECK (intent IN (
    'SYSTEM_MONITORING','INCIDENT_INVESTIGATION','ANOMALY_ANALYSIS','PERFORMANCE_ANALYSIS',
    'SERVICE_COMPARISON','LOG_EXPLORATION','REPORT_GENERATION'
  )),
  CONSTRAINT wm_feedback_counts_ck CHECK (
    positive_count BETWEEN 0 AND 1000 AND negative_count BETWEEN 0 AND 1000 AND interaction_count BETWEEN 0 AND 1000
  )
)
/
