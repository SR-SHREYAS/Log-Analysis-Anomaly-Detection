CREATE TABLE webmorph_preferences (
  user_id RAW(16) NOT NULL,
  organization_id RAW(16) NOT NULL,
  adaptive_enabled NUMBER(1,0) NOT NULL,
  density VARCHAR2(16 CHAR) NOT NULL,
  reduced_motion NUMBER(1,0) NOT NULL,
  high_contrast NUMBER(1,0) NOT NULL,
  pinned_components CLOB NOT NULL,
  hidden_components CLOB NOT NULL,
  updated_at TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  revision NUMBER(18,0) NOT NULL,
  CONSTRAINT wm_preferences_pk PRIMARY KEY (user_id, organization_id),
  CONSTRAINT wm_preferences_user_fk FOREIGN KEY (user_id) REFERENCES users (user_id),
  CONSTRAINT wm_preferences_org_fk FOREIGN KEY (organization_id) REFERENCES organizations (organization_id),
  CONSTRAINT wm_preferences_flags_ck CHECK (adaptive_enabled IN (0,1) AND reduced_motion IN (0,1) AND high_contrast IN (0,1)),
  CONSTRAINT wm_preferences_density_ck CHECK (density IN ('compact','comfortable','detailed')),
  CONSTRAINT wm_preferences_revision_ck CHECK (revision > 0),
  CONSTRAINT wm_preferences_pinned_ck CHECK (pinned_components IS JSON STRICT),
  CONSTRAINT wm_preferences_hidden_ck CHECK (hidden_components IS JSON STRICT)
)
/
