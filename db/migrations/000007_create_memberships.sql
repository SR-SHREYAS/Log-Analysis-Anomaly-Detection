CREATE TABLE memberships (
  membership_id   RAW(16) NOT NULL,
  organization_id RAW(16) NOT NULL,
  user_id         RAW(16) NOT NULL,
  role_id         NUMBER(3,0) NOT NULL,
  status          VARCHAR2(16 CHAR) NOT NULL,
  created_at      TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  updated_at      TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  removed_at      TIMESTAMP(6) WITH TIME ZONE,
  CONSTRAINT memberships_pk PRIMARY KEY (membership_id),
  CONSTRAINT memberships_id_length_ck CHECK (LENGTH(RAWTOHEX(membership_id)) = 32),
  CONSTRAINT memberships_org_user_uk UNIQUE (organization_id, user_id),
  CONSTRAINT memberships_org_fk FOREIGN KEY (organization_id) REFERENCES organizations (organization_id),
  CONSTRAINT memberships_user_fk FOREIGN KEY (user_id) REFERENCES users (user_id),
  CONSTRAINT memberships_role_fk FOREIGN KEY (role_id) REFERENCES roles (role_id),
  CONSTRAINT memberships_status_ck CHECK (status IN ('ACTIVE', 'REMOVED')),
  CONSTRAINT memberships_timestamps_ck CHECK (
    updated_at >= created_at AND
    ((status = 'REMOVED' AND removed_at IS NOT NULL AND removed_at BETWEEN created_at AND updated_at)
      OR (status = 'ACTIVE' AND removed_at IS NULL))
  )
)
/

CREATE INDEX memberships_user_active_ix ON memberships (user_id, status, organization_id)
/

CREATE INDEX memberships_org_active_ix ON memberships (organization_id, status, created_at, membership_id)
/

CREATE INDEX memberships_org_role_ix ON memberships (organization_id, status, role_id)
/
