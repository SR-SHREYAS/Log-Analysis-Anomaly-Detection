CREATE TABLE organizations (
  organization_id RAW(16) NOT NULL,
  name            VARCHAR2(100 CHAR) NOT NULL,
  slug            VARCHAR2(63 CHAR) NOT NULL,
  status          VARCHAR2(16 CHAR) NOT NULL,
  created_by      RAW(16) NOT NULL,
  created_at      TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  updated_at      TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  deleted_at      TIMESTAMP(6) WITH TIME ZONE,
  CONSTRAINT organizations_pk PRIMARY KEY (organization_id),
  CONSTRAINT organizations_id_length_ck CHECK (LENGTH(RAWTOHEX(organization_id)) = 32),
  CONSTRAINT organizations_slug_uk UNIQUE (slug),
  CONSTRAINT organizations_slug_ck CHECK (
    LENGTH(slug) BETWEEN 3 AND 63 AND slug = LOWER(slug)
    AND NOT REGEXP_LIKE(slug, '[^abcdefghijklmnopqrstuvwxyz0123456789-]', 'c')
    AND REGEXP_LIKE(slug, '^[a-z0-9]+(-[a-z0-9]+)*$', 'c')
  ),
  CONSTRAINT organizations_creator_fk FOREIGN KEY (created_by) REFERENCES users (user_id),
  CONSTRAINT organizations_status_ck CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED')),
  CONSTRAINT organizations_timestamps_ck CHECK (
    updated_at >= created_at AND
    ((status = 'DELETED' AND deleted_at IS NOT NULL AND deleted_at BETWEEN created_at AND updated_at)
      OR (status <> 'DELETED' AND deleted_at IS NULL))
  )
)
/
