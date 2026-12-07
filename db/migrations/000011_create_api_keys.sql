CREATE TABLE api_keys (
  api_key_id RAW(16) NOT NULL,
  organization_id RAW(16) NOT NULL,
  name VARCHAR2(100 CHAR) NOT NULL,
  key_prefix VARCHAR2(32 CHAR) NOT NULL,
  key_hash RAW(32) NOT NULL,
  status VARCHAR2(16 CHAR) NOT NULL,
  created_by RAW(16) NOT NULL,
  created_at TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  updated_at TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  expires_at TIMESTAMP(6) WITH TIME ZONE,
  last_used_at TIMESTAMP(6) WITH TIME ZONE,
  revoked_at TIMESTAMP(6) WITH TIME ZONE,
  CONSTRAINT api_keys_pk PRIMARY KEY (api_key_id),
  CONSTRAINT api_keys_org_key_uk UNIQUE (organization_id, api_key_id),
  CONSTRAINT api_keys_hash_uk UNIQUE (key_hash),
  CONSTRAINT api_keys_org_fk FOREIGN KEY (organization_id) REFERENCES organizations (organization_id),
  CONSTRAINT api_keys_creator_fk FOREIGN KEY (created_by) REFERENCES users (user_id),
  CONSTRAINT api_keys_length_ck CHECK (
    LENGTH(RAWTOHEX(api_key_id)) = 32 AND LENGTH(RAWTOHEX(organization_id)) = 32
    AND LENGTH(RAWTOHEX(created_by)) = 32 AND LENGTH(RAWTOHEX(key_hash)) = 64
  ),
  CONSTRAINT api_keys_status_ck CHECK (status IN ('ACTIVE', 'REVOKED')),
  CONSTRAINT api_keys_timestamps_ck CHECK (
    updated_at >= created_at AND (expires_at IS NULL OR expires_at > created_at)
    AND (last_used_at IS NULL OR (last_used_at >= created_at AND (revoked_at IS NULL OR last_used_at <= revoked_at)))
    AND ((status = 'ACTIVE' AND revoked_at IS NULL)
      OR (status = 'REVOKED' AND revoked_at IS NOT NULL AND revoked_at BETWEEN created_at AND updated_at))
  )
)
/
CREATE INDEX api_keys_org_created_ix ON api_keys (organization_id, created_at DESC, api_key_id DESC)
/
CREATE INDEX api_keys_org_status_ix ON api_keys (organization_id, status, expires_at)
/
