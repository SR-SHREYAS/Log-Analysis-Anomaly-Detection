CREATE TABLE sessions (
  session_id    RAW(16) NOT NULL,
  user_id       RAW(16) NOT NULL,
  token_hash    RAW(32) NOT NULL,
  created_at    TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  expires_at    TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  last_seen_at  TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  revoked_at    TIMESTAMP(6) WITH TIME ZONE,
  CONSTRAINT sessions_pk PRIMARY KEY (session_id),
  CONSTRAINT sessions_id_length_ck CHECK (LENGTH(RAWTOHEX(session_id)) = 32),
  CONSTRAINT sessions_hash_length_ck CHECK (LENGTH(RAWTOHEX(token_hash)) = 64),
  CONSTRAINT sessions_user_fk FOREIGN KEY (user_id) REFERENCES users (user_id),
  CONSTRAINT sessions_token_hash_uk UNIQUE (token_hash),
  CONSTRAINT sessions_timestamps_ck CHECK (
    expires_at > created_at AND last_seen_at >= created_at AND last_seen_at < expires_at
    AND (revoked_at IS NULL OR revoked_at >= last_seen_at)
  )
)
/

CREATE INDEX sessions_user_created_ix ON sessions (user_id, created_at DESC, session_id DESC)
/

CREATE INDEX sessions_expires_ix ON sessions (expires_at)
/
