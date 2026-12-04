CREATE TABLE users (
  user_id        RAW(16) NOT NULL,
  email          VARCHAR2(254 CHAR) NOT NULL,
  password_hash  VARCHAR2(512 CHAR) NOT NULL,
  display_name   VARCHAR2(100 CHAR) NOT NULL,
  status         VARCHAR2(16 CHAR) NOT NULL,
  created_at     TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  updated_at     TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  last_login_at  TIMESTAMP(6) WITH TIME ZONE,
  CONSTRAINT users_pk PRIMARY KEY (user_id),
  CONSTRAINT users_id_length_ck CHECK (LENGTH(RAWTOHEX(user_id)) = 32),
  CONSTRAINT users_email_uk UNIQUE (email),
  CONSTRAINT users_email_normalized_ck CHECK (
    email = LOWER(email) AND email = TRIM(email) AND LENGTHB(email) <= 254
  ),
  CONSTRAINT users_status_ck CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED')),
  CONSTRAINT users_timestamps_ck CHECK (
    updated_at >= created_at AND (last_login_at IS NULL OR last_login_at BETWEEN created_at AND updated_at)
  )
)
/
