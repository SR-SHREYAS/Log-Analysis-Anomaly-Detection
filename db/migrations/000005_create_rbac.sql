CREATE TABLE roles (
  role_id     NUMBER(3,0) NOT NULL,
  code        VARCHAR2(32 CHAR) NOT NULL,
  name        VARCHAR2(64 CHAR) NOT NULL,
  description VARCHAR2(256 CHAR) NOT NULL,
  CONSTRAINT roles_pk PRIMARY KEY (role_id),
  CONSTRAINT roles_code_uk UNIQUE (code)
)
/

CREATE TABLE permissions (
  permission_id NUMBER(5,0) NOT NULL,
  code          VARCHAR2(64 CHAR) NOT NULL,
  description   VARCHAR2(256 CHAR) NOT NULL,
  CONSTRAINT permissions_pk PRIMARY KEY (permission_id),
  CONSTRAINT permissions_code_uk UNIQUE (code)
)
/

CREATE TABLE role_permissions (
  role_id       NUMBER(3,0) NOT NULL,
  permission_id NUMBER(5,0) NOT NULL,
  CONSTRAINT role_permissions_pk PRIMARY KEY (role_id, permission_id),
  CONSTRAINT role_permissions_role_fk FOREIGN KEY (role_id) REFERENCES roles (role_id),
  CONSTRAINT role_permissions_permission_fk FOREIGN KEY (permission_id) REFERENCES permissions (permission_id)
)
/
