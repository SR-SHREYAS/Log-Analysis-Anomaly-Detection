#!/usr/bin/env bash
# Executed by the official Oracle Database Free image after the PDB starts.
# The script is deliberately idempotent because the image runs startup scripts
# again when an existing data volume is restarted.
set -euo pipefail

: "${ORACLE_APP_USER:=sentinel_app}"
: "${ORACLE_APP_PASSWORD:?ORACLE_APP_PASSWORD must be set}"

sqlplus -s / as sysdba <<SQL
WHENEVER SQLERROR EXIT SQL.SQLCODE
ALTER SESSION SET CONTAINER = FREEPDB1;

DECLARE
  user_exists EXCEPTION;
  PRAGMA EXCEPTION_INIT(user_exists, -01920);
BEGIN
  EXECUTE IMMEDIATE 'CREATE USER ${ORACLE_APP_USER} IDENTIFIED BY "${ORACLE_APP_PASSWORD}"';
EXCEPTION
  WHEN user_exists THEN NULL;
END;
/

GRANT CREATE SESSION, CREATE TABLE, CREATE SEQUENCE, CREATE PROCEDURE TO ${ORACLE_APP_USER};

DECLARE
  tablespace_exists EXCEPTION;
  PRAGMA EXCEPTION_INIT(tablespace_exists, -01543);
BEGIN
  EXECUTE IMMEDIATE q'[
    CREATE TABLESPACE sentinel_data
      DATAFILE '/opt/oracle/oradata/FREE/FREEPDB1/sentinel_data01.dbf'
      SIZE 100M AUTOEXTEND ON NEXT 25M MAXSIZE UNLIMITED
  ]';
EXCEPTION
  WHEN tablespace_exists THEN NULL;
END;
/

ALTER USER ${ORACLE_APP_USER} DEFAULT TABLESPACE sentinel_data;
ALTER USER ${ORACLE_APP_USER} QUOTA UNLIMITED ON sentinel_data;

GRANT EXECUTE ON SYS.DBMS_LOCK TO ${ORACLE_APP_USER};
SQL
