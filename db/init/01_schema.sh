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

ALTER SESSION SET CURRENT_SCHEMA = ${ORACLE_APP_USER};

DECLARE
  table_exists EXCEPTION;
  PRAGMA EXCEPTION_INIT(table_exists, -00955);
BEGIN
  EXECUTE IMMEDIATE q'[
    CREATE TABLE logs (
      log_id              RAW(16) DEFAULT SYS_GUID() PRIMARY KEY,
      kafka_topic         VARCHAR2(249 CHAR) NOT NULL,
      kafka_partition     NUMBER(10,0) NOT NULL,
      kafka_offset        NUMBER(19,0) NOT NULL,
      message             CLOB,
      service             VARCHAR2(255 CHAR),
      "level"             VARCHAR2(64 CHAR),
      trace_id            VARCHAR2(512 CHAR),
      host                VARCHAR2(255 CHAR),
      timestamp_log       NUMBER(19,0),
      is_anomaly          CHAR(1 CHAR) NOT NULL CHECK (is_anomaly IN ('Y', 'N')),
      ai_explanation      CLOB,
      cluster_id          NUMBER(19,0),
      timestamp_processed NUMBER(20,6) NOT NULL,
      CONSTRAINT logs_kafka_coordinate_uk
        UNIQUE (kafka_topic, kafka_partition, kafka_offset)
    )
  ]';
EXCEPTION
  WHEN table_exists THEN NULL;
END;
/

DECLARE
  index_exists EXCEPTION;
  PRAGMA EXCEPTION_INIT(index_exists, -00955);
BEGIN
  EXECUTE IMMEDIATE 'CREATE INDEX logs_newest_first_ix ON logs (timestamp_log DESC, log_id DESC)';
EXCEPTION
  WHEN index_exists THEN NULL;
END;
/

DECLARE
  table_exists EXCEPTION;
  PRAGMA EXCEPTION_INIT(table_exists, -00955);
BEGIN
  EXECUTE IMMEDIATE q'[
    CREATE TABLE sentinel_schema_migrations (
      version       VARCHAR2(100 CHAR) PRIMARY KEY,
      applied_at    TIMESTAMP(6) WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL
    )
  ]';
EXCEPTION
  WHEN table_exists THEN NULL;
END;
/

MERGE INTO sentinel_schema_migrations target
USING (SELECT '001_initial_logs' AS version FROM dual) source
ON (target.version = source.version)
WHEN NOT MATCHED THEN INSERT (version) VALUES (source.version);

COMMIT;
SQL
