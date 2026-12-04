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
/

CREATE INDEX logs_newest_first_ix ON logs (timestamp_log DESC, log_id DESC)
/
