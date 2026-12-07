ALTER TABLE logs ADD (
  ingestion_event_id RAW(16),
  api_key_id RAW(16),
  accepted_at TIMESTAMP(6) WITH TIME ZONE,
  labels CLOB,
  CONSTRAINT logs_api_key_fk FOREIGN KEY (api_key_id) REFERENCES api_keys (api_key_id),
  CONSTRAINT logs_org_api_key_fk FOREIGN KEY (organization_id, api_key_id)
    REFERENCES api_keys (organization_id, api_key_id),
  CONSTRAINT logs_labels_json_ck CHECK (labels IS JSON STRICT WITH UNIQUE KEYS),
  CONSTRAINT logs_ingestion_metadata_ck CHECK (
    (ingestion_event_id IS NULL AND api_key_id IS NULL AND accepted_at IS NULL)
    OR (organization_id IS NOT NULL AND ingestion_event_id IS NOT NULL AND api_key_id IS NOT NULL
      AND accepted_at IS NOT NULL AND LENGTH(RAWTOHEX(ingestion_event_id)) = 32
      AND LENGTH(RAWTOHEX(api_key_id)) = 32)
  )
)
/
CREATE UNIQUE INDEX logs_org_ingestion_event_uk ON logs (
  CASE WHEN ingestion_event_id IS NOT NULL THEN organization_id END,
  CASE WHEN ingestion_event_id IS NOT NULL THEN ingestion_event_id END
)
/
