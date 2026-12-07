CREATE INDEX logs_org_service_time_ix ON logs (organization_id, service, timestamp_log DESC)
/
CREATE INDEX logs_org_anomaly_time_ix ON logs (organization_id, is_anomaly, timestamp_log DESC)
/
CREATE INDEX logs_org_trace_time_ix ON logs (organization_id, trace_id, timestamp_log DESC)
/
