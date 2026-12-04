package dto

type LogEntry struct {
	Service   string            `json:"service"`
	Level     string            `json:"level"`
	Message   string            `json:"message"`
	TraceID   string            `json:"trace_id,omitempty"`
	Host      string            `json:"host,omitempty"`
	Timestamp int64             `json:"timestamp,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

type DLQPayload struct {
	OriginalLog   LogEntry `json:"original_log"`
	OriginalTopic string   `json:"original_topic"`
	RetryCount    int      `json:"retry_count"`
	FailureReason string   `json:"failure_reason"`
	FailedAt      int64    `json:"failed_at"`
}
