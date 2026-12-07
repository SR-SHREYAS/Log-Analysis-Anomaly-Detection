package dto

import (
	"github.com/google/uuid"
	"time"
)

type LogEntry struct {
	Service   string            `json:"service"`
	Level     string            `json:"level"`
	Message   string            `json:"message"`
	TraceID   string            `json:"trace_id,omitempty"`
	Host      string            `json:"host,omitempty"`
	Timestamp int64             `json:"timestamp,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

type IngestionEvent struct {
	Version        int       `json:"schema_version"`
	ID             uuid.UUID `json:"event_id"`
	OrganizationID uuid.UUID `json:"organization_id"`
	APIKeyID       uuid.UUID `json:"api_key_id"`
	AcceptedAt     time.Time `json:"accepted_at"`
	Log            LogEntry  `json:"log"`
}

type DLQPayload struct {
	Event         IngestionEvent `json:"event"`
	OriginalTopic string         `json:"original_topic"`
	RetryCount    int            `json:"retry_count"`
	FailureReason string         `json:"failure_reason"`
	FailedAt      int64          `json:"failed_at"`
}
