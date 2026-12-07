package dto

import (
	"encoding/json"
	"github.com/google/uuid"
	"time"
)

type DashboardLog struct {
	ID                 string          `json:"_id"`
	Message            string          `json:"message"`
	Service            string          `json:"service"`
	Level              string          `json:"level"`
	TraceID            string          `json:"trace_id"`
	Host               string          `json:"host"`
	TimestampLog       *float64        `json:"timestamp_log"`
	IsAnomaly          bool            `json:"is_anomaly"`
	AIExplanation      string          `json:"ai_explanation"`
	ClusterID          *float64        `json:"cluster_id"`
	TimestampProcessed float64         `json:"timestamp_processed"`
	IngestionEventID   *uuid.UUID      `json:"ingestion_event_id,omitempty"`
	APIKeyID           *uuid.UUID      `json:"api_key_id,omitempty"`
	AcceptedAt         *time.Time      `json:"accepted_at,omitempty"`
	Labels             json.RawMessage `json:"labels,omitempty"`
}

type DashboardHealth struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}
