package model

import (
	"database/sql"
	"encoding/json"
	"github.com/google/uuid"
	"time"
)

type DashboardLog struct {
	ID                 string
	Message            sql.NullString
	Service            sql.NullString
	Level              sql.NullString
	TraceID            sql.NullString
	Host               sql.NullString
	TimestampLog       sql.NullFloat64
	IsAnomaly          bool
	AIExplanation      sql.NullString
	ClusterID          sql.NullFloat64
	TimestampProcessed float64
	IngestionEventID   *uuid.UUID
	APIKeyID           *uuid.UUID
	AcceptedAt         *time.Time
	Labels             json.RawMessage
	Position           LogPosition
}
