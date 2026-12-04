package model

import "database/sql"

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
}
