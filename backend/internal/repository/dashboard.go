package repository

import (
	"context"
	"database/sql"

	"github.com/google/uuid"
	"github.com/sijms/go-ora/v3/types"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

const dashboardLogsSQL = `
  SELECT * FROM (
    SELECT
      RAWTOHEX(log_id) AS "_id",
      message AS "message",
      NVL(service, 'unknown') AS "service",
      NVL("level", 'unknown') AS "level",
      NVL(trace_id, '') AS "trace_id",
      NVL(host, '') AS "host",
      timestamp_log AS "timestamp_log",
      CASE is_anomaly WHEN 'Y' THEN 1 ELSE 0 END AS "is_anomaly",
      NVL(ai_explanation, 'Normal') AS "ai_explanation",
      cluster_id AS "cluster_id",
      timestamp_processed AS "timestamp_processed"
    FROM logs
    WHERE organization_id = :organization_id
    ORDER BY timestamp_log DESC NULLS LAST, log_id DESC
  ) WHERE ROWNUM <= :row_limit
`

type Dashboard struct {
	db *sql.DB
}

func NewDashboard(db *sql.DB) *Dashboard {
	return &Dashboard{db: db}
}

func (repo *Dashboard) Logs(ctx context.Context, organizationID uuid.UUID, limit int) ([]model.DashboardLog, error) {
	if organizationID == uuid.Nil {
		return nil, auth.ErrValidation
	}
	rows, err := repo.db.QueryContext(ctx, dashboardLogsSQL,
		sql.Named("organization_id", organizationID[:]), sql.Named("row_limit", limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logs []model.DashboardLog
	for rows.Next() {
		var entry model.DashboardLog
		message := clobScanner{ctx: ctx}
		explanation := clobScanner{ctx: ctx}
		// Oracle NUMBER scans as float64 to match JavaScript number precision.
		if err := rows.Scan(
			&entry.ID, &message, &entry.Service, &entry.Level, &entry.TraceID, &entry.Host,
			&entry.TimestampLog, &entry.IsAnomaly, &explanation, &entry.ClusterID, &entry.TimestampProcessed,
		); err != nil {
			return nil, err
		}
		entry.Message, entry.AIExplanation = message.NullString, explanation.NullString
		logs = append(logs, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return logs, nil
}

// Read CLOB locators during Scan, while the result set still owns its
// connection. The request context also applies to the LOB read itself.
type clobScanner struct {
	sql.NullString
	ctx context.Context
}

func (scanner *clobScanner) Scan(value any) error {
	if clob, ok := value.(*types.Clob); ok {
		if !clob.IsQuasi() {
			if err := clob.Read(scanner.ctx); err != nil {
				return err
			}
		}
		var err error
		value, err = clob.Value()
		if err != nil {
			return err
		}
		// node-oracledb's CLOB-to-string fetch returns null for EMPTY_CLOB().
		if value == "" {
			value = nil
		}
	}
	return scanner.NullString.Scan(value)
}
