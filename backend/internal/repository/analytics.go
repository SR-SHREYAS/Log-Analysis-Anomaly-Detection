package repository

import (
	"context"
	"database/sql"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/google/uuid"
)

const errorCount = `COUNT(CASE WHEN UPPER("level") IN ('ERROR','CRITICAL','FATAL') THEN 1 END)`
const criticalCount = `COUNT(CASE WHEN UPPER("level") IN ('CRITICAL','FATAL') THEN 1 END)`
const anomalyCount = `COUNT(CASE WHEN is_anomaly = 'Y' THEN 1 END)`

func (r *Telemetry) Services(ctx context.Context, org uuid.UUID, f model.LogFilter, limit int) ([]dto.ServiceStatistics, error) {
	q := newLogSQL(org, f)
	rows, err := r.db.QueryContext(ctx, `SELECT * FROM (SELECT service, COUNT(*), `+errorCount+","+anomalyCount+`, MAX(timestamp_log)
        FROM logs WHERE `+q.where()+` AND service IS NOT NULL GROUP BY service
        ORDER BY COUNT(*) DESC, service ASC) WHERE ROWNUM <= `+q.bind(limit), q.args...)
	if err != nil {
		return nil, authDBError("query organization services", err)
	}
	defer rows.Close()
	out := make([]dto.ServiceStatistics, 0)
	for rows.Next() {
		var item dto.ServiceStatistics
		var epoch sql.NullInt64
		if err := rows.Scan(&item.Service, &item.Total, &item.Errors, &item.Anomalies, &epoch); err != nil {
			return nil, authDBError("scan organization service", err)
		}
		item.ErrorRate = float64(item.Errors) / float64(item.Total)
		if epoch.Valid {
			lastSeen := time.Unix(epoch.Int64, 0).UTC()
			item.LastSeenAt = &lastSeen
		}
		out = append(out, item)
	}
	return out, authDBError("iterate organization services", rows.Err())
}

func (r *Telemetry) Summary(ctx context.Context, org uuid.UUID, f model.LogFilter) (dto.Summary, error) {
	q := newLogSQL(org, f)
	result := dto.Summary{From: *f.From, To: *f.To}
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*), `+errorCount+","+criticalCount+","+anomalyCount+
		", COUNT(DISTINCT service) FROM logs WHERE "+q.where(), q.args...).
		Scan(&result.Total, &result.Errors, &result.Critical, &result.Anomalies, &result.Services)
	if result.Total > 0 {
		result.ErrorRate = float64(result.Errors) / float64(result.Total)
		result.AnomalyRate = float64(result.Anomalies) / float64(result.Total)
	}
	return result, authDBError("query organization summary", err)
}

func (r *Telemetry) Timeline(ctx context.Context, org uuid.UUID, f model.LogFilter, bucket int64) (map[int64]dto.TimelinePoint, error) {
	q := newLogSQL(org, f)
	query := `SELECT bucket_number, COUNT(*), ` + errorCount + "," + anomalyCount +
		` FROM (SELECT FLOOR(timestamp_log/:bucket_seconds) AS bucket_number, "level",is_anomaly FROM logs WHERE ` + q.where() + ") GROUP BY bucket_number"
	args := append([]any{bucket}, q.args...)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, authDBError("query organization timeline", err)
	}
	defer rows.Close()
	result := make(map[int64]dto.TimelinePoint)
	for rows.Next() {
		var epoch int64
		var p dto.TimelinePoint
		if err := rows.Scan(&epoch, &p.Total, &p.Errors, &p.Anomalies); err != nil {
			return nil, authDBError("scan timeline point", err)
		}
		result[epoch] = p
	}
	return result, authDBError("iterate timeline points", rows.Err())
}

func (r *Telemetry) Severity(ctx context.Context, org uuid.UUID, f model.LogFilter) (dto.Severity, error) {
	q := newLogSQL(org, f)
	const level = `NVL(UPPER("level"),'UNKNOWN')`
	rows, err := r.db.QueryContext(ctx, `SELECT * FROM (SELECT `+level+` AS severity, COUNT(*) FROM logs WHERE `+
		q.where()+` GROUP BY `+level+` ORDER BY COUNT(*) DESC,severity) WHERE ROWNUM <= 64`, q.args...)
	if err != nil {
		return dto.Severity{}, authDBError("query organization severity", err)
	}
	defer rows.Close()
	out := dto.Severity{Levels: make([]dto.SeverityCount, 0)}
	for rows.Next() {
		var level dto.SeverityCount
		if err := rows.Scan(&level.Level, &level.Count); err != nil {
			return dto.Severity{}, authDBError("scan severity", err)
		}
		out.Levels = append(out.Levels, level)
	}
	return out, authDBError("iterate severity", rows.Err())
}
