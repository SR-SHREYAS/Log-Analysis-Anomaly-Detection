package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/google/uuid"
)

type Telemetry struct{ db *sql.DB }

func NewTelemetry(db *sql.DB) *Telemetry { return &Telemetry{db} }

type logSQL struct {
	predicates []string
	args       []any
}

func (q *logSQL) bind(value any) string {
	q.args = append(q.args, value)
	return fmt.Sprintf(":b%d", len(q.args))
}

func (q *logSQL) add(prefix string, value any) {
	q.predicates = append(q.predicates, prefix+q.bind(value))
}

func (q *logSQL) where() string { return strings.Join(q.predicates, " AND ") }

func epochCeiling(t time.Time) int64 {
	if t.Nanosecond() != 0 {
		return t.Unix() + 1
	}
	return t.Unix()
}

func newLogSQL(org uuid.UUID, f model.LogFilter) *logSQL {
	q := &logSQL{}
	q.add("organization_id = ", org[:])
	if f.Service != "" {
		q.add("service = ", f.Service)
	}
	if f.Trace != "" {
		q.add("trace_id = ", f.Trace)
	}
	if f.Host != "" {
		q.add("host = ", f.Host)
	}
	if f.Query != "" {
		q.predicates = append(q.predicates, "DBMS_LOB.INSTR(LOWER(message), LOWER("+q.bind(f.Query)+")) > 0")
	}
	if len(f.Levels) > 0 {
		placeholders := make([]string, 0, len(f.Levels))
		for _, level := range f.Levels {
			placeholders = append(placeholders, q.bind(level))
		}
		q.predicates = append(q.predicates, `UPPER("level") IN (`+strings.Join(placeholders, ",")+")")
	}
	if f.Anomaly != nil {
		flag := "N"
		if *f.Anomaly {
			flag = "Y"
		}
		q.add("is_anomaly = ", flag)
	}
	if f.From != nil {
		q.add("timestamp_log >= ", epochCeiling(*f.From))
	}
	if f.To != nil {
		q.add("timestamp_log < ", epochCeiling(*f.To))
	}
	return q
}

const logOrder = " ORDER BY timestamp_log DESC NULLS LAST, log_id DESC"

func (r *Telemetry) Logs(ctx context.Context, org uuid.UUID, f model.LogFilter, pos *model.LogPosition, id uuid.UUID, limit int, preview bool) ([]model.DashboardLog, error) {
	q := newLogSQL(org, f)
	if id != uuid.Nil {
		q.add("log_id = ", id[:])
	}
	if pos != nil {
		if pos.Timestamp == nil {
			q.predicates = append(q.predicates, "(timestamp_log IS NULL AND log_id < HEXTORAW("+q.bind(pos.ID)+"))")
		} else {
			before, equal, raw := q.bind(*pos.Timestamp), q.bind(*pos.Timestamp), q.bind(pos.ID)
			q.predicates = append(q.predicates, "(timestamp_log IS NULL OR timestamp_log < TO_NUMBER("+before+") OR (timestamp_log = TO_NUMBER("+equal+") AND log_id < HEXTORAW("+raw+")))")
		}
	}
	message, explanation := "message", "ai_explanation"
	if preview {
		message, explanation = "DBMS_LOB.SUBSTR(message,1000,1)", "DBMS_LOB.SUBSTR(ai_explanation,512,1)"
	}
	query := `SELECT * FROM (SELECT RAWTOHEX(log_id), ` + message + `, service, "level", trace_id, host, timestamp_log,
        CASE is_anomaly WHEN 'Y' THEN 1 ELSE 0 END, ` + explanation + `, cluster_id, timestamp_processed,
        ingestion_event_id, api_key_id, accepted_at, labels, TO_CHAR(timestamp_log, 'FM9999999999999999999')
        FROM logs WHERE ` + q.where() + logOrder + ") WHERE ROWNUM <= " + q.bind(limit)
	rows, err := r.db.QueryContext(ctx, query, q.args...)
	if err != nil {
		return nil, authDBError("query organization logs", err)
	}
	defer rows.Close()
	result := make([]model.DashboardLog, 0)
	for rows.Next() {
		var row model.DashboardLog
		message, explanation, labels := clobScanner{ctx: ctx}, clobScanner{ctx: ctx}, clobScanner{ctx: ctx}
		err := rows.Scan(&row.ID, &message, &row.Service, &row.Level, &row.TraceID, &row.Host, &row.TimestampLog,
			&row.IsAnomaly, &explanation, &row.ClusterID, &row.TimestampProcessed, &row.IngestionEventID,
			&row.APIKeyID, &row.AcceptedAt, &labels, &row.Position.Timestamp)
		if err != nil {
			return nil, authDBError("scan organization log", err)
		}
		row.Message, row.AIExplanation = message.NullString, explanation.NullString
		row.Position.ID = row.ID
		if row.AcceptedAt != nil {
			*row.AcceptedAt = row.AcceptedAt.UTC()
		}
		if labels.Valid {
			row.Labels = json.RawMessage(labels.String)
		}
		result = append(result, row)
	}
	return result, authDBError("iterate organization logs", rows.Err())
}
