package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const (
	legacyMarker = "001_initial_logs"
	// Only this exact initial migration can be recorded from the legacy marker.
	initialChecksum = "52ec8948b02de6928bca31707d6b96221749f8972b320d1498f00f949fefc64e"
)

func (db databaseSession) checkBaseline(ctx context.Context, files []file, state snapshot) (*file, error) {
	if state.legacyCurrent && state.legacyArchive {
		return nil, errors.New("both legacy migration tables exist; inspect history before proceeding")
	}
	if len(state.history) > 0 {
		if state.history[0].version != 1 || !state.logsExist {
			return nil, errors.New("migration history and logs table do not agree on the initial migration")
		}
		return nil, nil
	}
	if len(files) == 0 || files[0].version != 1 || files[0].name != "initial_logs" || files[0].checksum != initialChecksum {
		return nil, errors.New("the original 000001_initial_logs.sql is required to establish the initial schema")
	}
	if !state.legacyCurrent && !state.legacyArchive {
		if state.logsExist {
			return nil, errors.New("logs exists without a versioned baseline or legacy migration marker")
		}
		return nil, nil
	}
	table, query := "SENTINEL_SCHEMA_MIGRATIONS", "SELECT COUNT(*) FROM sentinel_schema_migrations WHERE version = :1"
	if state.legacyArchive {
		table, query = "SENTINEL_SCHEMA_MIGRATIONS_LEGACY", "SELECT COUNT(*) FROM sentinel_schema_migrations_legacy WHERE version = :1"
	}
	if err := db.verifyLegacyHistory(ctx, table); err != nil {
		return nil, err
	}
	var markers int
	if err := db.QueryRowContext(ctx, query, legacyMarker).Scan(&markers); err != nil {
		return nil, dbProblem("read legacy migration marker", err)
	}
	if markers != 1 || !state.logsExist {
		return nil, errors.New("legacy history requires both the 001_initial_logs marker and logs table")
	}
	if err := db.verifyLogs(ctx); err != nil {
		return nil, fmt.Errorf("legacy logs schema: %w", err)
	}
	return &files[0], nil
}

func (db databaseSession) verifyLegacyHistory(ctx context.Context, table string) error {
	if err := db.verifyColumns(ctx, table, []column{
		{"VERSION", "VARCHAR2(100 CHAR)", "N", ""},
		{"APPLIED_AT", "TIMESTAMP(6) WITH TIME ZONE", "N", "SYSTIMESTAMP"},
	}); err != nil {
		return fmt.Errorf("legacy history layout: %w", err)
	}
	var keys int
	if err := db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM user_constraints c
WHERE c.table_name = :1 AND c.constraint_type = 'P' AND c.status = 'ENABLED' AND c.validated = 'VALIDATED'
  AND (SELECT COUNT(*) FROM user_cons_columns cc WHERE cc.constraint_name = c.constraint_name) = 1
  AND EXISTS (SELECT 1 FROM user_cons_columns cc
              WHERE cc.constraint_name = c.constraint_name AND cc.column_name = 'VERSION' AND cc.position = 1)`,
		table).Scan(&keys); err != nil {
		return dbProblem("inspect legacy history primary key", err)
	}
	if keys != 1 {
		return errors.New("legacy history requires an enabled, validated primary key on VERSION")
	}
	return nil
}

func (db databaseSession) prepareHistory(ctx context.Context, state snapshot, baseline *file) ([]record, error) {
	if state.legacyCurrent {
		if _, err := db.ExecContext(ctx, `ALTER TABLE sentinel_schema_migrations RENAME TO sentinel_schema_migrations_legacy`); err != nil {
			return nil, dbProblem("archive legacy migration history", err)
		}
	}
	if !state.historyExists {
		if _, err := db.ExecContext(ctx, createHistory); err != nil {
			return nil, dbProblem("create versioned migration history", err)
		}
	}
	if baseline != nil {
		result, err := db.ExecContext(ctx, `
INSERT INTO sentinel_schema_migrations (version, name, checksum, status, started_at, applied_at)
SELECT :1, :2, :3, 'APPLIED', applied_at AT TIME ZONE 'UTC', applied_at AT TIME ZONE 'UTC'
FROM sentinel_schema_migrations_legacy WHERE version = :4`,
			baseline.version, baseline.name, baseline.checksum, legacyMarker)
		if err != nil {
			return nil, dbProblem("record verified legacy baseline", err)
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return nil, errors.New("expected to record one verified legacy baseline")
		}
		return []record{{baseline.version, baseline.name, baseline.checksum, applied}}, nil
	}
	return state.history, nil
}

type column struct {
	name, dataType, nullable, defaultValue string
}

func (db databaseSession) verifyColumns(ctx context.Context, table string, expected []column) error {
	rows, err := db.QueryContext(ctx, `
SELECT column_name, CASE
    WHEN data_type IN ('VARCHAR2', 'CHAR') THEN data_type || '(' || char_length ||
        CASE char_used WHEN 'C' THEN ' CHAR)' ELSE ' BYTE)' END
    WHEN data_type = 'RAW' THEN 'RAW(' || data_length || ')'
    WHEN data_type = 'NUMBER' AND data_precision IS NOT NULL THEN 'NUMBER(' || data_precision || ',' || data_scale || ')'
    ELSE data_type
  END, nullable, data_default, virtual_column, default_on_null
FROM user_tab_cols WHERE table_name = :1 AND user_generated = 'YES'
ORDER BY column_id`, table)
	if err != nil {
		return dbProblem("inspect "+table+" columns", err)
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var actual column
		var defaultValue sql.NullString
		var virtual, defaultOnNull string
		if err := rows.Scan(&actual.name, &actual.dataType, &actual.nullable, &defaultValue, &virtual, &defaultOnNull); err != nil {
			return dbProblem("read "+table+" column definition", err)
		}
		actual.defaultValue = strings.ToUpper(compact(defaultValue.String))
		if i >= len(expected) || actual != expected[i] || virtual != "NO" || defaultOnNull != "NO" {
			return fmt.Errorf("unexpected column definition for %s.%s", table, actual.name)
		}
		i++
	}
	if rows.Err() != nil {
		return dbProblem("inspect "+table+" columns", rows.Err())
	}
	if i != len(expected) {
		return fmt.Errorf("%s has %d columns, expected %d", table, i, len(expected))
	}
	return nil
}

func compact(s string) string {
	var result strings.Builder
	var quote rune
	for _, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case unicode.IsSpace(c):
			continue
		}
		result.WriteRune(c)
	}
	return result.String()
}

func (db databaseSession) verifyLogs(ctx context.Context) error {
	if err := db.verifyColumns(ctx, "LOGS", []column{
		{"LOG_ID", "RAW(16)", "N", "SYS_GUID()"},
		{"KAFKA_TOPIC", "VARCHAR2(249 CHAR)", "N", ""},
		{"KAFKA_PARTITION", "NUMBER(10,0)", "N", ""},
		{"KAFKA_OFFSET", "NUMBER(19,0)", "N", ""},
		{"MESSAGE", "CLOB", "Y", ""},
		{"SERVICE", "VARCHAR2(255 CHAR)", "Y", ""},
		{"level", "VARCHAR2(64 CHAR)", "Y", ""},
		{"TRACE_ID", "VARCHAR2(512 CHAR)", "Y", ""},
		{"HOST", "VARCHAR2(255 CHAR)", "Y", ""},
		{"TIMESTAMP_LOG", "NUMBER(19,0)", "Y", ""},
		{"IS_ANOMALY", "CHAR(1 CHAR)", "N", ""},
		{"AI_EXPLANATION", "CLOB", "Y", ""},
		{"CLUSTER_ID", "NUMBER(19,0)", "Y", ""},
		{"TIMESTAMP_PROCESSED", "NUMBER(20,6)", "N", ""},
	}); err != nil {
		return err
	}
	if err := db.verifyLogsConstraints(ctx); err != nil {
		return err
	}
	return db.verifyNewestIndex(ctx)
}
