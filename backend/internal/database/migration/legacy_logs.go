package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var anomalyCheck = regexp.MustCompile(`^(?:(?i:is_anomaly)|"IS_ANOMALY")(?i:in)\('Y','N'\)$`)

func (db databaseSession) verifyLogsConstraints(ctx context.Context) error {
	rows, err := db.QueryContext(ctx, `
SELECT c.constraint_name, c.constraint_type, c.status, c.validated, c.deferrable, c.search_condition_vc,
       (SELECT LISTAGG(cc.column_name, ',') WITHIN GROUP (ORDER BY cc.position)
        FROM user_cons_columns cc WHERE cc.constraint_name = c.constraint_name),
       i.status, i.uniqueness, i.visibility
FROM user_constraints c
LEFT JOIN user_indexes i ON i.index_name = c.index_name AND i.table_name = c.table_name
WHERE c.table_name = 'LOGS' ORDER BY c.constraint_name`)
	if err != nil {
		return dbProblem("inspect logs constraints", err)
	}
	defer rows.Close()
	primary, coordinate, anomaly := false, false, false
	notNull := map[string]bool{
		"KAFKA_TOPIC": false, "KAFKA_PARTITION": false, "KAFKA_OFFSET": false,
		"IS_ANOMALY": false, "TIMESTAMP_PROCESSED": false,
	}
	for rows.Next() {
		var name, kind, status, validated, deferrable string
		var condition, columns, indexStatus, uniqueness, visibility sql.NullString
		if err := rows.Scan(&name, &kind, &status, &validated, &deferrable, &condition, &columns,
			&indexStatus, &uniqueness, &visibility); err != nil {
			return dbProblem("read logs constraint", err)
		}
		if status != "ENABLED" || validated != "VALIDATED" || deferrable != "NOT DEFERRABLE" {
			return fmt.Errorf("logs constraint %s is not enabled, validated and non-deferrable", name)
		}
		backed := indexStatus.String == "VALID" && uniqueness.String == "UNIQUE" && visibility.String == "VISIBLE"
		expr := compact(condition.String)
		switch {
		case kind == "P" && columns.String == "LOG_ID" && backed && !primary:
			primary = true
		case kind == "U" && name == "LOGS_KAFKA_COORDINATE_UK" &&
			columns.String == "KAFKA_TOPIC,KAFKA_PARTITION,KAFKA_OFFSET" && backed:
			coordinate = true
		case kind == "C" && columns.String == "IS_ANOMALY" && anomalyCheck.MatchString(expr) && !anomaly:
			anomaly = true
		case kind == "C":
			col := columns.String
			found, expected := notNull[col]
			if !expected || found || strings.ToUpper(expr) != `"`+col+`"ISNOTNULL` {
				return fmt.Errorf("unexpected check constraint %s on logs", name)
			}
			notNull[col] = true
		default:
			return fmt.Errorf("unexpected constraint %s on logs", name)
		}
	}
	if rows.Err() != nil {
		return dbProblem("inspect logs constraints", rows.Err())
	}
	if !primary || !coordinate || !anomaly {
		return errors.New("logs is missing its primary key, Kafka-coordinate uniqueness, or anomaly check")
	}
	for _, col := range []string{"KAFKA_TOPIC", "KAFKA_PARTITION", "KAFKA_OFFSET", "IS_ANOMALY", "TIMESTAMP_PROCESSED"} {
		if !notNull[col] {
			return fmt.Errorf("logs is missing its NOT NULL constraint on %s", col)
		}
	}
	return nil
}

func (db databaseSession) verifyNewestIndex(ctx context.Context) error {
	var kind, status, uniqueness, visibility string
	err := db.QueryRowContext(ctx, `
SELECT index_type, status, uniqueness, visibility
FROM user_indexes WHERE index_name = 'LOGS_NEWEST_FIRST_IX' AND table_name = 'LOGS'`).Scan(&kind, &status, &uniqueness, &visibility)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("logs is missing index LOGS_NEWEST_FIRST_IX")
	}
	if err != nil {
		return dbProblem("inspect newest-first index", err)
	}
	if kind != "FUNCTION-BASED NORMAL" || status != "VALID" || uniqueness != "NONUNIQUE" || visibility != "VISIBLE" {
		return errors.New("unexpected definition of index LOGS_NEWEST_FIRST_IX")
	}
	rows, err := db.QueryContext(ctx, `
SELECT c.descend, e.column_expression FROM user_ind_columns c
LEFT JOIN user_ind_expressions e ON e.index_name = c.index_name AND e.column_position = c.column_position
WHERE c.index_name = 'LOGS_NEWEST_FIRST_IX' ORDER BY c.column_position`)
	if err != nil {
		return dbProblem("inspect newest-first index columns", err)
	}
	defer rows.Close()
	expected := []string{`"TIMESTAMP_LOG"`, `"LOG_ID"`}
	i := 0
	for rows.Next() {
		var direction string
		var expression sql.NullString
		if err := rows.Scan(&direction, &expression); err != nil {
			return dbProblem("read newest-first index column", err)
		}
		expr := compact(expression.String)
		if i >= len(expected) || direction != "DESC" || (expr != expected[i] && expr != "SYS_OP_DESCEND("+expected[i]+")") {
			return errors.New("logs newest-first index must cover timestamp_log DESC, log_id DESC in that order")
		}
		i++
	}
	if rows.Err() != nil {
		return dbProblem("inspect newest-first index columns", rows.Err())
	}
	if i != len(expected) {
		return errors.New("logs newest-first index is missing a required column")
	}
	return nil
}
