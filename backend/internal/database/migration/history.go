package migration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

const (
	applying = "APPLYING"
	applied  = "APPLIED"
	failed   = "FAILED"
)

const createHistory = `
CREATE TABLE sentinel_schema_migrations (
  version      NUMBER(6,0) NOT NULL,
  name         VARCHAR2(100 CHAR) NOT NULL,
  checksum     VARCHAR2(64 CHAR) NOT NULL,
  status       VARCHAR2(8 CHAR) NOT NULL,
  started_at   TIMESTAMP(6) WITH TIME ZONE NOT NULL,
  applied_at   TIMESTAMP(6) WITH TIME ZONE,
  execution_ms NUMBER(19,0),
  CONSTRAINT sentinel_migration_pk PRIMARY KEY (version),
  CONSTRAINT sentinel_migration_version_ck CHECK (version > 0),
  CONSTRAINT sentinel_migration_name_ck CHECK (REGEXP_LIKE(name, '^[a-z][a-z0-9]*(_[a-z0-9]+)*$', 'c')),
  CONSTRAINT sentinel_migration_checksum_ck CHECK (REGEXP_LIKE(checksum, '^[0-9a-f]{64}$', 'c')),
  CONSTRAINT sentinel_migration_duration_ck CHECK (execution_ms >= 0),
  CONSTRAINT sentinel_migration_state_ck CHECK (
       (status = 'APPLYING' AND applied_at IS NULL AND execution_ms IS NULL)
    OR (status = 'APPLIED' AND applied_at IS NOT NULL)
    OR (status = 'FAILED' AND applied_at IS NULL)
  )
)`

type databaseSession struct {
	*sql.Conn
}

type record struct {
	version  int
	name     string
	checksum string
	status   string
}

type snapshot struct {
	historyExists bool
	legacyCurrent bool
	legacyArchive bool
	logsExist     bool
	history       []record
}

func (db databaseSession) inspect(ctx context.Context) (snapshot, error) {
	var state snapshot
	var current bool
	rows, err := db.QueryContext(ctx, `
SELECT table_name FROM user_tables
WHERE table_name IN ('SENTINEL_SCHEMA_MIGRATIONS', 'SENTINEL_SCHEMA_MIGRATIONS_LEGACY', 'LOGS')`)
	if err != nil {
		return state, dbProblem("inspect migration tables", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return state, dbProblem("read migration table name", err)
		}
		switch name {
		case "SENTINEL_SCHEMA_MIGRATIONS":
			current = true
		case "SENTINEL_SCHEMA_MIGRATIONS_LEGACY":
			state.legacyArchive = true
		case "LOGS":
			state.logsExist = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return state, dbProblem("inspect migration tables", err)
	}
	if !current {
		return state, nil
	}
	var versionType string
	if err := db.QueryRowContext(ctx, `
SELECT data_type FROM user_tab_columns
WHERE table_name = 'SENTINEL_SCHEMA_MIGRATIONS' AND column_name = 'VERSION'`).Scan(&versionType); err != nil {
		return state, dbProblem("inspect migration version column", err)
	}
	switch versionType {
	case "VARCHAR2":
		state.legacyCurrent = true
	case "NUMBER":
		state.historyExists = true
		state.history, err = db.readHistory(ctx)
	default:
		return state, errors.New("unsupported migration history version column type")
	}
	return state, err
}

func (db databaseSession) readHistory(ctx context.Context) ([]record, error) {
	rows, err := db.QueryContext(ctx, `
SELECT version, name, checksum, status FROM sentinel_schema_migrations ORDER BY version`)
	if err != nil {
		return nil, dbProblem("read versioned migration history", err)
	}
	defer rows.Close()
	var history []record
	for rows.Next() {
		var entry record
		if err := rows.Scan(&entry.version, &entry.name, &entry.checksum, &entry.status); err != nil {
			return nil, dbProblem("read versioned migration history row", err)
		}
		history = append(history, entry)
	}
	return history, dbProblem("read versioned migration history", rows.Err())
}

func (db databaseSession) start(ctx context.Context, f file) error {
	_, err := db.ExecContext(ctx, `
INSERT INTO sentinel_schema_migrations (version, name, checksum, status, started_at)
VALUES (:1, :2, :3, 'APPLYING', SYSTIMESTAMP AT TIME ZONE 'UTC')`, f.version, f.name, f.checksum)
	return dbProblem("persist APPLYING", err)
}

func (db databaseSession) finish(ctx context.Context, version int, status string, ms int64) error {
	result, err := db.ExecContext(ctx, `
UPDATE sentinel_schema_migrations
SET status = :1, applied_at = CASE WHEN :2 = 'APPLIED' THEN SYSTIMESTAMP AT TIME ZONE 'UTC' END,
    execution_ms = :3
WHERE version = :4 AND status = 'APPLYING'`, status, status, ms, version)
	if err != nil {
		return dbProblem("persist "+status, err)
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return fmt.Errorf("persist %s: expected one APPLYING history row", status)
	}
	return nil
}

var (
	migrationName = regexp.MustCompile(`^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$`)
	checksumHex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func validateHistory(files []file, history []record) error {
	byVersion := make(map[int]file, len(files))
	for _, f := range files {
		byVersion[f.version] = f
	}
	latest := 0
	for _, entry := range history {
		if entry.version <= latest || entry.version > 999999 || len(entry.name) > 100 ||
			!migrationName.MatchString(entry.name) || !checksumHex.MatchString(entry.checksum) {
			return fmt.Errorf("invalid migration history row for version %06d", entry.version)
		}
		switch entry.status {
		case applying:
			return fmt.Errorf("migration %06d is interrupted (APPLYING); inspect Oracle and follow manual recovery", entry.version)
		case failed:
			return fmt.Errorf("migration %06d is FAILED; inspect Oracle and follow manual recovery", entry.version)
		case applied:
			f, exists := byVersion[entry.version]
			if !exists {
				return fmt.Errorf("applied migration %06d has no matching file", entry.version)
			}
			if f.name != entry.name || f.checksum != entry.checksum {
				return fmt.Errorf("applied migration %06d name or SHA-256 checksum changed", entry.version)
			}
			delete(byVersion, entry.version)
			latest = entry.version
		default:
			return fmt.Errorf("invalid migration status for version %06d", entry.version)
		}
	}
	for _, f := range files {
		if _, pending := byVersion[f.version]; pending && f.version < latest {
			return fmt.Errorf("pending migration %06d is below applied version %06d", f.version, latest)
		}
	}
	return nil
}
