package migration

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/sijms/go-ora/v3/network"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
)

func run(ctx context.Context, command string, out io.Writer) error {
	cfg, err := config.LoadMigration()
	if err != nil {
		return err
	}
	var files []file
	if command != "version" {
		files, err = discover(cfg.Directory)
		if err != nil {
			return err
		}
	}
	pool, err := database.NewOraclePool(cfg.Oracle)
	if err != nil {
		return err
	}
	defer pool.Close()
	return runWithPool(ctx, pool, cfg, command, files, out)
}

func runWithPool(ctx context.Context, pool *sql.DB, cfg config.Migration, command string, files []file, out io.Writer) error {
	connCtx, cancel := context.WithTimeout(ctx, cfg.Oracle.ConnectTimeout)
	conn, err := pool.Conn(connCtx)
	cancel()
	if err != nil {
		return dbProblem("connect to Oracle", err)
	}
	// Always discard the session, including when a canceled lock request has an
	// uncertain result. No potentially locked physical session returns to the pool.
	defer conn.Raw(func(any) error { return driver.ErrBadConn })
	db := databaseSession{conn}
	if err := db.lock(ctx, cfg.LockTimeout, command == "up"); err != nil {
		return err
	}
	runErr := runLocked(ctx, db, cfg.StatementTimeout, command, files, out)
	cleanup, cancel := context.WithTimeout(context.Background(), min(cfg.StatementTimeout, 5*time.Second))
	defer cancel()
	return errors.Join(runErr, db.unlock(cleanup))
}

func runLocked(ctx context.Context, db databaseSession, timeout time.Duration, command string, files []file, out io.Writer) error {
	readCtx, cancel := context.WithTimeout(ctx, timeout)
	state, err := db.inspect(readCtx)
	cancel()
	if err != nil {
		return err
	}
	switch command {
	case "status":
		return printStatus(out, files, state.history)
	case "version":
		for i := len(state.history) - 1; i >= 0; i-- {
			if state.history[i].status == applied {
				_, err = fmt.Fprintf(out, "%06d\n", state.history[i].version)
				return err
			}
		}
		_, err = fmt.Fprintln(out, "uninitialized")
		return err
	}
	if err := validateHistory(files, state.history); err != nil {
		return err
	}
	preflight, cancel := context.WithTimeout(ctx, timeout)
	baseline, err := db.checkBaseline(preflight, files, state)
	cancel()
	if err != nil {
		return err
	}
	if command == "validate" {
		_, err = fmt.Fprintln(out, "Migration state is valid")
		return err
	}
	if command != "up" {
		return errors.New("invalid migration command")
	}
	setup, cancel := context.WithTimeout(ctx, timeout)
	history, err := db.prepareHistory(setup, state, baseline)
	cancel()
	if err != nil {
		return err
	}
	return applyPending(ctx, db, files, history, timeout, out)
}

func printStatus(out io.Writer, files []file, history []record) error {
	byVersion := make(map[int]record, len(files)+len(history))
	for _, f := range files {
		byVersion[f.version] = record{version: f.version, name: f.name, status: "PENDING"}
	}
	for _, entry := range history {
		if entry.status == applying {
			entry.status = "INTERRUPTED"
		}
		byVersion[entry.version] = entry
	}
	versions := make([]int, 0, len(byVersion))
	for version := range byVersion {
		versions = append(versions, version)
	}
	sort.Ints(versions)
	if _, err := fmt.Fprintln(out, "VERSION NAME STATUS"); err != nil {
		return err
	}
	for _, version := range versions {
		entry := byVersion[version]
		if _, err := fmt.Fprintf(out, "%06d %s %s\n", version, entry.name, entry.status); err != nil {
			return err
		}
	}
	return nil
}

type executor interface {
	start(context.Context, file) error
	execute(context.Context, string) error
	finish(context.Context, int, string, int64) error
}

func (db databaseSession) execute(ctx context.Context, query string) error {
	_, err := db.ExecContext(ctx, query)
	return err
}

// applyPending is called only after the locked preflight validates history.
func applyPending(ctx context.Context, db executor, files []file, history []record, timeout time.Duration, out io.Writer) error {
	latest := 0
	if len(history) > 0 {
		latest = history[len(history)-1].version
	}
	for _, f := range files {
		if f.version <= latest {
			continue
		}
		if err := applyFile(ctx, db, f, timeout); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "%06d %s APPLIED\n", f.version, f.name); err != nil {
			return err
		}
	}
	return nil
}

func applyFile(ctx context.Context, db executor, f file, timeout time.Duration) error {
	started := time.Now()
	startCtx, cancel := context.WithTimeout(ctx, timeout)
	err := db.start(startCtx, f)
	cancel()
	if err != nil {
		return fmt.Errorf("migration %06d: %w", f.version, err)
	}
	for i, stmt := range f.statements {
		stmtCtx, cancel := context.WithTimeout(ctx, timeout)
		err := db.execute(stmtCtx, stmt.sql)
		cancel()
		if err != nil {
			operation := fmt.Sprintf("migration %06d statement %d (line %d)", f.version, i+1, stmt.line)
			// Give the failure marker a bounded chance even after cancellation.
			saveCtx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			saveErr := db.finish(saveCtx, f.version, failed, time.Since(started).Milliseconds())
			return errors.Join(dbProblem(operation, err), saveErr)
		}
	}
	finishCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := db.finish(finishCtx, f.version, applied, time.Since(started).Milliseconds()); err != nil {
		return fmt.Errorf("migration %06d: %w", f.version, err)
	}
	return nil
}

// dbProblem reports the Oracle error code without SQL, bind values, or credentials.
func dbProblem(operation string, err error) error {
	if err == nil {
		return nil
	}
	var oracle *network.OracleError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s: timed out", operation)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s: canceled", operation)
	case errors.As(err, &oracle):
		return fmt.Errorf("%s: ORA-%05d", operation, oracle.ErrCode)
	default:
		return fmt.Errorf("%s: Oracle operation failed", operation)
	}
}
