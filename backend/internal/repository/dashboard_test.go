package repository

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
)

type logDriver struct{ rows *logRows }

func (d logDriver) Open(string) (driver.Conn, error) { return logConnection{d.rows}, nil }

type logConnection struct{ rows *logRows }

func (c logConnection) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected Prepare")
}
func (c logConnection) Close() error              { return nil }
func (c logConnection) Begin() (driver.Tx, error) { return nil, errors.New("unexpected Begin") }
func (c logConnection) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.rows.args = args
	if !strings.Contains(query, `RAWTOHEX(log_id)`) ||
		!strings.Contains(query, "ORDER BY timestamp_log DESC NULLS LAST, log_id DESC") ||
		!strings.Contains(query, "WHERE organization_id = :organization_id") ||
		!strings.Contains(query, "ROWNUM <= :row_limit") {
		return nil, errors.New("unexpected SQL for dashboard logs")
	}
	return c.rows, nil
}

type logRows struct {
	values   []driver.Value
	args     []driver.NamedValue
	readErr  error
	closeCnt int
}

func (r *logRows) Columns() []string {
	return []string{
		"_id", "message", "service", "level", "trace_id", "host", "timestamp_log",
		"is_anomaly", "ai_explanation", "cluster_id", "timestamp_processed",
	}
}

func (r *logRows) Next(dest []driver.Value) error {
	if r.values != nil {
		copy(dest, r.values)
		r.values = nil
		return nil
	}
	if r.readErr != nil {
		return r.readErr
	}
	return io.EOF
}

func (r *logRows) Close() error {
	r.closeCnt++
	return nil
}

func TestDashboardRepositoryClosesRowsAndBindsLimit(t *testing.T) {
	rows := &logRows{values: []driver.Value{
		"00112233445566778899AABBCCDDEEFF", nil, "api", "error", nil, nil, nil,
		"1", strings.Repeat("explanation", 1024), nil, "1716912330.125",
	}}
	sql.Register("dashboard_rows_test", logDriver{rows})
	db, err := sql.Open("dashboard_rows_test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	orgID := uuid.New()
	if _, err := NewDashboard(db).Logs(context.Background(), uuid.Nil, 50); err == nil || rows.args != nil {
		t.Fatal("nil tenant reached SQL")
	}
	logs, err := NewDashboard(db).Logs(context.Background(), orgID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if want := []driver.NamedValue{{Name: "organization_id", Ordinal: 1, Value: orgID[:]}, {Name: "row_limit", Ordinal: 2, Value: int64(50)}}; !reflect.DeepEqual(rows.args, want) {
		t.Errorf("SQL arguments = %v, want %v", rows.args, want)
	}
	if rows.closeCnt != 1 {
		t.Errorf("rows closed %d times", rows.closeCnt)
	}
	if len(logs) != 1 {
		t.Fatalf("got %d rows", len(logs))
	}
	entry := logs[0]
	if entry.ID != "00112233445566778899AABBCCDDEEFF" || !entry.IsAnomaly || !entry.AIExplanation.Valid ||
		entry.AIExplanation.String != strings.Repeat("explanation", 1024) ||
		entry.TimestampProcessed != 1716912330.125 || entry.TimestampLog.Valid || entry.ClusterID.Valid || entry.Message.Valid {
		t.Fatal("database fields did not scan correctly")
	}
}

func TestDashboardRepositoryReturnsIterationErrors(t *testing.T) {
	failure := errors.New("interrupted row iteration")
	rows := &logRows{readErr: failure}
	sql.Register("dashboard_iteration_test", logDriver{rows})
	db, err := sql.Open("dashboard_iteration_test", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := NewDashboard(db).Logs(context.Background(), uuid.New(), 50); !errors.Is(err, failure) {
		t.Fatalf("expected row error, got %v", err)
	}
	if rows.closeCnt != 1 {
		t.Errorf("rows closed %d times after an error", rows.closeCnt)
	}
}

// Run with RUN_ORACLE_INTEGRATION=1 and the usual Oracle application settings.
func TestDashboardRepositoryLiveOracle(t *testing.T) {
	if os.Getenv("RUN_ORACLE_INTEGRATION") != "1" {
		t.Skip("set RUN_ORACLE_INTEGRATION=1 to query a live Oracle schema")
	}
	cfg, err := config.LoadAPI()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Oracle.PoolMin = max(cfg.Oracle.PoolMin, 2)
	cfg.Oracle.PoolMax = max(cfg.Oracle.PoolMax, cfg.Oracle.PoolMin)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := database.OpenOracle(ctx, cfg.Oracle)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := db.Stats().OpenConnections; got < 2 {
		t.Fatalf("expected at least two Oracle connections, got %d", got)
	}
	rows, err := NewDashboard(db).Logs(ctx, uuid.New(), 200)
	if err != nil || len(rows) != 0 {
		t.Fatalf("unmatched tenant query returned %d rows (%v)", len(rows), err)
	}
	t.Logf("queried %d live Oracle log rows", len(rows))
}
