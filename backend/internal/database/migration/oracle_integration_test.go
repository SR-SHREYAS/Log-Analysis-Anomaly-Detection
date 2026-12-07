package migration

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/router"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

// Each case owns a newly created Oracle user. It never migrates the configured application account.
func TestOracleMigrations(t *testing.T) {
	if os.Getenv("RUN_ORACLE_MIGRATION_INTEGRATION") != "1" {
		t.Skip("set RUN_ORACLE_MIGRATION_INTEGRATION=1 to test isolated Oracle schemas")
	}
	initial, err := os.ReadFile(filepath.Join(productionMigrations, "000001_initial_logs.sql"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	admin := oracleTestAdmin(t, ctx)

	newSchema := func(t *testing.T) (*sql.DB, string) {
		t.Helper()
		pool, _ := createOracleTestSchema(t, ctx, admin)
		dir := t.TempDir()
		writeFixture(t, dir, "000001_initial_logs.sql", string(initial))
		t.Setenv("MIGRATIONS_DIR", dir)
		return pool, dir
	}

	t.Run("fresh read-only commands and no-op rerun", func(t *testing.T) {
		db, _ := newSchema(t)
		requireCLI(t, ctx, "status", 0, "000001 initial_logs PENDING")
		requireCLI(t, ctx, "validate", 0, "is valid")
		requireCLI(t, ctx, "version", 0, "uninitialized")
		if got := oracleInt(t, ctx, db, "SELECT COUNT(*) FROM user_tables"); got != 0 {
			t.Fatalf("read-only commands created %d tables", got)
		}
		requireCLI(t, ctx, "up", 0, "000001 initial_logs APPLIED")
		before := logsObject(t, ctx, db)
		requireCLI(t, ctx, "up", 0, "")
		if logsObject(t, ctx, db) != before {
			t.Fatal("no-op run changed the logs table")
		}
		requireCLI(t, ctx, "version", 0, "000001")
		if got := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM sentinel_schema_migrations
WHERE status = 'APPLIED' AND execution_ms >= 0 AND applied_at >= started_at
AND EXTRACT(TIMEZONE_HOUR FROM started_at) = 0 AND EXTRACT(TIMEZONE_HOUR FROM applied_at) = 0`); got != 1 {
			t.Fatalf("expected one applied UTC history row, got %d", got)
		}
	})

	seedLegacy := func(t *testing.T, db *sql.DB) {
		t.Helper()
		statements, err := parseSQL(string(initial))
		if err != nil {
			t.Fatal(err)
		}
		for _, stmt := range statements {
			execOracle(t, ctx, db, stmt.sql)
		}
		execOracle(t, ctx, db, `CREATE TABLE sentinel_schema_migrations (
version VARCHAR2(100 CHAR) PRIMARY KEY, applied_at TIMESTAMP(6) WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL)`)
		execOracle(t, ctx, db, `INSERT INTO sentinel_schema_migrations (version, applied_at)
VALUES ('001_initial_logs', TIMESTAMP '2025-01-02 03:04:05.123456 +05:30')`)
		execOracle(t, ctx, db, `INSERT INTO sentinel_schema_migrations (version) VALUES ('old_custom_history')`)
		execOracle(t, ctx, db, `INSERT INTO logs (kafka_topic,kafka_partition,kafka_offset,message,"level",timestamp_log,is_anomaly,timestamp_processed)
VALUES ('legacy',0,1,'existing log','warn',1735776000,'N',1735776000.456789)`)
	}

	for _, scenario := range []struct {
		name  string
		stage []string
	}{
		{name: "legacy reconciliation preserves rows and history"},
		{name: "resume after legacy history rename", stage: []string{
			"ALTER TABLE sentinel_schema_migrations RENAME TO sentinel_schema_migrations_legacy",
		}},
		{name: "resume after versioned history creation", stage: []string{
			"ALTER TABLE sentinel_schema_migrations RENAME TO sentinel_schema_migrations_legacy",
			createHistory,
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			db, _ := newSchema(t)
			seedLegacy(t, db)
			for _, ddl := range scenario.stage {
				execOracle(t, ctx, db, ddl)
			}
			before := logsObject(t, ctx, db)
			requireCLI(t, ctx, "validate", 0, "is valid")
			requireCLI(t, ctx, "up", 0, "")
			requireCLI(t, ctx, "up", 0, "")
			requireCLI(t, ctx, "version", 0, "000001")
			if logsObject(t, ctx, db) != before || oracleInt(t, ctx, db, `SELECT COUNT(*) FROM logs
WHERE kafka_topic = 'legacy' AND DBMS_LOB.SUBSTR(message, 100, 1) = 'existing log'
AND "level" = 'warn' AND timestamp_processed = 1735776000.456789 AND log_id IS NOT NULL`) != 1 {
				t.Fatal("logs table or its existing row changed")
			}
			if oracleInt(t, ctx, db, "SELECT COUNT(*) FROM sentinel_schema_migrations_legacy") != 2 ||
				oracleInt(t, ctx, db, `SELECT COUNT(*) FROM sentinel_schema_migrations n
JOIN sentinel_schema_migrations_legacy l ON l.version = '001_initial_logs'
WHERE n.version = 1 AND n.status = 'APPLIED' AND n.applied_at = l.applied_at AND n.started_at = n.applied_at
AND EXTRACT(TIMEZONE_HOUR FROM n.applied_at) = 0 AND n.execution_ms IS NULL`) != 1 {
				t.Fatal("legacy history or its original timestamp was not preserved")
			}
		})
	}

	for _, scenario := range []struct{ name, ddl, want string }{
		{"missing index", "DROP INDEX logs_newest_first_ix", "missing index"},
		{"unexpected column", "ALTER TABLE logs ADD (extra_number NUMBER(10))", "column definition"},
		{"missing legacy marker", "DELETE FROM sentinel_schema_migrations WHERE version = '001_initial_logs'", "requires both"},
	} {
		t.Run("reject inconsistent legacy schema/"+scenario.name, func(t *testing.T) {
			db, _ := newSchema(t)
			seedLegacy(t, db)
			execOracle(t, ctx, db, scenario.ddl)
			requireCLI(t, ctx, "validate", 1, scenario.want)
			requireCLI(t, ctx, "up", 1, scenario.want)
			if oracleInt(t, ctx, db, "SELECT COUNT(*) FROM user_tables WHERE table_name = 'SENTINEL_SCHEMA_MIGRATIONS_LEGACY'") != 0 {
				t.Fatal("inconsistent baseline should never be archived")
			}
		})
	}

	t.Run("subsequent migration changed and missing files", func(t *testing.T) {
		db, dir := newSchema(t)
		requireCLI(t, ctx, "up", 0, "APPLIED")
		const name = "000003_followup.sql"
		const followup = `-- DDL and DML each use their own delimiter.
CREATE TABLE migration_probe (note VARCHAR2(100))
/
-- The slash and semicolon are literal text.
INSERT INTO migration_probe VALUES ('a;/''b')
/
`
		writeFixture(t, dir, name, followup)
		requireCLI(t, ctx, "up", 0, "000003 followup APPLIED")
		if oracleInt(t, ctx, db, `SELECT COUNT(*) FROM migration_probe WHERE note = 'a;/''b'`) != 1 {
			t.Fatal("expected one committed DML row")
		}
		writeFixture(t, dir, "000002_inserted.sql", simpleSQL)
		requireCLI(t, ctx, "validate", 1, "below applied version")
		removeFixture(t, dir, "000002_inserted.sql")
		writeFixture(t, dir, name, followup+"-- changed bytes\n")
		requireCLI(t, ctx, "validate", 1, "checksum changed")
		requireCLI(t, ctx, "up", 1, "checksum changed")
		removeFixture(t, dir, name)
		requireCLI(t, ctx, "validate", 1, "no matching file")
		requireCLI(t, ctx, "up", 1, "no matching file")
		requireCLI(t, ctx, "version", 0, "000003")
	})

	t.Run("concurrent runners and DDL-proof session lock", func(t *testing.T) {
		db, _ := newSchema(t)
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		session := databaseSession{conn}
		if err := session.lock(ctx, 2*time.Second, true); err != nil {
			t.Fatal(err)
		}
		execOracle(t, ctx, conn, "CREATE TABLE migration_lock_probe (n NUMBER)")
		requireCLI(t, ctx, "up", 1, "Oracle migration lock")
		if oracleInt(t, ctx, db, "SELECT COUNT(*) FROM user_tables WHERE table_name = 'SENTINEL_SCHEMA_MIGRATIONS'") != 0 {
			t.Fatal("waiting runner modified history")
		}
		// Disconnect without explicit release to exercise Oracle's session cleanup.
		if err := conn.Raw(func(any) error { return driver.ErrBadConn }); err != driver.ErrBadConn {
			t.Fatalf("discard lock session: %v", err)
		}
		var results [2]string
		var codes [2]int
		var wg sync.WaitGroup
		for i := range results {
			wg.Go(func() {
				var out bytes.Buffer
				codes[i] = CLI(ctx, []string{"up"}, &out, &out)
				results[i] = out.String()
			})
		}
		wg.Wait()
		if codes != [2]int{0, 0} || strings.Count(results[0]+results[1], "APPLIED") != 1 {
			t.Fatalf("concurrent runners: %v %q", codes, results)
		}
	})

	t.Run("failed statement and blocked retry", func(t *testing.T) {
		db, dir := newSchema(t)
		writeFixture(t, dir, "000002_bad.sql", simpleSQL+"CREATE INDEX no_column_ix ON temp_migration (absent_column)\n/\n")
		writeFixture(t, dir, "000003_after_failure.sql", "CREATE TABLE after_failure (n NUMBER)\n/\n")
		requireCLI(t, ctx, "up", 1, "000002 statement 2 (line 3): ORA-00904")
		requireCLI(t, ctx, "status", 0, "000002 bad FAILED")
		requireCLI(t, ctx, "version", 0, "000001")
		requireCLI(t, ctx, "validate", 1, "000002 is FAILED")
		requireCLI(t, ctx, "up", 1, "000002 is FAILED")
		if oracleInt(t, ctx, db, "SELECT COUNT(*) FROM user_tables WHERE table_name = 'TEMP_MIGRATION'") != 1 ||
			oracleInt(t, ctx, db, "SELECT COUNT(*) FROM user_tables WHERE table_name = 'AFTER_FAILURE'") != 0 {
			t.Fatal("first DDL should persist and later migrations should be blocked")
		}
	})

	t.Run("interrupted applying state", func(t *testing.T) {
		db, dir := newSchema(t)
		requireCLI(t, ctx, "up", 0, "APPLIED")
		writeFixture(t, dir, "000002_interrupted.sql", simpleSQL)
		files, err := discover(dir)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		session := databaseSession{conn}
		defer conn.Close()
		if err := session.lock(ctx, 2*time.Second, true); err != nil {
			t.Fatal(err)
		}
		if err := session.start(ctx, files[1]); err != nil {
			t.Fatal(err)
		}
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		requireCLI(t, ctx, "status", 0, "000002 interrupted INTERRUPTED")
		requireCLI(t, ctx, "validate", 1, "000002 is interrupted")
		requireCLI(t, ctx, "up", 1, "000002 is interrupted")
		if oracleInt(t, ctx, db, "SELECT COUNT(*) FROM user_tables WHERE table_name = 'TEMP_MIGRATION'") != 0 {
			t.Fatal("interrupted migration was replayed")
		}
	})

	t.Run("Python processor and dashboard repository", func(t *testing.T) {
		db, _ := newSchema(t)
		t.Setenv("MIGRATIONS_DIR", productionMigrations)
		requireCLI(t, ctx, "up", 0, "APPLIED")
		python := os.Getenv("MIGRATION_TEST_PYTHON")
		if python == "" {
			python = "python3"
		}
		cmd := exec.CommandContext(ctx, python, "-c", `
from types import SimpleNamespace
from processor import build_log_bindings, create_database_pool, ensure_database_ready, persist_log

pool = create_database_pool()
try:
    ensure_database_ready(pool)
    kafka = SimpleNamespace(topic="oracle-migration-probe", partition=0, offset=1)
    bindings = build_log_bindings("processor persisted this row",
        {"service": "migration-test", "level": "warn", "timestamp": 1735776000},
        7, False, None, kafka)
    assert persist_log(pool, bindings)
    assert persist_log(pool, bindings)
finally:
    pool.close()
`)
		cmd.Dir = "../../../../processing-service"
		// Suppress Python tracebacks containing connection settings; keep setup errors actionable.
		cmd.Stderr = io.Discard
		if err := cmd.Run(); err != nil {
			t.Fatalf("processor smoke test failed (%v); check MIGRATION_TEST_PYTHON and processing-service requirements", err)
		}
		cfg, err := config.LoadAPI()
		if err != nil {
			t.Fatal(err)
		}
		pool, err := database.OpenOracle(ctx, cfg.Oracle)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		httpHandler := router.NewDashboard(handler.NewDashboard(service.NewDashboard(
			repository.NewDashboard(pool), func(ctx context.Context) error { return database.CheckReady(ctx, pool) },
			cfg.Oracle.QueryTimeout,
		)), nil, nil, cfg.Auth, nil)
		for _, tc := range []struct {
			path, want string
			status     int
		}{
			{"/api/health", `"status":"ok"`, 200},
			{"/api/logs", `"code":"LEGACY_ENDPOINT_REMOVED"`, 410},
		} {
			out := httptest.NewRecorder()
			httpHandler.ServeHTTP(out, httptest.NewRequest("GET", tc.path, nil))
			if out.Code != tc.status || strings.Count(out.Body.String(), tc.want) != 1 {
				t.Fatalf("%s: got %d %s", tc.path, out.Code, out.Body)
			}
		}
		if got := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM logs WHERE kafka_topic = 'oracle-migration-probe'
			AND organization_id IS NULL AND DBMS_LOB.SUBSTR(message, 100, 1) = 'processor persisted this row'`); got != 1 {
			t.Fatalf("processor inserted %d unassigned logs (want 1)", got)
		}
		api := liveAuthRouter(t, pool, repository.NewAuth(pool), true)
		email := "processor-check@example.test"
		requireLiveStatus(t, liveAuthRequest(api, "POST", liveAuthPath+"/register", liveRegisterBody(email), nil), 201, "")
		cookie, _ := liveLogin(t, api, email, nil)
		org := createLiveOrganization(t, api, cookie, "processor-check")
		res := liveAuthRequest(api, "GET", liveOrganizationsPath+"/"+org.ID+"/logs", "", cookie)
		requireLiveStatus(t, res, 200, "")
		if res.Body.String() != "[]" {
			t.Fatalf("organization API exposed an unassigned processor log: %s", res.Body)
		}
	})
}

func oracleTestAdmin(t *testing.T, ctx context.Context) *sql.DB {
	t.Helper()
	adminPassword := os.Getenv("MIGRATION_TEST_SYS_PASSWORD")
	endpoint := os.Getenv("ORACLE_CONNECT_STRING")
	if adminPassword == "" || endpoint == "" {
		t.Fatal("set MIGRATION_TEST_SYS_PASSWORD and ORACLE_CONNECT_STRING for an isolated test PDB")
	}
	admin, err := database.NewOraclePool(config.Oracle{
		User: "SYS", Password: adminPassword, ConnectString: endpoint, PoolMax: 1,
		ConnectTimeout: 10 * time.Second, QueryTimeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	var pdb string
	if err := admin.QueryRowContext(ctx, `SELECT SYS_CONTEXT('USERENV', 'CON_NAME') FROM dual`).Scan(&pdb); err != nil {
		t.Fatal(dbProblem("connect to test PDB as SYS", err))
	}
	if pdb == "CDB$ROOT" || pdb == "PDB$SEED" {
		t.Fatal("connect to a writable test PDB")
	}
	return admin
}

func createOracleTestSchema(t *testing.T, ctx context.Context, admin *sql.DB) (*sql.DB, config.Oracle) {
	t.Helper()
	// Only generated ASCII hex occurs in these test-only Oracle identifiers and passwords.
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		t.Fatal(err)
	}
	user := fmt.Sprintf("SNT_M_%X", entropy[:7])
	password := fmt.Sprintf("TestA1_%x", entropy[7:])
	execOracle(t, ctx, admin, fmt.Sprintf(`CREATE USER %s IDENTIFIED BY "%s" DEFAULT TABLESPACE SENTINEL_DATA QUOTA 20M ON SENTINEL_DATA`,
		user, password))
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(cleanup, "DROP USER "+user+" CASCADE"); err != nil {
			t.Error(dbProblem("drop test schema", err))
		}
	})
	execOracle(t, ctx, admin, "GRANT CREATE SESSION, CREATE TABLE TO "+user)
	execOracle(t, ctx, admin, "GRANT EXECUTE ON SYS.DBMS_LOCK TO "+user)
	t.Setenv("ORACLE_USER", user)
	t.Setenv("ORACLE_APP_PASSWORD", password)
	t.Setenv("MIGRATION_LOCK_TIMEOUT", "2s")
	t.Setenv("MIGRATION_STATEMENT_TIMEOUT", "10s")
	cfg, err := config.LoadAPIOracle()
	if err != nil {
		t.Fatal(err)
	}
	cfg.PoolMax = 4
	pool, err := database.NewOraclePool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool, cfg
}

func requireCLI(t *testing.T, ctx context.Context, command string, code int, contains string) {
	t.Helper()
	var out bytes.Buffer
	got := CLI(ctx, []string{command}, &out, &out)
	if got != code || !strings.Contains(out.String(), contains) || (contains == "" && out.Len() > 0) {
		t.Fatalf("migrate %s: want exit %d and %q, got exit %d and %q", command, code, contains, got, out.String())
	}
}

func execOracle(t *testing.T, ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatal(dbProblem("execute test SQL", err))
	}
}

func oracleInt(t *testing.T, ctx context.Context, db *sql.DB, query string) int {
	t.Helper()
	var result int
	if err := db.QueryRowContext(ctx, query).Scan(&result); err != nil {
		t.Fatal(dbProblem("read Oracle test query", err))
	}
	return result
}

func logsObject(t *testing.T, ctx context.Context, db *sql.DB) int {
	t.Helper()
	return oracleInt(t, ctx, db, "SELECT object_id FROM user_objects WHERE object_name = 'LOGS' AND object_type = 'TABLE'")
}

func removeFixture(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
}
