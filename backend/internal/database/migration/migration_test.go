package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
)

const simpleSQL = "CREATE TABLE temp_migration (id NUMBER)\n/\n"

const productionMigrations = "../../../../db/migrations"

func writeFixture(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDiscovery(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"000010_ten.sql", "000002_two.sql", "000001_one.sql"} {
		writeFixture(t, dir, name, simpleSQL)
	}
	writeFixture(t, dir, "README.md", "ignored")
	files, err := discover(dir)
	if err != nil {
		t.Fatal(err)
	}
	var versions []int
	for _, f := range files {
		versions = append(versions, f.version)
		if f.checksum != fmt.Sprintf("%x", sha256.Sum256([]byte(simpleSQL))) {
			t.Fatalf("wrong checksum for %06d", f.version)
		}
	}
	if !slices.Equal(versions, []int{1, 2, 10}) {
		t.Fatalf("ordered versions = %v", versions)
	}
}

func TestInitialMigrationMatchesBaseline(t *testing.T) {
	files, err := discover(productionMigrations)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 || files[0].version != 1 || files[0].name != "initial_logs" || files[0].checksum != initialChecksum {
		t.Fatal("the original initial migration must match the legacy baseline checksum")
	}
}

func TestInvalidDiscovery(t *testing.T) {
	for _, tt := range []struct {
		name, sql, want string
	}{
		{"000001_upper.SQL", simpleSQL, "invalid migration file"},
		{"00001_short.sql", simpleSQL, "invalid migration file"},
		{"000000_zero.sql", simpleSQL, "positive version"},
		{"000001_Bad.sql", simpleSQL, "invalid migration file"},
		{"000001_bad__name.sql", simpleSQL, "invalid migration file"},
		{"000001_bad-name.sql", simpleSQL, "invalid migration file"},
		{"000001_other.sql", simpleSQL, "duplicate migration version"},
		{"000002_empty.sql", "", "no SQL statements"},
		{"000002_comments.sql", "-- empty\n", "no SQL statements"},
		{"000002_bad.sql", "CREATE TABLE n (id NUMBER)\n", "closing slash-only line"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFixture(t, dir, "000001_initial.sql", simpleSQL)
			writeFixture(t, dir, tt.name, tt.sql)
			if _, err := discover(dir); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected %q, got %v", tt.want, err)
			}
		})
	}
}

func TestParser(t *testing.T) {
	input := "/* / ;\r\n/\r\n*/\r\nCREATE TABLE \"x/;y\"\"z\" (s VARCHAR2(100))\r\n / \r\n" +
		"-- comment with ;\nINSERT INTO \"x/;y\"\"z\" VALUES ('can''t split;\n/\n&')\n/\n-- trailing comment"
	got, err := parseSQL(input)
	if err != nil {
		t.Fatal(err)
	}
	want := []statement{
		{"/* / ;\r\n/\r\n*/\r\nCREATE TABLE \"x/;y\"\"z\" (s VARCHAR2(100))", 4},
		{"-- comment with ;\nINSERT INTO \"x/;y\"\"z\" VALUES ('can''t split;\n/\n&')", 7},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("statements = %#v", got)
	}
	for _, input := range []string{
		"BEGIN NULL; END;\n/", "DECLARE x INT; BEGIN NULL; END;\n/",
		"CREATE OR REPLACE PROCEDURE p AS BEGIN NULL; END;\n/",
		"CREATE TRIGGER t\n/", "CREATE FUNCTION f\n/", "COMMIT\n/", "SET DEFINE OFF\n/",
		"INSERT INTO t VALUES (q'[a;]')\n/", "INSERT INTO t VALUES (nQ'{a}')\n/",
		"INSERT INTO t VALUES (:value)\n/", "INSERT INTO t VALUES ('open)\n/",
		"INSERT INTO t VALUES (&value)\n/", "INSERT INTO t@link VALUES ('a')\n/",
		"CREATE TABLE t (c VARCHAR2(2));\n/", "CREATE TABLE t (c VARCHAR2(2))\n/\n/",
		"CREATE TABLE t (c VARCHAR2(2)) /* unfinished\n/", "CREATE TABLE t (c VARCHAR2(2))\n",
		"/* comment */\n/", "\x00", "\xff",
	} {
		if _, err := parseSQL(input); err == nil {
			t.Errorf("accepted unsupported SQL %q", input)
		}
	}
}

func TestHistoryValidation(t *testing.T) {
	sum := strings.Repeat("a", 64)
	one := file{version: 1, name: "one", checksum: sum}
	two := file{version: 2, name: "two", checksum: sum}
	three := file{version: 3, name: "three", checksum: sum}
	r1 := record{1, "one", sum, applied}
	r3 := record{3, "three", sum, applied}
	for _, tt := range []struct {
		name    string
		files   []file
		history []record
		want    string
	}{
		{"valid", []file{one, three}, []record{r1}, ""},
		{"gap allowed", []file{one, three}, []record{r1, r3}, ""},
		{"empty history", []file{one}, nil, ""},
		{"inserted below latest", []file{one, two, three}, []record{r1, r3}, "below applied version"},
		{"missing", []file{three}, []record{r1}, "no matching file"},
		{"changed", []file{{version: 1, name: "one", checksum: strings.Repeat("b", 64)}}, []record{r1}, "checksum changed"},
		{"renamed", []file{{version: 1, name: "renamed", checksum: sum}}, []record{r1}, "checksum changed"},
		{"interrupted", nil, []record{{1, "one", sum, applying}}, "interrupted"},
		{"failed", nil, []record{{1, "one", sum, failed}}, "FAILED"},
		{"bad state", nil, []record{{1, "one", sum, "OTHER"}}, "invalid migration status"},
		{"bad checksum", nil, []record{{1, "one", "x", applied}}, "invalid migration history"},
		{"bad version", nil, []record{{0, "one", sum, applied}}, "invalid migration history"},
		{"duplicate history", []file{one}, []record{r1, r1}, "invalid migration history"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := validateHistory(tt.files, tt.history)
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("want %q, got %v", tt.want, err)
			}
		})
	}
}

type scriptedExecutor struct {
	events []string
	failOn string
}

func (s *scriptedExecutor) start(_ context.Context, f file) error {
	s.events = append(s.events, fmt.Sprintf("%d %s", f.version, applying))
	return nil
}

func (s *scriptedExecutor) execute(ctx context.Context, query string) error {
	s.events = append(s.events, query)
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("statement was not bounded")
	}
	if query == s.failOn {
		return errors.New("sensitive driver error")
	}
	return nil
}

func (s *scriptedExecutor) finish(_ context.Context, version int, status string, _ int64) error {
	s.events = append(s.events, fmt.Sprintf("%d %s", version, status))
	return nil
}

func TestApplyPending(t *testing.T) {
	files := []file{
		{version: 1, statements: []statement{{"first", 1}, {"second", 3}, {"third", 5}}},
		{version: 2, statements: []statement{{"next", 1}}},
	}
	for _, tt := range []struct {
		name, failOn string
		history      []record
		events       []string
	}{
		{"applied", "", nil, []string{"1 APPLYING", "first", "second", "third", "1 APPLIED", "2 APPLYING", "next", "2 APPLIED"}},
		{"no-op", "", []record{{version: 2, status: applied}}, nil},
		{"statement failure", "second", nil, []string{"1 APPLYING", "first", "second", "1 FAILED"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := &scriptedExecutor{failOn: tt.failOn}
			err := applyPending(t.Context(), db, files, tt.history, time.Second, io.Discard)
			if !slices.Equal(db.events, tt.events) {
				t.Fatalf("events = %v", db.events)
			}
			if tt.failOn == "" && err != nil || tt.failOn != "" &&
				(err == nil || !strings.Contains(err.Error(), "000001 statement 2 (line 3)") || strings.Contains(err.Error(), "sensitive")) {
				t.Fatalf("unexpected execution error: %v", err)
			}
		})
	}
}

type deniedLockDriver struct{}
type deniedLockSession struct{ driver.Conn }

func (deniedLockDriver) Open(string) (driver.Conn, error)               { return deniedLockSession{}, nil }
func (d deniedLockDriver) Connect(context.Context) (driver.Conn, error) { return d.Open("") }
func (d deniedLockDriver) Driver() driver.Driver                        { return d }
func (deniedLockSession) Close() error                                  { return nil }
func (deniedLockSession) CheckNamedValue(*driver.NamedValue) error      { return nil }
func (deniedLockSession) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if !strings.Contains(query, "DBMS_LOCK.REQUEST") {
		panic("migration tried to write after failing to acquire lock")
	}
	return nil, errors.New("permission denied")
}

func TestLockFailureStopsRunner(t *testing.T) {
	pool := sql.OpenDB(deniedLockDriver{})
	defer pool.Close()
	cfg := config.Migration{Oracle: config.Oracle{ConnectTimeout: time.Second}, LockTimeout: time.Second}
	err := runWithPool(t.Context(), pool, cfg, "up", nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "acquire Oracle migration lock") {
		t.Fatalf("expected lock failure, got %v", err)
	}
}

func TestCLI(t *testing.T) {
	for _, tt := range []struct {
		args []string
		code int
		call string
	}{
		{nil, 2, ""}, {[]string{"bogus"}, 2, ""}, {[]string{"up", "--help"}, 2, ""},
		{[]string{"--help"}, 0, ""}, {[]string{"up"}, 0, "up"},
		{[]string{"status"}, 0, "status"}, {[]string{"version"}, 0, "version"},
		{[]string{"validate"}, 1, "validate"},
	} {
		var out, stderr bytes.Buffer
		var called string
		code := cli(t.Context(), tt.args, &out, &stderr, func(_ context.Context, cmd string, _ io.Writer) error {
			called = cmd
			if cmd == "validate" {
				return errors.New("invalid history")
			}
			return nil
		})
		if code != tt.code || called != tt.call || (code != 0) != (stderr.Len() > 0) {
			t.Errorf("%v: code=%d command=%q stderr=%q", tt.args, code, called, stderr.String())
		}
	}
}
