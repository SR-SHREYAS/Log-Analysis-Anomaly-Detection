package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadMigration(t *testing.T) {
	t.Setenv("ORACLE_APP_PASSWORD", "test")
	t.Setenv("MIGRATIONS_DIR", t.TempDir())
	t.Setenv("MIGRATION_LOCK_TIMEOUT", "45s")
	t.Setenv("MIGRATION_STATEMENT_TIMEOUT", "120s")
	t.Setenv("ORACLE_QUERY_TIMEOUT", "5s")
	t.Setenv("ORACLE_POOL_MIN", "5")
	t.Setenv("ORACLE_POOL_MAX", "1")
	t.Setenv("PORT", "invalid")
	t.Setenv("MAX_BODY_SIZE", "invalid")
	cfg, err := LoadMigration()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LockTimeout != 45*time.Second || cfg.StatementTimeout != 2*time.Minute ||
		cfg.Oracle.QueryTimeout != cfg.StatementTimeout || cfg.Oracle.PoolMax != 1 {
		t.Fatalf("unexpected migration timeouts or pool size: %v, %v, %v, %d",
			cfg.LockTimeout, cfg.StatementTimeout, cfg.Oracle.QueryTimeout, cfg.Oracle.PoolMax)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, value string }{
		{"MIGRATIONS_DIR", filepath.Join(t.TempDir(), "absent")}, {"MIGRATIONS_DIR", file},
		{"MIGRATION_LOCK_TIMEOUT", "100"}, {"MIGRATION_LOCK_TIMEOUT", "32767s"},
		{"MIGRATION_LOCK_TIMEOUT", "-1s"}, {"MIGRATION_STATEMENT_TIMEOUT", "0s"},
		{"MIGRATION_STATEMENT_TIMEOUT", "invalid"}, {"ORACLE_APP_PASSWORD", ""},
	} {
		t.Run(tt.name+tt.value, func(t *testing.T) {
			t.Setenv(tt.name, tt.value)
			if _, err := LoadMigration(); err == nil || !strings.Contains(err.Error(), tt.name) {
				t.Fatalf("expected a %s configuration error, got %v", tt.name, err)
			}
		})
	}
}
