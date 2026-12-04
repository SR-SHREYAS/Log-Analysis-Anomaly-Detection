package config

import (
	"strings"
	"testing"
	"time"
)

func apiEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"PORT", "DASHBOARD_DIST_DIR", "ORACLE_USER", "ORACLE_CONNECT_STRING", "ORACLE_POOL_MIN",
		"ORACLE_POOL_MAX", "ORACLE_IDLE_TIMEOUT", "ORACLE_CONNECT_TIMEOUT", "ORACLE_QUERY_TIMEOUT",
		"KAFKA_BROKER", "LISTEN_ADDR",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("ORACLE_APP_PASSWORD", "test-only-password")
}

func TestLoadAPIDefaults(t *testing.T) {
	apiEnvironment(t)
	cfg, err := LoadAPI()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":3001" || cfg.FrontendDir != "../dashboard/dist" {
		t.Fatalf("unexpected HTTP config: %s, %s", cfg.ListenAddr, cfg.FrontendDir)
	}
	if cfg.Oracle.User != "sentinel_app" || cfg.Oracle.ConnectString != "localhost:1521/FREEPDB1" ||
		cfg.Oracle.PoolMin != 1 || cfg.Oracle.PoolMax != 4 || cfg.Oracle.ConnectTimeout != 10*time.Second ||
		cfg.Oracle.QueryTimeout != 10*time.Second || cfg.Oracle.IdleTimeout != time.Minute {
		t.Fatal("unexpected Oracle defaults")
	}
}

func TestLoadAPIOverrides(t *testing.T) {
	apiEnvironment(t)
	for key, value := range map[string]string{
		"PORT": "3007", "DASHBOARD_DIST_DIR": "/dist", "ORACLE_USER": "app_user",
		"ORACLE_CONNECT_STRING": "oracle:1522/other", "ORACLE_POOL_MIN": " +2 sessions",
		"ORACLE_POOL_MAX": "8", "ORACLE_IDLE_TIMEOUT": "1m30s", "ORACLE_CONNECT_TIMEOUT": "2s",
		"ORACLE_QUERY_TIMEOUT": "3s",
	} {
		t.Setenv(key, value)
	}
	cfg, err := LoadAPI()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":3007" || cfg.FrontendDir != "/dist" || cfg.Oracle.User != "app_user" ||
		cfg.Oracle.ConnectString != "oracle:1522/other" || cfg.Oracle.Password != "test-only-password" ||
		cfg.Oracle.PoolMin != 2 || cfg.Oracle.PoolMax != 8 || cfg.Oracle.IdleTimeout != 90*time.Second ||
		cfg.Oracle.ConnectTimeout != 2*time.Second || cfg.Oracle.QueryTimeout != 3*time.Second {
		t.Fatal("API configuration did not load overrides")
	}
}

func TestLoadAPIValidation(t *testing.T) {
	for _, tc := range []struct {
		key, value string
	}{
		{"ORACLE_APP_PASSWORD", ""},
		{"PORT", "0"},
		{"PORT", "65536"},
		{"ORACLE_POOL_MIN", "5"},
		{"ORACLE_IDLE_TIMEOUT", "0s"},
		{"ORACLE_CONNECT_TIMEOUT", "invalid"},
		{"ORACLE_QUERY_TIMEOUT", "-2s"},
	} {
		t.Run(tc.key+"/"+tc.value, func(t *testing.T) {
			apiEnvironment(t)
			t.Setenv(tc.key, tc.value)
			if _, err := LoadAPI(); err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("expected validation error for %s, got %v", tc.key, err)
			}
		})
	}
	t.Run("invalid pool sizes use defaults", func(t *testing.T) {
		apiEnvironment(t)
		t.Setenv("ORACLE_POOL_MIN", "bad")
		t.Setenv("ORACLE_POOL_MAX", "-2")
		cfg, err := LoadAPI()
		if err != nil || cfg.Oracle.PoolMin != 1 || cfg.Oracle.PoolMax != 4 {
			t.Fatal("invalid pool sizes did not fall back to defaults")
		}
	})
}
