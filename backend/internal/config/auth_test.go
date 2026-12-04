package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAuthConfiguration(t *testing.T) {
	cfg, err := loadAuth()
	if err != nil || cfg.RegistrationEnabled || !cfg.CookieSecure || cfg.AllowLegacyLogAccess ||
		cfg.SessionTTL != 168*time.Hour || cfg.SessionTouchInterval != 5*time.Minute || cfg.HashMaxConcurrency != 2 ||
		cfg.LoginIP != (RateLimit{10, time.Minute}) || cfg.LoginAccount != (RateLimit{5, time.Minute}) ||
		cfg.RegistrationIP != (RateLimit{5, 10 * time.Minute}) {
		t.Fatalf("unexpected auth defaults: %+v (%v)", cfg, err)
	}

	t.Setenv("AUTH_ALLOWED_ORIGINS", "HTTPS://Example.TEST, http://[::1]:3001")
	t.Setenv("AUTH_REGISTRATION_ENABLED", "true")
	t.Setenv("AUTH_COOKIE_SECURE", "false")
	t.Setenv("AUTH_SESSION_TTL", "20m")
	custom, err := loadAuth()
	if err != nil || !custom.RegistrationEnabled || custom.CookieSecure || custom.SessionTTL != 20*time.Minute ||
		!reflect.DeepEqual(custom.AllowedOrigins, []string{"https://example.test:443", "http://[::1]:3001"}) {
		t.Fatalf("unexpected auth overrides: %+v (%v)", custom, err)
	}
}

func TestAuthConfigurationRejectsInvalidValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"AUTH_COOKIE_SECURE", "yes"}, {"AUTH_REGISTRATION_ENABLED", ""},
		{"AUTH_SESSION_TTL", "0s"}, {"AUTH_SESSION_TTL", "1ns"}, {"AUTH_SESSION_TOUCH_INTERVAL", "-1s"},
		{"AUTH_HASH_MAX_CONCURRENCY", "0"}, {"AUTH_HASH_MAX_CONCURRENCY", "9"}, {"AUTH_HASH_MAX_CONCURRENCY", "lots"},
		{"AUTH_ALLOWED_ORIGINS", "*"}, {"AUTH_ALLOWED_ORIGINS", "https://*.example.test"},
		{"AUTH_ALLOWED_ORIGINS", "https://example.test/path"}, {"AUTH_ALLOWED_ORIGINS", "https://example.test,"},
		{"AUTH_LOGIN_IP_ATTEMPTS", "0"}, {"AUTH_LOGIN_ACCOUNT_ATTEMPTS", "-2"},
		{"AUTH_REGISTRATION_IP_WINDOW", "10"}, {"AUTH_LOGIN_IP_WINDOW", "0s"},
	} {
		t.Run(tc.key+"/"+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := loadAuth(); err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("invalid configuration not rejected: %v", err)
			}
		})
	}
}
