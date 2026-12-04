package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
)

type RateLimit struct {
	Attempts int
	Window   time.Duration
}

type Auth struct {
	RegistrationEnabled                   bool
	SessionTTL                            time.Duration
	CookieSecure                          bool
	AllowedOrigins                        []string
	AllowLegacyLogAccess                  bool
	SessionTouchInterval                  time.Duration
	HashMaxConcurrency                    int
	LoginIP, LoginAccount, RegistrationIP RateLimit
}

func loadAuth() (Auth, error) {
	var cfg Auth
	for _, setting := range []struct {
		name         string
		defaultValue bool
		target       *bool
	}{
		{"AUTH_REGISTRATION_ENABLED", false, &cfg.RegistrationEnabled},
		{"AUTH_COOKIE_SECURE", true, &cfg.CookieSecure},
		{"AUTH_ALLOW_LEGACY_LOG_ACCESS", false, &cfg.AllowLegacyLogAccess},
	} {
		value, exists := os.LookupEnv(setting.name)
		if !exists {
			*setting.target = setting.defaultValue
			continue
		}
		switch value {
		case "true":
			*setting.target = true
		case "false":
			*setting.target = false
		default:
			return Auth{}, fmt.Errorf("%s must be true or false", setting.name)
		}
	}
	for _, setting := range []struct {
		name         string
		defaultValue time.Duration
		target       *time.Duration
	}{
		{"AUTH_SESSION_TTL", 168 * time.Hour, &cfg.SessionTTL},
		{"AUTH_SESSION_TOUCH_INTERVAL", 5 * time.Minute, &cfg.SessionTouchInterval},
		{"AUTH_LOGIN_IP_WINDOW", time.Minute, &cfg.LoginIP.Window},
		{"AUTH_LOGIN_ACCOUNT_WINDOW", time.Minute, &cfg.LoginAccount.Window},
		{"AUTH_REGISTRATION_IP_WINDOW", 10 * time.Minute, &cfg.RegistrationIP.Window},
	} {
		value, exists := os.LookupEnv(setting.name)
		if !exists {
			*setting.target = setting.defaultValue
			continue
		}
		duration, err := time.ParseDuration(value)
		if err != nil || duration <= 0 {
			return Auth{}, fmt.Errorf("%s must be a positive Go duration", setting.name)
		}
		*setting.target = duration
	}
	if cfg.SessionTTL < time.Microsecond {
		return Auth{}, fmt.Errorf("AUTH_SESSION_TTL must be at least 1µs for Oracle timestamp precision")
	}

	var err error
	cfg.HashMaxConcurrency, err = LoadProvisioningConcurrency()
	if err != nil {
		return Auth{}, err
	}
	for _, setting := range []struct {
		name         string
		defaultValue int
		target       *int
	}{
		{"AUTH_LOGIN_IP_ATTEMPTS", 10, &cfg.LoginIP.Attempts},
		{"AUTH_LOGIN_ACCOUNT_ATTEMPTS", 5, &cfg.LoginAccount.Attempts},
		{"AUTH_REGISTRATION_IP_ATTEMPTS", 5, &cfg.RegistrationIP.Attempts},
	} {
		*setting.target, err = authInt(setting.name, setting.defaultValue)
		if err != nil {
			return Auth{}, err
		}
	}

	origins, exists := os.LookupEnv("AUTH_ALLOWED_ORIGINS")
	if !exists {
		origins = "http://localhost:3001,http://localhost:5173"
	}
	for origin := range strings.SplitSeq(origins, ",") {
		normalized, err := auth.NormalizeOrigin(strings.TrimSpace(origin), false)
		if err != nil {
			return Auth{}, fmt.Errorf("AUTH_ALLOWED_ORIGINS must contain only explicit HTTP(S) origins")
		}
		cfg.AllowedOrigins = append(cfg.AllowedOrigins, normalized)
	}
	return cfg, nil
}

func authInt(name string, fallback int) (int, error) {
	value, exists := os.LookupEnv(name)
	if !exists {
		return fallback, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return n, nil
}

func LoadProvisioningConcurrency() (int, error) {
	const name = "AUTH_HASH_MAX_CONCURRENCY"
	n, err := authInt(name, 2)
	if err != nil {
		return 0, err
	}
	if n > auth.MaxHashConcurrency {
		return 0, fmt.Errorf("%s must not exceed %d", name, auth.MaxHashConcurrency)
	}
	return n, nil
}
