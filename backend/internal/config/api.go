package config

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

type API struct {
	ListenAddr  string
	FrontendDir string
	Oracle      Oracle
	Auth        Auth
}

type Oracle struct {
	User           string
	Password       string
	ConnectString  string
	PoolMin        int
	PoolMax        int
	IdleTimeout    time.Duration
	ConnectTimeout time.Duration
	QueryTimeout   time.Duration
}

func LoadAPI() (API, error) {
	port, err := strconv.ParseUint(stringValue("PORT", "3001"), 10, 16)
	if err != nil || port == 0 {
		return API{}, errors.New("PORT must be a number from 1 to 65535")
	}

	// Keep the existing pool settings and their base-10 parseInt semantics.
	oracle, err := LoadAPIOracle()
	if err != nil {
		return API{}, err
	}

	auth, err := loadAuth()
	if err != nil {
		return API{}, err
	}

	return API{
		ListenAddr:  net.JoinHostPort("", strconv.FormatUint(port, 10)),
		FrontendDir: stringValue("DASHBOARD_DIST_DIR", "../dashboard/dist"),
		Oracle:      oracle,
		Auth:        auth,
	}, nil
}

func LoadAPIOracle() (Oracle, error) {
	return loadOracle(oraclePoolSize("ORACLE_POOL_MIN", 1), oraclePoolSize("ORACLE_POOL_MAX", 4))
}

func loadOracle(poolMin, poolMax int) (Oracle, error) {
	password := os.Getenv("ORACLE_APP_PASSWORD")
	if password == "" {
		return Oracle{}, errors.New("ORACLE_APP_PASSWORD must be configured")
	}

	if poolMin > poolMax {
		return Oracle{}, errors.New("ORACLE_POOL_MIN must not exceed ORACLE_POOL_MAX")
	}

	idleTimeout, err := durationValue("ORACLE_IDLE_TIMEOUT", 60*time.Second)
	if err != nil {
		return Oracle{}, err
	}
	connectTimeout, err := durationValue("ORACLE_CONNECT_TIMEOUT", 10*time.Second)
	if err != nil {
		return Oracle{}, err
	}
	queryTimeout, err := durationValue("ORACLE_QUERY_TIMEOUT", 10*time.Second)
	if err != nil {
		return Oracle{}, err
	}

	return Oracle{
		User:           stringValue("ORACLE_USER", "sentinel_app"),
		Password:       password,
		ConnectString:  stringValue("ORACLE_CONNECT_STRING", "localhost:1521/FREEPDB1"),
		PoolMin:        poolMin,
		PoolMax:        poolMax,
		IdleTimeout:    idleTimeout,
		ConnectTimeout: connectTimeout,
		QueryTimeout:   queryTimeout,
	}, nil
}

func oraclePoolSize(name string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(name))
	value = strings.TrimLeft(value, "\ufeff")
	digits := strings.TrimPrefix(value, "+")
	end := strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' })
	if end >= 0 {
		digits = digits[:end]
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func durationValue(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, errors.New(name + " must be a positive Go duration")
	}
	return duration, nil
}
