package database

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	goora "github.com/sijms/go-ora/v3"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
)

const readinessSQL = "SELECT 1 FROM logs WHERE 1 = 0"

var errConnectString = errors.New("invalid ORACLE_CONNECT_STRING")

func OpenOracle(ctx context.Context, cfg config.Oracle) (*sql.DB, error) {
	db, err := NewOraclePool(cfg)
	if err != nil {
		return nil, err
	}
	// Establish poolMin distinct sessions and check the schema before serving.
	// database/sql can retire idle sessions and opens new ones on demand.
	if err := warmOracle(ctx, db, cfg); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// NewOraclePool configures Oracle connections without checking application schema readiness.
func NewOraclePool(cfg config.Oracle) (*sql.DB, error) {
	dsn, err := oracleDSN(cfg)
	if err != nil {
		return nil, err
	}

	db := sql.OpenDB(goora.NewConnector(dsn))
	db.SetMaxOpenConns(cfg.PoolMax)
	db.SetMaxIdleConns(cfg.PoolMax)
	db.SetConnMaxIdleTime(cfg.IdleTimeout)

	return db, nil
}

func warmOracle(ctx context.Context, db *sql.DB, cfg config.Oracle) error {
	for i := 0; i < cfg.PoolMin; i++ {
		connectCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
		conn, err := db.Conn(connectCtx)
		cancel()
		if err != nil {
			return errors.New("could not connect to Oracle")
		}
		defer conn.Close()

		if i == 0 {
			queryCtx, cancel := context.WithTimeout(ctx, cfg.QueryTimeout)
			err = checkReadiness(queryCtx, conn)
			cancel()
			if err != nil {
				return errors.New("Oracle logs schema is unavailable")
			}
		}
	}
	return nil
}

func CheckReady(ctx context.Context, db *sql.DB) error {
	return checkReadiness(ctx, db)
}

func checkReadiness(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) error {
	rows, err := db.QueryContext(ctx, readinessSQL)
	if err != nil {
		return err
	}
	return rows.Close()
}

func oracleDSN(cfg config.Oracle) (string, error) {
	options := make(url.Values)
	// go-ora's socket options use whole seconds. Request contexts also
	// enforce the configured timeouts while waiting for a pooled connection.
	options.Set("CONNECT TIMEOUT", timeoutSeconds(cfg.ConnectTimeout))
	options.Set("SOCKET TIMEOUT", timeoutSeconds(cfg.QueryTimeout))
	// The pinned Oracle Free release closes subsequent password sessions
	// when go-ora v3.0.1 reuses its fast-login negotiation.
	options.Set("FAST LOGIN", "false")
	options.Set("LOB FETCH", "STREAM")
	options.Set("LOB READ", "EXPLICIT")

	dsn := url.URL{Scheme: "oracle", User: url.UserPassword(cfg.User, cfg.Password)}
	connectString := strings.TrimSpace(cfg.ConnectString)
	if strings.HasPrefix(connectString, "(") {
		dsn.Host = ":0"
		options.Set("connStr", connectString)
	} else {
		endpoint, err := url.Parse("oracle://" + strings.TrimPrefix(connectString, "//"))
		if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" ||
			endpoint.Fragment != "" || endpoint.ForceQuery {
			return "", errConnectString
		}
		service := strings.TrimPrefix(endpoint.Path, "/")
		if service == "" || strings.Contains(service, "/") {
			return "", errConnectString
		}
		port := endpoint.Port()
		if port == "" {
			port = "1521"
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strings.Contains(endpoint.Hostname(), ",") {
			return "", errConnectString
		}
		dsn.Host = net.JoinHostPort(endpoint.Hostname(), port)
		dsn.Path = "/" + service
	}
	dsn.RawQuery = options.Encode()

	value := dsn.String()
	parsed, err := goora.ParseConfig(value)
	if err != nil {
		return "", errConnectString
	}
	for _, server := range parsed.Servers {
		if server.Port < 1 || server.Port > 65535 {
			return "", errConnectString
		}
	}
	return value, nil
}

func timeoutSeconds(duration time.Duration) string {
	seconds := duration / time.Second
	if duration%time.Second != 0 {
		seconds++
	}
	return strconv.FormatInt(int64(seconds), 10)
}
