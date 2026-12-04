package database

import (
	"errors"
	"testing"
	"time"

	goora "github.com/sijms/go-ora/v3"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
)

func TestOracleDSN(t *testing.T) {
	for _, tc := range []struct {
		connect, host string
		port          int
	}{
		{"oracle:1521/FREEPDB1", "oracle", 1521},
		{"//localhost/FREEPDB1", "localhost", 1521},
		{"[::1]:1522/FREEPDB1", "::1", 1522},
		{"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=oracle)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=FREEPDB1)))", "oracle", 1521},
	} {
		t.Run(tc.connect, func(t *testing.T) {
			cfg := config.Oracle{
				User: "app:user", Password: "p@:#?&/ %+", ConnectString: tc.connect,
				ConnectTimeout: 1500 * time.Millisecond, QueryTimeout: 3 * time.Second,
			}
			dsn, err := oracleDSN(cfg)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := goora.ParseConfig(dsn)
			if err != nil {
				t.Fatal("go-ora could not parse the generated DSN")
			}
			if parsed.UserID != cfg.User || parsed.Password != cfg.Password {
				t.Fatal("Oracle credentials did not round-trip")
			}
			if len(parsed.Servers) != 1 || parsed.Servers[0].Addr != tc.host ||
				parsed.Servers[0].Port != tc.port || parsed.ServiceName != "FREEPDB1" ||
				parsed.ConnectTimeout != 2*time.Second || parsed.Timeout != 3*time.Second || parsed.FastLogin {
				t.Fatal("incorrect server, service or timeout configuration")
			}
		})
	}
}

func TestOracleDSNRejectsMalformedEndpoints(t *testing.T) {
	for _, connect := range []string{
		"oracle", "oracle:0/FREEPDB1", "oracle:65536/FREEPDB1", "user:private@oracle/FREEPDB1",
		"oracle:wrong/FREEPDB1", "oracle/FREEPDB1?fail=1", "(DESCRIPTION=invalid)",
	} {
		_, err := oracleDSN(config.Oracle{User: "user", Password: "private", ConnectString: connect})
		if !errors.Is(err, errConnectString) || err.Error() != "invalid ORACLE_CONNECT_STRING" {
			t.Fatal("expected a sanitized connection configuration error")
		}
	}
}
