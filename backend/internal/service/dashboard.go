package service

import (
	"context"
	"database/sql"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

type dashboardLogRepository interface {
	Logs(ctx context.Context, organizationID uuid.UUID, limit int) ([]model.DashboardLog, error)
}

type Dashboard struct {
	logs       dashboardLogRepository
	checkReady func(context.Context) error
	timeout    time.Duration
}

func NewDashboard(logs dashboardLogRepository, checkReady func(context.Context) error, timeout time.Duration) *Dashboard {
	return &Dashboard{logs: logs, checkReady: checkReady, timeout: timeout}
}

func (svc *Dashboard) CheckReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, svc.timeout)
	defer cancel()
	return svc.checkReady(ctx)
}

func (svc *Dashboard) Logs(ctx context.Context, organizationID uuid.UUID, size *string) ([]dto.DashboardLog, error) {
	ctx, cancel := context.WithTimeout(ctx, svc.timeout)
	defer cancel()

	rows, err := svc.logs.Logs(ctx, organizationID, normalizeSize(size))
	if err != nil {
		return nil, err
	}

	logs := make([]dto.DashboardLog, 0, len(rows))
	for _, row := range rows {
		logs = append(logs, dashboardDTO(row))
	}
	return logs, nil
}

func dashboardDTO(row model.DashboardLog) dto.DashboardLog {
	return dto.DashboardLog{
		ID:                 row.ID,
		Message:            stringOr(row.Message, ""),
		Service:            stringOr(row.Service, "unknown"),
		Level:              stringOr(row.Level, "unknown"),
		TraceID:            stringOr(row.TraceID, ""),
		Host:               stringOr(row.Host, ""),
		TimestampLog:       numberOrNull(row.TimestampLog),
		IsAnomaly:          row.IsAnomaly,
		AIExplanation:      stringOr(row.AIExplanation, "Normal"),
		ClusterID:          numberOrNull(row.ClusterID),
		TimestampProcessed: row.TimestampProcessed,
		IngestionEventID:   row.IngestionEventID,
		APIKeyID:           row.APIKeyID,
		AcceptedAt:         row.AcceptedAt,
		Labels:             row.Labels,
	}
}

func stringOr(value sql.NullString, fallback string) string {
	if value.Valid {
		return value.String
	}
	return fallback
}

func numberOrNull(value sql.NullFloat64) *float64 {
	if !value.Valid {
		return nil
	}
	return &value.Float64
}

var decimalSize = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)
var radixSize = regexp.MustCompile(`^0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)$`)

func normalizeSize(value *string) int {
	const defaultSize = 50
	const maxSize = 200
	if value == nil {
		return defaultSize
	}
	size := strings.TrimFunc(*value, func(r rune) bool {
		return unicode.Is(unicode.Zs, r) || strings.ContainsRune("\t\n\v\f\r\u2028\u2029\ufeff", r)
	})
	switch {
	case size == "":
		return 1
	case radixSize.MatchString(size):
		integer, _ := new(big.Int).SetString(size, 0)
		n, _ := integer.Float64()
		if math.IsInf(n, 0) {
			return defaultSize
		}
		return int(min(max(n, 1), maxSize))
	case decimalSize.MatchString(size):
		n, _ := strconv.ParseFloat(size, 64)
		if math.IsInf(n, 0) || math.Trunc(n) != n {
			return defaultSize
		}
		return int(min(max(n, 1), maxSize))
	default:
		return defaultSize
	}
}
