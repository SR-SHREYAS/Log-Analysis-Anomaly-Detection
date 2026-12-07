package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

func TestNormalizeSize(t *testing.T) {
	tests := map[string]int{
		"50": 50, "1.5": 50, "0": 1, "-5": 1, "999": 200, "bad": 50,
		"": 1, " \t": 1, "\ufeff\u00a05 ": 5, "\u00855": 50, "0x20": 32,
		"0o11": 9, "0B1010": 10, "1e2": 100, "2.": 2, "+5": 5,
		"1e999": 50, "-Infinity": 50, "1e-999": 1, "1_0": 50, "+0x10": 50,
		"9007199254740992.1": 200, "0x" + strings.Repeat("f", 256): 50,
	}
	if got := normalizeSize(nil); got != 50 {
		t.Errorf("absent size = %d, want 50", got)
	}
	for input, want := range tests {
		if got := normalizeSize(&input); got != want {
			t.Errorf("size %q = %d, want %d", input, got, want)
		}
	}
}

type logRepositoryFunc func(context.Context, uuid.UUID, int) ([]model.DashboardLog, error)

func (f logRepositoryFunc) Logs(ctx context.Context, orgID uuid.UUID, limit int) ([]model.DashboardLog, error) {
	return f(ctx, orgID, limit)
}

func TestDashboardPropagatesCancellationAndReadiness(t *testing.T) {
	check := func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("database operation was unbounded")
		}
		return ctx.Err()
	}
	repo := logRepositoryFunc(func(ctx context.Context, _ uuid.UUID, limit int) ([]model.DashboardLog, error) {
		if limit != 50 {
			t.Errorf("default limit was %d", limit)
		}
		return nil, check(ctx)
	})
	svc := NewDashboard(repo, check, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := svc.CheckReady(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("readiness error = %v", err)
	}
	if _, err := svc.Logs(ctx, uuid.New(), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("logs error = %v", err)
	}
}
