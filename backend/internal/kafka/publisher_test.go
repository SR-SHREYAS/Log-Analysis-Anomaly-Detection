package kafka

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/segmentio/kafka-go"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/observability"
)

type mockWriter struct {
	writeErr error
	messages []kafka.Message
}

func (m *mockWriter) WriteMessages(_ context.Context, msgs ...kafka.Message) error {
	m.messages = append(m.messages, msgs...)
	return m.writeErr
}

func (m *mockWriter) Ping(context.Context) error { return nil }
func (m *mockWriter) Close() error               { return nil }

func TestWorker_RetryExhaustion_DLQSuccess(t *testing.T) {
	mainWriter := &mockWriter{writeErr: errors.New("kafka connection failure")}
	dlqWriter := &mockWriter{}

	registry := prometheus.NewRegistry()
	metrics := observability.New(registry, registry)
	publisher := NewPublisher(mainWriter, dlqWriter, metrics)

	var delays []time.Duration
	publisher.sleep = func(d time.Duration) {
		delays = append(delays, d)
	}

	entry := dto.LogEntry{Service: "test-svc", Level: "error", Message: "broker down", Timestamp: 1000}
	raw := []byte(`{"service":"test-svc","level":"error","message":"broker down"}`)
	event := dto.IngestionEvent{Version: 1, ID: uuid.New(), OrganizationID: uuid.New(), APIKeyID: uuid.New(), Log: entry}
	publisher.Publish(event, raw)

	// Verify total 4 attempts on main writer (1 initial + 3 retries)
	if attempts := len(mainWriter.messages); attempts != 4 {
		t.Errorf("expected 4 total write attempts (1 initial + 3 retries), got %d", attempts)
	}

	// Verify backoff delays: 100ms, 200ms, 400ms
	expectedDelays := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	if len(delays) != len(expectedDelays) {
		t.Fatalf("expected %d backoff delays, got %d", len(expectedDelays), len(delays))
	}
	for i, d := range delays {
		if d != expectedDelays[i] {
			t.Errorf("delay %d: expected %v, got %v", i, expectedDelays[i], d)
		}
	}

	// Verify DLQ write succeeded
	dlqMsgs := dlqWriter.messages
	if len(dlqMsgs) != 1 {
		t.Fatalf("expected 1 message in DLQ, got %d", len(dlqMsgs))
	}
	if !bytes.Equal(dlqMsgs[0].Key, append(event.OrganizationID[:16:16], entry.Service...)) {
		t.Errorf("expected DLQ key 'test-svc', got %q", string(dlqMsgs[0].Key))
	}

	var payload dto.DLQPayload
	if err := json.Unmarshal(dlqMsgs[0].Value, &payload); err != nil {
		t.Fatalf("failed to unmarshal DLQ payload: %v", err)
	}
	if payload.RetryCount != 3 {
		t.Errorf("expected DLQ retry_count 3, got %d", payload.RetryCount)
	}
	if payload.OriginalTopic != "raw-logs" {
		t.Errorf("expected original_topic 'raw-logs', got %q", payload.OriginalTopic)
	}
	if payload.Event.Log.Timestamp != entry.Timestamp || payload.Event.ID != event.ID || payload.Event.OrganizationID != event.OrganizationID || payload.Event.APIKeyID != event.APIKeyID || payload.FailureReason != "kafka connection failure" || payload.FailedAt == 0 {
		t.Errorf("DLQ payload did not retain the timestamp and failure details: %+v", payload)
	}
	checkMetric(t, metrics.Handler(), `logs_dlq_total{reason="retry_exhaustion",service="test-svc"} 1`)
	checkMetric(t, metrics.Handler(), `ingestion_duration_seconds_count{status="error"} 4`)
}

func TestWorker_DLQFailureHandled(t *testing.T) {
	mainWriter := &mockWriter{writeErr: errors.New("kafka down")}
	dlqWriter := &mockWriter{writeErr: errors.New("dlq broker also down")}

	registry := prometheus.NewRegistry()
	metrics := observability.New(registry, registry)
	publisher := NewPublisher(mainWriter, dlqWriter, metrics)
	publisher.sleep = func(d time.Duration) {}

	entry := dto.LogEntry{Service: "test-svc", Level: "error", Message: "unreachable"}
	raw := []byte(`{"service":"test-svc","level":"error","message":"unreachable"}`)
	event := dto.IngestionEvent{Version: 1, ID: uuid.New(), OrganizationID: uuid.New(), APIKeyID: uuid.New(), Log: entry}
	publisher.Publish(event, raw)

	if attempts := len(mainWriter.messages); attempts != 4 {
		t.Errorf("expected 4 main writer attempts, got %d", attempts)
	}
	if attempts := len(dlqWriter.messages); attempts != 1 {
		t.Errorf("expected 1 DLQ write attempt, got %d", attempts)
	}
	checkMetric(t, metrics.Handler(), `dlq_write_failures_total{service="test-svc"} 1`)
}

func checkMetric(t *testing.T, handler http.Handler, want string) {
	t.Helper()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want+"\n") {
		t.Errorf("expected metric %s in scrape, got %d: %s", want, response.Code, response.Body.String())
	}
}
