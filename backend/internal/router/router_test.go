package router_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	kafkago "github.com/segmentio/kafka-go"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/kafka"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/observability"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/router"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

// mockWriter lets router tests observe Kafka messages without a broker.
type mockWriter struct {
	mu         sync.Mutex
	pingErr    error
	writeCount int
	gotMsgs    []kafkago.Message
	onWrite    func()
}

func (m *mockWriter) WriteMessages(_ context.Context, msgs ...kafkago.Message) error {
	m.mu.Lock()
	m.writeCount++
	m.gotMsgs = append(m.gotMsgs, msgs...)
	m.mu.Unlock()

	if m.onWrite != nil {
		m.onWrite()
	}
	return nil
}

func (m *mockWriter) Ping(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pingErr
}

func (m *mockWriter) Close() error {
	return nil
}

func (m *mockWriter) getWriteCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.writeCount
}

func (m *mockWriter) getMsgs() []kafkago.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	dst := make([]kafkago.Message, len(m.gotMsgs))
	copy(dst, m.gotMsgs)
	return dst
}

var testKey, _, _, _ = auth.GenerateAPIKey()
var testTenant = model.IngestionIdentity{OrganizationID: uuid.New(), APIKeyID: uuid.New()}

type testIngestionKeys struct{}

func (testIngestionKeys) Ready(context.Context) error                    { return nil }
func (testIngestionKeys) Touch(context.Context, model.IngestionIdentity) {}
func (testIngestionKeys) Authenticate(_ context.Context, key string) (model.IngestionIdentity, bool, error) {
	if key != testKey {
		return model.IngestionIdentity{}, false, auth.ErrInvalidAPIKey
	}
	return testTenant, false, nil
}

func ingestRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testKey)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func newTestRouter(t *testing.T, writer *mockWriter) (*gin.Engine, *service.Ingestion) {
	t.Helper()
	cfg := config.Load()
	registry := prometheus.NewRegistry()
	metrics := observability.New(registry, registry)
	var publisher service.Publisher
	if writer != nil {
		publisher = kafka.NewPublisher(writer, nil, metrics)
	}
	ingestion := service.New(publisher, cfg.QueueCapacity, cfg.WorkerCount)
	t.Cleanup(func() {
		if err := ingestion.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return router.New(handler.New(ingestion, config.MaxBodySize, testIngestionKeys{}, middleware.NewRateLimiter(config.RateLimit{Attempts: 1000, Window: time.Minute}), metrics), metrics.Handler()), ingestion
}

func TestHandleIngest_Success(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	body := `{"service":"test-svc","level":"info","message":"hello world"}`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d — body: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "accepted" {
		t.Errorf("expected status 'accepted', got %q", resp["status"])
	}
}

func TestHandleIngest_InvalidJSON(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	body := `not json at all`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestHandleIngest_MissingService(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	body := `{"level":"info","message":"hello"}`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	var resp map[string]string
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["error"] != "service is required" {
		t.Errorf("expected 'service is required', got %q", resp["error"])
	}
}

func TestHandleIngest_MissingLevel(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	body := `{"service":"test-svc","message":"hello"}`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	var resp map[string]string
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["error"] != "level is required" {
		t.Errorf("expected 'level is required', got %q", resp["error"])
	}
}

func TestHandleIngest_RejectsMetadataTooLargeForOracle(t *testing.T) {
	tests := []struct {
		name  string
		field string
		value string
	}{
		{"service", "service", strings.Repeat("s", 255+1)},
		{"level", "level", strings.Repeat("l", 64+1)},
		{"trace ID", "trace_id", strings.Repeat("t", 512+1)},
		{"host", "host", strings.Repeat("h", 255+1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mw := &mockWriter{}
			engine, _ := newTestRouter(t, mw)

			body := fmt.Sprintf(
				`{"service":"test-svc","level":"info","message":"hello","%s":"%s"}`,
				tt.field,
				tt.value,
			)
			if tt.field == "service" {
				body = fmt.Sprintf(`{"service":"%s","level":"info","message":"hello"}`, tt.value)
			}
			if tt.field == "level" {
				body = fmt.Sprintf(`{"service":"test-svc","level":"%s","message":"hello"}`, tt.value)
			}

			req := ingestRequest(body)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
			}
			if mw.getWriteCount() != 0 {
				t.Fatalf("oversized %s was sent to Kafka", tt.field)
			}
		})
	}
}

func TestHandleIngest_QueueFull_429(t *testing.T) {
	t.Setenv("INGEST_QUEUE_CAPACITY", "1")
	t.Setenv("INGEST_WORKERS", "1")

	blockCh := make(chan struct{})
	blockingWriter := &mockWriter{
		onWrite: func() {
			<-blockCh
		},
	}
	engine, _ := newTestRouter(t, blockingWriter)
	defer close(blockCh)

	body := `{"service":"test-svc","level":"info","message":"hello"}`

	// 1st request: worker consumes and blocks on WriteMessages
	req1 := ingestRequest(body)
	req1.Header.Set("Content-Type", "application/json")
	rec1 := httptest.NewRecorder()
	engine.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on req1, got %d", rec1.Code)
	}

	// Wait until worker is blocked inside onWrite
	for i := 0; i < 50; i++ {
		if blockingWriter.getWriteCount() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 2nd request: fills queue of capacity 1
	req2 := ingestRequest(body)
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	engine.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on req2 (queue slot 1), got %d", rec2.Code)
	}

	// 3rd request: queue is 100% full, returns 429
	req3 := ingestRequest(body)
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	engine.ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests on full queue, got %d", rec3.Code)
	}

	var resp map[string]string
	json.Unmarshal(rec3.Body.Bytes(), &resp)
	if resp["error"] != "ingestion queue full, retry later" {
		t.Errorf("expected 'ingestion queue full, retry later', got %q", resp["error"])
	}
}

func TestHandleIngest_RejectsWhenKafkaUnavailable(t *testing.T) {
	mw := &mockWriter{pingErr: errors.New("broker unavailable")}
	engine, _ := newTestRouter(t, mw)

	body := `{"service":"test-svc","level":"info","message":"hello"}`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d: %s", rec.Code, rec.Body.String())
	}
	if mw.getWriteCount() != 0 {
		t.Fatal("log was queued while Kafka was unavailable")
	}
}

func TestAsyncIngestion_EndToEnd(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	body := `{"service":"e2e-svc","level":"warn","message":"end to end test"}`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d", rec.Code)
	}

	// Wait deterministically for worker loop to process item
	var msg kafkago.Message
	for i := 0; i < 50; i++ {
		msgs := mw.getMsgs()
		if len(msgs) > 0 {
			msg = msgs[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if string(msg.Key) != string(testTenant.OrganizationID[:])+"e2e-svc" {
		t.Fatalf("expected message key 'e2e-svc', got %q", string(msg.Key))
	}
	if !strings.Contains(string(msg.Value), "end to end test") {
		t.Errorf("expected message value to contain 'end to end test', got %s", string(msg.Value))
	}
}

func TestHandleIngest_RequestBodyTooLarge(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	largeMsg := strings.Repeat("x", (1<<20)+1024)
	body := fmt.Sprintf(`{"service":"test-svc","level":"info","message":"%s"}`, largeMsg)
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d — body length: %d", rec.Code, len(body))
	}
}

func TestHealthz_Healthy(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if resp["status"] != "ok" {
		t.Errorf("expected status 'ok', got %q", resp["status"])
	}
}

func TestHealthz_Unhealthy(t *testing.T) {
	mw := &mockWriter{pingErr: errors.New("broker unavailable")}
	engine, _ := newTestRouter(t, mw)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
}

func TestHealthz_NilWriter(t *testing.T) {
	engine, _ := newTestRouter(t, nil)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
}

func TestTimestampAutoFill(t *testing.T) {
	mw := &mockWriter{}
	engine, _ := newTestRouter(t, mw)

	body := `{"service":"test-svc","level":"info","message":"no timestamp"}`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}

	var msg kafkago.Message
	for i := 0; i < 50; i++ {
		msgs := mw.getMsgs()
		if len(msgs) > 0 {
			msg = msgs[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if string(msg.Key) != string(testTenant.OrganizationID[:])+"test-svc" {
		t.Fatalf("expected key 'test-svc', got %q", string(msg.Key))
	}

	var event dto.IngestionEvent
	if err := json.Unmarshal(msg.Value, &event); err != nil {
		t.Fatalf("failed to unmarshal message: %v", err)
	}
	if event.Version != 1 || event.ID.Version() != 4 || event.OrganizationID != testTenant.OrganizationID || event.APIKeyID != testTenant.APIKeyID {
		t.Fatal("Kafka event did not carry verified identity")
	}
	if event.Log.Timestamp == 0 {
		t.Error("expected non-zero timestamp auto-filled")
	}
}

func TestShutdown_NoSendOnClosedChannel(t *testing.T) {
	mw := &mockWriter{}
	engine, ingestion := newTestRouter(t, mw)

	// Shutdown server
	if err := ingestion.Shutdown(context.Background()); err != nil {
		t.Fatalf("unexpected error during shutdown: %v", err)
	}

	// Incoming HTTP request during/after shutdown returns 503 Service Unavailable without panic
	body := `{"service":"test-svc","level":"info","message":"during shutdown"}`
	req := ingestRequest(body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable after shutdown, got %d", rec.Code)
	}
}

func TestMetricsReportsPublishedLog(t *testing.T) {
	engine, ingestion := newTestRouter(t, &mockWriter{})
	body := `{"service":"metrics-svc","level":"warn","message":"published"}`
	request := ingestRequest(body)
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", response.Code, response.Body.String())
	}
	if err := ingestion.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	request = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	response = httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", response.Code, response.Body.String())
	}
	for _, want := range []string{
		`logs_ingested_total{level="warn",service="metrics-svc"} 1`,
		`ingestion_duration_seconds_count{status="success"} 1`,
	} {
		if !strings.Contains(response.Body.String(), want+"\n") {
			t.Errorf("expected metric %s in response:\n%s", want, response.Body.String())
		}
	}
}

func TestIngestionRequiresKeyAndRejectsClientTenant(t *testing.T) {
	engine, _ := newTestRouter(t, &mockWriter{})
	for _, test := range []struct {
		token, body string
		status      int
	}{
		{"", `{"service":"app","level":"info"}`, 401},
		{"Bearer sk_live_invalid", `{"service":"app","level":"info"}`, 401},
		{"Bearer " + testKey, `{"service":"app","level":"info","organization_id":"fake"}`, 400},
		{"Bearer " + testKey, `{"service":"app","level":"info","API_KEY_ID":"fake"}`, 400},
	} {
		req := ingestRequest(test.body)
		req.Header.Set("Authorization", test.token)
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, req)
		if response.Code != test.status {
			t.Fatalf("got %d, want %d", response.Code, test.status)
		}
	}
}
