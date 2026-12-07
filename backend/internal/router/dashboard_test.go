package router

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

type dashboardRepository struct {
	logs           []model.DashboardLog
	limit          int
	organizationID uuid.UUID
	err            error
}

func (repo *dashboardRepository) Logs(_ context.Context, id uuid.UUID, limit int) ([]model.DashboardLog, error) {
	repo.limit, repo.organizationID = limit, id
	return repo.logs, repo.err
}

func dashboardRouter(repo *dashboardRepository, readyError error, frontend *os.Root) http.Handler {
	svc := service.NewDashboard(repo, func(context.Context) error { return readyError }, time.Second)
	return NewDashboard(handler.NewDashboard(svc), frontend, dashboardAuth{}, config.Auth{}, dashboardOrganizations{})
}

type dashboardAuth struct {
	handler.AuthService
}

const testDashboardToken = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func (dashboardAuth) Authenticate(_ context.Context, token auth.TokenHash) (auth.Principal, error) {
	expected, _ := auth.HashToken(testDashboardToken)
	if token != expected {
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	return auth.Principal{Status: model.UserActive}, nil
}

var dashboardOrgID = uuid.MustParse("db7ef14f-b23d-42a1-ba37-8258f7eddf77")

const scopedLogsPath = "/api/v1/organizations/db7ef14f-b23d-42a1-ba37-8258f7eddf77/logs"

type dashboardOrganizations struct {
	handler.OrganizationService
}

func (dashboardOrganizations) Resolve(_ context.Context, actor auth.Principal, id uuid.UUID) (rbac.Principal, model.Organization, error) {
	if id != dashboardOrgID {
		return rbac.Principal{}, model.Organization{}, rbac.ErrOrganizationNotFound
	}
	return rbac.Principal{UserID: actor.UserID, SessionID: actor.SessionID, OrganizationID: id,
			MembershipID: dashboardOrgID, Role: rbac.Viewer, Permissions: []rbac.Permission{rbac.LogsRead}},
		model.Organization{ID: id}, nil
}

func request(r http.Handler, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: testDashboardToken})
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	return res
}

func TestDashboardHealth(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code int
		body string
	}{
		{"ready", nil, 200, `{"status":"ok"}`},
		{"unavailable", errors.New("private connection details"), 503, `{"status":"unhealthy","error":"Database unavailable"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := dashboardRouter(&dashboardRepository{}, tc.err, nil)
			res := request(r, http.MethodGet, "/api/health")
			if res.Code != tc.code || res.Body.String() != tc.body {
				t.Fatalf("health = %d %s", res.Code, res.Body)
			}
		})
	}
}

func TestDashboardLogsContract(t *testing.T) {
	text := func(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }
	number := func(n float64) sql.NullFloat64 { return sql.NullFloat64{Float64: n, Valid: true} }
	repo := &dashboardRepository{logs: []model.DashboardLog{
		{
			ID: "00112233445566778899AABBCCDDEEFF", Message: text("Error"), Service: text("api"),
			Level: text("error"), TraceID: text(""), Host: text(""), TimestampLog: number(1716912330),
			IsAnomaly: true, AIExplanation: text("Check database"), ClusterID: number(7),
			TimestampProcessed: 1716912330.125,
		},
		{ID: "1", TimestampProcessed: 1.5},
	}}
	r := dashboardRouter(repo, nil, nil)
	res := request(r, http.MethodGet, scopedLogsPath)
	if res.Code != 200 || !strings.HasPrefix(res.Header().Get("Content-Type"), "application/json") || repo.limit != 50 || repo.organizationID != dashboardOrgID {
		t.Fatalf("logs = %d with limit %d and content type %s", res.Code, repo.limit, res.Header().Get("Content-Type"))
	}
	want := `[
		{"_id":"00112233445566778899AABBCCDDEEFF","message":"Error","service":"api",
		"level":"error","trace_id":"","host":"","timestamp_log":1716912330,
		"is_anomaly":true,"ai_explanation":"Check database","cluster_id":7,"timestamp_processed":1716912330.125},
		{"_id":"1","message":"","service":"unknown","level":"unknown","trace_id":"",
		"host":"","timestamp_log":null,"is_anomaly":false,"ai_explanation":"Normal",
		"cluster_id":null,"timestamp_processed":1.5}
	]`
	var expected, actual any
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(res.Body.Bytes(), &actual); err != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatalf("unexpected logs JSON: %s (%v)", res.Body, err)
	}
}

func TestDashboardLogsQueryAndEmptyResults(t *testing.T) {
	repo := &dashboardRepository{}
	r := dashboardRouter(repo, nil, nil)
	for query, limit := range map[string]int{
		"": 50, "?size=999": 200, "?size=-5": 1, "?size=bad": 50, "?size=1.5": 50,
		"?size=0": 1, "?size=": 1, "?size": 1, "?size=%2B10": 10, "?size=2e1": 20,
		"?size=2&size=3": 50, "?size[]=8": 8, "?size[5]=8": 8, "?size[0][1]=9": 9,
		"?size[0]=8&size[1]=9": 50, "?size[key]=2": 50, "?size[21]=2": 50, "?SIZE=5": 50,
		"?size=%ZZ": 50, "?size=3;other=4": 50,
		"?size[a=b]=1&size=5": 50, "?size[0][0][0][0][0][toString]=1": 50,
	} {
		t.Run(query, func(t *testing.T) {
			res := request(r, http.MethodGet, scopedLogsPath+query)
			if res.Code != 200 || res.Body.String() != "[]" || repo.limit != limit {
				t.Fatalf("logs = %d %s, limit = %d (want %d)", res.Code, res.Body, repo.limit, limit)
			}
		})
	}
}

func TestDashboardLogsError(t *testing.T) {
	repo := &dashboardRepository{err: errors.New("private connection details")}
	r := dashboardRouter(repo, nil, nil)
	for query, want := range map[string]int{"": 503, "?size[toString]=7": 502} {
		res := request(r, http.MethodGet, scopedLogsPath+query)
		if res.Code != want || strings.Contains(res.Body.String(), "private") {
			t.Fatalf("logs failure = %d %s", res.Code, res.Body)
		}
	}
}

func TestDashboardStaticAndRouting(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"index.html":       "<html>dashboard</html>",
		"assets/script.js": "console.log('asset')",
		"robots.txt":       "User-agent: *",
		".env":             "private",
	} {
		fullPath := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(outside, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	frontend, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer frontend.Close()

	r := dashboardRouter(&dashboardRepository{}, nil, frontend)
	for _, tc := range []struct {
		path, contentType, body string
	}{
		{"/", "text/html", "<html>dashboard</html>"},
		{"/index.html", "text/html", "<html>dashboard</html>"},
		{"/logs/detail/", "text/html", "<html>dashboard</html>"},
		{"/assets/script.js", "text/javascript", "console.log('asset')"},
		{"/robots.txt", "text/plain", "User-agent: *"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			res := request(r, http.MethodGet, tc.path)
			if res.Code != 200 || res.Body.String() != tc.body ||
				!strings.HasPrefix(res.Header().Get("Content-Type"), tc.contentType) {
				t.Fatalf("GET = %d %s %s", res.Code, res.Header().Get("Content-Type"), res.Body)
			}
		})
	}

	for _, path := range []string{
		"/api", "/api/unknown", "/API/unknown", "/api%2Funknown", "/api/l%6fgs",
		"/assets", "/assets/missing", "/assets/missing.css", "/missing.css",
		"/../index.html", "/%2e%2e/index.html", "/%2e%2e%2findex.html", "/..%5cindex.html",
		"/.env", "/escape", "/assets//script.js",
	} {
		res := request(r, http.MethodGet, path)
		if res.Code != 404 || strings.Contains(res.Body.String(), "dashboard") || strings.Contains(res.Body.String(), "private") {
			t.Errorf("GET %s = %d %s, want a safe 404", path, res.Code, res.Body)
		}
	}
	if res := request(r, http.MethodPost, "/api/health"); res.Code != 404 {
		t.Errorf("POST /api/health = %d", res.Code)
	}
	if res := request(r, http.MethodHead, "/api/health/"); res.Code != 200 {
		t.Errorf("HEAD /api/health/ = %d", res.Code)
	}
	if res := request(r, http.MethodOptions, "/api/logs"); res.Code != 410 {
		t.Errorf("OPTIONS /api/logs = %d %v", res.Code, res.Header())
	}
}

func TestDashboardLegacyEndpointRemoved(t *testing.T) {
	t.Setenv("AUTH_ALLOW_LEGACY_LOG_ACCESS", "true")
	repo := &dashboardRepository{}
	r := dashboardRouter(repo, nil, nil)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		for _, authenticated := range []bool{false, true} {
			req := httptest.NewRequest(method, "/API/LOGS/", nil)
			if authenticated {
				req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: testDashboardToken})
			}
			res := httptest.NewRecorder()
			r.ServeHTTP(res, req)
			if res.Code != http.StatusGone || !strings.Contains(res.Body.String(), "LEGACY_ENDPOINT_REMOVED") || repo.limit != 0 {
				t.Errorf("%s logs returned %d %s and repository limit %d", method, res.Code, res.Body, repo.limit)
			}
		}
	}
}
