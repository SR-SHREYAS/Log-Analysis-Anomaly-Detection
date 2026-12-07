package migration

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/router"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/webmorph"
)

func TestOracleWebmorph(t *testing.T) {
	if os.Getenv("RUN_ORACLE_WEBMORPH_INTEGRATION") != "1" {
		t.Skip("set RUN_ORACLE_WEBMORPH_INTEGRATION=1 to use an isolated Oracle schema")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	db, _ := createOracleTestSchema(t, ctx, oracleTestAdmin(t, ctx))
	t.Setenv("MIGRATIONS_DIR", productionMigrations)
	requireCLI(t, ctx, "up", 0, "000015 index_log_analytics APPLIED")
	requireCLI(t, ctx, "validate", 0, "is valid")
	requireCLI(t, ctx, "up", 0, "")
	if n := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM user_indexes WHERE status='VALID'
		AND index_name IN ('LOGS_ORG_SERVICE_TIME_IX','LOGS_ORG_ANOMALY_TIME_IX','LOGS_ORG_TRACE_TIME_IX')`); n != 3 {
		t.Fatalf("expected three valid analytics indexes, got %d", n)
	}

	api := liveWebmorphRouter(t, db)
	owner, _ := registerOrganizationAccount(t, api, "wm-owner@example.test")
	viewer, _ := registerOrganizationAccount(t, api, "wm-viewer@example.test")
	foreign, _ := registerOrganizationAccount(t, api, "wm-foreign@example.test")
	org := createLiveOrganization(t, api, owner, "webmorph-owner")
	other := createLiveOrganization(t, api, foreign, "webmorph-foreign")
	path, otherPath := liveOrganizationsPath+"/"+org.ID, liveOrganizationsPath+"/"+other.ID

	request := func(api http.Handler, cookie *http.Cookie, status int, code, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var encoded string
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			encoded = string(raw)
		}
		res := liveAuthRequest(api, method, path, encoded, cookie)
		requireLiveStatus(t, res, status, code)
		return res
	}
	request(api, owner, 201, "", "POST", path+"/members", map[string]any{"email": "wm-viewer@example.test", "role": rbac.Viewer})
	request(api, foreign, 404, "ORGANIZATION_NOT_FOUND", "GET", path+"/webmorph/components", nil)

	keys := path + "/api-keys"
	var issued, rotated service.IssuedAPIKey
	parseLiveJSON(t, request(api, owner, 201, "", "POST", keys, map[string]string{"name": "fixture"}), &issued)
	if issued.Secret == "" || issued.Key.OrganizationID.String() != org.ID {
		t.Fatal("creation did not return an assigned one-time secret")
	}
	if output := request(api, owner, 200, "", "GET", keys, nil).Body.String(); strings.Contains(output, issued.Secret) || strings.Contains(output, `"secret"`) {
		t.Fatal("key list exposed a secret")
	}
	uri := "/" + issued.Key.ID.String()
	request(api, foreign, 404, "API_KEY_NOT_FOUND", "DELETE", otherPath+"/api-keys"+uri, nil)
	request(api, viewer, 403, "FORBIDDEN", "POST", keys, map[string]string{"name": "denied"})
	parseLiveJSON(t, request(api, owner, 201, "", "POST", keys+uri+"/rotate", nil), &rotated)
	keyAuth := service.NewIngestionKeys(repository.NewIngestionKeys(db), 5*time.Second, 300)
	if _, _, err := keyAuth.Authenticate(ctx, issued.Secret); err == nil {
		t.Fatal("original key still authenticates after rotation")
	}
	identity, touched, err := keyAuth.Authenticate(ctx, rotated.Secret)
	if err != nil || identity.OrganizationID.String() != org.ID || identity.APIKeyID != rotated.Key.ID || !touched {
		t.Fatalf("replacement key authentication failed: %v", err)
	}
	keyAuth.Touch(ctx, identity)
	if _, touched, err = keyAuth.Authenticate(ctx, rotated.Secret); err != nil || touched {
		t.Fatalf("key touch was not rate bounded: %v", err)
	}
	request(api, owner, 204, "", "DELETE", keys+"/"+rotated.Key.ID.String(), nil)
	if _, _, err := keyAuth.Authenticate(ctx, rotated.Secret); err == nil {
		t.Fatal("revoked key still authenticates")
	}
	if n := oracleInt(t, ctx, db, "SELECT COUNT(*) FROM audit_events WHERE resource_type = 'api_key' AND outcome = 'SUCCESS'"); n != 3 {
		t.Fatalf("expected three successful key audit events, got %d", n)
	}

	now := time.Now().UTC().Truncate(time.Second)
	firstLog, secondLog, foreignLog, unassigned := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for idx, log := range []struct {
		id                  uuid.UUID
		org, level, anomaly string
	}{{firstLog, org.ID, "ERROR", "Y"}, {secondLog, org.ID, "INFO", "N"}, {foreignLog, other.ID, "FATAL", "Y"}, {unassigned, "", "FATAL", "Y"}} {
		var ownerID any
		if log.org != "" {
			id := uuid.MustParse(log.org)
			ownerID = id[:]
		}
		execOracle(t, ctx, db, `INSERT INTO logs (log_id, organization_id, kafka_topic, kafka_partition, kafka_offset,
			message, service, "level", trace_id, timestamp_log, is_anomaly, timestamp_processed)
			VALUES (:id,:org,'wm-fixture',0,:off,'verification match','payments',:lv,'shared-trace',:logged,:anomaly,:processed)`,
			log.id[:], ownerID, idx, log.level, now.Add(-time.Duration(idx+1)*time.Minute).Unix(), log.anomaly, now.Unix())
	}
	logs := path + "/logs/query"
	var page service.LogPage
	parseLiveJSON(t, request(api, owner, 200, "", "GET", logs+"?q=verification&limit=1", nil), &page)
	if len(page.Items) != 1 || !page.HasMore || page.NextCursor == nil || page.Items[0].Level != "ERROR" {
		t.Fatalf("incorrect first log page: %+v", page)
	}
	parseLiveJSON(t, request(api, owner, 200, "", "GET", logs+"?q=verification&limit=1&cursor="+url.QueryEscape(*page.NextCursor), nil), &page)
	if len(page.Items) != 1 || page.HasMore || page.NextCursor != nil || page.Items[0].Level != "INFO" {
		t.Fatalf("incorrect final log page: %+v", page)
	}
	for _, id := range []uuid.UUID{foreignLog, unassigned} {
		request(api, owner, 404, "NOT_FOUND", "GET", path+"/logs/"+id.String(), nil)
	}
	var summary dto.Summary
	parseLiveJSON(t, request(api, owner, 200, "", "GET", path+"/analytics/summary", nil), &summary)
	if summary.Total != 2 || summary.Errors != 1 || summary.Anomalies != 1 || summary.Services != 1 || summary.ErrorRate != 0.5 {
		t.Fatalf("incorrect scoped analytics: %+v", summary)
	}
	var investigation service.Investigation
	parseLiveJSON(t, request(api, owner, 200, "", "GET", path+"/investigations/logs/"+firstLog.String(), nil), &investigation)
	if len(investigation.Trace) != 1 || len(investigation.Nearby) != 1 || len(investigation.Anomalies) != 1 {
		t.Fatal("investigation included foreign or historical evidence")
	}

	wm := path + "/webmorph"
	view := webmorph.Context{Width: 1440, Height: 900, Device: "desktop", View: "compose", Density: "comfortable"}
	makeLayout := func(api http.Handler, cookie *http.Cookie, objective string, view webmorph.Context) webmorph.Layout {
		t.Helper()
		var result webmorph.Layout
		parseLiveJSON(t, request(api, cookie, 200, "", "POST", wm+"/compose",
			map[string]any{"mode": "adaptive", "objective": objective, "context": view}), &result)
		if result.Fallback || len(result.Components) == 0 || len(result.Navigation) == 0 {
			t.Fatalf("invalid adaptive workflow: %+v", result)
		}
		return result
	}
	req := httptest.NewRequest("POST", "https://sentinel.test"+wm+"/compose", nil)
	req.AddCookie(owner)
	res := httptest.NewRecorder()
	api.ServeHTTP(res, req)
	requireLiveStatus(t, res, 403, "CSRF_VALIDATION_FAILED")
	request(api, nil, 401, "UNAUTHENTICATED", "GET", wm+"/components", nil)

	monitor := makeLayout(api, owner, "Monitor payments", view)
	incident := makeLayout(api, owner, "Investigate payment failures", view)
	report := makeLayout(api, owner, "Generate a report", view)
	if monitor.Columns != 12 || monitor.Intent.Intent != webmorph.Monitoring || incident.Intent.Intent != webmorph.Incident ||
		report.Intent.Intent != webmorph.Reporting || monitor.Navigation[0].ID == incident.Navigation[0].ID ||
		slices.EqualFunc(incident.Components, report.Components, func(a, b webmorph.Placement) bool { return a.ComponentID == b.ComponentID }) {
		t.Fatal("composition did not produce distinct objectives and layouts")
	}
	view.Device, view.Width = "mobile", 390
	var mobile webmorph.Layout
	parseLiveJSON(t, request(api, owner, 200, "", "POST", wm+"/recompose",
		map[string]any{"mode": "adaptive", "intent": incident.Intent, "context": view}), &mobile)
	if mobile.Columns != 1 || mobile.Intent.Intent != webmorph.Incident {
		t.Fatal("recompose did not apply mobile layout")
	}
	foreignID := foreignLog.String()
	view.SelectedLogID = &foreignID
	request(api, owner, 404, "NOT_FOUND", "POST", wm+"/recompose", map[string]any{"mode": "adaptive", "intent": incident.Intent, "context": view})
	request(api, owner, 404, "NOT_FOUND", "POST", wm+"/intent", map[string]any{"objective": "Monitor", "context": view})
	view.SelectedLogID = nil
	forged := incident.Intent
	forged.OrganizationID = uuid.MustParse(other.ID)
	request(api, owner, 400, "VALIDATION_ERROR", "POST", wm+"/recompose", map[string]any{"mode": "adaptive", "intent": forged, "context": view})
	viewerLayout := makeLayout(api, viewer, "Generate a report", view)
	if viewerLayout.Intent.Intent != webmorph.Monitoring || slices.ContainsFunc(viewerLayout.Components, func(p webmorph.Placement) bool {
		return p.ComponentID == "report_preview" || p.ComponentID == "export_controls"
	}) {
		t.Fatal("viewer received an unauthorized component")
	}
	request(api, viewer, 403, "FORBIDDEN", "POST", wm+"/feedback", webmorph.FeedbackRequest{
		Intent: webmorph.Reporting, ComponentID: "report_preview", Signal: webmorph.Helpful})
	request(api, viewer, 403, "FORBIDDEN", "PATCH", wm+"/preferences", map[string]any{"revision": 0, "pinned_components": []string{"report_preview"}})

	view.Device, view.Width, view.Density = "desktop", 1440, ""
	priority := func(layout webmorph.Layout) float64 {
		t.Helper()
		for _, p := range layout.Components {
			if p.ComponentID == "total_logs" {
				return p.Priority
			}
		}
		t.Fatal("expected total_logs in monitoring layout")
		return 0
	}
	request(api, owner, 200, "", "PATCH", wm+"/preferences", map[string]any{"revision": 0, "density": "compact", "high_contrast": true})
	request(api, owner, 409, "PREFERENCE_REVISION_CONFLICT", "PATCH", wm+"/preferences", map[string]any{"revision": 0, "density": "detailed"})
	before := makeLayout(api, owner, "Monitor payments", view)
	request(api, owner, 204, "", "POST", wm+"/feedback", webmorph.FeedbackRequest{
		Intent: webmorph.Monitoring, ComponentID: "total_logs", Signal: webmorph.Helpful})
	restarted := liveWebmorphRouter(t, db)
	after := makeLayout(restarted, owner, "Monitor payments", view)
	if !after.Accessibility.HighContrast || after.Density != "compact" || priority(after) <= priority(before) {
		t.Fatal("persisted preferences or feedback were lost after reconstructing the API")
	}
	request(restarted, owner, 200, "", "POST", wm+"/reset", nil)
	var preferences webmorph.Preferences
	parseLiveJSON(t, request(restarted, owner, 200, "", "GET", wm+"/preferences", nil), &preferences)
	if preferences.Revision != 2 || preferences.Density != "comfortable" || preferences.HighContrast {
		t.Fatalf("reset did not restore defaults at a new revision: %+v", preferences)
	}
	if count := oracleInt(t, ctx, db, "SELECT COUNT(*) FROM webmorph_feedback"); count != 0 {
		t.Fatalf("reset retained %d feedback rows", count)
	}
}

func liveWebmorphRouter(t *testing.T, db *sql.DB) http.Handler {
	t.Helper()
	registry, err := webmorph.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	organizations := service.NewOrganizations(repository.NewOrganizations(db), 5*time.Second)
	telemetry := service.NewTelemetry(repository.NewTelemetry(db), 5*time.Second, "")
	return liveRouterWithOrganizations(t, db, repository.NewAuth(db), true, organizations,
		router.TelemetryRoutes(handler.NewTelemetry(telemetry)),
		router.WebmorphRoutes(handler.NewWebmorph(webmorph.NewInterpreter(nil), telemetry, registry,
			webmorph.NewComposer(registry, 6), organizations)))
}
