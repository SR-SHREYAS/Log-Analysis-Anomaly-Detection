package router

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
)

func TestWebmorphRoutesEnforceSessionCSRFAndPermission(t *testing.T) {
	api := NewDashboard(nil, nil, dashboardAuth{}, testAuthConfig(), dashboardOrganizations{}, WebmorphRoutes(&handler.Webmorph{}))
	scope := organizationsPath + "/" + dashboardOrgID.String()
	for _, endpoint := range []struct {
		method, suffix string
	}{
		{"GET", "/components"},
		{"POST", "/intent"},
		{"POST", "/compose"},
		{"POST", "/recompose"},
	} {
		t.Run(endpoint.suffix, func(t *testing.T) {
			send := func(credential, origin string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(endpoint.method, scope+"/webmorph"+endpoint.suffix, strings.NewReader("{}"))
				req.Header.Set("Content-Type", "application/json")
				if credential != "" {
					req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: credential})
				}
				if origin != "" {
					req.Header.Set("Origin", origin)
				}
				res := httptest.NewRecorder()
				api.ServeHTTP(res, req)
				return res
			}
			checkAuthHTTP(t, send("", "https://sentinel.test"), 401, "UNAUTHENTICATED")
			if endpoint.method == http.MethodPost {
				checkAuthHTTP(t, send(testDashboardToken, ""), 403, "CSRF_VALIDATION_FAILED")
			}
			checkAuthHTTP(t, send(testDashboardToken, "https://sentinel.test"), 403, "FORBIDDEN")
		})
	}
}
