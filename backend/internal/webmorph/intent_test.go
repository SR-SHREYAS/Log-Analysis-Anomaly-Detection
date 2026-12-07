package webmorph

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/google/uuid"
)

func testPrincipal(role rbac.Role, permissions ...rbac.Permission) rbac.Principal {
	return rbac.Principal{Role: role, OrganizationID: uuid.New(), Permissions: permissions}
}

func desktop() Context {
	return Context{Width: 1440, Height: 900, Device: "desktop", View: "overview", Density: "comfortable"}
}

func TestIntentRulesAndPermissionDowngrade(t *testing.T) {
	p := testPrincipal(rbac.Owner, rbac.WebmorphUse, rbac.LogsRead, rbac.IncidentsInvestigate)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	interpreter := NewInterpreter(nil)
	result, err := interpreter.Interpret(context.Background(), p, "Investigate payment failures from the last two hours", desktop(), []string{"payment-service"}, now)
	if err != nil || result.Intent != Incident || result.Service == nil || *result.Service != "payment-service" ||
		result.From != now.Add(-2*time.Hour) || result.Source != "rules" || result.RequiresClarification {
		t.Fatalf("unexpected rule result: %+v, %v", result, err)
	}
	p.Permissions = []rbac.Permission{rbac.WebmorphUse, rbac.LogsRead}
	result, err = ValidateIntent(result, p, []string{"payment-service"})
	if err != nil || result.Intent != Monitoring || !result.RequiresClarification {
		t.Fatalf("unexpected authorization result: %+v, %v", result, err)
	}
	p.OrganizationID = uuid.New()
	if _, err := ValidateIntent(result, p, []string{"payment-service"}); err == nil {
		t.Fatal("foreign intent was accepted")
	}
}

func TestOllamaInvalidAndUnavailableFallback(t *testing.T) {
	for _, providerOutput := range []string{
		`{"intent":"ARBITRARY","confidence":0.9}`,
		`{"intent":"LOG_EXPLORATION","confidence":0.9,"sql":"SELECT 1"}`,
		`{"intent":"LOG_EXPLORATION","intent":"SYSTEM_MONITORING","confidence":0.9}`,
		"",
	} {
		t.Run(providerOutput, func(t *testing.T) {
			provider := NewOllama("http://localhost", "test", time.Second)
			provider.client.Transport = intentTransport(func(*http.Request) (*http.Response, error) {
				status := http.StatusOK
				if providerOutput == "" {
					status = http.StatusServiceUnavailable
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"response":%q}`, providerOutput)))}, nil
			})
			p := testPrincipal(rbac.Owner, rbac.WebmorphUse, rbac.LogsRead)
			result, err := NewInterpreter(provider).Interpret(context.Background(), p, "Show logs", desktop(), nil, time.Now())
			if err != nil || result.Source != "rules" || result.Intent != Exploration {
				t.Fatalf("unexpected fallback: %+v, %v", result, err)
			}
		})
	}
}

func TestIntentServiceAmbiguity(t *testing.T) {
	p := testPrincipal(rbac.Owner, rbac.WebmorphUse, rbac.LogsRead)
	c := desktop()
	interpreter := NewInterpreter(nil)
	services := []string{"payments", "orders"}
	res, err := interpreter.Interpret(t.Context(), p, "Monitor payments and orders", c, services, time.Now())
	if err != nil || res.Service != nil || !res.RequiresClarification {
		t.Fatalf("expected an ambiguous service scope, got %+v with %v", res, err)
	}
	res, err = interpreter.Interpret(t.Context(), p, "Compare payments and orders", c, services, time.Now())
	if err != nil || res.Service != nil || res.RequiresClarification || res.Intent != Comparison {
		t.Fatalf("expected an unfiltered comparison, got %+v with %v", res, err)
	}
}

type intentTransport func(*http.Request) (*http.Response, error)

func (f intentTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
