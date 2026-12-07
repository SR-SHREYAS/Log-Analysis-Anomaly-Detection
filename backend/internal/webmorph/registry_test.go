package webmorph

import (
	"testing"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

func TestComponentRegistryPermissionFiltering(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if len(registry.components) != 19 {
		t.Fatalf("registry size %d", len(registry.components))
	}
	p := testPrincipal(rbac.Viewer, rbac.LogsRead, rbac.WebmorphUse)
	allowed := registry.Allowed(p)
	if len(allowed) == 0 || len(allowed) >= len(registry.components) {
		t.Fatalf("unexpected eligibility: %+v", allowed)
	}
	for _, c := range allowed {
		if c.Source == sourceExport || c.Source == sourceInvestigation || !p.Allows(c.Permissions...) {
			t.Fatalf("leaked unauthorized component %q", c.ID)
		}
	}
}
