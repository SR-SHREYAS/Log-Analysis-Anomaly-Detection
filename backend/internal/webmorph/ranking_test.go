package webmorph

import (
	"slices"
	"testing"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

func TestRankingPersonalizationBoundsAndAuthorization(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	actor := testPrincipal(rbac.Viewer, rbac.LogsRead, rbac.WebmorphUse)
	prefs := DefaultPreferences()
	prefs.Hidden = []ComponentID{"service_health"}
	prefs.Pinned = []ComponentID{"log_table", "export_controls"}
	score := func(f Feedback) float64 {
		ranked := registry.Rank(actor, Exploration, desktop(), 12, Signals{Total: 10, Errors: 2}, prefs, map[ComponentID]Feedback{"log_table": f})
		if slices.ContainsFunc(ranked, func(r Ranked) bool { return r.Component.ID == "export_controls" || r.Component.ID == "service_health" }) {
			t.Fatal("leaked unauthorized or hidden component")
		}
		for _, r := range ranked {
			if r.Component.ID == "log_table" {
				return r.Score
			}
		}
		t.Fatal("eligible pinned component missing")
		return 0
	}
	base, positive, negative := score(Feedback{}), score(Feedback{Helpful: 4}), score(Feedback{Unhelpful: 4})
	if !(negative < base && base < positive && positive <= 1) {
		t.Fatalf("unexpected scores %.3f %.3f %.3f", negative, base, positive)
	}
}
