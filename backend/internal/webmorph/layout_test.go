package webmorph

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

func TestLayoutDevicePackingAndValidation(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	composer := NewComposer(registry, 6)
	p := testPrincipal(rbac.Owner, rbac.WebmorphUse, rbac.LogsRead, rbac.AnomaliesRead, rbac.IncidentsInvestigate, rbac.ReportsGenerate, rbac.LogsExport)
	now := time.Now()
	for device, w := range map[string]int{"desktop": 12, "tablet": 6, "mobile": 1} {
		ctx := desktop()
		ctx.Device = device
		intent, err := NewInterpreter(nil).Interpret(context.Background(), p, "Investigate failures today", ctx, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		layout, err := composer.Compose(p, intent, ctx, Filters{}, Adaptive, Signals{Total: 50, Errors: 10}, DefaultPreferences(), nil, now)
		if err != nil || layout.Columns != w || len(layout.Components) < 2 || layout.Fallback {
			t.Fatalf("invalid layout: %+v %v", layout, err)
		}
		original := layout.Components[0].Config
		foreign := "other-service"
		layout.Components[0].Config.Service = &foreign
		if err := composer.Validate(layout, p, ctx, false, Filters{}); err == nil {
			t.Fatal("unscoped component configuration was accepted")
		}
		layout.Components[0].Config = original
		layout.Components[1].Column = layout.Components[0].Column
		layout.Components[1].Row = layout.Components[0].Row
		if err := composer.Validate(layout, p, ctx, false, Filters{}); err == nil {
			t.Fatal("overlap was accepted")
		}
	}
	ctx := desktop()
	first, _ := NewInterpreter(nil).Interpret(context.Background(), p, "Generate a report", ctx, nil, now)
	second, _ := NewInterpreter(nil).Interpret(context.Background(), p, "Monitor service activity", ctx, nil, now)
	a, errA := composer.Compose(p, first, ctx, Filters{}, Static, Signals{}, DefaultPreferences(), nil, now)
	b, errB := composer.Compose(p, second, ctx, Filters{}, Static, Signals{}, DefaultPreferences(), nil, now)
	if errA != nil || errB != nil || !slices.EqualFunc(a.Components, b.Components, func(a, b Placement) bool { return a.ComponentID == b.ComponentID }) {
		t.Fatal("static layout component order changed by intent")
	}
}

func TestWorkflowsExposeDifferentStagesAndAuthorizedControls(t *testing.T) {
	registry, err := NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	c := NewComposer(registry, 6)
	p := testPrincipal(rbac.Owner, rbac.WebmorphUse, rbac.LogsRead, rbac.IncidentsInvestigate, rbac.ReportsGenerate, rbac.LogsExport)
	now := time.Now()
	ctx := desktop()
	generate := func(objective string) Layout {
		intent, err := NewInterpreter(nil).Interpret(context.Background(), p, objective, ctx, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		layout, err := c.Compose(p, intent, ctx, Filters{}, Adaptive, Signals{Total: 25, Errors: 10}, DefaultPreferences(), nil, now)
		if err != nil {
			t.Fatal(err)
		}
		return layout
	}
	incident, report, explore := generate("Investigate payment failures"), generate("Generate a report"), generate("Search application logs")
	if incident.Navigation[0].ID != "scope" || report.Navigation[1].ID != "review" || explore.Navigation[0].ID != "search" {
		t.Fatal("workflows did not change navigation")
	}
	if slices.ContainsFunc(incident.Controls, func(c Control) bool { return c.ID == controlExport }) ||
		!slices.ContainsFunc(report.Controls, func(c Control) bool { return c.ID == controlExport }) {
		t.Fatal("export control was not limited to supported workflows")
	}
	report.Controls[0].ID = "arbitrary"
	if err := c.Validate(report, p, ctx, false, Filters{}); err == nil {
		t.Fatal("unsupported control passed validation")
	}
}
