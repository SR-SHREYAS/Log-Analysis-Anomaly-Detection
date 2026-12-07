package webmorph

import (
	"errors"
	"slices"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

type NavigationStage struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	ComponentIDs []string `json:"component_ids"`
}

type ControlID string

const (
	controlTime     ControlID = "time_range"
	controlService  ControlID = "service"
	controlSeverity ControlID = "severity"
	controlSearch   ControlID = "search"
	controlAnomaly  ControlID = "anomaly_only"
	controlTrace    ControlID = "trace"
	controlDensity  ControlID = "density"
	controlRefresh  ControlID = "refresh"
	controlExport   ControlID = "export"
)

type TimeRange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type ControlValue struct {
	Range     *TimeRange `json:"range,omitempty"`
	Text      *string    `json:"text,omitempty"`
	Selection []string   `json:"selection,omitempty"`
	Enabled   *bool      `json:"enabled,omitempty"`
}

type Control struct {
	ID      ControlID     `json:"id"`
	Type    string        `json:"type"`
	Label   string        `json:"label"`
	Value   *ControlValue `json:"value"`
	Options []string      `json:"options,omitempty"`
	Action  *Action       `json:"action,omitempty"`
}

type stage struct {
	id, label  string
	categories []Category
}

func workflow(intent Intent) []stage {
	switch intent {
	case Incident:
		return []stage{
			{"scope", "Scope", []Category{metric, services}},
			{"evidence", "Evidence", []Category{events, trend}},
			{"correlation", "Correlation", []Category{evidence}},
			{"assessment", "Assessment", []Category{detail}},
		}
	case Anomaly:
		return []stage{
			{"overview", "Overview", []Category{metric, services}},
			{"trends", "Trends", []Category{trend}},
			{"anomalous_events", "Anomalous Events", []Category{events}},
			{"details", "Details", []Category{detail, evidence}},
		}
	case Comparison:
		return []stage{
			{"compare", "Compare", []Category{services, metric, trend}},
			{"inspect", "Inspect", []Category{events}},
			{"details", "Details", []Category{detail, evidence}},
		}
	case Exploration:
		return []stage{
			{"search", "Search", []Category{metric, services, trend}},
			{"results", "Results", []Category{events}},
			{"details", "Details", []Category{detail, evidence}},
			{"export", "Export", []Category{export}},
		}
	case Reporting:
		return []stage{
			{"scope", "Scope", []Category{metric, trend, services}},
			{"review", "Review", []Category{report}},
			{"export", "Export", []Category{export}},
		}
	case Performance:
		return []stage{{"overview", "Overview", []Category{metric, trend}}, {"services", "Services", []Category{services}},
			{"recent_events", "Recent Events", []Category{events}}}
	default:
		return []stage{{"overview", "Overview", []Category{metric, trend}}, {"services", "Services", []Category{services}},
			{"recent_events", "Recent Events", []Category{events}}}
	}
}

func (c *Composer) navigation(layout Layout) []NavigationStage {
	intent := layout.Intent.Intent
	if layout.Mode == Static || layout.Fallback {
		intent = Monitoring
	}
	stages := make([]NavigationStage, 0)
	for _, stage := range workflow(intent) {
		ids := make([]string, 0)
		for _, placement := range layout.Components {
			comp := c.registry.index[placement.ComponentID]
			if slices.Contains(stage.categories, comp.Category) {
				ids = append(ids, placement.InstanceID)
			}
		}
		if stage.id == "search" && len(ids) == 0 {
			for _, placement := range layout.Components {
				if placement.DataSource == sourceLogs {
					ids = append(ids, placement.InstanceID)
				}
			}
		}
		if len(ids) > 0 {
			stages = append(stages, NavigationStage{stage.id, stage.label, ids})
		}
	}
	return stages
}

func (c *Composer) controls(layout Layout, p rbac.Principal, filters Filters) []Control {
	controls := make([]Control, 0, 9)
	var timeScope, logQuery, exportCSV bool
	for _, placement := range layout.Components {
		switch placement.DataSource {
		case sourceDetail, sourceInvestigation:
		default:
			timeScope = true
		}
		logQuery = logQuery || placement.DataSource == sourceLogs || placement.DataSource == sourceAnomalies
		exportCSV = exportCSV || placement.DataSource == sourceExport
	}
	if timeScope {
		const timeFormat = "2006-01-02T15:04:05.999999999Z07:00"
		controls = append(controls,
			Control{ID: controlTime, Type: "time_range", Label: "Time range", Value: &ControlValue{Range: &TimeRange{
				From: layout.Intent.From.Format(timeFormat), To: layout.Intent.To.Format(timeFormat)}}},
			Control{ID: controlService, Type: "select", Label: "Service", Value: &ControlValue{Text: layout.Intent.Service}})
	}
	if logQuery || exportCSV {
		controls = append(controls,
			Control{ID: controlSeverity, Type: "multi_select", Label: "Severity", Value: &ControlValue{Selection: layout.Intent.Levels},
				Options: []string{"TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL", "FATAL"}},
			Control{ID: controlSearch, Type: "text", Label: "Search logs", Value: &ControlValue{Text: filters.Search}},
			Control{ID: controlTrace, Type: "text", Label: "Trace ID", Value: &ControlValue{Text: filters.Trace}})
		if p.Allows(rbac.AnomaliesRead) && slices.ContainsFunc(layout.Components, func(i Placement) bool { return i.DataSource == sourceLogs }) {
			controls = append(controls, Control{ID: controlAnomaly, Type: "toggle", Label: "Anomalies only", Value: &ControlValue{Enabled: &layout.Intent.AnomalyOnly}})
		}
	}
	if exportCSV && p.Allows(rbac.LogsExport) {
		action := actionExport
		controls = append(controls, Control{ID: controlExport, Type: "action", Label: "Export CSV", Action: &action})
	}
	controls = append(controls,
		Control{ID: controlDensity, Type: "select", Label: "Density", Value: &ControlValue{Text: &layout.Density},
			Options: []string{"compact", "comfortable", "detailed"}},
		Control{ID: controlRefresh, Type: "action", Label: "Refresh"})
	return controls
}

func (c *Composer) validateNavigation(layout Layout, p rbac.Principal, filters Filters) error {
	expectedStages := c.navigation(layout)
	if !slices.EqualFunc(layout.Navigation, expectedStages, func(a, b NavigationStage) bool {
		return a.ID == b.ID && a.Label == b.Label && slices.Equal(a.ComponentIDs, b.ComponentIDs)
	}) {
		return errors.New("invalid layout navigation")
	}
	expectedControls := c.controls(layout, p, filters)
	if !slices.EqualFunc(layout.Controls, expectedControls, func(a, b Control) bool {
		return a.ID == b.ID && a.Type == b.Type && a.Label == b.Label && slices.Equal(a.Options, b.Options) &&
			equalOptional(a.Action, b.Action) && equalControlValue(a.Value, b.Value)
	}) {
		return errors.New("invalid layout controls")
	}
	return nil
}

func equalOptional[T comparable](a, b *T) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func equalControlValue(a, b *ControlValue) bool {
	if a == nil || b == nil {
		return a == b
	}
	return equalOptional(a.Range, b.Range) && equalOptional(a.Text, b.Text) && equalOptional(a.Enabled, b.Enabled) &&
		slices.Equal(a.Selection, b.Selection)
}
