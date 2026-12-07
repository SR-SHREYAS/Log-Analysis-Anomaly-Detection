package webmorph

import (
	"fmt"
	"slices"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

type ComponentID string
type DataSource string
type Action string
type Category string

const (
	sourceSummary       DataSource = "analytics.summary"
	sourceTimeline      DataSource = "analytics.timeline"
	sourceSeverity      DataSource = "analytics.severity"
	sourceServices      DataSource = "analytics.services"
	sourceLogs          DataSource = "logs.query"
	sourceAnomalies     DataSource = "anomalies.list"
	sourceDetail        DataSource = "logs.detail"
	sourceInvestigation DataSource = "investigations.log"
	sourceReport        DataSource = "reports.summary"
	sourceExport        DataSource = "logs.export"

	actionService Action = "select_service"
	actionLog     Action = "select_log"
	actionTrace   Action = "filter_trace"
	actionExport  Action = "export_csv"

	metric   Category = "metric"
	trend    Category = "trend"
	services Category = "services"
	events   Category = "events"
	detail   Category = "detail"
	evidence Category = "evidence"
	report   Category = "report"
	export   Category = "export"
)

type Component struct {
	ID              ComponentID       `json:"id"`
	Title           string            `json:"title"`
	Category        Category          `json:"category"`
	Permissions     []rbac.Permission `json:"required_permissions"`
	Relevance       map[Intent]int    `json:"intent_relevance"`
	MinWidth        int               `json:"minimum_width"`
	PreferredWidth  int               `json:"preferred_width"`
	Devices         []string          `json:"devices"`
	Source          DataSource        `json:"data_source"`
	RequiredContext []string          `json:"required_context"`
	EmptyUseful     bool              `json:"empty_useful"`
	Actions         []Action          `json:"actions"`
	Dependencies    []ComponentID     `json:"dependencies"`
}

var dataSources = []DataSource{sourceSummary, sourceTimeline, sourceSeverity, sourceServices, sourceLogs, sourceAnomalies, sourceDetail, sourceInvestigation, sourceReport, sourceExport}
var componentActions = []Action{actionService, actionLog, actionTrace, actionExport}

type Registry struct {
	components []Component
	index      map[ComponentID]Component
}

func NewRegistry() (*Registry, error) {
	logs, anomalies, investigation, reports, csv := rbac.LogsRead, rbac.AnomaliesRead, rbac.IncidentsInvestigate, rbac.ReportsGenerate, rbac.LogsExport
	registry := &Registry{index: make(map[ComponentID]Component)}
	registry.components = []Component{
		component("total_logs", "Total logs", metric, logs, sourceSummary, 3, map[Intent]int{Monitoring: 100, Performance: 95, Reporting: 75}),
		component("error_rate", "Error rate", metric, logs, sourceSummary, 3, map[Intent]int{Monitoring: 95, Incident: 92, Performance: 92, Comparison: 75}),
		component("anomaly_count", "Anomaly count", metric, anomalies, sourceSummary, 3, map[Intent]int{Monitoring: 75, Anomaly: 100, Incident: 77}),
		component("service_count", "Active services", metric, logs, sourceSummary, 3, map[Intent]int{Monitoring: 78, Comparison: 75, Reporting: 72}),
		component("log_volume_timeline", "Log volume", trend, logs, sourceTimeline, 8, map[Intent]int{Monitoring: 98, Performance: 100, Reporting: 70}),
		component("error_timeline", "Error timeline", trend, logs, sourceTimeline, 8, map[Intent]int{Incident: 98, Monitoring: 80, Performance: 95}),
		component("anomaly_timeline", "Anomaly timeline", trend, anomalies, sourceTimeline, 8, map[Intent]int{Anomaly: 99, Incident: 87, Monitoring: 60}),
		component("severity_distribution", "Severity distribution", trend, logs, sourceSeverity, 6, map[Intent]int{Monitoring: 85, Reporting: 84, Exploration: 72, Incident: 80}),
		component("service_comparison", "Service comparison", services, logs, sourceServices, 8, map[Intent]int{Comparison: 100, Monitoring: 80, Performance: 82}, actionService),
		component("service_health", "Recent service activity and errors", services, logs, sourceServices, 6, map[Intent]int{Monitoring: 90, Comparison: 92, Incident: 69}, actionService),
		component("log_table", "Log events", events, logs, sourceLogs, 12, map[Intent]int{Exploration: 100, Incident: 100, Monitoring: 89, Comparison: 88, Performance: 67}, actionLog, actionTrace),
		component("anomaly_table", "Anomalous events", events, anomalies, sourceAnomalies, 12, map[Intent]int{Anomaly: 98, Incident: 91, Monitoring: 62}, actionLog, actionTrace),
		selectedComponent("log_detail", "Selected log", detail, logs, sourceDetail, 8, map[Intent]int{Exploration: 98, Incident: 92, Anomaly: 88, Comparison: 87}),
		selectedComponent("ai_assessment", "Detector assessment", detail, anomalies, sourceDetail, 6, map[Intent]int{Anomaly: 94, Incident: 89}),
		selectedComponent("correlated_events", "Correlated events", evidence, investigation, sourceInvestigation, 12, map[Intent]int{Incident: 100, Anomaly: 83}, actionLog, actionTrace),
		selectedComponent("investigation_timeline", "Investigation timeline", evidence, investigation, sourceInvestigation, 8, map[Intent]int{Incident: 96}),
		selectedComponent("root_cause_hypotheses", "Possible causes", evidence, investigation, sourceInvestigation, 8, map[Intent]int{Incident: 94}),
		component("report_preview", "Report preview", report, reports, sourceReport, 12, map[Intent]int{Reporting: 100}),
		component("export_controls", "CSV export", export, csv, sourceExport, 6, map[Intent]int{Reporting: 99, Exploration: 88}, actionExport),
	}
	for i := range registry.components {
		c := &registry.components[i]
		switch c.ID {
		case "anomaly_count", "anomaly_timeline", "ai_assessment":
			c.Permissions = append(c.Permissions, logs)
		}
		switch c.ID {
		case "ai_assessment":
			c.Dependencies = []ComponentID{"log_detail"}
		case "investigation_timeline", "root_cause_hypotheses":
			c.Dependencies = []ComponentID{"correlated_events"}
		}
		if _, exists := registry.index[c.ID]; exists {
			return nil, fmt.Errorf("duplicate component %q", c.ID)
		}
		registry.index[c.ID] = *c
	}
	return registry, registry.validate()
}

func component(id ComponentID, title string, category Category, permission rbac.Permission, source DataSource, width int,
	weights map[Intent]int, actions ...Action) Component {
	if actions == nil {
		actions = []Action{}
	}
	return Component{ID: id, Title: title, Category: category, Permissions: []rbac.Permission{permission}, Relevance: weights,
		MinWidth: min(width, 3), PreferredWidth: width, Devices: []string{"desktop", "tablet", "mobile"}, Source: source,
		RequiredContext: []string{}, EmptyUseful: true, Actions: actions, Dependencies: []ComponentID{}}
}

func selectedComponent(id ComponentID, title string, category Category, permission rbac.Permission, source DataSource, width int,
	weights map[Intent]int, actions ...Action) Component {
	c := component(id, title, category, permission, source, width, weights, actions...)
	c.RequiredContext = []string{"selected_log_id"}
	c.EmptyUseful = false
	return c
}

func (r *Registry) validate() error {
	for _, c := range r.components {
		if c.ID == "" || c.Title == "" || len(c.Permissions) == 0 || c.MinWidth < 1 ||
			c.PreferredWidth < c.MinWidth || c.PreferredWidth > 12 || len(c.Devices) == 0 || len(c.Relevance) == 0 ||
			!slices.Contains(dataSources, c.Source) {
			return fmt.Errorf("invalid registry component %q", c.ID)
		}
		for intent, weight := range c.Relevance {
			if !intent.Valid() || weight < 1 || weight > 100 {
				return fmt.Errorf("invalid relevance for %q", c.ID)
			}
		}
		for _, permission := range c.Permissions {
			if permission.ID() == 0 {
				return fmt.Errorf("invalid permission for %q", c.ID)
			}
		}
		for _, action := range c.Actions {
			if !slices.Contains(componentActions, action) {
				return fmt.Errorf("invalid action for %q", c.ID)
			}
		}
		for _, dependency := range c.Dependencies {
			target, ok := r.index[dependency]
			if !ok || target.ID == c.ID || len(target.Dependencies) != 0 {
				return fmt.Errorf("invalid dependency for %q", c.ID)
			}
		}
	}
	return nil
}

func (r *Registry) Component(id ComponentID) (Component, bool) {
	c, ok := r.index[id]
	return c, ok
}

func (r *Registry) Allowed(p rbac.Principal) []Component {
	out := make([]Component, 0, len(r.components))
	for _, c := range r.components {
		if p.Allows(c.Permissions...) {
			out = append(out, c)
		}
	}
	return out
}
