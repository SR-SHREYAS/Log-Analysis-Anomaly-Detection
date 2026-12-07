package webmorph

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/google/uuid"
)

type ComponentConfig struct {
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Service *string   `json:"service"`
	Level   []string  `json:"level,omitempty"`
	Anomaly *bool     `json:"anomaly,omitempty"`
	Search  *string   `json:"q,omitempty"`
	Trace   *string   `json:"trace_id,omitempty"`
	LogID   *string   `json:"log_id,omitempty"`
}

type Placement struct {
	InstanceID  string          `json:"instance_id"`
	ComponentID ComponentID     `json:"component_id"`
	Title       string          `json:"title"`
	Row         int             `json:"row"`
	Column      int             `json:"column"`
	ColumnSpan  int             `json:"column_span"`
	RowSpan     int             `json:"row_span"`
	Priority    float64         `json:"priority"`
	DataSource  DataSource      `json:"data_source"`
	ReasonCodes []string        `json:"reason_codes"`
	Config      ComponentConfig `json:"config"`
	Actions     []Action        `json:"actions"`
}

type Filters struct {
	Search *string `json:"q"`
	Trace  *string `json:"trace_id"`
}

func (f Filters) Valid() bool {
	return (f.Search == nil || validText(*f.Search, 200)) && (f.Trace == nil || validText(*f.Trace, 512))
}

type Mode string

const (
	Adaptive Mode = "adaptive"
	Static   Mode = "static"
)

func (m Mode) Valid() bool { return m == Adaptive || m == Static }

type Layout struct {
	SchemaVersion int               `json:"schema_version"`
	ID            uuid.UUID         `json:"layout_id"`
	GeneratedAt   time.Time         `json:"generated_at"`
	Intent        IntentResult      `json:"intent"`
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Mode          Mode              `json:"mode"`
	Density       string            `json:"density"`
	Accessibility Accessibility     `json:"accessibility"`
	Columns       int               `json:"columns"`
	Components    []Placement       `json:"components"`
	Navigation    []NavigationStage `json:"navigation"`
	Controls      []Control         `json:"controls"`
	Fallback      bool              `json:"fallback"`
	Warnings      []string          `json:"warnings"`
}

type Composer struct {
	registry      *Registry
	tabletColumns int
}

func NewComposer(registry *Registry, tabletColumns int) *Composer {
	return &Composer{registry, tabletColumns}
}

var staticOrder = []ComponentID{"total_logs", "error_rate", "anomaly_count", "service_count", "log_volume_timeline", "severity_distribution", "service_health", "log_table"}

const maxComponents = 10

func (c *Composer) columns(device string) int {
	switch device {
	case "mobile":
		return 1
	case "tablet":
		return c.tabletColumns
	default:
		return 12
	}
}

func displayIntent(intent Intent) (string, string) {
	switch intent {
	case Incident:
		return "Incident investigation", "Review matching failures and related evidence."
	case Anomaly:
		return "Anomaly analysis", "Review anomaly trends and detected events."
	case Performance:
		return "Operational telemetry", "Review log volume and error trends."
	case Comparison:
		return "Service comparison", "Compare recent log volume and errors by service."
	case Exploration:
		return "Log explorer", "Filter and inspect stored events."
	case Reporting:
		return "Operational report", "Review telemetry for the selected period."
	default:
		return "System monitoring", "Review log volume, errors and service activity."
	}
}

func selection(ranked []Ranked, limit int) []Ranked {
	items := make(map[ComponentID]Ranked, len(ranked))
	for _, r := range ranked {
		items[r.Component.ID] = r
	}
	included := make(map[ComponentID]bool)
	result := make([]Ranked, 0, limit)
	for _, r := range ranked {
		id := r.Component.ID
		if included[id] {
			continue
		}
		required := make([]Ranked, 0, len(r.Component.Dependencies))
		for _, dep := range r.Component.Dependencies {
			if !included[dep] {
				required = append(required, items[dep])
			}
		}
		if len(result)+len(required)+1 > limit {
			continue
		}
		for _, d := range required {
			result = append(result, d)
			included[d.Component.ID] = true
		}
		result = append(result, r)
		included[id] = true
	}
	return result
}

func componentConfig(component Component, intent IntentResult, context Context, filters Filters) ComponentConfig {
	config := ComponentConfig{From: intent.From, To: intent.To, Service: intent.Service}
	switch component.Source {
	case sourceLogs, sourceAnomalies, sourceExport:
		config.Level, config.Search, config.Trace = intent.Levels, filters.Search, filters.Trace
		if intent.AnomalyOnly || component.Source == sourceAnomalies {
			yes := true
			config.Anomaly = &yes
		}
	case sourceDetail, sourceInvestigation:
		config.LogID = context.SelectedLogID
	}
	return config
}

func pack(items []Ranked, grid int, intent IntentResult, context Context, filters Filters) []Placement {
	out := make([]Placement, 0, len(items))
	row, column := 0, 0
	for _, r := range items {
		comp := r.Component
		width := min(comp.PreferredWidth, grid)
		if comp.Category == metric && grid != 1 {
			width = max(comp.MinWidth, grid/4)
		}
		if column+width > grid {
			row, column = row+1, 0
		}
		out = append(out, Placement{
			InstanceID: string(comp.ID) + "_1", ComponentID: comp.ID, Title: comp.Title, Row: row, Column: column, ColumnSpan: width, RowSpan: 1,
			Priority: r.Score, DataSource: comp.Source, ReasonCodes: r.Reasons, Config: componentConfig(comp, intent, context, filters), Actions: comp.Actions,
		})
		column += width
	}
	return out
}

func (c *Composer) Compose(p rbac.Principal, intent IntentResult, context Context, filters Filters, mode Mode,
	signals Signals, prefs Preferences, feedback map[ComponentID]Feedback, now time.Time) (Layout, error) {
	if !context.Valid() || !mode.Valid() || !filters.Valid() || !intent.Intent.Allowed(p) || intent.OrganizationID != p.OrganizationID {
		return Layout{}, errors.New("invalid layout inputs")
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return Layout{}, err
	}
	if !prefs.AdaptiveEnabled {
		mode = Static
	}
	access := Accessibility{context.Accessibility.ReducedMotion || prefs.ReducedMotion, context.Accessibility.HighContrast || prefs.HighContrast}
	layout := Layout{SchemaVersion: 1, ID: id, GeneratedAt: now.UTC(), Intent: intent, Columns: c.columns(context.Device), Mode: mode,
		Density: context.Density, Accessibility: access, Warnings: []string{}}
	limit := 8
	if context.Density == "detailed" {
		limit = maxComponents
	}
	if layout.Columns == 1 {
		limit = min(limit, 6)
	}
	var ranked []Ranked
	if mode == Adaptive && !signals.Unavailable {
		ranked = c.registry.Rank(p, intent.Intent, context, layout.Columns, signals, prefs, feedback)
	}
	if mode == Adaptive && len(ranked) > 0 {
		layout.Title, layout.Description = displayIntent(intent.Intent)
		layout.Components = pack(selection(ranked, limit), layout.Columns, intent, context, filters)
		layout.Navigation = c.navigation(layout)
		layout.Controls = c.controls(layout, p, filters)
		if c.Validate(layout, p, context, signals.Selected, filters) == nil {
			return layout, nil
		}
		layout.Warnings = append(layout.Warnings, "ADAPTIVE_LAYOUT_INVALID")
	} else if mode == Adaptive {
		warning := "NO_ELIGIBLE_ADAPTIVE_COMPONENTS"
		if signals.Unavailable {
			warning = "TELEMETRY_UNAVAILABLE"
		}
		layout.Warnings = append(layout.Warnings, warning)
	}
	layout.Fallback = mode == Adaptive
	layout.Title, layout.Description = displayIntent(Monitoring)
	ranked = make([]Ranked, 0, len(staticOrder))
	for _, id := range staticOrder {
		comp := c.registry.index[id]
		if comp.Eligible(p, context, layout.Columns, signals.Selected) &&
			(mode == Static || !slices.Contains(prefs.Hidden, id)) {
			ranked = append(ranked, Ranked{comp, 1, []string{"MONITORING_BASELINE"}})
		}
	}
	layout.Components = pack(selection(ranked, limit), layout.Columns, intent, context, filters)
	layout.Navigation = c.navigation(layout)
	layout.Controls = c.controls(layout, p, filters)
	return layout, c.Validate(layout, p, context, signals.Selected, filters)
}

func (c *Composer) Validate(layout Layout, p rbac.Principal, context Context, selected bool, filters Filters) error {
	if layout.SchemaVersion != 1 || layout.ID == uuid.Nil || layout.Columns != c.columns(context.Device) ||
		len(layout.Components) > maxComponents || !validDensity(layout.Density) || !layout.Mode.Valid() {
		return errors.New("invalid layout metadata")
	}
	var cells [maxComponents][12]bool
	IDs := make(map[string]bool, len(layout.Components))
	components := make(map[ComponentID]bool, len(layout.Components))
	for _, placement := range layout.Components {
		comp, ok := c.registry.Component(placement.ComponentID)
		if !ok || !comp.Eligible(p, context, layout.Columns, selected) || placement.InstanceID == "" || IDs[placement.InstanceID] || components[comp.ID] ||
			placement.DataSource != comp.Source || !slices.Equal(placement.Actions, comp.Actions) || placement.Priority < 0 || placement.Priority > 1 ||
			placement.Column < 0 || placement.ColumnSpan < 1 || placement.ColumnSpan > layout.Columns ||
			placement.Column > layout.Columns-placement.ColumnSpan || placement.Row < 0 || placement.RowSpan < 1 ||
			placement.RowSpan > maxComponents || placement.Row > maxComponents-placement.RowSpan ||
			(layout.Columns != 1 && placement.ColumnSpan < comp.MinWidth) ||
			(len(comp.RequiredContext) > 0 && placement.Config.LogID == nil) {
			return fmt.Errorf("invalid placement for %q", placement.ComponentID)
		}
		expected := componentConfig(comp, layout.Intent, context, filters)
		config := placement.Config
		if !config.From.Equal(expected.From) || !config.To.Equal(expected.To) ||
			!equalOptional(config.Service, expected.Service) || !slices.Equal(config.Level, expected.Level) ||
			!equalOptional(config.Anomaly, expected.Anomaly) || !equalOptional(config.Search, expected.Search) ||
			!equalOptional(config.Trace, expected.Trace) || !equalOptional(config.LogID, expected.LogID) {
			return fmt.Errorf("invalid configuration for %q", placement.ComponentID)
		}
		for _, id := range comp.Dependencies {
			if !components[id] {
				return fmt.Errorf("missing dependency for %q", comp.ID)
			}
		}
		for row := placement.Row; row < placement.Row+placement.RowSpan; row++ {
			for column := placement.Column; column < placement.Column+placement.ColumnSpan; column++ {
				if cells[row][column] {
					return errors.New("overlapping component placements")
				}
				cells[row][column] = true
			}
		}
		IDs[placement.InstanceID], components[comp.ID] = true, true
	}
	return c.validateNavigation(layout, p, filters)
}
