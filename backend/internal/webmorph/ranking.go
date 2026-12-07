package webmorph

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

type Preferences struct {
	AdaptiveEnabled bool          `json:"adaptive_enabled"`
	Density         string        `json:"density"`
	ReducedMotion   bool          `json:"reduced_motion"`
	HighContrast    bool          `json:"high_contrast"`
	Pinned          []ComponentID `json:"pinned_components"`
	Hidden          []ComponentID `json:"hidden_components"`
	Revision        int64         `json:"revision"`
	UpdatedAt       *time.Time    `json:"updated_at"`
}

func DefaultPreferences() Preferences {
	return Preferences{AdaptiveEnabled: true, Density: "comfortable", Pinned: []ComponentID{}, Hidden: []ComponentID{}}
}

type Feedback struct{ Helpful, Unhelpful, Interactions int }

type Signals struct {
	Total       int64
	Errors      int64
	Anomalies   int64
	Services    int64
	Selected    bool
	Unavailable bool
}

type Ranked struct {
	Component Component
	Score     float64
	Reasons   []string
}

const (
	intentWeight     = .55
	dataWeight       = .15
	urgencyWeight    = .15
	preferenceWeight = .10
	feedbackWeight   = .05
)

func (c Component) Eligible(p rbac.Principal, context Context, columns int, selected bool) bool {
	return p.Allows(c.Permissions...) && slices.Contains(c.Devices, context.Device) &&
		(columns == 1 || columns >= c.MinWidth) && (len(c.RequiredContext) == 0 || selected)
}

func dataAvailability(c Component, signals Signals) float64 {
	present := signals.Total > 0
	switch c.Category {
	case services:
		present = signals.Services > 0
	case detail, evidence:
		present = signals.Selected
	}
	switch c.ID {
	case "anomaly_count", "anomaly_table", "anomaly_timeline":
		present = signals.Anomalies > 0
	}
	if present {
		return 1
	}
	if c.EmptyUseful {
		return .25
	}
	return 0
}

func (r *Registry) Rank(p rbac.Principal, intent Intent, context Context, columns int, signals Signals, prefs Preferences,
	feedback map[ComponentID]Feedback) []Ranked {
	ranked := make([]Ranked, 0)
	for _, c := range r.components {
		relevance, related := c.Relevance[intent]
		if !related || !c.Eligible(p, context, columns, signals.Selected) || slices.Contains(prefs.Hidden, c.ID) {
			continue
		}
		reasons := []string{"INTENT_RELEVANT"}
		data := dataAvailability(c, signals)
		if data == 1 {
			reasons = append(reasons, "DATA_AVAILABLE")
		}
		urgency := 0.0
		if signals.Total > 0 {
			urgency = math.Min(1, 4*float64(max(signals.Errors, signals.Anomalies))/float64(signals.Total))
		}
		switch c.ID {
		case "error_rate", "error_timeline", "anomaly_count", "anomaly_table", "anomaly_timeline", "correlated_events", "root_cause_hypotheses", "investigation_timeline":
		default:
			urgency *= .25
		}
		if urgency >= .5 {
			reasons = append(reasons, "HIGH_URGENCY")
		}
		preference := .45
		if context.Density == "compact" && c.PreferredWidth <= 6 || context.Density == "detailed" && c.PreferredWidth >= 8 {
			preference = .65
		}
		learning := feedback[c.ID]
		balance := float64(max(-20, min(20, learning.Helpful-learning.Unhelpful))) / 20
		engagement := float64(min(20, max(0, learning.Interactions))) / 20
		interaction := .5 + .4*balance + .1*engagement
		if balance > 0 {
			reasons = append(reasons, "POSITIVE_FEEDBACK")
		}
		if balance < 0 {
			reasons = append(reasons, "NEGATIVE_FEEDBACK")
		}
		score := intentWeight*float64(relevance)/100 + dataWeight*data + urgencyWeight*urgency + preferenceWeight*preference + feedbackWeight*interaction
		if slices.Contains(prefs.Pinned, c.ID) {
			score = .80*score + .20
			reasons = append(reasons, "PINNED")
		}
		if len(c.Dependencies) > 0 {
			reasons = append(reasons, "CONTEXT_DEPENDENCY")
		}
		ranked = append(ranked, Ranked{c, min(1, score), reasons})
	}
	slices.SortFunc(ranked, func(a, b Ranked) int {
		if order := cmp.Compare(b.Score, a.Score); order != 0 {
			return order
		}
		return cmp.Compare(a.Component.ID, b.Component.ID)
	})
	for {
		available := make(map[ComponentID]bool, len(ranked))
		for _, item := range ranked {
			available[item.Component.ID] = true
		}
		count := len(ranked)
		ranked = slices.DeleteFunc(ranked, func(item Ranked) bool {
			return slices.ContainsFunc(item.Component.Dependencies, func(id ComponentID) bool { return !available[id] })
		})
		if len(ranked) == count {
			return ranked
		}
	}
}
