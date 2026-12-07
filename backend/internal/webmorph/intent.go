package webmorph

import (
	"context"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/google/uuid"
)

type Intent string

const (
	Monitoring  Intent = "SYSTEM_MONITORING"
	Incident    Intent = "INCIDENT_INVESTIGATION"
	Anomaly     Intent = "ANOMALY_ANALYSIS"
	Performance Intent = "PERFORMANCE_ANALYSIS"
	Comparison  Intent = "SERVICE_COMPARISON"
	Exploration Intent = "LOG_EXPLORATION"
	Reporting   Intent = "REPORT_GENERATION"
)

var intents = []Intent{Monitoring, Incident, Anomaly, Performance, Comparison, Exploration, Reporting}

func (i Intent) Valid() bool { return slices.Contains(intents, i) }

func (i Intent) Allowed(p rbac.Principal) bool {
	switch i {
	case Incident:
		return p.Allows(rbac.IncidentsInvestigate)
	case Anomaly:
		return p.Allows(rbac.AnomaliesRead)
	case Reporting:
		return p.Allows(rbac.ReportsGenerate)
	case Monitoring, Performance, Comparison, Exploration:
		return p.Allows(rbac.LogsRead)
	default:
		return false
	}
}

type Accessibility struct {
	ReducedMotion bool `json:"reduced_motion"`
	HighContrast  bool `json:"high_contrast"`
}

type Context struct {
	Width         int           `json:"viewport_width"`
	Height        int           `json:"viewport_height"`
	Device        string        `json:"device"`
	View          string        `json:"current_view"`
	ActiveService *string       `json:"active_service"`
	SelectedLogID *string       `json:"selected_log_id"`
	Density       string        `json:"density"`
	Accessibility Accessibility `json:"accessibility"`
}

func validText(value string, limit int) bool {
	return strings.TrimSpace(value) != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit && !strings.ContainsFunc(value, unicode.IsControl)
}

func validDensity(value string) bool {
	return slices.Contains([]string{"compact", "comfortable", "detailed"}, value)
}

func (c Context) Valid() bool {
	if c.Width < 240 || c.Width > 10000 || c.Height < 200 || c.Height > 10000 ||
		!slices.Contains([]string{"desktop", "tablet", "mobile"}, c.Device) || !validDensity(c.Density) ||
		!slices.Contains([]string{"overview", "services", "logs", "anomalies", "investigation", "reports", "compose"}, c.View) {
		return false
	}
	if c.ActiveService != nil && !validText(*c.ActiveService, 255) {
		return false
	}
	if c.SelectedLogID != nil {
		id, err := uuid.Parse(*c.SelectedLogID)
		if err != nil || id == uuid.Nil || (len(*c.SelectedLogID) != 32 && len(*c.SelectedLogID) != 36) {
			return false
		}
	}
	return true
}

type IntentResult struct {
	OrganizationID        uuid.UUID `json:"organization_id"`
	Intent                Intent    `json:"intent"`
	Objective             string    `json:"objective"`
	Service               *string   `json:"service"`
	From                  time.Time `json:"from"`
	To                    time.Time `json:"to"`
	Levels                []string  `json:"levels"`
	AnomalyOnly           bool      `json:"anomaly_only"`
	Confidence            float64   `json:"confidence"`
	Source                string    `json:"source"`
	RequiresClarification bool      `json:"requires_clarification"`
	Clarification         *string   `json:"clarification"`
}

type Interpreter struct {
	provider *Ollama
}

func NewInterpreter(provider *Ollama) *Interpreter { return &Interpreter{provider} }

var relativeTime = regexp.MustCompile(`\b(?:last|past)\s+([0-9]{1,4}|one|two|three|four|five|six|twelve|twenty-four|a|an)\s+(minutes?|hours?|days?)\b`)
var wordsToNumbers = map[string]int{"one": 1, "a": 1, "an": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "twelve": 12, "twenty-four": 24}
var wordTokens = regexp.MustCompile(`[\pL\pN]+(?:[-_.][\pL\pN]+)*`)

func clarify(result *IntentResult, text string) {
	result.RequiresClarification = true
	result.Clarification = &text
}

func objectiveScope(result *IntentResult, objective string, now time.Time) {
	result.To = now.UTC()
	result.From = result.To.Add(-24 * time.Hour)
	midnight := result.To.Truncate(24 * time.Hour)
	switch {
	case relativeTime.MatchString(objective):
		match := relativeTime.FindStringSubmatch(objective)
		n, err := strconv.Atoi(match[1])
		if err != nil {
			n = wordsToNumbers[match[1]]
		}
		unit := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[match[2][0]]
		window := time.Duration(n) * unit
		if window > 0 && window <= 31*24*time.Hour {
			result.From = result.To.Add(-window)
		} else {
			clarify(result, "Choose a time range of up to 31 days.")
		}
	case strings.Contains(objective, "yesterday"):
		result.From, result.To = midnight.Add(-24*time.Hour), midnight
	case strings.Contains(objective, "today") && result.To.After(midnight):
		result.From = midnight
	}
}

func recognizedService(objective string, services []string) (*string, bool) {
	tokens := wordTokens.FindAllString(objective, -1)
	bestScore := 0
	var selected *string
	ambiguous := false
	for _, service := range services {
		normalized := strings.ToLower(service)
		score := 0
		for _, token := range tokens {
			switch {
			case token == normalized:
				score = max(score, 1000)
			case len(token) >= 3 && strings.HasPrefix(normalized, token+"-"):
				score = max(score, len(token))
			}
		}
		if score > bestScore {
			bestScore, selected = score, &service
			ambiguous = false
		} else if score != 0 && score == bestScore {
			selected = nil
			ambiguous = true
		}
	}
	return selected, ambiguous
}

func interpretRules(objective string, c Context, services []string, now time.Time) IntentResult {
	lower := strings.ToLower(objective)
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(lower, word) })
	}
	result := IntentResult{Objective: objective, Intent: Monitoring, Confidence: .65, Source: "rules", Levels: []string{}}
	objectiveScope(&result, lower, now)
	switch {
	case has("report", "export", "weekly summary"):
		result.Intent = Reporting
	case has("compare", "comparison", "versus", " vs "):
		result.Intent = Comparison
	case has("investigat", "root cause", "incident", "outage", "failures", "why"):
		result.Intent = Incident
	case has("anomal", "unusual", "outlier"):
		result.Intent = Anomaly
	case has("performance", "latency", "throughput", "resource utilization"):
		result.Intent = Performance
	case has("search", "show logs", "find logs", "trace", " log ", "errors"):
		result.Intent = Exploration
	case has("monitor", "overview", "status", "health"):
		result.Intent = Monitoring
	default:
		clarify(&result, "Specify a service or choose monitoring, investigation, anomalies, logs, comparison or reporting.")
	}
	if !result.RequiresClarification {
		result.Confidence = .85
	}
	if has("critical", "fatal") {
		result.Levels = []string{"CRITICAL", "FATAL"}
	} else if has("error", "failure", "failed") {
		result.Levels = []string{"CRITICAL", "ERROR", "FATAL"}
	}
	result.AnomalyOnly = result.Intent == Anomaly
	service, ambiguous := recognizedService(lower, services)
	result.Service = service
	if ambiguous && result.Intent != Comparison {
		clarify(&result, "Choose one service to narrow this workflow.")
	}
	if !ambiguous && result.Service == nil && c.ActiveService != nil && slices.Contains(services, *c.ActiveService) {
		result.Service = c.ActiveService
	}
	return result
}

func applyIntentPolicy(result *IntentResult, p rbac.Principal) error {
	if !p.Allows(rbac.WebmorphUse) {
		return rbac.ErrForbidden
	}
	if !result.Intent.Allowed(p) {
		if !Monitoring.Allowed(p) {
			return rbac.ErrForbidden
		}
		result.Intent = Monitoring
		result.Source = "rules"
		result.Confidence = .65
		clarify(result, "The requested workflow is unavailable with your current permissions.")
	} else if result.Intent == Performance {
		clarify(result, "Available telemetry covers log volume and errors. Latency and resource metrics are unavailable.")
	}
	if !p.Allows(rbac.AnomaliesRead) {
		result.AnomalyOnly = false
	}
	return nil
}

func (i *Interpreter) Interpret(ctx context.Context, p rbac.Principal, objective string, c Context, services []string, now time.Time) (IntentResult, error) {
	if !validText(objective, 500) || !c.Valid() {
		return IntentResult{}, auth.ErrValidation
	}
	if c.ActiveService != nil && !slices.Contains(services, *c.ActiveService) {
		return IntentResult{}, auth.ErrValidation
	}
	result := interpretRules(strings.TrimSpace(objective), c, services, now)
	result.OrganizationID = p.OrganizationID
	if i.provider != nil {
		if suggestion, err := i.provider.Interpret(ctx, result.Objective); err == nil {
			if suggestion.Service == nil || slices.Contains(services, *suggestion.Service) {
				if result.RequiresClarification && result.Clarification != nil &&
					strings.HasPrefix(*result.Clarification, "Specify") && suggestion.Intent != Monitoring {
					result.Clarification, result.RequiresClarification = nil, false
				}
				result.Intent, result.Confidence, result.Source = suggestion.Intent, suggestion.Confidence, "llm"
				result.AnomalyOnly = result.Intent == Anomaly
				if suggestion.Service != nil {
					result.Service = suggestion.Service
				}
			}
		}
	}
	if err := applyIntentPolicy(&result, p); err != nil {
		return IntentResult{}, err
	}
	return result, nil
}

func ValidateIntent(result IntentResult, p rbac.Principal, services []string) (IntentResult, error) {
	_, fromOffset := result.From.Zone()
	_, toOffset := result.To.Zone()
	if result.OrganizationID != p.OrganizationID || !result.Intent.Valid() || !validText(result.Objective, 500) ||
		fromOffset != 0 || toOffset != 0 || result.From.Year() < 1 || result.To.Year() > 9999 ||
		!result.From.Before(result.To) || result.To.Sub(result.From) > 31*24*time.Hour ||
		math.IsNaN(result.Confidence) || result.Confidence < 0 || result.Confidence > 1 ||
		!slices.Contains([]string{"rules", "llm"}, result.Source) || len(result.Levels) > 8 || result.Levels == nil ||
		result.RequiresClarification != (result.Clarification != nil) ||
		(result.Clarification != nil && !validText(*result.Clarification, 300)) ||
		(result.Service != nil && !slices.Contains(services, *result.Service)) {
		return IntentResult{}, auth.ErrValidation
	}
	for _, level := range result.Levels {
		if !validText(level, 64) || level != strings.ToUpper(level) {
			return IntentResult{}, auth.ErrValidation
		}
	}
	result.From, result.To = result.From.UTC(), result.To.UTC()
	result.Levels = slices.Clone(result.Levels)
	slices.Sort(result.Levels)
	result.Levels = slices.Compact(result.Levels)
	if err := applyIntentPolicy(&result, p); err != nil {
		return IntentResult{}, err
	}
	return result, nil
}
