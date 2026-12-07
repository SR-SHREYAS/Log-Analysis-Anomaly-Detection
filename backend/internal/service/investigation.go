package service

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/google/uuid"
)

type EvidenceReference struct {
	LogID        string `json:"log_id"`
	Relationship string `json:"relationship"`
}

type Explanation struct {
	LogID string `json:"log_id"`
	Text  string `json:"text"`
	State string `json:"state"`
}

type Hypothesis struct {
	Text           string   `json:"text"`
	EvidenceLogIDs []string `json:"evidence_log_ids"`
}

type Investigation struct {
	Selected     dto.DashboardLog    `json:"selected_log"`
	Trace        []dto.DashboardLog  `json:"trace_logs"`
	Nearby       []dto.DashboardLog  `json:"nearby_logs"`
	Anomalies    []dto.DashboardLog  `json:"anomalies"`
	Evidence     []EvidenceReference `json:"evidence"`
	Explanations []Explanation       `json:"explanations"`
	Hypotheses   []Hypothesis        `json:"hypotheses"`
}

func (s *Telemetry) Investigate(ctx context.Context, org, id uuid.UUID) (Investigation, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	selected, err := s.Log(ctx, org, id)
	if err != nil {
		return Investigation{}, err
	}
	out := Investigation{
		Selected: selected, Trace: []dto.DashboardLog{}, Nearby: []dto.DashboardLog{}, Anomalies: []dto.DashboardLog{},
		Evidence:     []EvidenceReference{{LogID: selected.ID, Relationship: "selected"}},
		Explanations: []Explanation{}, Hypotheses: []Hypothesis{},
	}
	if selected.TraceID != "" {
		rows, err := s.repo.Logs(ctx, org, model.LogFilter{Trace: selected.TraceID}, nil, uuid.Nil, 26, true)
		if err != nil {
			return Investigation{}, err
		}
		for _, log := range publicLogs(rows) {
			if log.ID != selected.ID && len(out.Trace) < 25 {
				out.Trace = append(out.Trace, log)
				out.Evidence = append(out.Evidence, EvidenceReference{log.ID, "same_trace"})
			}
		}
	}
	if selected.TimestampLog != nil && math.Abs(*selected.TimestampLog) < 253402214400 && selected.Service != "unknown" {
		at := time.Unix(int64(*selected.TimestampLog), 0).UTC()
		from, to := at.Add(-15*time.Minute), at.Add(15*time.Minute)
		filter := model.LogFilter{Service: selected.Service, From: &from, To: &to}
		rows, err := s.repo.Logs(ctx, org, filter, nil, uuid.Nil, 26, true)
		if err != nil {
			return Investigation{}, err
		}
		for _, log := range publicLogs(rows) {
			if log.ID != selected.ID && len(out.Nearby) < 25 {
				out.Nearby = append(out.Nearby, log)
				out.Evidence = append(out.Evidence, EvidenceReference{log.ID, "nearby_same_service"})
			}
		}
	}
	seen := make(map[string]bool)
	for _, list := range [][]dto.DashboardLog{{selected}, out.Trace, out.Nearby} {
		for _, log := range list {
			if !log.IsAnomaly || seen[log.ID] {
				continue
			}
			seen[log.ID] = true
			out.Anomalies = append(out.Anomalies, log)
			text := log.AIExplanation
			state := "available"
			if strings.Contains(text, "AI Analysis Unavailable") || text == "Normal" || text == "" {
				state = "unavailable"
			}
			out.Explanations = append(out.Explanations, Explanation{log.ID, text, state})
			if _, possible, found := strings.Cut(text, "Possible explanation: "); found && possible != "" {
				out.Hypotheses = append(out.Hypotheses, Hypothesis{possible, []string{log.ID}})
			}
		}
	}
	return out, nil
}

type Report struct {
	Summary  dto.Summary             `json:"summary"`
	Services []dto.ServiceStatistics `json:"services"`
	Severity []dto.SeverityCount     `json:"severity"`
}

func (s *Telemetry) Report(ctx context.Context, org uuid.UUID, f model.LogFilter) (Report, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	summary, err := s.repo.Summary(ctx, org, f)
	if err != nil {
		return Report{}, err
	}
	services, err := s.repo.Services(ctx, org, f, 50)
	if err != nil {
		return Report{}, err
	}
	severity, err := s.repo.Severity(ctx, org, f)
	return Report{summary, services, severity.Levels}, err
}

func (s *Telemetry) Export(ctx context.Context, org uuid.UUID, f model.LogFilter, limit int) ([]dto.DashboardLog, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	rows, err := s.repo.Logs(ctx, org, f, nil, uuid.Nil, limit+1, true)
	if err != nil {
		return nil, false, err
	}
	return publicLogs(rows[:min(limit, len(rows))]), len(rows) > limit, nil
}
