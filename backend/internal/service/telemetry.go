package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/google/uuid"
)

var ErrLogNotFound = errors.New("log not found")
var cursorTimestamp = regexp.MustCompile(`^-?[0-9]{1,19}$`)
var cursorID = regexp.MustCompile(`^[0-9A-F]{32}$`)

type Telemetry struct {
	repo      *repository.Telemetry
	timeout   time.Duration
	cursorKey [32]byte
}

func NewTelemetry(repo *repository.Telemetry, timeout time.Duration, cursorSecret string) *Telemetry {
	s := &Telemetry{repo: repo, timeout: timeout}
	if cursorSecret == "" {
		rand.Read(s.cursorKey[:])
	} else {
		s.cursorKey = sha256.Sum256([]byte(cursorSecret))
	}
	return s
}

type LogPage struct {
	Items      []dto.DashboardLog `json:"items"`
	NextCursor *string            `json:"next_cursor"`
	HasMore    bool               `json:"has_more"`
}

func (s *Telemetry) signCursor(org uuid.UUID, filter model.LogFilter, payload []byte) []byte {
	mac := hmac.New(sha256.New, s.cursorKey[:])
	mac.Write(org[:])
	scope, _ := json.Marshal(filter)
	digest := sha256.Sum256(scope)
	mac.Write(digest[:])
	mac.Write(payload)
	return mac.Sum(nil)
}

func (s *Telemetry) decodeCursor(org uuid.UUID, filter model.LogFilter, cursor string) (*model.LogPosition, error) {
	if cursor == "" {
		return nil, nil
	}
	payloadText, signatureText, found := strings.Cut(cursor, ".")
	if !found || len(cursor) > 512 {
		return nil, auth.ErrValidation
	}
	payload, payloadErr := base64.RawURLEncoding.Strict().DecodeString(payloadText)
	signature, signatureErr := base64.RawURLEncoding.Strict().DecodeString(signatureText)
	var pos model.LogPosition
	if payloadErr != nil || signatureErr != nil || !hmac.Equal(signature, s.signCursor(org, filter, payload)) ||
		json.Unmarshal(payload, &pos) != nil || !cursorID.MatchString(pos.ID) ||
		(pos.Timestamp != nil && !cursorTimestamp.MatchString(*pos.Timestamp)) {
		return nil, auth.ErrValidation
	}
	return &pos, nil
}

func (s *Telemetry) Query(ctx context.Context, org uuid.UUID, filter model.LogFilter, limit int, cursor string) (LogPage, error) {
	pos, err := s.decodeCursor(org, filter, cursor)
	if err != nil {
		return LogPage{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	rows, err := s.repo.Logs(ctx, org, filter, pos, uuid.Nil, limit+1, true)
	if err != nil {
		return LogPage{}, err
	}
	page := LogPage{HasMore: len(rows) > limit}
	if page.HasMore {
		rows = rows[:limit]
		payload, _ := json.Marshal(rows[limit-1].Position)
		cursor := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(s.signCursor(org, filter, payload))
		page.NextCursor = &cursor
	}
	page.Items = publicLogs(rows)
	return page, nil
}

func (s *Telemetry) Log(ctx context.Context, org, id uuid.UUID) (dto.DashboardLog, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	rows, err := s.repo.Logs(ctx, org, model.LogFilter{}, nil, id, 1, false)
	if err != nil {
		return dto.DashboardLog{}, err
	}
	if len(rows) == 0 {
		return dto.DashboardLog{}, ErrLogNotFound
	}
	return dashboardDTO(rows[0]), nil
}

func publicLogs(rows []model.DashboardLog) []dto.DashboardLog {
	out := make([]dto.DashboardLog, 0, len(rows))
	for _, row := range rows {
		out = append(out, dashboardDTO(row))
	}
	return out
}

func (s *Telemetry) Services(ctx context.Context, org uuid.UUID, filter model.LogFilter, limit int) (dto.ServiceStatisticsList, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	services, err := s.repo.Services(ctx, org, filter, limit)
	return dto.ServiceStatisticsList{Services: services}, err
}
