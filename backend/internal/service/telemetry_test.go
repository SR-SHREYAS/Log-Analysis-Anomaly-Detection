package service

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/google/uuid"
)

func TestLogCursorBindsScopeAndFilters(t *testing.T) {
	s := NewTelemetry(nil, 0, "cursor key for test")
	org := uuid.New()
	filter := model.LogFilter{Query: "error", Service: "payments", Levels: []string{"ERROR"}}
	payload, err := json.Marshal(model.LogPosition{ID: "F0E1D2C3B4A5968778695A4B3C2D1E0F"})
	if err != nil {
		t.Fatal(err)
	}
	cursor := base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(s.signCursor(org, filter, payload))
	if pos, err := s.decodeCursor(org, filter, cursor); err != nil || pos.Timestamp != nil {
		t.Fatalf("invalid null timestamp cursor: %v", err)
	}
	filter.Service = "billing"
	if _, err := s.decodeCursor(org, filter, cursor); err == nil {
		t.Fatal("cursor accepted for different filter")
	}
	filter.Service = "payments"
	if _, err := s.decodeCursor(uuid.New(), filter, cursor); err == nil {
		t.Fatal("cursor accepted for different organization")
	}
	if _, err := s.decodeCursor(org, filter, cursor+"a"); err == nil {
		t.Fatal("tampered cursor accepted")
	}
}
