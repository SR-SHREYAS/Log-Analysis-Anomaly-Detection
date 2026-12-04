package dto

import (
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

type APIError struct {
	Error ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type PublicUser struct {
	UserID      uuid.UUID  `json:"user_id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
}

func NewPublicUser(u model.User) PublicUser {
	public := PublicUser{
		UserID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Status: u.Status,
		CreatedAt: u.CreatedAt.UTC(), UpdatedAt: u.UpdatedAt.UTC(),
	}
	if u.LastLoginAt.Valid {
		lastLogin := u.LastLoginAt.Time.UTC()
		public.LastLoginAt = &lastLogin
	}
	return public
}

type PublicSession struct {
	SessionID  uuid.UUID `json:"session_id"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Current    bool      `json:"current"`
}

type SessionList struct {
	Sessions []PublicSession `json:"sessions"`
}

func NewSessionList(sessions []model.Session, current uuid.UUID) SessionList {
	body := SessionList{Sessions: make([]PublicSession, 0, len(sessions))}
	for _, s := range sessions {
		body.Sessions = append(body.Sessions, PublicSession{
			SessionID: s.ID, CreatedAt: s.CreatedAt.UTC(), ExpiresAt: s.ExpiresAt.UTC(),
			LastSeenAt: s.LastSeenAt.UTC(), Current: s.ID == current,
		})
	}
	return body
}
