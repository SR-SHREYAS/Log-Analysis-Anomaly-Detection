package model

import (
	"github.com/google/uuid"
	"time"
)

const (
	APIKeyActive        = "ACTIVE"
	APIKeyRevoked       = "REVOKED"
	APIKeyCreated       = "api_key.created"
	APIKeyRevokedAction = "api_key.revoked"
	APIKeyRotated       = "api_key.rotated"
)

type APIKey struct {
	ID             uuid.UUID  `json:"api_key_id"`
	OrganizationID uuid.UUID  `json:"organization_id"`
	Name           string     `json:"name"`
	Prefix         string     `json:"key_prefix"`
	Status         string     `json:"status"`
	CreatedBy      uuid.UUID  `json:"created_by"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	ExpiresAt      *time.Time `json:"expires_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	RevokedAt      *time.Time `json:"revoked_at"`
}

type IngestionIdentity struct {
	OrganizationID uuid.UUID
	APIKeyID       uuid.UUID
}
