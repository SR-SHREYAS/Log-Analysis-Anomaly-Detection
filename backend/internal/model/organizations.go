package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

const (
	OrganizationActive    = "ACTIVE"
	OrganizationSuspended = "SUSPENDED"
	OrganizationDeleted   = "DELETED"
	MembershipActive      = "ACTIVE"
	MembershipRemoved     = "REMOVED"
)

type Organization struct {
	ID        uuid.UUID
	Name      string
	Slug      string
	Status    string
	CreatedBy uuid.UUID
	CreatedAt time.Time
	UpdatedAt time.Time
	Role      rbac.Role
}

type Membership struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	UserID         uuid.UUID
	Email          string
	DisplayName    string
	Role           rbac.Role
	Status         string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type AuditEvent struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	ActorUserID    uuid.UUID
	Action         string
	ResourceType   string
	ResourceID     string
	Outcome        string
	Metadata       json.RawMessage
	CreatedAt      time.Time
}

type OwnershipTransfer struct {
	OrganizationID            uuid.UUID
	PreviousOwnerMembershipID uuid.UUID
	NewOwnerMembershipID      uuid.UUID
}

const (
	OrganizationCreated       = "organization.created"
	OrganizationUpdated       = "organization.updated"
	OrganizationDeletedAction = "organization.deleted"
	MembershipAdded           = "membership.added"
	MembershipReactivated     = "membership.reactivated"
	MembershipRoleChanged     = "membership.role_changed"
	MembershipRemovedAction   = "membership.removed"
	MembershipLeft            = "membership.left"
	OwnershipTransferred      = "ownership.transferred"
)
