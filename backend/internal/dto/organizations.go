package dto

import (
	"encoding/json"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

type Organization struct {
	ID        string    `json:"organization_id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Status    string    `json:"status"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Role      rbac.Role `json:"role"`
}

func NewOrganization(o model.Organization) Organization {
	return Organization{
		ID: o.ID.String(), Name: o.Name, Slug: o.Slug, Status: o.Status, CreatedBy: o.CreatedBy.String(),
		CreatedAt: o.CreatedAt.UTC(), UpdatedAt: o.UpdatedAt.UTC(), Role: o.Role,
	}
}

type Membership struct {
	ID             string    `json:"membership_id"`
	OrganizationID string    `json:"organization_id"`
	UserID         string    `json:"user_id"`
	Email          string    `json:"email"`
	DisplayName    string    `json:"display_name"`
	Role           rbac.Role `json:"role"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func NewMembership(m model.Membership) Membership {
	return Membership{
		ID: m.ID.String(), OrganizationID: m.OrganizationID.String(), UserID: m.UserID.String(),
		Email: m.Email, DisplayName: m.DisplayName, Role: m.Role, Status: m.Status,
		CreatedAt: m.CreatedAt.UTC(), UpdatedAt: m.UpdatedAt.UTC(),
	}
}

type Permissions struct {
	OrganizationID string            `json:"organization_id"`
	MembershipID   string            `json:"membership_id"`
	Role           rbac.Role         `json:"role"`
	Permissions    []rbac.Permission `json:"permissions"`
}

type AuditEvent struct {
	ID             string          `json:"event_id"`
	OrganizationID string          `json:"organization_id"`
	ActorUserID    string          `json:"actor_user_id"`
	Action         string          `json:"action"`
	ResourceType   string          `json:"resource_type"`
	ResourceID     string          `json:"resource_id"`
	Outcome        string          `json:"outcome"`
	Metadata       json.RawMessage `json:"metadata"`
	CreatedAt      time.Time       `json:"created_at"`
}

func NewAuditEvent(e model.AuditEvent) AuditEvent {
	return AuditEvent{
		ID: e.ID.String(), OrganizationID: e.OrganizationID.String(), ActorUserID: e.ActorUserID.String(),
		Action: e.Action, ResourceType: e.ResourceType, ResourceID: e.ResourceID, Outcome: e.Outcome,
		Metadata: e.Metadata, CreatedAt: e.CreatedAt.UTC(),
	}
}

type OwnershipTransfer struct {
	OrganizationID            string `json:"organization_id"`
	PreviousOwnerMembershipID string `json:"previous_owner_membership_id"`
	NewOwnerMembershipID      string `json:"new_owner_membership_id"`
}
