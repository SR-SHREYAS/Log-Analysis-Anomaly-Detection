package handler

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

type OrganizationService interface {
	middleware.OrganizationAuthorizer
	Create(context.Context, auth.Principal, string, string) (model.Organization, error)
	List(context.Context, auth.Principal) ([]model.Organization, error)
	Update(context.Context, rbac.Principal, service.OrganizationUpdate) (model.Organization, error)
	Delete(context.Context, rbac.Principal) error
	Members(context.Context, uuid.UUID) ([]model.Membership, error)
	AddMember(context.Context, rbac.Principal, string, rbac.Role) (model.Membership, error)
	ChangeRole(context.Context, rbac.Principal, uuid.UUID, rbac.Role) (model.Membership, error)
	RemoveMember(context.Context, rbac.Principal, uuid.UUID) error
	Leave(context.Context, rbac.Principal) error
	Transfer(context.Context, rbac.Principal, uuid.UUID) (model.OwnershipTransfer, error)
	AuditEvents(context.Context, uuid.UUID, int) ([]model.AuditEvent, error)
}

type Organizations struct {
	service OrganizationService
}

func NewOrganizations(service OrganizationService) *Organizations {
	return &Organizations{service: service}
}

func (h *Organizations) Create(c *gin.Context) {
	actor, ok := requirePrincipal(c)
	if !ok {
		return
	}
	var name, slug string
	if !decodeStringJSON(c, map[string]*string{"name": &name, "slug": &slug}, nil) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	org, err := h.service.Create(c.Request.Context(), actor, name, slug)
	organizationResponse(c, http.StatusCreated, dto.NewOrganization(org), err)
}

func (h *Organizations) List(c *gin.Context) {
	actor, ok := requirePrincipal(c)
	if !ok {
		return
	}
	orgs, err := h.service.List(c.Request.Context(), actor)
	list := make([]dto.Organization, 0, len(orgs))
	for _, org := range orgs {
		list = append(list, dto.NewOrganization(org))
	}
	organizationResponse(c, http.StatusOK, gin.H{"organizations": list}, err)
}

func (h *Organizations) Get(c *gin.Context) {
	c.JSON(http.StatusOK, dto.NewOrganization(middleware.Organization(c)))
}

func (h *Organizations) Update(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if !ok {
		return
	}
	var name, slug string
	fields := map[string]*string{"name": &name, "slug": &slug}
	if !decodeStringJSON(c, nil, fields) || len(fields) == 2 {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	var update service.OrganizationUpdate
	if _, absent := fields["name"]; !absent {
		update.Name = &name
	}
	if _, absent := fields["slug"]; !absent {
		update.Slug = &slug
	}
	org, err := h.service.Update(c.Request.Context(), actor, update)
	organizationResponse(c, http.StatusOK, dto.NewOrganization(org), err)
}

func (h *Organizations) Delete(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if ok {
		organizationResponse(c, http.StatusNoContent, nil, h.service.Delete(c.Request.Context(), actor))
	}
}

func (h *Organizations) Permissions(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if ok {
		c.JSON(http.StatusOK, dto.Permissions{
			OrganizationID: actor.OrganizationID.String(), MembershipID: actor.MembershipID.String(),
			Role: actor.Role, Permissions: actor.Permissions,
		})
	}
}

func (h *Organizations) Members(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if !ok {
		return
	}
	members, err := h.service.Members(c.Request.Context(), actor.OrganizationID)
	list := make([]dto.Membership, 0, len(members))
	for _, member := range members {
		list = append(list, dto.NewMembership(member))
	}
	organizationResponse(c, http.StatusOK, gin.H{"members": list}, err)
}

func (h *Organizations) AddMember(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if !ok {
		return
	}
	var email, role string
	if !decodeStringJSON(c, map[string]*string{"email": &email, "role": &role}, nil) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	member, err := h.service.AddMember(c.Request.Context(), actor, email, rbac.Role(role))
	organizationResponse(c, http.StatusCreated, dto.NewMembership(member), err)
}

func (h *Organizations) ChangeRole(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if !ok {
		return
	}
	id, valid := auth.ParseUUID(c.Param("membership_id"))
	var role string
	if !valid || !decodeStringJSON(c, map[string]*string{"role": &role}, nil) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	member, err := h.service.ChangeRole(c.Request.Context(), actor, id, rbac.Role(role))
	organizationResponse(c, http.StatusOK, dto.NewMembership(member), err)
}

func (h *Organizations) RemoveMember(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if !ok {
		return
	}
	id, valid := auth.ParseUUID(c.Param("membership_id"))
	if !valid {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	organizationResponse(c, http.StatusNoContent, nil, h.service.RemoveMember(c.Request.Context(), actor, id))
}

func (h *Organizations) Leave(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if ok {
		organizationResponse(c, http.StatusNoContent, nil, h.service.Leave(c.Request.Context(), actor))
	}
}

func (h *Organizations) Transfer(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if !ok {
		return
	}
	var target string
	if !decodeStringJSON(c, map[string]*string{"membership_id": &target}, nil) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	id, valid := auth.ParseUUID(target)
	if !valid {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	result, err := h.service.Transfer(c.Request.Context(), actor, id)
	organizationResponse(c, http.StatusOK, dto.OwnershipTransfer{
		OrganizationID: result.OrganizationID.String(), PreviousOwnerMembershipID: result.PreviousOwnerMembershipID.String(),
		NewOwnerMembershipID: result.NewOwnerMembershipID.String(),
	}, err)
}

func (h *Organizations) AuditEvents(c *gin.Context) {
	actor, ok := requireOrganization(c)
	if !ok {
		return
	}
	values, err := url.ParseQuery(c.Request.URL.RawQuery)
	limit := 50
	if size, exists := values["size"]; exists && err == nil {
		if len(size) != 1 {
			middleware.Abort(c, middleware.ValidationError)
			return
		}
		limit, err = strconv.Atoi(size[0])
	}
	if err != nil || limit < 1 || limit > 200 {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	events, err := h.service.AuditEvents(c.Request.Context(), actor.OrganizationID, limit)
	list := make([]dto.AuditEvent, 0, len(events))
	for _, event := range events {
		list = append(list, dto.NewAuditEvent(event))
	}
	organizationResponse(c, http.StatusOK, gin.H{"events": list}, err)
}

func requireOrganization(c *gin.Context) (rbac.Principal, bool) {
	principal, ok := rbac.FromContext(c.Request.Context())
	if !ok {
		middleware.Abort(c, middleware.Forbidden)
	}
	return principal, ok
}

func organizationResponse(c *gin.Context, status int, data any, err error) {
	switch {
	case err != nil:
		middleware.OrganizationError(c, err)
	case status == http.StatusNoContent:
		c.Status(status)
	default:
		c.JSON(status, data)
	}
}
