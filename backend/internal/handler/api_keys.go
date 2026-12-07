package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type APIKeyService interface {
	APIKeys(context.Context, uuid.UUID) ([]model.APIKey, error)
	CreateAPIKey(context.Context, rbac.Principal, string, *time.Time) (service.IssuedAPIKey, error)
	RevokeAPIKey(context.Context, rbac.Principal, uuid.UUID) error
	RotateAPIKey(context.Context, rbac.Principal, uuid.UUID) (service.IssuedAPIKey, error)
}

type APIKeys struct{ service APIKeyService }

func NewAPIKeys(service APIKeyService) *APIKeys { return &APIKeys{service} }

func (h *APIKeys) List(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	keys, err := h.service.APIKeys(c.Request.Context(), p.OrganizationID)
	if keys == nil {
		keys = []model.APIKey{}
	}
	organizationResponse(c, http.StatusOK, gin.H{"api_keys": keys}, err)
}

func (h *APIKeys) Create(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	var req struct {
		Name      string     `json:"name"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !decodeJSON(c, &req) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	c.Header("Cache-Control", "no-store")
	result, err := h.service.CreateAPIKey(c.Request.Context(), p, req.Name, req.ExpiresAt)
	organizationResponse(c, http.StatusCreated, result, err)
}

func (h *APIKeys) Revoke(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	id, valid := auth.ParseUUID(c.Param("api_key_id"))
	if !valid {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	organizationResponse(c, http.StatusNoContent, nil, h.service.RevokeAPIKey(c.Request.Context(), p, id))
}

func (h *APIKeys) Rotate(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	id, valid := auth.ParseUUID(c.Param("api_key_id"))
	if !valid {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	c.Header("Cache-Control", "no-store")
	result, err := h.service.RotateAPIKey(c.Request.Context(), p, id)
	organizationResponse(c, http.StatusCreated, result, err)
}
