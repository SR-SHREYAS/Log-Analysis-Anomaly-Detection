package handler

import (
	"errors"
	"net/http"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/webmorph"
	"github.com/gin-gonic/gin"
)

func (h *Webmorph) Preferences(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	c.Header("Cache-Control", "no-store")
	result, err := h.preferences.Preferences(c.Request.Context(), p)
	organizationResponse(c, http.StatusOK, result, err)
}

func (h *Webmorph) PatchPreferences(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	var req webmorph.PreferencePatch
	if !decodeJSON(c, &req) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	c.Header("Cache-Control", "no-store")
	result, err := h.preferences.PatchPreferences(c.Request.Context(), p, h.registry, req)
	organizationResponse(c, http.StatusOK, result, err)
}

func (h *Webmorph) Feedback(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	var req webmorph.FeedbackRequest
	if !decodeJSON(c, &req) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	err := h.preferences.AddFeedback(c.Request.Context(), p, h.registry, req)
	if errors.Is(err, webmorph.ErrFeedbackLimited) {
		c.Header("Retry-After", "1")
	}
	organizationResponse(c, http.StatusNoContent, nil, err)
}

func (h *Webmorph) ResetPreferences(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	c.Header("Cache-Control", "no-store")
	result, err := h.preferences.ResetPreferences(c.Request.Context(), p)
	organizationResponse(c, http.StatusOK, result, err)
}
