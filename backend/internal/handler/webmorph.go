package handler

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/webmorph"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Webmorph struct {
	interpreter *webmorph.Interpreter
	telemetry   *service.Telemetry
	registry    *webmorph.Registry
	composer    *webmorph.Composer
	preferences *service.Organizations
}

func NewWebmorph(interpreter *webmorph.Interpreter, telemetry *service.Telemetry, registry *webmorph.Registry, composer *webmorph.Composer, preferences *service.Organizations) *Webmorph {
	return &Webmorph{interpreter: interpreter, telemetry: telemetry, registry: registry, composer: composer, preferences: preferences}
}

func (h *Webmorph) serviceNames(ctx context.Context, org uuid.UUID, now time.Time, candidates ...*string) ([]string, error) {
	from := now.Add(-31 * 24 * time.Hour)
	result, err := h.telemetry.Services(ctx, org, model.LogFilter{From: &from, To: &now}, 100)
	if err != nil {
		return nil, err
	}
	services := make([]string, 0, len(result.Services))
	for _, item := range result.Services {
		services = append(services, item.Service)
	}
	for _, candidate := range candidates {
		if candidate == nil || slices.Contains(services, *candidate) {
			continue
		}
		if !validFilter(*candidate, maxServiceLength) {
			return nil, auth.ErrValidation
		}
		match, err := h.telemetry.Services(ctx, org, model.LogFilter{Service: *candidate, From: &from, To: &now}, 1)
		if err != nil {
			return nil, err
		}
		if len(match.Services) != 0 {
			services = append(services, match.Services[0].Service)
		}
	}
	return services, nil
}

func (h *Webmorph) validateSelectedLog(ctx context.Context, p rbac.Principal, selected *string) error {
	if selected == nil {
		return nil
	}
	if !p.Allows(rbac.LogsRead) {
		return rbac.ErrForbidden
	}
	id, valid := logUUID(*selected)
	if !valid {
		return auth.ErrValidation
	}
	_, err := h.telemetry.Log(ctx, p.OrganizationID, id)
	return err
}

func (h *Webmorph) Intent(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	var req struct {
		Objective string           `json:"objective"`
		Context   webmorph.Context `json:"context"`
	}
	if !decodeJSON(c, &req) || !req.Context.Valid() {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	if err := h.validateSelectedLog(ctx, p, req.Context.SelectedLogID); err != nil {
		middleware.OrganizationError(c, err)
		return
	}
	now := time.Now().UTC()
	services, err := h.serviceNames(ctx, p.OrganizationID, now, req.Context.ActiveService)
	if err != nil {
		middleware.OrganizationError(c, err)
		return
	}
	result, err := h.interpreter.Interpret(ctx, p, req.Objective, req.Context, services, now)
	organizationResponse(c, http.StatusOK, result, err)
}

func (h *Webmorph) Components(c *gin.Context) {
	p, ok := requireOrganization(c)
	if ok {
		c.JSON(http.StatusOK, gin.H{"components": h.registry.Allowed(p)})
	}
}

type composeInput struct {
	Mode    webmorph.Mode    `json:"mode"`
	Context webmorph.Context `json:"context"`
	Filters webmorph.Filters `json:"filters"`
}

func (h *Webmorph) Compose(c *gin.Context) {
	var input struct {
		composeInput
		Objective string `json:"objective"`
	}
	if !decodeJSON(c, &input) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	h.compose(c, input.composeInput, input.Objective, nil)
}

func (h *Webmorph) Recompose(c *gin.Context) {
	var input struct {
		composeInput
		Intent *webmorph.IntentResult `json:"intent"`
	}
	if !decodeJSON(c, &input) || input.Intent == nil {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	h.compose(c, input.composeInput, "", input.Intent)
}

func (h *Webmorph) compose(c *gin.Context, input composeInput, objective string, supplied *webmorph.IntentResult) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	densityOmitted := input.Context.Density == ""
	if densityOmitted {
		input.Context.Density = "comfortable"
	}
	if !input.Mode.Valid() || !input.Context.Valid() || !input.Filters.Valid() {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	if supplied != nil && supplied.OrganizationID != p.OrganizationID {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	if err := h.validateSelectedLog(ctx, p, input.Context.SelectedLogID); err != nil {
		middleware.OrganizationError(c, err)
		return
	}
	now := time.Now().UTC()
	var intendedService *string
	if supplied != nil {
		intendedService = supplied.Service
	}
	services, err := h.serviceNames(ctx, p.OrganizationID, now, input.Context.ActiveService, intendedService)
	if err != nil {
		middleware.OrganizationError(c, err)
		return
	}
	var intent webmorph.IntentResult
	if supplied == nil {
		intent, err = h.interpreter.Interpret(ctx, p, objective, input.Context, services, now)
	} else {
		intent, err = webmorph.ValidateIntent(*supplied, p, services)
		if err == nil && input.Context.ActiveService != nil {
			if !slices.Contains(services, *input.Context.ActiveService) {
				err = auth.ErrValidation
			} else {
				intent.Service = input.Context.ActiveService
			}
		}
	}
	if err != nil {
		middleware.OrganizationError(c, err)
		return
	}
	prefs, err := h.preferences.Preferences(ctx, p)
	if err != nil {
		middleware.OrganizationError(c, err)
		return
	}
	if densityOmitted {
		input.Context.Density = prefs.Density
	}
	signals := webmorph.Signals{Selected: input.Context.SelectedLogID != nil}
	var feedback map[webmorph.ComponentID]webmorph.Feedback
	if input.Mode == webmorph.Adaptive && prefs.AdaptiveEnabled {
		feedback, err = h.preferences.Feedback(ctx, p, intent.Intent)
		if err != nil {
			middleware.OrganizationError(c, err)
			return
		}
		h.loadSignals(ctx, p, intent, input.Filters, &signals)
	}
	layout, err := h.composer.Compose(p, intent, input.Context, input.Filters, input.Mode, signals, prefs, feedback, now)
	organizationResponse(c, http.StatusOK, layout, err)
}

func (h *Webmorph) loadSignals(ctx context.Context, p rbac.Principal, intent webmorph.IntentResult, filters webmorph.Filters, signals *webmorph.Signals) {
	filter := model.LogFilter{From: &intent.From, To: &intent.To, Levels: intent.Levels}
	if intent.Service != nil {
		filter.Service = *intent.Service
	}
	if intent.AnomalyOnly {
		filter.Anomaly = &intent.AnomalyOnly
	}
	if filters.Search != nil {
		filter.Query = *filters.Search
	}
	if filters.Trace != nil {
		filter.Trace = *filters.Trace
	}
	result, err := h.telemetry.Summary(ctx, p.OrganizationID, filter)
	if err != nil {
		signals.Unavailable = true
		return
	}
	signals.Total, signals.Errors, signals.Anomalies, signals.Services = result.Total, result.Errors, result.Anomalies, result.Services
}
