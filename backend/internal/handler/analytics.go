package handler

import (
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/gin-gonic/gin"
)

func analyticsRequest(c *gin.Context, extra string) (rbac.Principal, model.LogFilter, url.Values, bool) {
	p, ok := requireOrganization(c)
	if !ok {
		return p, model.LogFilter{}, nil, false
	}
	values, valid := queryValues(c)
	f, filtersOK := analyticsFilters(values, time.Now(), extra)
	if !valid || !filtersOK {
		middleware.Abort(c, middleware.ValidationError)
		return p, f, nil, false
	}
	return p, f, values, true
}

func (h *Telemetry) Summary(c *gin.Context) {
	p, f, _, ok := analyticsRequest(c, "")
	if !ok {
		return
	}
	result, err := h.service.Summary(c.Request.Context(), p.OrganizationID, f)
	organizationResponse(c, http.StatusOK, result, err)
}

func (h *Telemetry) Timeline(c *gin.Context) {
	p, f, values, ok := analyticsRequest(c, "bucket_seconds")
	if !ok {
		return
	}
	var width int64
	if value, exists := values["bucket_seconds"]; exists {
		var err error
		width, err = strconv.ParseInt(value[0], 10, 64)
		if err != nil || width <= 0 {
			middleware.Abort(c, middleware.ValidationError)
			return
		}
	}
	result, err := h.service.Timeline(c.Request.Context(), p.OrganizationID, f, width)
	organizationResponse(c, http.StatusOK, result, err)
}

func (h *Telemetry) Severity(c *gin.Context) {
	p, f, _, ok := analyticsRequest(c, "")
	if !ok {
		return
	}
	result, err := h.service.Severity(c.Request.Context(), p.OrganizationID, f)
	organizationResponse(c, http.StatusOK, result, err)
}

func (h *Telemetry) AnomalyAnalytics(c *gin.Context) {
	p, f, _, ok := analyticsRequest(c, "")
	if !ok {
		return
	}
	result, err := h.service.AnomalyAnalytics(c.Request.Context(), p.OrganizationID, f)
	organizationResponse(c, http.StatusOK, result, err)
}
