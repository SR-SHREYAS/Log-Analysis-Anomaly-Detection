package handler

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/gin-gonic/gin"
)

func (h *Telemetry) Anomalies(c *gin.Context) { h.query(c, true) }

func (h *Telemetry) Investigate(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	id, valid := logUUID(c.Param("log_id"))
	if !valid {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	result, err := h.service.Investigate(c.Request.Context(), p.OrganizationID, id)
	organizationResponse(c, http.StatusOK, result, err)
}

func (h *Telemetry) Report(c *gin.Context) {
	p, f, _, ok := analyticsRequest(c, "")
	if !ok {
		return
	}
	result, err := h.service.Report(c.Request.Context(), p.OrganizationID, f)
	organizationResponse(c, http.StatusOK, result, err)
}

func safeCSV(value string) string {
	trimmed := strings.TrimLeftFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\ufeff' })
	if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") ||
		(trimmed != "" && strings.ContainsRune("=+-@＝＋－＠", []rune(trimmed)[0])) {
		return "'" + value
	}
	return value
}

func (h *Telemetry) Export(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	values, valid := queryValues(c)
	f, limit, cursor, filtersOK := logFilters(values, 500)
	if !valid || !filtersOK || cursor != "" {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	if !values.Has("limit") {
		limit = 500
	}
	rows, truncated, err := h.service.Export(c.Request.Context(), p.OrganizationID, f, limit)
	if err != nil {
		middleware.OrganizationError(c, err)
		return
	}
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="logs.csv"`)
	c.Header("Cache-Control", "no-store")
	c.Header("X-Export-Truncated", strconv.FormatBool(truncated))
	w := csv.NewWriter(c.Writer)
	_ = w.Write([]string{"log_id", "timestamp_log", "service", "level", "trace_id", "host", "is_anomaly", "message", "ai_explanation"})
	for _, log := range rows {
		timestamp := ""
		if log.TimestampLog != nil {
			timestamp = strconv.FormatFloat(*log.TimestampLog, 'f', 0, 64)
		}
		_ = w.Write([]string{log.ID, timestamp, safeCSV(log.Service), safeCSV(log.Level), safeCSV(log.TraceID), safeCSV(log.Host),
			strconv.FormatBool(log.IsAnomaly), safeCSV(log.Message), safeCSV(log.AIExplanation)})
	}
	w.Flush()
}
