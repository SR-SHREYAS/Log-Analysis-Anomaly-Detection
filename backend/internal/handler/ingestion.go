package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/observability"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

// These limits match the Oracle VARCHAR2 columns that persist the log metadata.
// Enforcing them before publishing prevents a permanent Kafka replay loop.
const (
	maxServiceLength = 255
	maxLevelLength   = 64
	maxTraceIDLength = 512
	maxHostLength    = 255
)

type IngestionAuthenticator interface {
	Ready(context.Context) error
	Authenticate(context.Context, string) (model.IngestionIdentity, bool, error)
	Touch(context.Context, model.IngestionIdentity)
}

type Handler struct {
	ingestion   *service.Ingestion
	maxBodySize func() int64
	keys        IngestionAuthenticator
	rate        *middleware.RateLimiter
	metrics     *observability.Metrics
}

func New(ingestion *service.Ingestion, maxBodySize func() int64, keys IngestionAuthenticator, rate *middleware.RateLimiter, metrics *observability.Metrics) *Handler {
	return &Handler{ingestion: ingestion, maxBodySize: maxBodySize, keys: keys, rate: rate, metrics: metrics}
}

func (h *Handler) Healthz(c *gin.Context) {
	if h.keys.Ready(c.Request.Context()) != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "unhealthy", "error": "authorization database unavailable"})
		return
	}
	switch err := h.ingestion.Health(c.Request.Context()); err {
	case nil:
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	case service.ErrWriterNotInitialized:
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"status": "unhealthy",
			"error":  err.Error(),
		})
	default:
		log.Printf("kafka health check failed: %v", err)
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"status": "unhealthy",
			"error":  "kafka unavailable",
		})
	}
}

func (h *Handler) Ingest(c *gin.Context) {
	defer func() { h.metrics.IngestOutcome(c.Writer.Status()) }()
	ctx := c.Request.Context()
	headers := c.Request.Header.Values("Authorization")
	var key string
	if len(headers) == 1 {
		scheme, token, found := strings.Cut(headers[0], " ")
		if found && strings.EqualFold(scheme, "Bearer") {
			if _, valid := auth.APIKeyDigest(token); valid {
				key = token
			}
		}
	}
	if key == "" {
		h.metrics.KeyAuthOutcome("invalid")
		c.Header("WWW-Authenticate", "Bearer")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid API key"})
		return
	}
	identity, touch, err := h.keys.Authenticate(ctx, key)
	switch {
	case errors.Is(err, auth.ErrInvalidAPIKey):
		h.metrics.KeyAuthOutcome("invalid")
		c.Header("WWW-Authenticate", "Bearer")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid API key"})
		return
	case errors.Is(err, rbac.ErrOrganizationInactive):
		h.metrics.KeyAuthOutcome("inactive_organization")
		c.JSON(http.StatusForbidden, gin.H{"error": "organization inactive"})
		return
	case err != nil || identity.OrganizationID == uuid.Nil || identity.APIKeyID == uuid.Nil:
		h.metrics.KeyAuthOutcome("unavailable")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "authorization database unavailable"})
		return
	}
	h.metrics.KeyAuthOutcome("valid")
	if retry := h.rate.RetryAfter(identity.APIKeyID.String()); retry > 0 {
		c.Header("Retry-After", strconv.Itoa(retry))
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "API key rate limit exceeded"})
		return
	}
	body := http.MaxBytesReader(c.Writer, c.Request.Body, h.maxBodySize())
	defer body.Close()
	data, err := io.ReadAll(body)
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
		return
	}
	var entry dto.LogEntry
	if err != nil || !utf8.Valid(data) || !decodeLogEntry(data, &entry) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid log format"})
		return
	}

	if entry.Service == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "service is required"})
		return
	}
	if entry.Level == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "level is required"})
		return
	}
	if field, limit := validatePersistenceFieldLengths(entry); field != "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("%s exceeds maximum length of %d characters", field, limit),
		})
		return
	}

	switch err := h.ingestion.Ingest(ctx, identity, entry); err {
	case nil:
		if touch {
			h.keys.Touch(ctx, identity)
		}
		c.JSON(http.StatusAccepted, gin.H{"status": "accepted", "message": "log queued for ingestion"})
	case service.ErrBrokerUnavailable, service.ErrShuttingDown:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	case service.ErrQueueFull:
		c.JSON(http.StatusTooManyRequests, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to serialize log entry"})
	}
}

func validatePersistenceFieldLengths(entry dto.LogEntry) (string, int) {
	fields := []struct {
		name  string
		value string
		max   int
	}{
		{"service", entry.Service, maxServiceLength},
		{"level", entry.Level, maxLevelLength},
		{"trace_id", entry.TraceID, maxTraceIDLength},
		{"host", entry.Host, maxHostLength},
	}

	for _, field := range fields {
		if utf8.RuneCountInString(field.value) > field.max {
			return field.name, field.max
		}
	}
	return "", 0
}

func decodeLogEntry(data []byte, entry *dto.LogEntry) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return false
	}
	for field := range fields {
		switch strings.ToLower(field) {
		case "organization_id", "api_key_id", "schema_version", "event_id", "accepted_at", "log":
			return false
		}
	}
	return json.Unmarshal(data, entry) == nil
}
