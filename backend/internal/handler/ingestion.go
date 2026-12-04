package handler

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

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

type Handler struct {
	ingestion   *service.Ingestion
	maxBodySize func() int64
}

func New(ingestion *service.Ingestion, maxBodySize func() int64) *Handler {
	return &Handler{ingestion: ingestion, maxBodySize: maxBodySize}
}

func (h *Handler) Healthz(c *gin.Context) {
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
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, h.maxBodySize())

	var entry dto.LogEntry
	if err := c.ShouldBindJSON(&entry); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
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

	switch err := h.ingestion.Ingest(c.Request.Context(), entry); err {
	case nil:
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
