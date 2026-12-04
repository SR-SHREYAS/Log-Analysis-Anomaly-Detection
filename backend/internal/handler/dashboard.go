package handler

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
)

type dashboardService interface {
	CheckReady(context.Context) error
	Logs(context.Context, *string) ([]dto.DashboardLog, error)
}

type Dashboard struct {
	service dashboardService
}

func NewDashboard(service dashboardService) *Dashboard {
	return &Dashboard{service: service}
}

func (h *Dashboard) Health(c *gin.Context) {
	if err := h.service.CheckReady(c.Request.Context()); err != nil {
		slog.Error("Oracle health check failed")
		c.JSON(http.StatusServiceUnavailable, dto.DashboardHealth{Status: "unhealthy", Error: "Database unavailable"})
		return
	}
	c.JSON(http.StatusOK, dto.DashboardHealth{Status: "ok"})
}

func (h *Dashboard) Logs(c *gin.Context) {
	size, invalid := dashboardSize(c.Request.URL.RawQuery)
	if !invalid {
		logs, err := h.service.Logs(c.Request.Context(), size)
		if err == nil {
			c.JSON(http.StatusOK, logs)
			return
		}
		slog.Error("Oracle log query failed")
	}
	c.JSON(http.StatusBadGateway, dto.DashboardError{Error: "Failed to fetch logs"})
}

var sizeBrackets = regexp.MustCompile(`\[([^\[\]]*)\]`)

// Express's extended query parser interprets a single indexed or unindexed
// value as a singleton array. Number() coerces that array like a scalar;
// multiple values and plain objects normally yield NaN.
func dashboardSize(query string) (*string, bool) {
	var size *string
	multipleOrObject := false
	// qs considers the first 1000 pairs in the query string.
	for i, pair := range strings.SplitN(query, "&", 1001) {
		if i == 1000 {
			break
		}
		key, value := splitQueryPair(pair)
		key = unescapeQuery(key)
		if key != "size" && !strings.HasPrefix(key, "size[") {
			continue
		}
		if key != "size" {
			indices := sizeBrackets.FindAllStringSubmatch(key[4:], 6)
			if len(indices) == 0 {
				continue
			}
			array := len(indices) <= 5
			for _, index := range indices[:min(len(indices), 5)] {
				member := index[1]
				if member == "" {
					continue
				}
				n, err := strconv.Atoi(member)
				if err == nil && n >= 0 && n <= 20 && strconv.Itoa(n) == member {
					continue
				}
				// An object with an own toString property can't be
				// coerced to a number by the original implementation.
				if member == "toString" {
					return nil, true
				}
				array = false
				break
			}
			if !array {
				multipleOrObject = true
				continue
			}
		}
		if size != nil {
			multipleOrObject = true
		}
		decoded := unescapeQuery(value)
		size = &decoded
	}
	if multipleOrObject {
		return nil, false
	}
	return size, false
}

func splitQueryPair(pair string) (key, value string) {
	// qs allows an equals sign inside a bracketed query key.
	if end := strings.Index(pair, "]="); end >= 0 {
		return pair[:end+1], pair[end+2:]
	}
	key, value, _ = strings.Cut(pair, "=")
	return key, value
}

func unescapeQuery(value string) string {
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		return strings.ReplaceAll(value, "+", " ")
	}
	return decoded
}
