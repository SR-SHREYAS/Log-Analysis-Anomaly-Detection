package handler

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Telemetry struct{ service *service.Telemetry }

func NewTelemetry(s *service.Telemetry) *Telemetry { return &Telemetry{s} }

func validFilter(value string, maximum int) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= maximum && !strings.ContainsFunc(value, unicode.IsControl)
}

func utcFilter(value string) (*time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, value)
	_, offset := t.Zone()
	if err != nil || offset != 0 || t.Year() < 1 || t.Year() > 9999 {
		return nil, false
	}
	t = t.UTC()
	return &t, true
}

func queryValues(c *gin.Context) (url.Values, bool) {
	if len(c.Request.URL.RawQuery) > 8192 {
		return nil, false
	}
	values, err := url.ParseQuery(c.Request.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for name, entries := range values {
		if name != "level" && len(entries) != 1 {
			return nil, false
		}
	}
	return values, true
}

func logFilters(values url.Values, maxLimit int) (model.LogFilter, int, string, bool) {
	var f model.LogFilter
	var valid bool
	limit := min(50, maxLimit)
	for name, entries := range values {
		value := entries[0]
		switch name {
		case "q", "service", "trace_id", "host":
			sizes := map[string]int{"q": 200, "service": 255, "trace_id": 512, "host": 255}
			if !validFilter(value, sizes[name]) {
				return f, 0, "", false
			}
			switch name {
			case "q":
				f.Query = value
			case "service":
				f.Service = value
			case "trace_id":
				f.Trace = value
			case "host":
				f.Host = value
			}
		case "level":
			if len(entries) > 8 {
				return f, 0, "", false
			}
			for _, level := range entries {
				if !validFilter(level, 64) {
					return f, 0, "", false
				}
				f.Levels = append(f.Levels, strings.ToUpper(level))
			}
			slices.Sort(f.Levels)
			f.Levels = slices.Compact(f.Levels)
		case "anomaly":
			if value != "true" && value != "false" {
				return f, 0, "", false
			}
			anomaly := value == "true"
			f.Anomaly = &anomaly
		case "from":
			if f.From, valid = utcFilter(value); !valid {
				return f, 0, "", false
			}
		case "to":
			if f.To, valid = utcFilter(value); !valid {
				return f, 0, "", false
			}
		case "limit":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > maxLimit {
				return f, 0, "", false
			}
			limit = n
		case "cursor":
			if value == "" {
				return f, 0, "", false
			}
		default:
			return f, 0, "", false
		}
	}
	return f, limit, values.Get("cursor"), f.From == nil || f.To == nil || f.From.Before(*f.To)
}

func (h *Telemetry) Query(c *gin.Context) {
	h.query(c, false)
}

func (h *Telemetry) query(c *gin.Context, anomalies bool) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	values, valid := queryValues(c)
	f, limit, cursor, filtersOK := logFilters(values, 200)
	if !valid || !filtersOK {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	if anomalies {
		if f.Anomaly != nil && !*f.Anomaly {
			middleware.Abort(c, middleware.ValidationError)
			return
		}
		yes := true
		f.Anomaly = &yes
	}
	page, err := h.service.Query(c.Request.Context(), p.OrganizationID, f, limit, cursor)
	organizationResponse(c, http.StatusOK, page, err)
}

func logUUID(value string) (uuid.UUID, bool) {
	if len(value) == 32 {
		id, err := uuid.Parse(value)
		return id, err == nil && id != uuid.Nil
	}
	id, ok := auth.ParseUUID(value)
	return id, ok && id != uuid.Nil
}

func (h *Telemetry) Log(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	id, valid := logUUID(c.Param("log_id"))
	if !valid {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	log, err := h.service.Log(c.Request.Context(), p.OrganizationID, id)
	organizationResponse(c, http.StatusOK, log, err)
}

func analyticsFilters(values url.Values, now time.Time, extra string) (model.LogFilter, bool) {
	var f model.LogFilter
	var valid bool
	for name, entries := range values {
		value := entries[0]
		switch name {
		case "from":
			if f.From, valid = utcFilter(value); !valid {
				return f, false
			}
		case "to":
			if f.To, valid = utcFilter(value); !valid {
				return f, false
			}
		case "service":
			if !validFilter(value, 255) {
				return f, false
			}
			f.Service = value
		default:
			if extra == "" || name != extra {
				return f, false
			}
		}
	}
	if f.To == nil {
		to := now.UTC()
		if f.From != nil {
			to = f.From.Add(24 * time.Hour)
		}
		f.To = &to
	}
	if f.From == nil {
		from := f.To.Add(-24 * time.Hour)
		f.From = &from
	}
	return f, f.From.Before(*f.To) && f.To.Sub(*f.From) <= 31*24*time.Hour
}

func (h *Telemetry) Services(c *gin.Context) {
	p, ok := requireOrganization(c)
	if !ok {
		return
	}
	values, valid := queryValues(c)
	f, filtersOK := analyticsFilters(values, time.Now(), "limit")
	limit := 50
	if value, exists := values["limit"]; exists {
		var err error
		limit, err = strconv.Atoi(value[0])
		valid = valid && err == nil && limit >= 1 && limit <= 100
	}
	if !valid || !filtersOK {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	result, err := h.service.Services(c.Request.Context(), p.OrganizationID, f, limit)
	organizationResponse(c, http.StatusOK, result, err)
}
