package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
)

// CSRF checks unsafe browser requests against trusted full origins.
func CSRF(origins []string) gin.HandlerFunc {
	trusted := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		trusted[origin] = struct{}{}
	}
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}

		origin, validOrigin := originHeader(c.Request.Header.Values("Origin"), false)
		referer, validReferer := originHeader(c.Request.Header.Values("Referer"), true)
		if !validOrigin || !validReferer || (origin != "" && referer != "" && origin != referer) {
			Abort(c, CSRFValidationFailed)
			return
		}
		if origin == "" {
			origin = referer
		}
		if _, ok := trusted[origin]; !ok {
			Abort(c, CSRFValidationFailed)
			return
		}
		c.Next()
	}
}

func originHeader(values []string, referer bool) (string, bool) {
	switch len(values) {
	case 0:
		return "", true
	case 1:
		origin, err := auth.NormalizeOrigin(values[0], referer)
		return origin, err == nil
	default:
		return "", false
	}
}
