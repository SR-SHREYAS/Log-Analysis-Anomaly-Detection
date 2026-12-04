package router

import (
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
)

const (
	dashboardHealth = "/api/health"
	dashboardLogs   = "/api/logs"
)

func NewDashboard(h *handler.Dashboard, frontend *os.Root) http.Handler {
	r := gin.New()
	r.Use(gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) {
		slog.Error("dashboard request panicked")
		c.AbortWithStatus(http.StatusInternalServerError)
	}))
	r.RedirectTrailingSlash = false
	r.UseRawPath = true

	r.GET(dashboardHealth, h.Health)
	r.HEAD(dashboardHealth, h.Health)
	r.GET(dashboardLogs, h.Logs)
	r.HEAD(dashboardLogs, h.Logs)

	options := func(c *gin.Context) {
		c.Header("Allow", "GET,HEAD")
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("GET,HEAD"))
	}
	r.OPTIONS(dashboardHealth, options)
	r.OPTIONS(dashboardLogs, options)
	r.NoRoute(gin.WrapF(func(w http.ResponseWriter, req *http.Request) {
		serveDashboard(w, req, frontend)
	}))

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Express matches API paths case-insensitively and allows one trailing slash.
		rawPath := req.URL.EscapedPath()
		if canonical := strings.ToLower(strings.TrimSuffix(rawPath, "/")); canonical != rawPath &&
			(canonical == dashboardHealth || canonical == dashboardLogs) {
			req = req.Clone(req.Context())
			req.URL.Path, req.URL.RawPath = canonical, ""
		}
		r.ServeHTTP(w, req)
	})
}

func serveDashboard(w http.ResponseWriter, req *http.Request, frontend *os.Root) {
	name := strings.TrimPrefix(req.URL.Path, "/")
	trimmed := strings.TrimSuffix(name, "/")
	top, _, _ := strings.Cut(trimmed, "/")
	if frontend == nil || (req.Method != http.MethodGet && req.Method != http.MethodHead) ||
		strings.EqualFold(top, "api") || !validFrontendPath(trimmed) {
		http.NotFound(w, req)
		return
	}

	if trimmed == "" {
		trimmed = "index.html"
	}
	file, err := frontend.Open(trimmed)
	if err == nil {
		defer file.Close()
		info, err := file.Stat()
		if err == nil && info.Mode().IsRegular() && name == strings.TrimSuffix(name, "/") {
			http.ServeContent(w, req, trimmed, info.ModTime(), file)
			return
		}
	} else if !os.IsNotExist(err) {
		http.NotFound(w, req)
		return
	}

	if top != "assets" && path.Ext(path.Base(trimmed)) == "" {
		index, err := frontend.Open("index.html")
		if err == nil {
			defer index.Close()
			info, err := index.Stat()
			if err == nil && info.Mode().IsRegular() {
				http.ServeContent(w, req, "index.html", info.ModTime(), index)
				return
			}
		}
	}
	http.NotFound(w, req)
}

func validFrontendPath(name string) bool {
	if name == "" {
		return true
	}
	if strings.ContainsAny(name, "\\:\x00") || !fs.ValidPath(name) {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	return true
}
