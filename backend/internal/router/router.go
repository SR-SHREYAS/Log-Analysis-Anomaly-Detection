package router

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
)

func New(h *handler.Handler, metrics http.Handler) *gin.Engine {
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) {
		slog.Error("ingestion request panicked")
		c.AbortWithStatus(http.StatusInternalServerError)
	}))
	r.GET("/metrics", gin.WrapH(metrics))
	r.GET("/healthz", h.Healthz)
	r.POST("/ingest", h.Ingest)
	return r
}
