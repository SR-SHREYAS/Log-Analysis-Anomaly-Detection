package router

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
)

func New(h *handler.Handler, metrics http.Handler) *gin.Engine {
	r := gin.Default()
	r.GET("/metrics", gin.WrapH(metrics))
	r.GET("/healthz", h.Healthz)
	r.POST("/ingest", h.Ingest)
	return r
}
