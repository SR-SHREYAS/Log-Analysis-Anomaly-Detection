package router

import (
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/gin-gonic/gin"
)

func TelemetryRoutes(h *handler.Telemetry) ScopedRoutes {
	return func(scoped *gin.RouterGroup, authorize func(string, ...rbac.Permission) gin.HandlerFunc) {
		scoped.GET("/logs/query", authorize("", rbac.LogsRead), h.Query)
		scoped.GET("/logs/:log_id", authorize("", rbac.LogsRead), h.Log)
		scoped.GET("/services", authorize("", rbac.LogsRead), h.Services)
		scoped.GET("/analytics/summary", authorize("", rbac.LogsRead), h.Summary)
		scoped.GET("/analytics/timeline", authorize("", rbac.LogsRead), h.Timeline)
		scoped.GET("/analytics/services", authorize("", rbac.LogsRead), h.Services)
		scoped.GET("/analytics/severity", authorize("", rbac.LogsRead), h.Severity)
		scoped.GET("/analytics/anomalies", authorize("", rbac.AnomaliesRead), h.AnomalyAnalytics)
		scoped.GET("/anomalies", authorize("", rbac.AnomaliesRead), h.Anomalies)
		scoped.GET("/investigations/logs/:log_id", authorize("", rbac.IncidentsInvestigate), h.Investigate)
		scoped.GET("/reports/summary", authorize("", rbac.ReportsGenerate), h.Report)
		scoped.GET("/logs/export", authorize("", rbac.LogsExport), h.Export)
	}
}
