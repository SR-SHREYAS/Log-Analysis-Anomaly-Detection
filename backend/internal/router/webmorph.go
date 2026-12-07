package router

import (
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/gin-gonic/gin"
)

type ScopedRoutes func(*gin.RouterGroup, func(string, ...rbac.Permission) gin.HandlerFunc)

func WebmorphRoutes(h *handler.Webmorph) ScopedRoutes {
	return func(scoped *gin.RouterGroup, authorize func(string, ...rbac.Permission) gin.HandlerFunc) {
		scoped.GET("/webmorph/components", authorize("", rbac.WebmorphUse), h.Components)
		scoped.POST("/webmorph/intent", authorize("", rbac.WebmorphUse), h.Intent)
		scoped.POST("/webmorph/compose", authorize("", rbac.WebmorphUse), h.Compose)
		scoped.POST("/webmorph/recompose", authorize("", rbac.WebmorphUse), h.Recompose)
		scoped.GET("/webmorph/preferences", authorize("", rbac.PreferencesManage), h.Preferences)
		scoped.PATCH("/webmorph/preferences", authorize("webmorph.preferences.updated", rbac.PreferencesManage), h.PatchPreferences)
		scoped.POST("/webmorph/feedback", authorize("webmorph.feedback", rbac.PreferencesManage), h.Feedback)
		scoped.POST("/webmorph/reset", authorize("webmorph.preferences.reset", rbac.PreferencesManage), h.ResetPreferences)
	}
}
