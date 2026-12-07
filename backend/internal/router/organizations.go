package router

import (
	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

const organizationsPath = "/api/v1/organizations"

func registerOrganizations(r *gin.Engine, dashboard *handler.Dashboard, orgService handler.OrganizationService,
	authenticate gin.HandlerFunc, cfg config.Auth, extensions ...ScopedRoutes) {
	org := handler.NewOrganizations(orgService)
	group := r.Group(organizationsPath, authenticate, middleware.CSRF(cfg.AllowedOrigins))
	group.GET("", org.List)
	group.POST("", org.Create)
	// Support the collection path with a trailing slash without a POST redirect.
	group.GET("/", org.List)
	group.POST("/", org.Create)

	scoped := group.Group("/:organization_id")
	authorize := func(action string, permissions ...rbac.Permission) gin.HandlerFunc {
		return middleware.AuthorizeOrganization(orgService, action, permissions...)
	}
	scoped.GET("", authorize("", rbac.OrganizationRead), org.Get)
	scoped.PATCH("", authorize(model.OrganizationUpdated, rbac.OrganizationUpdate), org.Update)
	scoped.DELETE("", authorize(model.OrganizationDeletedAction, rbac.OrganizationDelete), org.Delete)
	scoped.GET("/permissions", authorize("", rbac.OrganizationRead), org.Permissions)
	scoped.GET("/members", authorize("", rbac.MembersRead), org.Members)
	scoped.POST("/members", authorize(model.MembershipAdded, rbac.MembersManage, rbac.RolesAssign), org.AddMember)
	scoped.PATCH("/members/:membership_id", authorize(model.MembershipRoleChanged, rbac.MembersManage, rbac.RolesAssign), org.ChangeRole)
	scoped.DELETE("/members/:membership_id", authorize(model.MembershipRemovedAction, rbac.MembersManage), org.RemoveMember)
	scoped.POST("/leave", authorize(model.MembershipLeft), org.Leave)
	scoped.POST("/transfer-ownership", authorize(model.OwnershipTransferred, rbac.OwnershipTransfer), org.Transfer)
	scoped.GET("/logs", authorize("", rbac.LogsRead), dashboard.Logs)
	if keys, ok := orgService.(handler.APIKeyService); ok {
		h := handler.NewAPIKeys(keys)
		for _, path := range []string{"/api-keys", "/api-keys/"} {
			scoped.GET(path, authorize("", rbac.APIKeysRead), h.List)
			scoped.POST(path, authorize(model.APIKeyCreated, rbac.APIKeysManage), h.Create)
		}
		scoped.DELETE("/api-keys/:api_key_id", authorize(model.APIKeyRevokedAction, rbac.APIKeysManage), h.Revoke)
		scoped.POST("/api-keys/:api_key_id/rotate", authorize(model.APIKeyRotated, rbac.APIKeysManage), h.Rotate)
	}
	scoped.GET("/audit-events", authorize("", rbac.AuditRead), org.AuditEvents)
	for _, register := range extensions {
		register(scoped, authorize)
	}
}
