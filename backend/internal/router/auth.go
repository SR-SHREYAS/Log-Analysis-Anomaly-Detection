package router

import (
	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
)

const authPath = "/api/v1/auth"

func registerAuth(r *gin.Engine, service handler.AuthService, cfg config.Auth) gin.HandlerFunc {
	cookie := middleware.NewSessionCookie(cfg.CookieSecure, cfg.SessionTTL)
	authenticate := middleware.Authenticate(service, cookie)
	h := handler.NewAuth(service, cookie, middleware.NewRateLimiter(cfg.LoginAccount))
	group := r.Group(authPath, func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Next()
	}, middleware.CSRF(cfg.AllowedOrigins))

	registrationEnabled := func(c *gin.Context) {
		if !cfg.RegistrationEnabled {
			middleware.AuthEvent(c, "register", "REGISTRATION_DISABLED")
			middleware.Abort(c, middleware.RegistrationDisabled)
			return
		}
		c.Next()
	}
	group.POST("/register", registrationEnabled, middleware.NewRateLimiter(cfg.RegistrationIP).ByIP("register"), h.Register)
	group.POST("/login", middleware.NewRateLimiter(cfg.LoginIP).ByIP("login"), h.Login)

	protected := group.Group("", authenticate)
	protected.GET("/me", h.Me)
	protected.POST("/logout", h.Logout)
	protected.POST("/logout-all", h.LogoutAll)
	protected.GET("/sessions", h.Sessions)
	protected.DELETE("/sessions/:id", h.RevokeSession)
	return authenticate
}
