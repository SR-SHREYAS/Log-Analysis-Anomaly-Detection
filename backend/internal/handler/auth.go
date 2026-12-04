package handler

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/middleware"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

type AuthService interface {
	middleware.SessionAuthenticator
	CreateUser(context.Context, string, string, string) (model.User, error)
	Login(context.Context, string, string) (service.Login, error)
	CurrentUser(context.Context, auth.Principal) (model.User, error)
	Sessions(context.Context, auth.Principal) ([]model.Session, error)
	RevokeSession(context.Context, auth.Principal, uuid.UUID) error
	RevokeAll(context.Context, auth.Principal) error
}

type Auth struct {
	service      AuthService
	cookie       middleware.SessionCookie
	loginAccount *middleware.RateLimiter
}

func NewAuth(service AuthService, cookie middleware.SessionCookie, loginAccount *middleware.RateLimiter) *Auth {
	return &Auth{service: service, cookie: cookie, loginAccount: loginAccount}
}

func (h *Auth) Register(c *gin.Context) {
	var email, password, name string
	if !decodeAuthJSON(c, map[string]*string{"email": &email, "password": &password, "display_name": &name}) {
		middleware.AuthEvent(c, "register", "VALIDATION_ERROR")
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	user, err := h.service.CreateUser(c.Request.Context(), email, password, name)
	if err != nil {
		middleware.AuthError(c, "register", err)
		return
	}
	middleware.AuthEvent(c, "register", "success")
	c.JSON(http.StatusCreated, dto.NewPublicUser(user))
}

func (h *Auth) Login(c *gin.Context) {
	var email, password string
	if !decodeAuthJSON(c, map[string]*string{"email": &email, "password": &password}) {
		middleware.AuthEvent(c, "login", "VALIDATION_ERROR")
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	if normalized, valid := auth.NormalizeEmail(email); valid && !h.loginAccount.Allow(c, normalized, "login") {
		return
	}
	login, err := h.service.Login(c.Request.Context(), email, password)
	if err != nil {
		middleware.AuthError(c, "login", err)
		return
	}
	h.cookie.Set(c, login.Token, login.ExpiresAt)
	middleware.AuthEvent(c, "login", "success")
	c.JSON(http.StatusOK, dto.NewPublicUser(login.User))
}

func (h *Auth) Me(c *gin.Context) {
	principal, ok := requirePrincipal(c)
	if !ok {
		return
	}
	user, err := h.service.CurrentUser(c.Request.Context(), principal)
	if err != nil {
		middleware.AuthError(c, "me", err)
		return
	}
	c.JSON(http.StatusOK, dto.NewPublicUser(user))
}

func (h *Auth) Logout(c *gin.Context) {
	principal, ok := requirePrincipal(c)
	if !ok {
		return
	}
	h.revoke(c, principal, principal.SessionID, "logout")
}

func (h *Auth) LogoutAll(c *gin.Context) {
	principal, ok := requirePrincipal(c)
	if !ok {
		return
	}
	if err := h.service.RevokeAll(c.Request.Context(), principal); err != nil {
		middleware.AuthError(c, "logout_all", err)
		return
	}
	h.cookie.Clear(c)
	middleware.AuthEvent(c, "logout_all", "success")
	c.Status(http.StatusNoContent)
}

func (h *Auth) Sessions(c *gin.Context) {
	principal, ok := requirePrincipal(c)
	if !ok {
		return
	}
	sessions, err := h.service.Sessions(c.Request.Context(), principal)
	if err != nil {
		middleware.AuthError(c, "list_sessions", err)
		return
	}
	c.JSON(http.StatusOK, dto.NewSessionList(sessions, principal.SessionID))
}

func (h *Auth) RevokeSession(c *gin.Context) {
	principal, ok := requirePrincipal(c)
	if !ok {
		return
	}
	raw := c.Param("id")
	id, err := uuid.Parse(raw)
	if err != nil || !strings.EqualFold(id.String(), raw) {
		middleware.Abort(c, middleware.ValidationError)
		return
	}
	h.revoke(c, principal, id, "revoke_session")
}

func (h *Auth) revoke(c *gin.Context, principal auth.Principal, id uuid.UUID, operation string) {
	if err := h.service.RevokeSession(c.Request.Context(), principal, id); err != nil {
		middleware.AuthError(c, operation, err)
		return
	}
	if id == principal.SessionID {
		h.cookie.Clear(c)
	}
	middleware.AuthEvent(c, operation, "success")
	c.Status(http.StatusNoContent)
}

func requirePrincipal(c *gin.Context) (auth.Principal, bool) {
	principal, ok := middleware.Principal(c)
	if !ok {
		middleware.Abort(c, middleware.Unauthenticated)
	}
	return principal, ok
}
