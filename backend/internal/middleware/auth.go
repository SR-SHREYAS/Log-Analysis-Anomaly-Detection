package middleware

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
)

const principalKey = "sentinel.authenticated-principal"

type SessionAuthenticator interface {
	Authenticate(context.Context, auth.TokenHash) (auth.Principal, error)
}

func Principal(c *gin.Context) (auth.Principal, bool) {
	value, ok := c.Get(principalKey)
	if !ok {
		return auth.Principal{}, false
	}
	principal, ok := value.(auth.Principal)
	return principal, ok
}

type SessionCookie struct {
	secure bool
	ttl    time.Duration
}

func NewSessionCookie(secure bool, ttl time.Duration) SessionCookie {
	return SessionCookie{secure: secure, ttl: ttl}
}

func (cookie SessionCookie) Set(c *gin.Context, token string, expires time.Time) {
	remaining := min(cookie.ttl, time.Until(expires))
	if remaining <= 0 {
		cookie.Clear(c)
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: auth.SessionCookie, Value: token, Path: "/", Secure: cookie.secure,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: expires.UTC(), MaxAge: secondsCeiling(remaining),
	})
}

func (cookie SessionCookie) Clear(c *gin.Context) {
	http.SetCookie(c.Writer, &http.Cookie{
		Name: auth.SessionCookie, Path: "/", Secure: cookie.secure, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(0, 0).UTC(),
	})
}

func Authenticate(service SessionAuthenticator, cookie SessionCookie) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		cookies := c.Request.CookiesNamed(auth.SessionCookie)
		if len(cookies) != 1 {
			if len(cookies) > 1 {
				cookie.Clear(c)
			}
			Abort(c, Unauthenticated)
			return
		}
		digest, err := auth.HashToken(cookies[0].Value)
		if err != nil {
			cookie.Clear(c)
			Abort(c, Unauthenticated)
			return
		}
		principal, err := service.Authenticate(c.Request.Context(), digest)
		if err != nil {
			if errors.Is(err, auth.ErrUnauthenticated) {
				cookie.Clear(c)
				Abort(c, Unauthenticated)
			} else {
				AuthError(c, "authenticate", err)
			}
			return
		}
		c.Set(principalKey, principal)
		c.Next()
	}
}
