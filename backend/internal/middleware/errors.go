package middleware

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/gin-gonic/gin"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
)

type APIError struct {
	status int
	detail dto.ErrorDetail
}

func apiError(status int, code, message string) APIError {
	return APIError{status, dto.ErrorDetail{Code: code, Message: message}}
}

var (
	ValidationError      = apiError(400, "VALIDATION_ERROR", "Invalid request.")
	Unauthenticated      = apiError(401, "UNAUTHENTICATED", "Authentication required.")
	InvalidCredentials   = apiError(401, "INVALID_CREDENTIALS", "Invalid email or password.")
	Forbidden            = apiError(403, "FORBIDDEN", "Access denied.")
	RegistrationDisabled = apiError(403, "REGISTRATION_DISABLED", "Registration is disabled.")
	CSRFValidationFailed = apiError(403, "CSRF_VALIDATION_FAILED", "Request origin could not be verified.")
	NotFound             = apiError(404, "NOT_FOUND", "Resource not found.")
	EmailExists          = apiError(409, "EMAIL_ALREADY_EXISTS", "Email already exists.")
	RateLimited          = apiError(429, "RATE_LIMITED", "Too many attempts. Try again later.")
	InternalError        = apiError(500, "INTERNAL_ERROR", "An internal error occurred.")
	ServiceUnavailable   = apiError(503, "SERVICE_UNAVAILABLE", "Authentication is temporarily unavailable.")
)

func Abort(c *gin.Context, problem APIError) {
	c.AbortWithStatusJSON(problem.status, dto.APIError{Error: problem.detail})
}

func AuthError(c *gin.Context, operation string, err error) {
	var problem APIError
	switch {
	case errors.Is(err, auth.ErrValidation):
		problem = ValidationError
	case errors.Is(err, auth.ErrUnauthenticated):
		problem = Unauthenticated
	case errors.Is(err, auth.ErrInvalidCredentials):
		problem = InvalidCredentials
	case errors.Is(err, auth.ErrSessionNotFound):
		problem = NotFound
	case errors.Is(err, auth.ErrEmailExists):
		problem = EmailExists
	case errors.Is(err, auth.ErrUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		problem = ServiceUnavailable
	default:
		problem = InternalError
	}
	args := []any{"operation", operation, "outcome", problem.detail.Code}
	if problem.status >= 500 {
		var storage *auth.StorageError
		if errors.As(err, &storage) {
			args = append(args, "storage_operation", storage.Operation)
			if storage.OracleCode != 0 {
				args = append(args, "oracle_code", storage.OracleCode)
			} else {
				args = append(args, "error_type", storage.Kind)
			}
		} else {
			args = append(args, "error_type", fmt.Sprintf("%T", err))
		}
		slog.ErrorContext(c.Request.Context(), "authentication operation", args...)
	} else {
		slog.InfoContext(c.Request.Context(), "authentication operation", args...)
	}
	Abort(c, problem)
}

func AuthEvent(c *gin.Context, operation, outcome string) {
	slog.InfoContext(c.Request.Context(), "authentication operation", "operation", operation, "outcome", outcome)
}
