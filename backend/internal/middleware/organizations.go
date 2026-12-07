package middleware

import (
	"context"
	"errors"
	"log/slog"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/webmorph"
)

type OrganizationAuthorizer interface {
	Resolve(context.Context, auth.Principal, uuid.UUID) (rbac.Principal, model.Organization, error)
	AuditDenial(context.Context, auth.Principal, uuid.UUID, string)
}

const organizationKey = "sentinel.organization"

func Organization(c *gin.Context) model.Organization {
	value, _ := c.Get(organizationKey)
	org, _ := value.(model.Organization)
	return org
}

func AuthorizeOrganization(service OrganizationAuthorizer, mutation string, required ...rbac.Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		actor, ok := Principal(c)
		if !ok {
			Abort(c, Unauthenticated)
			return
		}
		id, valid := auth.ParseUUID(c.Param("organization_id"))
		if !valid {
			Abort(c, ValidationError)
			return
		}
		ctx := c.Request.Context()
		principal, org, err := service.Resolve(ctx, actor, id)
		if err == nil {
			switch {
			case principal.UserID != actor.UserID || principal.SessionID != actor.SessionID ||
				principal.OrganizationID != id || principal.MembershipID == uuid.Nil || org.ID != id:
				err = rbac.ErrInconsistent
			case !principal.Allows(required...):
				err = rbac.ErrForbidden
			}
		}
		if err != nil {
			if mutation != "" && (errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrOrganizationInactive)) {
				service.AuditDenial(ctx, actor, id, mutation)
			}
			OrganizationError(c, err)
			return
		}
		c.Set(organizationKey, org)
		c.Request = c.Request.WithContext(rbac.WithPrincipal(ctx, principal))
		c.Next()
	}
}

var organizationErrors = []struct {
	err     error
	problem APIError
}{
	{auth.ErrAPIKeyNotFound, apiError(404, "API_KEY_NOT_FOUND", "API key not found.")},
	{auth.ErrAPIKeyInactive, apiError(409, "API_KEY_INACTIVE", "Only active, unexpired keys can be rotated.")},
	{service.ErrLogNotFound, NotFound},
	{webmorph.ErrPreferenceConflict, apiError(409, "PREFERENCE_REVISION_CONFLICT", "Reload preferences before saving.")},
	{webmorph.ErrFeedbackLimited, RateLimited},
	{auth.ErrValidation, ValidationError},
	{auth.ErrUnauthenticated, Unauthenticated},
	{rbac.ErrForbidden, Forbidden},
	{rbac.ErrOrganizationNotFound, apiError(404, "ORGANIZATION_NOT_FOUND", "Organization not found.")},
	{rbac.ErrOrganizationInactive, apiError(403, "ORGANIZATION_INACTIVE", "Organization is inactive.")},
	{rbac.ErrMembershipNotFound, apiError(404, "MEMBERSHIP_NOT_FOUND", "Membership not found.")},
	{rbac.ErrAccountUnavailable, apiError(404, "ACCOUNT_UNAVAILABLE", "Account unavailable.")},
	{rbac.ErrSlugExists, apiError(409, "ORGANIZATION_SLUG_EXISTS", "Organization slug already exists.")},
	{rbac.ErrMembershipExists, apiError(409, "MEMBERSHIP_ALREADY_EXISTS", "Membership already exists.")},
	{rbac.ErrOwnerTransferRequired, apiError(409, "OWNER_TRANSFER_REQUIRED", "Transfer ownership before leaving the organization.")},
	{rbac.ErrOwnerProtected, apiError(409, "OWNER_PROTECTED", "The owner membership is protected.")},
}

var LegacyEndpointRemoved = apiError(410, "LEGACY_ENDPOINT_REMOVED", "Use the organization-scoped logs endpoint.")
var InvalidLogQuery = apiError(502, "VALIDATION_ERROR", "Failed to fetch logs.")

func OrganizationError(c *gin.Context, err error) {
	for _, entry := range organizationErrors {
		if errors.Is(err, entry.err) {
			Abort(c, entry.problem)
			return
		}
	}
	problem := InternalError
	if errors.Is(err, auth.ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) || errors.Is(err, rbac.ErrInconsistent) {
		problem = apiError(503, "SERVICE_UNAVAILABLE", "Organization data is temporarily unavailable.")
	}
	args := []any{"outcome", problem.detail.Code}
	var storage *auth.StorageError
	if errors.As(err, &storage) {
		args = append(args, "storage_operation", storage.Operation, "oracle_code", storage.OracleCode, "error_type", storage.Kind)
	}
	slog.ErrorContext(c.Request.Context(), "organization operation failed", args...)
	Abort(c, problem)
}
