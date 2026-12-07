package rbac

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
)

type Role string

const (
	Owner   Role = "OWNER"
	Admin   Role = "ADMIN"
	Analyst Role = "ANALYST"
	Viewer  Role = "VIEWER"
)

var roles = [...]Role{"", Owner, Admin, Analyst, Viewer}

func (role Role) ID() int {
	return max(0, slices.Index(roles[:], role))
}

type Permission string

const (
	OrganizationRead     Permission = "organization:read"
	OrganizationUpdate   Permission = "organization:update"
	OrganizationDelete   Permission = "organization:delete"
	MembersRead          Permission = "members:read"
	MembersManage        Permission = "members:manage"
	RolesAssign          Permission = "roles:assign"
	OwnershipTransfer    Permission = "ownership:transfer"
	LogsRead             Permission = "logs:read"
	LogsExport           Permission = "logs:export"
	AnomaliesRead        Permission = "anomalies:read"
	IncidentsInvestigate Permission = "incidents:investigate"
	ReportsGenerate      Permission = "reports:generate"
	ReportsExport        Permission = "reports:export"
	WebmorphUse          Permission = "webmorph:use"
	PreferencesManage    Permission = "preferences:manage"
	APIKeysRead          Permission = "api_keys:read"
	APIKeysManage        Permission = "api_keys:manage"
	AuditRead            Permission = "audit:read"
	BillingManage        Permission = "billing:manage"
)

var permissions = [...]Permission{
	"", OrganizationRead, OrganizationUpdate, OrganizationDelete, MembersRead, MembersManage,
	RolesAssign, OwnershipTransfer, LogsRead, LogsExport, AnomaliesRead, IncidentsInvestigate,
	ReportsGenerate, ReportsExport, WebmorphUse, PreferencesManage, APIKeysRead, APIKeysManage, AuditRead, BillingManage,
}

func (permission Permission) ID() int {
	return max(0, slices.Index(permissions[:], permission))
}

var (
	ErrForbidden             = errors.New("organization permission denied")
	ErrOrganizationNotFound  = errors.New("organization not found")
	ErrOrganizationInactive  = errors.New("organization inactive")
	ErrMembershipNotFound    = errors.New("membership not found")
	ErrAccountUnavailable    = errors.New("account unavailable")
	ErrSlugExists            = errors.New("organization slug exists")
	ErrMembershipExists      = errors.New("membership already exists")
	ErrOwnerTransferRequired = errors.New("owner transfer required")
	ErrOwnerProtected        = errors.New("owner protected")
	ErrInconsistent          = errors.New("inconsistent organization authorization data")
)

type Principal struct {
	UserID         uuid.UUID
	SessionID      uuid.UUID
	OrganizationID uuid.UUID
	MembershipID   uuid.UUID
	Role           Role
	Permissions    []Permission
}

func (p Principal) Allows(required ...Permission) bool {
	if p.Role.ID() == 0 {
		return false
	}
	for _, granted := range p.Permissions {
		if granted.ID() == 0 {
			return false
		}
	}
	for _, permission := range required {
		if permission.ID() == 0 || !slices.Contains(p.Permissions, permission) {
			return false
		}
	}
	return true
}

// CanManage applies both to the requested role and to a target's current role.
func CanManage(actor, target Role) bool {
	switch target {
	case Analyst, Viewer:
		return actor == Owner || actor == Admin
	case Admin:
		return actor == Owner
	default:
		return false
	}
}

type principalKey struct{}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
