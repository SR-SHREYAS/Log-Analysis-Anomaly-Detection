package repository

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sijms/go-ora/v3/network"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

const organizationColumns = "o.organization_id, o.name, o.slug, o.status, o.created_by, o.created_at, o.updated_at"
const organizationMemberships = ` FROM organizations o
	JOIN memberships m ON m.organization_id = o.organization_id AND m.status = 'ACTIVE'
	JOIN roles r ON r.role_id = m.role_id`
const ownerCount = `(SELECT COUNT(*) FROM memberships own WHERE own.organization_id = o.organization_id
	AND own.status = 'ACTIVE' AND own.role_id = 1)`

type Organizations struct {
	db *sql.DB
}

func NewOrganizations(db *sql.DB) *Organizations {
	return &Organizations{db: db}
}

type OrganizationTx struct {
	tx *sql.Tx
}

func (r *Organizations) Transact(ctx context.Context, operation func(*OrganizationTx) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return authDBError("begin organization transaction", err)
	}
	defer tx.Rollback()
	if err := operation(&OrganizationTx{tx: tx}); err != nil {
		return err
	}
	return authDBError("commit organization transaction", tx.Commit())
}

func (t *OrganizationTx) Lock(ctx context.Context, id uuid.UUID) error {
	var found uuid.UUID
	err := t.tx.QueryRowContext(ctx, `SELECT organization_id FROM organizations
		WHERE organization_id = :id FOR UPDATE`, id[:]).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return rbac.ErrOrganizationNotFound
	}
	return authDBError("lock organization", err)
}

// CheckActor shares the account lock used by login and logout-all. The
// session lock also serializes against targeted revocation.
func (t *OrganizationTx) CheckActor(ctx context.Context, actor auth.Principal) error {
	if err := lockUser(ctx, t.tx, actor.UserID); err != nil {
		return err
	}
	var session uuid.UUID
	err := t.tx.QueryRowContext(ctx, `SELECT s.session_id FROM sessions s JOIN users u ON u.user_id = s.user_id
		WHERE s.session_id = :session_id AND s.user_id = :user_id AND u.status = 'ACTIVE' AND `+
		activeSession+` FOR UPDATE OF s.session_id`, actor.SessionID[:], actor.UserID[:]).Scan(&session)
	if errors.Is(err, sql.ErrNoRows) {
		return auth.ErrUnauthenticated
	}
	if err != nil {
		return authDBError("lock organization actor session", err)
	}
	// A revocation may have committed while this query was waiting for the lock.
	err = t.tx.QueryRowContext(ctx, `SELECT s.session_id FROM sessions s WHERE
		s.session_id = :session_id AND `+activeSession, actor.SessionID[:]).Scan(&session)
	if errors.Is(err, sql.ErrNoRows) {
		return auth.ErrUnauthenticated
	}
	return authDBError("recheck organization actor session", err)
}

func (t *OrganizationTx) Now(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := t.tx.QueryRowContext(ctx, "SELECT "+authNow+" FROM dual").Scan(&now)
	return now.UTC(), authDBError("read organization transaction time", err)
}

type organizationQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (r *Organizations) Resolve(ctx context.Context, actor auth.Principal, id uuid.UUID) (rbac.Principal, model.Organization, error) {
	return resolveOrganization(ctx, r.db, actor, id)
}

func (t *OrganizationTx) Resolve(ctx context.Context, actor auth.Principal, id uuid.UUID) (rbac.Principal, model.Organization, error) {
	return resolveOrganization(ctx, t.tx, actor, id)
}

func organizationFields(o *model.Organization) []any {
	return []any{&o.ID, &o.Name, &o.Slug, &o.Status, &o.CreatedBy, &o.CreatedAt, &o.UpdatedAt}
}

func resolveOrganization(ctx context.Context, q organizationQueryer, actor auth.Principal, id uuid.UUID) (rbac.Principal, model.Organization, error) {
	p := rbac.Principal{UserID: actor.UserID, SessionID: actor.SessionID, OrganizationID: id}
	var org model.Organization
	rows, err := q.QueryContext(ctx, "SELECT "+organizationColumns+`, m.membership_id, m.role_id, r.code,
		rp.permission_id, p.code, `+ownerCount+organizationMemberships+`
		LEFT JOIN role_permissions rp ON rp.role_id = r.role_id
		LEFT JOIN permissions p ON p.permission_id = rp.permission_id
		WHERE o.organization_id = :id AND m.user_id = :user_id AND o.status <> 'DELETED'`, id[:], actor.UserID[:])
	if err != nil {
		return p, org, authDBError("resolve organization authorization", err)
	}
	defer rows.Close()
	for rows.Next() {
		var roleID, owners int
		var permissionID sql.NullInt64
		var code sql.NullString
		if err := rows.Scan(append(organizationFields(&org), &p.MembershipID, &roleID, &p.Role,
			&permissionID, &code, &owners)...); err != nil {
			return p, org, authDBError("read organization authorization", err)
		}
		if p.Role.ID() == 0 || p.Role.ID() != roleID || p.MembershipID == uuid.Nil || owners != 1 {
			return p, org, rbac.ErrInconsistent
		}
		permission := rbac.Permission(code.String)
		if permissionID.Valid || code.Valid {
			if permission.ID() == 0 || int64(permission.ID()) != permissionID.Int64 {
				return p, org, rbac.ErrInconsistent
			}
			p.Permissions = append(p.Permissions, permission)
		}
	}
	if err := rows.Err(); err != nil {
		return p, org, authDBError("iterate organization authorization", err)
	}
	switch org.Status {
	case "":
		return p, org, rbac.ErrOrganizationNotFound
	case model.OrganizationSuspended:
		return p, org, rbac.ErrOrganizationInactive
	case model.OrganizationActive:
		slices.Sort(p.Permissions)
		p.Permissions = slices.Compact(p.Permissions)
		org.Role = p.Role
		return p, org, nil
	default:
		return p, org, rbac.ErrInconsistent
	}
}

func (r *Organizations) List(ctx context.Context, userID uuid.UUID) ([]model.Organization, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+organizationColumns+", r.code, m.role_id, "+ownerCount+
		organizationMemberships+` WHERE m.user_id = :user_id AND o.status = 'ACTIVE'
		ORDER BY o.created_at DESC, o.organization_id DESC`, userID[:])
	if err != nil {
		return nil, authDBError("list user organizations", err)
	}
	defer rows.Close()
	orgs := make([]model.Organization, 0)
	for rows.Next() {
		var org model.Organization
		var roleID, owners int
		if err := rows.Scan(append(organizationFields(&org), &org.Role, &roleID, &owners)...); err != nil {
			return nil, authDBError("read user organization", err)
		}
		if org.Role.ID() == 0 || org.Role.ID() != roleID || owners != 1 {
			return nil, rbac.ErrInconsistent
		}
		orgs = append(orgs, org)
	}
	return orgs, authDBError("iterate user organizations", rows.Err())
}

func (t *OrganizationTx) InsertOrganization(ctx context.Context, o model.Organization) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO organizations
		(organization_id, name, slug, status, created_by, created_at, updated_at)
		VALUES (:id, :name, :slug, 'ACTIVE', :creator, :created_at, :updated_at)`,
		o.ID[:], o.Name, o.Slug, o.CreatedBy[:], timestamp(o.CreatedAt), timestamp(o.UpdatedAt))
	return organizationWriteError("insert organization", err)
}

func (t *OrganizationTx) UpdateOrganization(ctx context.Context, o model.Organization) error {
	result, err := t.tx.ExecContext(ctx, `UPDATE organizations SET name = :name, slug = :slug, updated_at = :updated_at
		WHERE organization_id = :id AND status = 'ACTIVE'`, o.Name, o.Slug, timestamp(o.UpdatedAt), o.ID[:])
	if err != nil {
		return organizationWriteError("update organization", err)
	}
	return requireOne("update organization", result, nil)
}

func (t *OrganizationTx) DeleteOrganization(ctx context.Context, id uuid.UUID, now time.Time) error {
	result, err := t.tx.ExecContext(ctx, `UPDATE organizations SET status = 'DELETED', deleted_at = :deleted_at,
		updated_at = :updated_at WHERE organization_id = :id AND status = 'ACTIVE'`, timestamp(now), timestamp(now), id[:])
	return requireOne("delete organization", result, err)
}

func (t *OrganizationTx) CheckOwner(ctx context.Context, id uuid.UUID) error {
	var owners int
	err := t.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM memberships WHERE organization_id = :id
		AND status = 'ACTIVE' AND role_id = :owner`, id[:], rbac.Owner.ID()).Scan(&owners)
	if err != nil {
		return authDBError("verify organization owner", err)
	}
	if owners != 1 {
		return rbac.ErrInconsistent
	}
	return nil
}

func requireOne(operation string, result sql.Result, err error) error {
	if err != nil {
		return authDBError(operation, err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return authDBError(operation, err)
	}
	if rows != 1 {
		return rbac.ErrInconsistent
	}
	return nil
}

func organizationWriteError(operation string, err error) error {
	var oracle *network.OracleError
	if errors.As(err, &oracle) && oracle.ErrCode == 1 &&
		strings.Contains(strings.ToUpper(oracle.Error()), ".ORGANIZATIONS_SLUG_UK)") {
		return rbac.ErrSlugExists
	}
	return authDBError(operation, err)
}
