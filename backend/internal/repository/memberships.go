package repository

import (
	"context"
	"database/sql"
	"errors"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

const membershipSelect = `SELECT m.membership_id, m.organization_id, m.user_id, u.email, u.display_name,
	m.role_id, r.code, m.status, m.created_at, m.updated_at
	FROM memberships m JOIN users u ON u.user_id = m.user_id JOIN roles r ON r.role_id = m.role_id
	WHERE m.organization_id = :organization_id`

func scanMembership(row interface{ Scan(...any) error }) (model.Membership, error) {
	var m model.Membership
	var roleID int
	err := row.Scan(&m.ID, &m.OrganizationID, &m.UserID, &m.Email, &m.DisplayName,
		&roleID, &m.Role, &m.Status, &m.CreatedAt, &m.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return m, rbac.ErrMembershipNotFound
	}
	if err != nil {
		return m, authDBError("read organization membership", err)
	}
	if m.Role.ID() == 0 || m.Role.ID() != roleID || (m.Status != model.MembershipActive && m.Status != model.MembershipRemoved) ||
		(m.Status == model.MembershipRemoved && m.Role == rbac.Owner) {
		return m, rbac.ErrInconsistent
	}
	return m, nil
}

func (r *Organizations) Members(ctx context.Context, orgID uuid.UUID) ([]model.Membership, error) {
	rows, err := r.db.QueryContext(ctx, membershipSelect+` AND m.status = 'ACTIVE'
		ORDER BY m.created_at, m.membership_id`, orgID[:])
	if err != nil {
		return nil, authDBError("list organization memberships", err)
	}
	defer rows.Close()
	members := make([]model.Membership, 0)
	for rows.Next() {
		m, err := scanMembership(rows)
		if err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, authDBError("iterate organization memberships", rows.Err())
}

func (t *OrganizationTx) Member(ctx context.Context, orgID, memberID uuid.UUID) (model.Membership, error) {
	return scanMembership(t.tx.QueryRowContext(ctx, membershipSelect+" AND m.membership_id = :membership_id", orgID[:], memberID[:]))
}

func (t *OrganizationTx) MemberByUser(ctx context.Context, orgID, userID uuid.UUID) (model.Membership, error) {
	return scanMembership(t.tx.QueryRowContext(ctx, membershipSelect+" AND m.user_id = :user_id", orgID[:], userID[:]))
}

// ActiveAccount returns only the public fields needed for direct addition.
func (t *OrganizationTx) ActiveAccount(ctx context.Context, email string) (model.User, error) {
	var user model.User
	err := t.tx.QueryRowContext(ctx, `SELECT user_id, email, display_name FROM users
		WHERE email = :email AND status = 'ACTIVE'`, email).Scan(&user.ID, &user.Email, &user.DisplayName)
	if errors.Is(err, sql.ErrNoRows) {
		return user, rbac.ErrAccountUnavailable
	}
	if err != nil {
		return user, authDBError("find account for membership", err)
	}
	return user, t.CheckActiveTarget(ctx, user.ID)
}

// CheckActiveTarget holds the target account row through commit. The actor is
// already locked, so fail closed on contention instead of waiting on a second
// account that another organization's mutation may hold in the opposite order.
func (t *OrganizationTx) CheckActiveTarget(ctx context.Context, userID uuid.UUID) error {
	var id uuid.UUID
	err := t.tx.QueryRowContext(ctx, `SELECT user_id FROM users WHERE user_id = :id FOR UPDATE NOWAIT`, userID[:]).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return rbac.ErrAccountUnavailable
	}
	if err != nil {
		return authDBError("lock membership target account", err)
	}
	// Read again after locking to see a status change committed during acquisition.
	var status string
	err = t.tx.QueryRowContext(ctx, `SELECT status FROM users WHERE user_id = :id`, userID[:]).Scan(&status)
	if err != nil {
		return authDBError("recheck membership target account", err)
	}
	if status != model.UserActive {
		return rbac.ErrAccountUnavailable
	}
	return nil
}

func (t *OrganizationTx) InsertMember(ctx context.Context, m model.Membership) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO memberships
		(membership_id, organization_id, user_id, role_id, status, created_at, updated_at)
		VALUES (:id, :organization_id, :user_id, :role_id, 'ACTIVE', :created_at, :updated_at)`,
		m.ID[:], m.OrganizationID[:], m.UserID[:], m.Role.ID(), timestamp(m.CreatedAt), timestamp(m.UpdatedAt))
	return authDBError("insert organization membership", err)
}

// UpdateMember uses the requested status to set or clear removal time in the
// same write. Callers hold the organization lock and have checked the transition.
func (t *OrganizationTx) UpdateMember(ctx context.Context, m model.Membership) error {
	result, err := t.tx.ExecContext(ctx, `UPDATE memberships SET role_id = :role_id, status = :status, updated_at = :updated_at,
		removed_at = CASE WHEN :removal_status = 'REMOVED' THEN :removed_at ELSE NULL END
		WHERE organization_id = :organization_id AND membership_id = :membership_id`, m.Role.ID(), m.Status,
		timestamp(m.UpdatedAt), m.Status, timestamp(m.UpdatedAt), m.OrganizationID[:], m.ID[:])
	return requireOne("update organization membership", result, err)
}
