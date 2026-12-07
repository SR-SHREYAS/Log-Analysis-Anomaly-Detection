package service

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
)

func (s *Organizations) AddMember(ctx context.Context, actor rbac.Principal, email string, role rbac.Role) (model.Membership, error) {
	email, valid := auth.NormalizeEmail(email)
	if !valid || role.ID() == 0 {
		return model.Membership{}, auth.ErrValidation
	}
	var member model.Membership
	err := s.mutate(ctx, actor, model.MembershipAdded, []rbac.Permission{rbac.MembersManage, rbac.RolesAssign},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, org model.Organization, now time.Time) error {
			if !rbac.CanManage(p.Role, role) {
				return rbac.ErrForbidden
			}
			user, err := tx.ActiveAccount(ctx, email)
			if err != nil {
				return err
			}
			member, err = tx.MemberByUser(ctx, org.ID, user.ID)
			if err != nil && !errors.Is(err, rbac.ErrMembershipNotFound) {
				return err
			}
			action := model.MembershipAdded
			metadata := map[string]string{"new_role": string(role)}
			switch {
			case errors.Is(err, rbac.ErrMembershipNotFound):
				id, err := uuid.NewRandom()
				if err != nil {
					return err
				}
				member = model.Membership{ID: id, OrganizationID: org.ID, UserID: user.ID, Email: user.Email,
					DisplayName: user.DisplayName, Role: role, Status: model.MembershipActive, CreatedAt: now, UpdatedAt: now}
				if err := tx.InsertMember(ctx, member); err != nil {
					return err
				}
			case member.Status == model.MembershipActive:
				return rbac.ErrMembershipExists
			default:
				// Reactivation assigns a new authorized role to a former member.
				action = model.MembershipReactivated
				metadata["previous_role"] = string(member.Role)
				member.Role, member.Status, member.UpdatedAt = role, model.MembershipActive, monotonicTime(now, member.UpdatedAt)
				if err := tx.UpdateMember(ctx, member); err != nil {
					return err
				}
			}
			return s.writeAudit(ctx, tx, p.UserID, org.ID, action, "membership", member.ID, auditSuccess, metadata, now)
		})
	return member, err
}

func checkMemberManagement(actor rbac.Principal, member model.Membership) error {
	switch {
	case member.UserID == actor.UserID:
		return rbac.ErrForbidden
	case member.Role == rbac.Owner:
		return rbac.ErrOwnerProtected
	case !rbac.CanManage(actor.Role, member.Role):
		return rbac.ErrForbidden
	default:
		return nil
	}
}

func (s *Organizations) ChangeRole(ctx context.Context, actor rbac.Principal, memberID uuid.UUID, role rbac.Role) (model.Membership, error) {
	if role.ID() == 0 {
		return model.Membership{}, auth.ErrValidation
	}
	var member model.Membership
	err := s.mutate(ctx, actor, model.MembershipRoleChanged, []rbac.Permission{rbac.MembersManage, rbac.RolesAssign},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, org model.Organization, now time.Time) error {
			var err error
			member, err = tx.Member(ctx, org.ID, memberID)
			if err != nil {
				return err
			}
			if member.Status != model.MembershipActive {
				return rbac.ErrMembershipNotFound
			}
			if err := checkMemberManagement(p, member); err != nil {
				return err
			}
			if !rbac.CanManage(p.Role, role) {
				return rbac.ErrForbidden
			}
			if role == member.Role {
				return nil
			}
			previous := member.Role
			member.Role, member.UpdatedAt = role, monotonicTime(now, member.UpdatedAt)
			if err := tx.UpdateMember(ctx, member); err != nil {
				return err
			}
			return s.writeAudit(ctx, tx, p.UserID, org.ID, model.MembershipRoleChanged, "membership", member.ID, auditSuccess,
				map[string]string{"previous_role": string(previous), "new_role": string(role)}, now)
		})
	return member, err
}

func (s *Organizations) RemoveMember(ctx context.Context, actor rbac.Principal, memberID uuid.UUID) error {
	return s.mutate(ctx, actor, model.MembershipRemovedAction, []rbac.Permission{rbac.MembersManage},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, org model.Organization, now time.Time) error {
			member, err := tx.Member(ctx, org.ID, memberID)
			if err != nil {
				return err
			}
			if err := checkMemberManagement(p, member); err != nil {
				return err
			}
			if member.Status == model.MembershipRemoved {
				return nil
			}
			return s.remove(ctx, tx, p, member, model.MembershipRemovedAction, now)
		})
}

func (s *Organizations) Leave(ctx context.Context, actor rbac.Principal) error {
	return s.mutate(ctx, actor, model.MembershipLeft, nil,
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, org model.Organization, now time.Time) error {
			if p.Role == rbac.Owner {
				return rbac.ErrOwnerTransferRequired
			}
			member, err := tx.Member(ctx, org.ID, p.MembershipID)
			if err != nil {
				return err
			}
			return s.remove(ctx, tx, p, member, model.MembershipLeft, now)
		})
}

func (s *Organizations) remove(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal,
	member model.Membership, action string, now time.Time) error {
	member.Status, member.UpdatedAt = model.MembershipRemoved, monotonicTime(now, member.UpdatedAt)
	if err := tx.UpdateMember(ctx, member); err != nil {
		return err
	}
	return s.writeAudit(ctx, tx, p.UserID, member.OrganizationID, action, "membership", member.ID, auditSuccess,
		map[string]string{"previous_role": string(member.Role)}, now)
}

func (s *Organizations) Transfer(ctx context.Context, actor rbac.Principal, targetID uuid.UUID) (model.OwnershipTransfer, error) {
	var result model.OwnershipTransfer
	err := s.mutate(ctx, actor, model.OwnershipTransferred, []rbac.Permission{rbac.OwnershipTransfer},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, org model.Organization, now time.Time) error {
			if p.Role != rbac.Owner || p.MembershipID == targetID {
				return rbac.ErrForbidden
			}
			target, err := tx.Member(ctx, org.ID, targetID)
			if err != nil {
				return err
			}
			if target.Status != model.MembershipActive {
				return rbac.ErrMembershipNotFound
			}
			if err := tx.CheckActiveTarget(ctx, target.UserID); err != nil {
				return err
			}
			if !rbac.CanManage(p.Role, target.Role) {
				return rbac.ErrForbidden
			}
			owner, err := tx.Member(ctx, org.ID, p.MembershipID)
			if err != nil {
				return err
			}
			owner.Role, owner.UpdatedAt = rbac.Admin, monotonicTime(now, owner.UpdatedAt)
			if err := tx.UpdateMember(ctx, owner); err != nil {
				return err
			}
			target.Role, target.UpdatedAt = rbac.Owner, monotonicTime(now, target.UpdatedAt)
			if err := tx.UpdateMember(ctx, target); err != nil {
				return err
			}
			if err := tx.CheckOwner(ctx, org.ID); err != nil {
				return err
			}
			result = model.OwnershipTransfer{OrganizationID: org.ID, PreviousOwnerMembershipID: owner.ID, NewOwnerMembershipID: target.ID}
			return s.writeAudit(ctx, tx, p.UserID, org.ID, model.OwnershipTransferred, "organization", org.ID, auditSuccess,
				map[string]string{"previous_owner_membership_id": owner.ID.String(), "new_owner_membership_id": target.ID.String()}, now)
		})
	return result, err
}
