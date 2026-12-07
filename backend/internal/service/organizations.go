package service

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
)

type Organizations struct {
	repo    *repository.Organizations
	timeout time.Duration
}

func NewOrganizations(repo *repository.Organizations, timeout time.Duration) *Organizations {
	return &Organizations{repo: repo, timeout: timeout}
}

func (s *Organizations) Resolve(ctx context.Context, actor auth.Principal, id uuid.UUID) (rbac.Principal, model.Organization, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.Resolve(ctx, actor, id)
}

func (s *Organizations) List(ctx context.Context, actor auth.Principal) ([]model.Organization, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.List(ctx, actor.UserID)
}

func (s *Organizations) Members(ctx context.Context, orgID uuid.UUID) ([]model.Membership, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.Members(ctx, orgID)
}

func (s *Organizations) AuditEvents(ctx context.Context, orgID uuid.UUID, size int) ([]model.AuditEvent, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.AuditEvents(ctx, orgID, size)
}

func normalizeOrganizationName(name string) (string, bool) {
	if !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return "", false
	}
	return auth.NormalizeDisplayName(name)
}

func normalizeSlug(slug string) (string, bool) {
	if len(slug) < 3 || len(slug) > 63 || slug[0] == '-' || slug[len(slug)-1] == '-' || strings.Contains(slug, "--") {
		return "", false
	}
	for i := range len(slug) {
		c := slug[i]
		if c != '-' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return "", false
		}
	}
	return strings.ToLower(slug), true
}

func (s *Organizations) Create(ctx context.Context, actor auth.Principal, name, slug string) (model.Organization, error) {
	name, nameOK := normalizeOrganizationName(name)
	slug, slugOK := normalizeSlug(slug)
	if !nameOK || !slugOK {
		return model.Organization{}, auth.ErrValidation
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var org model.Organization
	err := s.repo.Transact(ctx, func(tx *repository.OrganizationTx) error {
		if err := tx.CheckActor(ctx, actor); err != nil {
			return err
		}
		now, err := tx.Now(ctx)
		if err != nil {
			return err
		}
		orgID, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		memberID, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		org = model.Organization{ID: orgID, Name: name, Slug: slug, Status: model.OrganizationActive,
			CreatedBy: actor.UserID, Role: rbac.Owner, CreatedAt: now, UpdatedAt: now}
		if err := tx.InsertOrganization(ctx, org); err != nil {
			return err
		}
		owner := model.Membership{ID: memberID, OrganizationID: orgID, UserID: actor.UserID, Role: rbac.Owner,
			CreatedAt: now, UpdatedAt: now}
		if err := tx.InsertMember(ctx, owner); err != nil {
			return err
		}
		if err := tx.CheckOwner(ctx, orgID); err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, actor.UserID, orgID, model.OrganizationCreated, "organization", orgID,
			auditSuccess, map[string]string{"owner_membership_id": memberID.String()}, now)
	})
	return org, err
}

type OrganizationUpdate struct {
	Name *string
	Slug *string
}

func (s *Organizations) Update(ctx context.Context, actor rbac.Principal, update OrganizationUpdate) (model.Organization, error) {
	var name, slug string
	var valid bool
	if update.Name != nil {
		if name, valid = normalizeOrganizationName(*update.Name); !valid {
			return model.Organization{}, auth.ErrValidation
		}
	}
	if update.Slug != nil {
		if slug, valid = normalizeSlug(*update.Slug); !valid {
			return model.Organization{}, auth.ErrValidation
		}
	}
	if update.Name == nil && update.Slug == nil {
		return model.Organization{}, auth.ErrValidation
	}
	var org model.Organization
	err := s.mutate(ctx, actor, model.OrganizationUpdated, []rbac.Permission{rbac.OrganizationUpdate},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, current model.Organization, now time.Time) error {
			org = current
			metadata := make(map[string]string)
			if update.Name != nil && name != org.Name {
				metadata["previous_name"], metadata["new_name"] = org.Name, name
				org.Name = name
			}
			if update.Slug != nil && slug != org.Slug {
				metadata["previous_slug"], metadata["new_slug"] = org.Slug, slug
				org.Slug = slug
			}
			if len(metadata) == 0 {
				return nil
			}
			org.UpdatedAt = monotonicTime(now, org.UpdatedAt)
			if err := tx.UpdateOrganization(ctx, org); err != nil {
				return err
			}
			return s.writeAudit(ctx, tx, p.UserID, org.ID, model.OrganizationUpdated, "organization", org.ID, auditSuccess, metadata, now)
		})
	return org, err
}

func (s *Organizations) Delete(ctx context.Context, actor rbac.Principal) error {
	return s.mutate(ctx, actor, model.OrganizationDeletedAction, []rbac.Permission{rbac.OrganizationDelete},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, org model.Organization, now time.Time) error {
			if p.Role != rbac.Owner {
				return rbac.ErrForbidden
			}
			if err := tx.DeleteOrganization(ctx, org.ID, monotonicTime(now, org.UpdatedAt)); err != nil {
				return err
			}
			return s.writeAudit(ctx, tx, p.UserID, org.ID, model.OrganizationDeletedAction, "organization", org.ID, auditSuccess, nil, now)
		})
}

// mutate reauthorizes under the organization lock and holds the actor account
// and session locks through commit. Status and membership writes that acquire
// those locks first are visible to reauthorization. A request that acquires the
// locks first may commit before a competing revocation or membership change.
func (s *Organizations) mutate(ctx context.Context, actor rbac.Principal, action string, required []rbac.Permission,
	operation func(context.Context, *repository.OrganizationTx, rbac.Principal, model.Organization, time.Time) error) error {
	dbCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	identity := auth.Principal{UserID: actor.UserID, SessionID: actor.SessionID}
	err := s.repo.Transact(dbCtx, func(tx *repository.OrganizationTx) error {
		if err := tx.Lock(dbCtx, actor.OrganizationID); err != nil {
			return err
		}
		p, org, err := tx.Resolve(dbCtx, identity, actor.OrganizationID)
		if err != nil {
			return err
		}
		if err := tx.CheckActor(dbCtx, identity); err != nil {
			return err
		}
		if !p.Allows(required...) {
			return rbac.ErrForbidden
		}
		now, err := tx.Now(dbCtx)
		if err != nil {
			return err
		}
		return operation(dbCtx, tx, p, org, now)
	})
	if errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrOrganizationInactive) ||
		errors.Is(err, rbac.ErrOwnerProtected) || errors.Is(err, rbac.ErrOwnerTransferRequired) {
		s.AuditDenial(ctx, identity, actor.OrganizationID, action)
	}
	return err
}

func monotonicTime(now, previous time.Time) time.Time {
	if now.Before(previous) {
		return previous
	}
	return now
}

const auditSuccess = "SUCCESS"

func (s *Organizations) writeAudit(ctx context.Context, tx *repository.OrganizationTx, actorID, orgID uuid.UUID,
	action, resourceType string, resourceID uuid.UUID, outcome string, metadata map[string]string, now time.Time) error {
	eventID, err := uuid.NewRandom()
	if err == nil {
		event := model.AuditEvent{
			ID: eventID, OrganizationID: orgID, ActorUserID: actorID, Action: action, ResourceType: resourceType,
			ResourceID: resourceID.String(), Outcome: outcome, CreatedAt: now,
		}
		if metadata != nil {
			event.Metadata, err = json.Marshal(metadata)
		}
		if err == nil {
			err = tx.InsertAudit(ctx, event)
		}
	}
	if err != nil && outcome == auditSuccess {
		logAuditError(ctx, action, outcome, err)
	}
	return err
}

// AuditDenial coalesces denials to one event per organization and mutation
// action per rolling hour. No foreign target identifiers are recorded.
func (s *Organizations) AuditDenial(ctx context.Context, actor auth.Principal, orgID uuid.UUID, action string) {
	ctx, cancel := context.WithTimeout(ctx, min(s.timeout, time.Second))
	defer cancel()
	err := s.repo.Transact(ctx, func(tx *repository.OrganizationTx) error {
		if err := tx.Lock(ctx, orgID); err != nil {
			return err
		}
		_, _, err := tx.Resolve(ctx, actor, orgID)
		if err != nil && !errors.Is(err, rbac.ErrOrganizationInactive) {
			return err
		}
		if err := tx.CheckActor(ctx, actor); err != nil {
			return err
		}
		recent, err := tx.RecentDenial(ctx, orgID, action)
		if err != nil || recent {
			return err
		}
		now, err := tx.Now(ctx)
		if err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, actor.UserID, orgID, action, "organization", orgID, "DENIED", nil, now)
	})
	if err != nil && !errors.Is(err, rbac.ErrOrganizationNotFound) &&
		!errors.Is(err, auth.ErrUnauthenticated) {
		logAuditError(ctx, action, "DENIED", err)
	}
}

func logAuditError(ctx context.Context, action, outcome string, err error) {
	fields := []any{"action", action, "outcome", outcome}
	var storage *auth.StorageError
	if errors.As(err, &storage) {
		fields = append(fields, "storage_operation", storage.Operation, "oracle_code", storage.OracleCode, "error_type", storage.Kind)
	}
	slog.ErrorContext(ctx, "organization audit persistence failed", fields...)
}
