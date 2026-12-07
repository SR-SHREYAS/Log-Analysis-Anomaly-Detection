package service

import (
	"context"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/google/uuid"
)

type IssuedAPIKey struct {
	Key    model.APIKey `json:"api_key"`
	Secret string       `json:"secret"`
}

func (s *Organizations) APIKeys(ctx context.Context, org uuid.UUID) ([]model.APIKey, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.APIKeys(ctx, org)
}

func issueAPIKey(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, name string, expires *time.Time, now time.Time) (IssuedAPIKey, error) {
	if expires != nil {
		utc := expires.UTC().Truncate(time.Microsecond)
		if !utc.After(now) {
			return IssuedAPIKey{}, auth.ErrValidation
		}
		expires = &utc
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return IssuedAPIKey{}, err
	}
	secret, prefix, digest, err := auth.GenerateAPIKey()
	if err != nil {
		return IssuedAPIKey{}, err
	}
	k := model.APIKey{ID: id, OrganizationID: p.OrganizationID, Name: name, Prefix: prefix, Status: model.APIKeyActive,
		CreatedBy: p.UserID, CreatedAt: now, UpdatedAt: now, ExpiresAt: expires}
	if err = tx.InsertAPIKey(ctx, k, digest); err != nil {
		return IssuedAPIKey{}, err
	}
	return IssuedAPIKey{Key: k, Secret: secret}, nil
}

func (s *Organizations) CreateAPIKey(ctx context.Context, p rbac.Principal, name string, expires *time.Time) (IssuedAPIKey, error) {
	name, valid := normalizeOrganizationName(name)
	if !valid {
		return IssuedAPIKey{}, auth.ErrValidation
	}
	var result IssuedAPIKey
	err := s.mutate(ctx, p, model.APIKeyCreated, []rbac.Permission{rbac.APIKeysManage},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, _ model.Organization, now time.Time) error {
			issued, err := issueAPIKey(ctx, tx, p, name, expires, now)
			if err != nil {
				return err
			}
			result = issued
			return s.writeAudit(ctx, tx, p.UserID, p.OrganizationID, model.APIKeyCreated, "api_key", issued.Key.ID, auditSuccess, nil, now)
		})
	if err != nil {
		return IssuedAPIKey{}, err
	}
	return result, nil
}

func (s *Organizations) RevokeAPIKey(ctx context.Context, p rbac.Principal, id uuid.UUID) error {
	return s.mutate(ctx, p, model.APIKeyRevokedAction, []rbac.Permission{rbac.APIKeysManage},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, _ model.Organization, now time.Time) error {
			k, err := tx.APIKey(ctx, p.OrganizationID, id)
			if err != nil || k.Status == model.APIKeyRevoked {
				return err
			}
			if err = tx.RevokeAPIKey(ctx, k, now); err != nil {
				return err
			}
			return s.writeAudit(ctx, tx, p.UserID, p.OrganizationID, model.APIKeyRevokedAction, "api_key", id, auditSuccess, nil, now)
		})
}

func (s *Organizations) RotateAPIKey(ctx context.Context, p rbac.Principal, id uuid.UUID) (IssuedAPIKey, error) {
	var result IssuedAPIKey
	err := s.mutate(ctx, p, model.APIKeyRotated, []rbac.Permission{rbac.APIKeysManage},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, _ model.Organization, now time.Time) error {
			k, err := tx.APIKey(ctx, p.OrganizationID, id)
			if err != nil {
				return err
			}
			if k.Status != model.APIKeyActive || (k.ExpiresAt != nil && !k.ExpiresAt.After(now)) {
				return auth.ErrAPIKeyInactive
			}
			if err = tx.RevokeAPIKey(ctx, k, now); err != nil {
				return err
			}
			result, err = issueAPIKey(ctx, tx, p, k.Name, k.ExpiresAt, now)
			if err != nil {
				return err
			}
			return s.writeAudit(ctx, tx, p.UserID, p.OrganizationID, model.APIKeyRotated, "api_key", id, auditSuccess,
				map[string]string{"replacement_api_key_id": result.Key.ID.String()}, now)
		})
	if err != nil {
		return IssuedAPIKey{}, err
	}
	return result, nil
}
