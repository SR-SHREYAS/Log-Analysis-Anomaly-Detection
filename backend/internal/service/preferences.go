package service

import (
	"context"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/webmorph"
)

func (s *Organizations) Preferences(ctx context.Context, p rbac.Principal) (webmorph.Preferences, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.Preferences(ctx, p)
}

func (s *Organizations) Feedback(ctx context.Context, p rbac.Principal, intent webmorph.Intent) (map[webmorph.ComponentID]webmorph.Feedback, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.repo.Feedback(ctx, p, intent)
}

func (s *Organizations) PatchPreferences(ctx context.Context, p rbac.Principal, registry *webmorph.Registry,
	patch webmorph.PreferencePatch) (webmorph.Preferences, error) {
	var result webmorph.Preferences
	err := s.mutate(ctx, p, "webmorph.preferences.updated", []rbac.Permission{rbac.PreferencesManage},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, _ model.Organization, now time.Time) error {
			current, err := tx.Preferences(ctx, p)
			if err != nil {
				return err
			}
			result, err = registry.UpdatePreferences(current, patch)
			if err != nil {
				return err
			}
			for _, updated := range []*[]webmorph.ComponentID{patch.Pinned, patch.Hidden} {
				if updated == nil {
					continue
				}
				for _, id := range *updated {
					component, _ := registry.Component(id)
					if !p.Allows(component.Permissions...) {
						return rbac.ErrForbidden
					}
				}
			}
			result.Revision, result.UpdatedAt = current.Revision+1, &now
			return tx.SetPreferences(ctx, p, result)
		})
	return result, err
}

func (s *Organizations) AddFeedback(ctx context.Context, p rbac.Principal, registry *webmorph.Registry, req webmorph.FeedbackRequest) error {
	component, found := registry.Component(req.ComponentID)
	if !found || !req.Intent.Valid() || !req.Signal.Valid() {
		return auth.ErrValidation
	}
	if _, ok := component.Relevance[req.Intent]; !ok {
		return auth.ErrValidation
	}
	return s.mutate(ctx, p, "webmorph.feedback", []rbac.Permission{rbac.PreferencesManage, rbac.WebmorphUse},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, _ model.Organization, now time.Time) error {
			if !req.Intent.Allowed(p) || !p.Allows(component.Permissions...) {
				return rbac.ErrForbidden
			}
			return tx.AddFeedback(ctx, p, req, now)
		})
}

func (s *Organizations) ResetPreferences(ctx context.Context, p rbac.Principal) (webmorph.Preferences, error) {
	var result webmorph.Preferences
	err := s.mutate(ctx, p, "webmorph.preferences.reset", []rbac.Permission{rbac.PreferencesManage},
		func(ctx context.Context, tx *repository.OrganizationTx, p rbac.Principal, _ model.Organization, now time.Time) error {
			current, err := tx.Preferences(ctx, p)
			if err != nil {
				return err
			}
			result = webmorph.DefaultPreferences()
			result.Revision, result.UpdatedAt = current.Revision+1, &now
			if err := tx.SetPreferences(ctx, p, result); err != nil {
				return err
			}
			return tx.ClearFeedback(ctx, p)
		})
	return result, err
}
