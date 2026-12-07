package webmorph

import (
	"errors"
	"slices"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
)

var ErrPreferenceConflict = errors.New("preference revision conflict")
var ErrFeedbackLimited = errors.New("feedback signal rate limited")

type PreferencePatch struct {
	AdaptiveEnabled *bool          `json:"adaptive_enabled"`
	Density         *string        `json:"density"`
	ReducedMotion   *bool          `json:"reduced_motion"`
	HighContrast    *bool          `json:"high_contrast"`
	Pinned          *[]ComponentID `json:"pinned_components"`
	Hidden          *[]ComponentID `json:"hidden_components"`
	Revision        *int64         `json:"revision"`
}

func (r *Registry) UpdatePreferences(p Preferences, patch PreferencePatch) (Preferences, error) {
	if patch.Revision == nil || *patch.Revision < 0 ||
		(patch.AdaptiveEnabled == nil && patch.Density == nil && patch.ReducedMotion == nil &&
			patch.HighContrast == nil && patch.Pinned == nil && patch.Hidden == nil) {
		return p, auth.ErrValidation
	}
	if *patch.Revision != p.Revision {
		return p, ErrPreferenceConflict
	}
	if patch.AdaptiveEnabled != nil {
		p.AdaptiveEnabled = *patch.AdaptiveEnabled
	}
	if patch.Density != nil {
		p.Density = *patch.Density
	}
	if patch.ReducedMotion != nil {
		p.ReducedMotion = *patch.ReducedMotion
	}
	if patch.HighContrast != nil {
		p.HighContrast = *patch.HighContrast
	}
	if patch.Pinned != nil {
		p.Pinned = *patch.Pinned
	}
	if patch.Hidden != nil {
		p.Hidden = *patch.Hidden
	}
	if !validDensity(p.Density) || len(p.Pinned) > 19 || len(p.Hidden) > 19 {
		return p, auth.ErrValidation
	}
	seen := make(map[ComponentID]bool, len(p.Pinned)+len(p.Hidden))
	for _, list := range [][]ComponentID{p.Pinned, p.Hidden} {
		for _, id := range list {
			if _, ok := r.Component(id); !ok || seen[id] {
				return p, auth.ErrValidation
			}
			seen[id] = true
		}
	}
	p.Pinned, p.Hidden = slices.Clone(p.Pinned), slices.Clone(p.Hidden)
	return p, nil
}

type FeedbackSignal string

const (
	Helpful    FeedbackSignal = "HELPFUL"
	NotHelpful FeedbackSignal = "NOT_HELPFUL"
	Opened     FeedbackSignal = "OPENED"
	Dismissed  FeedbackSignal = "DISMISSED"
)

func (s FeedbackSignal) Valid() bool {
	return s == Helpful || s == NotHelpful || s == Opened || s == Dismissed
}

type FeedbackRequest struct {
	Intent      Intent         `json:"intent"`
	ComponentID ComponentID    `json:"component_id"`
	Signal      FeedbackSignal `json:"signal"`
}
