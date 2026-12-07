package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/webmorph"
)

type preferenceReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func preferences(ctx context.Context, q preferenceReader, p rbac.Principal) (webmorph.Preferences, error) {
	result := webmorph.DefaultPreferences()
	pinned, hidden := clobScanner{ctx: ctx}, clobScanner{ctx: ctx}
	var updated time.Time
	err := q.QueryRowContext(ctx, `SELECT adaptive_enabled,density,reduced_motion,high_contrast,
        pinned_components,hidden_components,revision,updated_at FROM webmorph_preferences
        WHERE user_id = :user_id AND organization_id = :org_id`, p.UserID[:], p.OrganizationID[:]).
		Scan(&result.AdaptiveEnabled, &result.Density, &result.ReducedMotion, &result.HighContrast, &pinned, &hidden, &result.Revision, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return webmorph.DefaultPreferences(), nil
	}
	if err != nil {
		return result, authDBError("read Webmorph preferences", err)
	}
	updated = updated.UTC()
	result.UpdatedAt = &updated
	if json.Unmarshal([]byte(pinned.String), &result.Pinned) != nil || json.Unmarshal([]byte(hidden.String), &result.Hidden) != nil ||
		result.Pinned == nil || result.Hidden == nil {
		return result, rbac.ErrInconsistent
	}
	return result, nil
}

func (r *Organizations) Preferences(ctx context.Context, p rbac.Principal) (webmorph.Preferences, error) {
	return preferences(ctx, r.db, p)
}

func (t *OrganizationTx) Preferences(ctx context.Context, p rbac.Principal) (webmorph.Preferences, error) {
	return preferences(ctx, t.tx, p)
}

func intFlag(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (t *OrganizationTx) SetPreferences(ctx context.Context, p rbac.Principal, data webmorph.Preferences) error {
	pinned, err := json.Marshal(data.Pinned)
	if err != nil {
		return err
	}
	hidden, err := json.Marshal(data.Hidden)
	if err != nil {
		return err
	}
	fields := []any{intFlag(data.AdaptiveEnabled), data.Density, intFlag(data.ReducedMotion), intFlag(data.HighContrast),
		string(pinned), string(hidden), data.Revision, timestamp(*data.UpdatedAt), p.UserID[:], p.OrganizationID[:]}
	var result sql.Result
	if data.Revision == 1 {
		result, err = t.tx.ExecContext(ctx, `INSERT INTO webmorph_preferences
            (adaptive_enabled,density,reduced_motion,high_contrast,pinned_components,hidden_components,revision,updated_at,user_id,organization_id)
            VALUES (:adaptive,:density,:motion,:contrast,TO_CLOB(:pinned),TO_CLOB(:hidden),:revision,:updated,:user_id,:org_id)`, fields...)
	} else {
		result, err = t.tx.ExecContext(ctx, `UPDATE webmorph_preferences
            SET adaptive_enabled = :adaptive,density = :density,reduced_motion = :motion,high_contrast = :contrast,
            pinned_components = TO_CLOB(:pinned),hidden_components = TO_CLOB(:hidden),revision = :revision,updated_at = :updated
            WHERE user_id = :user_id AND organization_id = :org_id AND revision = :previous`, append(fields, data.Revision-1)...)
	}
	return requireOne("write Webmorph preferences", result, err)
}

func (r *Organizations) Feedback(ctx context.Context, p rbac.Principal, intent webmorph.Intent) (map[webmorph.ComponentID]webmorph.Feedback, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT component_id,positive_count,negative_count,interaction_count
        FROM webmorph_feedback WHERE user_id = :user_id AND organization_id = :org_id AND intent = :intent`, p.UserID[:], p.OrganizationID[:], string(intent))
	if err != nil {
		return nil, authDBError("query Webmorph feedback", err)
	}
	defer rows.Close()
	result := make(map[webmorph.ComponentID]webmorph.Feedback)
	for rows.Next() {
		var id webmorph.ComponentID
		var counts webmorph.Feedback
		if err := rows.Scan(&id, &counts.Helpful, &counts.Unhelpful, &counts.Interactions); err != nil {
			return nil, authDBError("scan Webmorph feedback", err)
		}
		result[id] = counts
	}
	return result, authDBError("iterate Webmorph feedback", rows.Err())
}

func (t *OrganizationTx) AddFeedback(ctx context.Context, p rbac.Principal, req webmorph.FeedbackRequest, now time.Time) error {
	ids := []any{p.UserID[:], p.OrganizationID[:], string(req.Intent), string(req.ComponentID)}
	var updated time.Time
	err := t.tx.QueryRowContext(ctx, `SELECT updated_at FROM webmorph_feedback
        WHERE user_id = :user_id AND organization_id = :org_id AND intent = :intent AND component_id = :component`, ids...).Scan(&updated)
	if !errors.Is(err, sql.ErrNoRows) && err != nil {
		return authDBError("read Webmorph feedback time", err)
	}
	if err == nil && now.Sub(updated) < time.Second {
		return webmorph.ErrFeedbackLimited
	}
	helpful := intFlag(req.Signal == webmorph.Helpful)
	unhelpful := intFlag(req.Signal == webmorph.NotHelpful || req.Signal == webmorph.Dismissed)
	interactions := intFlag(req.Signal == webmorph.Opened || req.Signal == webmorph.Dismissed)
	fields := append([]any{helpful, unhelpful, interactions, timestamp(now)}, ids...)
	var result sql.Result
	if errors.Is(err, sql.ErrNoRows) {
		result, err = t.tx.ExecContext(ctx, `INSERT INTO webmorph_feedback
            (positive_count,negative_count,interaction_count,updated_at,user_id,organization_id,intent,component_id)
            VALUES (:positive,:negative,:interactions,:updated,:user_id,:org_id,:intent,:component)`, fields...)
	} else {
		result, err = t.tx.ExecContext(ctx, `UPDATE webmorph_feedback
            SET positive_count = LEAST(1000,positive_count+:positive),negative_count = LEAST(1000,negative_count+:negative),
                interaction_count = LEAST(1000,interaction_count+:interactions),updated_at = :updated
            WHERE user_id = :user_id AND organization_id = :org_id AND intent = :intent AND component_id = :component`, fields...)
	}
	return requireOne("write Webmorph feedback", result, err)
}

func (t *OrganizationTx) ClearFeedback(ctx context.Context, p rbac.Principal) error {
	_, err := t.tx.ExecContext(ctx, `DELETE FROM webmorph_feedback WHERE user_id = :user_id AND organization_id = :org_id`, p.UserID[:], p.OrganizationID[:])
	return authDBError("clear Webmorph feedback", err)
}
