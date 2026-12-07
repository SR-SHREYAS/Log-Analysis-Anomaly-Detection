package repository

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
)

func (t *OrganizationTx) InsertAudit(ctx context.Context, e model.AuditEvent) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO audit_events
		(event_id, organization_id, actor_user_id, action, resource_type, resource_id, outcome, metadata, created_at)
		VALUES (:id, :org_id, :actor, :action, :resource_type, :resource_id, :outcome, TO_CLOB(:metadata), :created_at)`,
		e.ID[:], e.OrganizationID[:], e.ActorUserID[:], e.Action, e.ResourceType, e.ResourceID, e.Outcome,
		string(e.Metadata), timestamp(e.CreatedAt))
	return authDBError("insert organization audit event", err)
}

// The organization lock serializes the check and insert across API instances.
func (t *OrganizationTx) RecentDenial(ctx context.Context, orgID uuid.UUID, action string) (bool, error) {
	var count int
	err := t.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE organization_id = :org_id
		AND action = :action AND outcome = 'DENIED' AND created_at > `+authNow+` - INTERVAL '1' HOUR AND ROWNUM <= 1`,
		orgID[:], action).Scan(&count)
	return count > 0, authDBError("check organization denial limit", err)
}

func (r *Organizations) AuditEvents(ctx context.Context, orgID uuid.UUID, limit int) ([]model.AuditEvent, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT * FROM (
		SELECT event_id, organization_id, actor_user_id, action, resource_type, resource_id, outcome, metadata, created_at
		FROM audit_events WHERE organization_id = :org_id ORDER BY created_at DESC, event_id DESC
	) WHERE ROWNUM <= :row_limit`, orgID[:], limit)
	if err != nil {
		return nil, authDBError("list organization audit events", err)
	}
	defer rows.Close()
	events := make([]model.AuditEvent, 0)
	for rows.Next() {
		var event model.AuditEvent
		metadata := clobScanner{ctx: ctx}
		if err := rows.Scan(&event.ID, &event.OrganizationID, &event.ActorUserID, &event.Action,
			&event.ResourceType, &event.ResourceID, &event.Outcome, &metadata, &event.CreatedAt); err != nil {
			return nil, authDBError("read organization audit event", err)
		}
		if metadata.Valid {
			var object map[string]json.RawMessage
			if json.Unmarshal([]byte(metadata.String), &object) != nil || object == nil {
				return nil, rbac.ErrInconsistent
			}
			event.Metadata = json.RawMessage(metadata.String)
		}
		events = append(events, event)
	}
	return events, authDBError("iterate organization audit events", rows.Err())
}
