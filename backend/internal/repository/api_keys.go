package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/google/uuid"
)

const apiKeyColumns = "api_key_id, organization_id, name, key_prefix, status, created_by, created_at, updated_at, expires_at, last_used_at, revoked_at"

func scanAPIKey(row interface{ Scan(...any) error }) (model.APIKey, error) {
	var k model.APIKey
	err := row.Scan(&k.ID, &k.OrganizationID, &k.Name, &k.Prefix, &k.Status, &k.CreatedBy, &k.CreatedAt, &k.UpdatedAt, &k.ExpiresAt, &k.LastUsedAt, &k.RevokedAt)
	k.CreatedAt, k.UpdatedAt = k.CreatedAt.UTC(), k.UpdatedAt.UTC()
	for _, value := range []*time.Time{k.ExpiresAt, k.LastUsedAt, k.RevokedAt} {
		if value != nil {
			*value = value.UTC()
		}
	}
	return k, err
}

func (r *Organizations) APIKeys(ctx context.Context, org uuid.UUID) ([]model.APIKey, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+apiKeyColumns+" FROM api_keys WHERE organization_id = :org ORDER BY created_at DESC, api_key_id DESC", org[:])
	if err != nil {
		return nil, authDBError("list API keys", err)
	}
	defer rows.Close()
	result := make([]model.APIKey, 0)
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, authDBError("scan API key", err)
		}
		result = append(result, k)
	}
	return result, authDBError("iterate API keys", rows.Err())
}

func (t *OrganizationTx) APIKey(ctx context.Context, org, id uuid.UUID) (model.APIKey, error) {
	k, err := scanAPIKey(t.tx.QueryRowContext(ctx, "SELECT "+apiKeyColumns+" FROM api_keys WHERE organization_id = :org AND api_key_id = :id FOR UPDATE", org[:], id[:]))
	if errors.Is(err, sql.ErrNoRows) {
		return k, auth.ErrAPIKeyNotFound
	}
	return k, authDBError("read API key", err)
}

func (t *OrganizationTx) InsertAPIKey(ctx context.Context, k model.APIKey, digest [32]byte) error {
	var expires any
	if k.ExpiresAt != nil {
		expires = timestamp(*k.ExpiresAt)
	}
	_, err := t.tx.ExecContext(ctx, `INSERT INTO api_keys (api_key_id, organization_id, name, key_prefix, key_hash, status, created_by, created_at, updated_at, expires_at)
        VALUES (:id,:org,:name,:prefix,:hash,'ACTIVE',:actor,:created,:updated,:expires)`,
		k.ID[:], k.OrganizationID[:], k.Name, k.Prefix, digest[:], k.CreatedBy[:], timestamp(k.CreatedAt), timestamp(k.UpdatedAt), expires)
	return authDBError("insert API key", err)
}

func (t *OrganizationTx) RevokeAPIKey(ctx context.Context, k model.APIKey, now time.Time) error {
	// Re-read the current timestamp fields in the write in case an ingestion
	// touch completed while the management transaction was taking locks.
	result, err := t.tx.ExecContext(ctx, `UPDATE api_keys
        SET updated_at = GREATEST(updated_at,NVL(last_used_at,created_at),:updated),
            revoked_at = GREATEST(updated_at,NVL(last_used_at,created_at),:revoked), status = 'REVOKED'
        WHERE organization_id = :org AND api_key_id = :id AND status = 'ACTIVE'`,
		timestamp(now), timestamp(now), k.OrganizationID[:], k.ID[:])
	return requireOne("revoke API key", result, err)
}

type IngestionKeys struct{ db *sql.DB }

func NewIngestionKeys(db *sql.DB) *IngestionKeys { return &IngestionKeys{db} }

func (r *IngestionKeys) Ready(ctx context.Context) error {
	rows, err := r.db.QueryContext(ctx, `SELECT k.key_hash,k.last_used_at,o.status FROM api_keys k
        JOIN organizations o ON o.organization_id = k.organization_id WHERE 1 = 0`)
	if err != nil {
		return authDBError("check ingestion authorization schema", err)
	}
	return authDBError("close ingestion readiness results", rows.Close())
}

func (r *IngestionKeys) Authenticate(ctx context.Context, digest [32]byte, touchSeconds int) (model.IngestionIdentity, bool, error) {
	var ids model.IngestionIdentity
	var status string
	var touch int
	err := r.db.QueryRowContext(ctx, `SELECT k.organization_id,k.api_key_id,o.status,
        CASE WHEN k.last_used_at IS NULL OR k.last_used_at <= `+authNow+` - NUMTODSINTERVAL(:seconds,'SECOND') THEN 1 ELSE 0 END
        FROM api_keys k JOIN organizations o ON o.organization_id = k.organization_id
        WHERE k.key_hash = :digest AND k.status = 'ACTIVE' AND (k.expires_at IS NULL OR k.expires_at > `+authNow+`) `,
		touchSeconds, digest[:]).Scan(&ids.OrganizationID, &ids.APIKeyID, &status, &touch)
	if errors.Is(err, sql.ErrNoRows) {
		return ids, false, auth.ErrInvalidAPIKey
	}
	if err != nil {
		return ids, false, authDBError("authenticate ingestion key", err)
	}
	if status != model.OrganizationActive {
		return ids, false, rbac.ErrOrganizationInactive
	}
	return ids, touch == 1, nil
}

func (r *IngestionKeys) Touch(ctx context.Context, ids model.IngestionIdentity, touchSeconds int) error {
	_, err := r.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = GREATEST(created_at,`+authNow+`)
        WHERE organization_id = :org AND api_key_id = :id AND status = 'ACTIVE'
        AND (last_used_at IS NULL OR last_used_at <= `+authNow+` - NUMTODSINTERVAL(:seconds,'SECOND'))`,
		ids.OrganizationID[:], ids.APIKeyID[:], touchSeconds)
	return authDBError("touch ingestion key", err)
}
