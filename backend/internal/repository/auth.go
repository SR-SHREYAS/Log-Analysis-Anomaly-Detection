package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sijms/go-ora/v3/network"
	"github.com/sijms/go-ora/v3/types"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

const authNow = "CAST(SYSTIMESTAMP AT TIME ZONE '+00:00' AS TIMESTAMP(6) WITH TIME ZONE)"
const userColumns = "user_id, email, display_name, status, created_at, updated_at, last_login_at"
const sessionColumns = "s.session_id, s.user_id, s.created_at, s.expires_at, s.last_seen_at, s.revoked_at"
const activeSession = "s.revoked_at IS NULL AND s.expires_at > " + authNow

type Auth struct {
	db *sql.DB
}

func NewAuth(db *sql.DB) *Auth {
	return &Auth{db: db}
}

func (r *Auth) CreateUser(ctx context.Context, user model.User) (model.User, error) {
	if err := r.db.QueryRowContext(ctx, "SELECT "+authNow+" FROM dual").Scan(&user.CreatedAt); err != nil {
		return model.User{}, authDBError("read creation time", err)
	}
	user.UpdatedAt = user.CreatedAt
	_, err := r.db.ExecContext(ctx, `INSERT INTO users
		(user_id, email, password_hash, display_name, status, created_at, updated_at)
		VALUES (:id, :email, :password_hash, :display_name, :status, :created_at, :updated_at)`,
		user.ID[:], user.Email, user.PasswordHash, user.DisplayName, user.Status,
		timestamp(user.CreatedAt), timestamp(user.UpdatedAt))
	var oracle *network.OracleError
	if errors.As(err, &oracle) && oracle.ErrCode == 1 &&
		strings.Contains(strings.ToUpper(oracle.Error()), ".USERS_EMAIL_UK)") {
		return model.User{}, auth.ErrEmailExists
	}
	return user, authDBError("insert user", err)
}

func (r *Auth) FindUserByEmail(ctx context.Context, email string) (model.User, error) {
	row := r.db.QueryRowContext(ctx, "SELECT "+userColumns+", password_hash FROM users WHERE email = :email", email)
	return readUser(row, true)
}

func (r *Auth) FindUserByID(ctx context.Context, id uuid.UUID) (model.User, error) {
	row := r.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE user_id = :id", id[:])
	return readUser(row, false)
}

func readUser(row *sql.Row, includeHash bool) (model.User, error) {
	var user model.User
	fields := []any{&user.ID, &user.Email, &user.DisplayName, &user.Status, &user.CreatedAt, &user.UpdatedAt, &user.LastLoginAt}
	if includeHash {
		fields = append(fields, &user.PasswordHash)
	}
	err := row.Scan(fields...)
	if errors.Is(err, sql.ErrNoRows) {
		return model.User{}, err
	}
	return user, authDBError("select user", err)
}

// SaveLogin serializes successful logins and logout-all on the account row.
// Re-read after acquiring the lock to detect status or credential changes during hashing.
func (r *Auth) SaveLogin(ctx context.Context, userID uuid.UUID, verifiedHash, replacementHash string,
	sessionID uuid.UUID, tokenHash auth.TokenHash, ttl time.Duration) (model.User, time.Time, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return model.User{}, time.Time{}, authDBError("begin login", err)
	}
	defer tx.Rollback()

	if err := lockUser(ctx, tx, userID); err != nil {
		return model.User{}, time.Time{}, err
	}
	user, err := readUser(tx.QueryRowContext(ctx,
		"SELECT "+userColumns+", password_hash FROM users WHERE user_id = :id", userID[:]), true)
	if err != nil {
		return model.User{}, time.Time{}, err
	}
	if user.Status != model.UserActive || user.PasswordHash != verifiedHash {
		return model.User{}, time.Time{}, auth.ErrInvalidCredentials
	}

	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT "+authNow+" FROM dual").Scan(&now); err != nil {
		return model.User{}, time.Time{}, authDBError("read login time", err)
	}
	now = now.UTC()
	expires := now.Add(ttl.Truncate(time.Microsecond))
	if now.After(user.UpdatedAt) {
		user.UpdatedAt = now
	}
	if now.Before(user.CreatedAt) || now.Before(user.LastLoginAt.Time) {
		return model.User{}, time.Time{}, fmt.Errorf("%w: Oracle clock precedes stored login metadata", auth.ErrUnavailable)
	}
	user.LastLoginAt = sql.NullTime{Time: now, Valid: true}
	if replacementHash == "" {
		replacementHash = user.PasswordHash
	}
	_, err = tx.ExecContext(ctx, `UPDATE users SET last_login_at = :last_login_at,
		updated_at = GREATEST(updated_at, :updated_at), password_hash = :password_hash WHERE user_id = :id`,
		timestamp(now), timestamp(now), replacementHash, userID[:])
	if err != nil {
		return model.User{}, time.Time{}, authDBError("update successful login", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO sessions
		(session_id, user_id, token_hash, created_at, expires_at, last_seen_at)
		VALUES (:id, :user_id, :token_hash, :created_at, :expires_at, :last_seen_at)`,
		sessionID[:], userID[:], tokenHash[:], timestamp(now), timestamp(expires), timestamp(now))
	if err != nil {
		return model.User{}, time.Time{}, authDBError("insert session", err)
	}
	if err := tx.Commit(); err != nil {
		return model.User{}, time.Time{}, authDBError("commit login", err)
	}
	user.PasswordHash = ""
	return user, expires, nil
}

func lockUser(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	var id uuid.UUID
	err := tx.QueryRowContext(ctx, "SELECT user_id FROM users WHERE user_id = :id FOR UPDATE", userID[:]).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return auth.ErrUnauthenticated
	}
	return authDBError("lock user", err)
}

func (r *Auth) FindSession(ctx context.Context, hash auth.TokenHash, touchInterval time.Duration) (model.Session, auth.Principal, bool, error) {
	var s model.Session
	var principal auth.Principal
	var touch int
	err := r.db.QueryRowContext(ctx, `SELECT `+sessionColumns+`, u.email, u.status,
		CASE WHEN s.last_seen_at <= `+authNow+` - NUMTODSINTERVAL(:window_seconds, 'SECOND') THEN 1 ELSE 0 END
		FROM sessions s JOIN users u ON u.user_id = s.user_id
		WHERE s.token_hash = :token_hash AND `+activeSession+` AND u.status = 'ACTIVE'`,
		touchInterval.Seconds(), hash[:]).Scan(&s.ID, &s.UserID, &s.CreatedAt, &s.ExpiresAt,
		&s.LastSeenAt, &s.RevokedAt, &principal.Email, &principal.Status, &touch)
	if errors.Is(err, sql.ErrNoRows) {
		return s, principal, false, auth.ErrUnauthenticated
	}
	principal.UserID, principal.SessionID = s.UserID, s.ID
	return s, principal, touch == 1, authDBError("select active session", err)
}

func (r *Auth) TouchSession(ctx context.Context, id uuid.UUID, interval time.Duration) error {
	_, err := r.db.ExecContext(ctx, `UPDATE sessions s SET last_seen_at = `+authNow+`
		WHERE s.session_id = :id AND `+activeSession+`
			AND s.last_seen_at <= `+authNow+` - NUMTODSINTERVAL(:window_seconds, 'SECOND')
			AND EXISTS (SELECT 1 FROM users u WHERE u.user_id = s.user_id AND u.status = 'ACTIVE')`, id[:], interval.Seconds())
	return authDBError("update last seen", err)
}

func (r *Auth) ListSessions(ctx context.Context, userID uuid.UUID) ([]model.Session, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+sessionColumns+" FROM sessions s WHERE s.user_id = :id AND "+
		activeSession+" ORDER BY s.created_at DESC, s.session_id DESC", userID[:])
	if err != nil {
		return nil, authDBError("list active sessions", err)
	}
	defer rows.Close()
	sessions := make([]model.Session, 0)
	for rows.Next() {
		var s model.Session
		if err := rows.Scan(&s.ID, &s.UserID, &s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt, &s.RevokedAt); err != nil {
			return nil, authDBError("read session row", err)
		}
		sessions = append(sessions, s)
	}
	return sessions, authDBError("read session rows", rows.Err())
}

func (r *Auth) RevokeSession(ctx context.Context, userID, sessionID uuid.UUID) error {
	result, err := r.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = COALESCE(revoked_at, GREATEST(last_seen_at, `+
		authNow+`)) WHERE user_id = :user_id AND session_id = :session_id`, userID[:], sessionID[:])
	if err != nil {
		return authDBError("revoke session", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return authDBError("count revoked session", err)
	}
	if count == 0 {
		return auth.ErrSessionNotFound
	}
	return nil
}

func (r *Auth) RevokeAllSessions(ctx context.Context, userID uuid.UUID) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return authDBError("begin logout all", err)
	}
	defer tx.Rollback()
	if err := lockUser(ctx, tx, userID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = GREATEST(last_seen_at, `+authNow+`)
		WHERE user_id = :user_id AND revoked_at IS NULL`, userID[:])
	if err != nil {
		return authDBError("revoke user sessions", err)
	}
	return authDBError("commit logout all", tx.Commit())
}

func timestamp(value time.Time) *types.Date {
	return types.NewTimeStampTZ(value.UTC())
}

func authDBError(operation string, err error) error {
	if err == nil {
		return nil
	}
	var oracle *network.OracleError
	if errors.As(err, &oracle) {
		return &auth.StorageError{Operation: operation, OracleCode: oracle.ErrCode}
	}
	return &auth.StorageError{Operation: operation, Kind: fmt.Sprintf("%T", err)}
}
