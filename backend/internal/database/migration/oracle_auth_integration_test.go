package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/router"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

const liveAuthPath = "/api/v1/auth"
const livePassword = "  test password 世界  "

func TestOracleAuthentication(t *testing.T) {
	if os.Getenv("RUN_ORACLE_AUTH_INTEGRATION") != "1" {
		t.Skip("set RUN_ORACLE_AUTH_INTEGRATION=1 to test isolated Oracle authentication schemas")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	admin := oracleTestAdmin(t, ctx)

	t.Run("upgrade from version one preserves logs and checksum", func(t *testing.T) {
		db, _ := createOracleTestSchema(t, ctx, admin)
		initial, err := os.ReadFile(filepath.Join(productionMigrations, "000001_initial_logs.sql"))
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		writeFixture(t, dir, "000001_initial_logs.sql", string(initial))
		t.Setenv("MIGRATIONS_DIR", dir)
		requireCLI(t, ctx, "up", 0, "000001 initial_logs APPLIED")
		logsID := logsObject(t, ctx, db)
		seedAuthLog(t, ctx, db)
		t.Setenv("MIGRATIONS_DIR", productionMigrations)
		requireCLI(t, ctx, "up", 0, "000010 enforce_single_owner APPLIED")
		requireCLI(t, ctx, "validate", 0, "is valid")
		if logsObject(t, ctx, db) != logsID || oracleInt(t, ctx, db, "SELECT COUNT(*) FROM logs WHERE kafka_offset = 7") != 1 {
			t.Fatal("upgrade altered the logs table or its data")
		}
		want := fmt.Sprintf("%x", sha256.Sum256(initial))
		var got string
		if err := db.QueryRowContext(ctx, "SELECT checksum FROM sentinel_schema_migrations WHERE version = 1").Scan(&got); err != nil || got != want {
			t.Fatalf("version 1 checksum changed (%v)", err)
		}
	})

	t.Run("fresh migration and persistent HTTP authentication", func(t *testing.T) {
		db, oracleCfg := createOracleTestSchema(t, ctx, admin)
		t.Setenv("MIGRATIONS_DIR", productionMigrations)
		requireCLI(t, ctx, "up", 0, "000010 enforce_single_owner APPLIED")
		requireCLI(t, ctx, "version", 0, "000015")
		seedAuthLog(t, ctx, db)
		first := liveAuthRouter(t, db, repository.NewAuth(db), true)
		mary := liveRegisterBody("MARY@example.test")
		duplicate := liveRegisterBody(" mary@example.test ")
		registrations := make(chan *httptest.ResponseRecorder, 2)
		for _, body := range []string{mary, duplicate} {
			go func() {
				registrations <- liveAuthRequest(first, "POST", liveAuthPath+"/register", body, nil)
			}()
		}
		var created dto.PublicUser
		statuses := make(map[int]int)
		for range 2 {
			res := <-registrations
			statuses[res.Code]++
			switch res.Code {
			case 201:
				parseLiveJSON(t, res, &created)
				if len(res.Result().Cookies()) != 0 {
					t.Fatal("registration set a session cookie")
				}
			case 409:
				requireLiveStatus(t, res, 409, "EMAIL_ALREADY_EXISTS")
			default:
				t.Fatalf("concurrent registration returned %d %s", res.Code, res.Body)
			}
		}
		if statuses[201] != 1 || statuses[409] != 1 || created.Email != "mary@example.test" ||
			created.UserID.Version() != 4 || created.LastLoginAt != nil || created.Status != "ACTIVE" {
			t.Fatalf("unexpected registration outcomes %v and user %v", statuses, created)
		}
		requireLiveStatus(t, liveAuthRequest(first, "POST", liveAuthPath+"/register", liveRegisterBody("other@example.test"), nil), 201, "")
		if count := oracleInt(t, ctx, db, "SELECT COUNT(*) FROM users"); count != 2 {
			t.Fatalf("expected two users, got %d", count)
		}
		repo := repository.NewAuth(db)
		account, err := repo.FindUserByEmail(ctx, created.Email)
		if err != nil || !strings.HasPrefix(account.PasswordHash, "$argon2id$v=19$m=65536,t=3,p=1$") ||
			strings.Contains(account.PasswordHash, livePassword) {
			t.Fatal("Oracle password storage did not contain the expected PHC hash")
		}
		// Verify an earlier PHC policy is upgraded during a successful login.
		salt := []byte("older-hash-salt!")
		oldHash := fmt.Sprintf("$argon2id$v=19$m=1024,t=1,p=1$%s$%s",
			base64.RawStdEncoding.EncodeToString(salt),
			base64.RawStdEncoding.EncodeToString(argon2.IDKey([]byte(livePassword), salt, 1, 1024, 1, 32)))
		execOracle(t, ctx, db, "UPDATE users SET password_hash = :hash WHERE user_id = :id", oldHash, account.ID[:])

		injected := &http.Cookie{Name: auth.SessionCookie, Value: strings.Repeat("A", 43)}
		cookie1, user := liveLogin(t, first, created.Email, injected)
		if user.LastLoginAt == nil || user.LastLoginAt.Before(created.CreatedAt) || cookie1.Value == injected.Value {
			t.Fatal("login did not update login time and issue a fresh cookie")
		}
		account, err = repo.FindUserByEmail(ctx, created.Email)
		if err != nil || !strings.HasPrefix(account.PasswordHash, "$argon2id$v=19$m=65536,t=3,p=1$") ||
			account.LastLoginAt.Time.UTC() != *user.LastLoginAt {
			t.Fatal("login rehash and metadata were not persisted")
		}
		cookie2, _ := liveLogin(t, first, created.Email, cookie1)
		otherCookie, _ := liveLogin(t, first, "other@example.test", nil)
		if cookie1.Value == cookie2.Value {
			t.Fatal("repeated login reused the supplied cookie")
		}
		requireLiveStatus(t, liveAuthRequest(first, "GET", "/api/logs", "", cookie1), 410, "LEGACY_ENDPOINT_REMOVED")

		// Re-open Oracle on a separate pool and reconstruct an API instance.
		secondDB, err := database.OpenOracle(ctx, oracleCfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { secondDB.Close() })
		second := liveAuthRouter(t, secondDB, repository.NewAuth(secondDB), false)
		requireLiveStatus(t, liveAuthRequest(second, "POST", liveAuthPath+"/register", mary, nil), 403, "REGISTRATION_DISABLED")
		var me dto.PublicUser
		res := liveAuthRequest(second, "GET", liveAuthPath+"/me", "", cookie1)
		requireLiveStatus(t, res, 200, "")
		parseLiveJSON(t, res, &me)
		if me.UserID != user.UserID || me.LastLoginAt == nil || me.LastLoginAt.Before(*user.LastLoginAt) {
			t.Fatal("session or user metadata missing on the second Oracle pool")
		}
		requireLiveStatus(t, liveAuthRequest(second, "GET", "/api/logs?size=1", "", cookie1), 410, "LEGACY_ENDPOINT_REMOVED")

		sessions := liveSessions(t, second, cookie2)
		others := liveSessions(t, second, otherCookie)
		if len(sessions) != 2 || len(others) != 1 || !sessions[0].Current || sessions[1].Current ||
			sessions[0].CreatedAt.Before(sessions[1].CreatedAt) || sessions[0].SessionID == others[0].SessionID {
			t.Fatalf("unexpected isolated session listings: %v %v", sessions, others)
		}
		id1, id2 := sessions[1].SessionID, sessions[0].SessionID
		raw, _ := base64.RawURLEncoding.DecodeString(cookie1.Value)
		hash := sha256.Sum256(raw)
		var stored []byte
		if err := db.QueryRowContext(ctx, "SELECT token_hash FROM sessions WHERE session_id = :id", id1[:]).Scan(&stored); err != nil ||
			!reflect.DeepEqual(stored, hash[:]) || reflect.DeepEqual(stored, raw) {
			t.Fatal("Oracle did not persist only the SHA-256 session digest")
		}

		before, err := repo.FindUserByEmail(ctx, created.Email)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = repo.SaveLogin(ctx, before.ID, before.PasswordHash, oldHash, uuid.New(), hash, time.Hour)
		if !errors.Is(err, auth.ErrUnavailable) {
			t.Fatalf("session insert with a duplicate digest did not fail: %v", err)
		}
		after, err := repo.FindUserByEmail(ctx, created.Email)
		if err != nil || after.PasswordHash != before.PasswordHash || after.LastLoginAt != before.LastLoginAt ||
			!after.UpdatedAt.Equal(before.UpdatedAt) {
			t.Fatal("failed session insert did not roll back the metadata and rehash")
		}

		// An already-started login must recheck account status after a concurrent
		// account update releases the row lock.
		statusTx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer statusTx.Rollback()
		execOracle(t, ctx, statusTx, "UPDATE users SET status = 'SUSPENDED' WHERE user_id = :id", before.ID[:])
		_, pendingDigest, err := auth.NewToken()
		if err != nil {
			t.Fatal(err)
		}
		pendingLogin := make(chan error, 1)
		go func() {
			_, _, err := repository.NewAuth(secondDB).SaveLogin(ctx, before.ID, before.PasswordHash, "",
				uuid.New(), pendingDigest, time.Hour)
			pendingLogin <- err
		}()
		select {
		case err := <-pendingLogin:
			t.Fatalf("login did not wait for the account update: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if err := statusTx.Commit(); err != nil {
			t.Fatal(dbProblem("commit account suspension", err))
		}
		if err := <-pendingLogin; !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("login survived concurrent account suspension: %v", err)
		}
		execOracle(t, ctx, db, "UPDATE users SET status = 'ACTIVE' WHERE user_id = :id", before.ID[:])
		if _, _, _, err := repo.FindSession(ctx, pendingDigest, time.Minute); !errors.Is(err, auth.ErrUnauthenticated) {
			t.Fatalf("concurrent suspension persisted a usable session: %v", err)
		}

		execOracle(t, ctx, db, `UPDATE sessions SET created_at = created_at - INTERVAL '7' MINUTE,
			last_seen_at = last_seen_at - INTERVAL '6' MINUTE WHERE session_id = :id`, id2[:])
		touched := liveSessions(t, second, cookie2)
		repeated := liveSessions(t, first, cookie2)
		if len(touched) != 2 || len(repeated) != 2 || !touched[1].Current ||
			!touched[1].LastSeenAt.After(sessions[0].LastSeenAt) || touched[1].LastSeenAt != repeated[1].LastSeenAt ||
			touched[1].ExpiresAt != sessions[0].ExpiresAt {
			t.Fatal("last-seen throttling or absolute expiration failed across API instances")
		}

		for _, status := range []string{"SUSPENDED", "DISABLED"} {
			execOracle(t, ctx, db, "UPDATE users SET status = :status WHERE user_id = :id", status, created.UserID[:])
			requireLiveStatus(t, liveAuthRequest(second, "GET", liveAuthPath+"/me", "", cookie2), 401, "UNAUTHENTICATED")
			requireLiveStatus(t, liveAuthRequest(first, "POST", liveAuthPath+"/login", liveLoginBody(created.Email), nil), 401, "INVALID_CREDENTIALS")
		}
		execOracle(t, ctx, db, "UPDATE users SET status = 'ACTIVE' WHERE user_id = :id", created.UserID[:])

		execOracle(t, ctx, db, `UPDATE sessions SET created_at = `+testNow+` - INTERVAL '2' DAY,
			last_seen_at = `+testNow+` - INTERVAL '2' DAY, expires_at = `+testNow+` - INTERVAL '1' DAY
			WHERE session_id = :id`, id1[:])
		requireLiveStatus(t, liveAuthRequest(second, "GET", liveAuthPath+"/me", "", cookie1), 401, "UNAUTHENTICATED")
		if got := liveSessions(t, second, cookie2); len(got) != 1 || got[0].SessionID != id2 {
			t.Fatal("expired session was visible in the active list")
		}

		foreign := liveAuthPath + "/sessions/" + others[0].SessionID.String()
		requireLiveStatus(t, liveAuthRequest(first, "DELETE", foreign, "", cookie2), 404, "NOT_FOUND")
		requireLiveStatus(t, liveAuthRequest(second, "GET", liveAuthPath+"/me", "", otherCookie), 200, "")
		target := liveAuthPath + "/sessions/" + id1.String()
		for range 2 {
			requireLiveStatus(t, liveAuthRequest(second, "DELETE", target, "", cookie2), 204, "")
		}
		cookie3, _ := liveLogin(t, second, created.Email, nil)
		id3 := liveSessions(t, first, cookie3)[0].SessionID
		res = liveAuthRequest(second, "DELETE", liveAuthPath+"/sessions/"+id3.String(), "", cookie2)
		requireLiveStatus(t, res, 204, "")
		requireLiveStatus(t, liveAuthRequest(first, "GET", liveAuthPath+"/me", "", cookie3), 401, "UNAUTHENTICATED")

		// Force new connections on this instance and temporarily deny Oracle logins
		// for only this test schema. The same pool must recover when it is unlocked.
		secondDB.SetMaxIdleConns(0)
		execOracle(t, ctx, admin, "ALTER USER "+oracleCfg.User+" ACCOUNT LOCK")
		requireLiveStatus(t, liveAuthRequest(second, "GET", liveAuthPath+"/me", "", cookie2), 503, "SERVICE_UNAVAILABLE")
		execOracle(t, ctx, admin, "ALTER USER "+oracleCfg.User+" ACCOUNT UNLOCK")
		res = liveAuthRequest(second, "GET", liveAuthPath+"/me", "", cookie2)
		requireLiveStatus(t, res, 200, "")

		cookie4, _ := liveLogin(t, second, created.Email, nil)
		requireLiveStatus(t, liveAuthRequest(second, "POST", liveAuthPath+"/logout-all", "", cookie4), 204, "")
		for _, cookie := range []*http.Cookie{cookie2, cookie4} {
			requireLiveStatus(t, liveAuthRequest(first, "GET", liveAuthPath+"/me", "", cookie), 401, "UNAUTHENTICATED")
		}
		requireLiveStatus(t, liveAuthRequest(first, "POST", liveAuthPath+"/logout", "", otherCookie), 204, "")
		requireLiveStatus(t, liveAuthRequest(second, "GET", liveAuthPath+"/me", "", otherCookie), 401, "UNAUTHENTICATED")

		for _, change := range []string{"revoke session", "suspend account"} {
			t.Run(change+" during last-seen update", func(t *testing.T) {
				cookie, user := liveLogin(t, first, "other@example.test", nil)
				id := liveSessions(t, first, cookie)[0].SessionID
				execOracle(t, ctx, db, `UPDATE sessions SET created_at = created_at - INTERVAL '6' MINUTE,
					last_seen_at = last_seen_at - INTERVAL '6' MINUTE WHERE session_id = :id`, id[:])
				changed := false
				probe := authTouchProbe{AuthRepository: repository.NewAuth(secondDB), beforeTouch: func(ctx context.Context) error {
					changed = true
					if change == "revoke session" {
						return repo.RevokeSession(ctx, user.UserID, id)
					}
					_, err := db.ExecContext(ctx, "UPDATE users SET status = 'SUSPENDED' WHERE user_id = :id", user.UserID[:])
					return err
				}}
				api := liveAuthRouter(t, secondDB, probe, false)
				res := liveAuthRequest(api, "GET", liveAuthPath+"/me", "", cookie)
				if !changed {
					t.Fatal("request did not attempt to touch the stale session")
				}
				requireLiveStatus(t, res, 401, "UNAUTHENTICATED")
			})
		}
	})
}

type authTouchProbe struct {
	service.AuthRepository
	beforeTouch func(context.Context) error
}

func (p authTouchProbe) TouchSession(ctx context.Context, id uuid.UUID, interval time.Duration) error {
	if err := p.beforeTouch(ctx); err != nil {
		return err
	}
	return p.AuthRepository.TouchSession(ctx, id, interval)
}

const testNow = "CAST(SYSTIMESTAMP AT TIME ZONE '+00:00' AS TIMESTAMP(6) WITH TIME ZONE)"

func seedAuthLog(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	execOracle(t, ctx, db, `INSERT INTO logs (kafka_topic, kafka_partition, kafka_offset, message, is_anomaly, timestamp_processed)
		VALUES ('auth-fixture', 0, 7, 'pre-auth log', 'N', 1.125)`)
}

func liveAuthRouter(t *testing.T, db *sql.DB, repo service.AuthRepository, registration bool) http.Handler {
	t.Helper()
	return liveRouterWithOrganizations(t, db, repo, registration, service.NewOrganizations(repository.NewOrganizations(db), 5*time.Second))
}

func liveRouterWithOrganizations(t *testing.T, db *sql.DB, repo service.AuthRepository, registration bool, orgs handler.OrganizationService, extensions ...router.ScopedRoutes) http.Handler {
	t.Helper()
	hasher, err := auth.NewPasswordHasher(2)
	if err != nil {
		t.Fatal(err)
	}
	rates := config.RateLimit{Attempts: 30, Window: time.Minute}
	cfg := config.Auth{RegistrationEnabled: registration, CookieSecure: true,
		SessionTTL: 168 * time.Hour, SessionTouchInterval: 5 * time.Minute, AllowedOrigins: []string{"https://sentinel.test:443"},
		LoginAccount: rates, LoginIP: rates, RegistrationIP: rates}
	authSvc := service.NewAuth(repo, hasher, 5*time.Second, cfg.SessionTTL, cfg.SessionTouchInterval)
	dashboard := service.NewDashboard(repository.NewDashboard(db), func(ctx context.Context) error {
		return database.CheckReady(ctx, db)
	}, time.Second)
	return router.NewDashboard(handler.NewDashboard(dashboard), nil, authSvc, cfg, orgs, extensions...)
}

func liveRegisterBody(email string) string {
	return fmt.Sprintf(`{"email":%q,"password":%q,"display_name":"Example Person"}`, email, livePassword)
}

func liveLoginBody(email string) string {
	return fmt.Sprintf(`{"email":%q,"password":%q}`, email, livePassword)
}

func liveAuthRequest(r http.Handler, method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://sentinel.test"+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != "GET" {
		req.Header.Set("Origin", "https://sentinel.test")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	return res
}

func requireLiveStatus(t *testing.T, res *httptest.ResponseRecorder, want int, code string) {
	t.Helper()
	if res.Code != want {
		t.Fatalf("HTTP status = %d, want %d (body %s)", res.Code, want, res.Body)
	}
	if code != "" {
		var body dto.APIError
		parseLiveJSON(t, res, &body)
		if body.Error.Code != code {
			t.Fatalf("HTTP error = %q, want %q", body.Error.Code, code)
		}
	}
}

func parseLiveJSON(t *testing.T, res *httptest.ResponseRecorder, target any) {
	t.Helper()
	if err := json.Unmarshal(res.Body.Bytes(), target); err != nil {
		t.Fatal(err)
	}
}

func liveLogin(t *testing.T, r http.Handler, email string, cookie *http.Cookie) (*http.Cookie, dto.PublicUser) {
	t.Helper()
	res := liveAuthRequest(r, "POST", liveAuthPath+"/login", liveLoginBody(email), cookie)
	requireLiveStatus(t, res, 200, "")
	cookies := res.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || cookies[0].Name != auth.SessionCookie {
		t.Fatal("login failed to set a secure session cookie")
	}
	var user dto.PublicUser
	parseLiveJSON(t, res, &user)
	return cookies[0], user
}

func liveSessions(t *testing.T, r http.Handler, cookie *http.Cookie) []dto.PublicSession {
	t.Helper()
	res := liveAuthRequest(r, "GET", liveAuthPath+"/sessions", "", cookie)
	requireLiveStatus(t, res, 200, "")
	var body dto.SessionList
	parseLiveJSON(t, res, &body)
	return body.Sessions
}
