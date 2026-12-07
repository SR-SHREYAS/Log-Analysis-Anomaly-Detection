package router

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

const loginJSON = `{"email":"user@example.test","password":"password with spaces"}`
const registerJSON = `{"email":"user@example.test","password":"password with spaces","display_name":"Example User"}`

type authEndpoints struct {
	user                model.User
	sessionID           uuid.UUID
	token               string
	expires             time.Time
	failure             error
	revoked             uuid.UUID
	revokedAll          bool
	authenticationCalls int
}

func newAuthEndpoints(t *testing.T) *authEndpoints {
	t.Helper()
	token, _, err := auth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 5, 15, 30, 0, 123456000, time.FixedZone("test", 19800))
	return &authEndpoints{
		user: model.User{ID: uuid.New(), Email: "user@example.test", DisplayName: "Example User",
			Status: "ACTIVE", PasswordHash: "internal password data", CreatedAt: at, UpdatedAt: at},
		sessionID: uuid.New(), expires: time.Now().UTC().Add(168*time.Hour + time.Second), token: token,
	}
}

func (f *authEndpoints) Authenticate(_ context.Context, hash auth.TokenHash) (auth.Principal, error) {
	f.authenticationCalls++
	if f.failure != nil {
		return auth.Principal{}, f.failure
	}
	expected, _ := auth.HashToken(f.token)
	if hash != expected {
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	return auth.Principal{UserID: f.user.ID, SessionID: f.sessionID, Email: f.user.Email, Status: f.user.Status}, nil
}
func (f *authEndpoints) CreateUser(_ context.Context, _, _, _ string) (model.User, error) {
	return f.user, f.failure
}
func (f *authEndpoints) Login(_ context.Context, _, _ string) (service.Login, error) {
	user := f.user
	user.LastLoginAt = sql.NullTime{Time: user.UpdatedAt, Valid: true}
	return service.Login{User: user, Token: f.token, ExpiresAt: f.expires}, f.failure
}
func (f *authEndpoints) CurrentUser(_ context.Context, principal auth.Principal) (model.User, error) {
	if principal.UserID != f.user.ID || principal.SessionID != f.sessionID || principal.Email != f.user.Email || principal.Status != f.user.Status {
		return model.User{}, errors.New("incorrect principal")
	}
	return f.user, f.failure
}
func (f *authEndpoints) Sessions(_ context.Context, _ auth.Principal) ([]model.Session, error) {
	return nil, nil
}
func (f *authEndpoints) RevokeSession(_ context.Context, principal auth.Principal, id uuid.UUID) error {
	if principal.UserID != f.user.ID || id != f.sessionID {
		return auth.ErrSessionNotFound
	}
	f.revoked = id
	return nil
}
func (f *authEndpoints) RevokeAll(_ context.Context, principal auth.Principal) error {
	f.revokedAll = principal.UserID == f.user.ID
	return nil
}

func testAuthConfig() config.Auth {
	policy := config.RateLimit{Attempts: 1000, Window: time.Minute}
	return config.Auth{RegistrationEnabled: true, CookieSecure: true, SessionTTL: 168 * time.Hour,
		AllowedOrigins: []string{"https://sentinel.test:443"}, LoginAccount: policy, LoginIP: policy, RegistrationIP: policy}
}

func testAuthHTTP(r http.Handler, method, endpoint, body, token string, modify func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, authPath+endpoint, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Origin", "https://sentinel.test")
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: token})
	}
	if modify != nil {
		modify(req)
	}
	out := httptest.NewRecorder()
	r.ServeHTTP(out, req)
	return out
}

func checkAuthHTTP(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("HTTP %d, want %d (body %s)", response.Code, status, response.Body)
	}
	if code != "" {
		var body dto.APIError
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Error.Code != code || body.Error.Message == "" {
			t.Fatalf("unrecognized API error: %s", response.Body)
		}
	}
	if status == 204 && response.Body.Len() != 0 {
		t.Fatal("204 response contained a body")
	}
}

func TestAuthHTTPContracts(t *testing.T) {
	f := newAuthEndpoints(t)
	cfg := testAuthConfig()
	r := NewDashboard(nil, nil, f, cfg, nil)
	out := testAuthHTTP(r, "POST", "/register", registerJSON, "", nil)
	checkAuthHTTP(t, out, 201, "")
	expected := `{"user_id":"` + f.user.ID.String() + `","email":"user@example.test","display_name":"Example User","status":"ACTIVE","created_at":"2026-12-05T10:00:00.123456Z","updated_at":"2026-12-05T10:00:00.123456Z","last_login_at":null}`
	if len(out.Result().Cookies()) != 0 || out.Body.String() != expected {
		t.Fatalf("registration returned unexpected public data or cookie: %s", out.Body)
	}
	out = testAuthHTTP(r, "POST", "/login", loginJSON, "", nil)
	checkAuthHTTP(t, out, 200, "")
	if strings.Contains(out.Body.String(), f.token) || out.Body.String() != strings.Replace(expected, "null", `"2026-12-05T10:00:00.123456Z"`, 1) {
		t.Fatalf("login response contained unexpected fields or date encoding")
	}
	cookies := out.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != f.token || cookies[0].MaxAge != 604800 ||
		!cookies[0].Expires.Equal(f.expires.Truncate(time.Second)) || out.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("invalid session cookie lifetime or cache headers")
	}
	checkCookie(t, cookies[0], true)

	out = testAuthHTTP(r, "GET", "/me", "", f.token, func(req *http.Request) {
		req.Header.Set("X-User-ID", uuid.NewString())
	})
	checkAuthHTTP(t, out, 200, "")
	if out.Body.String() != expected {
		t.Fatal("me did not return the exact independent public user contract")
	}
	out = testAuthHTTP(r, "GET", "/sessions", "", f.token, nil)
	checkAuthHTTP(t, out, 200, "")
	if out.Body.String() != `{"sessions":[]}` {
		t.Fatal("empty session list should be an array")
	}
	checkAuthHTTP(t, testAuthHTTP(r, "DELETE", "/sessions/nope", "", f.token, nil), 400, "VALIDATION_ERROR")
	checkAuthHTTP(t, testAuthHTTP(r, "DELETE", "/sessions/"+uuid.NewString(), "", f.token, nil), 404, "NOT_FOUND")

	for _, tc := range []struct{ method, route string }{
		{"DELETE", "/sessions/" + f.sessionID.String()}, {"POST", "/logout"}, {"POST", "/logout-all"},
	} {
		out = testAuthHTTP(r, tc.method, tc.route, "", f.token, nil)
		checkAuthHTTP(t, out, 204, "")
		cookies = out.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Value != "" || cookies[0].MaxAge != -1 || !cookies[0].Expires.Equal(time.Unix(0, 0)) {
			t.Fatalf("%s did not send the expected cookie deletion", tc.route)
		}
		checkCookie(t, cookies[0], true)
	}
	if f.revoked != f.sessionID || !f.revokedAll {
		t.Fatal("logout or targeted session revocation did not invoke service")
	}

	cfg.CookieSecure = false
	local := NewDashboard(nil, nil, f, cfg, nil)
	out = testAuthHTTP(local, "POST", "/login", loginJSON, "", nil)
	checkAuthHTTP(t, out, 200, "")
	checkCookie(t, out.Result().Cookies()[0], false)
}

func checkCookie(t *testing.T, cookie *http.Cookie, secure bool) {
	t.Helper()
	if cookie.Name != auth.SessionCookie || cookie.Domain != "" || cookie.Path != "/" || !cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteLaxMode || cookie.Secure != secure {
		t.Fatal("incorrect cookie security attributes")
	}
}

func TestAuthHTTPValidationAndErrors(t *testing.T) {
	f := newAuthEndpoints(t)
	cfg := testAuthConfig()
	r := NewDashboard(nil, nil, f, cfg, nil)
	for _, body := range []string{
		`{`, `[]`, `null`, `{"email":null,"password":"present"}`, `{"email":"missing-password"}`,
		loginJSON + ` {}`, loginJSON + ` null`, strings.Repeat(" ", 8192) + loginJSON,
		strings.Replace(loginJSON, `"email"`, `"Email"`, 1),
		strings.Replace(loginJSON, `"password"`, `"unknown"`, 1),
		strings.Replace(loginJSON, "password with spaces", "\xff invalid utf8", 1),
		strings.Replace(loginJSON, "password with spaces", `\uD800`, 1),
		strings.Replace(loginJSON, "password with spaces", `\uDC00`, 1),
		strings.TrimSuffix(loginJSON, "}") + `,"email":"duplicate@example.test"}`,
	} {
		checkAuthHTTP(t, testAuthHTTP(r, "POST", "/login", body, "", nil), 400, "VALIDATION_ERROR")
	}
	checkAuthHTTP(t, testAuthHTTP(r, "POST", "/login", loginJSON, "", func(req *http.Request) {
		req.Header.Set("Content-Type", "text/plain")
	}), 400, "VALIDATION_ERROR")
	checkAuthHTTP(t, testAuthHTTP(r, "POST", "/login",
		strings.Replace(loginJSON, "password with spaces", `valid password \uD83D\uDE80`, 1), "", nil), 200, "")
	for _, path := range []string{"/register", "/login", "/logout", "/logout-all"} {
		checkAuthHTTP(t, testAuthHTTP(r, "POST", path, registerJSON, f.token, func(req *http.Request) {
			req.Header.Del("Origin")
		}), 403, "CSRF_VALIDATION_FAILED")
	}
	checkAuthHTTP(t, testAuthHTTP(r, "DELETE", "/sessions/"+f.sessionID.String(), "", f.token, func(req *http.Request) {
		req.Header.Set("Origin", "https://sentinel.test.attacker")
	}), 403, "CSRF_VALIDATION_FAILED")

	for _, token := range []string{"", "invalid", strings.Repeat("B", 42) + "A"} {
		checkAuthHTTP(t, testAuthHTTP(r, "GET", "/me", "", token, nil), 401, "UNAUTHENTICATED")
	}
	if f.authenticationCalls != 1 {
		t.Fatalf("malformed or missing cookies queried the database: %d", f.authenticationCalls)
	}
	checkAuthHTTP(t, testAuthHTTP(r, "GET", "/me", "", f.token, func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: f.token})
	}), 401, "UNAUTHENTICATED")

	for _, tc := range []struct {
		failure error
		path    string
		status  int
		code    string
	}{
		{auth.ErrValidation, "/register", 400, "VALIDATION_ERROR"},
		{auth.ErrInvalidCredentials, "/login", 401, "INVALID_CREDENTIALS"},
		{auth.ErrEmailExists, "/register", 409, "EMAIL_ALREADY_EXISTS"},
		{auth.ErrUnavailable, "/login", 503, "SERVICE_UNAVAILABLE"},
		{errors.New("private SQL or credential details"), "/login", 500, "INTERNAL_ERROR"},
	} {
		f.failure = tc.failure
		body := loginJSON
		if tc.path == "/register" {
			body = registerJSON
		}
		out := testAuthHTTP(r, "POST", tc.path, body, "", nil)
		checkAuthHTTP(t, out, tc.status, tc.code)
		if strings.Contains(out.Body.String(), "private") || len(out.Result().Cookies()) != 0 {
			t.Fatal("failed authentication exposed internal details or set a cookie")
		}
		if tc.status == 401 && out.Body.String() != `{"error":{"code":"INVALID_CREDENTIALS","message":"Invalid email or password."}}` {
			t.Fatal("invalid-credential response changed")
		}
	}
	f.failure = auth.ErrUnavailable
	out := testAuthHTTP(r, "GET", "/me", "", f.token, nil)
	checkAuthHTTP(t, out, 503, "SERVICE_UNAVAILABLE")
	if len(out.Result().Cookies()) != 0 {
		t.Fatal("database failure discarded a potentially valid session")
	}
	cfg.RegistrationEnabled = false
	disabled := NewDashboard(nil, nil, f, cfg, nil)
	checkAuthHTTP(t, testAuthHTTP(disabled, "POST", "/register", registerJSON, "", nil), 403, "REGISTRATION_DISABLED")
}

func TestAuthHTTPRateLimits(t *testing.T) {
	f := newAuthEndpoints(t)
	f.failure = auth.ErrInvalidCredentials
	cfg := testAuthConfig()
	cfg.LoginIP.Attempts = 2
	cfg.LoginAccount.Attempts = 1
	cfg.RegistrationIP.Attempts = 1
	r := NewDashboard(nil, nil, f, cfg, nil)
	forwarded := func(forward string, remote string) func(*http.Request) {
		return func(req *http.Request) {
			req.RemoteAddr = remote
			req.Header.Set("X-Forwarded-For", forward)
		}
	}
	checkAuthHTTP(t, testAuthHTTP(r, "POST", "/login", loginJSON, "", forwarded("1.1.1.1", "192.0.2.1:80")), 401, "INVALID_CREDENTIALS")
	normalized := strings.Replace(loginJSON, "user@", "  USER@", 1)
	out := testAuthHTTP(r, "POST", "/login", normalized, "", forwarded("1.1.1.1", "192.0.2.2:80"))
	checkAuthHTTP(t, out, 429, "RATE_LIMITED")
	if out.Header().Get("Retry-After") == "" {
		t.Fatal("account limit omitted Retry-After")
	}
	checkAuthHTTP(t, testAuthHTTP(r, "POST", "/login", strings.Replace(loginJSON, "user@", "other@", 1), "", forwarded("2.2.2.2", "192.0.2.1:81")), 401, "INVALID_CREDENTIALS")
	checkAuthHTTP(t, testAuthHTTP(r, "POST", "/login", strings.Replace(loginJSON, "user@", "new@", 1), "", forwarded("3.3.3.3", "192.0.2.1:82")), 429, "RATE_LIMITED")

	f.failure = nil
	checkAuthHTTP(t, testAuthHTTP(r, "POST", "/register", registerJSON, "", forwarded("1.1.1.1", "192.0.2.1:80")), 201, "")
	checkAuthHTTP(t, testAuthHTTP(r, "POST", "/register", registerJSON, "", forwarded("2.2.2.2", "192.0.2.1:80")), 429, "RATE_LIMITED")
}
