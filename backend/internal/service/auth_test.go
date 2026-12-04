package service

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

type authRepositoryProbe struct {
	AuthRepository
	user         model.User
	saveFailure  error
	storedHash   auth.TokenHash
	sessionID    uuid.UUID
	loginSaves   int
	touchNeeded  bool
	touches      int
	touchFailure error
}

func (r *authRepositoryProbe) CreateUser(_ context.Context, user model.User) (model.User, error) {
	if r.user.Email == user.Email {
		return model.User{}, auth.ErrEmailExists
	}
	r.user = user
	return user, nil
}

func (r *authRepositoryProbe) FindUserByEmail(_ context.Context, email string) (model.User, error) {
	if r.user.Email != email {
		return model.User{}, sql.ErrNoRows
	}
	return r.user, nil
}

func (r *authRepositoryProbe) SaveLogin(_ context.Context, userID uuid.UUID, verified, _ string, id uuid.UUID, hash auth.TokenHash, ttl time.Duration) (model.User, time.Time, error) {
	r.loginSaves++
	if r.saveFailure != nil {
		return model.User{}, time.Time{}, r.saveFailure
	}
	if userID != r.user.ID || verified != r.user.PasswordHash {
		return model.User{}, time.Time{}, auth.ErrInvalidCredentials
	}
	r.storedHash, r.sessionID = hash, id
	return r.user, time.Now().Add(ttl), nil
}

func (r *authRepositoryProbe) FindSession(_ context.Context, hash auth.TokenHash, _ time.Duration) (model.Session, auth.Principal, bool, error) {
	if hash != r.storedHash || r.user.Status != model.UserActive {
		return model.Session{}, auth.Principal{}, false, auth.ErrUnauthenticated
	}
	return model.Session{ID: r.sessionID}, auth.Principal{UserID: r.user.ID, SessionID: r.sessionID,
		Email: r.user.Email, Status: r.user.Status}, r.touchNeeded, nil
}

func (r *authRepositoryProbe) TouchSession(_ context.Context, id uuid.UUID, interval time.Duration) error {
	if id != r.sessionID || interval != 5*time.Minute {
		return errors.New("unexpected session touch")
	}
	r.touches++
	return r.touchFailure
}

func TestAuthServiceRegistrationAndLogin(t *testing.T) {
	repo := &authRepositoryProbe{}
	hasher, err := auth.NewPasswordHasher(1)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewAuth(repo, hasher, time.Second, time.Hour, 5*time.Minute)
	const password = "  valid credentials 世  "
	ctx := t.Context()

	if _, err := svc.CreateUser(ctx, "valid@example.test", "weak", "Someone"); err != auth.ErrValidation {
		t.Fatalf("weak password creation: %v", err)
	}
	user, err := svc.CreateUser(ctx, "  Some+Alias@Example.test ", password, "  Someone  ")
	if err != nil || user.Email != "some+alias@example.test" || user.DisplayName != "Someone" ||
		user.ID.Version() != 4 || user.Status != model.UserActive || user.PasswordHash != "" ||
		repo.user.PasswordHash == "" || repo.user.PasswordHash == password {
		t.Fatalf("incorrect persisted or public user fields (%v)", err)
	}
	if _, err := svc.CreateUser(ctx, "SOME+alias@example.test", password, "Someone"); err != auth.ErrEmailExists {
		t.Fatalf("duplicate registration: %v", err)
	}

	if _, err := svc.Login(ctx, "absent@example.test", password); err != auth.ErrInvalidCredentials {
		t.Fatalf("missing account: %v", err)
	}
	if _, err := svc.Login(ctx, user.Email, "an incorrect password"); err != auth.ErrInvalidCredentials {
		t.Fatalf("incorrect password: %v", err)
	}
	for _, state := range []string{"SUSPENDED", "DISABLED"} {
		repo.user.Status = state
		if _, err := svc.Login(ctx, user.Email, password); err != auth.ErrInvalidCredentials {
			t.Fatalf("inactive account: %v", err)
		}
	}
	if repo.loginSaves != 0 {
		t.Fatal("an invalid login tried to create a session")
	}
	repo.user.Status = model.UserActive
	repo.saveFailure = auth.ErrUnavailable
	login, err := svc.Login(ctx, user.Email, password)
	if !errors.Is(err, auth.ErrUnavailable) || login.Token != "" {
		t.Fatalf("failed login transaction exposed a token or wrong error")
	}

	repo.saveFailure = nil
	login, err = svc.Login(ctx, user.Email, password)
	digest, tokenErr := auth.HashToken(login.Token)
	if err != nil || tokenErr != nil || digest != repo.storedHash || repo.sessionID.Version() != 4 || repo.sessionID == user.ID {
		t.Fatalf("login failed to persist a session identifier or digest (%v, %v)", err, tokenErr)
	}
	principal, err := svc.Authenticate(ctx, digest)
	if err != nil || principal.SessionID != repo.sessionID || repo.touches != 0 {
		t.Fatalf("session lookup touched a recent last-seen value (%v)", err)
	}
	repo.touchNeeded = true
	if _, err := svc.Authenticate(ctx, digest); err != nil || repo.touches != 1 {
		t.Fatalf("stale session was not touched: %v", err)
	}
	repo.touchFailure = auth.ErrUnavailable
	if principal, err := svc.Authenticate(ctx, digest); err != auth.ErrUnavailable || principal.UserID != uuid.Nil {
		t.Fatalf("touch failure did not fail closed (%v)", err)
	}
}
