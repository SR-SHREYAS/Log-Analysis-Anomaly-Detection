package service

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
)

type AuthRepository interface {
	CreateUser(context.Context, model.User) (model.User, error)
	FindUserByEmail(context.Context, string) (model.User, error)
	FindUserByID(context.Context, uuid.UUID) (model.User, error)
	SaveLogin(context.Context, uuid.UUID, string, string, uuid.UUID, auth.TokenHash, time.Duration) (model.User, time.Time, error)
	FindSession(context.Context, auth.TokenHash, time.Duration) (model.Session, auth.Principal, bool, error)
	TouchSession(context.Context, uuid.UUID, time.Duration) error
	ListSessions(context.Context, uuid.UUID) ([]model.Session, error)
	RevokeSession(context.Context, uuid.UUID, uuid.UUID) error
	RevokeAllSessions(context.Context, uuid.UUID) error
}

type Auth struct {
	repo          AuthRepository
	hasher        *auth.PasswordHasher
	queryTimeout  time.Duration
	sessionTTL    time.Duration
	touchInterval time.Duration
}

func NewAuth(repo AuthRepository, hasher *auth.PasswordHasher, queryTimeout, sessionTTL, touchInterval time.Duration) *Auth {
	return &Auth{repo: repo, hasher: hasher, queryTimeout: queryTimeout, sessionTTL: sessionTTL, touchInterval: touchInterval}
}

func (s *Auth) CreateUser(ctx context.Context, email, password, name string) (model.User, error) {
	email, validEmail := auth.NormalizeEmail(email)
	name, validName := auth.NormalizeDisplayName(name)
	if !validEmail || !validName || !auth.ValidPassword(password) {
		return model.User{}, auth.ErrValidation
	}
	encoded, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return model.User{}, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return model.User{}, errors.New("generate user identifier")
	}
	ctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	user, err := s.repo.CreateUser(ctx, model.User{
		ID: id, Email: email, PasswordHash: encoded, DisplayName: name, Status: model.UserActive,
	})
	user.PasswordHash = ""
	return user, err
}

type Login struct {
	User      model.User
	Token     string
	ExpiresAt time.Time
}

func (s *Auth) Login(ctx context.Context, email, password string) (Login, error) {
	email, validEmail := auth.NormalizeEmail(email)
	if !validEmail || !auth.ValidPassword(password) {
		return Login{}, auth.ErrInvalidCredentials
	}
	queryCtx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	user, err := s.repo.FindUserByEmail(queryCtx, email)
	cancel()
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Login{}, err
	}

	encoded := user.PasswordHash
	if user.Status != model.UserActive {
		encoded = auth.DummyHash
	}
	match, rehash, err := s.hasher.Verify(ctx, password, encoded)
	if err != nil {
		return Login{}, err
	}
	if !match || user.Status != model.UserActive {
		return Login{}, auth.ErrInvalidCredentials
	}

	var replacement string
	if rehash {
		replacement, err = s.hasher.Hash(ctx, password)
		if err != nil {
			return Login{}, err
		}
	}
	sessionID, err := uuid.NewRandom()
	if err != nil {
		return Login{}, errors.New("generate session identifier")
	}
	token, digest, err := auth.NewToken()
	if err != nil {
		return Login{}, err
	}
	queryCtx, cancel = context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	user, expires, err := s.repo.SaveLogin(queryCtx, user.ID, encoded, replacement, sessionID, digest, s.sessionTTL)
	if errors.Is(err, auth.ErrUnauthenticated) || errors.Is(err, sql.ErrNoRows) {
		err = auth.ErrInvalidCredentials
	}
	if err != nil {
		return Login{}, err
	}
	return Login{User: user, Token: token, ExpiresAt: expires}, nil
}

func (s *Auth) Authenticate(ctx context.Context, digest auth.TokenHash) (auth.Principal, error) {
	ctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	session, principal, touch, err := s.repo.FindSession(ctx, digest, s.touchInterval)
	if err != nil {
		return auth.Principal{}, err
	}
	if touch {
		if err := s.repo.TouchSession(ctx, session.ID, s.touchInterval); err != nil {
			return auth.Principal{}, err
		}
		// The conditional update can skip an expired or revoked session, an
		// inactive account, or a session another request just touched.
		_, principal, _, err = s.repo.FindSession(ctx, digest, s.touchInterval)
		if err != nil {
			return auth.Principal{}, err
		}
	}
	return principal, nil
}

func (s *Auth) CurrentUser(ctx context.Context, principal auth.Principal) (model.User, error) {
	ctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	user, err := s.repo.FindUserByID(ctx, principal.UserID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && user.Status != model.UserActive) {
		return model.User{}, auth.ErrUnauthenticated
	}
	return user, err
}

func (s *Auth) Sessions(ctx context.Context, principal auth.Principal) ([]model.Session, error) {
	ctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	return s.repo.ListSessions(ctx, principal.UserID)
}

func (s *Auth) RevokeSession(ctx context.Context, principal auth.Principal, id uuid.UUID) error {
	ctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	return s.repo.RevokeSession(ctx, principal.UserID, id)
}

func (s *Auth) RevokeAll(ctx context.Context, principal auth.Principal) error {
	ctx, cancel := context.WithTimeout(ctx, s.queryTimeout)
	defer cancel()
	return s.repo.RevokeAllSessions(ctx, principal.UserID)
}
