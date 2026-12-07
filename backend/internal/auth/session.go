package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"github.com/google/uuid"
)

const SessionCookie = "sentinel_session"

var (
	ErrValidation         = errors.New("validation failed")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUnauthenticated    = errors.New("unauthenticated")
	ErrEmailExists        = errors.New("email already exists")
	ErrSessionNotFound    = errors.New("session not found")
	ErrUnavailable        = errors.New("authentication storage unavailable")
)

type Principal struct {
	UserID    uuid.UUID
	SessionID uuid.UUID
	Email     string
	Status    string
}

type TokenHash [sha256.Size]byte

const tokenBytes = 32

func NewToken() (string, TokenHash, error) {
	var raw [tokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", TokenHash{}, errors.New("generate session token")
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), sha256.Sum256(raw[:]), nil
}

func HashToken(token string) (TokenHash, error) {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return TokenHash{}, ErrUnauthenticated
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != tokenBytes || base64.RawURLEncoding.EncodeToString(raw) != token {
		return TokenHash{}, ErrUnauthenticated
	}
	return sha256.Sum256(raw), nil
}

// StorageError carries only diagnostics safe for operational logging.
type StorageError struct {
	Operation  string
	OracleCode int
	Kind       string
}

func (e *StorageError) Error() string { return ErrUnavailable.Error() }
func (e *StorageError) Unwrap() error { return ErrUnavailable }
