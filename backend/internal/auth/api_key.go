package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

const keyMarker = "sk_live_"

var (
	ErrInvalidAPIKey  = errors.New("invalid API key")
	ErrAPIKeyNotFound = errors.New("API key not found")
	ErrAPIKeyInactive = errors.New("API key cannot be rotated")
)

func GenerateAPIKey() (secret, prefix string, digest [32]byte, err error) {
	var random [32]byte
	if _, err = rand.Read(random[:]); err != nil {
		return
	}
	secret = keyMarker + base64.RawURLEncoding.EncodeToString(random[:])
	return secret, secret[:len(keyMarker)+8], sha256.Sum256([]byte(secret)), nil
}

func APIKeyDigest(secret string) ([32]byte, bool) {
	if len(secret) != len(keyMarker)+base64.RawURLEncoding.EncodedLen(32) || !strings.HasPrefix(secret, keyMarker) {
		return [32]byte{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(secret[len(keyMarker):])
	if err != nil || len(raw) != 32 || keyMarker+base64.RawURLEncoding.EncodeToString(raw) != secret {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(secret)), true
}
