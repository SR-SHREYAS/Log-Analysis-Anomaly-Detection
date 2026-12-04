package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxPasswordBytes   = 512
	MaxHashConcurrency = 8
	// Verification caps apply to parameters read from the database.
	maxMemory      = 65536
	maxIterations  = 3
	maxParallelism = 4
	saltLength     = 16
	keyLength      = 32
	DummyHash      = "$argon2id$v=19$m=65536,t=3,p=1$c2VudGluZWwtZHVtbXkwMQ$n96JRLt9ZkI+2aujQgj7Fwct6WZ8l6qLjjcarMyd91s"
)

var errHashFormat = errors.New("invalid Argon2id hash")

type parameters struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
}

func currentParameters() parameters {
	return parameters{memory: 65536, iterations: 3, parallelism: 1}
}

type PasswordHasher struct {
	slots chan struct{}
}

func NewPasswordHasher(concurrency int) (*PasswordHasher, error) {
	if concurrency < 1 || concurrency > MaxHashConcurrency {
		return nil, fmt.Errorf("password hash concurrency must be between 1 and %d", MaxHashConcurrency)
	}
	return &PasswordHasher{slots: make(chan struct{}, concurrency)}, nil
}

func ValidPassword(password string) bool {
	if len(password) > MaxPasswordBytes || !utf8.ValidString(password) {
		return false
	}
	length := utf8.RuneCountInString(password)
	return length >= 12 && length <= 128
}

func (h *PasswordHasher) Hash(ctx context.Context, password string) (string, error) {
	if !ValidPassword(password) {
		return "", ErrValidation
	}
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", errors.New("generate password salt")
	}
	p := currentParameters()
	key, err := h.derive(ctx, password, salt, p)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		p.memory, p.iterations, p.parallelism, base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify reports a policy mismatch only after the password has matched.
func (h *PasswordHasher) Verify(ctx context.Context, password, encoded string) (match, rehash bool, err error) {
	p, salt, expected, err := parseHash(encoded)
	if err != nil {
		return false, false, err
	}
	if !ValidPassword(password) {
		return false, false, nil
	}
	key, err := h.derive(ctx, password, salt, p)
	if err != nil {
		return false, false, err
	}
	match = subtle.ConstantTimeCompare(key, expected) == 1
	return match, match && p != currentParameters(), nil
}

func (h *PasswordHasher) derive(ctx context.Context, password string, salt []byte, p parameters) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := argon2.IDKey([]byte(password), salt, p.iterations, p.memory, p.parallelism, keyLength)
	return key, ctx.Err()
}

func parseHash(encoded string) (parameters, []byte, []byte, error) {
	var p parameters
	if len(encoded) > 512 {
		return p, nil, nil, errHashFormat
	}
	fields := strings.Split(encoded, "$")
	if len(fields) != 6 || fields[0] != "" || fields[1] != "argon2id" || fields[2] != "v=19" {
		return p, nil, nil, errHashFormat
	}
	settings := strings.Split(fields[3], ",")
	if len(settings) != 3 {
		return p, nil, nil, errHashFormat
	}
	memory := hashParameter(settings[0], "m=", maxMemory)
	iterations := hashParameter(settings[1], "t=", maxIterations)
	parallelism := hashParameter(settings[2], "p=", maxParallelism)
	if parallelism == 0 || iterations == 0 || memory < 8*parallelism {
		return p, nil, nil, errHashFormat
	}
	salt := decodePHCField(fields[4], saltLength)
	key := decodePHCField(fields[5], keyLength)
	if salt == nil || key == nil {
		return p, nil, nil, errHashFormat
	}
	return parameters{uint32(memory), uint32(iterations), uint8(parallelism)}, salt, key, nil
}

func hashParameter(field, prefix string, limit int) int {
	value, found := strings.CutPrefix(field, prefix)
	n, err := strconv.Atoi(value)
	if !found || err != nil || n < 1 || n > limit || strconv.Itoa(n) != value {
		return 0
	}
	return n
}

func decodePHCField(value string, size int) []byte {
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != size || base64.RawStdEncoding.EncodeToString(decoded) != value {
		return nil
	}
	return decoded
}
