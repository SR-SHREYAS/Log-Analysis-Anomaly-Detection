package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

func TestPasswordHashAndVerify(t *testing.T) {
	h, err := NewPasswordHasher(2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	password := "  नमस्ते healthy 🐦  "
	first, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	second, err := h.Hash(ctx, password)
	if err != nil {
		t.Fatal(err)
	}
	p, salt1, key, err := parseHash(first)
	if err != nil || p != currentParameters() || len(key) != 32 {
		t.Fatalf("first PHC hash violates policy: %v", err)
	}
	_, salt2, _, err := parseHash(second)
	if err != nil || string(salt1) == string(salt2) {
		t.Fatal("salts should be independent")
	}

	for _, tc := range []struct {
		cleartext string
		match     bool
	}{{password, true}, {strings.TrimSpace(password), false}, {"incorrect password", false}} {
		match, rehash, err := h.Verify(ctx, tc.cleartext, first)
		if err != nil || match != tc.match || rehash {
			t.Fatalf("verify = %v, %v, %v", match, rehash, err)
		}
	}
	oldKey := argon2.IDKey([]byte(password), salt1, 1, 1024, 1, 32)
	old := fmt.Sprintf("$argon2id$v=19$m=1024,t=1,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt1), base64.RawStdEncoding.EncodeToString(oldKey))
	if match, rehash, err := h.Verify(ctx, password, old); err != nil || !match || !rehash {
		t.Fatalf("verify previous policy = %v, %v, %v", match, rehash, err)
	}
	if match, rehash, err := h.Verify(ctx, password, DummyHash); err != nil || match || rehash {
		t.Fatalf("dummy verification = %v, %v, %v", match, rehash, err)
	}
}

func TestRejectInvalidPHCBeforeHashing(t *testing.T) {
	h, err := NewPasswordHasher(1)
	if err != nil {
		t.Fatal(err)
	}
	h.slots <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	bad := []string{
		"", DummyHash + "$", DummyHash + "=", strings.Repeat("x", 513),
		strings.Replace(DummyHash, "argon2id", "argon2i", 1),
		strings.Replace(DummyHash, "v=19", "v=16", 1),
		strings.Replace(DummyHash, "t=3", "t=4", 1),
		strings.Replace(DummyHash, "t=3", "t=0", 1),
		strings.Replace(DummyHash, "m=65536", "m=65537", 1),
		strings.Replace(DummyHash, "m=65536", "m=07", 1),
		strings.Replace(DummyHash, "m=65536", "m=7", 1),
		strings.Replace(DummyHash, "p=1", "p=5", 1),
		strings.Replace(DummyHash, "p=1", "p=999999999999999999999999", 1),
		strings.Replace(DummyHash, "t=3,p=1", "p=1,t=3", 1),
		strings.Replace(DummyHash, "c2VudGlu", "c2Vu\ndGlu", 1),
		strings.Replace(DummyHash, "c2VudGluZWwtZHVtbXkwMQ", "c2VudGluZWwtZHVtbXkwMR", 1),
	}
	for _, hash := range bad {
		if _, _, err := h.Verify(ctx, "valid length anyway", hash); !errors.Is(err, errHashFormat) {
			t.Fatalf("accepted malformed PHC data: %q (%v)", hash, err)
		}
	}
}

func TestPasswordPolicyAndBoundedWork(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{strings.Repeat("🚀", 128), true}, {strings.Repeat("🚀", 129), false},
		{strings.Repeat("a", 129), false}, {strings.Repeat("a", 12), true},
		{strings.Repeat("a", 11), false}, {strings.Repeat(" ", 12), true},
		{"invalid UTF8\xff", false},
	} {
		if ValidPassword(tc.value) != tc.valid {
			t.Errorf("password validation disagreed for %q", tc.value)
		}
	}
	for _, count := range []int{-1, 0, MaxHashConcurrency + 1} {
		if _, err := NewPasswordHasher(count); err == nil {
			t.Fatalf("accepted concurrency of %d", count)
		}
	}

	h, err := NewPasswordHasher(1)
	if err != nil {
		t.Fatal(err)
	}
	h.slots <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "queued valid password"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued hash bypassed capacity or context: %v", err)
	}
	if _, _, err := h.Verify(ctx, "queued valid password", DummyHash); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued verification bypassed capacity or context: %v", err)
	}
	<-h.slots
	if _, err := h.Hash(t.Context(), "slot now available"); err != nil {
		t.Fatal(err)
	}
}
