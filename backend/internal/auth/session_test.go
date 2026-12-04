package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestSessionTokens(t *testing.T) {
	seen := make(map[TokenHash]bool)
	for range 100 {
		token, digest, err := NewToken()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
		if err != nil || len(raw) != 32 || len(token) != 43 || sha256.Sum256(raw) != digest || seen[digest] {
			t.Fatal("token generation failed expected entropy or encoding checks")
		}
		computed, err := HashToken(token)
		if err != nil || computed != digest {
			t.Fatal("token did not round trip")
		}
		seen[digest] = true
	}
	for _, input := range []string{"", "bogus", strings.Repeat("A", 42) + "/", strings.Repeat("A", 42) + "B",
		strings.Repeat("A", 43) + "=", strings.Repeat("A", 42) + "\n"} {
		if _, err := HashToken(input); err != ErrUnauthenticated {
			t.Errorf("malformed token accepted: %q", input)
		}
	}
}
