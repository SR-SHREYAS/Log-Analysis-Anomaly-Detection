package auth

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestGenerateAPIKey(t *testing.T) {
	secret, prefix, digest, err := GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, prefix) || len(prefix) != 16 || digest != sha256.Sum256([]byte(secret)) {
		t.Fatal("invalid display prefix or digest")
	}
	validDigest, ok := APIKeyDigest(secret)
	if !ok || validDigest != digest {
		t.Fatal("canonical secret did not verify")
	}
	other, _, _, err := GenerateAPIKey()
	if err != nil || other == secret {
		t.Fatal("second key is not independent")
	}
	for _, invalid := range []string{secret + "=", secret[1:], " " + secret, secret[:len(secret)-1] + "+", secret[:len(secret)-1] + "B"} {
		if _, ok := APIKeyDigest(invalid); ok {
			t.Error("accepted invalid encoding")
		}
	}
}
