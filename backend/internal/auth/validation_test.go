package auth

import (
	"strings"
	"testing"
)

func TestNormalizeEmail(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"  Example.User+TAG@Example.Org\t", "example.user+tag@example.org"},
		{`"Quoted User"@Example.Org`, `"quoted user"@example.org`},
		{"Display Name <test@example.org>", ""},
		{"<test@example.org>", ""},
		{"test@example.org (comment)", ""},
		{"test@example.org,other@example.org", ""},
		{"a@b@c", ""},
		{"bad\xff@example.org", ""},
		{strings.Repeat("é", 120) + "@longexample.org", ""},
	} {
		got, valid := NormalizeEmail(tc.input)
		if got != tc.want || valid != (tc.want != "") {
			t.Errorf("NormalizeEmail(%q) = %q, %v", tc.input, got, valid)
		}
	}
}

func TestNormalizeDisplayName(t *testing.T) {
	if got, ok := NormalizeDisplayName("\u2002Example 世界  "); !ok || got != "Example 世界" {
		t.Errorf("display name = %q, %v", got, ok)
	}
	for _, value := range []string{"", "  ", "has\ncontrol", "\xff", strings.Repeat("界", 101)} {
		if _, ok := NormalizeDisplayName(value); ok {
			t.Errorf("invalid display name %q accepted", value)
		}
	}
}
