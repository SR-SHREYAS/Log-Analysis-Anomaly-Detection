package auth

import (
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

func NormalizeEmail(input string) (string, bool) {
	if !utf8.ValidString(input) {
		return "", false
	}
	email := strings.ToLower(strings.TrimSpace(input))
	if len(email) > 254 || strings.ContainsFunc(email, unicode.IsControl) {
		return "", false
	}
	address, err := mail.ParseAddress(email)
	if err != nil || address.Name != "" {
		return "", false
	}
	if address.Address == email {
		return email, true
	}
	// ParseAddress unquotes quoted local parts. Require the closing quote to
	// be followed directly by the unchanged domain, without comments or angles.
	if strings.HasPrefix(email, "\"") {
		for i := 1; i < len(email); i++ {
			switch email[i] {
			case '\\':
				i++
			case '"':
				domain := email[i+1:]
				if strings.HasPrefix(domain, "@") && strings.HasSuffix(address.Address, domain) {
					return email, true
				}
				return "", false
			}
		}
	}
	return "", false
}

func NormalizeDisplayName(input string) (string, bool) {
	if !utf8.ValidString(input) {
		return "", false
	}
	name := strings.TrimSpace(input)
	return name, name != "" && utf8.RuneCountInString(name) <= 100 && !strings.ContainsFunc(name, unicode.IsControl)
}

// ParseUUID accepts only the hyphenated form used in public resource URLs.
func ParseUUID(raw string) (uuid.UUID, bool) {
	id, err := uuid.Parse(raw)
	return id, err == nil && strings.EqualFold(id.String(), raw)
}
