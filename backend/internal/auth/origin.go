package auth

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

var errOrigin = errors.New("invalid HTTP origin")

// NormalizeOrigin returns the HTTP origin, optionally extracting it from a Referer URL.
func NormalizeOrigin(raw string, referer bool) (string, error) {
	if strings.ContainsAny(raw, "\\,#") || strings.ContainsFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return "", errOrigin
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" ||
		(!referer && (u.Path != "" || u.ForceQuery || u.RawQuery != "")) {
		return "", errOrigin
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errOrigin
	}
	host := strings.ToLower(u.Hostname())
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Zone() != "" || strings.HasPrefix(u.Host, "[") != ip.Is6() {
			return "", errOrigin
		}
		host = ip.String()
	} else if strings.HasPrefix(u.Host, "[") || !validDNSHost(host) {
		return "", errOrigin
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return "", errOrigin
	}
	if port == "" {
		port = "443"
		if scheme == "http" {
			port = "80"
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", errOrigin
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.FormatUint(n, 10)), nil
}

func validDNSHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	// Browsers interpret numeric final labels as IPv4 syntax. Only accept
	// IPv4 addresses handled canonically by netip above.
	last := strings.TrimSuffix(host, ".")
	last = last[strings.LastIndexByte(last, '.')+1:]
	numeric := strings.Trim(last, "0123456789") == ""
	hex := strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == ""
	return !numeric && !hex
}
