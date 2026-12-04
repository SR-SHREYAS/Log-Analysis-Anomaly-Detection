package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCSRFOriginValidation(t *testing.T) {
	engine := gin.New()
	engine.Use(CSRF([]string{"https://sentinel.test:443", "http://[::1]:5173"}))
	engine.Any("/", func(c *gin.Context) { c.Status(204) })

	for _, tc := range []struct {
		name              string
		origins, referers []string
		want              int
	}{
		{"origin", []string{"HTTPS://SENTINEL.TEST:443"}, nil, 204},
		{"referer fallback", nil, []string{"https://sentinel.test/some/path?q=1"}, 204},
		{"both matching", []string{"https://sentinel.test"}, []string{"https://sentinel.test:443/a"}, 204},
		{"ipv6", []string{"http://[0:0:0:0:0:0:0:1]:5173"}, nil, 204},
		{"missing", nil, nil, 403},
		{"null", []string{"null"}, nil, 403},
		{"empty", []string{""}, []string{"https://sentinel.test/"}, 403},
		{"conflict", []string{"https://sentinel.test"}, []string{"http://[::1]:5173/"}, 403},
		{"untrusted", []string{"https://example.test"}, nil, 403},
		{"wrong scheme", []string{"http://sentinel.test:443"}, nil, 403},
		{"wrong port", []string{"https://sentinel.test:444"}, nil, 403},
		{"suffix", []string{"https://evil-sentinel.test"}, nil, 403},
		{"prefix", []string{"https://sentinel.test.attacker.test"}, nil, 403},
		{"userinfo", []string{"https://sentinel.test@evil.test"}, nil, 403},
		{"path", []string{"https://sentinel.test/"}, nil, 403},
		{"query", []string{"https://sentinel.test?"}, nil, 403},
		{"encoded host", []string{"https://sentinel%2etest"}, nil, 403},
		{"fragment", []string{"https://sentinel.test#"}, nil, 403},
		{"malformed port", []string{"https://sentinel.test:"}, nil, 403},
		{"backslash", []string{`https://sentinel.test\@evil.test`}, nil, 403},
		{"ambiguous", []string{"https://sentinel.test https://evil.test"}, nil, 403},
		{"merged headers", []string{"https://sentinel.test,https://sentinel.test"}, nil, 403},
		{"repeated", []string{"https://sentinel.test", "https://sentinel.test"}, nil, 403},
		{"repeated referer", nil, []string{"https://sentinel.test", "https://sentinel.test"}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, method := range []string{http.MethodPost, http.MethodDelete} {
				req := httptest.NewRequest(method, "https://sentinel.test/", nil)
				req.Header.Set("X-Forwarded-Host", "sentinel.test")
				req.Header.Set("X-Forwarded-Proto", "https")
				req.Header["Origin"] = tc.origins
				req.Header["Referer"] = tc.referers
				res := httptest.NewRecorder()
				engine.ServeHTTP(res, req)
				if res.Code != tc.want {
					t.Fatalf("%s returned %d, want %d", method, res.Code, tc.want)
				}
			}
		})
	}
	res := httptest.NewRecorder()
	engine.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/", nil))
	if res.Code != 204 {
		t.Fatal("safe GET should permit missing origin")
	}
}
