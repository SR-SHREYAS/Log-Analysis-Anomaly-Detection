package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
)

func TestProvisioningCLI(t *testing.T) {
	args := []string{"create", "--email", "Person@example.test", "--display-name", "Example Person", "--password-stdin"}
	for _, tc := range []struct {
		name, input string
		args        []string
		result      error
		want        int
		call        bool
	}{
		{"stdin success", "   example password 世界  \r\n", args, nil, 0, true},
		{"stdin EOF", "   example password 世界  ", args, nil, 0, true},
		{"duplicate", "   example password 世界  \n", args, auth.ErrEmailExists, 1, true},
		{"database outage", "   example password 世界  \n", args, errors.New("sensitive details"), 1, true},
		{"policy rejected", "short\n", args, auth.ErrValidation, 1, true},
		{"opt in required", "ignored", args[:len(args)-1], nil, 1, false},
		{"no argument password", "", append(append([]string{}, args...), "--password", "secret-on-argv"), nil, 2, false},
		{"no positional password", "", append(append([]string{}, args...), "secret-on-argv"), nil, 2, false},
		{"too many lines", "ignored\nanother\n", args, nil, 1, false},
		{"too many bytes", strings.Repeat("x", 513), args, nil, 1, false},
		{"missing flags", "", []string{"create", "--password-stdin"}, nil, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output, stderr bytes.Buffer
			var called bool
			exit := run(t.Context(), tc.args, strings.NewReader(tc.input), &output, &stderr,
				func(_ context.Context, email, password, name string) error {
					called = true
					if email != args[2] || name != args[4] {
						t.Fatal("CLI did not pass the expected account fields")
					}
					want := strings.TrimSuffix(strings.TrimSuffix(tc.input, "\n"), "\r")
					if password != want {
						t.Fatal("CLI changed the password")
					}
					return tc.result
				})
			if exit != tc.want || called != tc.call {
				t.Fatalf("exit=%d, called=%v, stderr=%q", exit, called, stderr.String())
			}
			for _, secret := range []string{"example password", "short", "secret-on-argv", "sensitive details"} {
				if strings.Contains(output.String()+stderr.String(), secret) {
					t.Fatal("CLI output exposed sensitive material")
				}
			}
		})
	}
}
