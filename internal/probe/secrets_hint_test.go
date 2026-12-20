// Test strategy:
//   - Verifies IsSecretError classification, SecretHint remediation guidance,
//     SecretFailureReport stage layout/exit codes, password redaction, and
//     FormatText output for preflight secret resolution failures.
//   - Pure unit tests with synthetic wrapped errors (no filesystem or network).
//   - Key edge cases: ErrKeyIO combined with os.ErrNotExist vs permission errors,
//     unrelated errors returning empty hints, and unexpected error_code fallback.
//   - Platform notes: OS-independent; hints cover both Unix chmod and Windows DACLs.
package probe

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
)

// --- Secret Failure Hints & Report ---

func TestSecretHintAndFailureReport(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantCode  int
		wantLabel string
		wantHint  string
	}{
		{"KeyAuth", secrets.ErrKeyAuth, config.ExitAuth, "auth", "SECRETPROTECTOR_MASTER_KEY"},
		{"KeyIOMissing", errors.Join(secrets.ErrKeyIO, os.ErrNotExist), config.ExitLocalIO, "local_io", "path exists"},
		{"KeyIO", secrets.ErrKeyIO, config.ExitLocalIO, "local_io", "chmod 0400"},
		{"Integrity", secrets.ErrIntegrity, config.ExitIntegrity, "integrity", "v1:gcm:"},
		{"Timeout", context.DeadlineExceeded, config.ExitTimeout, "timeout", "--cmd-timeout"},
	}

	cfg := config.Defaults()
	cfg.Host = "srv01.corp.local"
	cfg.HTTPS = true
	cfg.Password = "DoNotLeakPassword!"

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := errors.Join(tc.err, errors.New("detail with DoNotLeakPassword!"))
			rep := SecretFailureReport(cfg, err)
			if rep.OK {
				t.Fatal("expected OK=false")
			}
			if rep.ErrorCode != tc.wantLabel {
				t.Fatalf("ErrorCode = %q, want %q", rep.ErrorCode, tc.wantLabel)
			}
			if got := rep.ExitCode(); got != tc.wantCode {
				t.Fatalf("ExitCode() = %d, want %d", got, tc.wantCode)
			}
			if len(rep.Stages) != 5 {
				t.Fatalf("expected 5 stages (secrets+dns+tcp+tls+auth_shell), got %d", len(rep.Stages))
			}
			if rep.Stages[0].Name != "secrets" || rep.Stages[0].Status != "fail" {
				t.Fatalf("unexpected first stage: %+v", rep.Stages[0])
			}
			if !strings.Contains(rep.Stages[0].Hint, tc.wantHint) {
				t.Fatalf("hint %q missing %q", rep.Stages[0].Hint, tc.wantHint)
			}
			if strings.Contains(rep.Stages[0].Error, "DoNotLeakPassword!") {
				t.Fatalf("error leaked password: %q", rep.Stages[0].Error)
			}
			for _, st := range rep.Stages[1:] {
				if st.Status != "skip" {
					t.Fatalf("expected stage %q skipped, got %q", st.Name, st.Status)
				}
			}

			var buf bytes.Buffer
			if err := FormatText(&buf, rep); err != nil {
				t.Fatalf("FormatText: %v", err)
			}
			if !strings.Contains(buf.String(), "FAIL") || !strings.Contains(buf.String(), "hint:") {
				t.Fatalf("unexpected FormatText output:\n%s", buf.String())
			}
		})
	}

	if h := SecretHint(errors.New("unrelated error")); h != "" {
		t.Fatalf("expected empty hint for unrelated error, got %q", h)
	}
	if !IsSecretError(secrets.ErrKeyAuth) || !IsSecretError(context.Canceled) || IsSecretError(errors.New("unrelated")) {
		t.Fatal("IsSecretError returned unexpected result")
	}
	r := Report{OK: false, ErrorCode: "unexpected", Stages: []Stage{{Name: "secrets", Status: "fail"}}}
	if got := r.ExitCode(); got != config.ExitRuntime {
		t.Fatalf("expected ExitRuntime fallback, got %d", got)
	}
}
