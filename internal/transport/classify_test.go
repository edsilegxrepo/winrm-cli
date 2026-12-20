// Test strategy:
//   - Verifies ClassifyError exit-code/label precedence, RedactSecrets scrubbing
//     for raw and URL-encoded proxy credentials, and DoWithRetry shift-overflow
//     safety under large retry counts.
//   - Pure unit tests with synthetic errors and context timeouts (no network).
//   - Key edge cases: typed secrets.ErrKeyIO beating "access denied"/"integrity"
//     substrings, CredSSP network timeout classified as ExitNetwork, and
//     attempt counts > 6 capped cleanly.
//   - Platform notes: OS-independent.
package transport

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
	"github.com/masterzen/winrm"
)

// --- Error Classification ---

func TestClassifyError(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantCode  int
		wantLabel string
	}{
		{"nil", nil, config.ExitOK, "ok"},
		{"deadline", context.DeadlineExceeded, config.ExitTimeout, "timeout"},
		{"canceled", context.Canceled, config.ExitTimeout, "timeout"},
		{"wsman fault", &winrm.ExecuteCommandError{}, config.ExitWSManFault, "wsman_fault"},
		{"tls x509", x509.UnknownAuthorityError{}, config.ExitTLS, "tls"},
		{"tls string", errors.New("tls: handshake failure"), config.ExitTLS, "tls"},
		{"integrity", errors.New("SHA-256 verification failed"), config.ExitIntegrity, "integrity"},
		{"auth 401", errors.New("ntlm negotiation returned HTTP 401"), config.ExitAuth, "auth"},
		{"auth krb5", errors.New("invalid krb5.conf"), config.ExitAuth, "auth"},
		{"credssp network timeout", errors.New("credssp dial tcp: i/o timeout"), config.ExitNetwork, "network"},
		{"network dns", &net.DNSError{Err: "no such host", Name: "bad.invalid"}, config.ExitNetwork, "network"},
		{"network refused", errors.New("dial tcp: connection refused"), config.ExitNetwork, "network"},
		{"local io", os.ErrPermission, config.ExitLocalIO, "local_io"},
		{"secrets key auth", secrets.ErrKeyAuth, config.ExitAuth, "auth"},
		{"secrets integrity", secrets.ErrIntegrity, config.ExitIntegrity, "integrity"},
		{"secrets key io beats access denied substring", errors.Join(secrets.ErrKeyIO, errors.New("access denied on key file")), config.ExitLocalIO, "local_io"},
		{"secrets key io beats integrity substring", errors.Join(secrets.ErrKeyIO, errors.New("integrity check")), config.ExitLocalIO, "local_io"},
		{"fallback", errors.New("something unexpected"), config.ExitRuntime, "runtime"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, label := ClassifyError(tc.err)
			if code != tc.wantCode || label != tc.wantLabel {
				t.Fatalf("ClassifyError(%v) = (%d, %q), want (%d, %q)", tc.err, code, label, tc.wantCode, tc.wantLabel)
			}
		})
	}
}

// --- Secret Redaction ---

func TestRedactSecrets(t *testing.T) {
	msg := `Post "http://alice:S3cret!@proxy.internal:8080": auth failed with S3cret! and S3cret%21`
	got := RedactSecrets(msg, "http://alice:S3cret!@proxy.internal:8080")
	if strings.Contains(got, "S3cret!") || strings.Contains(got, "S3cret%21") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("secret not redacted: %q", got)
	}
}

// --- Retry Backoff Guard ---

func TestDoWithRetryShiftGuard(t *testing.T) {
	// Ensure large attempt counts cannot shift-overflow into a zero delay.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err := DoWithRetry(ctx, 100, 10*time.Millisecond, nil, "overflow_guard", func() error {
		return io.ErrUnexpectedEOF
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}
