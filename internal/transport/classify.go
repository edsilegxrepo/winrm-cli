// classify.go maps transport, protocol, TLS, secret, network, and local I/O errors
// to stable process exit codes/labels and scrubs sensitive values from diagnostic
// strings.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
	"github.com/masterzen/winrm"
)

// --- Error Classification ---

// ClassifyError maps an error to a granular exit code and stable error_code string.
// Precedence: nil -> timeout/cancel -> WS-Man fault -> typed secrets sentinels ->
// TLS -> integrity text -> HTTP auth text -> network -> auth protocol tokens ->
// local filesystem I/O -> runtime fallback.
func ClassifyError(err error) (int, string) {
	if err == nil {
		return config.ExitOK, config.ErrorCodeLabel(config.ExitOK)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return config.ExitTimeout, config.ErrorCodeLabel(config.ExitTimeout)
	}
	if _, ok := errors.AsType[*winrm.ExecuteCommandError](err); ok {
		return config.ExitWSManFault, config.ErrorCodeLabel(config.ExitWSManFault)
	}
	// Check typed secrets sentinels before substring matching so ACL/key messages
	// (which may contain "access" or "denied") are never misclassified as ExitAuth.
	if errors.Is(err, secrets.ErrKeyAuth) {
		return config.ExitAuth, config.ErrorCodeLabel(config.ExitAuth)
	}
	if errors.Is(err, secrets.ErrIntegrity) {
		return config.ExitIntegrity, config.ErrorCodeLabel(config.ExitIntegrity)
	}
	if errors.Is(err, secrets.ErrKeyIO) {
		return config.ExitLocalIO, config.ErrorCodeLabel(config.ExitLocalIO)
	}
	if isTLSError(err) {
		return config.ExitTLS, config.ErrorCodeLabel(config.ExitTLS)
	}
	msg := strings.ToLower(err.Error())
	for _, token := range []string{
		"sha-256 mismatch",
		"sha-256 verification failed",
		"integrity",
	} {
		if strings.Contains(msg, token) {
			return config.ExitIntegrity, config.ErrorCodeLabel(config.ExitIntegrity)
		}
	}
	for _, token := range []string{
		"http 401", "http 403", "error 401", "error 403", "error: 401", "error: 403",
		"unauthorized", "access denied",
	} {
		if strings.Contains(msg, token) {
			return config.ExitAuth, config.ErrorCodeLabel(config.ExitAuth)
		}
	}
	// Classify network before protocol tokens so e.g. "credssp dial tcp: i/o timeout"
	// reports ExitNetwork instead of ExitAuth.
	if isNetworkError(err, msg) {
		return config.ExitNetwork, config.ErrorCodeLabel(config.ExitNetwork)
	}
	for _, token := range []string{
		"ntlm:", "ntlm negotiation", "kerberos", "krb5", "ccache", "credssp", "client certificate is mapped",
	} {
		if strings.Contains(msg, token) {
			return config.ExitAuth, config.ErrorCodeLabel(config.ExitAuth)
		}
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrExist) {
		return config.ExitLocalIO, config.ErrorCodeLabel(config.ExitLocalIO)
	}
	if _, ok := errors.AsType[*fs.PathError](err); ok {
		return config.ExitLocalIO, config.ErrorCodeLabel(config.ExitLocalIO)
	}
	return config.ExitRuntime, config.ErrorCodeLabel(config.ExitRuntime)
}

// --- Error Matchers ---

// isTLSError reports whether err represents an x509/TLS verification or handshake failure.
func isTLSError(err error) bool {
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return true
	}
	if _, ok := errors.AsType[x509.SystemRootsError](err); ok {
		return true
	}
	if _, ok := errors.AsType[tls.RecordHeaderError](err); ok {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, token := range []string{
		"tls:", "x509:", "certificate ", "handshake failed", "unknown authority",
	} {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return false
}

// isNetworkError reports whether err represents a DNS, dial, timeout, or proxy transport failure.
func isNetworkError(err error, lowerMsg string) bool {
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		return true
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return true
	}
	for _, token := range []string{
		"connection refused", "connection reset", "no such host",
		"network is unreachable", "i/o timeout", "broken pipe",
		"proxy connect", "socks5", "timeout awaiting response headers",
	} {
		if strings.Contains(lowerMsg, token) {
			return true
		}
	}
	return false
}

// --- Secret Redaction ---

// RedactSecrets scrubs secret strings (passwords, proxy URL credentials) from diagnostic text.
func RedactSecrets(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		if s == "" {
			continue
		}
		out = strings.ReplaceAll(out, s, "[REDACTED]")
		// If s is a proxy URL with embedded userinfo, also scrub raw password and encoded form.
		if strings.Contains(s, "://") {
			if u, err := url.Parse(s); err == nil && u.User != nil {
				if pw, ok := u.User.Password(); ok && pw != "" {
					out = strings.ReplaceAll(out, pw, "[REDACTED]")
					out = strings.ReplaceAll(out, url.QueryEscape(pw), "[REDACTED]")
					out = strings.ReplaceAll(out, url.PathEscape(pw), "[REDACTED]")
				}
			}
		}
	}
	return out
}
