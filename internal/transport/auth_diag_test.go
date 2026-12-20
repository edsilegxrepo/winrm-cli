// Test strategy:
//   - Verifies DiagnoseAuthError rule matching across Windows NTSTATUS codes,
//     Kerberos KDC/AP identifiers, client-cert/TLS failures, HTTP 401/403
//     responses, secrets sentinel deferral, and auth-mode fallback hints.
//   - Pure table-driven unit tests with synthetic errors (no network or I/O).
//   - Key edge cases: case-insensitive NTSTATUS matching, cert-specific 401/403
//     wording, and empty hints for secrets errors owned by probe.SecretHint.
//   - Platform notes: OS-independent.
package transport

import (
	"errors"
	"strings"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
)

// --- Diagnostic Rule Matching ---

func TestDiagnoseAuthError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		auth config.AuthMode
		want string
	}{
		{"credssp locked out", errors.New("create shell: credssp server returned error code 0xC0000234"), config.AuthCredSSP, "STATUS_ACCOUNT_LOCKED_OUT"},
		{"credssp wrong password", errors.New("credssp 0xC000006A"), config.AuthCredSSP, "STATUS_WRONG_PASSWORD"},
		{"credssp no such user", errors.New("credssp 0xc0000064"), config.AuthCredSSP, "STATUS_NO_SUCH_USER"},
		{"credssp disabled", errors.New("credssp 0xC0000072"), config.AuthCredSSP, "STATUS_ACCOUNT_DISABLED"},
		{"credssp pwd expired", errors.New("credssp 0xC0000071"), config.AuthCredSSP, "STATUS_PASSWORD_EXPIRED"},
		{"credssp pwd must change", errors.New("credssp 0xC0000224"), config.AuthCredSSP, "STATUS_PASSWORD_MUST_CHANGE"},
		{"credssp account expired", errors.New("credssp 0xC0000193"), config.AuthCredSSP, "STATUS_ACCOUNT_EXPIRED"},
		{"credssp logon failure", errors.New("credssp 0xC000006D"), config.AuthCredSSP, "STATUS_LOGON_FAILURE"},
		{"credssp restriction", errors.New("credssp 0xC000006E"), config.AuthCredSSP, "STATUS_ACCOUNT_RESTRICTION"},
		{"credssp logon type", errors.New("credssp 0xC000015B"), config.AuthCredSSP, "STATUS_LOGON_TYPE_NOT_GRANTED"},
		{"credssp no logon servers", errors.New("credssp 0xC000005E"), config.AuthCredSSP, "STATUS_NO_LOGON_SERVERS"},
		{"credssp access denied", errors.New("credssp 0xC0000022"), config.AuthCredSSP, "STATUS_ACCESS_DENIED"},
		{"credssp logon hours", errors.New("credssp 0xC000006F"), config.AuthCredSSP, "STATUS_INVALID_LOGON_HOURS"},
		{"credssp workstation", errors.New("credssp 0xC0000070"), config.AuthCredSSP, "STATUS_INVALID_WORKSTATION"},
		{"credssp netlogon stopped", errors.New("credssp 0xC0000192"), config.AuthCredSSP, "STATUS_NETLOGON_NOT_STARTED"},
		{"krb preauth", errors.New("KDC_ERR_PREAUTH_FAILED"), config.AuthKerberos, "pre-authentication failed"},
		{"krb revoked", errors.New("KDC_ERR_CLIENT_REVOKED"), config.AuthKerberos, "disabled, locked out, or revoked"},
		{"krb user unknown", errors.New("KDC_ERR_C_PRINCIPAL_UNKNOWN"), config.AuthKerberos, "Unknown Kerberos user principal"},
		{"krb spn unknown", errors.New("KDC_ERR_S_PRINCIPAL_UNKNOWN"), config.AuthKerberos, "Service principal not found"},
		{"krb key expired", errors.New("KDC_ERR_KEY_EXPIRED"), config.AuthKerberos, "password or key has expired"},
		{"krb skew", errors.New("KRB_AP_ERR_SKEW"), config.AuthKerberos, "Clock skew"},
		{"krb tkt expired", errors.New("KRB_AP_ERR_TKT_EXPIRED"), config.AuthKerberos, "ticket has expired"},
		{"cert unmapped", errors.New("no client certificate is mapped"), config.AuthCert, "not mapped to an account"},
		{"tls unknown ca", errors.New("x509: certificate signed by unknown authority"), config.AuthNTLM, "--cacert"},
		{"tls expired", errors.New("x509: certificate has expired"), config.AuthNTLM, "expired"},
		{"tls not yet valid", errors.New("x509: certificate is not yet valid"), config.AuthNTLM, "clock skew"},
		{"tls ip sans", errors.New("x509: cannot validate certificate because it doesn't contain any IP SANs"), config.AuthNTLM, "--tls-server-name"},
		{"tls hostname mismatch", errors.New("x509: certificate is valid for foo, not bar"), config.AuthNTLM, "--tls-server-name"},
		{"http 403 default", errors.New("HTTP 403"), config.AuthNTLM, "lacks WinRM/admin permission"},
		{"http 403 cert", errors.New("HTTP 403"), config.AuthCert, "certificate mapping"},
		{"http 401 ntlm", errors.New("ntlm negotiation returned HTTP 401"), config.AuthNTLM, "does not return NTSTATUS detail"},
		{"http 401 cert", errors.New("HTTP 401"), config.AuthCert, "Certificate auth is enabled"},
		{"secrets key auth defers", secrets.ErrKeyAuth, config.AuthNTLM, ""},
		{"secrets integrity defers", secrets.ErrIntegrity, config.AuthNTLM, ""},
		{"secrets key io defers", secrets.ErrKeyIO, config.AuthNTLM, ""},
		{"fallback kerberos", errors.New("unexpected krb failure"), config.AuthKerberos, "KDC reachability"},
		{"fallback credssp", errors.New("unexpected ssp failure"), config.AuthCredSSP, "--credssp-min-version"},
		{"fallback cert", errors.New("unexpected cert failure"), config.AuthCert, "mapped to an account"},
		{"fallback basic", errors.New("unexpected basic failure"), config.AuthBasic, "AllowUnencrypted/HTTPS"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DiagnoseAuthError(tc.err, tc.auth)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("DiagnoseAuthError(%v, %s) = %q, want empty", tc.err, tc.auth, got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("DiagnoseAuthError(%v, %s) = %q, want substring %q", tc.err, tc.auth, got, tc.want)
			}
		})
	}
}
