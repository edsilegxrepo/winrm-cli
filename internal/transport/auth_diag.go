// auth_diag.go maps authentication, Kerberos, client-certificate, TLS, and HTTP
// 401/403 error messages to concise, actionable remediation hints for probe and
// CLI diagnostics.
package transport

import (
	"errors"
	"strings"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
)

// --- Diagnostic Rule Tables ---

// diagRule pairs a lowercased error substring with a human-readable remediation hint.
type diagRule struct {
	substr string
	hint   string
}

// ntstatusRules maps Windows NTSTATUS hex codes (primarily returned by CredSSP)
// to clear, actionable diagnostic hints.
var ntstatusRules = []diagRule{
	{
		substr: "0xc0000234",
		hint:   "Account is locked out on the remote host (STATUS_ACCOUNT_LOCKED_OUT / 0xC0000234); unlock it (e.g. 'net user <user> /active:yes') or wait for the lockout duration to expire",
	},
	{
		substr: "0xc000006a",
		hint:   "Wrong password for the specified account (STATUS_WRONG_PASSWORD / 0xC000006A)",
	},
	{
		substr: "0xc0000064",
		hint:   "User account does not exist on the target or domain (STATUS_NO_SUCH_USER / 0xC0000064)",
	},
	{
		substr: "0xc0000072",
		hint:   "User account is disabled on the remote host or domain (STATUS_ACCOUNT_DISABLED / 0xC0000072)",
	},
	{
		substr: "0xc0000071",
		hint:   "Account password has expired and must be changed (STATUS_PASSWORD_EXPIRED / 0xC0000071)",
	},
	{
		substr: "0xc0000224",
		hint:   "Account password must be changed before next logon (STATUS_PASSWORD_MUST_CHANGE / 0xC0000224)",
	},
	{
		substr: "0xc0000193",
		hint:   "User account has expired (STATUS_ACCOUNT_EXPIRED / 0xC0000193)",
	},
	{
		substr: "0xc000006d",
		hint:   "Logon failed — invalid username or password (STATUS_LOGON_FAILURE / 0xC000006D)",
	},
	{
		substr: "0xc000006e",
		hint:   "Account restriction prevents logon (STATUS_ACCOUNT_RESTRICTION / 0xC000006E); check blank-password, workstation, or logon-hour policies",
	},
	{
		substr: "0xc000015b",
		hint:   "Account lacks the required logon right (STATUS_LOGON_TYPE_NOT_GRANTED / 0xC000015B); check Administrators, Remote Management Users, and network logon policy",
	},
	{
		substr: "0xc000005e",
		hint:   "No logon server/domain controller is available to verify credentials (STATUS_NO_LOGON_SERVERS / 0xC000005E)",
	},
	{
		substr: "0xc0000022",
		hint:   "Access denied (STATUS_ACCESS_DENIED / 0xC0000022); verify account is in Administrators or Remote Management Users",
	},
	{
		substr: "0xc000006f",
		hint:   "Logon attempted outside permitted logon hours (STATUS_INVALID_LOGON_HOURS / 0xC000006F)",
	},
	{
		substr: "0xc0000070",
		hint:   "Account is not allowed to log on from this workstation (STATUS_INVALID_WORKSTATION / 0xC0000070)",
	},
	{
		substr: "0xc0000192",
		hint:   "Netlogon service is not started on the remote host (STATUS_NETLOGON_NOT_STARTED / 0xC0000192)",
	},
}

// krbRules maps Kerberos KDC/AP error identifiers to actionable diagnostic hints.
var krbRules = []diagRule{
	{
		substr: "kdc_err_preauth_failed",
		hint:   "Kerberos pre-authentication failed (wrong password or stale key)",
	},
	{
		substr: "kdc_err_client_revoked",
		hint:   "Kerberos account is disabled, locked out, or revoked in Active Directory",
	},
	{
		substr: "kdc_err_c_principal_unknown",
		hint:   "Unknown Kerberos user principal; verify --username and --realm",
	},
	{
		substr: "kdc_err_s_principal_unknown",
		hint:   "Service principal not found in KDC; use the FQDN or pass --spn HTTP/<fqdn>",
	},
	{
		substr: "kdc_err_key_expired",
		hint:   "Kerberos account password or key has expired",
	},
	{
		substr: "krb_ap_err_skew",
		hint:   "Clock skew between client and KDC/target exceeds the allowed threshold (typically 5 minutes)",
	},
	{
		substr: "krb_ap_err_tkt_expired",
		hint:   "Kerberos ticket has expired; run kinit to obtain a fresh TGT",
	},
}

// certTLSRules maps common client-cert and TLS failure tokens to actionable hints.
var certTLSRules = []diagRule{
	{
		substr: "client certificate is mapped",
		hint:   "Client certificate is not mapped to an account on the remote host or cert auth is disabled",
	},
	{
		substr: "unknown authority",
		hint:   "Server certificate CA is not trusted; pass --cacert <ca.pem>",
	},
	{
		substr: "certificate has expired",
		hint:   "Certificate has expired; renew it or check system clock",
	},
	{
		substr: "not yet valid",
		hint:   "Certificate is not yet valid; check system clock skew",
	},
	{
		substr: "doesn't contain any ip sans",
		hint:   "Server certificate lacks an IP SAN for the target address; pass --tls-server-name <dns-san>",
	},
	{
		substr: "certificate is valid for",
		hint:   "Server certificate hostname mismatch; pass --tls-server-name matching a certificate SAN",
	},
}

// --- Error Diagnosis ---

// DiagnoseAuthError inspects err and auth mode and returns a clear, actionable
// remediation hint distinguishing NTSTATUS codes, Kerberos KDC errors, client-cert
// and TLS failures, and HTTP 401 vs 403 responses.
func DiagnoseAuthError(err error, auth config.AuthMode) string {
	if err != nil {
		// Leave secret-resolution hints to probe.SecretHint.
		if errors.Is(err, secrets.ErrKeyAuth) || errors.Is(err, secrets.ErrKeyIO) || errors.Is(err, secrets.ErrIntegrity) {
			return ""
		}
		// Match from most specific (NTSTATUS/KDC/TLS) to generic HTTP status codes.
		msg := strings.ToLower(err.Error())
		if hint := matchDiagRules(msg, ntstatusRules); hint != "" {
			return hint
		}
		if hint := matchDiagRules(msg, krbRules); hint != "" {
			return hint
		}
		if hint := matchDiagRules(msg, certTLSRules); hint != "" {
			return hint
		}
		// Check 403 before 401 so authorization failures report permission guidance.
		for _, token := range []string{"http 403", "error 403", "error: 403", "403 forbidden"} {
			if strings.Contains(msg, token) {
				if auth == config.AuthCert {
					return "HTTP 403 Forbidden: verify the client certificate mapping is enabled and bound to an authorized account"
				}
				return "HTTP 403 Forbidden: authenticated, but account lacks WinRM/admin permission (check Administrators or Remote Management Users)"
			}
		}
		for _, token := range []string{"http 401", "error 401", "error: 401", "unauthorized"} {
			if strings.Contains(msg, token) {
				if auth == config.AuthCert {
					return "HTTP 401 Unauthorized: verify Certificate auth is enabled on the WinRM listener and the client certificate is trusted and mapped to an account"
				}
				return "HTTP 401 Unauthorized: Windows WinRM does not return NTSTATUS detail over NTLM/Basic; check wrong password, locked/disabled/expired account, or listener auth config (Event Log IDs 4625/4740)"
			}
		}
	}

	return defaultAuthHint(auth)
}

// matchDiagRules returns the hint for the first rule matching lowerMsg.
func matchDiagRules(lowerMsg string, rules []diagRule) string {
	for _, r := range rules {
		if strings.Contains(lowerMsg, r.substr) {
			return r.hint
		}
	}
	return ""
}

// defaultAuthHint returns a mode-specific fallback hint when no error rule matched.
func defaultAuthHint(auth config.AuthMode) string {
	switch auth {
	case config.AuthKerberos:
		return "Check KDC reachability (TCP/UDP 88), clock skew, SPN registration, and krb5.conf"
	case config.AuthCredSSP:
		return "Verify CredSSP is enabled on the target and check --credssp-min-version"
	case config.AuthCert:
		return "Verify the client certificate is mapped to an account and trusted on the target"
	default:
		return "Verify credentials, WinRM auth configuration, and AllowUnencrypted/HTTPS settings"
	}
}
