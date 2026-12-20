// Package probe runs a read-only, multi-stage WinRM connectivity diagnostic
// (DNS, TCP, TLS, and auth/shell open+close) and emits redacted text or JSON
// reports without executing remote commands.
//
// Core components:
//   - Report, Stage, ExitCode: structured diagnostic result model and exit-code
//     mapping aligned with config exit constants.
//   - IsSecretError, SecretHint, SecretFailureReport: preflight failure reporting
//     when encrypted secret resolution fails before network probing.
//   - Run: orchestrates DNS, TCP (direct, SOCKS5, or HTTP/HTTPS CONNECT proxy),
//     TLS certificate/version inspection, and Kerberos/CredSSP/NTLM/shell checks.
//   - FormatText, FormatJSON: deterministic report formatters.
//
// Data flow: config.Config drives sequential stages inside Run; downstream stages
// are marked "skip" when DNS or TCP fails, and all error messages and proxy URLs
// are scrubbed via transport.RedactSecrets / redactProxyURL before being stored.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	krbconfig "github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
)

// --- Report Types & Exit Code Mapping ---

// Stage captures the outcome, latency, details, and remediation hint of one probe stage.
type Stage struct {
	Name       string            `json:"name"`
	Status     string            `json:"status"` // "pass", "warn", "fail", "skip"
	DurationMS int64             `json:"duration_ms"`
	Details    map[string]string `json:"details,omitempty"`
	Error      string            `json:"error,omitempty"`
	Hint       string            `json:"hint,omitempty"`
}

// Report aggregates all diagnostic probe stages without exposing any secret values.
type Report struct {
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	HTTPS      bool     `json:"https"`
	Auth       string   `json:"auth"`
	OK         bool     `json:"ok"`
	ErrorCode  string   `json:"error_code,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Stages     []Stage  `json:"stages"`
	Warnings   []string `json:"warnings,omitempty"`
}

// ExitCode maps the first failing probe stage to a granular process exit code.
func (r Report) ExitCode() int {
	if r.OK {
		return config.ExitOK
	}
	for _, st := range r.Stages {
		if st.Status != "fail" {
			continue
		}
		switch st.Name {
		case "secrets":
			switch r.ErrorCode {
			case config.ErrorCodeLabel(config.ExitAuth):
				return config.ExitAuth
			case config.ErrorCodeLabel(config.ExitIntegrity):
				return config.ExitIntegrity
			case config.ErrorCodeLabel(config.ExitLocalIO):
				return config.ExitLocalIO
			case config.ErrorCodeLabel(config.ExitTimeout):
				return config.ExitTimeout
			default:
				return config.ExitRuntime
			}
		case "dns", "tcp":
			return config.ExitNetwork
		case "tls":
			return config.ExitTLS
		case "auth_shell":
			if code, _ := transport.ClassifyError(errors.New(st.Error)); code != config.ExitRuntime {
				return code
			}
			return config.ExitAuth
		}
	}
	return config.ExitRuntime
}

// --- Preflight Secret Failure Helpers ---

// IsSecretError reports whether err is a preflight secret resolution or context error
// that should emit a structured secrets failure report during check.
func IsSecretError(err error) bool {
	return errors.Is(err, secrets.ErrKeyAuth) ||
		errors.Is(err, secrets.ErrKeyIO) ||
		errors.Is(err, secrets.ErrIntegrity) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// SecretHint returns an actionable, non-leaking remediation hint for secret resolution errors.
func SecretHint(err error) string {
	switch {
	case errors.Is(err, secrets.ErrKeyAuth):
		return "check SECRETPROTECTOR_MASTER_KEY, --master-key-env, or --master-key-file (expected 64-char hex or 32-byte raw key)"
	case errors.Is(err, secrets.ErrKeyIO) && errors.Is(err, os.ErrNotExist):
		return "verify the --master-key-file path exists and is readable"
	case errors.Is(err, secrets.ErrKeyIO):
		return "ensure --master-key-file exists outside shared/temp folders with chmod 0400 (Unix) or owner-only NTFS DACL (Windows)"
	case errors.Is(err, secrets.ErrIntegrity):
		return "verify ciphertext starts with v1:gcm:, master key matches, and --host/--username match the AAD used during encryption"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "retry or increase --cmd-timeout"
	default:
		return ""
	}
}

// SecretFailureReport builds a structured preflight Report when secret resolution fails
// before DNS/TCP/TLS probing begins, ensuring zero secret leakage in text or JSON output.
func SecretFailureReport(cfg config.Config, err error) Report {
	_, label := transport.ClassifyError(err)
	skipDetails := map[string]string{"reason": "skipped due to secret resolution failure"}
	stages := []Stage{
		{
			Name:   "secrets",
			Status: "fail",
			Error:  transport.RedactSecrets(err.Error(), cfg.Password, cfg.Proxy),
			Hint:   SecretHint(err),
		},
		{Name: "dns", Status: "skip", Details: skipDetails},
		{Name: "tcp", Status: "skip", Details: skipDetails},
	}
	if cfg.HTTPS {
		stages = append(stages, Stage{Name: "tls", Status: "skip", Details: skipDetails})
	}
	stages = append(stages, Stage{Name: "auth_shell", Status: "skip", Details: skipDetails})

	return Report{
		Host:      cfg.Host,
		Port:      cfg.EffectivePort(),
		HTTPS:     cfg.HTTPS,
		Auth:      string(cfg.Auth),
		OK:        false,
		ErrorCode: label,
		Stages:    stages,
		Warnings:  cfg.Warnings(),
	}
}

// --- Probe Orchestration ---

// Run executes the read-only 4-stage diagnostic probe: DNS, TCP, TLS (if HTTPS),
// and WinRM auth/shell open+close (zero remote payload execution).
func Run(ctx context.Context, cfg config.Config, logger *slog.Logger) Report {
	if cfg.CmdTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.CmdTimeout)
		defer cancel()
	}

	overallStart := time.Now()
	report := Report{
		Host:     cfg.Host,
		Port:     cfg.EffectivePort(),
		HTTPS:    cfg.HTTPS,
		Auth:     string(cfg.Auth),
		OK:       true,
		Warnings: cfg.Warnings(),
	}

	addStage := func(st Stage) {
		report.Stages = append(report.Stages, st)
		if st.Status == "fail" {
			report.OK = false
		}
		if logger != nil {
			logger.Debug("probe stage complete", "stage", st.Name, "status", st.Status, "duration_ms", st.DurationMS)
		}
	}

	// Stage 1: DNS resolution (skipped when delegated to SOCKS5/HTTP proxy).
	dnsStage := probeDNS(ctx, cfg)
	addStage(dnsStage)

	// Stage 2: TCP reachability (honors SOCKS5 and HTTP CONNECT proxy).
	var tcpStage Stage
	if dnsStage.Status == "fail" {
		tcpStage = Stage{
			Name:    "tcp",
			Status:  "skip",
			Details: map[string]string{"reason": "skipped due to DNS failure"},
		}
	} else {
		tcpStage = probeTCP(ctx, cfg)
	}
	addStage(tcpStage)

	// Stage 3: TLS inspection (when HTTPS is enabled and TCP succeeded).
	if !cfg.HTTPS {
		addStage(Stage{
			Name:    "tls",
			Status:  "skip",
			Details: map[string]string{"reason": "plain HTTP selected"},
		})
	} else if dnsStage.Status == "fail" {
		addStage(Stage{
			Name:    "tls",
			Status:  "skip",
			Details: map[string]string{"reason": "skipped due to DNS failure"},
		})
	} else if tcpStage.Status == "fail" {
		addStage(Stage{
			Name:    "tls",
			Status:  "skip",
			Details: map[string]string{"reason": "skipped due to TCP failure"},
		})
	} else {
		addStage(probeTLS(ctx, cfg))
	}

	// Stage 4: Auth & WinRM shell open+close (zero payload execution).
	if dnsStage.Status == "fail" {
		addStage(Stage{
			Name:    "auth_shell",
			Status:  "skip",
			Details: map[string]string{"reason": "skipped due to DNS failure"},
		})
	} else if tcpStage.Status == "fail" {
		addStage(Stage{
			Name:    "auth_shell",
			Status:  "skip",
			Details: map[string]string{"reason": "skipped due to TCP failure"},
		})
	} else {
		addStage(probeAuthShell(ctx, cfg, logger))
	}

	report.DurationMS = time.Since(overallStart).Milliseconds()
	report.ErrorCode = config.ErrorCodeLabel(report.ExitCode())
	return report
}

// --- Stage 1 & 2: DNS, Dialing & Proxy Tunneling ---

// probeDNS resolves cfg.Host unless it is an IP literal or delegated to a proxy.
func probeDNS(ctx context.Context, cfg config.Config) Stage {
	start := time.Now()
	if cfg.IsIPHost() {
		status := "pass"
		hint := ""
		if cfg.Auth == config.AuthKerberos && cfg.SPN == "" {
			status = "warn"
			hint = "Use the FQDN or pass --spn HTTP/<fqdn> for Kerberos ticket lookup"
		}
		return Stage{
			Name:       "dns",
			Status:     status,
			DurationMS: time.Since(start).Milliseconds(),
			Details:    map[string]string{"resolved": cfg.Host, "literal": "true"},
			Hint:       hint,
		}
	}

	if cfg.SOCKS5 != "" || cfg.Proxy != "" {
		via := "proxy"
		if cfg.SOCKS5 != "" {
			via = "socks5"
		}
		return Stage{
			Name:       "dns",
			Status:     "skip",
			DurationMS: time.Since(start).Milliseconds(),
			Details:    map[string]string{"reason": "delegated to " + via},
		}
	}

	addrs, err := net.DefaultResolver.LookupHost(ctx, cfg.Host)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return Stage{
			Name:       "dns",
			Status:     "fail",
			DurationMS: dur,
			Error:      err.Error(),
			Hint:       "Verify hostname spelling, DNS resolver config, or pass --socks5/--proxy for remote resolution",
		}
	}
	return Stage{
		Name:       "dns",
		Status:     "pass",
		DurationMS: dur,
		Details:    map[string]string{"addresses": strings.Join(addrs, ", ")},
	}
}

// dialTarget opens a TCP connection to target directly or through the configured SOCKS5/HTTP proxy.
func dialTarget(ctx context.Context, cfg config.Config, target string) (net.Conn, map[string]string, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}
	details := map[string]string{"target": target}

	if cfg.SOCKS5 != "" {
		dialCtx, err := transport.BuildSOCKS5ContextDialer(cfg)
		if err != nil {
			return nil, details, err
		}
		conn, err := dialCtx(ctx, "tcp", target)
		if err != nil {
			return nil, details, err
		}
		details["via_socks5"] = cfg.SOCKS5
		return conn, details, nil
	}

	if cfg.Proxy != "" {
		conn, err := dialViaHTTPProxy(ctx, cfg, target, timeout)
		if err != nil {
			return nil, details, err
		}
		details["via_proxy"] = redactProxyURL(cfg.Proxy)
		return conn, details, nil
	}

	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, details, err
	}
	return conn, details, nil
}

// redactProxyURL replaces any embedded userinfo with a static placeholder for safe reporting.
func redactProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid>"
	}
	if u.User != nil {
		u.User = url.User("redacted")
	}
	return u.String()
}

// buildBaseTLSConfig builds the shared TLS configuration used for both the target WinRM
// handshake and https:// proxy CONNECT tunnels. Note: --cacert is shared across both hops.
func buildBaseTLSConfig(cfg config.Config, serverName string) (*tls.Config, error) {
	minVer, err := cfg.ParseTLSMinVersion()
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:         minVer,
		InsecureSkipVerify: cfg.Insecure, // #nosec G402 -- explicit opt-in via --insecure
		ServerName:         serverName,
	}
	if cfg.CACert != "" {
		pemBytes, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read --cacert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates in --cacert")
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}

// bufferedConn ensures bytes read ahead by bufio.Reader during HTTP CONNECT
// response parsing are returned before reading directly from the underlying Conn.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

// Read drains buffered tunnel bytes before delegating to the wrapped net.Conn.
func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// dialViaHTTPProxy establishes an HTTP/HTTPS CONNECT tunnel to target.
func dialViaHTTPProxy(ctx context.Context, cfg config.Config, target string, timeout time.Duration) (net.Conn, error) {
	proxyURL, err := url.Parse(cfg.Proxy)
	if err != nil {
		return nil, errors.New("invalid proxy URL")
	}
	if (proxyURL.Scheme != "http" && proxyURL.Scheme != "https") || proxyURL.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", proxyURL.Redacted())
	}

	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if proxyURL.Scheme == "https" {
		tlsCfg, terr := buildBaseTLSConfig(cfg, proxyURL.Hostname())
		if terr != nil {
			return nil, fmt.Errorf("configure HTTPS proxy TLS: %w", terr)
		}
		tlsDialer := tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", proxyURL.Host)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", proxyURL.Host)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to HTTP proxy %s: %w", proxyURL.Host, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		pw, _ := proxyURL.User.Password()
		creds := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pw))
		req.Header.Set("Proxy-Authorization", "Basic "+creds)
	}

	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send CONNECT to proxy: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response from proxy: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected: %s", resp.Status)
	}
	// Clear tunnel handshake deadline so subsequent TLS/HTTP operations manage their own deadlines.
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// probeTCP checks TCP reachability to target (directly or via proxy) and closes immediately.
func probeTCP(ctx context.Context, cfg config.Config) Stage {
	start := time.Now()
	target := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.EffectivePort()))
	conn, details, err := dialTarget(ctx, cfg, target)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		hint := "Check firewall rules and confirm WinRM listener is bound on the target port"
		if cfg.SOCKS5 != "" || cfg.Proxy != "" {
			hint = "Verify proxy reachability, credentials, and target allowlist"
		}
		return Stage{
			Name:       "tcp",
			Status:     "fail",
			DurationMS: dur,
			Details:    details,
			Error:      err.Error(),
			Hint:       hint,
		}
	}
	_ = conn.Close()
	return Stage{
		Name:       "tcp",
		Status:     "pass",
		DurationMS: dur,
		Details:    details,
	}
}

// --- Stage 3: TLS Inspection ---

// probeTLS performs a TLS handshake over dialTarget and inspects negotiated version,
// cipher suite, SANs, and certificate validity window (even when --insecure is set).
func probeTLS(ctx context.Context, cfg config.Config) Stage {
	start := time.Now()
	target := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.EffectivePort()))

	serverName := cfg.Host
	if cfg.TLSServerName != "" {
		serverName = cfg.TLSServerName
	}
	tlsCfg, err := buildBaseTLSConfig(cfg, serverName)
	if err != nil {
		return Stage{Name: "tls", Status: "fail", DurationMS: time.Since(start).Milliseconds(), Error: err.Error()}
	}
	if cfg.ClientCert != "" && cfg.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return Stage{Name: "tls", Status: "fail", DurationMS: time.Since(start).Milliseconds(), Error: fmt.Sprintf("load client key pair: %v", err)}
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	rawConn, details, err := dialTarget(ctx, cfg, target)
	if err != nil {
		return Stage{Name: "tls", Status: "fail", DurationMS: time.Since(start).Milliseconds(), Details: details, Error: err.Error()}
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return Stage{
			Name:       "tls",
			Status:     "fail",
			DurationMS: time.Since(start).Milliseconds(),
			Details:    details,
			Error:      err.Error(),
			Hint:       "Check server certificate SANs, --cacert trust chain, --tls-server-name, or --tls-min-version",
		}
	}

	state := tlsConn.ConnectionState()
	details["version"] = tls.VersionName(state.Version)
	details["cipher"] = tls.CipherSuiteName(state.CipherSuite)
	details["sni"] = tlsCfg.ServerName
	details["insecure"] = fmt.Sprintf("%t", cfg.Insecure)
	if state.NegotiatedProtocol != "" {
		details["alpn"] = state.NegotiatedProtocol
	}

	status := "pass"
	hint := ""
	if len(state.PeerCertificates) > 0 {
		now := time.Now()
		leaf := state.PeerCertificates[0]
		daysLeft := int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24))
		details["subject"] = leaf.Subject.String()
		details["issuer"] = leaf.Issuer.String()
		var sans []string
		sans = append(sans, leaf.DNSNames...)
		for _, ip := range leaf.IPAddresses {
			sans = append(sans, ip.String())
		}
		if len(sans) > 0 {
			details["sans"] = strings.Join(sans, ", ")
		}
		details["not_before"] = leaf.NotBefore.UTC().Format(time.RFC3339)
		details["not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		details["days_remaining"] = fmt.Sprintf("%d", daysLeft)
		// Check validity window even when --insecure bypassed chain verification.
		if now.Before(leaf.NotBefore) {
			status = "fail"
			hint = fmt.Sprintf("Server certificate is not yet valid until %s (check clock skew)", leaf.NotBefore.UTC().Format(time.RFC3339))
		} else if now.After(leaf.NotAfter) {
			status = "fail"
			hint = fmt.Sprintf("Server certificate expired (%s)", leaf.NotAfter.UTC().Format(time.RFC3339))
		} else if daysLeft < 30 {
			status = "warn"
			hint = fmt.Sprintf("Server certificate expires in %d days", daysLeft)
		}
	}
	if cfg.Insecure && status == "pass" {
		status = "warn"
		hint = "Certificate verification was bypassed via --insecure"
	}

	return Stage{
		Name:       "tls",
		Status:     status,
		DurationMS: time.Since(start).Milliseconds(),
		Details:    details,
		Hint:       hint,
	}
}

// --- Stage 4: Auth & Shell Open/Close ---

// probeAuthShell validates local Kerberos/CredSSP/NTLM settings and performs a
// read-only WinRM CreateShell + Close handshake with zero command execution.
func probeAuthShell(ctx context.Context, cfg config.Config, logger *slog.Logger) Stage {
	start := time.Now()
	details := map[string]string{"auth": string(cfg.Auth)}
	status := "pass"
	hint := ""

	switch cfg.Auth {
	case config.AuthKerberos:
		details["spn"] = cfg.EffectiveSPN()
		details["krb_conf"] = cfg.KrbConf
		if _, err := krbconfig.Load(cfg.KrbConf); err != nil {
			return Stage{
				Name:       "auth_shell",
				Status:     "fail",
				DurationMS: time.Since(start).Milliseconds(),
				Details:    details,
				Error:      fmt.Sprintf("invalid krb5.conf %q: %v", cfg.KrbConf, err),
				Hint:       "Install a valid /etc/krb5.conf or pass --krb-conf",
			}
		}
		if cc := cfg.EffectiveCCache(); cc != "" {
			details["ccache"] = cc
			ccache, err := credentials.LoadCCache(cc)
			if err != nil {
				return Stage{
					Name:       "auth_shell",
					Status:     "fail",
					DurationMS: time.Since(start).Milliseconds(),
					Details:    details,
					Error:      fmt.Sprintf("load ccache %q: %v", cc, err),
					Hint:       "Run kinit to refresh the Kerberos ticket cache or check --ccache/KRB5CCNAME",
				}
			}
			now := time.Now()
			var latestExpiry time.Time
			validTickets := 0
			for _, cred := range ccache.Credentials {
				if cred.EndTime.After(latestExpiry) {
					latestExpiry = cred.EndTime
				}
				if cred.EndTime.After(now) {
					validTickets++
				}
			}
			details["ccache_tickets"] = fmt.Sprintf("%d/%d valid", validTickets, len(ccache.Credentials))
			if !latestExpiry.IsZero() {
				details["ccache_latest_expiry"] = latestExpiry.UTC().Format(time.RFC3339)
			}
			if validTickets == 0 {
				return Stage{
					Name:       "auth_shell",
					Status:     "fail",
					DurationMS: time.Since(start).Milliseconds(),
					Details:    details,
					Error:      "Kerberos credential cache contains no valid unexpired tickets",
					Hint:       "Run kinit to obtain a fresh TGT",
				}
			}
		}
		details["message_encryption"] = fmt.Sprintf("%t", cfg.Encrypt)

	case config.AuthCredSSP:
		details["credssp_min_version"] = fmt.Sprintf("%d", cfg.CredSSPMinVersion)
		if cfg.CredSSPMinVersion < config.DefaultCredSSPMinVersion {
			status = "warn"
			hint = fmt.Sprintf("CredSSP minimum version %d allows pre-CVE-2018-0886 downgrade; prefer >= %d", cfg.CredSSPMinVersion, config.DefaultCredSSPMinVersion)
		}
		if cfg.NTLMMinKeyBits > 0 {
			details["ntlm_min_key_bits"] = fmt.Sprintf("%d", cfg.NTLMMinKeyBits)
		}

	case config.AuthNTLM:
		details["message_encryption"] = fmt.Sprintf("%t", cfg.Encrypt)
		if cfg.Encrypt && cfg.NTLMMinKeyBits > 0 {
			details["ntlm_min_key_bits"] = fmt.Sprintf("%d", cfg.NTLMMinKeyBits)
		}
	}

	client, _, err := transport.NewClient(cfg)
	if err != nil {
		return Stage{
			Name:       "auth_shell",
			Status:     "fail",
			DurationMS: time.Since(start).Milliseconds(),
			Details:    details,
			Error:      err.Error(),
		}
	}

	err = transport.DoWithRetry(ctx, cfg.Retries, 250*time.Millisecond, logger, "probe_shell", func() error {
		shell, serr := client.CreateShell()
		if serr != nil {
			return serr
		}
		return shell.Close()
	})
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return Stage{
			Name:       "auth_shell",
			Status:     "fail",
			DurationMS: dur,
			Details:    details,
			Error:      transport.RedactSecrets(err.Error(), cfg.Password, cfg.Proxy),
			Hint:       transport.DiagnoseAuthError(err, cfg.Auth),
		}
	}

	details["shell_open_close"] = "ok"
	return Stage{
		Name:       "auth_shell",
		Status:     status,
		DurationMS: dur,
		Details:    details,
		Hint:       hint,
	}
}

// --- Output Formatters ---

// FormatText writes a human-readable diagnostic report to w.
func FormatText(w io.Writer, r Report) error {
	status := "OK"
	if !r.OK {
		status = "FAILED"
	}
	if _, err := fmt.Fprintf(w, "WinRM Diagnostic Probe [%s] %s:%d (https=%t, auth=%s, %dms)\n", status, r.Host, r.Port, r.HTTPS, r.Auth, r.DurationMS); err != nil {
		return err
	}
	for _, st := range r.Stages {
		if _, err := fmt.Fprintf(w, "  [%-4s] %-11s (%dms)\n", strings.ToUpper(st.Status), st.Name, st.DurationMS); err != nil {
			return err
		}
		for _, k := range slices.Sorted(maps.Keys(st.Details)) {
			if _, err := fmt.Fprintf(w, "         %s: %s\n", k, st.Details[k]); err != nil {
				return err
			}
		}
		if st.Error != "" {
			if _, err := fmt.Fprintf(w, "         error: %s\n", st.Error); err != nil {
				return err
			}
		}
		if st.Hint != "" {
			if _, err := fmt.Fprintf(w, "         hint: %s\n", st.Hint); err != nil {
				return err
			}
		}
	}
	for _, warn := range r.Warnings {
		if _, err := fmt.Fprintf(w, "  warning: %s\n", warn); err != nil {
			return err
		}
	}
	return nil
}

// FormatJSON writes the diagnostic report as indented JSON to w without HTML escaping.
func FormatJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
