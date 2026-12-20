// Shared flag registration, two-pass configuration precedence parsing,
// secret resolution, transport session construction, JSON encoding, and
// error redaction/diagnostic hint helpers used across CLI subcommands.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	"github.com/masterzen/winrm"
)

// --- Flag Registration & Precedence Parsing ---

// registerCommonFlags binds all flags shared by network-facing subcommands
// (exec, check, script, upload, download) onto fs.
// authStr is bound separately because config.Auth is a typed string enum that
// is normalized (trimmed and lowercased) after parsing.
func registerCommonFlags(fs *flag.FlagSet, cfg *config.Config, authStr *string) {
	fs.StringVar(&cfg.ConfigFile, "config", cfg.ConfigFile, "Path to strict 0600 JSON config file (precedence: flags > WINRM_* > config > defaults)")
	fs.StringVar(&cfg.Host, "host", cfg.Host, "Target hostname or IP address (required)")
	fs.IntVar(&cfg.Port, "port", cfg.Port, "WinRM TCP port (default: 5985 for HTTP, 5986 for HTTPS)")
	fs.BoolVar(&cfg.HTTPS, "https", cfg.HTTPS, "Use HTTPS transport")
	fs.BoolVar(&cfg.RequireHTTPS, "require-https", cfg.RequireHTTPS, "Fail validation unless --https is enabled")
	fs.StringVar(authStr, "auth", string(cfg.Auth), "Authentication mode: basic, ntlm, kerberos, credssp, cert")
	fs.StringVar(&cfg.Username, "username", cfg.Username, "Account username")
	fs.StringVar(&cfg.Password, "password", cfg.Password, "Account password (discouraged; prefer --password-env or --ask-pass)")
	fs.StringVar(&cfg.PasswordEnv, "password-env", cfg.PasswordEnv, "Environment variable containing account password")
	fs.StringVar(&cfg.MasterKeyFile, "master-key-file", cfg.MasterKeyFile, "Path to secretprotector master key file (or '-' for stdin when unused)")
	fs.StringVar(&cfg.MasterKeyEnv, "master-key-env", cfg.MasterKeyEnv, "Environment variable containing secretprotector master key (default: SECRETPROTECTOR_MASTER_KEY)")
	fs.BoolVar(&cfg.AskPass, "ask-pass", cfg.AskPass, "Prompt interactively for account password")
	fs.BoolVar(&cfg.Encrypt, "encrypt", cfg.Encrypt, "Enable SOAP message encryption (ntlm or kerberos)")
	fs.IntVar(&cfg.NTLMMinKeyBits, "ntlm-min-key-bits", cfg.NTLMMinKeyBits, "Minimum NTLM encryption key bits: 0, 40, 56, 128")
	fs.IntVar(&cfg.CredSSPMinVersion, "credssp-min-version", cfg.CredSSPMinVersion, "Minimum CredSSP version (5 blocks CVE-2018-0886 downgrade)")
	fs.StringVar(&cfg.Realm, "realm", cfg.Realm, "Kerberos realm (required for password-based Kerberos)")
	fs.StringVar(&cfg.CCache, "ccache", cfg.CCache, "Kerberos credential cache path (falls back to KRB5CCNAME)")
	fs.StringVar(&cfg.KrbConf, "krb-conf", cfg.KrbConf, "Path to krb5.conf")
	fs.StringVar(&cfg.SPN, "spn", cfg.SPN, "Kerberos SPN override (default: HTTP/<host>)")
	fs.StringVar(&cfg.ClientCert, "client-cert", cfg.ClientCert, "Path to PEM client certificate (required with --auth cert)")
	fs.StringVar(&cfg.ClientKey, "client-key", cfg.ClientKey, "Path to PEM client private key (required with --auth cert)")
	fs.StringVar(&cfg.CACert, "cacert", cfg.CACert, "Path to PEM CA certificate bundle")
	fs.BoolVar(&cfg.Insecure, "insecure", cfg.Insecure, "Skip TLS certificate verification")
	fs.StringVar(&cfg.TLSServerName, "tls-server-name", cfg.TLSServerName, "Override TLS SNI / certificate verification hostname")
	fs.StringVar(&cfg.TLSMinVersion, "tls-min-version", cfg.TLSMinVersion, "Minimum TLS version: 1.2, 1.3")
	fs.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "HTTP response header timeout (e.g. 60s)")
	fs.StringVar(&cfg.OpTimeout, "op-timeout", cfg.OpTimeout, "WS-Man operation timeout (ISO-8601, e.g. PT60S)")
	fs.DurationVar(&cfg.CmdTimeout, "cmd-timeout", cfg.CmdTimeout, "Overall command execution deadline (0 = none)")
	fs.StringVar(&cfg.Locale, "locale", cfg.Locale, "WS-Man locale (e.g. en-US)")
	fs.IntVar(&cfg.EnvelopeSize, "envelope-size", cfg.EnvelopeSize, "WS-Man max SOAP envelope size in bytes")
	fs.StringVar(&cfg.Proxy, "proxy", cfg.Proxy, "HTTP/HTTPS proxy URL (basic, unencrypted ntlm, credssp only)")
	fs.StringVar(&cfg.SOCKS5, "socks5", cfg.SOCKS5, "SOCKS5 proxy host:port (basic, unencrypted ntlm, credssp, cert only)")
	fs.IntVar(&cfg.Retries, "retries", cfg.Retries, "Retry count (0-5) for transient network/5xx errors")
	fs.BoolVar(&cfg.JSON, "json", cfg.JSON, "Emit structured JSON output")
	fs.BoolVar(&cfg.Debug, "debug", cfg.Debug, "Emit redacted structured debug logs to stderr")
}

// parseWithPrecedence parses flags with exact precedence: CLI flags > WINRM_* > --config > defaults.
func parseWithPrecedence(name string, args []string, opts Options, requireCmd bool, extra func(*flag.FlagSet, *config.Config)) (*flag.FlagSet, config.Config, bool, error) {
	// Pass 1: discover --config and syntax errors.
	// Output is discarded so flag.FlagSet does not emit duplicate errors; callers
	// receive structured *config.ExitError values instead (except --help, which
	// writes usage directly to opts.Stdout).
	probeCfg := config.Defaults()
	probeCfg.RequireCommand = requireCmd
	probeCfg.EnvLookup = opts.EnvLookup
	var probeAuth string
	probeFS := flag.NewFlagSet(name, flag.ContinueOnError)
	probeFS.SetOutput(io.Discard)
	registerCommonFlags(probeFS, &probeCfg, &probeAuth)
	if extra != nil {
		extra(probeFS, &probeCfg)
	}
	if err := probeFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			probeFS.SetOutput(opts.Stdout)
			probeFS.Usage()
			return nil, config.Config{}, true, nil
		}
		return nil, config.Config{}, false, &config.ExitError{Code: config.ExitUsage, Err: err}
	}

	// Build baseline: defaults -> --config / WINRM_CONFIG -> WINRM_* env -> CLI flags.
	cfg := config.Defaults()
	cfg.RequireCommand = requireCmd
	cfg.EnvLookup = opts.EnvLookup
	cfg.PromptPassword = opts.PromptPassword

	cfgPath := probeCfg.ConfigFile
	if cfgPath == "" {
		lookup := os.LookupEnv
		if opts.EnvLookup != nil {
			lookup = opts.EnvLookup
		}
		if v, ok := lookup("WINRM_CONFIG"); ok {
			cfgPath = strings.TrimSpace(v)
		}
	}
	if cfgPath != "" {
		fc, err := config.LoadFile(cfgPath)
		if err != nil {
			return nil, config.Config{}, false, &config.ExitError{Code: config.ExitUsage, Err: err}
		}
		if err := cfg.ApplyFile(fc); err != nil {
			return nil, config.Config{}, false, &config.ExitError{Code: config.ExitUsage, Err: err}
		}
		cfg.ConfigFile = cfgPath
	}

	if err := cfg.ApplyEnv(); err != nil {
		return nil, config.Config{}, false, &config.ExitError{Code: config.ExitUsage, Err: err}
	}

	authStr := string(cfg.Auth)
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerCommonFlags(fs, &cfg, &authStr)
	if extra != nil {
		extra(fs, &cfg)
	}
	if err := fs.Parse(args); err != nil {
		return nil, config.Config{}, false, &config.ExitError{Code: config.ExitUsage, Err: err}
	}

	// Track explicitly provided CLI flags so downstream validation can distinguish
	// an intentional empty string (e.g. --password "") from an unset flag.
	cfg.SetFlags = make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		cfg.SetFlags[f.Name] = true
		switch f.Name {
		case "password":
			cfg.PasswordSet = true
		case "proxy":
			cfg.ProxySet = true
		case "master-key-file":
			cfg.MasterKeyFileSet = true
		case "master-key-env":
			cfg.MasterKeyEnvSet = true
		}
	})
	// Passing only one master-key source on the CLI strictly overrides the other
	// source inherited from --config or environment variables so the two do not conflict.
	if cfg.SetFlags["master-key-file"] && !cfg.SetFlags["master-key-env"] {
		cfg.MasterKeyEnv = ""
		cfg.MasterKeyEnvSet = false
	}
	if cfg.SetFlags["master-key-env"] && !cfg.SetFlags["master-key-file"] {
		cfg.MasterKeyFile = ""
		cfg.MasterKeyFileSet = false
	}
	cfg.Auth = config.AuthMode(strings.ToLower(strings.TrimSpace(authStr)))
	return fs, cfg, false, nil
}

// --- Validation & Session Builders ---

// validateAndResolve validates cfg, resolves passwords/encrypted secrets, and emits non-fatal warnings to stderr.
func validateAndResolve(ctx context.Context, cfg config.Config, stderr io.Writer, printWarnings bool) (config.Config, error) {
	if err := cfg.Validate(); err != nil {
		return cfg, &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	cfg, err := cfg.ResolveSecrets(ctx)
	if err != nil {
		code, _ := transport.ClassifyError(err)
		// Map generic runtime errors during secret resolution to usage errors so
		// callers get a deterministic configuration exit code.
		if code == config.ExitRuntime {
			code = config.ExitUsage
		}
		return cfg, &config.ExitError{Code: code, Err: redactErr(err, cfg)}
	}
	if printWarnings {
		for _, w := range cfg.Warnings() {
			_, _ = fmt.Fprintf(stderr, "warning: %s\n", w)
		}
	}
	return cfg, nil
}

// openClientSession applies CmdTimeout to both context and WS-Man timeout settings,
// constructs a standard winrm.Client, and initializes an optional debug logger.
func openClientSession(ctx context.Context, cfg config.Config, opts Options) (context.Context, context.CancelFunc, config.Config, *winrm.Client, *slog.Logger, error) {
	cancel := func() {}
	if cfg.CmdTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, cfg.CmdTimeout)
		cfg = transport.ApplyCmdTimeout(cfg)
	}
	client, _, err := transport.NewClient(cfg)
	if err != nil {
		cancel()
		code, _ := transport.ClassifyError(err)
		return ctx, func() {}, cfg, nil, nil, &config.ExitError{Code: code, Err: redactErr(err, cfg)}
	}
	return ctx, cancel, cfg, client, newDebugLogger(cfg.Debug, opts.Stderr), nil
}

// openTransferSession applies CmdTimeout and constructs a transport.RawClient for
// direct SOAP Send/Receive file transfers, along with an optional debug logger.
func openTransferSession(ctx context.Context, cfg config.Config, opts Options) (context.Context, context.CancelFunc, config.Config, *transport.RawClient, *slog.Logger, error) {
	cancel := func() {}
	if cfg.CmdTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, cfg.CmdTimeout)
		cfg = transport.ApplyCmdTimeout(cfg)
	}
	rc, err := transport.NewRawClient(cfg)
	if err != nil {
		cancel()
		code, _ := transport.ClassifyError(err)
		return ctx, func() {}, cfg, nil, nil, &config.ExitError{Code: code, Err: redactErr(err, cfg)}
	}
	return ctx, cancel, cfg, rc, newDebugLogger(cfg.Debug, opts.Stderr), nil
}

// --- Logging, JSON & Error Redaction ---

// newDebugLogger returns a text slog.Logger writing debug records to stderr when
// enabled is true, or nil when debug logging is disabled.
func newDebugLogger(enabled bool, stderr io.Writer) *slog.Logger {
	if !enabled {
		return nil
	}
	return slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// writeJSON encodes v as pretty-printed JSON without HTML escaping (preserving
// characters such as &, <, and > in remote command output).
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// redactErr replaces password and proxy credential substrings in err using
// transport.RedactSecrets, returning the original error when unchanged so
// sentinel errors (such as errors.Is targets) remain intact.
func redactErr(err error, cfg config.Config) error {
	if err == nil {
		return nil
	}
	redacted := transport.RedactSecrets(err.Error(), cfg.Password, cfg.Proxy)
	if redacted == err.Error() {
		return err
	}
	return errors.New(redacted)
}

// wrapAuthHint redacts err and appends an actionable authentication hint when
// code is ExitAuth and transport.DiagnoseAuthError recognizes the failure.
func wrapAuthHint(err error, cfg config.Config, code int) error {
	redacted := redactErr(err, cfg)
	if redacted == nil || code != config.ExitAuth {
		return redacted
	}
	if hint := transport.DiagnoseAuthError(err, cfg.Auth); hint != "" {
		return fmt.Errorf("%s\nhint: %s", redacted, hint)
	}
	return redacted
}
