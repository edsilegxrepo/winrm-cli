// Package config defines winrm-cli's runtime configuration model, layered loading
// from JSON config files and WINRM_* environment variables, secret resolution,
// strict validation rules, non-fatal security warnings, and process exit codes.
//
// Core components:
//   - Config / Defaults: unified execution, auth, TLS, proxy, and diagnostic settings.
//   - FileConfig / LoadFile / ApplyFile / ApplyEnv: hardened 0600 JSON loading and env overlay.
//   - ResolveSecrets / ResolvePassword: decrypts v1:gcm: secrets and resolves prompts/env vars.
//   - Validate / Warnings: enforces mutual exclusions, transport/auth constraints, and security notices.
//   - ExitError / ErrorCodeLabel: standardized exit codes (0-9) and JSON error_code labels.
//
// Data flow:
//  1. Start with Defaults().
//  2. Overlay optional config file via LoadFile + ApplyFile (lowest precedence above defaults).
//  3. Overlay WINRM_* environment variables via ApplyEnv.
//  4. Apply explicit CLI flags and record them in SetFlags (highest precedence).
//  5. Call Validate() to collect all constraint violations, then ResolveSecrets() before dialing.
package config

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
)

// --- Authentication Modes and Supported Values ---

// AuthMode identifies the WinRM authentication transport.
type AuthMode string

// Supported WinRM authentication modes.
const (
	AuthBasic    AuthMode = "basic"
	AuthNTLM     AuthMode = "ntlm"
	AuthKerberos AuthMode = "kerberos"
	AuthCredSSP  AuthMode = "credssp"
	AuthCert     AuthMode = "cert"
)

// ValidAuthModes lists every supported authentication mode.
var ValidAuthModes = []AuthMode{
	AuthBasic,
	AuthNTLM,
	AuthKerberos,
	AuthCredSSP,
	AuthCert,
}

// ValidNTLMMinKeyBits lists accepted minimum NTLM key lengths in bits.
var ValidNTLMMinKeyBits = []int{0, 40, 56, 128}

// ValidTLSMinVersions lists accepted minimum TLS versions.
var ValidTLSMinVersions = []string{"1.2", "1.3"}

// --- ISO-8601 Duration Parsing ---

// ParseISO8601Duration parses WinRM PT[H][M][S] durations (including fractional seconds, e.g. PT1.5S),
// enforcing strict H -> M -> S unit order and rejecting int64 duration overflows.
func ParseISO8601Duration(s string) (time.Duration, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(strings.ToUpper(s)), "PT")
	if !ok || rest == "" {
		return 0, fmt.Errorf("must be an ISO-8601 duration (e.g. PT60S, PT2M30S), got %q", s)
	}
	var (
		total     time.Duration
		numStart  = -1
		seenDot   bool
		lastOrder int
	)
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if ch >= '0' && ch <= '9' {
			if numStart < 0 {
				numStart = i
			}
			continue
		}
		if ch == '.' && !seenDot && numStart >= 0 {
			seenDot = true
			continue
		}
		if numStart < 0 {
			return 0, fmt.Errorf("invalid ISO-8601 duration %q", s)
		}
		numStr := rest[numStart:i]
		numStart = -1
		hasDot := seenDot
		seenDot = false
		if numStr[len(numStr)-1] == '.' {
			return 0, fmt.Errorf("invalid ISO-8601 duration %q", s)
		}

		order, unit, valid := isoUnit(ch)
		if !valid {
			return 0, fmt.Errorf("invalid ISO-8601 duration %q", s)
		}
		if order <= lastOrder {
			return 0, fmt.Errorf("out-of-order or duplicate unit %q in ISO-8601 duration %q", string(ch), s)
		}
		lastOrder = order
		if hasDot && ch != 'S' {
			return 0, fmt.Errorf("fractional values are only supported on seconds in %q", s)
		}
		add, err := parseISODurationPart(numStr, unit, hasDot, s)
		if err != nil {
			return 0, err
		}
		if total > time.Duration(math.MaxInt64)-add {
			return 0, fmt.Errorf("overflowing ISO-8601 duration %q", s)
		}
		total += add
	}
	if numStart >= 0 || total <= 0 {
		return 0, fmt.Errorf("invalid ISO-8601 duration %q", s)
	}
	return total, nil
}

// isoUnit maps an ISO-8601 time unit suffix to its strict ordering rank and duration multiplier.
func isoUnit(ch byte) (order int, unit time.Duration, ok bool) {
	switch ch {
	case 'H':
		return 1, time.Hour, true
	case 'M':
		return 2, time.Minute, true
	case 'S':
		return 3, time.Second, true
	default:
		return 0, 0, false
	}
}

// parseISODurationPart converts a single numeric segment into a time.Duration,
// guarding against int64 overflow for both integer and fractional-second values.
func parseISODurationPart(numStr string, unit time.Duration, hasDot bool, raw string) (time.Duration, error) {
	if hasDot {
		f, err := strconv.ParseFloat(numStr, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f*float64(time.Second) > float64(math.MaxInt64) {
			return 0, fmt.Errorf("invalid or overflowing ISO-8601 duration %q", raw)
		}
		return time.Duration(f * float64(time.Second)), nil
	}
	var n int64
	limit := math.MaxInt64 / int64(unit)
	for i := 0; i < len(numStr); i++ {
		d := int64(numStr[i] - '0')
		if n > (limit-d)/10 {
			return 0, fmt.Errorf("invalid or overflowing ISO-8601 duration %q", raw)
		}
		n = n*10 + d
	}
	return time.Duration(n) * unit, nil
}

// --- Defaults and Configuration Model ---

// Default constants shared across config parsing and validation.
const (
	DefaultHTTPPort          = 5985
	DefaultHTTPSPort         = 5986
	DefaultTimeout           = 60 * time.Second
	DefaultOpTimeout         = "PT60S"
	DefaultLocale            = "en-US"
	DefaultEnvelopeSize      = 153600
	MinEnvelopeSize          = 16384
	DefaultTLSMinVersion     = "1.2"
	DefaultKrbConf           = "/etc/krb5.conf"
	DefaultCredSSPMinVersion = 5
	MinCredSSPVersion        = 2
	MaxCredSSPVersion        = 5
	MaxRetries               = 5
)

// Config holds execution, authentication, TLS, proxy, and diagnostic configuration.
type Config struct {
	Host              string
	Port              int
	HTTPS             bool
	RequireHTTPS      bool
	Auth              AuthMode
	Username          string
	Password          string
	PasswordSet       bool
	EnvPasswordSet    bool
	PasswordEnv       string
	EncryptedPassword string
	MasterKeyFile     string
	MasterKeyFileSet  bool
	MasterKeyEnv      string
	MasterKeyEnvSet   bool
	AskPass           bool
	Encrypt           bool
	NTLMMinKeyBits    int
	CredSSPMinVersion int
	Realm             string
	CCache            string
	KrbConf           string
	SPN               string
	ClientCert        string
	ClientKey         string
	CACert            string
	Insecure          bool
	TLSServerName     string
	TLSMinVersion     string
	Timeout           time.Duration
	OpTimeout         string
	CmdTimeout        time.Duration
	Locale            string
	EnvelopeSize      int
	Proxy             string
	EncryptedProxy    string
	ProxySet          bool
	EnvProxySet       bool
	SOCKS5            string
	Retries           int
	JSON              bool
	Debug             bool
	PowerShell        bool
	PSFile            string
	ScriptRoot        string
	ScriptSHA256      string
	ShellID           string
	ConfigFile        string
	Command           string
	Args              []string

	// RequireCommand toggles whether a positional command (or --ps-file) is required.
	// False for read-only subcommands like `check`.
	RequireCommand bool
	// StdinConsumed marks non-TTY stdin already reserved for command input (blocks --master-key-file -).
	StdinConsumed bool
	// SetFlags tracks explicitly passed CLI flags (used to reject inapplicable flags).
	SetFlags map[string]bool
	// EnvLookup optionally overrides os.LookupEnv for deterministic testing.
	EnvLookup func(string) (string, bool)
	// PromptPassword optionally overrides interactive password prompting for testing.
	PromptPassword func(prompt string) (string, error)
}

// Defaults returns a Config populated with secure baseline defaults.
func Defaults() Config {
	return Config{
		Auth:              AuthBasic,
		CredSSPMinVersion: DefaultCredSSPMinVersion,
		KrbConf:           DefaultKrbConf,
		TLSMinVersion:     DefaultTLSMinVersion,
		Timeout:           DefaultTimeout,
		OpTimeout:         DefaultOpTimeout,
		Locale:            DefaultLocale,
		EnvelopeSize:      DefaultEnvelopeSize,
		RequireCommand:    true,
	}
}

// --- Environment, Flag, and Effective-Value Helpers ---

// lookupEnv queries EnvLookup when injected (tests) and otherwise falls back to os.LookupEnv.
func (c Config) lookupEnv(key string) (string, bool) {
	if c.EnvLookup != nil {
		return c.EnvLookup(key)
	}
	return os.LookupEnv(key)
}

// isSet reports whether the named CLI flag was explicitly supplied by the caller.
func (c Config) isSet(name string) bool {
	return c.SetFlags != nil && c.SetFlags[name]
}

// hasPasswordAuth returns true when explicit username/password credentials were supplied.
func (c Config) hasPasswordAuth() bool {
	return c.PasswordSet || c.EnvPasswordSet || c.PasswordEnv != "" || c.EncryptedPassword != "" || c.AskPass || strings.TrimSpace(c.Username) != ""
}

// EffectivePort resolves the target TCP port (5986 for HTTPS, 5985 for HTTP when unset).
func (c Config) EffectivePort() int {
	if c.Port != 0 {
		return c.Port
	}
	if c.HTTPS {
		return DefaultHTTPSPort
	}
	return DefaultHTTPPort
}

// EffectiveProto returns "https" or "http".
func (c Config) EffectiveProto() string {
	if c.HTTPS {
		return "https"
	}
	return "http"
}

// EffectiveCCache returns --ccache, falling back to KRB5CCNAME (with FILE: prefix removed)
// only when explicit password credentials were not supplied.
func (c Config) EffectiveCCache() string {
	if c.CCache != "" {
		return c.CCache
	}
	if c.hasPasswordAuth() {
		return ""
	}
	val, _ := c.lookupEnv("KRB5CCNAME")
	return StripFilePrefix(val)
}

// EffectiveSPN returns --spn, falling back to HTTP/<host>.
func (c Config) EffectiveSPN() string {
	return cmp.Or(c.SPN, "HTTP/"+c.Host)
}

// ParseTLSMinVersion converts TLSMinVersion ("1.2" or "1.3") to its crypto/tls constant.
func (c Config) ParseTLSMinVersion() (uint16, error) {
	switch c.TLSMinVersion {
	case "", "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unsupported --tls-min-version %q (valid: 1.2, 1.3)", c.TLSMinVersion)
	}
}

// StripFilePrefix removes a leading FILE: (case-insensitive) prefix from a Kerberos ccache spec.
func StripFilePrefix(val string) string {
	if trimmed, ok := strings.CutPrefix(val, "FILE:"); ok {
		return trimmed
	}
	if trimmed, ok := strings.CutPrefix(val, "file:"); ok {
		return trimmed
	}
	return val
}

// IsIPHost reports whether Host parses as an IPv4 or IPv6 literal.
func (c Config) IsIPHost() bool {
	_, err := netip.ParseAddr(c.Host)
	return err == nil
}

// --- Secret Resolution ---

// ResolvePassword reads the password from PasswordEnv or PromptPassword if configured.
// It returns a copy of Config with Password populated without mutating global state.
func (c Config) ResolvePassword() (Config, error) {
	return c.ResolveSecrets(context.Background())
}

// ResolveSecrets resolves password and encrypted_proxy secrets using internal/secrets.
// Any v1:gcm: value in encrypted_password, encrypted_proxy (when not overridden),
// WINRM_PASSWORD, or --password-env is decrypted or fails fast before any network call.
func (c Config) ResolveSecrets(ctx context.Context) (Config, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	keyOpts := secrets.Options{
		KeyEnv:    c.MasterKeyEnv,
		KeyEnvSet: c.MasterKeyEnvSet,
		KeyFile:   c.MasterKeyFile,
	}

	// Precedence: encrypted_password (bound to canonical host/user AAD) >
	// --password-env (auto-decrypts v1:gcm:) > WINRM_PASSWORD (auto-decrypts v1:gcm:) > --ask-pass.
	if c.EncryptedPassword != "" {
		opts := keyOpts
		// Bind decryption to canonical lowercase host/username AAD to block cross-target replay.
		opts.AAD = secrets.HostUserAAD(c.Host, c.Username)
		plain, err := secrets.Decrypt(ctx, c.EncryptedPassword, opts)
		if err != nil {
			return c, err
		}
		defer secrets.ZeroBuffer(plain)
		c.Password = string(plain)
	} else if c.PasswordEnv != "" {
		val, ok := c.lookupEnv(c.PasswordEnv)
		if !ok {
			return c, fmt.Errorf("environment variable %q specified by --password-env is not set", c.PasswordEnv)
		}
		if secrets.IsEncrypted(val) {
			plain, err := secrets.Decrypt(ctx, val, keyOpts)
			if err != nil {
				return c, err
			}
			defer secrets.ZeroBuffer(plain)
			c.Password = string(plain)
		} else {
			c.Password = val
		}
	} else if c.EnvPasswordSet && secrets.IsEncrypted(c.Password) {
		plain, err := secrets.Decrypt(ctx, c.Password, keyOpts)
		if err != nil {
			return c, err
		}
		defer secrets.ZeroBuffer(plain)
		c.Password = string(plain)
	} else if c.AskPass {
		if c.PromptPassword == nil {
			return c, errors.New("interactive password prompt is unavailable")
		}
		val, err := c.PromptPassword("Password: ")
		if err != nil {
			return c, fmt.Errorf("read password: %w", err)
		}
		c.Password = val
	}

	// Decrypt encrypted_proxy only when neither --proxy nor WINRM_PROXY overrides it.
	if !c.ProxySet && !c.EnvProxySet && c.EncryptedProxy != "" {
		plain, err := secrets.Decrypt(ctx, c.EncryptedProxy, keyOpts)
		if err != nil {
			return c, err
		}
		defer secrets.ZeroBuffer(plain)
		proxyVal := string(plain)
		if err := validateProxyURL(proxyVal, "encrypted_proxy"); err != nil {
			return c, err
		}
		c.Proxy = proxyVal
	}

	return c, nil
}

// validateProxyURL ensures a proxy URL parses cleanly with an http or https scheme and non-empty host.
// Parse errors intentionally omit raw input; invalid scheme/host messages use u.Redacted().
func validateProxyURL(raw, source string) error {
	u, err := url.Parse(raw)
	if err != nil {
		// Never echo raw proxy URLs on parse errors (may contain embedded credentials).
		return fmt.Errorf("invalid %s URL (expected http://host:port or https://host:port)", source)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid %s URL %q (expected http://host:port or https://host:port)", source, u.Redacted())
	}
	return nil
}

// hasEffectiveProxy reports whether an HTTP(S) proxy is active after applying CLI/env overrides.
func (c Config) hasEffectiveProxy() bool {
	return c.Proxy != "" || (c.EncryptedProxy != "" && !c.ProxySet && !c.EnvProxySet)
}

// --- Validation ---

// Validate checks every constraint and returns all violations joined with errors.Join.
func (c Config) Validate() error {
	var errs []error
	errs = append(errs, c.validateCoreFields()...)
	errs = append(errs, c.validateCredentialsAndProxy()...)
	if slices.Contains(ValidAuthModes, c.Auth) {
		errs = append(errs, c.validateAuthFlags()...)
	}
	errs = append(errs, c.validateCommandFlags()...)
	return errors.Join(errs...)
}

// validateCoreFields validates host, port, transport, auth enum, TLS, timeout, locale, envelope, and retry bounds.
func (c Config) validateCoreFields() []error {
	var errs []error
	if strings.TrimSpace(c.Host) == "" {
		errs = append(errs, errors.New("--host is required"))
	}
	if c.Port < 0 || c.Port > 65535 {
		errs = append(errs, fmt.Errorf("--port must be between 0 and 65535, got %d", c.Port))
	}
	if c.RequireHTTPS && !c.HTTPS {
		errs = append(errs, errors.New("--require-https is enabled; pass --https"))
	}
	if !slices.Contains(ValidAuthModes, c.Auth) {
		errs = append(errs, fmt.Errorf("unsupported --auth %q (valid: basic, ntlm, kerberos, credssp, cert)", c.Auth))
	}
	if !slices.Contains(ValidNTLMMinKeyBits, c.NTLMMinKeyBits) {
		errs = append(errs, fmt.Errorf("--ntlm-min-key-bits must be one of 0, 40, 56, 128; got %d", c.NTLMMinKeyBits))
	}
	if c.CredSSPMinVersion < MinCredSSPVersion || c.CredSSPMinVersion > MaxCredSSPVersion {
		errs = append(errs, fmt.Errorf("--credssp-min-version must be between %d and %d; got %d", MinCredSSPVersion, MaxCredSSPVersion, c.CredSSPMinVersion))
	}
	if !slices.Contains(ValidTLSMinVersions, c.TLSMinVersion) {
		errs = append(errs, fmt.Errorf("--tls-min-version must be 1.2 or 1.3; got %q", c.TLSMinVersion))
	}
	if c.Timeout < 0 {
		errs = append(errs, fmt.Errorf("--timeout must be non-negative, got %s", c.Timeout))
	}
	if c.CmdTimeout < 0 {
		errs = append(errs, fmt.Errorf("--cmd-timeout must be non-negative, got %s", c.CmdTimeout))
	}
	if strings.TrimSpace(c.OpTimeout) == "" {
		errs = append(errs, errors.New("--op-timeout must not be empty"))
	} else if _, err := ParseISO8601Duration(c.OpTimeout); err != nil {
		errs = append(errs, fmt.Errorf("--op-timeout %w", err))
	}
	if strings.TrimSpace(c.Locale) == "" {
		errs = append(errs, errors.New("--locale must not be empty"))
	}
	if c.EnvelopeSize < MinEnvelopeSize {
		errs = append(errs, fmt.Errorf("--envelope-size must be at least %d bytes, got %d", MinEnvelopeSize, c.EnvelopeSize))
	}
	if c.Retries < 0 || c.Retries > MaxRetries {
		errs = append(errs, fmt.Errorf("--retries must be between 0 and %d, got %d", MaxRetries, c.Retries))
	}
	return errs
}

// validateCredentialsAndProxy enforces password-source mutual exclusivity, v1:gcm: prefixes
// on active encrypted fields, stdin collision rules, client cert/key pairing, proxy URLs, and script pinning.
func (c Config) validateCredentialsAndProxy() []error {
	var errs []error
	pwSources := 0
	// Allow --password-env WINRM_PASSWORD even when WINRM_PASSWORD is already set in env.
	envPw := c.EnvPasswordSet && strings.TrimSpace(c.PasswordEnv) != "WINRM_PASSWORD"
	for _, set := range []bool{c.PasswordSet, envPw, c.PasswordEnv != "", c.EncryptedPassword != "", c.AskPass} {
		if set {
			pwSources++
		}
	}
	if pwSources > 1 {
		errs = append(errs, errors.New("--password, --password-env, encrypted_password, --ask-pass, and WINRM_PASSWORD are mutually exclusive"))
	}
	if c.EncryptedPassword != "" && !secrets.IsEncrypted(c.EncryptedPassword) {
		errs = append(errs, fmt.Errorf("encrypted_password must start with %s", secrets.EncryptedPrefix))
	}
	if !c.ProxySet && !c.EnvProxySet && c.EncryptedProxy != "" && !secrets.IsEncrypted(c.EncryptedProxy) {
		errs = append(errs, fmt.Errorf("encrypted_proxy must start with %s", secrets.EncryptedPrefix))
	}
	if strings.TrimSpace(c.MasterKeyFile) == "-" && c.StdinConsumed {
		errs = append(errs, errors.New("--master-key-file - cannot be used when exec reads non-TTY stdin"))
	}
	if (c.ClientCert == "") != (c.ClientKey == "") {
		errs = append(errs, errors.New("--client-cert and --client-key must be provided together"))
	}
	if c.hasEffectiveProxy() && c.SOCKS5 != "" {
		errs = append(errs, errors.New("--proxy and --socks5 are mutually exclusive"))
	}
	if c.Proxy != "" {
		if err := validateProxyURL(c.Proxy, "--proxy"); err != nil {
			errs = append(errs, err)
		}
	}
	if c.SOCKS5 != "" {
		host, portStr, err := net.SplitHostPort(c.SOCKS5)
		if err != nil || host == "" {
			errs = append(errs, fmt.Errorf("invalid --socks5 address %q (expected host:port)", c.SOCKS5))
		} else if p, perr := strconv.Atoi(portStr); perr != nil || p < 1 || p > 65535 {
			errs = append(errs, fmt.Errorf("invalid --socks5 port %q in %q (expected 1-65535)", portStr, c.SOCKS5))
		}
	}
	errs = append(errs, c.validateScriptPin()...)
	return errs
}

// validateScriptPin verifies that an optional --script-sha256 pin is a 64-character hex string.
func (c Config) validateScriptPin() []error {
	if c.ScriptSHA256 == "" {
		return nil
	}
	want := strings.TrimSpace(c.ScriptSHA256)
	if len(want) != 64 {
		return []error{fmt.Errorf("invalid --script-sha256 length %d (expected 64 hex chars)", len(want))}
	}
	if _, err := hex.DecodeString(want); err != nil {
		return []error{fmt.Errorf("invalid --script-sha256 %q: must be hexadecimal", c.ScriptSHA256)}
	}
	return nil
}

// validateCommandFlags enforces command, --ps-file, --powershell, --script-root, and --script-sha256 rules.
func (c Config) validateCommandFlags() []error {
	var errs []error
	if c.RequireCommand {
		if c.PSFile != "" {
			if strings.TrimSpace(c.Command) != "" || len(c.Args) > 0 {
				errs = append(errs, errors.New("--ps-file cannot be combined with positional command arguments"))
			}
			if c.PowerShell {
				errs = append(errs, errors.New("--ps-file already implies PowerShell; do not combine with --powershell"))
			}
		} else {
			if strings.TrimSpace(c.Command) == "" {
				errs = append(errs, errors.New("a command argument or --ps-file is required"))
			}
			if c.PowerShell && len(c.Args) > 0 {
				errs = append(errs, errors.New("trailing command arguments are not allowed with --powershell; pass the full script as a single argument"))
			}
		}
	}
	if c.RequireCommand && c.PSFile == "" && (c.isSet("script-root") || c.isSet("script-sha256")) {
		errs = append(errs, errors.New("--script-root and --script-sha256 require --ps-file"))
	}
	return errs
}

// validateAuthFlags groups auth-scoped flag checks, proxy compatibility checks, and per-mode constraints.
func (c Config) validateAuthFlags() []error {
	var errs []error
	errs = append(errs, c.validateAuthScope()...)
	errs = append(errs, c.validateProxySupport()...)
	errs = append(errs, c.validateAuthMode()...)
	return errs
}

// validateAuthScope rejects explicitly set flags that do not apply to the chosen authentication mode.
func (c Config) validateAuthScope() []error {
	var errs []error
	if c.isSet("ntlm-min-key-bits") && c.Auth != AuthCredSSP && (c.Auth != AuthNTLM || !c.Encrypt) {
		errs = append(errs, errors.New("--ntlm-min-key-bits only applies to --auth ntlm --encrypt or --auth credssp"))
	}
	if c.isSet("credssp-min-version") && c.Auth != AuthCredSSP {
		errs = append(errs, errors.New("--credssp-min-version only applies to --auth credssp"))
	}
	if c.Auth != AuthKerberos {
		for _, name := range []string{"realm", "ccache", "krb-conf", "spn"} {
			if c.isSet(name) {
				errs = append(errs, fmt.Errorf("--%s only applies to --auth kerberos", name))
			}
		}
	}
	return errs
}

// validateProxySupport rejects --proxy and --socks5 for auth modes whose upstream constructors lack support.
func (c Config) validateProxySupport() []error {
	var errs []error
	if c.SOCKS5 != "" && (c.Auth == AuthKerberos || (c.Auth == AuthNTLM && c.Encrypt)) {
		errs = append(errs, fmt.Errorf("--socks5 is not supported with --auth %s (encrypt=%v): upstream winrm library lacks a dialer constructor", c.Auth, c.Encrypt))
	}
	if c.hasEffectiveProxy() && (c.Auth == AuthKerberos || c.Auth == AuthCert || (c.Auth == AuthNTLM && c.Encrypt)) {
		errs = append(errs, fmt.Errorf("--proxy is not supported with --auth %s (encrypt=%v): upstream winrm library lacks a proxy constructor", c.Auth, c.Encrypt))
	}
	return errs
}

// validateAuthMode checks invariants specific to each supported AuthMode.
func (c Config) validateAuthMode() []error {
	var errs []error
	switch c.Auth {
	case AuthBasic:
		if c.Encrypt {
			errs = append(errs, errors.New("--encrypt is not supported with --auth basic (use --https)"))
		}
	case AuthCert:
		if c.Encrypt {
			errs = append(errs, errors.New("--encrypt is not supported with --auth cert (use --https)"))
		}
		if !c.HTTPS {
			errs = append(errs, errors.New("--auth cert requires --https"))
		}
		if c.ClientCert == "" || c.ClientKey == "" {
			errs = append(errs, errors.New("--auth cert requires both --client-cert and --client-key"))
		}
	case AuthCredSSP:
		if c.Encrypt {
			errs = append(errs, errors.New("--encrypt is not supported with --auth credssp (CredSSP always encrypts via its TLS tunnel)"))
		}
	case AuthKerberos:
		if c.CCache != "" && (c.PasswordSet || c.EnvPasswordSet || c.PasswordEnv != "" || c.EncryptedPassword != "" || c.AskPass) {
			errs = append(errs, errors.New("--ccache is mutually exclusive with --password/--password-env/encrypted_password/--ask-pass/WINRM_PASSWORD"))
		}
		if c.EffectiveCCache() == "" && strings.TrimSpace(c.Realm) == "" {
			errs = append(errs, errors.New("--auth kerberos without --ccache or KRB5CCNAME requires --realm"))
		}
		if strings.TrimSpace(c.KrbConf) == "" {
			errs = append(errs, errors.New("--krb-conf must not be empty for --auth kerberos"))
		}
	}
	return errs
}

// --- Security and Operational Warnings ---

// Warnings returns non-fatal security or operational warnings for stderr.
func (c Config) Warnings() []string {
	var warnings []string

	if c.PasswordSet {
		warnings = append(warnings, "passing --password on the command line exposes secrets in process listings; prefer --password-env or --ask-pass")
	}
	if c.Insecure {
		warnings = append(warnings, "TLS certificate verification is disabled (--insecure)")
	}
	if c.Auth == AuthKerberos && c.SPN == "" && c.IsIPHost() {
		warnings = append(warnings, fmt.Sprintf("Kerberos target %q is an IP literal without explicit --spn; AD ticket lookup usually requires a hostname SPN", c.Host))
	}
	if c.Auth == AuthCredSSP && c.CredSSPMinVersion < DefaultCredSSPMinVersion {
		warnings = append(warnings, fmt.Sprintf("CredSSP minimum version %d is below %d and allows pre-CVE-2018-0886 downgrade", c.CredSSPMinVersion, DefaultCredSSPMinVersion))
	}
	if !c.HTTPS && !c.Encrypt && c.Auth != AuthCredSSP {
		warnings = append(warnings, "transport is unencrypted HTTP; use --https or --encrypt (for ntlm/kerberos)")
	}
	if c.Retries > 0 && c.RequireCommand {
		warnings = append(warnings, fmt.Sprintf("retries (%d) enabled on exec; only safe for idempotent commands", c.Retries))
	}

	return warnings
}
