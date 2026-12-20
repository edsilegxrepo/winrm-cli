// Test strategy for config.go:
//   - Verifies effective port/proto/ccache/SPN resolution, Config.Validate rules across
//     all auth modes and flags, ResolvePassword env lookup, security Warnings, IPv4/IPv6
//     literal detection, ISO-8601 duration parsing/overflow rejection, and --require-https.
//   - Isolation: uses t.Setenv and injected Config.EnvLookup stubs; no network or filesystem I/O.
//   - Edge cases: joined validation errors, identical WINRM_PASSWORD vs --password-env,
//     KRB5CCNAME suppression with password auth, fractional/out-of-order/overflow durations.
package config

import (
	"strings"
	"testing"
	"time"
)

// --- Effective Value Resolution ---

func TestEffectivePortAndProto(t *testing.T) {
	c := Defaults()
	if got := c.EffectivePort(); got != 5985 {
		t.Fatalf("HTTP default port = %d, want 5985", got)
	}
	if got := c.EffectiveProto(); got != "http" {
		t.Fatalf("HTTP proto = %q, want http", got)
	}

	c.HTTPS = true
	if got := c.EffectivePort(); got != 5986 {
		t.Fatalf("HTTPS default port = %d, want 5986", got)
	}
	if got := c.EffectiveProto(); got != "https" {
		t.Fatalf("HTTPS proto = %q, want https", got)
	}

	c.Port = 15986
	if got := c.EffectivePort(); got != 15986 {
		t.Fatalf("explicit port = %d, want 15986", got)
	}
}

func TestEffectiveCCacheAndSPN(t *testing.T) {
	t.Setenv("KRB5CCNAME", "FILE:/tmp/krb5cc_1000")
	c := Defaults()
	c.Host = "win.example.com"
	if got := c.EffectiveCCache(); got != "/tmp/krb5cc_1000" {
		t.Fatalf("EffectiveCCache() = %q, want /tmp/krb5cc_1000", got)
	}

	t.Setenv("KRB5CCNAME", "file:/tmp/krb5cc_lower")
	if got := c.EffectiveCCache(); got != "/tmp/krb5cc_lower" {
		t.Fatalf("EffectiveCCache() lowercase = %q, want /tmp/krb5cc_lower", got)
	}

	c.CCache = "/custom/ccache"
	if got := c.EffectiveCCache(); got != "/custom/ccache" {
		t.Fatalf("explicit CCache = %q, want /custom/ccache", got)
	}

	if got := c.EffectiveSPN(); got != "HTTP/win.example.com" {
		t.Fatalf("EffectiveSPN() = %q, want HTTP/win.example.com", got)
	}
	c.SPN = "HTTP/custom.example.com"
	if got := c.EffectiveSPN(); got != "HTTP/custom.example.com" {
		t.Fatalf("explicit SPN = %q, want HTTP/custom.example.com", got)
	}
}

// --- Validation Matrix ---

func TestValidateMatrix(t *testing.T) {
	tests := []struct {
		name      string
		mutate    func(*Config)
		env       map[string]string
		wantError []string
	}{
		{
			name:   "valid basic",
			mutate: func(c *Config) { c.Host = "srv"; c.Command = "whoami" },
		},
		{
			name: "missing host and command joined",
			mutate: func(c *Config) {
				c.Host = ""
				c.Command = ""
			},
			wantError: []string{"--host is required", "command argument or --ps-file is required"},
		},
		{
			name: "invalid auth and port",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = "bogus"
				c.Port = 70000
			},
			wantError: []string{"unsupported --auth", "--port must be between 0 and 65535"},
		},
		{
			name: "encrypt rejected on basic",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Encrypt = true
			},
			wantError: []string{"--encrypt is not supported with --auth basic"},
		},
		{
			name: "encrypt allowed on ntlm with valid key bits",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthNTLM
				c.Encrypt = true
				c.NTLMMinKeyBits = 128
			},
		},
		{
			name: "invalid ntlm min key bits",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthNTLM
				c.NTLMMinKeyBits = 64
			},
			wantError: []string{"--ntlm-min-key-bits"},
		},
		{
			name: "credssp rejects encrypt and out-of-range version",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthCredSSP
				c.Encrypt = true
				c.CredSSPMinVersion = 1
			},
			wantError: []string{"--encrypt is not supported with --auth credssp", "--credssp-min-version"},
		},
		{
			name: "cert requires https and both files",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthCert
			},
			wantError: []string{"--auth cert requires --https", "--auth cert requires both --client-cert and --client-key"},
		},
		{
			name: "mismatched cert and key",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.HTTPS = true
				c.Auth = AuthCert
				c.ClientCert = "cert.pem"
			},
			wantError: []string{"must be provided together"},
		},
		{
			name: "kerberos without ccache requires realm",
			mutate: func(c *Config) {
				c.Host = "srv.example.com"
				c.Command = "whoami"
				c.Auth = AuthKerberos
			},
			env:       map[string]string{"KRB5CCNAME": ""},
			wantError: []string{"requires --realm"},
		},
		{
			name: "kerberos with KRB5CCNAME does not require realm",
			mutate: func(c *Config) {
				c.Host = "srv.example.com"
				c.Command = "whoami"
				c.Auth = AuthKerberos
				c.Encrypt = true
			},
			env: map[string]string{"KRB5CCNAME": "FILE:/tmp/krb5cc_1"},
		},
		{
			name: "password and password-env conflict",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Password = "secret"
				c.PasswordSet = true
				c.PasswordEnv = "WINRM_PASS"
			},
			wantError: []string{"mutually exclusive"},
		},
		{
			name: "powershell rejects trailing args",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "Get-Date"
				c.Args = []string{"-Format", "o"}
				c.PowerShell = true
			},
			wantError: []string{"trailing command arguments are not allowed"},
		},
		{
			name: "negative timeout rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Timeout = -1 * time.Second
			},
			wantError: []string{"--timeout must be non-negative"},
		},
		{
			name: "ntlm-min-key-bits rejected without encrypt",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthNTLM
				c.NTLMMinKeyBits = 128
				c.SetFlags = map[string]bool{"ntlm-min-key-bits": true}
			},
			wantError: []string{"--ntlm-min-key-bits only applies to --auth ntlm --encrypt or --auth credssp"},
		},
		{
			name: "kerberos flags rejected on basic",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthBasic
				c.Realm = "EXAMPLE.COM"
				c.SetFlags = map[string]bool{"realm": true, "spn": true}
			},
			wantError: []string{"--realm only applies to --auth kerberos", "--spn only applies to --auth kerberos"},
		},
		{
			name: "credssp-min-version rejected on ntlm",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthNTLM
				c.SetFlags = map[string]bool{"credssp-min-version": true}
			},
			wantError: []string{"--credssp-min-version only applies to --auth credssp"},
		},
		{
			name: "ccache conflicts with password-env",
			mutate: func(c *Config) {
				c.Host = "srv.example.com"
				c.Command = "whoami"
				c.Auth = AuthKerberos
				c.CCache = "/tmp/cc"
				c.PasswordEnv = "PW"
			},
			wantError: []string{"--ccache is mutually exclusive"},
		},
		{
			name: "kerberos password auth ignores KRB5CCNAME env and requires realm",
			mutate: func(c *Config) {
				c.Host = "srv.example.com"
				c.Command = "whoami"
				c.Auth = AuthKerberos
				c.Username = "alice"
				c.PasswordEnv = "PW"
				c.EnvLookup = func(k string) (string, bool) {
					if k == "KRB5CCNAME" {
						return "FILE:/tmp/stray_cc", true
					}
					return "", false
				}
			},
			wantError: []string{"requires --realm"},
		},
		{
			name: "cert rejects encrypt",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.HTTPS = true
				c.Auth = AuthCert
				c.ClientCert = "c.pem"
				c.ClientKey = "k.pem"
				c.Encrypt = true
			},
			wantError: []string{"--encrypt is not supported with --auth cert"},
		},
		{
			name: "kerberos rejects empty krb-conf",
			mutate: func(c *Config) {
				c.Host = "srv.example.com"
				c.Command = "whoami"
				c.Auth = AuthKerberos
				c.Realm = "EXAMPLE.COM"
				c.KrbConf = ""
			},
			wantError: []string{"--krb-conf must not be empty"},
		},
		{
			name: "invalid tls-min-version rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.TLSMinVersion = "1.1"
			},
			wantError: []string{"--tls-min-version"},
		},
		{
			name: "envelope-size below minimum rejected",
			mutate: func(c *Config) {
				c.EnvelopeSize = 1000
			},
			wantError: []string{"--envelope-size"},
		},
		{
			name: "WINRM_PASSWORD with identical --password-env WINRM_PASSWORD allowed",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthNTLM
				c.Username = "u"
				c.EnvPasswordSet = true
				c.PasswordEnv = "WINRM_PASSWORD"
			},
			wantError: nil,
		},
		{
			name: "WINRM_PASSWORD with different --password-env rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Auth = AuthNTLM
				c.Username = "u"
				c.EnvPasswordSet = true
				c.PasswordEnv = "OTHER_PASSWORD"
			},
			wantError: []string{"mutually exclusive"},
		},
		{
			name: "invalid retries and envelope-size rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Retries = 6
				c.EnvelopeSize = 0
				c.CmdTimeout = -1 * time.Second
				c.OpTimeout = ""
				c.Locale = ""
			},
			wantError: []string{"--retries", "--envelope-size", "--cmd-timeout", "--op-timeout", "--locale"},
		},
		{
			name: "proxy and socks5 mutually exclusive",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Proxy = "http://proxy:8080"
				c.SOCKS5 = "127.0.0.1:1080"
			},
			wantError: []string{"--proxy and --socks5 are mutually exclusive"},
		},
		{
			name: "socks5 rejected on kerberos and encrypted ntlm",
			mutate: func(c *Config) {
				c.Host = "srv.example.com"
				c.Command = "whoami"
				c.Auth = AuthKerberos
				c.Realm = "EXAMPLE.COM"
				c.SOCKS5 = "127.0.0.1:1080"
			},
			wantError: []string{"--socks5 is not supported"},
		},
		{
			name: "proxy rejected on cert auth",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.HTTPS = true
				c.Auth = AuthCert
				c.ClientCert = "c.pem"
				c.ClientKey = "k.pem"
				c.Proxy = "http://proxy:8080"
			},
			wantError: []string{"--proxy is not supported"},
		},
		{
			name: "ps-file conflicts with command and powershell flag",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.PSFile = "script.ps1"
				c.Command = "whoami"
				c.PowerShell = true
			},
			wantError: []string{"--ps-file cannot be combined", "do not combine with --powershell"},
		},
		{
			name: "script-root requires ps-file",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.SetFlags = map[string]bool{"script-root": true, "script-sha256": true}
			},
			wantError: []string{"require --ps-file"},
		},
		{
			name: "ask-pass conflicts with password-env",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.AskPass = true
				c.PasswordEnv = "PW"
			},
			wantError: []string{"mutually exclusive"},
		},
		{
			name: "check mode allows empty command",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.RequireCommand = false
			},
		},
		{
			name: "invalid op-timeout rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.OpTimeout = "60s"
			},
			wantError: []string{"ISO-8601 duration"},
		},
		{
			name: "bare PT op-timeout rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.OpTimeout = "PT"
			},
			wantError: []string{"ISO-8601 duration"},
		},
		{
			name: "invalid proxy scheme rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.Proxy = "ftp://proxy:21"
			},
			wantError: []string{"http://host:port"},
		},
		{
			name: "invalid socks5 hostport rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.SOCKS5 = "not-a-hostport"
			},
			wantError: []string{"invalid --socks5 address"},
		},
		{
			name: "invalid socks5 port rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.Command = "whoami"
				c.SOCKS5 = "127.0.0.1:99999"
			},
			wantError: []string{"invalid --socks5 port"},
		},
		{
			name: "non-hex script-sha256 rejected",
			mutate: func(c *Config) {
				c.Host = "srv"
				c.PSFile = "a.ps1"
				c.ScriptSHA256 = strings.Repeat("z", 64)
			},
			wantError: []string{"must be hexadecimal"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			c := Defaults()
			tc.mutate(&c)
			err := c.Validate()
			if len(tc.wantError) == 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %v, got nil", tc.wantError)
			}
			for _, sub := range tc.wantError {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q missing substring %q", err.Error(), sub)
				}
			}
		})
	}
}

// --- Password Resolution and Warnings ---

func TestResolvePassword(t *testing.T) {
	c := Defaults()
	c.PasswordEnv = "TEST_WINRM_PASS"
	if _, err := c.ResolvePassword(); err == nil {
		t.Fatal("expected error when env var is unset")
	}

	t.Setenv("TEST_WINRM_PASS", "s3cr3t")
	resolved, err := c.ResolvePassword()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resolved.Password != "s3cr3t" {
		t.Fatalf("Password = %q, want s3cr3t", resolved.Password)
	}
}

func TestWarnings(t *testing.T) {
	c := Defaults()
	c.Host = "192.0.2.10"
	c.Auth = AuthKerberos
	c.PasswordSet = true
	c.Insecure = true
	warns := strings.Join(c.Warnings(), "\n")
	for _, want := range []string{"--password", "--insecure", "IP literal", "unencrypted HTTP"} {
		if !strings.Contains(warns, want) {
			t.Errorf("warnings %q missing %q", warns, want)
		}
	}

	c2 := Defaults()
	c2.Host = "srv.example.com"
	c2.Auth = AuthCredSSP
	c2.CredSSPMinVersion = 2
	warns2 := strings.Join(c2.Warnings(), "\n")
	if !strings.Contains(warns2, "CVE-2018-0886") {
		t.Errorf("expected CVE-2018-0886 warning, got %q", warns2)
	}
	if strings.Contains(warns2, "unencrypted HTTP") {
		t.Errorf("CredSSP should not emit unencrypted HTTP warning, got %q", warns2)
	}
}

// --- Host and Duration Parsing ---

func TestIsIPHostIPv4AndIPv6(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "192.0.2.10", "::1", "2001:db8::1"} {
		c := Config{Host: host}
		if !c.IsIPHost() {
			t.Errorf("IsIPHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"srv.example.com", "localhost", ""} {
		c := Config{Host: host}
		if c.IsIPHost() {
			t.Errorf("IsIPHost(%q) = true, want false", host)
		}
	}
}

func TestParseISO8601Duration(t *testing.T) {
	valid := map[string]int64{
		"PT60S":   60_000,
		"PT1M30S": 90_000,
		"PT1.5S":  1_500,
		"PT2H":    7_200_000,
	}
	for in, wantMS := range valid {
		d, err := ParseISO8601Duration(in)
		if err != nil {
			t.Fatalf("ParseISO8601Duration(%q) error: %v", in, err)
		}
		if d.Milliseconds() != wantMS {
			t.Fatalf("ParseISO8601Duration(%q) = %dms, want %dms", in, d.Milliseconds(), wantMS)
		}
	}
	for _, bad := range []string{"", "PT", "PT0S", "60S", "PT.5S", "PT1.5M", "PT1S2", "PT1.S", "PT10S5H", "PT1S2S", "PT1M1M", "PT99999999H", "PT999999999999S"} {
		if _, err := ParseISO8601Duration(bad); err == nil {
			t.Fatalf("expected error for invalid ISO-8601 duration %q", bad)
		}
	}
}

// --- HTTPS Enforcement ---

func TestRequireHTTPSValidation(t *testing.T) {
	cfg := Defaults()
	cfg.Host = "win01.example.com"
	cfg.RequireCommand = false
	cfg.RequireHTTPS = true
	cfg.Auth = AuthNTLM
	cfg.Encrypt = true // still not HTTPS

	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "--require-https") {
		t.Fatalf("expected --require-https validation error, got %v", err)
	}
	cfg.HTTPS = true
	cfg.Encrypt = false
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config with --https, got %v", err)
	}
}
