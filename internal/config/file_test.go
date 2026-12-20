// Test strategy for file.go:
//   - Verifies hardened JSON config loading (mode/ACL checks, symlink rejection, unknown field
//     rejection including plaintext "password", trailing content rejection), ApplyFile/ApplyEnv
//     precedence, and WINRM_PASSWORD whitespace preservation and conflict rules.
//   - Isolation: uses testutil.MakePrivateTempDir and injected Config.EnvLookup stubs.
//   - Edge cases: trailing garbage tokens, WINRM_PASSWORD suppressing KRB5CCNAME, and conflicts
//     with password_env, --ask-pass, --password, and --ccache.
//   - Platform notes: on Windows, grants a Users read ACE to trigger NTFS ACL rejection and
//     skips symlink assertions when SeCreateSymbolicLinkPrivilege is unavailable.
package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
)

// --- Hardened Loading, Layering, and WINRM_PASSWORD Rules ---

func TestLoadFileSecurityAndParsing(t *testing.T) {
	dir := testutil.MakePrivateTempDir(t)

	okPath := filepath.Join(dir, "winrm.json")
	if err := os.WriteFile(okPath, []byte(`{"host":"file.example.com","port":5986,"https":true,"auth":"ntlm","encrypt":true,"timeout":"30s"}`), 0o600); err != nil {
		t.Fatalf("write ok config: %v", err)
	}
	fc, err := LoadFile(okPath)
	if err != nil {
		t.Fatalf("LoadFile error: %v", err)
	}

	cfg := Defaults()
	if err := cfg.ApplyFile(fc); err != nil {
		t.Fatalf("ApplyFile error: %v", err)
	}
	if cfg.Host != "file.example.com" || cfg.Port != 5986 || !cfg.HTTPS || cfg.Auth != AuthNTLM || !cfg.Encrypt {
		t.Fatalf("unexpected config after ApplyFile: %+v", cfg)
	}

	// Env overrides config file.
	cfg.EnvLookup = func(k string) (string, bool) {
		switch k {
		case "WINRM_HOST":
			return "env.example.com", true
		case "WINRM_PORT":
			return "15986", true
		default:
			return "", false
		}
	}
	if err := cfg.ApplyEnv(); err != nil {
		t.Fatalf("ApplyEnv error: %v", err)
	}
	if cfg.Host != "env.example.com" || cfg.Port != 15986 {
		t.Fatalf("expected env to override file, got host=%q port=%d", cfg.Host, cfg.Port)
	}

	// Permissive mode / broad NTFS ACL rejected.
	openPath := filepath.Join(dir, "open.json")
	if err := os.WriteFile(openPath, []byte(`{"host":"x"}`), 0o644); err != nil {
		t.Fatalf("write open config: %v", err)
	}
	if runtime.GOOS == "windows" {
		testutil.GrantUsersReadACE(t, openPath)
	}
	if _, err := LoadFile(openPath); err == nil || (!strings.Contains(err.Error(), "chmod 0600") && !strings.Contains(err.Error(), "NTFS ACL")) {
		t.Fatalf("expected 0600/NTFS ACL error, got %v", err)
	}

	// Plaintext password field rejected by DisallowUnknownFields.
	pwPath := filepath.Join(dir, "pw.json")
	if err := os.WriteFile(pwPath, []byte(`{"host":"x","password":"secret"}`), 0o600); err != nil {
		t.Fatalf("write pw config: %v", err)
	}
	if _, err := LoadFile(pwPath); err == nil {
		t.Fatal("expected unknown field error for plaintext password in config")
	}

	// Symlink rejected (skip on unprivileged Windows lacking SeCreateSymbolicLinkPrivilege).
	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(okPath, linkPath); err != nil {
		if runtime.GOOS == "windows" && testutil.IsSymlinkPrivError(err) {
			t.Logf("skipping file symlink assertion on unprivileged Windows: %v", err)
		} else {
			t.Fatalf("symlink: %v", err)
		}
	} else if _, err := LoadFile(linkPath); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got %v", err)
	}

	// Trailing content after JSON object rejected.
	trailPath := filepath.Join(dir, "trail.json")
	if err := os.WriteFile(trailPath, []byte(`{"host":"x"} garbage`), 0o600); err != nil {
		t.Fatalf("write trail config: %v", err)
	}
	if _, err := LoadFile(trailPath); err == nil || !strings.Contains(err.Error(), "trailing content") {
		t.Fatalf("expected trailing content error, got %v", err)
	}

	// WINRM_PASSWORD conflicts with config password_env.
	cfg2 := Defaults()
	cfg2.PasswordEnv = "MY_PW"
	cfg2.EnvLookup = func(k string) (string, bool) {
		if k == "WINRM_PASSWORD" {
			return "secret", true
		}
		return "", false
	}
	if err := cfg2.ApplyEnv(); err == nil || !strings.Contains(err.Error(), "conflicts with password_env") {
		t.Fatalf("expected WINRM_PASSWORD conflict error, got %v", err)
	}

	// WINRM_PASSWORD preserves leading/trailing whitespace, sets EnvPasswordSet,
	// suppresses KRB5CCNAME, and rejects combination with --ask-pass.
	cfg3 := Defaults()
	cfg3.Host = "win01"
	cfg3.Auth = AuthKerberos
	cfg3.Realm = "EXAMPLE.COM"
	cfg3.RequireCommand = false
	cfg3.EnvLookup = func(k string) (string, bool) {
		switch k {
		case "WINRM_PASSWORD":
			return "  padded secret  ", true
		case "KRB5CCNAME":
			return "FILE:/tmp/krb5cc_1000", true
		default:
			return "", false
		}
	}
	if err := cfg3.ApplyEnv(); err != nil {
		t.Fatalf("ApplyEnv unexpected error: %v", err)
	}
	if cfg3.Password != "  padded secret  " || !cfg3.EnvPasswordSet {
		t.Fatalf("WINRM_PASSWORD whitespace/flag lost: pw=%q set=%t", cfg3.Password, cfg3.EnvPasswordSet)
	}
	if cc := cfg3.EffectiveCCache(); cc != "" {
		t.Fatalf("expected WINRM_PASSWORD to suppress KRB5CCNAME, got %q", cc)
	}
	cfg3.AskPass = true
	if err := cfg3.Validate(); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected WINRM_PASSWORD + --ask-pass conflict, got %v", err)
	}
	cfg3.AskPass = false
	cfg3.PasswordEnv = "OTHER_PW"
	if err := cfg3.Validate(); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected WINRM_PASSWORD + --password-env conflict, got %v", err)
	}
	cfg3.PasswordEnv = ""
	cfg3.PasswordSet = true
	if err := cfg3.Validate(); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected WINRM_PASSWORD + --password conflict, got %v", err)
	}
	cfg3.PasswordSet = false
	cfg3.CCache = "/tmp/krb5cc_custom"
	if err := cfg3.Validate(); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected WINRM_PASSWORD + --ccache conflict, got %v", err)
	}
}
