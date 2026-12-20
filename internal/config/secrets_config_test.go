// Test strategy for secrets integration in config:
//   - Verifies JSON config fields (encrypted_password, encrypted_proxy, master_key_file,
//     master_key_env), same-file and env precedence/conflicts, validation constraints, and
//     end-to-end ResolveSecrets decryption and error redaction.
//   - Isolation: uses testutil.MakePrivateTempDir, t.Setenv, injected EnvLookup, and ephemeral
//     keys generated via libsecsecrets.GenerateKey.
//   - Edge cases: case-insensitive host/user AAD matching, swapped-host ErrIntegrity failure,
//     overridden encrypted_proxy skipping validation/decryption, stdin collision with
//     --master-key-file -, redacted proxy parse errors, and fail-fast ErrKeyAuth without a key.
package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
)

// --- Config File Secret Fields and Conflicts ---

func TestLoadFileSecretsFieldsAndConflicts(t *testing.T) {
	dir := testutil.MakePrivateTempDir(t)
	okPath := filepath.Join(dir, "ok.json")
	okJSON := `{
		"host": "srv01",
		"username": "Admin",
		"encrypted_password": "v1:gcm:AAAA",
		"encrypted_proxy": "v1:gcm:BBBB",
		"master_key_file": "/etc/winrm.key",
		"master_key_env": "MY_KEY"
	}`
	if err := os.WriteFile(okPath, []byte(okJSON), 0o600); err != nil {
		t.Fatalf("write ok config: %v", err)
	}
	fc, err := LoadFile(okPath)
	if err != nil {
		t.Fatalf("LoadFile ok: %v", err)
	}
	cfg := Defaults()
	if err := cfg.ApplyFile(fc); err != nil {
		t.Fatalf("ApplyFile: %v", err)
	}
	if cfg.EncryptedPassword != "v1:gcm:AAAA" || cfg.EncryptedProxy != "v1:gcm:BBBB" || cfg.MasterKeyFile != "/etc/winrm.key" || cfg.MasterKeyEnv != "MY_KEY" || !cfg.MasterKeyEnvSet {
		t.Fatalf("unexpected ApplyFile result: %+v", cfg)
	}

	// Same-file proxy + encrypted_proxy must fail.
	conflictPath := filepath.Join(dir, "conflict.json")
	conflictJSON := `{"host":"srv01","proxy":"http://p:8080","encrypted_proxy":"v1:gcm:BBBB"}`
	if err := os.WriteFile(conflictPath, []byte(conflictJSON), 0o600); err != nil {
		t.Fatalf("write conflict config: %v", err)
	}
	if _, err := LoadFile(conflictPath); err == nil || !strings.Contains(err.Error(), "proxy and encrypted_proxy") {
		t.Fatalf("expected same-file proxy conflict error, got %v", err)
	}
}

// --- Environment Variable Precedence ---

func TestApplyEnvSecretsPrecedence(t *testing.T) {
	cfg := Defaults()
	cfg.EncryptedPassword = "v1:gcm:AAAA"
	cfg.EnvLookup = func(k string) (string, bool) {
		if k == "WINRM_PASSWORD" {
			return "secret", true
		}
		return "", false
	}
	if err := cfg.ApplyEnv(); err == nil || !strings.Contains(err.Error(), "encrypted_password") {
		t.Fatalf("expected WINRM_PASSWORD vs encrypted_password conflict, got %v", err)
	}

	cfg2 := Defaults()
	cfg2.MasterKeyEnv = "FROM_CONFIG"
	cfg2.MasterKeyEnvSet = true
	cfg2.EnvLookup = func(k string) (string, bool) {
		switch k {
		case "WINRM_MASTER_KEY_FILE":
			return "/etc/from-env.key", true
		case "WINRM_PROXY":
			return "http://env-proxy:8080", true
		}
		return "", false
	}
	if err := cfg2.ApplyEnv(); err != nil {
		t.Fatalf("ApplyEnv: %v", err)
	}
	if !cfg2.EnvProxySet || cfg2.Proxy != "http://env-proxy:8080" {
		t.Fatalf("expected EnvProxySet=true, got %+v", cfg2)
	}
	if cfg2.MasterKeyFile != "/etc/from-env.key" || !cfg2.MasterKeyFileSet || cfg2.MasterKeyEnv != "" || cfg2.MasterKeyEnvSet {
		t.Fatalf("expected WINRM_MASTER_KEY_FILE to clear config master_key_env, got %+v", cfg2)
	}
}

// --- Validation Constraints ---

func TestValidateSecretsConstraints(t *testing.T) {
	base := Defaults()
	base.Host = "srv01"
	base.Username = "admin"
	base.RequireCommand = false

	t.Run("InvalidEncryptedPasswordPrefix", func(t *testing.T) {
		c := base
		c.EncryptedPassword = "not-encrypted-secret"
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "encrypted_password must start with v1:gcm:") {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(err.Error(), "not-encrypted-secret") {
			t.Fatalf("error echoed raw value: %v", err)
		}
	})

	t.Run("InvalidEncryptedProxyPrefixSkippedWhenOverridden", func(t *testing.T) {
		c := base
		c.EncryptedProxy = "bad-value"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "encrypted_proxy must start with v1:gcm:") {
			t.Fatalf("expected encrypted_proxy prefix error, got %v", err)
		}
		c.Proxy = "http://override:8080"
		c.ProxySet = true
		if err := c.Validate(); err != nil {
			t.Fatalf("expected overridden encrypted_proxy to skip validation, got %v", err)
		}
	})

	t.Run("EncryptedPasswordMutualExclusivity", func(t *testing.T) {
		c := base
		c.EncryptedPassword = "v1:gcm:AAAA"
		c.Password = "plain"
		c.PasswordSet = true
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("expected mutual exclusivity error, got %v", err)
		}
	})

	t.Run("EncryptedPasswordConflictsWithKerberosCCache", func(t *testing.T) {
		c := base
		c.Auth = AuthKerberos
		c.CCache = "/tmp/krb5cc"
		c.EncryptedPassword = "v1:gcm:AAAA"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "--ccache is mutually exclusive") {
			t.Fatalf("expected ccache conflict error, got %v", err)
		}
	})

	t.Run("EncryptedProxyConflictsWithSOCKS5AndKerberos", func(t *testing.T) {
		c := base
		c.EncryptedProxy = "v1:gcm:AAAA"
		c.SOCKS5 = "127.0.0.1:1080"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "--proxy and --socks5") {
			t.Fatalf("expected proxy/socks5 conflict, got %v", err)
		}
		c2 := base
		c2.Auth = AuthKerberos
		c2.Realm = "CORP.LOCAL"
		c2.EncryptedProxy = "v1:gcm:AAAA"
		if err := c2.Validate(); err == nil || !strings.Contains(err.Error(), "--proxy is not supported") {
			t.Fatalf("expected kerberos encrypted_proxy rejection, got %v", err)
		}
	})

	t.Run("MasterKeyFileStdinCollision", func(t *testing.T) {
		c := base
		c.MasterKeyFile = "-"
		c.StdinConsumed = true
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "--master-key-file -") {
			t.Fatalf("expected stdin collision error, got %v", err)
		}
	})

	t.Run("MalformedProxyParseErrorRedactsPassword", func(t *testing.T) {
		c := base
		c.Proxy = "http://alice:S3cret%ZZ@proxy.internal:8080"
		c.ProxySet = true
		err := c.Validate()
		if err == nil || strings.Contains(err.Error(), "S3cret") || strings.Contains(err.Error(), "alice") {
			t.Fatalf("expected redacted proxy parse error, got %v", err)
		}
	})

	t.Run("EmptyMasterKeyEnvInJSONTreatedAsUnset", func(t *testing.T) {
		empty := "  "
		cfg := Defaults()
		if err := cfg.ApplyFile(FileConfig{MasterKeyEnv: &empty}); err != nil {
			t.Fatalf("ApplyFile: %v", err)
		}
		if cfg.MasterKeyEnv != "" || cfg.MasterKeyEnvSet {
			t.Fatalf("expected empty JSON master_key_env to be ignored, got env=%q set=%v", cfg.MasterKeyEnv, cfg.MasterKeyEnvSet)
		}
	})
}

// --- End-to-End Secret Resolution ---

func TestResolveSecretsLifecycle(t *testing.T) {
	hexKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	t.Setenv(secrets.DefaultKeyEnv, hexKey)

	encPw, err := secrets.Encrypt(context.Background(), []byte("WinRMPass!2026"), secrets.Options{
		AAD: secrets.HostUserAAD("srv01.corp.local", "corp\\admin"),
	})
	if err != nil {
		t.Fatalf("encrypt pw: %v", err)
	}
	encProxy, err := secrets.Encrypt(context.Background(), []byte("http://pxuser:PxSecret!@proxy.internal:8080"), secrets.Options{})
	if err != nil {
		t.Fatalf("encrypt proxy: %v", err)
	}
	encBadProxy, err := secrets.Encrypt(context.Background(), []byte("ftp://pxuser:PxSecret!@proxy.internal:21"), secrets.Options{})
	if err != nil {
		t.Fatalf("encrypt bad proxy: %v", err)
	}
	encEnvPw, err := secrets.Encrypt(context.Background(), []byte("EnvSecret!"), secrets.Options{})
	if err != nil {
		t.Fatalf("encrypt env pw: %v", err)
	}

	t.Run("CaseInsensitiveHostUserAADAndProxyDecrypt", func(t *testing.T) {
		c := Defaults()
		c.Host = "SRV01.CORP.LOCAL"
		c.Username = "CORP\\ADMIN"
		c.EncryptedPassword = string(encPw)
		c.EncryptedProxy = string(encProxy)
		resolved, err := c.ResolveSecrets(context.Background())
		if err != nil {
			t.Fatalf("ResolveSecrets: %v", err)
		}
		if resolved.Password != "WinRMPass!2026" {
			t.Fatalf("Password = %q, want WinRMPass!2026", resolved.Password)
		}
		if resolved.Proxy != "http://pxuser:PxSecret!@proxy.internal:8080" {
			t.Fatalf("Proxy = %q", resolved.Proxy)
		}
	})

	t.Run("SwappedHostFailsIntegrity", func(t *testing.T) {
		c := Defaults()
		c.Host = "srv02.corp.local"
		c.Username = "corp\\admin"
		c.EncryptedPassword = string(encPw)
		if _, err := c.ResolveSecrets(context.Background()); !errors.Is(err, secrets.ErrIntegrity) {
			t.Fatalf("expected ErrIntegrity on swapped host, got %v", err)
		}
	})

	t.Run("BadDecryptedProxyRedactsPassword", func(t *testing.T) {
		c := Defaults()
		c.Host = "srv01"
		c.EncryptedProxy = string(encBadProxy)
		_, err := c.ResolveSecrets(context.Background())
		if err == nil || strings.Contains(err.Error(), "PxSecret!") {
			t.Fatalf("expected redacted proxy error, got %v", err)
		}
	})

	t.Run("OverriddenEncryptedProxySkipsDecryptWithoutKey", func(t *testing.T) {
		t.Setenv(secrets.DefaultKeyEnv, "")
		c := Defaults()
		c.Host = "srv01"
		c.EncryptedProxy = string(encProxy)
		c.Proxy = "http://override:8888"
		c.ProxySet = true
		resolved, err := c.ResolveSecrets(context.Background())
		if err != nil {
			t.Fatalf("expected override to skip decryption, got %v", err)
		}
		if resolved.Proxy != "http://override:8888" {
			t.Fatalf("unexpected proxy: %q", resolved.Proxy)
		}
	})

	t.Run("AutoDecryptEnvPasswordAndFailFastWithoutKey", func(t *testing.T) {
		c := Defaults()
		c.PasswordEnv = "MY_ENC_PW"
		c.EnvLookup = func(k string) (string, bool) {
			if k == "MY_ENC_PW" {
				return string(encEnvPw), true
			}
			return "", false
		}
		resolved, err := c.ResolveSecrets(context.Background())
		if err != nil || resolved.Password != "EnvSecret!" {
			t.Fatalf("password-env auto-decrypt failed: pw=%q err=%v", resolved.Password, err)
		}

		// WINRM_PASSWORD auto-decrypt.
		c2 := Defaults()
		c2.Password = string(encEnvPw)
		c2.EnvPasswordSet = true
		resolved2, err := c2.ResolveSecrets(context.Background())
		if err != nil || resolved2.Password != "EnvSecret!" {
			t.Fatalf("WINRM_PASSWORD auto-decrypt failed: pw=%q err=%v", resolved2.Password, err)
		}

		// Missing master key must fail fast with ErrKeyAuth (never send literal v1:gcm:...).
		t.Setenv(secrets.DefaultKeyEnv, "")
		if _, err := c2.ResolveSecrets(context.Background()); !errors.Is(err, secrets.ErrKeyAuth) {
			t.Fatalf("expected ErrKeyAuth without master key, got %v", err)
		}
	})
}
