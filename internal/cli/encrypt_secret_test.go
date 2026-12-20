// Test strategy for encrypt-secret and master-key resolution:
//   - Verifies v1:gcm encryption round-trips (host/user AAD, explicit --aad,
//     TTY prompt, nil AAD), flag validation, strict CLI override precedence
//     between --master-key-file and --master-key-env, exit codes (2, 5, 7, 8),
//     and structured check failure reports.
//   - Isolation: generates ephemeral keys per test via libsecsecrets.GenerateKey,
//     uses t.Setenv, in-memory Options seams, and private temp dirs.
//   - Key edge cases: stdin collision with --master-key-file -, empty secrets,
//     wrong key/AAD mismatch, and verifying zero plaintext/key/ciphertext leaks.
//   - Platform notes: relies on testutil.MakePrivateTempDir for strict config perms.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/probe"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
)

// --- encrypt-secret Subcommand ---

func TestEncryptSecretSubcommand(t *testing.T) {
	hexKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	t.Setenv(secrets.DefaultKeyEnv, hexKey)

	t.Run("StdinWithHostUserAADRoundTripsWithConfig", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := RunWithOptions(t.Context(), []string{"encrypt-secret", "--host", "Host01.Corp.Local", "--username", "CORP\\Admin"}, Options{
			Stdin:  strings.NewReader("MyPass!2026\r\n"),
			Stdout: &out,
			Stderr: &errBuf,
		})
		if err != nil {
			t.Fatalf("encrypt-secret failed: %v", err)
		}
		ct := strings.TrimSpace(out.String())
		if !secrets.IsEncrypted(ct) {
			t.Fatalf("expected v1:gcm: output, got %q", ct)
		}

		cfg := config.Defaults()
		cfg.Host = "host01.corp.local"
		cfg.Username = "corp\\admin"
		cfg.EncryptedPassword = ct
		resolved, err := cfg.ResolveSecrets(context.Background())
		if err != nil || resolved.Password != "MyPass!2026" {
			t.Fatalf("ResolveSecrets mismatch: pw=%q err=%v", resolved.Password, err)
		}
	})

	t.Run("ExplicitAADOverride", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if err := RunWithOptions(t.Context(), []string{"encrypt-secret", "--aad", "custom:ctx"}, Options{
			Stdin:  strings.NewReader("ProxyPass!\n"),
			Stdout: &out,
			Stderr: &errBuf,
		}); err != nil {
			t.Fatalf("encrypt-secret --aad failed: %v", err)
		}
		plain, err := secrets.Decrypt(context.Background(), strings.TrimSpace(out.String()), secrets.Options{AAD: []byte("custom:ctx")})
		if err != nil || string(plain) != "ProxyPass!" {
			t.Fatalf("decrypt --aad mismatch: got %q err=%v", plain, err)
		}
	})

	t.Run("TTYPromptAndNilAAD", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := RunWithOptions(t.Context(), []string{"encrypt-secret"}, Options{
			StdinIsTTY: true,
			Stdout:     &out,
			Stderr:     &errBuf,
			PromptPassword: func(prompt string) (string, error) {
				return "TTYSecret!", nil
			},
		})
		if err != nil {
			t.Fatalf("encrypt-secret TTY failed: %v", err)
		}
		plain, err := secrets.Decrypt(context.Background(), strings.TrimSpace(out.String()), secrets.Options{})
		if err != nil || string(plain) != "TTYSecret!" {
			t.Fatalf("decrypt TTY mismatch: got %q err=%v", plain, err)
		}
	})

	t.Run("HelpExitsZero", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if err := RunWithOptions(t.Context(), []string{"encrypt-secret", "--help"}, Options{Stdout: &out, Stderr: &errBuf}); err != nil {
			t.Fatalf("encrypt-secret --help failed: %v", err)
		}
		if !strings.Contains(out.String(), "master-key-file") {
			t.Fatalf("expected usage output, got %q", out.String())
		}
	})

	t.Run("ValidationAndErrorCodes", func(t *testing.T) {
		cases := []struct {
			name     string
			args     []string
			envKey   string
			wantCode int
		}{
			{"PositionalArg", []string{"encrypt-secret", "extra"}, hexKey, config.ExitUsage},
			{"HostWithoutUsername", []string{"encrypt-secret", "--host", "h1"}, hexKey, config.ExitUsage},
			{"UsernameWithoutHost", []string{"encrypt-secret", "--username", "u1"}, hexKey, config.ExitUsage},
			{"EmptyHostAndUsername", []string{"encrypt-secret", "--host", " ", "--username", "u1"}, hexKey, config.ExitUsage},
			{"AADWithHost", []string{"encrypt-secret", "--aad", "x", "--host", "h1", "--username", "u1"}, hexKey, config.ExitUsage},
			{"StdinKeyCollision", []string{"encrypt-secret", "--master-key-file", "-"}, hexKey, config.ExitUsage},
			{"MissingMasterKey", []string{"encrypt-secret"}, "", config.ExitAuth},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv(secrets.DefaultKeyEnv, tc.envKey)
				var out, errBuf bytes.Buffer
				err := RunWithOptions(t.Context(), tc.args, Options{
					Stdin:  strings.NewReader("secret\n"),
					Stdout: &out,
					Stderr: &errBuf,
				})
				var ee *config.ExitError
				if !errors.As(err, &ee) || ee.Code != tc.wantCode {
					t.Fatalf("%s: expected exit %d, got err=%v", tc.name, tc.wantCode, err)
				}
			})
		}

		t.Run("EmptySecretRejected", func(t *testing.T) {
			t.Setenv(secrets.DefaultKeyEnv, hexKey)
			var out, errBuf bytes.Buffer
			err := RunWithOptions(t.Context(), []string{"encrypt-secret"}, Options{
				Stdin:  strings.NewReader("\n"),
				Stdout: &out,
				Stderr: &errBuf,
			})
			var ee *config.ExitError
			if !errors.As(err, &ee) || ee.Code != config.ExitUsage {
				t.Fatalf("expected ExitUsage (2) for empty stdin secret, got %v", err)
			}
		})
	})
}

// --- Master-Key Precedence & Leak Prevention ---

func TestValidateAndResolveMasterKeyPrecedenceAndExitCodes(t *testing.T) {
	dir := testutil.MakePrivateTempDir(t)
	cfgPath := filepath.Join(dir, "winrm.json")
	if err := os.WriteFile(cfgPath, []byte(`{"host":"srv01","username":"admin","encrypted_password":"v1:gcm:AAAA","master_key_env":"CFG_KEY"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var out, errBuf bytes.Buffer
	_, cfg, _, err := parseWithPrecedence("check", []string{"--config", cfgPath, "--master-key-file", "/etc/cli.key"}, Options{
		Stdout: &out,
		Stderr: &errBuf,
	}, false, nil)
	if err != nil {
		t.Fatalf("parseWithPrecedence: %v", err)
	}
	if cfg.MasterKeyFile != "/etc/cli.key" || cfg.MasterKeyEnv != "" || cfg.MasterKeyEnvSet {
		t.Fatalf("expected --master-key-file to clear config master_key_env, got file=%q env=%q set=%v", cfg.MasterKeyFile, cfg.MasterKeyEnv, cfg.MasterKeyEnvSet)
	}

	// Explicit --master-key-env without --master-key-file clears config master_key_file (strict override).
	cfgFilePath := filepath.Join(dir, "winrm-file.json")
	if err := os.WriteFile(cfgFilePath, []byte(`{"host":"srv01","username":"admin","encrypted_password":"v1:gcm:AAAA","master_key_file":"/etc/cfg.key"}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	_, cfgEnv, _, err := parseWithPrecedence("check", []string{"--config", cfgFilePath, "--master-key-env", "CLI_KEY"}, Options{
		Stdout: &out,
		Stderr: &errBuf,
	}, false, nil)
	if err != nil {
		t.Fatalf("parseWithPrecedence env override: %v", err)
	}
	if cfgEnv.MasterKeyEnv != "CLI_KEY" || !cfgEnv.MasterKeyEnvSet || cfgEnv.MasterKeyFile != "" || cfgEnv.MasterKeyFileSet {
		t.Fatalf("expected --master-key-env to clear config master_key_file, got file=%q env=%q", cfgEnv.MasterKeyFile, cfgEnv.MasterKeyEnv)
	}

	// --json / --debug with decryption failure (wrong key / bad AAD) must never leak secret material.
	goodKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	badKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	secretVal := "TopSecretDoNotLeak!"
	t.Setenv("TEST_GOOD_KEY", goodKey)
	ct, err := secrets.Encrypt(context.Background(), []byte(secretVal), secrets.Options{
		KeyEnv: "TEST_GOOD_KEY",
		AAD:    secrets.HostUserAAD("srv01", "admin"),
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	t.Setenv(secrets.DefaultKeyEnv, badKey)
	out.Reset()
	errBuf.Reset()
	cLeak := config.Defaults()
	cLeak.Host = "srv01"
	cLeak.Username = "admin"
	cLeak.JSON = true
	cLeak.Debug = true
	cLeak.RequireCommand = false
	cLeak.EncryptedPassword = string(ct)
	_, err = validateAndResolve(t.Context(), cLeak, &errBuf, false)
	var eeLeak *config.ExitError
	if !errors.As(err, &eeLeak) || eeLeak.Code != config.ExitIntegrity {
		t.Fatalf("expected ExitIntegrity (7), got %v", err)
	}
	combined := out.String() + errBuf.String() + err.Error()
	for _, needle := range []string{secretVal, string(ct), badKey, goodKey} {
		if strings.Contains(combined, needle) {
			t.Fatalf("output leaked sensitive value %q: %s", needle, combined)
		}
	}

	// Missing key returns ExitAuth (5).
	t.Setenv(secrets.DefaultKeyEnv, "")
	cMissing := config.Defaults()
	cMissing.Host = "srv01"
	cMissing.RequireCommand = false
	cMissing.EncryptedPassword = "v1:gcm:AAAA"
	_, err = validateAndResolve(t.Context(), cMissing, &errBuf, false)
	var ee *config.ExitError
	if !errors.As(err, &ee) || ee.Code != config.ExitAuth {
		t.Fatalf("expected ExitAuth (5), got %v", err)
	}

	// Exec with non-TTY stdin and --master-key-file - fails with ExitUsage (2).
	err = RunWithOptions(t.Context(), []string{"exec", "--host", "srv01", "--master-key-file", "-", "whoami"}, Options{
		Stdin:      strings.NewReader("stdin-data"),
		StdinIsTTY: false,
		Stdout:     &out,
		Stderr:     &errBuf,
	})
	if !errors.As(err, &ee) || ee.Code != config.ExitUsage {
		t.Fatalf("expected ExitUsage (2) for exec stdin collision, got %v", err)
	}
}

// --- check Secret Failure Reporting ---

func TestCheckSecretFailureReportJSONAndText(t *testing.T) {
	goodKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	badKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	secretVal := "CheckProbeSecret!99"
	t.Setenv(secrets.DefaultKeyEnv, goodKey)
	ct, err := secrets.Encrypt(context.Background(), []byte(secretVal), secrets.Options{})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	dir := testutil.MakePrivateTempDir(t)
	cfgPath := filepath.Join(dir, "check.json")
	cfgJSON := `{"host":"srv01.invalid","https":true,"username":"admin","password_env":"CHK_ENC_PW"}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	envLookup := func(k string) (string, bool) {
		if k == "CHK_ENC_PW" {
			return string(ct), true
		}
		return "", false
	}

	t.Run("JSONWrongKeyNoLeakAndSkipsNetwork", func(t *testing.T) {
		t.Setenv(secrets.DefaultKeyEnv, badKey)
		var out, errBuf bytes.Buffer
		err := RunWithOptions(t.Context(), []string{"check", "--config", cfgPath, "--json"}, Options{
			Stdout:    &out,
			Stderr:    &errBuf,
			EnvLookup: envLookup,
		})
		var ee *config.ExitError
		if !errors.As(err, &ee) || ee.Code != config.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity (7), got %v", err)
		}
		var rep probe.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
		}
		if rep.OK || rep.ErrorCode != "integrity" || len(rep.Stages) != 5 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if rep.Stages[0].Name != "secrets" || rep.Stages[0].Status != "fail" || rep.Stages[0].Hint == "" {
			t.Fatalf("unexpected secrets stage: %+v", rep.Stages[0])
		}
		for _, st := range rep.Stages[1:] {
			if st.Status != "skip" {
				t.Fatalf("expected stage %q skipped, got %q", st.Name, st.Status)
			}
		}
		combined := out.String() + errBuf.String()
		for _, needle := range []string{secretVal, string(ct), badKey, goodKey} {
			if strings.Contains(combined, needle) {
				t.Fatalf("output leaked %q: %s", needle, combined)
			}
		}
	})

	t.Run("TextMissingKeyPrintsHintAndExits5", func(t *testing.T) {
		t.Setenv(secrets.DefaultKeyEnv, "")
		var out, errBuf bytes.Buffer
		err := RunWithOptions(t.Context(), []string{"check", "--config", cfgPath}, Options{
			Stdout:    &out,
			Stderr:    &errBuf,
			EnvLookup: envLookup,
		})
		var ee *config.ExitError
		if !errors.As(err, &ee) || ee.Code != config.ExitAuth {
			t.Fatalf("expected ExitAuth (5), got %v", err)
		}
		if !strings.Contains(out.String(), "[FAIL] secrets") || !strings.Contains(out.String(), "SECRETPROTECTOR_MASTER_KEY") {
			t.Fatalf("expected structured secrets failure & hint, got:\n%s", out.String())
		}
	})

	t.Run("TextMissingKeyFileExits8", func(t *testing.T) {
		missingKey := filepath.Join(dir, "missing.key")
		var out, errBuf bytes.Buffer
		err := RunWithOptions(t.Context(), []string{"check", "--config", cfgPath, "--master-key-file", missingKey}, Options{
			Stdout:    &out,
			Stderr:    &errBuf,
			EnvLookup: envLookup,
		})
		var ee *config.ExitError
		if !errors.As(err, &ee) || ee.Code != config.ExitLocalIO {
			t.Fatalf("expected ExitLocalIO (8), got %v", err)
		}
		if !strings.Contains(out.String(), "path exists") {
			t.Fatalf("expected missing-file hint, got:\n%s", out.String())
		}
	})

	t.Run("JSONAADMismatchOnHostOverrideExits7", func(t *testing.T) {
		t.Setenv(secrets.DefaultKeyEnv, goodKey)
		aadCT, err := secrets.Encrypt(context.Background(), []byte(secretVal), secrets.Options{
			AAD: secrets.HostUserAAD("srv01.invalid", "admin"),
		})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		aadCfgPath := filepath.Join(dir, "aad-check.json")
		aadCfgJSON := `{"host":"srv01.invalid","https":true,"username":"admin","encrypted_password":"` + string(aadCT) + `"}`
		if err := os.WriteFile(aadCfgPath, []byte(aadCfgJSON), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		var out, errBuf bytes.Buffer
		err = RunWithOptions(t.Context(), []string{"check", "--config", aadCfgPath, "--host", "srv02.invalid", "--json"}, Options{
			Stdout: &out,
			Stderr: &errBuf,
		})
		var ee *config.ExitError
		if !errors.As(err, &ee) || ee.Code != config.ExitIntegrity {
			t.Fatalf("expected ExitIntegrity (7), got %v", err)
		}
		var rep probe.Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
		}
		if rep.ErrorCode != "integrity" || !strings.Contains(rep.Stages[0].Hint, "AAD") {
			t.Fatalf("expected integrity error_code and AAD hint, got %+v", rep)
		}
		if strings.Contains(out.String()+errBuf.String(), string(aadCT)) || strings.Contains(out.String()+errBuf.String(), secretVal) {
			t.Fatalf("output leaked sensitive data:\n%s", out.String()+errBuf.String())
		}
	})
}
