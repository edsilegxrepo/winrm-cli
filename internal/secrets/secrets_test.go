// Test strategy for secrets.go:
//   - Verifies canonical HostUserAAD normalization, IsEncrypted prefix checks, ZeroBuffer
//     memory scrubbing, Encrypt/Decrypt round-trips across all key sources (default env, custom
//     env, key file, explicit precedence), sentinel error classification, context cancellation
//     pass-through, and non-leakage of plaintext/ciphertext/keys in error messages.
//   - Isolation: uses t.Setenv, ephemeral keys from libsecsecrets, and platform-specific test
//     helpers (makeProtectedKeyDir, makeInsecureKeyFile, makeBroadACLKeyFile).
//   - Edge cases: nil context guard, explicit empty KeyEnv disabling default fallback,
//     tampered GCM tags, swapped/missing AAD, unprefixed/truncated ciphertexts, and canceled
//     context checked before prefix validation.
//   - Platform notes: Unix tests mode-0644 ErrInsecurePermissions; Windows tests %TEMP%
//     ErrInsecureLocation and broad NTFS ACL ErrInsecurePermissions.
package secrets

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
)

// --- AAD, Prefix, and Zeroing Helpers ---

func TestHostUserAAD(t *testing.T) {
	t.Parallel()
	got := string(HostUserAAD("  WinRM01.CORP.Local ", "  CORP\\Administrator  "))
	want := "winrm-cli:winrm01.corp.local:corp\\administrator"
	if got != want {
		t.Fatalf("HostUserAAD = %q, want %q", got, want)
	}
}

func TestIsEncryptedAndZeroBuffer(t *testing.T) {
	t.Parallel()
	if !IsEncrypted("v1:gcm:AAAA") {
		t.Error("expected v1:gcm: prefix to be recognized as encrypted")
	}
	if IsEncrypted("plain-password") || IsEncrypted("v2:gcm:AAAA") || IsEncrypted("QUFBQQ==") {
		t.Error("expected non-v1:gcm: values not to be recognized as encrypted")
	}
	buf := []byte("top-secret-bytes")
	ZeroBuffer(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("expected byte %d to be zeroed, got %d", i, b)
		}
	}
}

// --- Round-Trip Key Source Precedence ---

func TestEncryptDecryptRoundTripSources(t *testing.T) {
	hexKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rawKey, err := libsecsecrets.GenerateRawKey()
	if err != nil {
		t.Fatalf("GenerateRawKey: %v", err)
	}
	plain := []byte("SuperSecret!2026")
	aad := HostUserAAD("HOST01", "Administrator")

	t.Run("DefaultEnvHexKeyWithAAD", func(t *testing.T) {
		t.Setenv(DefaultKeyEnv, hexKey)
		// nil context tolerated and defaults to Background.
		//lint:ignore SA1012 intentionally testing nil ctx guard
		ct, err := Encrypt(nil, plain, Options{AAD: aad}) //nolint:staticcheck // intentionally testing nil ctx guard
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		if !IsEncrypted(string(ct)) {
			t.Fatalf("expected v1:gcm: prefix, got %q", ct)
		}
		got, err := Decrypt(context.Background(), string(ct), Options{AAD: aad})
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		defer ZeroBuffer(got)
		if !bytes.Equal(got, plain) {
			t.Fatalf("round-trip mismatch: got %q, want %q", got, plain)
		}
	})

	t.Run("CustomEnvRawKeyNilAAD", func(t *testing.T) {
		t.Setenv(DefaultKeyEnv, "")
		t.Setenv("WINRM_TEST_MASTER_KEY", rawKey)
		ct, err := Encrypt(context.Background(), plain, Options{KeyEnv: "WINRM_TEST_MASTER_KEY"})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		got, err := Decrypt(context.Background(), string(ct), Options{KeyEnv: "WINRM_TEST_MASTER_KEY"})
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		defer ZeroBuffer(got)
		if !bytes.Equal(got, plain) {
			t.Fatalf("round-trip mismatch: got %q, want %q", got, plain)
		}
	})

	t.Run("KeyFileOverridesAmbientDefaultEnv", func(t *testing.T) {
		otherKey, err := libsecsecrets.GenerateKey()
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		t.Setenv(DefaultKeyEnv, otherKey)

		dir := makeProtectedKeyDir(t)
		keyPath := filepath.Join(dir, "master.key")
		if err := os.WriteFile(keyPath, []byte(hexKey), 0o600); err != nil {
			t.Fatalf("WriteFile key: %v", err)
		}

		ct, err := Encrypt(context.Background(), plain, Options{KeyFile: keyPath, AAD: aad})
		if err != nil {
			t.Fatalf("Encrypt with KeyFile: %v", err)
		}
		// Ambient default env alone has a different key -> must fail with ErrIntegrity.
		if _, err := Decrypt(context.Background(), string(ct), Options{AAD: aad}); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("expected ErrIntegrity with ambient env key, got %v", err)
		}
		got, err := Decrypt(context.Background(), string(ct), Options{KeyFile: keyPath, AAD: aad})
		if err != nil {
			t.Fatalf("Decrypt with KeyFile: %v", err)
		}
		defer ZeroBuffer(got)
		if !bytes.Equal(got, plain) {
			t.Fatalf("KeyFile round-trip mismatch: got %q, want %q", got, plain)
		}
	})

	t.Run("ExplicitKeyEnvBeatsKeyFileWhenSet", func(t *testing.T) {
		dir := makeProtectedKeyDir(t)
		keyPath := filepath.Join(dir, "master.key")
		if err := os.WriteFile(keyPath, []byte(rawKey), 0o600); err != nil {
			t.Fatalf("WriteFile key: %v", err)
		}
		t.Setenv("WINRM_EXPLICIT_KEY", hexKey)
		ct, err := Encrypt(context.Background(), plain, Options{KeyEnv: "WINRM_EXPLICIT_KEY", KeyEnvSet: true, KeyFile: keyPath})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		if _, err := Decrypt(context.Background(), string(ct), Options{KeyEnv: "WINRM_EXPLICIT_KEY", KeyEnvSet: true}); err != nil {
			t.Fatalf("expected explicit KeyEnv to have encrypted ciphertext: %v", err)
		}
		// Unset explicit KeyEnv falls back to KeyFile.
		t.Setenv("WINRM_EXPLICIT_KEY", "")
		ctFallback, err := Encrypt(context.Background(), plain, Options{KeyEnv: "WINRM_EXPLICIT_KEY", KeyEnvSet: true, KeyFile: keyPath})
		if err != nil {
			t.Fatalf("Encrypt fallback: %v", err)
		}
		if _, err := Decrypt(context.Background(), string(ctFallback), Options{KeyFile: keyPath}); err != nil {
			t.Fatalf("expected KeyFile fallback to decrypt: %v", err)
		}
	})
}

// --- Error Classification and Non-Leakage ---

func TestErrorClassificationAndNoLeak(t *testing.T) {
	hexKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wrongKey, err := libsecsecrets.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	plain := []byte("DoNotLeakThisPassword!")
	aad := HostUserAAD("server01", "admin")

	t.Setenv(DefaultKeyEnv, hexKey)
	ctBytes, err := Encrypt(context.Background(), plain, Options{AAD: aad})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	validCT := string(ctBytes)

	tampered := []byte(validCT)
	flipIdx := len(EncryptedPrefix) + 20
	if tampered[flipIdx] == 'A' {
		tampered[flipIdx] = 'B'
	} else {
		tampered[flipIdx] = 'A'
	}

	insecurePath := makeInsecureKeyFile(t, []byte(hexKey))
	missingPath := filepath.Join(t.TempDir(), "does-not-exist.key")

	t.Run("MissingKeySource", func(t *testing.T) {
		t.Setenv(DefaultKeyEnv, "")
		_, err := Decrypt(context.Background(), validCT, Options{AAD: aad})
		if !errors.Is(err, ErrKeyAuth) || !errors.Is(err, libsecsecrets.ErrNoKeySource) {
			t.Fatalf("expected ErrKeyAuth wrapping ErrNoKeySource, got %v", err)
		}
		assertNoLeak(t, err, plain, validCT, hexKey)
	})

	t.Run("ExplicitEmptyKeyEnvDoesNotFallbackToDefault", func(t *testing.T) {
		t.Setenv(DefaultKeyEnv, hexKey)
		_, err := Decrypt(context.Background(), validCT, Options{KeyEnv: "", KeyEnvSet: true, AAD: aad})
		if !errors.Is(err, ErrKeyAuth) {
			t.Fatalf("expected ErrKeyAuth for explicit empty KeyEnv, got %v", err)
		}
	})

	t.Run("InvalidKeyFormat", func(t *testing.T) {
		t.Setenv(DefaultKeyEnv, "not-a-valid-key")
		_, err := Encrypt(context.Background(), plain, Options{AAD: aad})
		if !errors.Is(err, ErrKeyAuth) || !errors.Is(err, libsecsecrets.ErrInvalidKey) {
			t.Fatalf("expected ErrKeyAuth wrapping ErrInvalidKey, got %v", err)
		}
		assertNoLeak(t, err, plain, validCT, "not-a-valid-key")
	})

	t.Run("InsecureKeyFile", func(t *testing.T) {
		_, err := Decrypt(context.Background(), validCT, Options{KeyFile: insecurePath, AAD: aad})
		if !errors.Is(err, ErrKeyIO) {
			t.Fatalf("expected ErrKeyIO for insecure key file, got %v", err)
		}
		if runtime.GOOS == "windows" {
			if !errors.Is(err, libsecsecrets.ErrInsecureLocation) {
				t.Fatalf("expected ErrInsecureLocation on Windows, got %v", err)
			}
		} else {
			if !errors.Is(err, libsecsecrets.ErrInsecurePermissions) {
				t.Fatalf("expected ErrInsecurePermissions on Unix, got %v", err)
			}
		}
	})

	t.Run("MissingKeyFile", func(t *testing.T) {
		_, err := Encrypt(context.Background(), plain, Options{KeyFile: missingPath})
		if !errors.Is(err, ErrKeyIO) {
			t.Fatalf("expected ErrKeyIO for missing key file, got %v", err)
		}
	})

	t.Run("IntegrityErrors", func(t *testing.T) {
		t.Setenv(DefaultKeyEnv, hexKey)
		cases := []struct {
			name string
			ct   string
			aad  []byte
			key  string
		}{
			{name: "UnprefixedBase64", ct: "QUFBQUFBQUFBQUFBQUFBQQ==", aad: nil, key: hexKey},
			{name: "PlaintextValue", ct: "not-encrypted", aad: nil, key: hexKey},
			{name: "UnsupportedVersion", ct: "v2:gcm:AAAA", aad: nil, key: hexKey},
			{name: "TruncatedCiphertext", ct: "v1:gcm:AAAA", aad: nil, key: hexKey},
			{name: "WrongKey", ct: validCT, aad: aad, key: wrongKey},
			{name: "TamperedTag", ct: string(tampered), aad: aad, key: hexKey},
			{name: "SwappedAAD", ct: validCT, aad: HostUserAAD("server02", "admin"), key: hexKey},
			{name: "MissingAAD", ct: validCT, aad: nil, key: hexKey},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv(DefaultKeyEnv, tc.key)
				_, err := Decrypt(context.Background(), tc.ct, Options{AAD: tc.aad})
				if !errors.Is(err, ErrIntegrity) {
					t.Fatalf("expected ErrIntegrity for %s, got %v", tc.name, err)
				}
				assertNoLeak(t, err, plain, tc.ct, tc.key)
			})
		}
	})

	t.Run("CanceledContextPassesThrough", func(t *testing.T) {
		t.Setenv(DefaultKeyEnv, hexKey)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := Encrypt(ctx, plain, Options{AAD: aad}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Encrypt expected context.Canceled, got %v", err)
		}
		if _, err := Decrypt(ctx, validCT, Options{AAD: aad}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Decrypt expected context.Canceled, got %v", err)
		}
		// Must check ctx.Err() before prefix validation.
		if _, err := Decrypt(ctx, "not-encrypted", Options{AAD: aad}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Decrypt with malformed ciphertext expected context.Canceled, got %v", err)
		}
		if _, err := Decrypt(ctx, validCT, Options{KeyFile: missingPath}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Decrypt with missing key file expected context.Canceled, got %v", err)
		}

		dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer dlCancel()
		if _, err := Encrypt(dlCtx, plain, Options{AAD: aad}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Encrypt expected context.DeadlineExceeded, got %v", err)
		}
		if _, err := Decrypt(dlCtx, validCT, Options{AAD: aad}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Decrypt expected context.DeadlineExceeded, got %v", err)
		}
	})

	if runtime.GOOS == "windows" {
		t.Run("WindowsBroadNTFSACLReturnsErrKeyIO", func(t *testing.T) {
			broadPath := makeBroadACLKeyFile(t, []byte(hexKey))
			_, err := Decrypt(context.Background(), validCT, Options{KeyFile: broadPath, AAD: aad})
			if !errors.Is(err, ErrKeyIO) || !errors.Is(err, libsecsecrets.ErrInsecurePermissions) {
				t.Fatalf("expected ErrKeyIO wrapping ErrInsecurePermissions, got %v", err)
			}
		})
	}
}

// --- Test Assertions ---

// assertNoLeak fails the test if err exposes plaintext, ciphertext, ciphertext body, or master key.
func assertNoLeak(t *testing.T, err error, plain []byte, ciphertext, key string) {
	t.Helper()
	msg := err.Error()
	if len(plain) > 0 && strings.Contains(msg, string(plain)) {
		t.Fatalf("error leaked plaintext: %s", msg)
	}
	if len(ciphertext) > 8 && strings.Contains(msg, ciphertext) {
		t.Fatalf("error leaked ciphertext: %s", msg)
	}
	if body, ok := strings.CutPrefix(ciphertext, EncryptedPrefix); ok && len(body) > 8 && strings.Contains(msg, body) {
		t.Fatalf("error leaked ciphertext body: %s", msg)
	}
	if len(key) > 8 && strings.Contains(msg, key) {
		t.Fatalf("error leaked master key: %s", msg)
	}
}
