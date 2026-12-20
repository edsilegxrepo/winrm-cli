// Package secrets adapts github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets
// for winrm-cli, providing strict v1:gcm: prefix enforcement, canonical host/user
// AAD binding, deterministic master-key precedence, and typed sentinel errors.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
)

// DefaultKeyEnv is the default environment variable consulted for the master key.
const DefaultKeyEnv = libsecsecrets.DefaultKeyEnv

// EncryptedPrefix is the mandatory version/algorithm header for encrypted values.
const EncryptedPrefix = libsecsecrets.EncryptedPrefix

var (
	// ErrKeyAuth indicates no master key source was found or the key format is invalid.
	ErrKeyAuth = errors.New("master key resolution failed")
	// ErrKeyIO indicates a key-file permission, location, or I/O error.
	ErrKeyIO = errors.New("master key file security or I/O error")
	// ErrIntegrity indicates missing v1:gcm: prefix, malformed/unsupported ciphertext, wrong key, or bad AAD.
	ErrIntegrity = errors.New("secret integrity or format verification failed")
)

// Options controls master-key resolution and optional AAD binding.
// Never pass raw master keys via Options; use KeyFile or KeyEnv only.
type Options struct {
	KeyEnv    string
	KeyEnvSet bool
	KeyFile   string
	AAD       []byte
}

// IsEncrypted reports whether value carries the supported v1:gcm: ciphertext prefix.
func IsEncrypted(value string) bool {
	return libsecsecrets.IsEncrypted(value)
}

// ZeroBuffer overwrites sensitive byte slices in memory.
func ZeroBuffer(b []byte) {
	libsecsecrets.ZeroBuffer(b)
}

// HostUserAAD returns the canonical lowercase AAD binding for a WinRM host and username.
// Both values are trimmed and lowercased because DNS hostnames and Windows/AD usernames
// are case-insensitive.
func HostUserAAD(host, username string) []byte {
	h := strings.ToLower(strings.TrimSpace(host))
	u := strings.ToLower(strings.TrimSpace(username))
	return []byte("winrm-cli:" + h + ":" + u)
}

// Encrypt resolves the master key per opts and encrypts plaintext as v1:gcm:<base64>.
func Encrypt(ctx context.Context, plaintext []byte, opts Options) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	masterKey, err := resolveMasterKey(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer libsecsecrets.ZeroBuffer(masterKey)

	ct, err := libsecsecrets.EncryptBytesWithAAD(ctx, plaintext, masterKey, opts.AAD)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, fmt.Errorf("encrypt secret: %w", err)
	}
	return ct, nil
}

// Decrypt enforces the v1:gcm: prefix, resolves the master key per opts, and decrypts
// ciphertext using opts.AAD. Returned plaintext bytes should be scrubbed with ZeroBuffer
// when no longer needed.
func Decrypt(ctx context.Context, ciphertext string, opts Options) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !libsecsecrets.IsEncrypted(ciphertext) {
		return nil, fmt.Errorf("%w: encrypted value must start with %s", ErrIntegrity, EncryptedPrefix)
	}
	masterKey, err := resolveMasterKey(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer libsecsecrets.ZeroBuffer(masterKey)

	plain, err := libsecsecrets.DecryptBytesWithAAD(ctx, []byte(ciphertext), masterKey, opts.AAD)
	if err != nil {
		return nil, wrapCryptoError("decrypt secret", err)
	}
	return plain, nil
}

// resolveMasterKey delegates key loading and OS security checks (Unix UID/mode;
// Windows final path, Public/Temp block, Owner SID, and strict NTFS DACL) directly
// to libsecsecrets.ResolveKey without ever passing a raw CLI key argument.
func resolveMasterKey(ctx context.Context, opts Options) ([]byte, error) {
	keyFile := strings.TrimSpace(opts.KeyFile)
	keyEnv := resolveKeyEnv(opts, keyFile)
	masterKey, err := libsecsecrets.ResolveKey(ctx, "", keyEnv, keyFile)
	if err != nil {
		return nil, wrapKeyError(err)
	}
	return masterKey, nil
}

// resolveKeyEnv ensures an explicit KeyFile overrides the ambient default
// SECRETPROTECTOR_MASTER_KEY unless KeyEnv was also set explicitly.
func resolveKeyEnv(opts Options, keyFile string) string {
	if envName := strings.TrimSpace(opts.KeyEnv); envName != "" {
		return envName
	}
	if opts.KeyEnvSet || keyFile != "" {
		return ""
	}
	return libsecsecrets.DefaultKeyEnv
}

func wrapKeyError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, libsecsecrets.ErrNoKeySource) || errors.Is(err, libsecsecrets.ErrInvalidKey) {
		return fmt.Errorf("%w: %w", ErrKeyAuth, err)
	}
	return fmt.Errorf("%w: %w", ErrKeyIO, err)
}

func wrapCryptoError(op string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: %s: %w", ErrIntegrity, op, err)
}
