// Implementation of the encrypt-secret subcommand, which reads a plaintext
// secret from stdin or an interactive hidden prompt, binds optional AAD
// (canonical host/username or explicit override), and writes v1:gcm ciphertext
// to stdout without ever accepting plaintext secrets as CLI arguments.
package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
)

// --- Constants & Subcommand Entry Point ---

// maxEncryptSecretBytes caps piped secret payloads to avoid unbounded allocations.
const maxEncryptSecretBytes = 10 * 1024 * 1024 // 10 MiB cap for piped secrets

// runEncryptSecret encrypts a secret read from stdin (or an interactive hidden prompt)
// into v1:gcm:<base64> format using internal/secrets. Plaintext secrets are never
// accepted on command-line arguments.
// Master-key env lookups use the process environment directly via libsecsecrets.ResolveKey.
func runEncryptSecret(ctx context.Context, args []string, opts Options) error {
	fs := flag.NewFlagSet("encrypt-secret", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		keyFile  string
		keyEnv   string
		host     string
		username string
		aadStr   string
	)
	fs.StringVar(&keyFile, "master-key-file", "", "Path to secretprotector master key file (or '-' when secret is prompted on TTY)")
	fs.StringVar(&keyEnv, "master-key-env", "", "Environment variable containing secretprotector master key (default: SECRETPROTECTOR_MASTER_KEY)")
	fs.StringVar(&host, "host", "", "Target hostname for canonical AAD binding (requires --username)")
	fs.StringVar(&username, "username", "", "Target username for canonical AAD binding (requires --host)")
	fs.StringVar(&aadStr, "aad", "", "Explicit non-secret AAD string override (mutually exclusive with --host/--username)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(opts.Stdout)
			fs.Usage()
			return nil
		}
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	if fs.NArg() > 0 {
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  fmt.Errorf("encrypt-secret does not accept positional arguments: %v", fs.Args()),
		}
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if err := validateEncryptSecretFlags(host, username, visited); err != nil {
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	// Reject reading both the master key and the secret payload from stdin in
	// non-interactive mode.
	if !opts.StdinIsTTY && strings.TrimSpace(keyFile) == "-" {
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  errors.New("cannot read both secret payload and --master-key-file from stdin simultaneously"),
		}
	}

	// Derive optional AES-GCM associated data (AAD) to bind ciphertext either
	// to a canonical host+username pair or to a caller-supplied context string.
	var aad []byte
	switch {
	case visited["host"] || visited["username"]:
		aad = secrets.HostUserAAD(host, username)
	case visited["aad"] && aadStr != "":
		aad = []byte(aadStr)
	}

	plain, err := readSecretToEncrypt(opts)
	if err != nil {
		return &config.ExitError{Code: config.ExitLocalIO, Err: err}
	}
	// Scrub plaintext bytes from memory once encryption completes or fails.
	defer secrets.ZeroBuffer(plain)
	if len(plain) == 0 {
		return &config.ExitError{Code: config.ExitUsage, Err: errors.New("secret value cannot be empty")}
	}

	secOpts := secrets.Options{
		KeyEnv:    keyEnv,
		KeyEnvSet: visited["master-key-env"],
		KeyFile:   keyFile,
		AAD:       aad,
	}
	ct, err := secrets.Encrypt(ctx, plain, secOpts)
	if err != nil {
		code, _ := transport.ClassifyError(err)
		return &config.ExitError{Code: code, Err: err}
	}
	if _, err := fmt.Fprintf(opts.Stdout, "%s\n", ct); err != nil {
		return &config.ExitError{Code: config.ExitLocalIO, Err: err}
	}
	return nil
}

// --- Validation & Secret Input ---

// validateEncryptSecretFlags enforces mutual exclusion between --aad and
// --host/--username and requires --host and --username to be supplied together
// as non-empty values.
func validateEncryptSecretFlags(host, username string, visited map[string]bool) error {
	hostSet := visited["host"]
	userSet := visited["username"]
	aadSet := visited["aad"]
	if aadSet && (hostSet || userSet) {
		return errors.New("--aad cannot be combined with --host or --username")
	}
	if hostSet != userSet {
		return errors.New("--host and --username must be provided together")
	}
	if hostSet && (strings.TrimSpace(host) == "" || strings.TrimSpace(username) == "") {
		return errors.New("--host and --username must not be empty")
	}
	return nil
}

// readSecretToEncrypt obtains plaintext either via the hidden-echo TTY prompt
// or by reading up to maxEncryptSecretBytes from stdin (stripping a single
// trailing CRLF or LF while preserving interior whitespace).
func readSecretToEncrypt(opts Options) ([]byte, error) {
	if opts.StdinIsTTY {
		if opts.PromptPassword == nil {
			return nil, errors.New("interactive secret prompt is unavailable")
		}
		val, err := opts.PromptPassword("Secret: ")
		if err != nil {
			return nil, fmt.Errorf("read secret: %w", err)
		}
		return []byte(val), nil
	}
	if opts.Stdin == nil {
		return nil, errors.New("stdin is required when not running on a TTY")
	}
	data, err := io.ReadAll(io.LimitReader(opts.Stdin, maxEncryptSecretBytes+1))
	if err != nil {
		secrets.ZeroBuffer(data)
		return nil, fmt.Errorf("read secret from stdin: %w", err)
	}
	if int64(len(data)) > maxEncryptSecretBytes {
		secrets.ZeroBuffer(data)
		return nil, fmt.Errorf("secret payload exceeds maximum limit of %d bytes", maxEncryptSecretBytes)
	}
	// Strip at most one trailing CRLF or LF line ending while preserving interior whitespace.
	if bytes.HasSuffix(data, []byte("\r\n")) {
		return data[:len(data)-2], nil
	}
	return bytes.TrimSuffix(data, []byte("\n")), nil
}
