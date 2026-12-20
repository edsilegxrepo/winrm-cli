// Package cli implements subcommand dispatch, flag parsing with layered
// precedence, secret resolution/redaction, and output formatting for winrm-cli.
//
// Objectives:
//   - Keep all CLI behavior testable via explicit I/O, TTY, prompt, and env seams
//     rather than mutating global process state or calling os.Exit.
//
// Core components:
//   - cli.go: Options, Run/RunWithOptions dispatcher, ResolveVersion, usage text.
//   - flags.go: common flag registration, two-pass precedence parser, validation,
//     secret resolution, session builders, JSON writer, and error redaction/hints.
//   - exec.go: exec and check subcommands.
//   - script.go: batch script execution and dry-run preview.
//   - transfer.go: upload and download subcommands with TTY progress reporting.
//   - encrypt_secret.go: stdin/TTY secret encryption into v1:gcm format.
//   - gencert.go: self-signed client certificate generation and shell completion.
//
// Data flow:
//
//	args + Options
//	  -> RunWithOptions routes subcommand
//	  -> parseWithPrecedence (CLI > WINRM_* env > --config/WINRM_CONFIG > defaults)
//	  -> validateAndResolve (validate config + decrypt secrets)
//	  -> transport/probe/script/transfer/certgen/secrets/completion
//	  -> text or JSON output + *config.ExitError on failure.
package cli

import (
	"context"
	"fmt"
	"io"
	"runtime/debug"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
)

// --- Runtime Options & Dispatch ---

// Options carries runtime I/O seams passed by cmd/winrm-cli/main.go (or tests).
type Options struct {
	Stdin          io.Reader                           // Input stream for remote commands or piped secrets.
	StdinIsTTY     bool                                // True when Stdin is an interactive terminal.
	Stdout         io.Writer                           // Destination for command output, JSON, and completion scripts.
	Stderr         io.Writer                           // Destination for warnings, debug logs, progress, and usage errors.
	Version        string                              // Linker-injected version string; falls back to Go build info.
	PromptPassword func(prompt string) (string, error) // Optional hidden-echo prompt callback for --ask-pass and TTY secret input.
	EnvLookup      func(string) (string, bool)         // Optional env lookup override (nil uses os.LookupEnv).
}

// Run dispatches the winrm-cli subcommand without calling os.Exit so defers always execute.
func Run(ctx context.Context, args []string, stdin io.Reader, stdinIsTTY bool, stdout, stderr io.Writer, version string) error {
	return RunWithOptions(ctx, args, Options{
		Stdin:      stdin,
		StdinIsTTY: stdinIsTTY,
		Stdout:     stdout,
		Stderr:     stderr,
		Version:    version,
	})
}

// RunWithOptions dispatches the winrm-cli subcommand with explicit I/O and prompt hooks.
func RunWithOptions(ctx context.Context, args []string, opts Options) error {
	if len(args) == 0 {
		printUsage(opts.Stderr)
		return &config.ExitError{Code: config.ExitUsage}
	}

	switch args[0] {
	case "version", "--version", "-version":
		if len(args) > 1 {
			return &config.ExitError{
				Code: config.ExitUsage,
				Err:  fmt.Errorf("%s does not accept arguments", args[0]),
			}
		}
		_, _ = fmt.Fprintf(opts.Stdout, "winrm-cli %s\n", ResolveVersion(opts.Version))
		return nil

	case "help", "--help", "-help", "-h":
		printUsage(opts.Stdout)
		return nil

	case "exec":
		return runExec(ctx, args[1:], opts)

	case "check":
		return runCheck(ctx, args[1:], opts)

	case "script":
		return runScript(ctx, args[1:], opts)

	case "upload":
		return runTransfer(ctx, "upload", args[1:], opts)

	case "download":
		return runTransfer(ctx, "download", args[1:], opts)

	case "gencert":
		return runGenCert(args[1:], opts.Stdout)

	case "encrypt-secret":
		return runEncryptSecret(ctx, args[1:], opts)

	case "completion":
		return runCompletion(args[1:], opts.Stdout)

	default:
		printUsage(opts.Stderr)
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  fmt.Errorf("unknown subcommand %q", args[0]),
		}
	}
}

// --- Version & Usage Helpers ---

// ResolveVersion returns the linker-injected version, falling back to Go build info.
func ResolveVersion(injected string) string {
	// Prefer explicit release version injected at build time via -ldflags.
	if injected != "" && injected != "dev" {
		return injected
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		// Use module version when installed via `go install pkg@vX.Y.Z`.
		if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
		// Otherwise synthesize "dev-<short-sha>[-dirty]" from VCS build settings.
		var rev, dirty string
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
				if len(rev) > 7 {
					rev = rev[:7]
				}
			case "vcs.modified":
				if s.Value == "true" {
					dirty = "-dirty"
				}
			}
		}
		if rev != "" {
			return "dev-" + rev + dirty
		}
	}
	return "dev"
}

// printUsage writes top-level command syntax to w.
func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  winrm-cli exec [flags] [--] <command> [args...]
  winrm-cli check [flags]
  winrm-cli script [flags] <file>
  winrm-cli upload [flags] <local> <remote>
  winrm-cli download [flags] <remote> <local>
  winrm-cli gencert [flags]
  winrm-cli encrypt-secret [flags]
  winrm-cli completion <bash|zsh|fish>
  winrm-cli version
  winrm-cli --version

Run "winrm-cli <subcommand> --help" for subcommand flags.`)
}
