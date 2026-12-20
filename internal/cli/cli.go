package cli

import (
	"context"
	"fmt"
	"io"
	"runtime/debug"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
)

// Options carries runtime I/O seams passed by cmd/winrm-cli/main.go (or tests).
type Options struct {
	Stdin          io.Reader
	StdinIsTTY     bool
	Stdout         io.Writer
	Stderr         io.Writer
	Version        string
	PromptPassword func(prompt string) (string, error)
	EnvLookup      func(string) (string, bool)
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

// ResolveVersion returns the linker-injected version, falling back to Go build info.
func ResolveVersion(injected string) string {
	if injected != "" && injected != "dev" {
		return injected
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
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
