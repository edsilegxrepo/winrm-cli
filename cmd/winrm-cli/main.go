// winrm-cli is the executable entry point for the WinRM command-line utility.
//
// Objectives:
//   - Provide a thin process wrapper around internal/cli so business logic stays
//     testable without invoking os.Exit directly.
//
// Core components:
//   - version: build-time linker-injected version string (defaults to "dev").
//   - main / run: signal handling, TTY detection, interactive password prompt
//     wiring, and exit-code translation.
//
// Data flow:
//
//	OS signals + stdin/stdout/stderr + os.Args[1:]
//	  -> run() builds cli.Options with PromptPassword
//	  -> cli.RunWithOptions(...)
//	  -> *config.ExitError mapped to process exit code (or 1 on generic error).
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/edsilegxrepo/winrm-cli/internal/cli"
	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"golang.org/x/term"
)

// --- Build Metadata & Entry Point ---

// version is overridden at link time via -ldflags "-X main.version=...".
var version = "dev"

// main delegates execution to run so deferred cleanup always executes before os.Exit.
func main() {
	os.Exit(run())
}

// --- Process Runner & Signal Handling ---

// run configures OS signal cancellation, terminal password prompting, and standard
// I/O streams, invokes cli.RunWithOptions, and translates returned errors into
// process exit codes.
func run() int {
	// Cancel active WinRM requests cleanly on SIGINT or SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Capture TTY state once so interactive prompts and stdin consumption agree.
	fd := int(os.Stdin.Fd())
	stdinIsTTY := term.IsTerminal(fd)

	// promptPassword reads a secret without terminal echo and scrubs the byte slice
	// before returning to minimize plaintext lifetime in memory.
	promptPassword := func(prompt string) (string, error) {
		if !stdinIsTTY {
			return "", errors.New("--ask-pass requires an interactive terminal (use --password-env for non-interactive runs)")
		}
		fmt.Fprint(os.Stderr, prompt)
		pw, err := term.ReadPassword(fd)
		defer clear(pw)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(pw), nil
	}

	err := cli.RunWithOptions(ctx, os.Args[1:], cli.Options{
		Stdin:          os.Stdin,
		StdinIsTTY:     stdinIsTTY,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
		Version:        version,
		PromptPassword: promptPassword,
	})
	if err == nil {
		return 0
	}

	// Preserve structured exit codes returned by the CLI layer; print only non-nil
	// wrapped errors so subcommands that already emitted structured JSON stay quiet.
	if exitErr, ok := errors.AsType[*config.ExitError](err); ok {
		if exitErr.Err != nil {
			fmt.Fprintf(os.Stderr, "error: %s\n", exitErr.Err)
		}
		return exitErr.Code
	}

	fmt.Fprintf(os.Stderr, "error: %s\n", err)
	return 1
}
