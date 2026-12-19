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

var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fd := int(os.Stdin.Fd())
	stdinIsTTY := term.IsTerminal(fd)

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

	if exitErr, ok := errors.AsType[*config.ExitError](err); ok {
		if exitErr.Err != nil {
			fmt.Fprintf(os.Stderr, "error: %s\n", exitErr.Err)
		}
		return exitErr.Code
	}

	fmt.Fprintf(os.Stderr, "error: %s\n", err)
	return 1
}
