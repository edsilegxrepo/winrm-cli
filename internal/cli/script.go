// Implementation of the script subcommand, which loads, SHA-256-verifies, and
// sanitizes a local batch file and executes its commands sequentially over a
// single WinRM shell (or previews them under --dry-run).
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/script"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
)

// --- script Subcommand ---

// runScript loads and parses a local batch script, handles --dry-run preview
// without requiring host credentials or network access, and otherwise executes
// all commands inside one WinRM shell session.
func runScript(ctx context.Context, args []string, opts Options) error {
	var dryRun bool
	fs, cfg, helpShown, err := parseWithPrecedence("script", args, opts, false, func(fs *flag.FlagSet, c *config.Config) {
		fs.StringVar(&c.ScriptRoot, "script-root", "", "Allowed base directory for batch script (default: cwd)")
		fs.StringVar(&c.ScriptSHA256, "script-sha256", "", "Expected hex SHA-256 digest for batch script")
		fs.StringVar(&c.ShellID, "shell-id", "", "Reuse an existing remote WinRM shell ID (not closed on exit)")
		fs.BoolVar(&dryRun, "dry-run", false, "Parse, sanitize, and print commands without executing")
	})
	if err != nil || helpShown {
		return err
	}
	if fs.NArg() != 1 {
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  errors.New("script requires exactly one script file path argument"),
		}
	}

	// Validate, sanitize, and SHA-256-verify the script before contacting the host
	// so --dry-run succeeds completely offline.
	loaded, err := script.LoadFile(fs.Arg(0), script.LoadOptions{
		RootDir:        cfg.ScriptRoot,
		ExpectedSHA256: cfg.ScriptSHA256,
		MaxBytes:       script.MaxBatchFileBytes,
	})
	if err != nil {
		if strings.Contains(err.Error(), "SHA-256 mismatch") {
			return &config.ExitError{Code: config.ExitIntegrity, Err: err}
		}
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	cmds, err := script.ParseCommands(loaded.Content)
	if err != nil {
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}

	if dryRun {
		return emitScriptDryRun(cfg, loaded, cmds, opts)
	}

	cfg, err = validateAndResolve(ctx, cfg, opts.Stderr, true)
	if err != nil {
		return err
	}

	ctx, cancel, cfg, client, logger, err := openClientSession(ctx, cfg, opts)
	if err != nil {
		return err
	}
	defer cancel()
	if logger != nil {
		logger.Debug("starting winrm batch script", "host", cfg.Host, "port", cfg.EffectivePort(), "auth", string(cfg.Auth), "commands", len(cmds), "sha256", loaded.SHA256)
	}

	start := time.Now()
	results, exitCode, runErr := script.RunBatchWithOptions(ctx, client, cfg.ShellID, cmds, cfg.JSON, opts.Stdout, opts.Stderr, cfg.Retries, logger)
	errCode := "ok"
	if runErr != nil {
		_, errCode = transport.ClassifyError(runErr)
	} else if exitCode != 0 {
		errCode = "remote_exit"
	}
	if cfg.JSON {
		res := script.BatchResult{
			Path:       loaded.Path,
			SHA256:     loaded.SHA256,
			ShellID:    cfg.ShellID,
			Results:    results,
			ExitCode:   exitCode,
			ErrorCode:  errCode,
			DurationMS: time.Since(start).Milliseconds(),
		}
		if err := writeJSON(opts.Stdout, res); err != nil {
			return &config.ExitError{Code: config.ExitLocalIO, Err: err}
		}
	}
	if runErr != nil {
		code, _ := transport.ClassifyError(runErr)
		// Preserve non-zero remote exit code over the generic error classification.
		if exitCode != 0 {
			code = exitCode
		}
		return &config.ExitError{Code: code, Err: wrapAuthHint(runErr, cfg, code)}
	}
	if exitCode != 0 {
		return &config.ExitError{Code: exitCode}
	}
	return nil
}

// --- Dry-Run Output ---

// emitScriptDryRun writes the parsed, sanitized command list and file digest
// as either JSON (script.BatchResult) or numbered text lines.
func emitScriptDryRun(cfg config.Config, loaded script.LoadedFile, cmds []string, opts Options) error {
	if cfg.JSON {
		res := script.BatchResult{
			Path:     loaded.Path,
			SHA256:   loaded.SHA256,
			DryRun:   true,
			ShellID:  cfg.ShellID,
			Commands: cmds,
		}
		if err := writeJSON(opts.Stdout, res); err != nil {
			return &config.ExitError{Code: config.ExitLocalIO, Err: err}
		}
		return nil
	}
	_, _ = fmt.Fprintf(opts.Stdout, "Dry run: %s (sha256: %s, %d commands)\n", loaded.Path, loaded.SHA256, len(cmds))
	for i, c := range cmds {
		_, _ = fmt.Fprintf(opts.Stdout, "  %3d: %s\n", i+1, c)
	}
	return nil
}
