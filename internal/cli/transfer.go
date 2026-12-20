// Implementation of the upload and download subcommands, coordinating bounded,
// SHA-256-verified chunked file transfers over WinRM with optional parallel
// download shells and TTY-only inline progress reporting.
package cli

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/transfer"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	"golang.org/x/term"
)

// --- upload & download Subcommands ---

// runTransfer parses transfer-specific and common flags, validates limits,
// opens a RawClient session, attaches an inline progress callback when stderr
// is an interactive terminal (and --json is off), and emits text or JSON output.
func runTransfer(ctx context.Context, direction string, args []string, opts Options) error {
	var (
		localRoot     string
		maxTransferMB int
		concurrency   int
		force         bool
	)
	fs, cfg, helpShown, err := parseWithPrecedence(direction, args, opts, false, func(fs *flag.FlagSet, _ *config.Config) {
		fs.StringVar(&localRoot, "local-root", "", "Allowed local base directory (default: cwd)")
		fs.IntVar(&maxTransferMB, "max-transfer-mb", transfer.DefaultMaxTransferMB, "Maximum file size in MiB (1-100)")
		if direction == "download" {
			fs.IntVar(&concurrency, "download-concurrency", transfer.DefaultDownloadConcurrency, "Parallel shells for downloads >= 1 MiB (1-16)")
		}
		fs.BoolVar(&force, "force", false, "Allow overwriting existing destination file")
	})
	if err != nil || helpShown {
		return err
	}
	if fs.NArg() != 2 {
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  fmt.Errorf("%s requires exactly two arguments", direction),
		}
	}
	if err := transfer.ValidateMaxTransferMB(maxTransferMB); err != nil {
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	if direction == "download" {
		if err := transfer.ValidateDownloadConcurrency(concurrency); err != nil {
			return &config.ExitError{Code: config.ExitUsage, Err: err}
		}
	}

	cfg, err = validateAndResolve(ctx, cfg, opts.Stderr, true)
	if err != nil {
		return err
	}

	ctx, cancel, cfg, rawClient, logger, err := openTransferSession(ctx, cfg, opts)
	if err != nil {
		return err
	}
	defer cancel()
	if logger != nil {
		logger.Debug("starting winrm transfer", "direction", direction, "host", cfg.Host, "port", cfg.EffectivePort(), "auth", string(cfg.Auth), "max_mb", maxTransferMB, "retries", cfg.Retries)
	}

	topts := transfer.Options{
		LocalRoot:     localRoot,
		MaxTransferMB: maxTransferMB,
		EnvelopeSize:  cfg.EnvelopeSize,
		Concurrency:   concurrency,
		Force:         force,
		Retries:       cfg.Retries,
		Logger:        logger,
		RawClient:     rawClient,
		NewRawClient:  func() (*transport.RawClient, error) { return transport.NewRawClient(cfg) },
	}
	// Only render ANSI carriage-return progress updates on interactive terminals
	// and never mix them with structured --json output.
	wroteProgress := false
	if !cfg.JSON && opts.Stderr != nil {
		if f, ok := opts.Stderr.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			topts.Progress = func(done, total int64) {
				wroteProgress = true
				pct := int64(100)
				if total > 0 {
					pct = min(done*100/total, 100)
				}
				// \x1b[K clears any leftover characters when line width shrinks.
				_, _ = fmt.Fprintf(opts.Stderr, "\r%s: %s/%s (%d%%)\x1b[K", direction, formatBytes(done), formatBytes(total), pct)
			}
		}
	}

	var res transfer.Result
	if direction == "upload" {
		res, err = transfer.Upload(ctx, nil, fs.Arg(0), fs.Arg(1), topts)
	} else {
		res, err = transfer.Download(ctx, nil, fs.Arg(0), fs.Arg(1), topts)
	}
	// Terminate the carriage-returned progress line before writing summary/errors.
	if wroteProgress {
		_, _ = fmt.Fprintln(opts.Stderr)
	}
	if err != nil {
		code, _ := transport.ClassifyError(err)
		return &config.ExitError{Code: code, Err: wrapAuthHint(err, cfg, code)}
	}

	if cfg.JSON {
		if err := writeJSON(opts.Stdout, res); err != nil {
			return &config.ExitError{Code: config.ExitLocalIO, Err: err}
		}
		return nil
	}
	_, _ = fmt.Fprintf(opts.Stdout, "%s complete: %d bytes, sha256=%s, verified=%t (%dms)\n", res.Direction, res.Bytes, res.SHA256, res.Verified, res.DurationMS)
	return nil
}

// --- Formatting Helpers ---

// formatBytes renders byte counts using binary units (B, KiB, MiB) for transfer
// progress display.
func formatBytes(n int64) string {
	switch {
	case n >= 1024*1024:
		return fmt.Sprintf("%.2f MiB", float64(n)/(1024*1024))
	case n >= 1024:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	default:
		return fmt.Sprintf("%d B", n)
	}
}
