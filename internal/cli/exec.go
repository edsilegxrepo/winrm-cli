package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/probe"
	"github.com/edsilegxrepo/winrm-cli/internal/script"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
)

// DefaultMaxJSONCaptureBytes caps stdout/stderr buffered per command under --json
// to prevent unbounded memory growth while continuing to drain remote output.
const DefaultMaxJSONCaptureBytes = 16 * 1024 * 1024

// ExecResult represents structured JSON output for the exec subcommand.
type ExecResult struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Auth       string `json:"auth"`
	ExitCode   int    `json:"exit_code"`
	ErrorCode  string `json:"error_code,omitempty"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

func runExec(ctx context.Context, args []string, opts Options) error {
	fs, cfg, helpShown, err := parseWithPrecedence("exec", args, opts, true, func(fs *flag.FlagSet, c *config.Config) {
		fs.BoolVar(&c.PowerShell, "powershell", false, "Wrap command via winrm.Powershell (UTF-16LE -EncodedCommand)")
		fs.StringVar(&c.PSFile, "ps-file", "", "Read and sanitize a local PowerShell script file (wrapped via winrm.Powershell)")
		fs.StringVar(&c.ScriptRoot, "script-root", "", "Allowed base directory for --ps-file (default: cwd)")
		fs.StringVar(&c.ScriptSHA256, "script-sha256", "", "Expected hex SHA-256 digest for --ps-file")
		fs.StringVar(&c.ShellID, "shell-id", "", "Reuse an existing remote WinRM shell ID (not closed on exit)")
	})
	if err != nil || helpShown {
		return err
	}

	pos := fs.Args()
	if len(pos) > 0 {
		cfg.Command = pos[0]
		cfg.Args = pos[1:]
	}

	cfg.StdinConsumed = opts.Stdin != nil && !opts.StdinIsTTY
	cfg, err = validateAndResolve(ctx, cfg, opts.Stderr, true)
	if err != nil {
		return err
	}

	if cfg.PSFile != "" {
		loaded, err := script.LoadPSFile(cfg.PSFile, script.LoadOptions{
			RootDir:        cfg.ScriptRoot,
			ExpectedSHA256: cfg.ScriptSHA256,
		})
		if err != nil {
			if strings.Contains(err.Error(), "SHA-256 mismatch") {
				return &config.ExitError{Code: config.ExitIntegrity, Err: err}
			}
			return &config.ExitError{Code: config.ExitUsage, Err: err}
		}
		cfg.Command = loaded.Content
		cfg.Args = nil
		cfg.PowerShell = true
	}

	logger := newDebugLogger(cfg.Debug, opts.Stderr)
	start := time.Now()

	if cfg.JSON {
		outBuf := &transport.LimitedBuffer{Max: DefaultMaxJSONCaptureBytes}
		errBuf := &transport.LimitedBuffer{Max: DefaultMaxJSONCaptureBytes}
		exitCode, runErr := transport.Run(ctx, cfg, opts.Stdin, opts.StdinIsTTY, outBuf, errBuf, logger)
		res := ExecResult{
			Host:       cfg.Host,
			Port:       cfg.EffectivePort(),
			Auth:       string(cfg.Auth),
			ExitCode:   exitCode,
			ErrorCode:  "ok",
			Stdout:     outBuf.Buf.String(),
			Stderr:     errBuf.Buf.String(),
			Truncated:  outBuf.Truncated || errBuf.Truncated,
			DurationMS: time.Since(start).Milliseconds(),
		}
		if runErr != nil {
			res.Error = redactErr(runErr, cfg).Error()
			classCode, classLabel := transport.ClassifyError(runErr)
			res.ErrorCode = classLabel
			if res.ExitCode == 0 {
				res.ExitCode = classCode
			}
		} else if res.ExitCode != 0 {
			res.ErrorCode = "remote_exit"
		}
		if err := writeJSON(opts.Stdout, res); err != nil {
			return &config.ExitError{Code: config.ExitLocalIO, Err: err}
		}
		if res.ExitCode != 0 {
			return &config.ExitError{Code: res.ExitCode}
		}
		return nil
	}

	exitCode, runErr := transport.Run(ctx, cfg, opts.Stdin, opts.StdinIsTTY, opts.Stdout, opts.Stderr, logger)
	if runErr != nil {
		code, _ := transport.ClassifyError(runErr)
		if exitCode != 0 {
			code = exitCode
		}
		return &config.ExitError{Code: code, Err: redactErr(runErr, cfg)}
	}
	if exitCode != 0 {
		return &config.ExitError{Code: exitCode}
	}
	return nil
}

func runCheck(ctx context.Context, args []string, opts Options) error {
	fs, cfg, helpShown, err := parseWithPrecedence("check", args, opts, false, nil)
	if err != nil || helpShown {
		return err
	}
	if fs.NArg() > 0 {
		return &config.ExitError{
			Code: config.ExitUsage,
			Err:  fmt.Errorf("check does not accept positional arguments: %v", fs.Args()),
		}
	}

	if err := cfg.Validate(); err != nil {
		return &config.ExitError{Code: config.ExitUsage, Err: err}
	}
	if cfg.CmdTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.CmdTimeout)
		defer cancel()
	}

	resolvedCfg, err := cfg.ResolveSecrets(ctx)
	if err != nil {
		if probe.IsSecretError(err) {
			report := probe.SecretFailureReport(resolvedCfg, err)
			if emitErr := emitProbeReport(opts, cfg.JSON, report); emitErr != nil {
				return &config.ExitError{Code: config.ExitLocalIO, Err: emitErr}
			}
			return &config.ExitError{Code: report.ExitCode()}
		}
		return &config.ExitError{Code: config.ExitUsage, Err: redactErr(err, resolvedCfg)}
	}
	cfg = resolvedCfg

	logger := newDebugLogger(cfg.Debug, opts.Stderr)
	report := probe.Run(ctx, cfg, logger)

	if emitErr := emitProbeReport(opts, cfg.JSON, report); emitErr != nil {
		return &config.ExitError{Code: config.ExitLocalIO, Err: emitErr}
	}

	if !report.OK {
		return &config.ExitError{Code: report.ExitCode()}
	}
	return nil
}

func emitProbeReport(opts Options, asJSON bool, report probe.Report) error {
	if asJSON {
		return writeJSON(opts.Stdout, report)
	}
	return probe.FormatText(opts.Stdout, report)
}
