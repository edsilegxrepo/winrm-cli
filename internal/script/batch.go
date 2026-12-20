// Batch command parsing and sequential WinRM shell execution.
//
// ParseCommands splits sanitized script text into bounded executable command lines
// (ignoring blank and `#` comment lines). RunBatch and RunBatchWithOptions dispatch
// those commands sequentially over a single WinRM shell, capturing bounded output in
// JSON mode and stopping on the first error, non-zero exit code, or cancellation.
package script

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	"github.com/masterzen/winrm"
)

// --- Batch Limits and Result Types ---

const (
	// MaxBatchCommands caps the number of executable commands in one batch script.
	MaxBatchCommands = 500
	// MaxCommandLineBytes caps the length of a single batch command line.
	MaxCommandLineBytes = 8 * 1024
	// MaxBatchCaptureBytes caps stdout/stderr retained per batch command in JSON mode.
	MaxBatchCaptureBytes = 4 * 1024 * 1024
)

// BatchCommandResult captures the execution outcome of one command in a batch script.
type BatchCommandResult struct {
	Index      int    `json:"index"`
	Command    string `json:"command"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// BatchResult aggregates a dry-run preview or execution of a sanitized command batch.
type BatchResult struct {
	Path       string               `json:"path"`
	SHA256     string               `json:"sha256"`
	DryRun     bool                 `json:"dry_run"`
	ShellID    string               `json:"shell_id,omitempty"`
	Commands   []string             `json:"commands,omitempty"`
	Results    []BatchCommandResult `json:"results,omitempty"`
	ExitCode   int                  `json:"exit_code"`
	ErrorCode  string               `json:"error_code,omitempty"`
	DurationMS int64                `json:"duration_ms"`
}

// --- Command Parsing ---

// ParseCommands extracts executable commands from sanitized script text,
// skipping blank lines and `#` comment lines, enforcing line-length and count caps.
func ParseCommands(content string) ([]string, error) {
	lines := strings.Split(content, "\n")
	cmds := make([]string, 0, len(lines))
	for i, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > MaxCommandLineBytes {
			return nil, fmt.Errorf("line %d exceeds max command length of %d bytes (%d bytes)", i+1, MaxCommandLineBytes, len(line))
		}
		cmds = append(cmds, line)
		if len(cmds) > MaxBatchCommands {
			return nil, fmt.Errorf("script exceeds max command count of %d", MaxBatchCommands)
		}
	}
	if len(cmds) == 0 {
		return nil, errors.New("script contains no executable commands after stripping blank and comment lines")
	}
	return cmds, nil
}

// --- Batch Execution ---

// RunBatch executes commands sequentially over a single WinRM shell (creating one
// unless shellID is provided; reused shells are never closed). It stops on the
// first non-zero exit code, error, or context cancellation.
func RunBatch(ctx context.Context, client *winrm.Client, shellID string, cmds []string, captureOutput bool, stdout, stderr io.Writer) ([]BatchCommandResult, int, error) {
	return RunBatchWithOptions(ctx, client, shellID, cmds, captureOutput, stdout, stderr, 0, nil)
}

// RunBatchWithOptions executes commands sequentially with optional CreateShell retries and debug logging.
func RunBatchWithOptions(ctx context.Context, client *winrm.Client, shellID string, cmds []string, captureOutput bool, stdout, stderr io.Writer, retries int, logger *slog.Logger) ([]BatchCommandResult, int, error) {
	var (
		shell *winrm.Shell
		owns  bool
		err   error
	)
	if shellID != "" {
		// Reuse caller-owned shell without creating or deleting it.
		shell = client.NewShell(shellID)
	} else {
		// Retry transient failures only when creating a new shell for this batch.
		err = transport.DoWithRetry(ctx, retries, 250*time.Millisecond, logger, "batch_create_shell", func() error {
			var serr error
			shell, serr = client.CreateShell()
			return serr
		})
		if err != nil {
			return nil, 0, fmt.Errorf("create shell: %w", err)
		}
		owns = true
	}
	if owns {
		defer func() { _ = shell.Close() }()
	}

	results := make([]BatchCommandResult, 0, len(cmds))
	for idx, cmd := range cmds {
		if err := ctx.Err(); err != nil {
			return results, 0, err
		}
		start := time.Now()
		res := BatchCommandResult{
			Index:   idx + 1,
			Command: cmd,
		}

		outW := stdout
		errW := stderr
		var obuf, ebuf *transport.LimitedBuffer
		if captureOutput {
			// Cap captured stdout/stderr per command to avoid unbounded JSON memory growth.
			obuf = &transport.LimitedBuffer{Max: MaxBatchCaptureBytes}
			ebuf = &transport.LimitedBuffer{Max: MaxBatchCaptureBytes}
			outW = obuf
			errW = ebuf
		}

		code, runErr := transport.RunOnShell(ctx, shell, cmd, nil, nil, outW, errW)
		res.ExitCode = code
		res.DurationMS = time.Since(start).Milliseconds()
		if captureOutput {
			res.Stdout = obuf.Buf.String()
			res.Stderr = ebuf.Buf.String()
			res.Truncated = obuf.Truncated || ebuf.Truncated
		}
		if runErr != nil {
			res.Error = runErr.Error()
		}
		results = append(results, res)

		if runErr != nil {
			return results, res.ExitCode, fmt.Errorf("command #%d failed: %w", res.Index, runErr)
		}
		if code != 0 {
			return results, code, nil
		}
	}

	return results, 0, nil
}
