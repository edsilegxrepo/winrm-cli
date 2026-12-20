// exit.go defines standardized process exit codes, ExitError for propagating
// explicit exit statuses across internal packages without calling os.Exit, and
// ErrorCodeLabel for stable machine-readable JSON diagnostics.
package config

import "fmt"

// --- Exit Code Constants ---

// Granular process exit codes for diagnostic and CI automation.
// Pre-execution and transport failures use codes 3-9; completed remote commands
// on exec/script preserve the exact remote exit code.
const (
	ExitOK         = 0
	ExitRuntime    = 1
	ExitUsage      = 2
	ExitNetwork    = 3
	ExitTLS        = 4
	ExitAuth       = 5
	ExitTimeout    = 6
	ExitIntegrity  = 7
	ExitLocalIO    = 8
	ExitWSManFault = 9
)

// --- ExitError Type ---

// ExitError carries an explicit process exit code without calling os.Exit inside internal packages.
type ExitError struct {
	Code int
	Err  error
}

// Error returns the wrapped error message, or a synthetic "exit status N" string when Err is nil.
func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit status %d", e.Code)
	}
	return e.Err.Error()
}

// Unwrap exposes the underlying error so callers can inspect it with errors.Is/As.
func (e *ExitError) Unwrap() error {
	return e.Err
}

// --- Machine-Readable Labels ---

// ErrorCodeLabel returns the stable machine-readable JSON error_code string for a process exit code.
// Any unrecognized exit code (such as a completed remote command status) maps to "remote_exit".
func ErrorCodeLabel(code int) string {
	switch code {
	case ExitOK:
		return "ok"
	case ExitRuntime:
		return "runtime"
	case ExitUsage:
		return "usage"
	case ExitNetwork:
		return "network"
	case ExitTLS:
		return "tls"
	case ExitAuth:
		return "auth"
	case ExitTimeout:
		return "timeout"
	case ExitIntegrity:
		return "integrity"
	case ExitLocalIO:
		return "local_io"
	case ExitWSManFault:
		return "wsman_fault"
	default:
		return "remote_exit"
	}
}
