// Package transport builds WinRM endpoints, authenticators, and proxies, and
// executes remote commands over WS-Man with retry, timeout alignment, and stream
// handling.
//
// Core components:
//   - transport.go: endpoint/parameter/decorator construction, client lifecycle,
//     retry helpers (DoWithRetry, DoWithRetryIf), timeout capping (ApplyCmdTimeout),
//     and concurrent stdout/stderr/stdin execution (Run, RunCommand, RunOnShell).
//   - raw.go: synchronous single-transporter WS-Man RPC wrapper (RawClient) for
//     streaming uploads without Receive-loop contention.
//   - classify.go: error-to-exit-code classification (ClassifyError) and secret
//     redaction (RedactSecrets).
//   - auth_diag.go: actionable remediation hints for NTSTATUS, Kerberos, TLS,
//     and HTTP 401/403 failures (DiagnoseAuthError).
//   - limited_buffer.go: UTF-8-aware bounded writer (LimitedBuffer).
//
// Data flow: config.Config is normalized by ApplyCmdTimeout, converted into a
// *winrm.Endpoint, *winrm.Parameters, and auth-specific TransportDecorator via
// NewClient, then used to retry shell creation and stream SOAP I/O until remote
// exit. Errors are wrapped with WS-Man fault context and mapped/redacted by
// classify.go and auth_diag.go.
package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/masterzen/winrm"
	"golang.org/x/net/proxy"
)

// --- Constants ---

const (
	// stdinBufferSize bounds buffered stdin reads for interactive/piped runs and
	// per-iteration copies in copyStream.
	stdinBufferSize = 32 * 1024
	// strictStdinBufferSize is used when strictStdin copies from non-WriterTo
	// readers to reduce the number of shell/Send SOAP round trips.
	strictStdinBufferSize = 128 * 1024
)

// --- Endpoint & Client Construction ---

// BuildEndpoint constructs a winrm.Endpoint from cfg, loading configured PEM files
// and applying TLSServerName and MinVersion via TLSConfig.
func BuildEndpoint(cfg config.Config) (*winrm.Endpoint, error) {
	var (
		caCert     []byte
		clientCert []byte
		clientKey  []byte
		err        error
	)

	minTLS, err := cfg.ParseTLSMinVersion()
	if err != nil {
		return nil, err
	}

	if cfg.CACert != "" {
		caCert, err = os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %q: %w", cfg.CACert, err)
		}
	}
	if cfg.ClientCert != "" {
		clientCert, err = os.ReadFile(cfg.ClientCert)
		if err != nil {
			return nil, fmt.Errorf("read client certificate %q: %w", cfg.ClientCert, err)
		}
	}
	if cfg.ClientKey != "" {
		clientKey, err = os.ReadFile(cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("read client key %q: %w", cfg.ClientKey, err)
		}
	}

	ep := winrm.NewEndpoint(
		cfg.Host,
		cfg.EffectivePort(),
		cfg.HTTPS,
		cfg.Insecure,
		caCert,
		clientCert,
		clientKey,
		cfg.Timeout,
	)
	ep.TLSServerName = cfg.TLSServerName
	// Explicitly enforce configured minimum TLS version on the underlying transport.
	ep.TLSConfig = &tls.Config{
		MinVersion: minTLS,
	}
	return ep, nil
}

// BuildParameters returns a copy of winrm.DefaultParameters populated from cfg.
// It never mutates the package-global DefaultParameters struct.
func BuildParameters(cfg config.Config, decorator func() winrm.Transporter) *winrm.Parameters {
	params := *winrm.DefaultParameters
	if cfg.OpTimeout != "" {
		params.Timeout = cfg.OpTimeout
	}
	if cfg.Locale != "" {
		params.Locale = cfg.Locale
	}
	if cfg.EnvelopeSize > 0 {
		params.EnvelopeSize = cfg.EnvelopeSize
	}
	params.TransportDecorator = decorator
	return &params
}

// BuildSOCKS5ContextDialer constructs a context-aware dial function routed through cfg.SOCKS5.
// Returns (nil, nil) when no SOCKS5 proxy is configured.
func BuildSOCKS5ContextDialer(cfg config.Config) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	if cfg.SOCKS5 == "" {
		return nil, nil
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	d, err := proxy.SOCKS5("tcp", cfg.SOCKS5, nil, baseDialer)
	if err != nil {
		return nil, fmt.Errorf("configure SOCKS5 proxy %q: %w", cfg.SOCKS5, err)
	}
	// Prefer ContextDialer so caller cancellation interrupts in-flight SOCKS5 connects.
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd.DialContext, nil
	}
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		return d.Dial(network, addr)
	}, nil
}

// BuildSOCKS5Dialer constructs a net.Conn dial function routed through cfg.SOCKS5.
func BuildSOCKS5Dialer(cfg config.Config) (func(network, addr string) (net.Conn, error), error) {
	cd, err := BuildSOCKS5ContextDialer(cfg)
	if err != nil || cd == nil {
		return nil, err
	}
	return func(network, addr string) (net.Conn, error) {
		return cd(context.Background(), network, addr)
	}, nil
}

// BuildProxyFunc constructs an HTTP proxy selector function from cfg.Proxy.
// Returns (nil, nil) when no proxy URL is configured and redacts userinfo on error.
func BuildProxyFunc(cfg config.Config) (func(*http.Request) (*url.URL, error), error) {
	if cfg.Proxy == "" {
		return nil, nil
	}
	u, err := url.Parse(cfg.Proxy)
	if err != nil {
		// Omit raw input to avoid leaking credentials from malformed proxy URLs.
		return nil, errors.New("invalid proxy URL")
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", u.Redacted())
	}
	return http.ProxyURL(u), nil
}

// BuildDecorator selects and validates the winrm.Transporter constructor for cfg.Auth,
// honoring transport-specific dialer and proxy constructors.
func BuildDecorator(cfg config.Config) (func() winrm.Transporter, error) {
	dial, err := BuildSOCKS5Dialer(cfg)
	if err != nil {
		return nil, err
	}
	proxyFunc, err := BuildProxyFunc(cfg)
	if err != nil {
		return nil, err
	}

	switch cfg.Auth {
	case config.AuthBasic:
		if dial != nil {
			return func() winrm.Transporter { return winrm.NewClientWithDial(dial) }, nil
		}
		if proxyFunc != nil {
			return func() winrm.Transporter { return winrm.NewClientWithProxyFunc(proxyFunc) }, nil
		}
		return nil, nil

	case config.AuthNTLM:
		if !cfg.Encrypt {
			if dial != nil {
				return func() winrm.Transporter { return winrm.NewClientNTLMWithDial(dial) }, nil
			}
			if proxyFunc != nil {
				return func() winrm.Transporter { return winrm.NewClientNTLMWithProxyFunc(proxyFunc) }, nil
			}
			return func() winrm.Transporter { return &winrm.ClientNTLM{} }, nil
		}
		if dial != nil || proxyFunc != nil {
			return nil, errors.New("custom dialer/proxy is not supported with encrypted NTLM")
		}
		settings := &winrm.Settings{
			NTLMKeyExchangeOptions: winrm.NTLMKeyExchangeOptions{
				MinimumKeyBits: cfg.NTLMMinKeyBits,
			},
		}
		// Fail fast if encrypted NTLM settings are invalid instead of deferring
		// until winrm calls the decorator. Reuse the prebuilt instance on the first
		// call so callers do not discard an initialized encryption transport.
		prebuilt, err := winrm.NewEncryptionWithSettings("ntlm", settings)
		if err != nil {
			return nil, fmt.Errorf("configure NTLM encryption: %w", err)
		}
		var used sync.Once
		return func() winrm.Transporter {
			var t winrm.Transporter
			used.Do(func() { t = prebuilt })
			if t != nil {
				return t
			}
			enc, err := winrm.NewEncryptionWithSettings("ntlm", settings)
			if err != nil {
				return nil
			}
			return enc
		}, nil

	case config.AuthKerberos:
		if dial != nil || proxyFunc != nil {
			return nil, errors.New("custom dialer/proxy is not supported with Kerberos")
		}
		settings := &winrm.Settings{
			WinRMUsername:          cfg.Username,
			WinRMPassword:          cfg.Password,
			WinRMHost:              cfg.Host,
			WinRMPort:              cfg.EffectivePort(),
			WinRMProto:             cfg.EffectiveProto(),
			WinRMInsecure:          cfg.Insecure,
			WinRMMessageEncryption: cfg.Encrypt,
			KrbRealm:               cfg.Realm,
			KrbConfig:              cfg.KrbConf,
			KrbCCache:              cfg.EffectiveCCache(),
			KrbSpn:                 cfg.EffectiveSPN(),
		}
		return func() winrm.Transporter {
			return winrm.NewClientKerberos(settings)
		}, nil

	case config.AuthCredSSP:
		minVer := cfg.CredSSPMinVersion
		ntlmOpts := winrm.NTLMKeyExchangeOptions{
			MinimumKeyBits: cfg.NTLMMinKeyBits,
		}
		return func() winrm.Transporter {
			var client *winrm.ClientCredSSP
			switch {
			case dial != nil:
				client = winrm.NewClientCredSSPWithDial(dial)
			case proxyFunc != nil:
				client = winrm.NewClientCredSSPWithProxyFunc(proxyFunc)
			default:
				client = winrm.NewClientCredSSP()
			}
			client.MinimumVersion = minVer
			client.NTLMKeyExchangeOptions = ntlmOpts
			return client
		}, nil

	case config.AuthCert:
		if proxyFunc != nil {
			return nil, errors.New("HTTP proxy override is not supported with cert auth")
		}
		if dial != nil {
			return func() winrm.Transporter { return winrm.NewClientAuthRequestWithDial(dial) }, nil
		}
		return func() winrm.Transporter { return &winrm.ClientAuthRequest{} }, nil

	default:
		return nil, fmt.Errorf("unsupported auth mode %q", cfg.Auth)
	}
}

// NewClient builds a fully configured *winrm.Client from cfg.
func NewClient(cfg config.Config) (*winrm.Client, *winrm.Endpoint, error) {
	ep, err := BuildEndpoint(cfg)
	if err != nil {
		return nil, nil, err
	}
	decorator, err := BuildDecorator(cfg)
	if err != nil {
		return nil, nil, err
	}
	params := BuildParameters(cfg, decorator)
	client, err := winrm.NewClientWithParameters(ep, cfg.Username, cfg.Password, params)
	if err != nil {
		return nil, nil, fmt.Errorf("initialize WinRM client: %w", err)
	}
	return client, ep, nil
}

// --- Command Preparation, Retries & Timeouts ---

// PrepareCommand optionally wraps cmd with winrm.Powershell and verifies encoding succeeded.
func PrepareCommand(cfg config.Config) (string, []string, error) {
	if !cfg.PowerShell {
		return cfg.Command, cfg.Args, nil
	}
	encoded := winrm.Powershell(cfg.Command)
	if encoded == "" {
		return "", nil, errors.New("failed to encode PowerShell command")
	}
	return encoded, nil, nil
}

// IsTransientError reports whether err looks like a retryable network or HTTP 502/503/504 failure.
// Deterministic WS-Man faults (ExecuteCommandError) and HTTP 500 errors are not retried.
func IsTransientError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if _, ok := errors.AsType[*winrm.ExecuteCommandError](err); ok {
		return false
	}
	// Match typed EOF sentinels rather than substring "EOF" so XML/parse errors are not retried.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return true
	}
	msg := err.Error()
	for _, token := range []string{
		"http error 502", "http error 503", "http error 504",
		"http response error: 502", "http response error: 503", "http response error: 504",
		"connection reset", "broken pipe", "connection refused",
	} {
		if strings.Contains(msg, token) {
			return true
		}
	}
	return false
}

// DoWithRetry executes fn up to retries+1 times with exponential backoff and jitter
// for transient errors, stopping immediately on context cancellation.
func DoWithRetry(ctx context.Context, retries int, baseDelay time.Duration, logger *slog.Logger, op string, fn func() error) error {
	return DoWithRetryIf(ctx, retries, baseDelay, logger, op, IsTransientError, fn)
}

// DoWithRetryIf executes fn up to retries+1 times with exponential backoff and jitter
// whenever retryable(err) returns true, stopping immediately on context cancellation.
func DoWithRetryIf(ctx context.Context, retries int, baseDelay time.Duration, logger *slog.Logger, op string, retryable func(error) bool, fn func() error) error {
	var err error
	for attempt := 0; attempt <= retries; attempt++ {
		if err = fn(); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt == retries || !retryable(err) {
			return err
		}
		// Cap shift at 6 so large retry counts cannot overflow delay to 0.
		shift := min(attempt, 6)
		delay := min(baseDelay<<shift, 30*time.Second)
		jitter := time.Duration(rand.Int64N(int64(delay/2 + 1))) // #nosec G404 -- non-cryptographic retry backoff jitter
		sleep := delay + jitter
		if logger != nil {
			logger.Debug("retrying transient operation", "op", op, "attempt", attempt+1, "delay", sleep.String(), "err", err.Error())
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return err
}

// ApplyCmdTimeout aligns WinRM OperationTimeout and HTTP ResponseHeaderTimeout with
// cfg.CmdTimeout because masterzen/winrm checks ctx.Done() only between Receive polls.
// It returns a shallow copy of cfg without mutating the caller's struct.
func ApplyCmdTimeout(cfg config.Config) config.Config {
	if cfg.CmdTimeout <= 0 {
		return cfg
	}
	secs := max(1, int(math.Ceil(cfg.CmdTimeout.Seconds())))
	if cur, err := config.ParseISO8601Duration(cfg.OpTimeout); err != nil || cur > cfg.CmdTimeout {
		cfg.OpTimeout = fmt.Sprintf("PT%dS", secs)
	}
	// Allow a 2s grace margin above CmdTimeout so the server's OperationTimeout
	// SOAP response arrives cleanly before the HTTP client aborts the poll.
	httpCap := cfg.CmdTimeout + 2*time.Second
	if cfg.Timeout <= 0 || cfg.Timeout > httpCap {
		cfg.Timeout = httpCap
	}
	return cfg
}

// --- Command Execution ---

// Run builds a client for cfg, applies CmdTimeout, and executes the configured command.
// It returns the remote exit code, or an error for transport/protocol failures.
func Run(ctx context.Context, cfg config.Config, stdin io.Reader, stdinIsTTY bool, stdout, stderr io.Writer, logger *slog.Logger) (int, error) {
	if cfg.CmdTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.CmdTimeout)
		defer cancel()
		cfg = ApplyCmdTimeout(cfg)
	}

	if logger != nil {
		logger.Debug("starting winrm exec",
			"host", cfg.Host,
			"port", cfg.EffectivePort(),
			"https", cfg.HTTPS,
			"auth", string(cfg.Auth),
			"encrypt", cfg.Encrypt,
			"tls_min", cfg.TLSMinVersion,
			"op_timeout", cfg.OpTimeout,
			"cmd_timeout", cfg.CmdTimeout.String(),
			"envelope_size", cfg.EnvelopeSize,
			"retries", cfg.Retries,
			"has_proxy", cfg.Proxy != "",
			"has_socks5", cfg.SOCKS5 != "",
		)
	}

	cmd, args, err := PrepareCommand(cfg)
	if err != nil {
		return 0, err
	}

	client, _, err := NewClient(cfg)
	if err != nil {
		return 0, err
	}

	// Detach stdin for interactive TTYs and CredSSP (whose transport does not
	// support concurrent stdin forwarding reliably).
	if stdinIsTTY || cfg.Auth == config.AuthCredSSP {
		stdin = nil
	}

	if cfg.ShellID != "" {
		shell := client.NewShell(cfg.ShellID)
		return RunOnShell(ctx, shell, cmd, args, stdin, stdout, stderr)
	}

	return runCommand(ctx, client, cmd, args, stdin, stdout, stderr, cfg.Retries, logger)
}

// RunCommand opens a shell, executes cmd with args (preserving trailing arguments),
// buffers stdin to avoid per-byte SOAP chatter, avoids hanging on open stdin pipes
// after remote exit, captures local output write errors, and wraps WS-Man faults.
func RunCommand(ctx context.Context, client *winrm.Client, cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return runCommand(ctx, client, cmd, args, stdin, stdout, stderr, 0, nil)
}

// runCommand retries only the idempotent CreateShell handshake so piped stdin is never
// partially drained and stdout/stderr are never duplicated on retry.
func runCommand(ctx context.Context, client *winrm.Client, cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer, retries int, logger *slog.Logger) (int, error) {
	var shell *winrm.Shell
	err := DoWithRetry(ctx, retries, 250*time.Millisecond, logger, "create_shell", func() error {
		var serr error
		shell, serr = client.CreateShell()
		return serr
	})
	if err != nil {
		return 0, wrapWinRMError("create shell", err)
	}
	defer func() {
		if cerr := shell.Close(); cerr != nil && logger != nil {
			logger.Debug("failed to close remote shell", "err", RedactSecrets(cerr.Error()))
		}
	}()

	return RunOnShell(ctx, shell, cmd, args, stdin, stdout, stderr)
}

// RunOnShell executes cmd with args on an already-opened WinRM shell without closing it.
func RunOnShell(ctx context.Context, shell *winrm.Shell, cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return runOnShell(ctx, shell, cmd, args, stdin, stdout, stderr, false)
}

// RunOnShellStdinStrict behaves like RunOnShell but fails and cancels the remote command
// if writing or closing stdin encounters a transport error before the command exits.
func RunOnShellStdinStrict(ctx context.Context, shell *winrm.Shell, cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return runOnShell(ctx, shell, cmd, args, stdin, stdout, stderr, true)
}

// runOnShell executes cmd on shell, concurrently pumping stdin, stdout, and stderr.
// When strictStdin is true, stdin write/close failures are recorded and trigger a
// remote Signal close so chunked uploads fail fast instead of hanging.
func runOnShell(ctx context.Context, shell *winrm.Shell, cmd string, args []string, stdin io.Reader, stdout, stderr io.Writer, strictStdin bool) (int, error) {
	remoteCmd, err := shell.ExecuteWithContext(ctx, cmd, args...)
	if err != nil {
		return 0, wrapWinRMError("execute command", err)
	}

	done := make(chan struct{})
	var (
		stdinMu  sync.Mutex
		stdinErr error
		stdinWG  sync.WaitGroup
	)
	if stdin != nil {
		// In strictStdin mode (used for chunked uploads), read directly from stdin so
		// callers supplying *strings.Reader/*bytes.Reader transmit the entire chunk in
		// a single shell/Send SOAP request instead of splitting at 32 KiB.
		reader := stdin
		if strictStdin {
			stdinWG.Add(1)
		} else {
			reader = bufio.NewReaderSize(stdin, stdinBufferSize)
		}
		go func() {
			if strictStdin {
				defer stdinWG.Done()
			}
			var werr error
			defer func() {
				select {
				case <-done:
					// Remote command already exited; avoid sending EOF against a closing shell.
				default:
					if cerr := remoteCmd.Stdin.Close(); cerr != nil && werr == nil && strictStdin {
						werr = fmt.Errorf("close stdin: %w", cerr)
					}
				}
				if werr != nil && strictStdin {
					stdinMu.Lock()
					stdinErr = werr
					stdinMu.Unlock()
					select {
					case <-done:
						// Remote command already exited; avoid a redundant Signal RPC.
					default:
						_ = remoteCmd.Close()
					}
				}
			}()
			var copyErr error
			if strictStdin {
				if _, ok := reader.(io.WriterTo); ok {
					_, copyErr = io.Copy(remoteCmd.Stdin, reader)
				} else {
					_, copyErr = io.CopyBuffer(remoteCmd.Stdin, reader, make([]byte, strictStdinBufferSize))
				}
			} else {
				_, copyErr = io.Copy(remoteCmd.Stdin, reader)
			}
			if copyErr != nil && strictStdin {
				werr = fmt.Errorf("send stdin: %w", copyErr)
			}
		}()
	}

	var (
		wg            sync.WaitGroup
		stdoutErr     error
		stdoutReadErr error
		stderrErr     error
		stderrReadErr error
	)
	wg.Go(func() {
		stdoutErr, stdoutReadErr = copyStream(stdout, remoteCmd.Stdout)
	})
	wg.Go(func() {
		stderrErr, stderrReadErr = copyStream(stderr, remoteCmd.Stderr)
	})

	remoteCmd.Wait()
	close(done)
	wg.Wait()
	// In strict mode wait for the stdin goroutine so stdinErr is finalized before joining errors.
	if strictStdin {
		stdinWG.Wait()
	}

	cmdErr := remoteCmd.Error()
	// Only send a terminate Signal when aborted or errored; clean exits need no extra RPC.
	if ctx.Err() != nil || cmdErr != nil {
		_ = remoteCmd.Close()
	}

	var errs []error
	stdinMu.Lock()
	sErr := stdinErr
	stdinMu.Unlock()
	if sErr != nil {
		errs = append(errs, wrapWinRMError("stdin transfer", sErr))
	}
	if cmdErr != nil {
		errs = append(errs, wrapWinRMError("command execution", cmdErr))
	}
	// Prefer local write errors over downstream read errors on the same stream.
	if stdoutErr != nil {
		errs = append(errs, fmt.Errorf("write stdout: %w", stdoutErr))
	} else if stdoutReadErr != nil && cmdErr == nil {
		errs = append(errs, fmt.Errorf("read stdout: %w", stdoutReadErr))
	}
	if stderrErr != nil {
		errs = append(errs, fmt.Errorf("write stderr: %w", stderrErr))
	} else if stderrReadErr != nil && cmdErr == nil {
		errs = append(errs, fmt.Errorf("read stderr: %w", stderrReadErr))
	}
	return remoteCmd.ExitCode(), errors.Join(errs...)
}

// --- Stream & Error Helpers ---

// copyStream copies from src to dst, separating local write errors from unexpected stream read errors.
// On local write error, it keeps draining src so masterzen/winrm's internal io.PipeWriter never deadlocks.
func copyStream(dst io.Writer, src io.Reader) (writeErr, readErr error) {
	buf := make([]byte, stdinBufferSize)
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 && writeErr == nil {
			nw, werr := dst.Write(buf[:nr])
			if werr != nil {
				writeErr = werr
			} else if nw != nr {
				writeErr = io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return writeErr, nil
			}
			return writeErr, rerr
		}
	}
}

// wrapWinRMError annotates op onto err, flagging *winrm.ExecuteCommandError faults
// while preserving unwrap compatibility for errors.AsType.
func wrapWinRMError(op string, err error) error {
	if execErr, ok := errors.AsType[*winrm.ExecuteCommandError](err); ok {
		return fmt.Errorf("%s (WS-Man fault): %w", op, execErr)
	}
	return fmt.Errorf("%s: %w", op, err)
}
