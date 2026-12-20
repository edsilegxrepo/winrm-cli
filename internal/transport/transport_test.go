// Test strategy:
//   - Verifies decorator dispatch for every auth mode, parameter immutability,
//     TLS/cert endpoint loading, PowerShell command preparation, retry rules,
//     timeout capping, and concurrent stream/stdin handling.
//   - Uses in-process httptest.Server WS-Man mocks, t.TempDir() with generated
//     certgen PEMs, and in-memory io.Pipe/failWriter/errReader doubles.
//   - Key edge cases: CreateShell-only retry without duplicated stdout, open
//     stdin pipe exit without hang, no Signal on clean exit, and draining src
//     on local write errors to prevent io.PipeWriter deadlocks.
//   - Platform notes: OS-independent; uses loopback port 1 for unreachable proxy test.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/certgen"
	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/masterzen/winrm"
)

// --- Client, Endpoint & Command Construction ---

func TestBuildDecoratorDispatch(t *testing.T) {
	t.Run("basic returns nil decorator", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Host = "srv"
		dec, err := BuildDecorator(cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dec != nil {
			t.Fatalf("expected nil decorator for basic, got %T", dec())
		}
	})

	t.Run("basic with socks5 and proxy", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Host = "srv"
		cfg.SOCKS5 = "127.0.0.1:1080"
		dec, err := BuildDecorator(cfg)
		if err != nil || dec == nil {
			t.Fatalf("expected socks5 decorator, err=%v", err)
		}

		cfg.SOCKS5 = ""
		cfg.Proxy = "http://127.0.0.1:8080"
		dec, err = BuildDecorator(cfg)
		if err != nil || dec == nil {
			t.Fatalf("expected proxy decorator, err=%v", err)
		}
	})

	t.Run("ntlm plain", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Host = "srv"
		cfg.Auth = config.AuthNTLM
		dec, err := BuildDecorator(cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := dec().(*winrm.ClientNTLM); !ok {
			t.Fatalf("got %T, want *winrm.ClientNTLM", dec())
		}
	})

	t.Run("ntlm encrypted", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Host = "srv"
		cfg.Auth = config.AuthNTLM
		cfg.Encrypt = true
		cfg.NTLMMinKeyBits = 128
		dec, err := BuildDecorator(cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := dec().(*winrm.Encryption); !ok {
			t.Fatalf("got %T, want *winrm.Encryption", dec())
		}
	})

	t.Run("kerberos settings propagated", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Host = "srv.example.com"
		cfg.Auth = config.AuthKerberos
		cfg.Username = "alice"
		cfg.Password = "pw"
		cfg.Realm = "EXAMPLE.COM"
		cfg.KrbConf = "/custom/krb5.conf"
		cfg.CCache = "/tmp/cc"
		cfg.SPN = "HTTP/override.example.com"
		cfg.Encrypt = true
		dec, err := BuildDecorator(cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tr, ok := dec().(*winrm.ClientKerberos)
		if !ok {
			t.Fatalf("got %T, want *winrm.ClientKerberos", dec())
		}
		if tr.Realm != "EXAMPLE.COM" || tr.KrbConf != "/custom/krb5.conf" || tr.KrbCCache != "/tmp/cc" || tr.SPN != "HTTP/override.example.com" || !tr.MessageEncryption {
			t.Fatalf("unexpected kerberos fields: %+v", tr)
		}
	})

	t.Run("credssp enforces MinimumVersion and NTLMKeyExchangeOptions", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Host = "srv"
		cfg.Auth = config.AuthCredSSP
		cfg.NTLMMinKeyBits = 128
		dec, err := BuildDecorator(cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tr, ok := dec().(*winrm.ClientCredSSP)
		if !ok {
			t.Fatalf("got %T, want *winrm.ClientCredSSP", dec())
		}
		if tr.MinimumVersion != config.DefaultCredSSPMinVersion {
			t.Fatalf("MinimumVersion = %d, want %d", tr.MinimumVersion, config.DefaultCredSSPMinVersion)
		}
		if tr.NTLMKeyExchangeOptions.MinimumKeyBits != 128 {
			t.Fatalf("MinimumKeyBits = %d, want 128", tr.NTLMKeyExchangeOptions.MinimumKeyBits)
		}
	})

	t.Run("cert returns ClientAuthRequest", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Host = "srv"
		cfg.HTTPS = true
		cfg.Auth = config.AuthCert
		dec, err := BuildDecorator(cfg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := dec().(*winrm.ClientAuthRequest); !ok {
			t.Fatalf("got %T, want *winrm.ClientAuthRequest", dec())
		}
	})
}

func TestBuildParametersCopiesAndSetsPhase2Fields(t *testing.T) {
	origDecorator := winrm.DefaultParameters.TransportDecorator
	cfg := config.Defaults()
	cfg.OpTimeout = "PT120S"
	cfg.Locale = "fr-FR"
	cfg.EnvelopeSize = 262144

	params := BuildParameters(cfg, func() winrm.Transporter { return &winrm.ClientNTLM{} })
	if params.Timeout != "PT120S" || params.Locale != "fr-FR" || params.EnvelopeSize != 262144 {
		t.Fatalf("unexpected params: %+v", params)
	}
	if params.TransportDecorator == nil {
		t.Fatal("expected decorator on copied params")
	}
	if winrm.DefaultParameters.TransportDecorator != nil && origDecorator == nil {
		t.Fatal("BuildParameters mutated global winrm.DefaultParameters")
	}
}

func TestBuildEndpointLoadsCertsSNIAndTLSMinVersion(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	certPEM, keyPEM, err := certgen.Generate(certgen.Defaults())
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if err := certgen.WriteFiles(certPath, keyPath, certPEM, keyPEM, false); err != nil {
		t.Fatalf("WriteFiles() error = %v", err)
	}

	cfg := config.Defaults()
	cfg.Host = "192.0.2.5"
	cfg.HTTPS = true
	cfg.Auth = config.AuthCert
	cfg.ClientCert = certPath
	cfg.ClientKey = keyPath
	cfg.TLSServerName = "winrm.example.com"
	cfg.TLSMinVersion = "1.3"
	cfg.Timeout = 15 * time.Second

	ep, err := BuildEndpoint(cfg)
	if err != nil {
		t.Fatalf("BuildEndpoint() error = %v", err)
	}
	if ep.Port != 5986 {
		t.Fatalf("Port = %d, want 5986", ep.Port)
	}
	if ep.TLSServerName != "winrm.example.com" {
		t.Fatalf("TLSServerName = %q, want winrm.example.com", ep.TLSServerName)
	}
	if ep.TLSConfig == nil || ep.TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLSConfig.MinVersion = %v, want TLS 1.3", ep.TLSConfig)
	}
	if len(ep.Cert) == 0 || len(ep.Key) == 0 {
		t.Fatal("expected client cert and key bytes to be loaded")
	}
}

func TestPrepareCommandIncludingPSFile(t *testing.T) {
	cfg := config.Defaults()
	cfg.Command = "dir"
	cfg.Args = []string{`C:\Windows`}
	cmd, args, err := PrepareCommand(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cmd != "dir" || len(args) != 1 || args[0] != `C:\Windows` {
		t.Fatalf("got (%q, %v), want (dir, [C:\\Windows])", cmd, args)
	}

	cfg.PowerShell = true
	cfg.Command = "Get-Date"
	cfg.Args = nil
	psCmd, psArgs, err := PrepareCommand(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(psCmd, "powershell.exe -EncodedCommand ") || len(psArgs) != 0 {
		t.Fatalf("unexpected PowerShell result: %q %v", psCmd, psArgs)
	}
}

// --- Retries & Mock WS-Man Execution ---

func TestDoWithRetry(t *testing.T) {
	attempts := 0
	err := DoWithRetry(t.Context(), 2, time.Millisecond, nil, "test", func() error {
		attempts++
		if attempts < 3 {
			return errors.New("http error 503: unavailable")
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("got err=%v attempts=%d, want nil/3", err, attempts)
	}

	// Non-transient error stops immediately.
	attempts = 0
	permErr := errors.New("http error 401: unauthorized")
	err = DoWithRetry(t.Context(), 3, time.Millisecond, nil, "test", func() error {
		attempts++
		return permErr
	})
	if !errors.Is(err, permErr) || attempts != 1 {
		t.Fatalf("expected immediate failure, got err=%v attempts=%d", err, attempts)
	}

	// ExecuteCommandError and HTTP 500 are not retried.
	if IsTransientError(&winrm.ExecuteCommandError{}) {
		t.Fatal("ExecuteCommandError must not be classified as transient")
	}
	if IsTransientError(errors.New("http error 500: soap fault")) {
		t.Fatal("HTTP 500 must not be classified as transient")
	}
	if IsTransientError(errors.New("xml parse: unexpected EOF")) {
		t.Fatal("string containing EOF must not match blindly")
	}
	if !IsTransientError(io.ErrUnexpectedEOF) {
		t.Fatal("io.ErrUnexpectedEOF should be transient")
	}

	// Context cancellation aborts backoff immediately.
	ctx, cancel := context.WithCancel(t.Context())
	attempts = 0
	err = DoWithRetry(ctx, 3, 5*time.Second, nil, "test", func() error {
		attempts++
		cancel()
		return errors.New("http error 503: unavailable")
	})
	if !errors.Is(err, context.Canceled) || attempts != 1 {
		t.Fatalf("expected immediate context cancel, got err=%v attempts=%d", err, attempts)
	}
}

func TestRunCommandRetriesOnlyCreateShellAndDoesNotDuplicateOutput(t *testing.T) {
	var createCalls, cmdCalls atomic.Int32
	b64Out := base64.StdEncoding.EncodeToString([]byte("once\n"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			if createCalls.Add(1) == 1 {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "unavailable")
				return
			}
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			cmdCalls.Add(1)
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">`+b64Out+`</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 5*time.Second)
	client, err := winrm.NewClientWithParameters(ep, "user", "pass", BuildParameters(config.Defaults(), nil))
	if err != nil {
		t.Fatalf("NewClientWithParameters: %v", err)
	}

	var out, errBuf bytes.Buffer
	code, err := runCommand(t.Context(), client, "whoami", nil, strings.NewReader("stdin"), &out, &errBuf, 2, nil)
	if err != nil || code != 0 {
		t.Fatalf("got code=%d err=%v", code, err)
	}
	if createCalls.Load() != 2 || cmdCalls.Load() != 1 {
		t.Fatalf("expected 2 CreateShell calls and 1 Command call, got %d / %d", createCalls.Load(), cmdCalls.Load())
	}
	if out.String() != "once\n" {
		t.Fatalf("stdout = %q, want once\\n", out.String())
	}
}

// newMockWinRMServer returns a *winrm.Client backed by an in-process SOAP server
// that records the execute request body and whether a Signal RPC was sent.
func newMockWinRMServer(t *testing.T, stdoutText, stderrText string, exitCode int, sawArgs *atomic.Value, sawSignal *atomic.Bool) *winrm.Client {
	t.Helper()
	b64Out := base64.StdEncoding.EncodeToString([]byte(stdoutText))
	b64Err := base64.StdEncoding.EncodeToString([]byte(stderrText))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			if sawArgs != nil {
				sawArgs.Store(body)
			}
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">`+b64Out+`</rsp:Stream><rsp:Stream Name="stderr" CommandId="CMD-1">`+b64Err+`</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>`+strconv.Itoa(exitCode)+`</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Signal"):
			if sawSignal != nil {
				sawSignal.Store(true)
			}
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body><rsp:SignalResponse/></s:Body></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 5*time.Second)
	client, err := winrm.NewClientWithParameters(ep, "user", "pass", BuildParameters(config.Defaults(), nil))
	if err != nil {
		t.Fatalf("NewClientWithParameters: %v", err)
	}
	return client
}

func TestRunCommandStreamingArgsExitCodeAndNoSignalOnCleanExit(t *testing.T) {
	var sawCmdBody atomic.Value
	var sawSignal atomic.Bool
	client := newMockWinRMServer(t, "hello\n", "warn\n", 7, &sawCmdBody, &sawSignal)

	var out, errBuf bytes.Buffer
	code, err := RunCommand(t.Context(), client, "dir", []string{`C:\Windows`, "/b"}, nil, &out, &errBuf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != 7 {
		t.Fatalf("exit code = %d, want 7", code)
	}
	if out.String() != "hello\n" || errBuf.String() != "warn\n" {
		t.Fatalf("got stdout=%q stderr=%q", out.String(), errBuf.String())
	}
	reqXML, _ := sawCmdBody.Load().(string)
	if !strings.Contains(reqXML, `C:\Windows`) || !strings.Contains(reqXML, "/b") {
		t.Fatalf("command XML missing trailing args: %s", reqXML)
	}
	if sawSignal.Load() {
		t.Fatal("expected no Signal terminate request after clean exit")
	}
}

func TestRunCommandDoesNotHangOnOpenStdinPipe(t *testing.T) {
	client := newMockWinRMServer(t, "ok\n", "", 0, nil, nil)

	pr, pw := io.Pipe()
	defer func() {
		_ = pw.Close()
		_ = pr.Close()
	}()

	var out, errBuf bytes.Buffer
	code, err := RunCommand(t.Context(), client, "whoami", nil, pr, &out, &errBuf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != 0 || out.String() != "ok\n" {
		t.Fatalf("got code=%d out=%q", code, out.String())
	}
}

type failWriter struct{ err error }

func (f failWriter) Write([]byte) (int, error) { return 0, f.err }

func TestRunCommandReportsStdoutWriteError(t *testing.T) {
	client := newMockWinRMServer(t, "hello\n", "", 0, nil, nil)
	diskFull := errors.New("disk full")

	var errBuf bytes.Buffer
	_, err := RunCommand(t.Context(), client, "whoami", nil, nil, failWriter{err: diskFull}, &errBuf)
	if !errors.Is(err, diskFull) {
		t.Fatalf("expected disk full error, got %v", err)
	}
}

// --- Error Wrapping, Proxies & Timeouts ---

func TestWrapWinRMErrorUsesAsType(t *testing.T) {
	raw := &winrm.ExecuteCommandError{}
	wrapped := wrapWinRMError("execute command", raw)
	if !strings.Contains(wrapped.Error(), "WS-Man fault") {
		t.Fatalf("expected WS-Man fault label, got %q", wrapped.Error())
	}
	if _, ok := errors.AsType[*winrm.ExecuteCommandError](wrapped); !ok {
		t.Fatal("expected wrapped error to match *winrm.ExecuteCommandError via errors.AsType")
	}
}

func TestBuildSOCKS5ContextDialerAndProxyFunc(t *testing.T) {
	// Empty settings return nil with no error.
	d, err := BuildSOCKS5ContextDialer(config.Defaults())
	if err != nil || d != nil {
		t.Fatalf("expected (nil, nil) for empty SOCKS5, got (non-nil=%t, %v)", d != nil, err)
	}
	pf, err := BuildProxyFunc(config.Defaults())
	if err != nil || pf != nil {
		t.Fatalf("expected (nil, nil) for empty Proxy, got (non-nil=%t, %v)", pf != nil, err)
	}

	// Valid SOCKS5 dialer returns non-nil function and surfaces dial error when proxy is unreachable.
	cfg := config.Defaults()
	cfg.SOCKS5 = "127.0.0.1:1"
	cfg.Timeout = 200 * time.Millisecond
	d, err = BuildSOCKS5ContextDialer(cfg)
	if err != nil || d == nil {
		t.Fatalf("expected valid SOCKS5 dialer, got (non-nil=%t, %v)", d != nil, err)
	}
	if _, dialErr := d(t.Context(), "tcp", "127.0.0.1:5985"); dialErr == nil {
		t.Fatal("expected dial error against unreachable SOCKS5 port")
	}

	// Valid proxy URL resolves to matching URL.
	cfg = config.Defaults()
	cfg.Proxy = "http://127.0.0.1:8080"
	pf, err = BuildProxyFunc(cfg)
	if err != nil || pf == nil {
		t.Fatalf("expected valid proxy func, got (non-nil=%t, %v)", pf != nil, err)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://target.example:5985", nil)
	got, err := pf(req)
	if err != nil || got == nil || got.Host != "127.0.0.1:8080" {
		t.Fatalf("unexpected proxy URL result: got=%v err=%v", got, err)
	}

	// Invalid proxy URLs are rejected.
	for _, bad := range []string{"127.0.0.1:8080", "http://", "://bad"} {
		cfg = config.Defaults()
		cfg.Proxy = bad
		if _, err := BuildProxyFunc(cfg); err == nil {
			t.Fatalf("expected error for invalid proxy URL %q", bad)
		}
	}
}

func TestApplyCmdTimeout(t *testing.T) {
	// No CmdTimeout leaves config unchanged.
	cfg := config.Defaults()
	got := ApplyCmdTimeout(cfg)
	if got.OpTimeout != "PT60S" || got.Timeout != config.DefaultTimeout {
		t.Fatalf("expected unchanged timeouts, got op=%s http=%s", got.OpTimeout, got.Timeout)
	}

	// Short CmdTimeout caps both OpTimeout and HTTP Timeout (with +2s poll grace).
	cfg.CmdTimeout = 3 * time.Second
	got = ApplyCmdTimeout(cfg)
	if got.OpTimeout != "PT3S" || got.Timeout != 5*time.Second {
		t.Fatalf("expected op=PT3S http=5s, got op=%s http=%s", got.OpTimeout, got.Timeout)
	}

	// Already shorter OpTimeout / Timeout are preserved.
	cfg.OpTimeout = "PT2S"
	cfg.Timeout = 4 * time.Second
	got = ApplyCmdTimeout(cfg)
	if got.OpTimeout != "PT2S" || got.Timeout != 4*time.Second {
		t.Fatalf("expected shorter timeouts preserved, got op=%s http=%s", got.OpTimeout, got.Timeout)
	}

	// Multi-unit ISO-8601 duration parses accurately (PT1M30S > 10s -> capped to PT10S).
	cfg = config.Defaults()
	cfg.OpTimeout = "PT1M30S"
	cfg.CmdTimeout = 10 * time.Second
	got = ApplyCmdTimeout(cfg)
	if got.OpTimeout != "PT10S" || got.Timeout != 12*time.Second {
		t.Fatalf("expected op=PT10S http=12s, got op=%s http=%s", got.OpTimeout, got.Timeout)
	}
}

// --- Stream Copying ---

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestCopyStreamPropagatesNonEOFReadError(t *testing.T) {
	var dst bytes.Buffer
	if werr, rerr := copyStream(&dst, strings.NewReader("ok")); werr != nil || rerr != nil {
		t.Fatalf("expected (nil, nil) on EOF, got (%v, %v)", werr, rerr)
	}
	want := errors.New("stream reset")
	if werr, rerr := copyStream(&dst, errReader{err: want}); werr != nil || !errors.Is(rerr, want) {
		t.Fatalf("expected (nil, stream reset), got (%v, %v)", werr, rerr)
	}

	// Verify write error still drains src completely so upstream io.PipeWriter cannot deadlock.
	pr, pw := io.Pipe()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer func() { _ = pw.Close() }()
		_, _ = pw.Write(bytes.Repeat([]byte("A"), 128*1024))
	}()
	diskFull := errors.New("disk full")
	werr, rerr := copyStream(failWriter{err: diskFull}, pr)
	<-writerDone
	if !errors.Is(werr, diskFull) || rerr != nil {
		t.Fatalf("expected (disk full, nil) after draining, got (%v, %v)", werr, rerr)
	}
}
