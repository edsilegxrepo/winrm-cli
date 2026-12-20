// Test strategy for internal/cli:
//   - Verifies subcommand dispatch, version/help handling, exit-code mapping,
//     config/env/flag precedence, gencert output, exec/check/script execution,
//     UTF-8-safe LimitedBuffer truncation, completion flag parity, and secret
//     redaction/auth hints.
//   - Isolation: uses httptest.Server SOAP mocks, temp directories (t.TempDir /
//     testutil.MakePrivateTempDir), in-memory buffers, and injected EnvLookup /
//     PromptPassword hooks.
//   - Key edge cases: non-zero remote exit codes, closed-port network errors,
//     multi-byte UTF-8 truncation boundaries, and non-TTY/debug secret safety.
//   - Platform notes: POSIX 0600 key permission assertions are skipped on Windows.
package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/completion"
	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/probe"
	"github.com/edsilegxrepo/winrm-cli/internal/secrets"
	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
)

// --- Subcommand Dispatch, Validation & Help ---

func TestVersionAndHelp(t *testing.T) {
	for _, flag := range []string{"version", "--version", "-version"} {
		var out, errBuf bytes.Buffer
		err := Run(t.Context(), []string{flag}, strings.NewReader(""), true, &out, &errBuf, "1.2.3-abcdef0")
		if err != nil {
			t.Fatalf("%s returned error: %v", flag, err)
		}
		if got := strings.TrimSpace(out.String()); got != "winrm-cli 1.2.3-abcdef0" {
			t.Fatalf("%s output = %q, want %q", flag, got, "winrm-cli 1.2.3-abcdef0")
		}
	}

	var out, errBuf bytes.Buffer
	if err := Run(t.Context(), []string{"help"}, strings.NewReader(""), true, &out, &errBuf, "dev"); err != nil {
		t.Fatalf("help returned error: %v", err)
	}
	if !strings.Contains(out.String(), "winrm-cli exec") {
		t.Fatalf("unexpected help output: %q", out.String())
	}
}

func TestInvalidSubcommandAndValidationExitCode2(t *testing.T) {
	cases := [][]string{
		{},
		{"nope"},
		{"version", "extra"},
		{"--version", "extra"},
		{"exec"},
		{"exec", "--host", "srv", "--auth", "cert", "whoami"},
		{"exec", "--host", "srv", "--auth", "ntlm", "--ntlm-min-key-bits", "128", "whoami"},
		{"exec", "--host", "srv", "--auth", "basic", "--realm", "EXAMPLE.COM", "whoami"},
		{"gencert", "--key-type", "rsa", "--rsa-bits", "1024"},
		{"gencert", "unexpected-arg"},
	}

	for _, args := range cases {
		var out, errBuf bytes.Buffer
		err := Run(t.Context(), args, strings.NewReader(""), true, &out, &errBuf, "dev")
		exitErr, ok := errors.AsType[*config.ExitError](err)
		if !ok {
			t.Fatalf("args %v: expected *config.ExitError, got %T (%v)", args, err, err)
		}
		if exitErr.Code != 2 {
			t.Fatalf("args %v: exit code = %d, want 2", args, exitErr.Code)
		}
	}
}

func TestGenCertSubcommand(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "client.cer")
	keyPath := filepath.Join(dir, "client.key")

	var out, errBuf bytes.Buffer
	err := Run(t.Context(), []string{
		"gencert",
		"--key-type", "ecdsa",
		"--curve", "p256",
		"--cn", "ci@example.com",
		"--out-cert", certPath,
		"--out-key", keyPath,
	}, strings.NewReader(""), true, &out, &errBuf, "dev")
	if err != nil {
		t.Fatalf("gencert error: %v", err)
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("key perm = %o, want 0600", perm)
		}
	}
	if !strings.Contains(out.String(), "0600") {
		t.Fatalf("expected 0600 mention in output, got %q", out.String())
	}

	// Refuses overwrite without --force.
	if err := Run(t.Context(), []string{
		"gencert",
		"--out-cert", certPath,
		"--out-key", keyPath,
	}, strings.NewReader(""), true, &out, &errBuf, "dev"); err == nil {
		t.Fatal("expected overwrite refusal without --force")
	}
}

func TestHelpFlagsExitZero(t *testing.T) {
	for _, args := range [][]string{{"exec", "--help"}, {"gencert", "--help"}} {
		var out, errBuf bytes.Buffer
		if err := Run(t.Context(), args, strings.NewReader(""), true, &out, &errBuf, "dev"); err != nil {
			t.Fatalf("%v returned error: %v", args, err)
		}
		if out.Len() == 0 {
			t.Fatalf("%v produced empty usage output", args)
		}
		if errBuf.Len() != 0 {
			t.Fatalf("%v wrote unexpected stderr: %q", args, errBuf.String())
		}
	}
}

func TestFlagParseErrorDoesNotPrintToStderr(t *testing.T) {
	var out, errBuf bytes.Buffer
	err := Run(t.Context(), []string{"exec", "--unknown-flag"}, strings.NewReader(""), true, &out, &errBuf, "dev")
	if err == nil {
		t.Fatal("expected error for unknown flag")
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected cli.Run not to duplicate flag parse error on stderr, got %q", errBuf.String())
	}
}

// --- Mocked WinRM Execution, Check & Precedence ---

func TestExecJSONAndCheckSubcommandAndAskPass(t *testing.T) {
	b64Out := base64.StdEncoding.EncodeToString([]byte("alice\n"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>S-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>C-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="C-1">`+b64Out+`</rsp:Stream><rsp:CommandState CommandId="C-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port := u.Port()
	if _, err := strconv.Atoi(port); err != nil {
		t.Fatalf("bad port: %v", err)
	}

	var out, errBuf bytes.Buffer
	prompted := false
	err := RunWithOptions(t.Context(), []string{
		"exec", "--host", u.Hostname(), "--port", port, "--username", "alice", "--ask-pass", "--json", "--debug", "whoami",
	}, Options{
		Stdin:      strings.NewReader(""),
		StdinIsTTY: true,
		Stdout:     &out,
		Stderr:     &errBuf,
		Version:    "test",
		PromptPassword: func(string) (string, error) {
			prompted = true
			return "NEVER_LOG_THIS_SECRET", nil
		},
	})
	if err != nil {
		t.Fatalf("exec --json error: %v", err)
	}
	if !prompted {
		t.Fatal("expected PromptPassword to be invoked")
	}
	if strings.Contains(errBuf.String(), "NEVER_LOG_THIS_SECRET") || strings.Contains(out.String(), "NEVER_LOG_THIS_SECRET") {
		t.Fatal("password leaked into stdout/stderr/debug logs")
	}
	var res ExecResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid exec JSON: %v (%s)", err, out.String())
	}
	if res.ExitCode != 0 || res.Stdout != "alice\n" {
		t.Fatalf("unexpected ExecResult: %+v", res)
	}

	out.Reset()
	errBuf.Reset()
	err = Run(t.Context(), []string{"check", "--host", u.Hostname(), "--port", port, "--json"}, strings.NewReader(""), true, &out, &errBuf, "test")
	if err != nil {
		t.Fatalf("check --json error: %v", err)
	}
	var rep probe.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid check JSON: %v (%s)", err, out.String())
	}
	if !rep.OK {
		t.Fatalf("expected check report OK, got %+v", rep)
	}
}

func TestScriptDryRunCompletionAndConfigPrecedence(t *testing.T) {
	dir := testutil.MakePrivateTempDir(t)
	scriptPath := filepath.Join(dir, "batch.txt")
	if err := os.WriteFile(scriptPath, []byte("# comment\n\nhostname\nwhoami\n"), 0o644); err != nil {
		t.Fatalf("write script: %v", err)
	}

	var out, errBuf bytes.Buffer
	if err := Run(t.Context(), []string{"script", "--script-root", dir, "--dry-run", "--json", "batch.txt"}, strings.NewReader(""), true, &out, &errBuf, "test"); err != nil {
		t.Fatalf("script dry-run error: %v", err)
	}
	if !strings.Contains(out.String(), `"dry_run": true`) || !strings.Contains(out.String(), `"whoami"`) {
		t.Fatalf("unexpected dry-run JSON: %s", out.String())
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
		out.Reset()
		errBuf.Reset()
		if err := Run(t.Context(), []string{"completion", shell}, strings.NewReader(""), true, &out, &errBuf, "test"); err != nil {
			t.Fatalf("completion %s error: %v", shell, err)
		}
		if out.Len() == 0 {
			t.Fatalf("completion %s produced empty output", shell)
		}
	}

	// Precedence: CLI flag > WINRM_* env > --config file > defaults.
	cfgPath := filepath.Join(dir, "winrm.json")
	if err := os.WriteFile(cfgPath, []byte(`{"host":"from-file","port":5999}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	_, cfg, _, err := parseWithPrecedence("check", []string{"--config", cfgPath, "--port", "5985"}, Options{
		Stdout: &out,
		Stderr: &errBuf,
		EnvLookup: func(k string) (string, bool) {
			switch k {
			case "WINRM_HOST":
				return "from-env", true
			case "WINRM_PORT":
				return "7000", true
			default:
				return "", false
			}
		},
	}, false, nil)
	if err != nil {
		t.Fatalf("parseWithPrecedence error: %v", err)
	}
	if cfg.Host != "from-env" || cfg.Port != 5985 {
		t.Fatalf("precedence failed: host=%q port=%d (want from-env / 5985)", cfg.Host, cfg.Port)
	}
}

func TestExecPSFileJSONNonZeroAndCheckTextFail(t *testing.T) {
	var lastCommand string
	var exitCode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>S-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			lastCommand = body
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>C-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			code := strconv.Itoa(int(exitCode.Load()))
			b64Err := base64.StdEncoding.EncodeToString([]byte("boom\n"))
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stderr" CommandId="C-1">`+b64Err+`</rsp:Stream><rsp:CommandState CommandId="C-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>`+code+`</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port := u.Port()

	// 1. exec --ps-file wraps sanitized local script via winrm.Powershell (-EncodedCommand).
	dir := testutil.MakePrivateTempDir(t)
	psPath := filepath.Join(dir, "hello.ps1")
	if err := os.WriteFile(psPath, []byte("Write-Output 'hi'\r\n"), 0o644); err != nil {
		t.Fatalf("write ps file: %v", err)
	}
	var out, errBuf bytes.Buffer
	if err := Run(t.Context(), []string{
		"exec", "--host", u.Hostname(), "--port", port, "--script-root", dir, "--ps-file", "hello.ps1",
	}, strings.NewReader(""), true, &out, &errBuf, "test"); err != nil {
		t.Fatalf("exec --ps-file error: %v", err)
	}
	if !strings.Contains(lastCommand, "-EncodedCommand") {
		t.Fatalf("expected PowerShell -EncodedCommand in SOAP request, got %s", lastCommand)
	}

	// 2. exec --json propagates non-zero remote exit code as *config.ExitError AND JSON exit_code.
	exitCode.Store(42)
	out.Reset()
	errBuf.Reset()
	err := Run(t.Context(), []string{
		"exec", "--host", u.Hostname(), "--port", port, "--json", "failing-cmd",
	}, strings.NewReader(""), true, &out, &errBuf, "test")
	exitErr, ok := errors.AsType[*config.ExitError](err)
	if !ok || exitErr.Code != 42 {
		t.Fatalf("expected ExitError(42), got %v", err)
	}
	var res ExecResult
	if jerr := json.Unmarshal(out.Bytes(), &res); jerr != nil {
		t.Fatalf("invalid exec JSON on non-zero exit: %v (%s)", jerr, out.String())
	}
	if res.ExitCode != 42 || res.Stderr != "boom\n" {
		t.Fatalf("unexpected ExecResult on non-zero exit: %+v", res)
	}

	// 3. check text failure exits with code 1 and prints [FAIL].
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedPort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	out.Reset()
	errBuf.Reset()
	err = Run(t.Context(), []string{
		"check", "--host", "127.0.0.1", "--port", closedPort, "--timeout", "1s",
	}, strings.NewReader(""), true, &out, &errBuf, "test")
	exitErr, ok = errors.AsType[*config.ExitError](err)
	if !ok || exitErr.Code != config.ExitNetwork {
		t.Fatalf("expected ExitError(%d / network) for failed check, got %v", config.ExitNetwork, err)
	}
	if !strings.Contains(out.String(), "[FAILED]") || !strings.Contains(out.String(), "[FAIL]") {
		t.Fatalf("expected text failure markers in check output, got %q", out.String())
	}

	// 4. script subcommand accepts --script-root without --ps-file and executes batch over one shell.
	scriptPath := filepath.Join(dir, "batch.txt")
	if err := os.WriteFile(scriptPath, []byte("hostname\nwhoami\n"), 0o644); err != nil {
		t.Fatalf("write batch script: %v", err)
	}
	exitCode.Store(0)
	out.Reset()
	errBuf.Reset()
	if err := Run(t.Context(), []string{
		"script", "--host", u.Hostname(), "--port", port, "--script-root", dir, "batch.txt",
	}, strings.NewReader(""), true, &out, &errBuf, "test"); err != nil {
		t.Fatalf("script execution with --script-root failed: %v", err)
	}

	// 5. exec against a closed port returns ExitNetwork (3) and JSON error_code="network".
	out.Reset()
	errBuf.Reset()
	err = Run(t.Context(), []string{
		"exec", "--host", "127.0.0.1", "--port", closedPort, "--timeout", "1s", "--json", "whoami",
	}, strings.NewReader(""), true, &out, &errBuf, "test")
	exitErr, ok = errors.AsType[*config.ExitError](err)
	if !ok || exitErr.Code != config.ExitNetwork {
		t.Fatalf("expected exec ExitNetwork (%d), got %v", config.ExitNetwork, err)
	}
	var netRes ExecResult
	if jerr := json.Unmarshal(out.Bytes(), &netRes); jerr != nil {
		t.Fatalf("invalid JSON on exec network error: %v (%s)", jerr, out.String())
	}
	if netRes.ExitCode != config.ExitNetwork || netRes.ErrorCode != "network" {
		t.Fatalf("unexpected ExecResult on network error: %+v", netRes)
	}
}

// --- Output Buffering, Completion Parity & Auth Hints ---

func TestLimitedBufferTruncatesCleanly(t *testing.T) {
	lb := &transport.LimitedBuffer{Max: 5}
	if n, err := lb.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("write 1: got n=%d err=%v", n, err)
	}
	if n, err := lb.Write([]byte("defgh")); err != nil || n != 5 {
		t.Fatalf("write 2: got n=%d err=%v", n, err)
	}
	if !lb.Truncated || lb.Buf.String() != "abcde" {
		t.Fatalf("unexpected LimitedBuffer state: truncated=%t data=%q", lb.Truncated, lb.Buf.String())
	}
	if n, err := lb.Write([]byte("xyz")); err != nil || n != 3 {
		t.Fatalf("write 3 (draining): got n=%d err=%v", n, err)
	}

	// Truncation must not split a multi-byte UTF-8 rune.
	lb2 := &transport.LimitedBuffer{Max: 4}
	if _, err := lb2.Write([]byte("abé")); err != nil { // "a"(1)+"b"(1)+"é"(2) = 4 bytes
		t.Fatalf("write utf8 exact: %v", err)
	}
	lb3 := &transport.LimitedBuffer{Max: 3}
	if _, err := lb3.Write([]byte("abé")); err != nil {
		t.Fatalf("write utf8 split: %v", err)
	}
	if !lb3.Truncated || lb3.Buf.String() != "ab" {
		t.Fatalf("expected clean UTF-8 cut to \"ab\", got truncated=%t data=%q", lb3.Truncated, lb3.Buf.String())
	}

	// 4-byte emoji split at 1, 2, 3 bytes into the rune must drop the partial sequence;
	// exact fit must keep it.
	for _, tc := range []struct {
		name string
		max  int
		in   string
		want string
	}{
		{"emoji-cut-1", 2, "a😀z", "a"},
		{"emoji-cut-2", 3, "a😀z", "a"},
		{"emoji-cut-3", 4, "a😀z", "a"},
		{"emoji-exact", 5, "a😀z", "a😀"},
		{"euro-cut-1", 2, "x€y", "x"},
		{"euro-cut-2", 3, "x€y", "x"},
		{"euro-exact", 4, "x€y", "x€"},
		{"invalid-cont", 5, "\x80\x80\x80\x80\x80\x80", "\x80\x80\x80\x80\x80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lb := &transport.LimitedBuffer{Max: tc.max}
			if n, err := lb.Write([]byte(tc.in)); err != nil || n != len(tc.in) {
				t.Fatalf("Write: got n=%d err=%v, want n=%d nil", n, err, len(tc.in))
			}
			if !lb.Truncated || lb.Buf.String() != tc.want {
				t.Fatalf("got truncated=%t data=%q, want true %q", lb.Truncated, lb.Buf.String(), tc.want)
			}
		})
	}
}

func TestCompletionFlagParity(t *testing.T) {
	cfg := config.Defaults()
	var auth string
	fs := flag.NewFlagSet("parity", flag.ContinueOnError)
	registerCommonFlags(fs, &cfg, &auth)

	var commonFlags []string
	fs.VisitAll(func(f *flag.Flag) {
		commonFlags = append(commonFlags, f.Name)
	})

	subcmdFlags := map[string][]string{
		"exec":           {"powershell", "ps-file", "script-root", "script-sha256", "shell-id"},
		"script":         {"script-root", "script-sha256", "shell-id", "dry-run"},
		"upload":         {"local-root", "max-transfer-mb", "force"},
		"download":       {"local-root", "max-transfer-mb", "download-concurrency", "force"},
		"encrypt-secret": {"master-key-file", "master-key-env", "host", "username", "aad"},
		"gencert":        {"key-type", "curve", "rsa-bits", "cn", "valid-for", "out-cert", "out-key", "force"},
	}

	// Map each subcommand to the case/condition snippet in bash, zsh, and fish scripts.
	sectionFor := func(sh, script, sub string) string {
		switch sh {
		case "bash", "zsh":
			key := sub + ")"
			idx := strings.Index(script, key)
			if idx < 0 {
				return ""
			}
			rest := script[idx:]
			if end := strings.Index(rest, ";;"); end >= 0 {
				return rest[:end]
			}
			return rest
		case "fish":
			var b strings.Builder
			for _, line := range strings.Split(script, "\n") {
				if !strings.Contains(line, "__fish_seen_subcommand_from") {
					continue
				}
				if strings.Contains(line, " "+sub+"\"") || strings.Contains(line, " "+sub+" ") || strings.Contains(line, "\""+sub+" ") {
					b.WriteString(line)
					b.WriteByte('\n')
				}
			}
			return b.String()
		default:
			return ""
		}
	}

	for _, sh := range []string{"bash", "zsh", "fish"} {
		script, err := completion.Generate(sh)
		if err != nil {
			t.Fatalf("completion.Generate(%s): %v", sh, err)
		}
		needleFor := func(name string) string {
			if sh == "fish" {
				return "-l " + name
			}
			return "--" + name
		}
		for _, name := range commonFlags {
			needle := needleFor(name)
			if !strings.Contains(script, needle) {
				t.Errorf("%s completion missing common flag %q", sh, needle)
			}
		}
		for sub, flags := range subcmdFlags {
			section := sectionFor(sh, script, sub)
			if section == "" {
				t.Errorf("%s completion missing section for subcommand %q", sh, sub)
				continue
			}
			for _, name := range flags {
				needle := needleFor(name)
				if !strings.Contains(section, needle) {
					t.Errorf("%s completion for %q missing flag %q", sh, sub, needle)
				}
			}
		}
	}
}

func TestWrapAuthHint(t *testing.T) {
	cfg := config.Config{Auth: config.AuthCredSSP, Password: "SecretPassword123"}

	got := wrapAuthHint(errors.New("create shell: credssp 0xC0000234 SecretPassword123"), cfg, config.ExitAuth)
	if got == nil || !strings.Contains(got.Error(), "STATUS_ACCOUNT_LOCKED_OUT") || !strings.Contains(got.Error(), "[REDACTED]") || strings.Contains(got.Error(), "SecretPassword123") {
		t.Fatalf("unexpected wrapped auth hint: %v", got)
	}

	if nonAuth := wrapAuthHint(errors.New("dial tcp timeout"), cfg, config.ExitNetwork); strings.Contains(nonAuth.Error(), "hint:") {
		t.Fatalf("non-auth error should not include hint: %v", nonAuth)
	}

	if secErr := wrapAuthHint(secrets.ErrKeyAuth, cfg, config.ExitAuth); strings.Contains(secErr.Error(), "hint:") {
		t.Fatalf("secrets.ErrKeyAuth should defer hint: %v", secErr)
	}
}
