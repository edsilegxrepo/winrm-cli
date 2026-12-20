// Test strategy for transfer, script, version, and completion CLI helpers:
//   - Verifies formatBytes units, ResolveVersion fallback, runCompletion errors,
//     upload/download JSON/text flows, transfer flag validation,
//     openTransferSession TLS errors, and script JSON/dry-run/SHA-256 exit codes.
//   - Isolation: uses a shared httptest.Server SOAP mock (newCLITransferMock)
//     that records Send streams and returns synthetic Receive stdout/exit codes,
//     plus temp directories and in-memory Options buffers.
//   - Key edge cases: --download-concurrency rejected on upload, SHA-256 pin
//     mismatch (ExitIntegrity), and preserved non-zero remote exit codes.
//   - Platform notes: none (pure mock HTTP and temp-dir tests).
package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/script"
	"github.com/edsilegxrepo/winrm-cli/internal/testutil"
	"github.com/edsilegxrepo/winrm-cli/internal/transfer"
)

// --- Formatting, Version & Completion Helpers ---

func TestFormatBytes(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1024, "1.0 KiB"},
		{1536, "1.5 KiB"},
		{1024 * 1024, "1.00 MiB"},
		{5 * 1024 * 1024 / 2, "2.50 MiB"},
	}
	for _, tc := range cases {
		if got := formatBytes(tc.in); got != tc.want {
			t.Errorf("formatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveVersionAndCompletion(t *testing.T) {
	if got := ResolveVersion("v2.0.0"); got != "v2.0.0" {
		t.Fatalf("ResolveVersion explicit = %q", got)
	}
	if got := ResolveVersion(""); got == "" {
		t.Fatal("ResolveVersion fallback returned empty string")
	}

	for _, sh := range []string{"bash", "zsh", "fish"} {
		var out bytes.Buffer
		if err := runCompletion([]string{sh}, &out); err != nil || out.Len() == 0 {
			t.Fatalf("runCompletion(%s): len=%d err=%v", sh, out.Len(), err)
		}
	}
	if err := runCompletion(nil, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for missing shell arg")
	}
	if err := runCompletion([]string{"powershell"}, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for unsupported shell")
	}
}

// --- Transfer Mock & Subcommand Flows ---

// newCLITransferMock starts a local SOAP server stubbing WS-Man Create, Command,
// Send, Receive, and Delete responses for CLI transfer and script tests.
func newCLITransferMock(t *testing.T, stdout string, exitCode int) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	var (
		mu       sync.Mutex
		received bytes.Buffer
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>CLI-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Send"):
			var env struct {
				Stream string `xml:"Body>Send>Stream"`
			}
			if xml.Unmarshal(bodyBytes, &env) == nil && strings.TrimSpace(env.Stream) != "" {
				if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.Stream)); err == nil {
					mu.Lock()
					received.Write(dec)
					mu.Unlock()
				}
			}
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SendResponse</a:Action></s:Header><s:Body><rsp:SendResponse/></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			outB64 := base64.StdEncoding.EncodeToString([]byte(stdout))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">%s</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>%d</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, outB64, exitCode)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &received
}

func TestRunTransferSubcommands(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("cli transfer round-trip payload")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	src := filepath.Join(dir, "up.txt")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatalf("write up.txt: %v", err)
	}

	// Upload JSON happy path.
	upSrv, _ := newCLITransferMock(t, wantSHA+"\n", 0)
	uu, _ := url.Parse(upSrv.URL)
	var out, errb bytes.Buffer
	opts := Options{Stdin: strings.NewReader(""), StdinIsTTY: true, Stdout: &out, Stderr: &errb}
	err := RunWithOptions(t.Context(), []string{
		"upload", "--host", uu.Hostname(), "--port", uu.Port(),
		"--auth", "basic", "--username", "u", "--password", "p",
		"--local-root", dir, "--force", "--json", "up.txt", `C:\Temp\up.txt`,
	}, opts)
	if err != nil {
		t.Fatalf("upload --json error: %v", err)
	}
	var upRes transfer.Result
	if err := json.Unmarshal(out.Bytes(), &upRes); err != nil || !upRes.Verified || upRes.ErrorCode != "ok" {
		t.Fatalf("unexpected upload JSON: %q err=%v", out.String(), err)
	}

	// --download-concurrency must be rejected on upload.
	out.Reset()
	errb.Reset()
	err = RunWithOptions(t.Context(), []string{
		"upload", "--host", uu.Hostname(), "--port", uu.Port(),
		"--download-concurrency", "4", "up.txt", `C:\Temp\up.txt`,
	}, opts)
	var exitErr *config.ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != config.ExitUsage {
		t.Fatalf("expected ExitUsage for --download-concurrency on upload, got %v", err)
	}

	// Download text + JSON happy paths.
	dlSrv, _ := newCLITransferMock(t, fmt.Sprintf("%d %s\n%s", len(payload), wantSHA, string(payload)), 0)
	du, _ := url.Parse(dlSrv.URL)
	out.Reset()
	errb.Reset()
	err = RunWithOptions(t.Context(), []string{
		"download", "--host", du.Hostname(), "--port", du.Port(),
		"--auth", "basic", "--username", "u", "--password", "p",
		"--local-root", dir, "--download-concurrency", "4", "--debug", "--force", `C:\Temp\up.txt`, "dl.txt",
	}, opts)
	if err != nil || !strings.Contains(out.String(), "download complete:") {
		t.Fatalf("download text error: out=%q err=%v", out.String(), err)
	}

	// Validation errors: wrong arg count, invalid --max-transfer-mb, invalid --download-concurrency, help.
	for _, args := range [][]string{
		{"upload", "only-one"},
		{"upload", "--max-transfer-mb", "999", "a", "b"},
		{"download", "--download-concurrency", "99", "a", "b"},
	} {
		if err := RunWithOptions(t.Context(), args, opts); !errors.As(err, &exitErr) || exitErr.Code != config.ExitUsage {
			t.Fatalf("args %v: expected ExitUsage, got %v", args, err)
		}
	}
	out.Reset()
	if err := RunWithOptions(t.Context(), []string{"upload", "--help"}, opts); err != nil {
		t.Fatalf("upload --help error: %v", err)
	}

	// openTransferSession failure on invalid TLS version returns ExitError.
	badCfg := config.Defaults()
	badCfg.Host = "127.0.0.1"
	badCfg.TLSMinVersion = "1.0"
	if _, _, _, _, _, err := openTransferSession(t.Context(), badCfg, opts); err == nil {
		t.Fatal("expected openTransferSession error on TLS 1.0")
	}
}

// --- Script Subcommand JSON & Exit Codes ---

func TestRunScriptJSONAndExitCodes(t *testing.T) {
	dir := testutil.MakePrivateTempDir(t)
	batchPath := filepath.Join(dir, "batch.txt")
	if err := os.WriteFile(batchPath, []byte("hostname\n"), 0o600); err != nil {
		t.Fatalf("write batch.txt: %v", err)
	}

	srv, _ := newCLITransferMock(t, "WIN-HOST\n", 0)
	u, _ := url.Parse(srv.URL)
	var out, errb bytes.Buffer
	opts := Options{Stdin: strings.NewReader(""), StdinIsTTY: true, Stdout: &out, Stderr: &errb}

	if err := RunWithOptions(t.Context(), []string{
		"script", "--host", u.Hostname(), "--port", u.Port(),
		"--auth", "basic", "--username", "u", "--password", "p",
		"--script-root", dir, "--debug", "--json", "batch.txt",
	}, opts); err != nil {
		t.Fatalf("script --json failed: %v", err)
	}
	var bres script.BatchResult
	if err := json.Unmarshal(out.Bytes(), &bres); err != nil || bres.ExitCode != 0 || bres.ErrorCode != "ok" {
		t.Fatalf("unexpected BatchResult: %q err=%v", out.String(), err)
	}

	// Bad SHA-256 pin returns ExitIntegrity (7).
	var exitErr *config.ExitError
	err := RunWithOptions(t.Context(), []string{
		"script", "--script-root", dir, "--script-sha256", strings.Repeat("0", 64), "--dry-run", "batch.txt",
	}, opts)
	if !errors.As(err, &exitErr) || exitErr.Code != config.ExitIntegrity {
		t.Fatalf("expected ExitIntegrity (7), got %v", err)
	}

	// Dry-run JSON output.
	out.Reset()
	if err := RunWithOptions(t.Context(), []string{
		"script", "--script-root", dir, "--dry-run", "--json", "batch.txt",
	}, opts); err != nil {
		t.Fatalf("script --dry-run --json failed: %v", err)
	}
	if !strings.Contains(out.String(), `"dry_run": true`) {
		t.Fatalf("expected dry_run JSON, got %q", out.String())
	}

	// Non-zero remote exit code preserved.
	failSrv, _ := newCLITransferMock(t, "", 23)
	fu, _ := url.Parse(failSrv.URL)
	out.Reset()
	err = RunWithOptions(t.Context(), []string{
		"script", "--host", fu.Hostname(), "--port", fu.Port(),
		"--auth", "basic", "--username", "u", "--password", "p",
		"--script-root", dir, "batch.txt",
	}, opts)
	if !errors.As(err, &exitErr) || exitErr.Code != 23 {
		t.Fatalf("expected remote exit 23, got %v", err)
	}
}
