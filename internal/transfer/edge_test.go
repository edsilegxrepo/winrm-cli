// Test strategy for transfer edge cases and error-handling paths.
//
// Verifies remoteErrMessage stderr/stdout fallback, parseRemoteMeta validation,
// surfacing remote PowerShell exit 3 stderr when raw Send fails early, the
// < 1 MiB single-shell fast path with Concurrency > 1, openVerifiedLocalSource
// and hashFileSHA256 guards, remote Signal on download consumer abort, WS-Man
// OperationTimeout polling loop, and immediate abort on context cancellation.
// Uses targeted in-process httptest.Server WS-Man mocks and t.TempDir().
//
// Platform note: symlink rejection in openVerifiedLocalSource is skipped on Windows.
package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
)

// --- Error Formatting & Metadata Parsing Tests ---

func TestRemoteErrMessageAndParseRemoteMeta(t *testing.T) {
	if got := remoteErrMessage(3, "dest exists\n", "ignored").Error(); !strings.Contains(got, "exited 3: dest exists") {
		t.Fatalf("unexpected stderr message: %q", got)
	}
	if got := remoteErrMessage(5, "  ", "stdout msg").Error(); !strings.Contains(got, "exited 5: stdout msg") {
		t.Fatalf("unexpected stdout fallback message: %q", got)
	}

	validSHA := strings.Repeat("a", 64)
	sz, sha, err := parseRemoteMeta("42 "+strings.ToUpper(validSHA)+"\r\n", 100)
	if err != nil || sz != 42 || sha != validSHA {
		t.Fatalf("parseRemoteMeta valid: sz=%d sha=%q err=%v", sz, sha, err)
	}
	for _, bad := range []string{
		"onlyone",
		"notanint " + validSHA,
		"-1 " + validSHA,
		"200 " + validSHA,
		"10 abcdef",
		"10 " + strings.Repeat("z", 64),
	} {
		if _, _, err := parseRemoteMeta(bad, 100); err == nil {
			t.Errorf("parseRemoteMeta(%q) expected error", bad)
		}
	}
}

// --- Raw Upload Early Exit Tests ---

func TestStreamUploadRawEarlyExitAndCancel(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("early-exit-upload-payload")
	src := filepath.Join(dir, "early.bin")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatalf("write early.bin: %v", err)
	}

	// Simulate PowerShell exiting immediately with exit 3 before reading stdin.
	var mu sync.Mutex
	var signaled bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>SH-E</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-E</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Send"):
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "pipe closed")
		case strings.Contains(body, "shell/Receive"):
			errB64 := base64.StdEncoding.EncodeToString([]byte("destination already exists\n"))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stderr" CommandId="CMD-E">%s</rsp:Stream><rsp:CommandState CommandId="CMD-E" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>3</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, errB64)
		case strings.Contains(body, "shell/Signal"):
			mu.Lock()
			signaled = true
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		}
	}))
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := config.Defaults()
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthBasic
	cfg.Username = "u"
	cfg.Password = "p"
	rc, err := transport.NewRawClient(cfg)
	if err != nil {
		t.Fatalf("NewRawClient: %v", err)
	}
	_, err = Upload(t.Context(), nil, "early.bin", `C:\Temp\early.bin`, Options{
		LocalRoot: dir,
		RawClient: rc,
	})
	if err == nil || !strings.Contains(err.Error(), "destination already exists") {
		t.Fatalf("expected surfaced PowerShell exit 3 stderr, got %v", err)
	}
	_ = signaled
}

// --- Single-Shell Fast Path & Local Source Guard Tests ---

func TestDownloadSmallSingleShellAndParallelHandoff(t *testing.T) {
	dir := t.TempDir()
	// Small payload (< 1 MiB) stays in one single shell when Concurrency=4.
	small := []byte("small-single-shell-fast-path")
	smallSum := sha256.Sum256(small)
	smallSHA := hex.EncodeToString(smallSum[:])

	dm := newStreamMock(t, false)
	dm.stdout = fmt.Sprintf("%d %s\n%s", len(small), smallSHA, string(small))
	du, _ := url.Parse(dm.server.URL)
	dport, _ := strconv.Atoi(du.Port())
	cfg := config.Defaults()
	cfg.Host = du.Hostname()
	cfg.Port = dport
	cfg.Auth = config.AuthBasic
	cfg.Username = "u"
	cfg.Password = "p"
	rc, err := transport.NewRawClient(cfg)
	if err != nil {
		t.Fatalf("NewRawClient: %v", err)
	}
	res, err := Download(t.Context(), nil, `C:\Temp\small.bin`, "small.bin", Options{
		LocalRoot:    dir,
		Concurrency:  4,
		RawClient:    rc,
		NewRawClient: func() (*transport.RawClient, error) { return transport.NewRawClient(cfg) },
	})
	if err != nil || !res.Verified || dm.cmdCount != 1 {
		t.Fatalf("expected single-shell fast path (cmdCount=1), got res=%+v cmdCount=%d err=%v", res, dm.cmdCount, err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "small.bin"))
	if err != nil || !bytes.Equal(got, small) {
		t.Fatalf("small fast-path content mismatch (%v)", err)
	}

	// OpenVerifiedLocalSource guards: dir, oversized, symlink.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()
	sub := filepath.Join(dir, "adir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, _, err := openVerifiedLocalSource(root, "adir", "adir", 100); err == nil {
		t.Fatal("expected directory rejection")
	}
	if _, _, err := openVerifiedLocalSource(root, "small.bin", "small.bin", 4); err == nil {
		t.Fatal("expected oversized source rejection")
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(dir, "small.bin"), filepath.Join(dir, "slink.bin")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, _, err := openVerifiedLocalSource(root, "slink.bin", "slink.bin", 1024); err == nil {
			t.Fatal("expected symlink source rejection")
		}
	}

	// hashFileSHA256 detects expectedSize mismatch.
	f, err := root.Open("small.bin")
	if err != nil {
		t.Fatalf("open small.bin: %v", err)
	}
	defer func() { _ = f.Close() }()
	if _, err := hashFileSHA256(f, int64(len(small)+5), 1024, "small.bin"); err == nil || !strings.Contains(err.Error(), "changed during upload") {
		t.Fatalf("expected changed-during-upload error, got %v", err)
	}
}

// --- Download Abort & Signal Tests ---

func TestStreamDownloadAbortSignalsRemote(t *testing.T) {
	dir := t.TempDir()
	var (
		mu       sync.Mutex
		signaled bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>SH-A</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-A</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			// Stream invalid metadata followed by Running state so consumer aborts before Done.
			outB64 := base64.StdEncoding.EncodeToString([]byte("bad-header\n" + strings.Repeat("x", 1024)))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-A">%s</rsp:Stream><rsp:CommandState CommandId="CMD-A" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running"/></rsp:ReceiveResponse></s:Body></s:Envelope>`, outB64)
		case strings.Contains(body, "shell/Signal"):
			mu.Lock()
			signaled = true
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		}
	}))
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := config.Defaults()
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthBasic
	cfg.Username = "u"
	cfg.Password = "p"
	rc, err := transport.NewRawClient(cfg)
	if err != nil {
		t.Fatalf("NewRawClient: %v", err)
	}
	_, err = Download(t.Context(), nil, `C:\Temp\bad.bin`, "bad.bin", Options{
		LocalRoot: dir,
		RawClient: rc,
	})
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("expected metadata parse error, got %v", err)
	}
	mu.Lock()
	gotSig := signaled
	mu.Unlock()
	if !gotSig {
		t.Fatal("expected rc.Signal to be called when download consumer aborts")
	}
}

// --- Context Cancellation & OperationTimeout Tests ---

func TestStreamUploadRawContextCancelAndOpTimeout(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("cancel-and-timeout-payload")
	if err := os.WriteFile(filepath.Join(dir, "ctx.bin"), payload, 0o600); err != nil {
		t.Fatalf("write ctx.bin: %v", err)
	}

	var (
		mu       sync.Mutex
		recvHits int
		signaled bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>SH-C</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-C</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Send"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SendResponse</a:Action></s:Header><s:Body><rsp:SendResponse/></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			mu.Lock()
			recvHits++
			first := recvHits == 1
			mu.Unlock()
			if first {
				// Realistic WS-Man OperationTimeout fault envelope (HTTP 500 SOAP XML).
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header><s:Body><s:Fault><s:Code><s:Subcode><s:Value>w:OperationTimeout</s:Value></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`)
				return
			}
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:CommandState CommandId="CMD-C" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Signal"):
			mu.Lock()
			signaled = true
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		}
	}))
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := config.Defaults()
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthBasic
	cfg.Username = "u"
	cfg.Password = "p"
	rc, err := transport.NewRawClient(cfg)
	if err != nil {
		t.Fatalf("NewRawClient: %v", err)
	}

	// First Receive returns OperationTimeout and must loop cleanly to Done.
	res, err := Upload(t.Context(), nil, "ctx.bin", `C:\Temp\ctx.bin`, Options{LocalRoot: dir, RawClient: rc})
	if err != nil || !res.Verified || recvHits != 2 {
		t.Fatalf("expected OperationTimeout loop to succeed on poll 2: res=%+v hits=%d err=%v", res, recvHits, err)
	}

	// Already-canceled context must abort via Signal and return context.Canceled.
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Upload(cctx, nil, "ctx.bin", `C:\Temp\ctx.bin`, Options{LocalRoot: dir, RawClient: rc}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if !signaled {
		t.Fatal("expected rc.Signal on canceled context")
	}
}
