// Tests for batch command parsing, sequential execution, and bounded UTF-8 capture.
//
// Strategy:
//   - Verifies ParseCommands whitespace/comment stripping, empty rejection, and line/count caps.
//   - Mocks WS-Man SOAP shell/Create, Command, Receive, and Delete endpoints via httptest.Server
//     to assert single-shell reuse, stop-on-nonzero, non-ownership of reused shell IDs, and
//     pre-canceled context handling.
//   - Verifies transport.LimitedBuffer truncates cleanly on UTF-8 rune boundaries.
package script

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	"github.com/masterzen/winrm"
)

// --- Command Parsing Tests ---

func TestParseCommands(t *testing.T) {
	cmds, err := ParseCommands("# header\n\n  hostname  \n# mid\nwhoami\n\n")
	if err != nil {
		t.Fatalf("ParseCommands error: %v", err)
	}
	if len(cmds) != 2 || cmds[0] != "hostname" || cmds[1] != "whoami" {
		t.Fatalf("unexpected cmds: %#v", cmds)
	}

	if _, err := ParseCommands("# only comments\n\n   \n"); err == nil {
		t.Fatal("expected error for empty batch")
	}

	tooLong := strings.Repeat("a", MaxCommandLineBytes+1)
	if _, err := ParseCommands(tooLong); err == nil {
		t.Fatal("expected error for oversized command line")
	}

	tooMany := strings.Repeat("echo hi\n", MaxBatchCommands+1)
	if _, err := ParseCommands(tooMany); err == nil {
		t.Fatal("expected error for exceeding max command count")
	}
}

// --- Batch Execution Tests ---

func TestRunBatchSingleShellAndReusedShellID(t *testing.T) {
	var createCount, deleteCount, cmdCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			createCount.Add(1)
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>BATCH-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			n := cmdCount.Add(1)
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-%d</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`, n)
		case strings.Contains(body, "shell/Receive"):
			exitCode := 0
			if strings.Contains(body, "CMD-2") {
				exitCode = 5
			}
			b64 := base64.StdEncoding.EncodeToString([]byte("ok\n"))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD">%s</rsp:Stream><rsp:CommandState CommandId="CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>%d</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, b64, exitCode)
		case strings.Contains(body, "transfer/Delete"):
			deleteCount.Add(1)
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 5*time.Second)
	client, err := winrm.NewClientWithParameters(ep, "u", "p", transport.BuildParameters(config.Defaults(), nil))
	if err != nil {
		t.Fatalf("NewClientWithParameters: %v", err)
	}

	var out, errBuf bytes.Buffer
	results, code, err := RunBatch(t.Context(), client, "", []string{"first", "second-fails", "third-skipped"}, true, &out, &errBuf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if code != 5 || len(results) != 2 {
		t.Fatalf("expected stop at cmd #2 with code 5, got code=%d len=%d", code, len(results))
	}
	if createCount.Load() != 1 || deleteCount.Load() != 1 {
		t.Fatalf("expected 1 CreateShell and 1 DeleteShell, got %d / %d", createCount.Load(), deleteCount.Load())
	}

	// Reused shell-id must not call CreateShell or DeleteShell.
	createCount.Store(0)
	deleteCount.Store(0)
	cmdCount.Store(0)
	_, _, err = RunBatch(t.Context(), client, "EXISTING-SHELL", []string{"first"}, true, &out, &errBuf)
	if err != nil {
		t.Fatalf("reused shell error: %v", err)
	}
	if createCount.Load() != 0 || deleteCount.Load() != 0 {
		t.Fatalf("reused shell must not create/delete, got %d / %d", createCount.Load(), deleteCount.Load())
	}

	// Pre-canceled context stops before dispatching any command.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmdCount.Store(0)
	res, _, err := RunBatchWithOptions(ctx, client, "EXISTING-SHELL", []string{"first"}, true, &out, &errBuf, 0, nil)
	if err == nil || len(res) != 0 || cmdCount.Load() != 0 {
		t.Fatalf("expected immediate cancel stop, got err=%v len=%d cmds=%d", err, len(res), cmdCount.Load())
	}
}

// --- Output Buffer Tests ---

func TestBatchLimitedBufferUTF8(t *testing.T) {
	lb := &transport.LimitedBuffer{Max: 3}
	if n, err := lb.Write([]byte("abé")); err != nil || n != 4 {
		t.Fatalf("unexpected write result: n=%d err=%v", n, err)
	}
	if !lb.Truncated || lb.Buf.String() != "ab" {
		t.Fatalf("expected clean UTF-8 cut, got truncated=%t data=%q", lb.Truncated, lb.Buf.String())
	}
}
