// Test strategy:
//   - Verifies LimitedBuffer UTF-8-safe truncation/draining, RawClient full
//     WS-Man RPC lifecycle and error wrapping, and Run/RunOnShellStdinStrict
//     behavior including shell reuse and strict stdin error propagation.
//   - Uses an in-process httptest.Server emulating SOAP WS-Man endpoints and
//     t.TempDir() for missing-CA error checks; no external network access.
//   - Key edge cases: multi-byte emoji/euro boundary cuts, invalid continuation
//     bytes, HTTP 503 on first Send, and NTLM/CredSSP client construction.
//   - Platform notes: OS-independent.
package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
)

// --- LimitedBuffer ---

func TestLimitedBufferWriteEdgeCases(t *testing.T) {
	// Unlimited when Max <= 0.
	unlim := &LimitedBuffer{Max: 0}
	if n, err := unlim.Write([]byte("hello world")); err != nil || n != 11 || unlim.Truncated || unlim.Buf.String() != "hello world" {
		t.Fatalf("unlimited: n=%d err=%v trunc=%t data=%q", n, err, unlim.Truncated, unlim.Buf.String())
	}

	cases := []struct {
		name string
		max  int
		in   string
		want string
	}{
		{"ascii-cut", 5, "abcdefg", "abcde"},
		{"emoji-cut-1", 2, "a😀z", "a"},
		{"emoji-cut-2", 3, "a😀z", "a"},
		{"emoji-cut-3", 4, "a😀z", "a"},
		{"emoji-exact", 5, "a😀z", "a😀"},
		{"euro-cut-1", 2, "x€y", "x"},
		{"euro-cut-2", 3, "x€y", "x"},
		{"euro-exact", 4, "x€y", "x€"},
		{"invalid-cont", 5, "\x80\x80\x80\x80\x80\x80", "\x80\x80\x80\x80\x80"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lb := &LimitedBuffer{Max: tc.max}
			if n, err := lb.Write([]byte(tc.in)); err != nil || n != len(tc.in) {
				t.Fatalf("Write: got n=%d err=%v", n, err)
			}
			if !lb.Truncated || lb.Buf.String() != tc.want {
				t.Fatalf("got trunc=%t data=%q, want true %q", lb.Truncated, lb.Buf.String(), tc.want)
			}
			// Subsequent writes drain without error.
			if n, err := lb.Write([]byte("extra")); err != nil || n != 5 {
				t.Fatalf("drain Write: got n=%d err=%v", n, err)
			}
		})
	}
}

// --- Mock WS-Man Server ---

// newRawMockServer serves minimal WS-Man SOAP responses and optionally fails
// the first shell/Send call with HTTP 503 to verify error surfacing.
func newRawMockServer(t *testing.T, failSendOnce bool) (*httptest.Server, *int) {
	t.Helper()
	var (
		mu         sync.Mutex
		signalHits int
		sendFailed bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>RAW-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Send"):
			mu.Lock()
			if failSendOnce && !sendFailed {
				sendFailed = true
				mu.Unlock()
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "send 503")
				return
			}
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SendResponse</a:Action></s:Header><s:Body><rsp:SendResponse/></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			mu.Lock()
			failed := sendFailed
			mu.Unlock()
			if failed {
				time.Sleep(15 * time.Millisecond)
			}
			outB64 := base64.StdEncoding.EncodeToString([]byte("raw-ok\n"))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD-1">%s</rsp:Stream><rsp:CommandState CommandId="CMD-1" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, outB64)
		case strings.Contains(body, "shell/Signal"):
			mu.Lock()
			signalHits++
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &signalHits
}

// --- RawClient & Strict Stdin ---

func TestRawClientLifecycleAndErrors(t *testing.T) {
	srv, signals := newRawMockServer(t, true)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Defaults()
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthBasic
	cfg.Username = "u"
	cfg.Password = "p"
	cfg.Timeout = 5 * time.Second

	rc, err := NewRawClient(cfg)
	if err != nil {
		t.Fatalf("NewRawClient(basic): %v", err)
	}
	sid, err := rc.OpenShell()
	if err != nil || sid != "RAW-1" {
		t.Fatalf("OpenShell: sid=%q err=%v", sid, err)
	}
	cid, err := rc.Execute(sid, "hostname")
	if err != nil || cid != "CMD-1" {
		t.Fatalf("Execute: cid=%q err=%v", cid, err)
	}
	// First Send returns HTTP 503 wrapped cleanly.
	if err := rc.Send(sid, cid, []byte("hi"), false); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected 503 error on Send, got %v", err)
	}
	if err := rc.Send(sid, cid, []byte("hi"), true); err != nil {
		t.Fatalf("second Send: %v", err)
	}
	var out, errb bytes.Buffer
	done, code, err := rc.Receive(sid, cid, &out, &errb)
	if err != nil || !done || code != 0 || out.String() != "raw-ok\n" {
		t.Fatalf("Receive: done=%t code=%d out=%q err=%v", done, code, out.String(), err)
	}
	if err := rc.Signal(sid, cid); err != nil || *signals != 1 {
		t.Fatalf("Signal: signals=%d err=%v", *signals, err)
	}
	if err := rc.DeleteShell(sid); err != nil {
		t.Fatalf("DeleteShell: %v", err)
	}

	// NTLM and CredSSP construct cleanly without contacting the server.
	cfg.Auth = config.AuthNTLM
	if _, err := NewRawClient(cfg); err != nil {
		t.Fatalf("NewRawClient(ntlm): %v", err)
	}
	cfg.Auth = config.AuthCredSSP
	if _, err := NewRawClient(cfg); err != nil {
		t.Fatalf("NewRawClient(credssp): %v", err)
	}
	// Error branches: missing CA file and unsupported auth mode.
	cfg.Auth = config.AuthBasic
	cfg.CACert = filepath.Join(t.TempDir(), "missing-ca.pem")
	if _, err := NewRawClient(cfg); err == nil {
		t.Fatal("expected missing CA error")
	}
	cfg.CACert = ""
	cfg.Auth = config.AuthMode("bogus")
	if _, err := NewRawClient(cfg); err == nil {
		t.Fatal("expected unsupported auth error")
	}
}

func TestNewClientRunAndStrictStdin(t *testing.T) {
	srv, _ := newRawMockServer(t, false)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Defaults()
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthBasic
	cfg.Username = "u"
	cfg.Password = "p"
	cfg.Command = "hostname"
	cfg.Timeout = 5 * time.Second
	cfg.CmdTimeout = 3 * time.Second
	cfg.Debug = true

	var out, errb bytes.Buffer
	code, err := Run(t.Context(), cfg, strings.NewReader("in"), false, &out, &errb, nil)
	if err != nil || code != 0 || out.String() != "raw-ok\n" {
		t.Fatalf("Run: code=%d out=%q err=%v", code, out.String(), err)
	}

	// Shell reuse path (--shell-id).
	cfg.ShellID = "RAW-REUSE"
	out.Reset()
	code, err = Run(t.Context(), cfg, nil, true, &out, &errb, nil)
	if err != nil || code != 0 || out.String() != "raw-ok\n" {
		t.Fatalf("Run(shell-id): code=%d out=%q err=%v", code, out.String(), err)
	}

	// RunOnShellStdinStrict surfaces Send error when transport fails.
	failSrv, _ := newRawMockServer(t, true)
	fu, _ := url.Parse(failSrv.URL)
	fport, _ := strconv.Atoi(fu.Port())
	fcfg := config.Defaults()
	fcfg.Host = fu.Hostname()
	fcfg.Port = fport
	fcfg.Auth = config.AuthBasic
	fcfg.Username = "u"
	fcfg.Password = "p"
	fcfg.Timeout = 5 * time.Second

	client, _, err := NewClient(fcfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	sh, err := client.CreateShell()
	if err != nil {
		t.Fatalf("CreateShell: %v", err)
	}
	out.Reset()
	errb.Reset()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := RunOnShellStdinStrict(ctx, sh, "cat", nil, strings.NewReader("payload"), &out, &errb); err == nil || !strings.Contains(err.Error(), "stdin transfer") {
		t.Fatalf("expected stdin transfer error, got %v", err)
	}
	_ = sh.Close()
}
