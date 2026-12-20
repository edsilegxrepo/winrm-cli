// Test strategy for parallel range downloads.
//
// Verifies download concurrency validation, multi-worker byte-range reassembly
// with non-even remainders, transient HTTP 503 retries on individual range
// commands, aggregate progress reporting, SHA-256 mismatch rejection without
// committing the destination file, worker error handling (overflow, truncation,
// non-zero exit), remote Signal cancellation on overflow, and debug stats logs.
// Uses an in-process httptest.Server WS-Man mock that decodes PowerShell
// -EncodedCommand UTF-16LE range scripts, isolated with t.TempDir().
//
// Platform note: POSIX 0600 file-mode assertions are skipped on Windows.
package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
)

// --- Concurrency Validation Tests ---

func TestValidateDownloadConcurrency(t *testing.T) {
	for _, ok := range []int{0, 1, 4, MaxDownloadConcurrency} {
		if err := ValidateDownloadConcurrency(ok); err != nil {
			t.Errorf("ValidateDownloadConcurrency(%d) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []int{-1, MaxDownloadConcurrency + 1} {
		if err := ValidateDownloadConcurrency(bad); err == nil {
			t.Errorf("ValidateDownloadConcurrency(%d) expected error", bad)
		}
	}
}

// --- Parallel Range Mock Helpers ---

// decodeEncodedCommand extracts and decodes the UTF-16LE PowerShell script from a
// WS-Man shell/Command SOAP body containing -EncodedCommand.
func decodeEncodedCommand(t *testing.T, soapBody string) string {
	t.Helper()
	re := regexp.MustCompile(`-EncodedCommand ([A-Za-z0-9+/=]+)`)
	m := re.FindStringSubmatch(soapBody)
	if len(m) != 2 {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatalf("decode -EncodedCommand: %v", err)
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u16))
}

// newParallelRangeMock starts an httptest.Server that serves metadata headers and
// byte-range slices parsed from PowerShell Seek/rem scripts, optionally overriding
// the advertised SHA-256 digest or injecting one transient HTTP 503 on a range command.
func newParallelRangeMock(t *testing.T, payload []byte, overrideSHA string, failOnceRange bool) (*httptest.Server, *int) {
	t.Helper()
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	if overrideSHA != "" {
		sha = overrideSHA
	}
	seekRe := regexp.MustCompile(`\.Seek\((\d+),`)
	remRe := regexp.MustCompile(`\$rem=\[int64\](\d+)`)

	var (
		mu          sync.Mutex
		nextID      int
		cmdPayloads = make(map[string][]byte)
		failedOnce  bool
		rangeCmds   int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			mu.Lock()
			nextID++
			sid := fmt.Sprintf("SH-%d", nextID)
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>%s</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`, sid)
		case strings.Contains(body, "shell/Command"):
			ps := decodeEncodedCommand(t, body)
			mu.Lock()
			nextID++
			cid := fmt.Sprintf("CMD-%d", nextID)
			if strings.Contains(ps, "$rem=[int64]") {
				rangeCmds++
				sm := seekRe.FindStringSubmatch(ps)
				rm := remRe.FindStringSubmatch(ps)
				off, _ := strconv.ParseInt(sm[1], 10, 64)
				length, _ := strconv.ParseInt(rm[1], 10, 64)
				if failOnceRange && !failedOnce {
					failedOnce = true
					mu.Unlock()
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, "transient 503")
					return
				}
				cmdPayloads[cid] = payload[off : off+length]
			} else {
				cmdPayloads[cid] = []byte(fmt.Sprintf("%d %s\n", len(payload), sha))
			}
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>%s</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`, cid)
		case strings.Contains(body, "shell/Receive"):
			cidRe := regexp.MustCompile(`CommandId="([^"]+)"`)
			cm := cidRe.FindStringSubmatch(body)
			cid := cm[1]
			mu.Lock()
			out := cmdPayloads[cid]
			mu.Unlock()
			outB64 := base64.StdEncoding.EncodeToString(out)
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="%s">%s</rsp:Stream><rsp:CommandState CommandId="%s" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, cid, outB64, cid)
		case strings.Contains(body, "shell/Signal"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &rangeCmds
}

// --- Parallel Download & Retry Tests ---

func TestParallelDownloadVerifiedAndRetry(t *testing.T) {
	dir := t.TempDir()
	// 2 MiB + 13 bytes (non-evenly divisible to test remainder distribution across workers).
	payload := make([]byte, 2*1024*1024+13)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	srv, rangeCmds := newParallelRangeMock(t, payload, "", true)
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := config.Defaults()
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthBasic
	cfg.Username = "u"
	cfg.Password = "p"
	cfg.Timeout = 5 * time.Second

	var lastDone, lastTotal int64
	var pmu sync.Mutex
	res, err := Download(t.Context(), nil, `C:\Temp\big.bin`, "par.bin", Options{
		LocalRoot:     dir,
		MaxTransferMB: 10,
		Concurrency:   4,
		Retries:       2,
		NewRawClient:  func() (*transport.RawClient, error) { return transport.NewRawClient(cfg) },
		Progress: func(done, total int64) {
			pmu.Lock()
			lastDone, lastTotal = done, total
			pmu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("parallel Download failed: %v", err)
	}
	if !res.Verified || res.SHA256 != wantSHA || res.Bytes != int64(len(payload)) {
		t.Fatalf("unexpected parallel Download result: %+v", res)
	}
	if *rangeCmds != 5 { // 4 workers + 1 transient retry
		t.Fatalf("expected 5 range commands (4 workers + 1 retry), got %d", *rangeCmds)
	}
	if lastDone != int64(len(payload)) || lastTotal != int64(len(payload)) {
		t.Fatalf("unexpected final progress: %d/%d", lastDone, lastTotal)
	}
	got, err := os.ReadFile(filepath.Join(dir, "par.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("parallel downloaded bytes mismatch (%v)", err)
	}
	info, err := os.Stat(filepath.Join(dir, "par.bin"))
	if err != nil {
		t.Fatalf("stat parallel downloaded file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("parallel downloaded perm = %v, want 0600", info.Mode().Perm())
	}

	// SHA-256 mismatch rejects commit and leaves no destination file.
	badSrv, _ := newParallelRangeMock(t, payload, strings.Repeat("0", 64), false)
	bu, _ := url.Parse(badSrv.URL)
	bport, _ := strconv.Atoi(bu.Port())
	bcfg := cfg
	bcfg.Host = bu.Hostname()
	bcfg.Port = bport
	if _, err := Download(t.Context(), nil, `C:\Temp\big.bin`, "par-bad.bin", Options{
		LocalRoot:     dir,
		MaxTransferMB: 10,
		Concurrency:   4,
		NewRawClient:  func() (*transport.RawClient, error) { return transport.NewRawClient(bcfg) },
	}); err == nil || !strings.Contains(err.Error(), "SHA-256 verification failed") {
		t.Fatalf("expected SHA-256 mismatch, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "par-bad.bin")); !os.IsNotExist(err) {
		t.Fatalf("expected mismatched parallel download not to be written, stat err=%v", err)
	}
}

// --- Worker Error & Logging Tests ---

func TestParallelDownloadWorkerErrorsAndLogger(t *testing.T) {
	dir := t.TempDir()
	payload := bytes.Repeat([]byte{0x11, 0x22, 0x33, 0x44}, 300*1024) // 1.2 MiB (>= 1 MiB threshold)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Range overflow must trigger rc.Signal and abort cleanly.
	makeModeSrv := func(mode string) (*httptest.Server, *int) {
		seekRe := regexp.MustCompile(`\.Seek\((\d+),`)
		remRe := regexp.MustCompile(`\$rem=\[int64\](\d+)`)
		var (
			mu         sync.Mutex
			nextID     int
			cmdData    = make(map[string][]byte)
			cmdCode    = make(map[string]int)
			cmdErr     = make(map[string]string)
			signalHits int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bodyBytes, _ := io.ReadAll(r.Body)
			body := string(bodyBytes)
			w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
			switch {
			case strings.Contains(body, "transfer/Create"):
				mu.Lock()
				nextID++
				sid := fmt.Sprintf("SH-%d", nextID)
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>%s</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`, sid)
			case strings.Contains(body, "shell/Command"):
				ps := decodeEncodedCommand(t, body)
				mu.Lock()
				nextID++
				cid := fmt.Sprintf("CMD-%d", nextID)
				if strings.Contains(ps, "$rem=[int64]") {
					sm := seekRe.FindStringSubmatch(ps)
					rm := remRe.FindStringSubmatch(ps)
					off, _ := strconv.ParseInt(sm[1], 10, 64)
					length, _ := strconv.ParseInt(rm[1], 10, 64)
					switch mode {
					case "overflow":
						cmdData[cid] = append(bytes.Clone(payload[off:off+length]), 0x99)
					case "truncated":
						cmdData[cid] = payload[off : off+length-10]
					case "exitfail":
						cmdCode[cid] = 5
						cmdErr[cid] = "range read denied"
					}
				} else {
					cmdData[cid] = []byte(fmt.Sprintf("%d %s\n", len(payload), wantSHA))
				}
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>%s</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`, cid)
			case strings.Contains(body, "shell/Receive"):
				cidRe := regexp.MustCompile(`CommandId="([^"]+)"`)
				cid := cidRe.FindStringSubmatch(body)[1]
				mu.Lock()
				out := base64.StdEncoding.EncodeToString(cmdData[cid])
				errB64 := base64.StdEncoding.EncodeToString([]byte(cmdErr[cid]))
				code := cmdCode[cid]
				mu.Unlock()
				_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="%s">%s</rsp:Stream><rsp:Stream Name="stderr" CommandId="%s">%s</rsp:Stream><rsp:CommandState CommandId="%s" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>%d</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, cid, out, cid, errB64, cid, code)
			case strings.Contains(body, "shell/Signal"):
				mu.Lock()
				signalHits++
				mu.Unlock()
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
			case strings.Contains(body, "transfer/Delete"):
				_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
			}
		}))
		t.Cleanup(srv.Close)
		return srv, &signalHits
	}

	for _, tc := range []struct {
		mode string
		want string
	}{
		{"overflow", "overflow"},
		{"truncated", "truncated range"},
		{"exitfail", "range read denied"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			srv, signals := makeModeSrv(tc.mode)
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())
			cfg := config.Defaults()
			cfg.Host = u.Hostname()
			cfg.Port = port
			cfg.Auth = config.AuthBasic
			cfg.Username = "u"
			cfg.Password = "p"
			cfg.Timeout = 5 * time.Second
			logBuf.Reset()
			_, err := Download(t.Context(), nil, `C:\Temp\big.bin`, tc.mode+".bin", Options{
				LocalRoot:    dir,
				Concurrency:  4,
				Logger:       logger,
				NewRawClient: func() (*transport.RawClient, error) { return transport.NewRawClient(cfg) },
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: expected %q error, got %v", tc.mode, tc.want, err)
			}
			if tc.mode == "overflow" && *signals == 0 {
				t.Fatal("expected rc.Signal on rangeWriter overflow")
			}
			if !strings.Contains(logBuf.String(), "parallel download receive stats") {
				t.Fatalf("expected debug stats log, got %q", logBuf.String())
			}
		})
	}
}
