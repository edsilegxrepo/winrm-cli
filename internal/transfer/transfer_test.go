// Test strategy for streaming upload and download transfers.
//
// Verifies remote path validation, PowerShell Base64 UTF-8 literal escaping,
// envelope-aware chunk sizing, single-process uploads/downloads across both
// winrm.Client and RawClient paths, HTTP 503 retries, progress callbacks,
// SHA-256 verification, and overwrite/size/truncation/header-cap guards.
// Uses an in-process httptest.Server WS-Man SOAP mock and t.TempDir() isolation.
//
// Edge cases covered: 0-byte uploads, multi-chunk binary payloads containing
// NUL/high bytes/CRLF, path traversal rejection, single-Send 100 KiB upload,
// SHA-256 mismatch leaving destination untouched, oversized/truncated streams,
// and unbounded header rejection.
// Platform note: POSIX 0600 file-mode assertions are skipped on Windows.
package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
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
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	"github.com/masterzen/winrm"
)

// --- Validation & Chunk Sizing Tests ---

func TestValidateRemotePathAndSafeLiteral(t *testing.T) {
	if err := ValidateRemotePath(`C:\Temp\my file (1).txt`); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, bad := range []string{"", "   ", "a\x00b", "a\nb", "a\rb", "a\x1fb"} {
		if err := ValidateRemotePath(bad); err == nil {
			t.Fatalf("expected error for bad remote path %q", bad)
		}
	}

	lit := psUTF8Literal(`C:\Temp\'; Remove-Item -Recurse C:\; '`)
	if strings.Contains(lit, "Remove-Item") {
		t.Fatalf("raw path leaked into PowerShell literal: %s", lit)
	}
	if !strings.Contains(lit, "FromBase64String('") {
		t.Fatalf("expected base64 decoding expression, got: %s", lit)
	}
}

func TestChunkSizeForEnvelope(t *testing.T) {
	cases := []struct {
		env  int
		want int
	}{
		{0, RawChunkBytes},
		{-1, RawChunkBytes},
		{16384, MinRawChunkBytes},
		{20000, MinRawChunkBytes},
		{32768, 12 * 1024},
		{153600, 100 * 1024},
		{512000, MaxRawChunkBytes},
	}
	for _, tc := range cases {
		if got := ChunkSizeForEnvelope(tc.env); got != tc.want {
			t.Errorf("ChunkSizeForEnvelope(%d) = %d, want %d", tc.env, got, tc.want)
		}
	}
}

// --- WS-Man Streaming Mock Server ---

// extractSendStream decodes the <rsp:Stream Name="stdin"> Base64 content from a WS-Man Send body.
func extractSendStream(body string) (payload []byte, isEOF bool) {
	type streamEl struct {
		End   string `xml:"End,attr"`
		Value string `xml:",chardata"`
	}
	type sendEnv struct {
		Stream streamEl `xml:"Body>Send>Stream"`
	}
	var env sendEnv
	if err := xml.Unmarshal([]byte(body), &env); err != nil {
		return nil, false
	}
	isEOF = env.Stream.End == "true"
	raw := strings.TrimSpace(env.Stream.Value)
	if raw == "" {
		return nil, isEOF
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, isEOF
	}
	return decoded, isEOF
}

// streamMock simulates a single-shell WS-Man SOAP endpoint for upload and download tests.
type streamMock struct {
	server *httptest.Server
	client *winrm.Client

	mu           sync.Mutex
	cmdCount     int
	sendDataReqs int
	receivedBuf  bytes.Buffer
	eofSeen      bool
	eofCh        chan struct{}
	failCmdOnce  bool
	failSendOnce bool
	stdout       string
	stderr       string
	exitCode     int
}

// newStreamMock starts an httptest.Server backed by streamMock and configures a
// winrm.Client pointing at it. When waitEOF is true, Receive blocks until stdin EOF
// or Signal is received.
func newStreamMock(t *testing.T, waitEOF bool) *streamMock {
	t.Helper()
	m := &streamMock{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>TR-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Command"):
			m.mu.Lock()
			m.cmdCount++
			cur := m.cmdCount
			if m.failCmdOnce {
				m.failCmdOnce = false
				m.mu.Unlock()
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "transient 503")
				return
			}
			m.receivedBuf.Reset()
			m.eofSeen = false
			if waitEOF {
				m.eofCh = make(chan struct{})
			} else {
				m.eofCh = nil
			}
			m.mu.Unlock()
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>CMD-%d</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`, cur)
		case strings.Contains(body, "shell/Send"):
			m.mu.Lock()
			if m.failSendOnce {
				m.failSendOnce = false
				m.mu.Unlock()
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "transient send 503")
				return
			}
			data, isEOF := extractSendStream(body)
			if len(data) > 0 {
				m.sendDataReqs++
				m.receivedBuf.Write(data)
			}
			if isEOF && !m.eofSeen {
				m.eofSeen = true
				if m.eofCh != nil {
					close(m.eofCh)
				}
			}
			m.mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SendResponse</a:Action></s:Header><s:Body><rsp:SendResponse/></s:Body></s:Envelope>`)
		case strings.Contains(body, "shell/Signal"):
			m.mu.Lock()
			if m.eofCh != nil && !m.eofSeen {
				m.eofSeen = true
				close(m.eofCh)
			}
			m.mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		case strings.Contains(body, "shell/Receive"):
			m.mu.Lock()
			ch := m.eofCh
			m.mu.Unlock()
			if ch != nil {
				<-ch
			}
			m.mu.Lock()
			outB64 := base64.StdEncoding.EncodeToString([]byte(m.stdout))
			errB64 := base64.StdEncoding.EncodeToString([]byte(m.stderr))
			code := m.exitCode
			m.mu.Unlock()
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="CMD">%s</rsp:Stream><rsp:Stream Name="stderr" CommandId="CMD">%s</rsp:Stream><rsp:CommandState CommandId="CMD" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>%d</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, outB64, errB64, code)
		case strings.Contains(body, "transfer/Delete"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(m.server.Close)

	u, _ := url.Parse(m.server.URL)
	port, _ := strconv.Atoi(u.Port())
	ep := winrm.NewEndpoint(u.Hostname(), port, false, false, nil, nil, nil, 5*time.Second)
	client, err := winrm.NewClientWithParameters(ep, "u", "p", transport.BuildParameters(config.Defaults(), nil))
	if err != nil {
		t.Fatalf("NewClientWithParameters: %v", err)
	}
	m.client = client
	return m
}

// --- Upload Tests ---

func TestStreamingUploadSingleProcessAndGuards(t *testing.T) {
	dir := t.TempDir()
	// Payload spans > 1 chunk at EnvelopeSize=153600 (100 KiB raw chunks).
	payload := bytes.Repeat([]byte{0x00, 0xFF, 0x0A, 0x0D, 'X'}, 24000) // 120,000 raw binary bytes
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	if err := os.WriteFile(filepath.Join(dir, "in.bin"), payload, 0o600); err != nil {
		t.Fatalf("write in.bin: %v", err)
	}

	m := newStreamMock(t, true)
	m.stdout = wantSHA + "\r\n"

	var progDone, progTotal int64
	res, err := Upload(t.Context(), m.client, "in.bin", `C:\Temp\out.bin`, Options{
		LocalRoot:    dir,
		EnvelopeSize: 153600,
		Force:        true,
		Progress: func(done, total int64) {
			progDone, progTotal = done, total
		},
	})
	if err != nil {
		t.Fatalf("Upload error: %v", err)
	}
	if !res.Verified || res.SHA256 != wantSHA || res.Bytes != int64(len(payload)) || m.cmdCount != 1 {
		t.Fatalf("unexpected upload result: %+v cmdCount=%d", res, m.cmdCount)
	}
	if progDone != int64(len(payload)) || progTotal != int64(len(payload)) {
		t.Fatalf("unexpected progress: %d/%d", progDone, progTotal)
	}
	if !bytes.Equal(m.receivedBuf.Bytes(), payload) {
		t.Fatalf("raw uploaded bytes mismatch: got %d bytes, want %d bytes", m.receivedBuf.Len(), len(payload))
	}

	// Empty (0-byte) file upload succeeds.
	if err := os.WriteFile(filepath.Join(dir, "empty.bin"), nil, 0o600); err != nil {
		t.Fatalf("write empty.bin: %v", err)
	}
	emptySum := sha256.Sum256(nil)
	em := newStreamMock(t, true)
	em.stdout = hex.EncodeToString(emptySum[:]) + "\n"
	eres, err := Upload(t.Context(), em.client, "empty.bin", `C:\Temp\empty.bin`, Options{LocalRoot: dir})
	if err != nil || !eres.Verified || eres.Bytes != 0 || em.receivedBuf.Len() != 0 {
		t.Fatalf("empty upload failed: res=%+v err=%v len=%d", eres, err, em.receivedBuf.Len())
	}

	// Local traversal rejected.
	if _, err := Upload(t.Context(), m.client, "../escape.txt", `C:\Temp\out.txt`, Options{LocalRoot: dir}); err == nil {
		t.Fatal("expected traversal rejection")
	}

	// Remote PowerShell non-zero exit fails cleanly.
	fm := newStreamMock(t, false)
	fm.exitCode = 7
	fm.stderr = "SHA-256 verification failed: remote=0000"
	if _, err := Upload(t.Context(), fm.client, "in.bin", `C:\Temp\out.bin`, Options{LocalRoot: dir}); err == nil || !strings.Contains(err.Error(), "SHA-256 verification failed") {
		t.Fatalf("expected remote SHA-256 failure, got %v", err)
	}

	// Invalid --max-transfer-mb rejected.
	if err := ValidateMaxTransferMB(-1); err == nil {
		t.Fatal("expected error for negative --max-transfer-mb")
	}
	if err := ValidateMaxTransferMB(HardMaxTransferMB + 1); err == nil {
		t.Fatal("expected error for oversized --max-transfer-mb")
	}
}

func TestUpload100KiBUsesSingleSendRequest(t *testing.T) {
	dir := t.TempDir()
	chunkLen := ChunkSizeForEnvelope(153600) // 100 KiB
	payload := bytes.Repeat([]byte{0x01, 0x02, 0xFE, 0xFF}, chunkLen/4)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	if err := os.WriteFile(filepath.Join(dir, "100k.bin"), payload, 0o600); err != nil {
		t.Fatalf("write 100k.bin: %v", err)
	}

	m := newStreamMock(t, true)
	m.stdout = wantSHA + "\n"
	u, _ := url.Parse(m.server.URL)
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

	res, err := Upload(t.Context(), nil, "100k.bin", `C:\Temp\100k.bin`, Options{
		LocalRoot:    dir,
		EnvelopeSize: 153600,
		RawClient:    rc,
	})
	if err != nil {
		t.Fatalf("Upload(100k) failed: %v", err)
	}
	if !res.Verified || m.cmdCount != 1 || m.sendDataReqs != 1 {
		t.Fatalf("expected 1 cmd and 1 raw data Send POST, got cmdCount=%d sendDataReqs=%d res=%+v", m.cmdCount, m.sendDataReqs, res)
	}
	if !bytes.Equal(m.receivedBuf.Bytes(), payload) {
		t.Fatalf("uploaded 100 KiB raw payload mismatch: got %d bytes", m.receivedBuf.Len())
	}
}

// --- Retry Tests ---

func TestUploadAndDownloadRetries(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("retry-streaming-payload-\x00\xff-bytes")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	if err := os.WriteFile(filepath.Join(dir, "retry.bin"), payload, 0o600); err != nil {
		t.Fatalf("write retry.bin: %v", err)
	}

	// Upload retries on transient HTTP 503 during shell/Send.
	um := newStreamMock(t, true)
	um.failSendOnce = true
	um.stdout = wantSHA + "\n"
	res, err := Upload(t.Context(), um.client, "retry.bin", `C:\Temp\retry.bin`, Options{
		LocalRoot:    dir,
		EnvelopeSize: 153600,
		Retries:      2,
	})
	if err != nil {
		t.Fatalf("Upload retry after Send 503 failed: %v", err)
	}
	if !res.Verified || um.cmdCount != 2 || !bytes.Equal(um.receivedBuf.Bytes(), payload) {
		t.Fatalf("unexpected upload retry state: cmdCount=%d res=%+v len=%d", um.cmdCount, res, um.receivedBuf.Len())
	}

	// Download retries on transient HTTP 503 during shell/Command.
	dm := newStreamMock(t, false)
	dm.failCmdOnce = true
	dm.stdout = fmt.Sprintf("%d %s\n%s", len(payload), wantSHA, string(payload))
	dlRes, err := Download(t.Context(), dm.client, `C:\Temp\retry.bin`, "retry-dl.bin", Options{
		LocalRoot:    dir,
		EnvelopeSize: 153600,
		Retries:      2,
	})
	if err != nil {
		t.Fatalf("Download retry after Command 503 failed: %v", err)
	}
	if !dlRes.Verified || dm.cmdCount != 2 {
		t.Fatalf("expected 2 download attempts, got cmdCount=%d res=%+v", dm.cmdCount, dlRes)
	}
	got, err := os.ReadFile(filepath.Join(dir, "retry-dl.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("retried download mismatch: %q (%v)", got, err)
	}
}

// --- Download Verification & Guard Tests ---

func TestStreamingDownloadVerifiedAndGuards(t *testing.T) {
	dir := t.TempDir()
	// Include NUL, high bytes, CR, and LF to prove binary transparency.
	payload := []byte("hello\x00\xff\r\nworld from raw binary winrm-cli download")
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	dm := newStreamMock(t, false)
	dm.stdout = fmt.Sprintf("%d %s\n%s", len(payload), wantSHA, string(payload))

	var progDone, progTotal int64
	dlRes, err := Download(t.Context(), dm.client, `C:\Temp\out.bin`, "dl.bin", Options{
		LocalRoot: dir,
		Progress: func(done, total int64) {
			progDone, progTotal = done, total
		},
	})
	if err != nil {
		t.Fatalf("Download error: %v", err)
	}
	if !dlRes.Verified || dlRes.SHA256 != wantSHA || dlRes.Bytes != int64(len(payload)) || dm.cmdCount != 1 {
		t.Fatalf("unexpected download result: %+v cmdCount=%d", dlRes, dm.cmdCount)
	}
	if progDone != int64(len(payload)) || progTotal != int64(len(payload)) {
		t.Fatalf("unexpected download progress: %d/%d", progDone, progTotal)
	}
	gotBytes, err := os.ReadFile(filepath.Join(dir, "dl.bin"))
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded binary mismatch: %x (%v)", gotBytes, err)
	}
	dlInfo, err := os.Stat(filepath.Join(dir, "dl.bin"))
	if err != nil {
		t.Fatalf("stat downloaded file: %v", err)
	}
	if runtime.GOOS != "windows" && dlInfo.Mode().Perm() != 0o600 {
		t.Fatalf("downloaded file perm = %v, want 0600", dlInfo.Mode().Perm())
	}

	// Overwrite without --force refused.
	if _, err := Download(t.Context(), dm.client, `C:\Temp\out.bin`, "dl.bin", Options{LocalRoot: dir}); err == nil {
		t.Fatal("expected overwrite refusal without --force")
	}

	// Atomic overwrite with --force succeeds.
	if _, err := Download(t.Context(), dm.client, `C:\Temp\out.bin`, "dl.bin", Options{LocalRoot: dir, Force: true}); err != nil {
		t.Fatalf("Download(force=true) error: %v", err)
	}

	// SHA-256 mismatch leaves destination untouched.
	badSHA := newStreamMock(t, false)
	badSHA.stdout = fmt.Sprintf("%d %s\n%s", len(payload), strings.Repeat("a", 64), string(payload))
	if _, err := Download(t.Context(), badSHA.client, `C:\Temp\out.bin`, "should-not-exist.bin", Options{LocalRoot: dir}); err == nil || !strings.Contains(err.Error(), "SHA-256 verification failed") {
		t.Fatalf("expected download SHA-256 mismatch, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "should-not-exist.bin")); !os.IsNotExist(err) {
		t.Fatalf("expected mismatched download not to be written, stat err=%v", err)
	}

	// Oversized stream rejected.
	over := newStreamMock(t, false)
	over.stdout = fmt.Sprintf("4 %s\n%s", strings.Repeat("a", 64), "way-more-than-4-bytes")
	if _, err := Download(t.Context(), over.client, `C:\Temp\out.bin`, "over.bin", Options{LocalRoot: dir}); err == nil || !strings.Contains(err.Error(), "oversized data") {
		t.Fatalf("expected oversized stream rejection, got %v", err)
	}

	// Truncated stream rejected.
	short := newStreamMock(t, false)
	short.stdout = fmt.Sprintf("10 %s\nhi", strings.Repeat("a", 64))
	if _, err := Download(t.Context(), short.client, `C:\Temp\out.bin`, "short.bin", Options{LocalRoot: dir}); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("expected truncated stream rejection, got %v", err)
	}

	// Oversized header line without newline rejected.
	longHdr := newStreamMock(t, false)
	longHdr.stdout = strings.Repeat("A", 5000)
	if _, err := Download(t.Context(), longHdr.client, `C:\Temp\out.bin`, "hdr.bin", Options{LocalRoot: dir}); err == nil || !strings.Contains(err.Error(), "safety cap") {
		t.Fatalf("expected header cap rejection, got %v", err)
	}
}

// --- RawClient Transport Tests ---

func TestRawClientUploadAndDownload(t *testing.T) {
	dir := t.TempDir()
	payload := bytes.Repeat([]byte{0x00, 0x0A, 0x0D, 0x7F, 0x80, 0xFF}, 15000) // 90,000 raw bytes
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	if err := os.WriteFile(filepath.Join(dir, "raw.bin"), payload, 0o600); err != nil {
		t.Fatalf("write raw.bin: %v", err)
	}

	m := newStreamMock(t, false)
	m.stdout = wantSHA + "\n"
	u, _ := url.Parse(m.server.URL)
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

	res, err := Upload(t.Context(), nil, "raw.bin", `C:\Temp\raw.bin`, Options{
		LocalRoot:    dir,
		EnvelopeSize: 153600,
		Force:        true,
		RawClient:    rc,
	})
	if err != nil {
		t.Fatalf("RawClient Upload error: %v", err)
	}
	if !res.Verified || m.cmdCount != 1 || res.Bytes != int64(len(payload)) || !bytes.Equal(m.receivedBuf.Bytes(), payload) {
		t.Fatalf("unexpected RawClient Upload result: %+v cmdCount=%d len=%d", res, m.cmdCount, m.receivedBuf.Len())
	}

	// RawClient Download path.
	dm := newStreamMock(t, false)
	dm.stdout = fmt.Sprintf("%d %s\n%s", len(payload), wantSHA, string(payload))
	du, _ := url.Parse(dm.server.URL)
	dport, _ := strconv.Atoi(du.Port())
	dcfg := cfg
	dcfg.Host = du.Hostname()
	dcfg.Port = dport
	drc, err := transport.NewRawClient(dcfg)
	if err != nil {
		t.Fatalf("NewRawClient(dl): %v", err)
	}
	dlRes, err := Download(t.Context(), nil, `C:\Temp\raw.bin`, "raw-dl.bin", Options{
		LocalRoot:    dir,
		EnvelopeSize: 153600,
		Force:        true,
		RawClient:    drc,
	})
	if err != nil {
		t.Fatalf("RawClient Download error: %v", err)
	}
	if !dlRes.Verified || dm.cmdCount != 1 || dlRes.Bytes != int64(len(payload)) {
		t.Fatalf("unexpected RawClient Download result: %+v cmdCount=%d", dlRes, dm.cmdCount)
	}
	got, err := os.ReadFile(filepath.Join(dir, "raw-dl.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("RawClient downloaded file mismatch (%v)", err)
	}
}
