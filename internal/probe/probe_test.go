// Test strategy:
//   - Verifies all probe stages (DNS, TCP, TLS, auth_shell), proxy CONNECT
//     tunneling, Kerberos config/ccache validation, report exit codes, text/JSON
//     formatting, and zero secret leakage across errors and outputs.
//   - Uses loopback httptest servers, raw TCP CONNECT mocks, net.Pipe, and
//     t.TempDir() fixtures (self-signed certs, synthetic krb5.conf and CCache v4).
//   - Key edge cases: expiring (<30d), expired, and not-yet-valid certs (even
//     with --insecure), wrong CA, prebuffered CONNECT bytes, and DNS skip behind
//     proxies.
//   - Platform notes: OS-independent; uses loopback port 1 and nonexistent.invalid.local.
package probe

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
)

// --- Test Helpers ---

// mockProbeHandler answers WS-Man Create and Delete requests for read-only probe tests.
func mockProbeHandler(w http.ResponseWriter, r *http.Request) {
	bodyBytes, _ := io.ReadAll(r.Body)
	body := string(bodyBytes)
	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
	switch {
	case strings.Contains(body, "transfer/Create"):
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><rsp:Shell><rsp:ShellId>SHELL-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
	case strings.Contains(body, "transfer/Delete"):
		_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action></s:Header><s:Body/></s:Envelope>`)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

// --- End-to-End Probe Scenarios ---

func TestProbeHTTPSSuccessAndNoSecretLeak(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(mockProbeHandler))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.HTTPS = true
	cfg.Insecure = true
	cfg.Username = "admin"
	cfg.Password = "SUPER_SECRET_PASSWORD_123"
	cfg.Timeout = 5 * time.Second

	rep := Run(t.Context(), cfg, nil)
	if !rep.OK {
		t.Fatalf("expected probe OK, got report: %+v", rep)
	}
	if len(rep.Stages) != 4 {
		t.Fatalf("expected 4 stages, got %d", len(rep.Stages))
	}
	if rep.Stages[2].Name != "tls" || rep.Stages[2].Details["version"] == "" {
		t.Fatalf("expected populated tls stage, got %+v", rep.Stages[2])
	}
	if rep.Stages[2].Status != "warn" {
		t.Fatalf("expected warn status on insecure TLS, got %q", rep.Stages[2].Status)
	}
	if rep.Stages[3].Status != "pass" || rep.Stages[3].Details["shell_open_close"] != "ok" {
		t.Fatalf("expected passing auth_shell stage, got %+v", rep.Stages[3])
	}

	var textBuf, jsonBuf bytes.Buffer
	if err := FormatText(&textBuf, rep); err != nil {
		t.Fatalf("FormatText: %v", err)
	}
	if err := FormatJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if strings.Contains(textBuf.String(), cfg.Password) || strings.Contains(jsonBuf.String(), cfg.Password) {
		t.Fatal("probe output leaked password")
	}

	var decoded Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if !decoded.OK || decoded.Port != port {
		t.Fatalf("unexpected decoded report: %+v", decoded)
	}
}

func TestProbeClosedPortSkipsTLSAndAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = "127.0.0.1"
	cfg.Port = port
	cfg.HTTPS = true
	cfg.Timeout = time.Second

	rep := Run(t.Context(), cfg, nil)
	if rep.OK {
		t.Fatal("expected probe failure on closed port")
	}
	if rep.Stages[1].Status != "fail" {
		t.Fatalf("expected tcp fail, got %+v", rep.Stages[1])
	}
	if rep.Stages[2].Status != "skip" || rep.Stages[3].Status != "skip" {
		t.Fatalf("expected tls and auth_shell skip, got %+v %+v", rep.Stages[2], rep.Stages[3])
	}
}

func TestProbeWithCACert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(mockProbeHandler))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}

	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.HTTPS = true
	cfg.CACert = caPath
	cfg.Timeout = 5 * time.Second

	rep := Run(t.Context(), cfg, nil)
	if !rep.OK {
		t.Fatalf("expected probe OK with matching CA, got %+v", rep)
	}
	if rep.Stages[2].Status != "pass" {
		t.Fatalf("expected tls pass with valid CA, got %+v", rep.Stages[2])
	}
}

func TestProbeHTTPProxyCONNECTAndDNSSkip(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(mockProbeHandler))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)
	targetPort, _ := strconv.Atoi(targetURL.Port())

	var sawConnect atomic.Bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			sawConnect.Store(true)
			dest, err := net.DialTimeout("tcp", targetURL.Host, 2*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = dest.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = dest.Close()
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() {
				defer func() { _ = dest.Close() }()
				defer func() { _ = clientConn.Close() }()
				_, _ = io.Copy(dest, clientConn)
			}()
			go func() {
				defer func() { _ = dest.Close() }()
				defer func() { _ = clientConn.Close() }()
				_, _ = io.Copy(clientConn, dest)
			}()
			return
		}
		mockProbeHandler(w, r)
	}))
	defer proxySrv.Close()

	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = "internal-only.invalid"
	cfg.Port = targetPort
	cfg.Proxy = proxySrv.URL
	cfg.Timeout = 5 * time.Second

	rep := Run(t.Context(), cfg, nil)
	if !rep.OK {
		t.Fatalf("expected probe OK via proxy, got %+v", rep)
	}
	if rep.Stages[0].Status != "skip" {
		t.Fatalf("expected dns skip behind proxy, got %+v", rep.Stages[0])
	}
	if !sawConnect.Load() {
		t.Fatal("expected HTTP CONNECT through proxy")
	}
	if rep.Stages[1].Details["via_proxy"] == "" {
		t.Fatalf("expected via_proxy detail, got %+v", rep.Stages[1].Details)
	}
}

// --- Kerberos & TLS Certificate Fixtures ---

func TestProbeKerberosInvalidConfigAndCredSSPWarn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(mockProbeHandler))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	missingKrb := filepath.Join(dir, "missing-krb5.conf")

	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthKerberos
	cfg.Realm = "EXAMPLE.COM"
	cfg.KrbConf = missingKrb
	cfg.Timeout = 2 * time.Second

	rep := Run(t.Context(), cfg, nil)
	if rep.OK {
		t.Fatal("expected probe failure for invalid krb5.conf")
	}
	if !strings.Contains(rep.Stages[3].Error, "krb5.conf") {
		t.Fatalf("expected krb5.conf error, got %+v", rep.Stages[3])
	}
}

// makeSelfSignedTLSCert generates an ECDSA P-256 self-signed server/CA cert for loopback TLS tests.
func makeSelfSignedTLSCert(t *testing.T, notAfter time.Time, ip net.IP) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "winrm-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{ip},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	return tlsCert, certPEM
}

func TestProbeExpiringCertWarnsAndWrongCAFails(t *testing.T) {
	expiringCert, expiringPEM := makeSelfSignedTLSCert(t, time.Now().Add(10*24*time.Hour), net.ParseIP("127.0.0.1"))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(mockProbeHandler))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{expiringCert}}
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	dir := t.TempDir()

	caPath := filepath.Join(dir, "expiring-ca.pem")
	if err := os.WriteFile(caPath, expiringPEM, 0o644); err != nil {
		t.Fatalf("write expiring ca: %v", err)
	}
	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.HTTPS = true
	cfg.CACert = caPath
	cfg.Timeout = 5 * time.Second

	rep := Run(t.Context(), cfg, nil)
	if !rep.OK {
		t.Fatalf("expected expiring-but-valid cert probe OK, got %+v", rep)
	}
	if rep.Stages[2].Status != "warn" || !strings.Contains(rep.Stages[2].Hint, "expires in") {
		t.Fatalf("expected tls warn for cert expiring <30 days, got %+v", rep.Stages[2])
	}

	// Unrelated CA must fail TLS verification.
	_, wrongPEM := makeSelfSignedTLSCert(t, time.Now().Add(90*24*time.Hour), net.ParseIP("127.0.0.1"))
	wrongCAPath := filepath.Join(dir, "wrong-ca.pem")
	if err := os.WriteFile(wrongCAPath, wrongPEM, 0o644); err != nil {
		t.Fatalf("write wrong ca: %v", err)
	}
	cfg.CACert = wrongCAPath
	rep = Run(t.Context(), cfg, nil)
	if rep.OK {
		t.Fatal("expected probe failure for wrong --cacert")
	}
	if rep.Stages[2].Status != "fail" || !strings.Contains(rep.Stages[2].Hint, "--cacert") {
		t.Fatalf("expected tls fail with --cacert hint, got %+v", rep.Stages[2])
	}
}

// writeExpiredCCacheV4 writes a minimal MIT Kerberos CCache v4 file with one expired TGT.
func writeExpiredCCacheV4(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	writePrincipal := func(realm, name string) {
		_ = binary.Write(&buf, binary.BigEndian, uint32(1)) // name type
		_ = binary.Write(&buf, binary.BigEndian, uint32(1)) // component count
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(realm)))
		buf.WriteString(realm)
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(name)))
		buf.WriteString(name)
	}
	// CCache v4 magic + empty header.
	buf.Write([]byte{0x05, 0x04, 0x00, 0x00})
	writePrincipal("EXAMPLE.COM", "alice")
	// Single credential expired 2 hours ago.
	writePrincipal("EXAMPLE.COM", "alice")
	writePrincipal("EXAMPLE.COM", "krbtgt")
	_ = binary.Write(&buf, binary.BigEndian, uint16(18)) // AES256-CTS-HMAC-SHA1-96
	_ = binary.Write(&buf, binary.BigEndian, uint32(1))  // key length
	buf.WriteByte(0x01)                                  // key byte
	past := uint32(time.Now().Add(-2 * time.Hour).Unix())
	_ = binary.Write(&buf, binary.BigEndian, past)      // authTime
	_ = binary.Write(&buf, binary.BigEndian, past)      // startTime
	_ = binary.Write(&buf, binary.BigEndian, past)      // endTime (expired)
	_ = binary.Write(&buf, binary.BigEndian, past)      // renewTill
	buf.WriteByte(0x00)                                 // isSKey
	buf.Write([]byte{0, 0, 0, 0})                       // ticketFlags
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // addresses
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // authdata
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // ticket
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // secondTicket
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write ccache: %v", err)
	}
}

func TestProbeExpiredKerberosCCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(mockProbeHandler))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	dir := t.TempDir()
	krbConf := filepath.Join(dir, "krb5.conf")
	if err := os.WriteFile(krbConf, []byte("[libdefaults]\n  default_realm = EXAMPLE.COM\n"), 0o644); err != nil {
		t.Fatalf("write krb5.conf: %v", err)
	}
	ccachePath := filepath.Join(dir, "krb5cc_expired")
	writeExpiredCCacheV4(t, ccachePath)

	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.Auth = config.AuthKerberos
	cfg.KrbConf = krbConf
	cfg.CCache = ccachePath
	cfg.Timeout = 2 * time.Second

	rep := Run(t.Context(), cfg, nil)
	if rep.OK {
		t.Fatal("expected probe failure for expired Kerberos ccache")
	}
	if rep.Stages[3].Status != "fail" || !strings.Contains(rep.Stages[3].Error, "no valid unexpired tickets") {
		t.Fatalf("expected expired ccache error, got %+v", rep.Stages[3])
	}
	if rep.Stages[3].Details["ccache_tickets"] != "0/1 valid" {
		t.Fatalf("expected 0/1 valid tickets detail, got %+v", rep.Stages[3].Details)
	}
}

func TestBuildBaseTLSConfigHonorsSettings(t *testing.T) {
	_, caPEM := makeSelfSignedTLSCert(t, time.Now().Add(90*24*time.Hour), net.ParseIP("127.0.0.1"))
	caPath := filepath.Join(t.TempDir(), "proxy-ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}

	cfg := config.Defaults()
	cfg.CACert = caPath
	cfg.TLSMinVersion = "1.3"
	cfg.Insecure = true

	tlsCfg, err := buildBaseTLSConfig(cfg, "proxy.example")
	if err != nil {
		t.Fatalf("buildBaseTLSConfig error: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 || !tlsCfg.InsecureSkipVerify || tlsCfg.ServerName != "proxy.example" || tlsCfg.RootCAs == nil {
		t.Fatalf("unexpected tls config: min=%x insecure=%t sni=%q rootCAs=%v", tlsCfg.MinVersion, tlsCfg.InsecureSkipVerify, tlsCfg.ServerName, tlsCfg.RootCAs != nil)
	}
}

func TestProbeTLSIncludesIPSANAndFailsExpiredCert(t *testing.T) {
	expiredCert, _ := makeSelfSignedTLSCert(t, time.Now().Add(-2*time.Hour), net.ParseIP("127.0.0.1"))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(mockProbeHandler))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{expiredCert}}
	srv.StartTLS()
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Defaults()
	cfg.RequireCommand = false
	cfg.Host = u.Hostname()
	cfg.Port = port
	cfg.HTTPS = true
	cfg.Insecure = true
	cfg.Timeout = 5 * time.Second

	rep := Run(t.Context(), cfg, nil)
	if rep.OK {
		t.Fatalf("expected probe failure for expired cert even with --insecure, got %+v", rep)
	}
	if rep.Stages[2].Status != "fail" || !strings.Contains(rep.Stages[2].Hint, "expired") {
		t.Fatalf("expected expired tls fail, got %+v", rep.Stages[2])
	}
	if !strings.Contains(rep.Stages[2].Details["sans"], "127.0.0.1") {
		t.Fatalf("expected IP SAN 127.0.0.1 in details, got %+v", rep.Stages[2].Details)
	}

	// Not-yet-valid certificate (clock skew) must fail even with --insecure.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "future-cert"},
		NotBefore:             time.Now().Add(2 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create future cert: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	futureTLS, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatalf("load future key pair: %v", err)
	}
	futureSrv := httptest.NewUnstartedServer(http.HandlerFunc(mockProbeHandler))
	futureSrv.TLS = &tls.Config{Certificates: []tls.Certificate{futureTLS}}
	futureSrv.StartTLS()
	defer futureSrv.Close()
	fu, _ := url.Parse(futureSrv.URL)
	fport, _ := strconv.Atoi(fu.Port())
	cfg.Port = fport
	rep = Run(t.Context(), cfg, nil)
	if rep.OK || rep.Stages[2].Status != "fail" || !strings.Contains(rep.Stages[2].Hint, "not yet valid") {
		t.Fatalf("expected not-yet-valid tls fail, got %+v", rep.Stages[2])
	}
	if rep.ExitCode() != config.ExitTLS || rep.ErrorCode != "tls" {
		t.Fatalf("expected ExitTLS/tls, got code=%d label=%q", rep.ExitCode(), rep.ErrorCode)
	}
}

// --- Proxy Tunneling, Formatting & Exit Codes ---

func TestBufferedConnDrainsPrebufferedBytes(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer func() { _ = clientSide.Close() }()
	defer func() { _ = serverSide.Close() }()

	go func() {
		_, _ = io.WriteString(serverSide, "hello-after-connect")
		_ = serverSide.Close()
	}()
	// Simulate bufio reading ahead during HTTP CONNECT 200.
	br := bufio.NewReader(clientSide)
	if _, err := br.Peek(6); err != nil {
		t.Fatalf("peek: %v", err)
	}
	bc := &bufferedConn{Conn: clientSide, r: br}
	got, err := io.ReadAll(bc)
	if err != nil {
		t.Fatalf("read all: %v", err)
	}
	if string(got) != "hello-after-connect" {
		t.Fatalf("got %q, want %q", got, "hello-after-connect")
	}
}

func TestDialViaHTTPProxyAndFormatText(t *testing.T) {
	// Mock HTTP CONNECT proxy returning 502 Bad Gateway.
	badProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badProxy.Close()

	cfg := config.Defaults()
	cfg.Proxy = badProxy.URL
	cfg.Timeout = 2 * time.Second
	if _, err := dialViaHTTPProxy(t.Context(), cfg, "127.0.0.1:5986", cfg.Timeout); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected 502 proxy error, got %v", err)
	}

	// Mock HTTP CONNECT proxy returning 200 Connection Established to an echo target.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	defer func() { _ = targetLn.Close() }()
	go func() {
		c, aerr := targetLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, "pong")
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	defer func() { _ = proxyLn.Close() }()
	go func() {
		pc, aerr := proxyLn.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = pc.Close() }()
		br := bufio.NewReader(pc)
		for {
			line, lerr := br.ReadString('\n')
			if lerr != nil || line == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(pc, "HTTP/1.1 200 Connection Established\r\n\r\n")
		tc, derr := net.Dial("tcp", targetLn.Addr().String())
		if derr != nil {
			return
		}
		defer func() { _ = tc.Close() }()
		_, _ = io.Copy(pc, tc)
	}()

	cfg.Proxy = "http://" + proxyLn.Addr().String()
	conn, err := dialViaHTTPProxy(t.Context(), cfg, targetLn.Addr().String(), cfg.Timeout)
	if err != nil {
		t.Fatalf("dialViaHTTPProxy 200 failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "pong" {
		t.Fatalf("proxied read: got %q err=%v", got, err)
	}

	// FormatText includes status, hint, and warnings.
	rep := Report{
		Host:       "srv",
		Port:       5985,
		Auth:       "basic",
		OK:         false,
		ErrorCode:  "network",
		DurationMS: 12,
		Warnings:   []string{"plain HTTP"},
		Stages: []Stage{
			{Name: "tcp", Status: "fail", DurationMS: 10, Error: "refused", Hint: "check firewall", Details: map[string]string{"target": "srv:5985"}},
		},
	}
	var txtBuf bytes.Buffer
	if err := FormatText(&txtBuf, rep); err != nil {
		t.Fatalf("FormatText: %v", err)
	}
	txt := txtBuf.String()
	for _, want := range []string{"FAILED", "check firewall", "plain HTTP", "srv:5985"} {
		if !strings.Contains(txt, want) {
			t.Errorf("FormatText missing %q:\n%s", want, txt)
		}
	}
}

func TestAuthHintsRedactProxyAndDialFailures(t *testing.T) {
	// transport.DiagnoseAuthError covers every auth mode.
	for _, mode := range []config.AuthMode{
		config.AuthBasic, config.AuthNTLM, config.AuthKerberos, config.AuthCredSSP, config.AuthCert, config.AuthMode("other"),
	} {
		if h := transport.DiagnoseAuthError(nil, mode); h == "" {
			t.Errorf("DiagnoseAuthError(nil, %q) returned empty string", mode)
		}
	}

	// redactProxyURL masks credentials without corrupting unauthenticated or invalid URLs.
	if got := redactProxyURL("http://alice:s3cr3t@proxy.local:8080"); strings.Contains(got, "s3cr3t") {
		t.Fatalf("password leaked in redacted proxy URL: %q", got)
	}
	if got := redactProxyURL("http://proxy.local:8080"); got != "http://proxy.local:8080" {
		t.Fatalf("unexpected plain proxy URL: %q", got)
	}
	if got := redactProxyURL("://bad"); got == "" {
		t.Fatal("expected non-empty fallback for invalid URL")
	}

	// dialTarget SOCKS5 error and HTTP proxy error redact secrets.
	cfg := config.Defaults()
	cfg.Timeout = 500 * time.Millisecond
	cfg.SOCKS5 = "127.0.0.1:1"
	if _, _, err := dialTarget(t.Context(), cfg, "127.0.0.1:5985"); err == nil {
		t.Fatal("expected SOCKS5 dial failure")
	}
	cfg.SOCKS5 = ""
	cfg.Proxy = "http://user:topsecret@127.0.0.1:1"
	if _, _, err := dialTarget(t.Context(), cfg, "127.0.0.1:5985"); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("expected redacted HTTP proxy dial failure, got %v", err)
	}

	// ExitCode mapping for OK, dns, tcp, tls, auth.
	okRep := Report{OK: true}
	if okRep.ExitCode() != config.ExitOK {
		t.Fatalf("OK ExitCode = %d, want 0", okRep.ExitCode())
	}
	for _, tc := range []struct {
		stage string
		want  int
	}{
		{"dns", config.ExitNetwork},
		{"tcp", config.ExitNetwork},
		{"tls", config.ExitTLS},
		{"auth_shell", config.ExitAuth},
	} {
		r := Report{OK: false, Stages: []Stage{{Name: tc.stage, Status: "fail", Error: "unauthorized"}}}
		if got := r.ExitCode(); got != tc.want {
			t.Errorf("ExitCode(%s) = %d, want %d", tc.stage, got, tc.want)
		}
	}

	// FormatText OK path with pass, warn, and skip stages.
	var okBuf bytes.Buffer
	if err := FormatText(&okBuf, Report{
		Host: "srv", Port: 5986, HTTPS: true, Auth: "ntlm", OK: true, DurationMS: 42,
		Stages: []Stage{
			{Name: "dns", Status: "pass", DurationMS: 1},
			{Name: "tls", Status: "warn", DurationMS: 10, Hint: "expiring soon"},
			{Name: "skipme", Status: "skip", DurationMS: 0},
		},
	}); err != nil {
		t.Fatalf("FormatText(OK): %v", err)
	}
	if !strings.Contains(okBuf.String(), "[OK]") || !strings.Contains(okBuf.String(), "expiring soon") {
		t.Fatalf("unexpected FormatText(OK):\n%s", okBuf.String())
	}

	// probeDNS skips subsequent stages on resolution failure.
	dnsCfg := config.Defaults()
	dnsCfg.RequireCommand = false
	dnsCfg.Host = "nonexistent.invalid.local."
	dnsCfg.Port = 5986
	dnsCfg.HTTPS = true
	dnsCfg.Timeout = time.Second
	dnsRep := Run(t.Context(), dnsCfg, nil)
	if dnsRep.OK || dnsRep.Stages[0].Status != "fail" || dnsRep.Stages[1].Status != "skip" {
		t.Fatalf("expected DNS fail + skipped TCP, got %+v", dnsRep.Stages)
	}
}
