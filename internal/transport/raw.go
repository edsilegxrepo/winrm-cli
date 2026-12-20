// raw.go provides RawClient, a synchronous WS-Man SOAP client backed by a single
// winrm.Transporter for callers that need direct shell/Send/Receive control
// without background Receive goroutine contention.
package transport

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"

	"github.com/edsilegxrepo/winrm-cli/internal/config"
	"github.com/masterzen/winrm"
)

// --- Client Type & Constructor ---

// RawClient issues synchronous WS-Man SOAP RPCs on a single winrm.Transporter.
// Using it for streaming uploads avoids contention with a background Receive goroutine
// on single-connection transports (winrm.ClientNTLM sets MaxConnsPerHost = 1) and
// surfaces real HTTP errors instead of winrm's shadowed io.ErrShortWrite.
type RawClient struct {
	client *winrm.Client
	http   winrm.Transporter
	url    string
	params *winrm.Parameters
}

// NewRawClient constructs a RawClient configured identically to NewClient(cfg),
// creating a single underlying winrm.Transporter (no discarded duplicate transport).
func NewRawClient(cfg config.Config) (*RawClient, error) {
	ep, err := BuildEndpoint(cfg)
	if err != nil {
		return nil, err
	}
	decorator, err := BuildDecorator(cfg)
	if err != nil {
		return nil, err
	}
	var tr winrm.Transporter
	if decorator != nil {
		tr = decorator()
	} else {
		// Basic auth fallback when BuildDecorator returns nil.
		tr = winrm.NewClientWithDial(nil)
	}
	if tr == nil {
		return nil, fmt.Errorf("failed to construct WinRM transporter for auth mode %q", cfg.Auth)
	}
	// Reuse the single transporter via the decorator so winrm shares the same
	// auth/connection state across RawClient calls.
	params := BuildParameters(cfg, func() winrm.Transporter { return tr })
	client, err := winrm.NewClientWithParameters(ep, cfg.Username, cfg.Password, params)
	if err != nil {
		return nil, fmt.Errorf("initialize raw WinRM client: %w", err)
	}
	u := &url.URL{
		Scheme: cfg.EffectiveProto(),
		Host:   net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.EffectivePort())),
		Path:   "/wsman",
	}
	return &RawClient{
		client: client,
		http:   tr,
		url:    u.String(),
		params: params,
	}, nil
}

// --- WS-Man SOAP Operations ---

// OpenShell creates a remote WS-Man shell and returns its shell ID.
func (r *RawClient) OpenShell() (string, error) {
	req := winrm.NewOpenShellRequest(r.url, r.params)
	defer req.Free()
	resp, err := r.http.Post(r.client, req)
	if err != nil {
		return "", wrapWinRMError("create shell", err)
	}
	return winrm.ParseOpenShellResponse(resp)
}

// Execute starts cmd on shellID and returns the command ID.
func (r *RawClient) Execute(shellID, cmd string) (string, error) {
	req := winrm.NewExecuteCommandRequest(r.url, shellID, cmd, nil, r.params)
	defer req.Free()
	resp, err := r.http.Post(r.client, req)
	if err != nil {
		return "", wrapWinRMError("execute command", err)
	}
	return winrm.ParseExecuteCommandResponse(resp)
}

// Send transmits stdin bytes (and optional EOF marker) to commandID.
func (r *RawClient) Send(shellID, commandID string, data []byte, eof bool) error {
	req := winrm.NewSendInputRequest(r.url, shellID, commandID, data, eof, r.params)
	defer req.Free()
	if _, err := r.http.Post(r.client, req); err != nil {
		return wrapWinRMError("send stdin", err)
	}
	return nil
}

// Receive fetches one batch of stdout/stderr for commandID.
func (r *RawClient) Receive(shellID, commandID string, stdout, stderr io.Writer) (finished bool, exitCode int, err error) {
	req := winrm.NewGetOutputRequest(r.url, shellID, commandID, "stdout stderr", r.params)
	defer req.Free()
	resp, err := r.http.Post(r.client, req)
	if err != nil {
		return false, 0, wrapWinRMError("receive output", err)
	}
	return winrm.ParseSlurpOutputErrResponse(resp, stdout, stderr)
}

// Signal terminates commandID on shellID.
func (r *RawClient) Signal(shellID, commandID string) error {
	req := winrm.NewSignalRequest(r.url, shellID, commandID, r.params)
	defer req.Free()
	if _, err := r.http.Post(r.client, req); err != nil {
		return wrapWinRMError("signal command", err)
	}
	return nil
}

// DeleteShell closes shellID on the remote host.
func (r *RawClient) DeleteShell(shellID string) error {
	req := winrm.NewDeleteShellRequest(r.url, shellID, r.params)
	defer req.Free()
	if _, err := r.http.Post(r.client, req); err != nil {
		return wrapWinRMError("delete shell", err)
	}
	return nil
}
