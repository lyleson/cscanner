package agent

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/protocol"
)

// The local diagnostics IPC endpoint (AGENT_SPEC.md §10) is admin-only and
// authenticates its caller: on Linux the unix socket is root-only (0600) and
// the peer UID must be 0; on Windows the named pipe DACL allows only SYSTEM and
// Administrators, remote clients are rejected, and the client process token is
// checked as well. One newline-delimited JSON request and one response are
// exchanged per connection.

const (
	ipcMaxRequestBytes  = 1 << 20  // 1 MiB request ceiling
	ipcMaxResponseBytes = 32 << 20 // 32 MiB response ceiling (includes a base64 bundle)
	ipcIODeadline       = 15 * time.Second
)

// Test-only seams. Production leaves both zero-valued, so the platform caller
// check and the admin-only pipe DACL are always enforced.
var (
	ipcTestPeerAuthorize func() error
	ipcTestPipeSDDL      string
)

// IPCRequest is one operator request over the local diagnostics endpoint.
type IPCRequest struct {
	// Operation is "diagnostics", "support_bundle" or "ping".
	Operation string `json:"operation"`
	// Connectivity asks the diagnostics operation to test the management
	// server's /healthz endpoint. It is never automatic.
	Connectivity bool `json:"connectivity,omitempty"`
}

// IPCResponse is the answer to an IPCRequest. Errors are structured and never
// include private keys, credentials or tokens.
type IPCResponse struct {
	OK             bool            `json:"ok"`
	Error          string          `json:"error,omitempty"`
	Code           string          `json:"code,omitempty"`
	Diagnostics    *Diagnostics    `json:"diagnostics,omitempty"`
	BundleManifest *BundleManifest `json:"bundle_manifest,omitempty"`
	BundleBase64   string          `json:"bundle_base64,omitempty"`
	Version        string          `json:"version,omitempty"`
}

// ipcConn is one accepted connection. Authorized checks the OS-authenticated
// peer before any request byte is read.
type ipcConn interface {
	io.Reader
	io.Writer
	Close() error
	SetDeadline(time.Time) error
	Authorized() error
	Peer() string
}

// ipcListener accepts local connections. The concrete form is a unix socket on
// Linux and a named pipe on Windows.
type ipcListener interface {
	Accept(ctx context.Context) (ipcConn, error)
	Close() error
	Path() string
}

// ipcServer serves the local diagnostics endpoint until its context ends.
type ipcServer struct {
	l      ipcListener
	cfg    Config
	log    *slog.Logger
	cancel context.CancelFunc
	done   chan struct{}
}

// startIPCServer listens on path and serves requests with cfg. The caller must
// call Close or cancel ctx to stop it.
func startIPCServer(ctx context.Context, path string, cfg Config, log *slog.Logger) (*ipcServer, error) {
	if log == nil {
		log = slog.Default()
	}
	if path == "" {
		return nil, errors.New("local diagnostics IPC path is empty")
	}
	l, err := listenIPC(path)
	if err != nil {
		return nil, err
	}
	sctx, cancel := context.WithCancel(ctx)
	s := &ipcServer{l: l, cfg: cfg, log: log, cancel: cancel, done: make(chan struct{})}
	go s.serve(sctx)
	return s, nil
}

// Close stops accepting connections and removes the socket where applicable.
func (s *ipcServer) Close() {
	s.cancel()
	_ = s.l.Close()
	<-s.done
}

func (s *ipcServer) serve(ctx context.Context) {
	defer close(s.done)
	go func() {
		<-ctx.Done()
		_ = s.l.Close()
	}()
	for {
		conn, err := s.l.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.log.Warn("local diagnostics IPC accept failed", "path", s.l.Path(), "error", err)
			return
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *ipcServer) handleConn(ctx context.Context, conn ipcConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ipcIODeadline))
	if err := conn.Authorized(); err != nil {
		s.log.Warn("local diagnostics IPC caller refused",
			"peer", conn.Peer(), "code", protocol.CodeUnauthorized, "error", err)
		// Drain the request briefly before answering. Closing a socket with
		// unread bytes can reset the connection before the client reads the
		// structured refusal.
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = readIPCLine(conn, ipcMaxRequestBytes)
		_ = writeIPCMessage(conn, IPCResponse{OK: false, Code: protocol.CodeUnauthorized, Error: "caller is not an authorized administrator"})
		return
	}
	raw, err := readIPCLine(conn, ipcMaxRequestBytes)
	if err != nil {
		code := protocol.CodeSchemaInvalid
		if errors.Is(err, errIPCMessageTooLarge) {
			code = protocol.CodeSchemaInvalid
		}
		_ = writeIPCMessage(conn, IPCResponse{OK: false, Code: code, Error: "invalid local diagnostics request"})
		return
	}
	var req IPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = writeIPCMessage(conn, IPCResponse{OK: false, Code: protocol.CodeSchemaInvalid, Error: "invalid local diagnostics request"})
		return
	}
	resp := handleIPCRequest(ctx, s.cfg, req)
	_ = writeIPCMessage(conn, resp)
}

// handleIPCRequest performs one diagnostics operation. Both operations produce
// only redacted data: Diagnose and WriteSupportBundle never include private
// keys, credentials, certificates or tokens.
func handleIPCRequest(ctx context.Context, cfg Config, req IPCRequest) IPCResponse {
	cleanup := func(r IPCResponse) IPCResponse {
		r.Error = redactText(r.Error)
		return r
	}
	switch req.Operation {
	case "ping":
		return IPCResponse{OK: true, Version: buildinfo.Version}
	case "diagnostics":
		d, err := Diagnose(ctx, cfg, DiagOptions{Connectivity: req.Connectivity})
		if err != nil {
			return cleanup(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: err.Error()})
		}
		return IPCResponse{OK: true, Diagnostics: d}
	case "support_bundle":
		if cfg.StateDir == "" {
			return cleanup(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: "-state-dir is required for a support bundle"})
		}
		tmp, err := os.CreateTemp(cfg.StateDir, ".ipc-bundle-*.zip")
		if err != nil {
			return cleanup(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: "creating the support bundle: " + err.Error()})
		}
		path := tmp.Name()
		if cerr := tmp.Close(); cerr != nil {
			_ = os.Remove(path)
			return cleanup(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: "creating the support bundle: " + cerr.Error()})
		}
		defer os.Remove(path)
		manifest, err := WriteSupportBundle(ctx, cfg, path, DiagOptions{Connectivity: req.Connectivity})
		if err != nil {
			return cleanup(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: err.Error()})
		}
		bundle, err := os.ReadFile(path)
		if err != nil {
			return cleanup(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: "reading the support bundle: " + err.Error()})
		}
		encoded := base64.StdEncoding.EncodeToString(bundle)
		if len(encoded) > ipcMaxResponseBytes {
			return cleanup(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: "the support bundle is too large for the local diagnostics endpoint; write it directly with -support-bundle"})
		}
		return IPCResponse{OK: true, BundleManifest: manifest, BundleBase64: encoded}
	default:
		return cleanup(IPCResponse{OK: false, Code: protocol.CodeNotImplemented, Error: "unknown local diagnostics operation"})
	}
}

// errIPCMessageTooLarge reports a request or response line over its ceiling.
var errIPCMessageTooLarge = errors.New("local IPC message too large")

// readIPCLine reads one newline-terminated message up to max bytes. A missing
// newline at EOF is accepted only when the message fits under the ceiling.
func readIPCLine(r io.Reader, max int) ([]byte, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, int64(max)+2), 4096)
	line, err := br.ReadBytes('\n')
	if errors.Is(err, io.EOF) && len(line) > 0 {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if len(line) > max+1 {
		return nil, errIPCMessageTooLarge
	}
	line = bytesTrimNewline(line)
	if len(line) > max {
		return nil, errIPCMessageTooLarge
	}
	return line, nil
}

func bytesTrimNewline(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// writeIPCMessage encodes resp as one JSON line under the response ceiling.
func writeIPCMessage(w io.Writer, resp IPCResponse) error {
	resp.Error = redactText(resp.Error)
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if len(raw)+1 > ipcMaxResponseBytes {
		fallback, _ := json.Marshal(IPCResponse{OK: false, Code: protocol.CodeInternalError, Error: "response is too large for the local diagnostics endpoint"})
		raw = fallback
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

// QueryIPC sends one request to the local diagnostics endpoint and returns the
// response. It is the client side used by `-diag-ipc`; the server authenticates
// the calling process. readIPCLine caps the response size.
func QueryIPC(ctx context.Context, path string, req IPCRequest, timeout time.Duration) (*IPCResponse, error) {
	if path == "" {
		return nil, errors.New("local diagnostics IPC path is empty")
	}
	if timeout <= 0 {
		timeout = ipcIODeadline
	}
	conn, err := dialIPC(path, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stop:
		}
	}()
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if _, err := conn.Write(raw); err != nil {
		return nil, fmt.Errorf("sending local diagnostics request: %w", err)
	}
	line, err := readIPCLine(conn, ipcMaxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("reading local diagnostics response: %w", err)
	}
	var resp IPCResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("decoding local diagnostics response: %w", err)
	}
	return &resp, nil
}
