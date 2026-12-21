//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultDiagSocket is the local diagnostics named pipe (AGENT_SPEC.md §10).
const DefaultDiagSocket = `\\.\pipe\cscanner-agent`

// Access is granted only to LocalSystem (SY) and the built-in Administrators
// group (BA). Remote pipe clients are rejected in addition to the DACL.
// errorPipeBeingClosed is ERROR_PIPE_BEING_CLOSED (230), not defined as a
// named constant by the pinned x/sys/windows version.
const errorPipeBeingClosed = windows.Errno(230)

const ipcPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

func normalizePipePath(path string) string {
	if strings.HasPrefix(path, `\\.\pipe\`) || strings.HasPrefix(path, `\\`) {
		return path
	}
	return `\\.\pipe\` + path
}

func listenIPC(path string) (ipcListener, error) {
	name := normalizePipePath(path)
	sddl := ipcPipeSDDL
	if ipcTestPipeSDDL != "" {
		sddl = ipcTestPipeSDDL
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("building the diagnostics pipe security descriptor: %w", err)
	}
	// Create the first pipe instance before returning, so a client that
	// connects right after startup does not race the accept loop.
	first, err := createIPCInstance(name, sd)
	if err != nil {
		return nil, err
	}
	return &winIPCListener{path: name, sd: sd, pending: first, closed: make(chan struct{})}, nil
}

type winIPCListener struct {
	path      string
	sd        *windows.SECURITY_DESCRIPTOR
	pending   windows.Handle
	closeOnce sync.Once
	closed    chan struct{}
}

func (l *winIPCListener) Path() string { return l.path }

func (l *winIPCListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *winIPCListener) isClosed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

func (l *winIPCListener) Accept(ctx context.Context) (ipcConn, error) {
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if l.isClosed() {
			return nil, errors.New("local diagnostics pipe is closed")
		}
		h := l.pending
		if h == 0 {
			var err error
			h, err = createIPCInstance(l.path, l.sd)
			if err != nil {
				return nil, err
			}
		} else {
			l.pending = 0
		}
		if err := connectIPCInstance(ctx, l, h); err != nil {
			_ = windows.CloseHandle(h)
			if ctx.Err() != nil || l.isClosed() {
				return nil, context.Canceled
			}
			// A client that disconnected before presenting a request can leave
			// the next connect with a transient pipe error; close that instance
			// and open a fresh one instead of ending the accept loop.
			if errors.Is(err, errIPCConnectRetry) || errors.Is(err, errorPipeBeingClosed) ||
				errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_NO_DATA) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return nil, err
		}
		return &winIPCConn{h: h}, nil
	}
}

var errIPCConnectRetry = errors.New("retry diagnostics pipe accept")

func createIPCInstance(name string, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateNamedPipe(
		namePtr,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES,
		64*1024, 64*1024, 0, sa)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("creating the local diagnostics pipe: %w", err)
	}
	return h, nil
}

func connectIPCInstance(ctx context.Context, l *winIPCListener, h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	err = windows.ConnectNamedPipe(h, ov)
	if err == nil || errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return fmt.Errorf("accepting a local diagnostics connection: %w", err)
	}
	for {
		wait, werr := windows.WaitForSingleObject(ev, 100)
		if werr != nil {
			return werr
		}
		switch wait {
		case 0:
			var n uint32
			return windows.GetOverlappedResult(h, ov, &n, false)
		case uint32(windows.WAIT_TIMEOUT):
			if ctx.Err() != nil || l.isClosed() {
				_ = windows.CancelIoEx(h, ov)
				return errIPCConnectRetry
			}
		default:
			return fmt.Errorf("waiting for a local diagnostics connection: unexpected wait result %d", wait)
		}
	}
}

type winIPCConn struct {
	h         windows.Handle
	mu        sync.Mutex
	deadline  time.Time
	peer      string
	peerReady bool
}

func (c *winIPCConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *winIPCConn) timeout() time.Duration {
	c.mu.Lock()
	d := c.deadline
	c.mu.Unlock()
	if d.IsZero() {
		return ipcIODeadline
	}
	remaining := time.Until(d)
	if remaining <= 0 {
		return time.Millisecond
	}
	return remaining
}

func (c *winIPCConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	var n uint32
	err = windows.ReadFile(c.h, p, &n, ov)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		wait, werr := windows.WaitForSingleObject(ev, uint32(c.timeout()/time.Millisecond))
		if werr != nil {
			return 0, werr
		}
		if wait == uint32(windows.WAIT_TIMEOUT) {
			_ = windows.CancelIoEx(c.h, ov)
			return 0, os.ErrDeadlineExceeded
		}
		err = windows.GetOverlappedResult(c.h, ov, &n, false)
	}
	if err != nil {
		if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
			return 0, io.EOF
		}
		return 0, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	return int(n), nil
}

func (c *winIPCConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		ev, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			return total, err
		}
		ov := &windows.Overlapped{HEvent: ev}
		var n uint32
		err = windows.WriteFile(c.h, p, &n, ov)
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			wait, werr := windows.WaitForSingleObject(ev, uint32(c.timeout()/time.Millisecond))
			if werr != nil {
				windows.CloseHandle(ev)
				return total, werr
			}
			if wait == uint32(windows.WAIT_TIMEOUT) {
				_ = windows.CancelIoEx(c.h, ov)
				windows.CloseHandle(ev)
				return total, os.ErrDeadlineExceeded
			}
			err = windows.GetOverlappedResult(c.h, ov, &n, false)
		}
		windows.CloseHandle(ev)
		if err != nil {
			if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_NO_DATA) {
				return total, io.ErrClosedPipe
			}
			return total, err
		}
		total += int(n)
		p = p[n:]
	}
	return total, nil
}

func (c *winIPCConn) Close() error {
	return windows.CloseHandle(c.h)
}

// Authorized verifies that the client process runs as LocalSystem or as an
// elevated member of the built-in Administrators group. The pipe DACL already
// blocks other accounts and remote clients; the token check is the caller
// authentication required by AGENT_SPEC.md §10.
func (c *winIPCConn) Authorized() error {
	if ipcTestPeerAuthorize != nil {
		return ipcTestPeerAuthorize()
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(c.h, &pid); err != nil {
		return fmt.Errorf("reading the client process id: %w", err)
	}
	c.peer = fmt.Sprintf("pid=%d", pid)
	c.peerReady = true
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("opening the client process: %w", err)
	}
	defer windows.CloseHandle(proc)
	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("opening the client process token: %w", err)
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("reading the client user: %w", err)
	}
	if user.User.Sid != nil && user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return nil
	}
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return fmt.Errorf("reading the client groups: %w", err)
	}
	for _, g := range groups.AllGroups() {
		if g.Sid == nil || g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
			continue
		}
		if g.Sid.IsWellKnown(windows.WinLocalSystemSid) || g.Sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return nil
		}
	}
	return errors.New("client token is not LocalSystem or an Administrator")
}

func (c *winIPCConn) Peer() string {
	if c.peerReady {
		return c.peer
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(c.h, &pid); err == nil {
		return fmt.Sprintf("pid=%d", pid)
	}
	return "pid=unknown"
}

func dialIPC(path string, timeout time.Duration) (ipcConn, error) {
	name := normalizePipePath(path)
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		h, err := windows.CreateFile(
			namePtr,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
		if err == nil {
			return &winIPCConn{h: h, deadline: deadline}, nil
		}
		if errors.Is(err, windows.ERROR_PIPE_BUSY) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			if time.Now().After(deadline) {
				return nil, fmt.Errorf("connecting to the local diagnostics pipe: %w", err)
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		return nil, fmt.Errorf("connecting to the local diagnostics pipe: %w", err)
	}
}
