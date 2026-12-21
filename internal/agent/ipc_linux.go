//go:build linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultDiagSocket is the documented local diagnostics socket
// (AGENT_SPEC.md §3, §10). Only root can use it.
const DefaultDiagSocket = "/run/cscanner/agent.sock"

func listenIPC(path string) (ipcListener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the local diagnostics socket directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket; refusing to replace it", path)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
			return nil, fmt.Errorf("%s is owned by another user; refusing to replace it", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("removing the stale diagnostics socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("checking the local diagnostics socket: %w", err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listening on the local diagnostics socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("restricting the local diagnostics socket: %w", err)
	}
	return &unixIPCListener{l: l, path: path}, nil
}

type unixIPCListener struct {
	l    *net.UnixListener
	path string
}

func (l *unixIPCListener) Path() string { return l.path }

func (l *unixIPCListener) Accept(context.Context) (ipcConn, error) {
	c, err := l.l.AcceptUnix()
	if err != nil {
		return nil, err
	}
	return &unixIPCConn{c: c}, nil
}

func (l *unixIPCListener) Close() error {
	err := l.l.Close()
	if rerr := os.Remove(l.path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && err == nil {
		err = rerr
	}
	return err
}

type unixIPCConn struct {
	c *net.UnixConn
}

func (c *unixIPCConn) Read(p []byte) (int, error)  { return c.c.Read(p) }
func (c *unixIPCConn) Write(p []byte) (int, error) { return c.c.Write(p) }
func (c *unixIPCConn) Close() error                { return c.c.Close() }
func (c *unixIPCConn) SetDeadline(t time.Time) error {
	return c.c.SetDeadline(t)
}

// peerUID returns the UID the kernel recorded for the connected peer.
func (c *unixIPCConn) peerUID() (uint32, error) {
	raw, err := c.c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if cerr != nil {
			sockErr = cerr
			return
		}
		uid = cred.Uid
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, sockErr
	}
	return uid, nil
}

// Authorized accepts only root, the account the agent service runs under. The
// socket's 0600 mode already blocks other users; the peer credential check is
// the authentication requirement of AGENT_SPEC.md §10.
func (c *unixIPCConn) Authorized() error {
	if ipcTestPeerAuthorize != nil {
		return ipcTestPeerAuthorize()
	}
	uid, err := c.peerUID()
	if err != nil {
		return fmt.Errorf("reading peer credentials: %w", err)
	}
	if uid != 0 {
		return fmt.Errorf("peer uid %d is not root", uid)
	}
	return nil
}

func (c *unixIPCConn) Peer() string {
	uid, err := c.peerUID()
	if err != nil {
		return "uid=unknown"
	}
	return fmt.Sprintf("uid=%d", uid)
}

func dialIPC(path string, timeout time.Duration) (ipcConn, error) {
	c, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, fmt.Errorf("connecting to the local diagnostics socket: %w", err)
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, errors.New("local diagnostics connection is not a unix socket")
	}
	return &unixIPCConn{c: uc}, nil
}
