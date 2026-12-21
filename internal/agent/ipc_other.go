//go:build !linux && !windows

package agent

import (
	"errors"
	"time"
)

// DefaultDiagSocket is not defined for platforms without an IPC implementation.
const DefaultDiagSocket = ""

func listenIPC(string) (ipcListener, error) {
	return nil, errors.New("local diagnostics IPC is implemented on Linux and Windows only")
}

func dialIPC(string, time.Duration) (ipcConn, error) {
	return nil, errors.New("local diagnostics IPC is implemented on Linux and Windows only")
}
