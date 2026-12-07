//go:build windows

package update

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"cscanner/internal/winsvc"
)

const (
	// DETACHED_PROCESS gives the helper no console and, more importantly, a life
	// of its own: the SCM ends the service process, not its children.
	detachedProcess = 0x00000008

	// helperTimeout bounds the helper's stop-and-start. The stop is prompt; the
	// bound only exists so a wedged agent cannot hold the service down forever.
	helperTimeout = 2 * time.Minute
)

// restartService restarts the Windows service that runs this agent. Stopping the
// service ends this process, so the stop and the start cannot both happen here: a
// detached copy of this binary is asked to do them, and this call returns while
// the service is stopping underneath it. The helper survives the stop because the
// SCM ends the service process, not its children.
func restartService(_ context.Context, name, stateDir string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locating this executable to restart service %q: %w", name, err)
	}
	args := []string{"-restart-service", name}
	if stateDir != "" {
		args = append(args, "-state-dir", stateDir)
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting the restart helper for service %q: %w", name, err)
	}
	// The helper outlives this process by design, so it is released rather than
	// waited for.
	return cmd.Process.Release()
}

// RestartService stops and starts the Windows service named by -restart-service.
// It is the detached half of an install: the process that asked for the restart is
// gone by the time the outcome is known, so it is audited in the update audit log
// instead of being reported by an agent.
func RestartService(ctx context.Context, name, stateDir string) error {
	if !serviceNamePattern.MatchString(name) {
		return fmt.Errorf("%q is not a valid service name", name)
	}
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	err := winsvc.RestartService(ctx, name)
	if stateDir == "" {
		return err
	}
	installer := &Installer{StateDir: stateDir}
	if err != nil {
		installer.audit("restart_helper_failed", map[string]any{"service": name, "error": err.Error()})
		return err
	}
	installer.audit("service_restarted", map[string]any{"service": name})
	return nil
}
