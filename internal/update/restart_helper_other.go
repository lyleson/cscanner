//go:build !windows

package update

import (
	"context"
	"fmt"
)

// RestartService is the detached helper that restarts a service after an install
// on Windows. Elsewhere the agent restarts its unit directly (restart_linux.go),
// so the flag exists only to fail clearly if it is passed.
func RestartService(_ context.Context, name, _ string) error {
	return fmt.Errorf("--restart-service is a Windows feature; restart %q through this platform's service manager", name)
}
