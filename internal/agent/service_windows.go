//go:build windows

package agent

import (
	"context"

	"cscanner/internal/winsvc"
)

// ServeAsService runs serve under the Windows service control manager (SCM) when
// this process was started by it, so a stop request ends the agent cleanly and a
// successful install can restart the service into the new build (AGENT_SPEC.md
// §9.2). It reports handled=false for a console process, which then runs exactly
// as it does on Linux; an empty name cannot name a service and is left alone.
func ServeAsService(name string, serve func(ctx context.Context) error) (bool, error) {
	if name == "" {
		return false, nil
	}
	return winsvc.Run(name, serve)
}
