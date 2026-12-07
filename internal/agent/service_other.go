//go:build !windows

package agent

import "context"

// ServeAsService runs the agent under a service manager. systemd and every other
// supervisor start the agent as an ordinary process and stop it with a signal, so
// there is nothing to wrap: the caller runs the agent in the foreground.
func ServeAsService(string, func(context.Context) error) (bool, error) {
	return false, nil
}
