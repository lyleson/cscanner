//go:build linux

package update

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// restartService restarts the agent's systemd unit. systemd queues the job
// before it stops the unit, so it completes the restart even though stopping the
// unit ends this process.
func restartService(ctx context.Context, name, _ string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "restart", name).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("systemctl restart %s: %s: %w", name, truncate(msg, 512), err)
		}
		return fmt.Errorf("systemctl restart %s: %w", name, err)
	}
	return nil
}
