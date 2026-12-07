//go:build !linux && !windows

package update

import (
	"context"
	"fmt"
)

// restartService needs a service manager this build does not have. The installed
// version is verified on the next start instead, which the restart record already
// covers.
func restartService(_ context.Context, name, _ string) error {
	return fmt.Errorf("restarting service %q is not implemented on this platform; the installed version runs after the next agent start", name)
}
