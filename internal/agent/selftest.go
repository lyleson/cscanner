package agent

import (
	"errors"
	"fmt"
	"os"
)

// SelfTest checks what a freshly installed agent needs to start: a writable
// state directory, a readable identity, a stored policy that still parses and a
// queue that decodes. `-selftest` is what the installer runs against the new
// binary before keeping it (AGENT_SPEC.md §9); a failure rolls the update back.
//
// It deliberately does not sync or collect: an update must be judged without
// depending on the management server, which may be unreachable exactly when an
// update is being installed.
func SelfTest(stateDir string) error {
	if stateDir == "" {
		return errors.New("-state-dir is required for a self-test")
	}
	probe, err := os.CreateTemp(stateDir, "selftest-*")
	if err != nil {
		return fmt.Errorf("the state directory is not writable: %w", err)
	}
	name := probe.Name()
	_, writeErr := probe.Write([]byte("ok"))
	closeErr := probe.Close()
	os.Remove(name)
	if writeErr != nil {
		return fmt.Errorf("the state directory is not writable: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("the state directory is not writable: %w", closeErr)
	}
	if _, err := loadCredential(stateDir); err != nil {
		return fmt.Errorf("the stored identity is unreadable: %w", err)
	}
	if _, err := loadActivePolicy(stateDir); err != nil {
		return fmt.Errorf("the stored policy is invalid: %w", err)
	}
	if _, err := openQueue(stateDir, nil, QueuePolicy{}); err != nil {
		return fmt.Errorf("the local queue is unreadable: %w", err)
	}
	return nil
}
