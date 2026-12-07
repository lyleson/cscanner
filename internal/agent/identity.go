package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// idFileName is the persisted agent identity inside the state directory.
const idFileName = "agent-id"

// loadOrCreateID returns this agent's stable identity. With a state directory
// the id is created once and reused across restarts, so the server sees one
// device instead of a new one per restart. Without one the identity is
// ephemeral and only useful for a one-shot run.
func loadOrCreateID(stateDir string) (string, error) {
	if stateDir == "" {
		return randomUUID()
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", fmt.Errorf("creating state directory: %w", err)
	}
	path := filepath.Join(stateDir, idFileName)

	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		id := strings.TrimSpace(string(raw))
		if id == "" {
			return "", fmt.Errorf("%s is empty; remove it to generate a new identity", path)
		}
		return id, nil
	case errors.Is(err, os.ErrNotExist):
	default:
		return "", fmt.Errorf("reading %s: %w", path, err)
	}

	id, err := randomUUID()
	if err != nil {
		return "", err
	}
	// Write to a temporary file and rename, so a crash cannot leave a
	// half-written identity that would change the device id on next start.
	tmp, err := os.CreateTemp(stateDir, "agent-id-*")
	if err != nil {
		return "", fmt.Errorf("creating identity file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", fmt.Errorf("securing identity file: %w", err)
	}
	if _, err := tmp.WriteString(id + "\n"); err != nil {
		tmp.Close()
		return "", fmt.Errorf("writing identity file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return "", fmt.Errorf("syncing identity file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("closing identity file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", fmt.Errorf("replacing identity file: %w", err)
	}
	return id, nil
}

// randomUUID returns a version 4 UUID.
func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	), nil
}
