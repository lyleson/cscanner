package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The protected append-only agent log (AGENT_SPEC.md §11). Every lifecycle,
// security and sync decision the agent makes is written as one JSON object per
// line to <state-dir>/agent-log.jsonl, readable only by the account that runs
// the agent (0600). Secrets never enter it: string values go through the same
// redaction the diagnostics surface uses.
const (
	localLogFileName = "agent-log.jsonl"
	// localLogMaxBytes bounds one log file. When the next record would pass it,
	// the file rotates to <name>.1 and a new file starts, so retention is
	// bounded to two files. Tests lower maxBytes on the instance.
	localLogMaxBytes int64 = 1 << 20
)

type localLog struct {
	path     string
	maxBytes int64
	mu       sync.Mutex
	now      func() time.Time
}

func newLocalLog(stateDir string) *localLog {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	return &localLog{
		path:     filepath.Join(stateDir, localLogFileName),
		maxBytes: localLogMaxBytes,
		now:      time.Now,
	}
}

// record appends one event to the protected log. It is best effort like the
// update audit log: an unwritable log must never break sync or update work.
// String values are redacted so no PEM block, private key, credential or
// enrollment token enters the file.
func (l *localLog) record(event string, fields map[string]any) {
	if l == nil || event == "" {
		return
	}
	record := map[string]any{
		"at":    l.now().UTC().Format(time.RFC3339Nano),
		"event": event,
	}
	for k, v := range fields {
		if k == "" || k == "at" || k == "event" {
			continue
		}
		if s, ok := v.(string); ok {
			record[k] = redactText(s)
		} else {
			record[k] = v
		}
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return
	}
	line := append(raw, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return
	}
	if l.maxBytes > 0 {
		if info, err := os.Stat(l.path); err == nil && info.Size() > 0 && info.Size()+int64(len(line)) > l.maxBytes {
			rotated := l.path + ".1"
			// Windows refuses a rename over an existing file, so the old
			// rotated copy is removed first. If rotation fails the event is
			// still appended rather than lost.
			_ = os.Remove(rotated)
			_ = os.Rename(l.path, rotated)
		}
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Chmod(0o600)
	_, _ = f.Write(line)
}

// auditLocal records one event when the agent has a protected log (that is,
// when a state directory was configured).
func (a *Agent) auditLocal(event string, fields map[string]any) {
	if a.localLog != nil {
		a.localLog.record(event, fields)
	}
}

// setSyncHealth records a health transition in the local log: the first
// observation only sets the baseline, and every later flip between a
// successful sync and a failed one is an event.
func (a *Agent) setSyncHealth(ok bool) {
	if a.syncOK == nil {
		v := ok
		a.syncOK = &v
		return
	}
	if *a.syncOK == ok {
		return
	}
	*a.syncOK = ok
	a.auditLocal("health_changed", map[string]any{"healthy": ok})
}

// noteRevoked records that the server reported this identity revoked and
// persists the marker, so the state file and the log agree on why the agent
// stopped.
func (a *Agent) noteRevoked(code, message string) {
	if a.revoked {
		return
	}
	a.revoked = true
	if err := markRevoked(a.cfg.StateDir); err != nil {
		a.log.Error("recording the revoked identity state", "error", err)
	}
	a.auditLocal("identity_revoked", map[string]any{"code": code, "message": message})
}
