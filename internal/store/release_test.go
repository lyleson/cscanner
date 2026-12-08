package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testReleaseSHA = "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"

// An approval is the channel's install pointer: it survives a restart, it is
// gated by not_before, and a rejection takes it away again.
func TestReleaseApprovalGatesAChannel(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	if _, err := s.DecideRelease(Release{
		Channel: "stable", Version: "0.3.0", SHA256: testReleaseSHA, Length: 4096,
		State: ReleaseApproved, DecidedBy: "alice",
	}, now); err != nil {
		t.Fatalf("DecideRelease: %v", err)
	}

	// The pointer is durable: a restarted server offers the same release.
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after the decision: %v", err)
	}
	rel, ok := again.ApprovedRelease("stable", now)
	if !ok {
		t.Fatal("the approved release was not offered after a restart")
	}
	if rel.Version != "0.3.0" || rel.SHA256 != testReleaseSHA || rel.Length != 4096 || rel.DecidedBy != "alice" {
		t.Errorf("release = %+v, want the recorded approval", rel)
	}
	// Another channel has no pointer, so the approval does not leak across them.
	if _, ok := again.ApprovedRelease("beta", now); ok {
		t.Error("a channel with no decision offered a release")
	}

	// not_before is a window: before it the channel offers nothing, so an
	// approval scheduled for maintenance cannot install early.
	if _, err := again.DecideRelease(Release{
		Channel: "stable", Version: "0.4.0", SHA256: testReleaseSHA,
		State: ReleaseApproved, NotBefore: now.Add(time.Hour),
	}, now); err != nil {
		t.Fatalf("DecideRelease with a window: %v", err)
	}
	if _, ok := again.ApprovedRelease("stable", now); ok {
		t.Error("a release was offered before its not_before")
	}
	if rel, ok := again.ApprovedRelease("stable", now.Add(2*time.Hour)); !ok || rel.Version != "0.4.0" {
		t.Errorf("release after the window = %+v, ok %v", rel, ok)
	}

	// A rejection replaces the pointer: the channel offers nothing, and the
	// decision is still visible to an operator.
	if _, err := again.DecideRelease(Release{
		Channel: "stable", Version: "0.4.0", State: ReleaseRejected, Reason: "failed its health check",
	}, now); err != nil {
		t.Fatalf("rejecting: %v", err)
	}
	if _, ok := again.ApprovedRelease("stable", now.Add(2*time.Hour)); ok {
		t.Error("a rejected release was still offered")
	}
	decisions := again.Releases()
	if len(decisions) != 1 || decisions[0].State != ReleaseRejected || decisions[0].Reason == "" {
		t.Errorf("decisions = %+v, want the rejection on record", decisions)
	}
}

// A decision the state document cannot express is refused before it is applied,
// so a malformed approval cannot become a fleet-wide pointer.
func TestReleaseDecisionIsValidated(t *testing.T) {
	s := NewMemory()
	now := time.Now().UTC()
	cases := []struct {
		name    string
		release Release
	}{
		{"an approval without a hash", Release{Channel: "stable", Version: "1.0.0", State: ReleaseApproved}},
		{"a short hash", Release{Channel: "stable", Version: "1.0.0", SHA256: "abc123", State: ReleaseApproved}},
		{"no channel", Release{Version: "1.0.0", SHA256: testReleaseSHA, State: ReleaseApproved}},
		{"a channel that is a path", Release{Channel: "../stable", Version: "1.0.0", SHA256: testReleaseSHA, State: ReleaseApproved}},
		{"no release", Release{Channel: "stable", SHA256: testReleaseSHA, State: ReleaseApproved}},
		{"an unknown state", Release{Channel: "stable", Version: "1.0.0", SHA256: testReleaseSHA, State: "maybe"}},
		{"a negative length", Release{Channel: "stable", Version: "1.0.0", SHA256: testReleaseSHA, Length: -1, State: ReleaseApproved}},
	}
	for _, tc := range cases {
		if _, err := s.DecideRelease(tc.release, now); err == nil {
			t.Errorf("%s was accepted", tc.name)
		}
	}
	if got := len(s.Releases()); got != 0 {
		t.Errorf("%d decisions were recorded for refused input", got)
	}
}

// A version 1 document has no approvals. It is read as-is and written back in
// this build's shape, so an upgrade does not need a manual migration.
func TestOpenMigratesAVersionOneDocument(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, stateFileName)
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"devices":{}}`), 0o600); err != nil {
		t.Fatalf("writing the old document: %v", err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open of a version 1 document: %v", err)
	}
	if _, ok := s.ApprovedRelease("stable", time.Now().UTC()); ok {
		t.Error("a migrated document offered a release it never recorded")
	}
	if _, err := s.DecideRelease(Release{
		Channel: "stable", Version: "0.3.0", SHA256: testReleaseSHA, State: ReleaseApproved,
	}, time.Now().UTC()); err != nil {
		t.Fatalf("DecideRelease after the migration: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading the migrated document: %v", err)
	}
	if !strings.Contains(string(raw), `"schema_version": 2`) {
		t.Errorf("the document was not written in the current shape: %s", raw)
	}
}

// A document from a build this one does not know is refused rather than
// half-read: ignoring an unknown field would drop it on the next write.
func TestOpenRefusesAnUnsupportedSchema(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, stateFileName), []byte(`{"schema_version":99}`), 0o600); err != nil {
		t.Fatalf("writing the document: %v", err)
	}
	_, err := Open(dir)
	if err == nil {
		t.Fatal("Open accepted a schema this build does not support")
	}
	if !strings.Contains(err.Error(), "schema version 99") {
		t.Errorf("error = %v, want it to name the document's schema version", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Errorf("error = %v, want a schema refusal", err)
	}
}
