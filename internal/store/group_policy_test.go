package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func policyDocFor(revision int64, signature string) PolicyDoc {
	return PolicyDoc{
		Revision:      revision,
		SchemaVersion: 1,
		Document:      json.RawMessage(`{"schema_version":1,"revision":` + jsonNumber(revision) + `}`),
		Signature:     signature,
	}
}

func jsonNumber(n int64) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// A group policy is served only to devices in that group, the fleet-wide policy
// remains the fallback, and both survive a reload. The revision space is shared
// so a revision number identifies exactly one published document.
func TestGroupPolicyOverridesTheFleetPolicyAndPersists(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)

	if err := s.PublishPolicy(policyDocFor(3, "sig-3"), at); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	if err := s.PublishGroupPolicy(policyDocFor(4, "sig-ring"), "ring-a", at.Add(time.Minute)); err != nil {
		t.Fatalf("PublishGroupPolicy: %v", err)
	}
	// Revisions are shared across streams: a group policy may not reuse or
	// undercut a published revision, and the fleet-wide policy may not undercut
	// a published group policy.
	if err := s.PublishGroupPolicy(policyDocFor(4, "sig-dup"), "ring-b", at.Add(2*time.Minute)); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("publishing group revision 4 over 4 = %v, want ErrPolicyRollback", err)
	}
	if err := s.PublishGroupPolicy(policyDocFor(2, "sig-old"), "ring-b", at.Add(2*time.Minute)); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("publishing group revision 2 over 4 = %v, want ErrPolicyRollback", err)
	}
	if err := s.PublishPolicy(policyDocFor(4, "sig-4"), at.Add(2*time.Minute)); !errors.Is(err, ErrPolicyRollback) {
		t.Errorf("publishing fleet revision 4 over group revision 4 = %v, want ErrPolicyRollback", err)
	}
	if err := s.PublishGroupPolicy(policyDocFor(5, "sig-bad"), "not a group", at.Add(2*time.Minute)); !errors.Is(err, ErrInvalidGroup) {
		t.Errorf("publishing for an invalid group = %v, want ErrInvalidGroup", err)
	}
	if err := s.PublishGroupPolicy(PolicyDoc{Revision: 5, SchemaVersion: 1}, "ring-b", at.Add(2*time.Minute)); err == nil {
		t.Error("a group policy without a signed document was published")
	}

	check := func(s *Store) {
		t.Helper()
		if p, ok := s.PolicyFor("ring-a"); !ok || p.Revision != 4 || p.Signature != "sig-ring" {
			t.Errorf("PolicyFor(ring-a) = %+v, ok %v; want revision 4", p, ok)
		}
		if p, ok := s.PolicyFor("ring-b"); !ok || p.Revision != 3 || p.Signature != "sig-3" {
			t.Errorf("PolicyFor(ring-b) = %+v, ok %v; want the fleet revision 3", p, ok)
		}
		if p, ok := s.PolicyFor(""); !ok || p.Revision != 3 || p.Signature != "sig-3" {
			t.Errorf("PolicyFor(\"\") = %+v, ok %v; want the fleet revision 3", p, ok)
		}
		if p, ok := s.Policy(); !ok || p.Revision != 3 {
			t.Errorf("Policy() = %+v, ok %v; want fleet revision 3 unchanged", p, ok)
		}
		if p, ok := s.PolicyByRevision(4); !ok || p.Signature != "sig-ring" {
			t.Errorf("PolicyByRevision(4) = %+v, ok %v; want the group revision", p, ok)
		}
		if p, ok := s.PolicyByRevision(3); !ok || p.Signature != "sig-3" {
			t.Errorf("PolicyByRevision(3) = %+v, ok %v; want the fleet revision", p, ok)
		}
		if _, ok := s.PolicyByRevision(2); ok {
			t.Error("PolicyByRevision(2) returned an unpublished revision")
		}
		list := s.PolicyAssignments()
		if len(list) != 2 || list[0].Group != "" || list[0].Revision != 3 || list[1].Group != "ring-a" || list[1].Revision != 4 {
			t.Errorf("PolicyAssignments = %+v, want fleet revision 3 then ring-a revision 4", list)
		}
		if !list[1].PublishedAt.Equal(at.Add(time.Minute)) {
			t.Errorf("ring-a published_at = %s, want the publication time", list[1].PublishedAt)
		}
	}
	check(s)

	// The group policy is part of the persisted document.
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("reading persisted state: %v", err)
	}
	if !strings.Contains(string(raw), `"group_policies"`) || !strings.Contains(string(raw), `"schema_version": 6`) {
		t.Errorf("persisted state does not record the group policy at schema 6: %s", raw)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}
	check(reopened)
}

// Updating a group policy replaces only that group's revision; another group's
// policy and the fleet-wide policy stay untouched.
func TestGroupPoliciesAreIndependent(t *testing.T) {
	s := NewMemory()
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	if err := s.PublishPolicy(policyDocFor(1, "sig-1"), at); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	if err := s.PublishGroupPolicy(policyDocFor(2, "sig-a2"), "ring-a", at); err != nil {
		t.Fatalf("PublishGroupPolicy ring-a: %v", err)
	}
	if err := s.PublishGroupPolicy(policyDocFor(3, "sig-b3"), "ring-b", at); err != nil {
		t.Fatalf("PublishGroupPolicy ring-b: %v", err)
	}
	if err := s.PublishGroupPolicy(policyDocFor(4, "sig-a4"), "ring-a", at.Add(time.Minute)); err != nil {
		t.Fatalf("PublishGroupPolicy ring-a update: %v", err)
	}
	if p, _ := s.PolicyFor("ring-a"); p.Revision != 4 || p.Signature != "sig-a4" {
		t.Errorf("ring-a = %+v, want revision 4", p)
	}
	if p, _ := s.PolicyFor("ring-b"); p.Revision != 3 || p.Signature != "sig-b3" {
		t.Errorf("ring-b = %+v, want revision 3 unchanged", p)
	}
	if p, _ := s.PolicyFor(""); p.Revision != 1 || p.Signature != "sig-1" {
		t.Errorf("fleet = %+v, want revision 1 unchanged", p)
	}
	if _, ok := s.PolicyByRevision(2); ok {
		t.Error("a replaced group revision is still served")
	}
}
