package store

import (
	"errors"
	"testing"
	"time"
)

// A token that requires approval records the device but leaves it pending until
// an admin approves it; approval is durable, idempotent and refused for a
// revoked identity.
func TestApproveDeviceClearsPendingApproval(t *testing.T) {
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	uuid := "0f5f2c1e-5b6a-4d7e-8f00-000000000044"
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	e := testEnrollment(uuid, "token-approval-1", now)
	e.RequireApproval = true
	if err := s.EnrollDevice(e, now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	ident, ok := s.Identity(uuid)
	if !ok || !ident.PendingApproval || ident.ApprovedAt != nil {
		t.Fatalf("identity after enroll = %+v, want pending approval", ident)
	}
	if sum := s.Devices(); len(sum) != 1 || sum[0].Identity == nil || !sum[0].Identity.PendingApproval {
		t.Fatalf("device summary = %+v, want pending approval visible", sum)
	}

	reopened, err := Open(s.Dir())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if ident, _ := reopened.Identity(uuid); !ident.PendingApproval {
		t.Errorf("pending approval was not persisted across reopen: %+v", ident)
	}

	approvedAt := now.Add(time.Minute)
	if err := reopened.ApproveDevice(uuid, approvedAt); err != nil {
		t.Fatalf("ApproveDevice: %v", err)
	}
	ident, _ = reopened.Identity(uuid)
	if ident.PendingApproval || ident.ApprovedAt == nil || !ident.ApprovedAt.Equal(approvedAt) {
		t.Errorf("identity after approval = %+v, want approved at %v", ident, approvedAt)
	}
	// Approving again keeps the original approval time.
	if err := reopened.ApproveDevice(uuid, approvedAt.Add(time.Hour)); err != nil {
		t.Fatalf("second ApproveDevice: %v", err)
	}
	if ident, _ = reopened.Identity(uuid); !ident.ApprovedAt.Equal(approvedAt) {
		t.Errorf("approval time changed on repeat: %+v", ident)
	}

	if err := reopened.ApproveDevice("missing-device", approvedAt); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("approving an unknown device = %v, want ErrUnknownDevice", err)
	}
	if _, err := reopened.Revoke(uuid, "rejected", approvedAt); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := reopened.ApproveDevice(uuid, approvedAt); !errors.Is(err, ErrDeviceRevoked) {
		t.Errorf("approving a revoked device = %v, want ErrDeviceRevoked", err)
	}
}
