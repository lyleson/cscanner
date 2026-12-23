package store

import (
	"errors"
	"testing"
	"time"
)

// A group-scoped enrollment token puts the new device in that group on
// PostgreSQL too, and an invalid group is refused before the token is spent.
// Pending approval survives in PostgreSQL and is cleared by ApproveDevice; a
// revoked identity cannot be approved.
func TestPostgresEnrollmentApproval(t *testing.T) {
	pg := openTestPostgres(t)
	now := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	uuid := "0f5f2c1e-5b6a-4d7e-8f00-556677889902"
	e := testEnrollment(uuid, "token-approval-pg", now)
	e.RequireApproval = true
	if err := pg.EnrollDevice(e, now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	ident, ok := pg.Identity(uuid)
	if !ok || !ident.PendingApproval || ident.ApprovedAt != nil {
		t.Fatalf("identity = %+v, want pending approval", ident)
	}
	approvedAt := now.Add(time.Minute)
	if err := pg.ApproveDevice(uuid, approvedAt); err != nil {
		t.Fatalf("ApproveDevice: %v", err)
	}
	ident, _ = pg.Identity(uuid)
	if ident.PendingApproval || ident.ApprovedAt == nil || !ident.ApprovedAt.Equal(approvedAt) {
		t.Errorf("identity after approval = %+v, want approved at %v", ident, approvedAt)
	}
	if _, err := pg.Revoke(uuid, "rejected", now); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := pg.ApproveDevice(uuid, now); !errors.Is(err, ErrDeviceRevoked) {
		t.Errorf("approving a revoked device = %v, want ErrDeviceRevoked", err)
	}
	if err := pg.ApproveDevice("missing-device", now); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("approving an unknown device = %v, want ErrUnknownDevice", err)
	}
}

func TestPostgresEnrollDeviceUsesTokenGroup(t *testing.T) {
	pg := openTestPostgres(t)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	uuid := "0f5f2c1e-5b6a-4d7e-8f00-556677889900"
	e := testEnrollment(uuid, "token-group-pg", now)
	e.Group = "ring-pg"
	if err := pg.EnrollDevice(e, now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	var group string
	if err := pg.db.QueryRow(`SELECT group_name FROM devices WHERE uuid = $1`, uuid).Scan(&group); err != nil {
		t.Fatalf("reading device group: %v", err)
	}
	if group != "ring-pg" {
		t.Errorf("group_name = %q, want ring-pg", group)
	}
	bad := testEnrollment("0f5f2c1e-5b6a-4d7e-8f00-556677889901", "token-group-pg-bad", now)
	bad.Group = "not a group"
	if err := pg.EnrollDevice(bad, now); !errors.Is(err, ErrInvalidGroup) {
		t.Errorf("invalid token group = %v, want ErrInvalidGroup", err)
	}
}

// Cancellation and expiry on PostgreSQL close pending jobs and refuse work
// that is already closed.
func TestPostgresJobCancellationAndExpiry(t *testing.T) {
	pg := openTestPostgres(t)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	uuid := "0f5f2c1e-5b6a-4d7e-8f00-112233445566"
	if err := pg.EnrollDevice(testEnrollment(uuid, "token-jobs", now), now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	for _, id := range []string{"job-cancel", "job-expire"} {
		if _, err := pg.CreateJob(Job{
			ID: id, DeviceID: uuid, Kind: "collect",
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			Deadline: now.Add(time.Hour), CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateJob %s: %v", id, err)
		}
	}
	job, err := pg.CancelJob("job-cancel", now.Add(time.Minute))
	if err != nil || job.State != JobCancelled {
		t.Fatalf("CancelJob = %+v, %v; want cancelled", job, err)
	}
	if _, err := pg.CancelJob("job-cancel", now.Add(2*time.Minute)); !errors.Is(err, ErrJobClosed) {
		t.Errorf("second CancelJob = %v, want ErrJobClosed", err)
	}
	if _, err := pg.CancelJob("job-missing", now); !errors.Is(err, ErrUnknownJob) {
		t.Errorf("unknown CancelJob = %v, want ErrUnknownJob", err)
	}
	n, err := pg.ExpireJobs(now.Add(2 * time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("ExpireJobs = %d, %v; want 1, nil", n, err)
	}
	if due := pg.DueJobs(uuid, now.Add(2*time.Hour)); len(due) != 0 {
		t.Errorf("DueJobs after expiry = %+v, want none", due)
	}
	views := pg.Devices()
	if len(views) != 1 || len(views[0].Jobs) != 2 {
		t.Fatalf("device views = %+v, want two jobs", views)
	}
	for _, j := range views[0].Jobs {
		switch j.ID {
		case "job-cancel":
			if j.State != JobCancelled {
				t.Errorf("job-cancel state = %q, want cancelled", j.State)
			}
		case "job-expire":
			if j.State != JobExpired {
				t.Errorf("job-expire state = %q, want expired", j.State)
			}
		}
	}
}

// Renewal on PostgreSQL keeps the device id and enrollment epoch and refuses
// a revoked identity inside the same transaction.
func TestPostgresRenewIdentityAndRevocation(t *testing.T) {
	pg := openTestPostgres(t)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	uuid := "0f5f2c1e-5b6a-4d7e-8f00-0123456789ab"
	if err := pg.EnrollDevice(testEnrollment(uuid, "token-renew", now), now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	next := Identity{
		Fingerprint: "fp-renewed",
		Serial:      "serial-renewed",
		PublicKey:   "pub-renewed",
		IssuedAt:    now.Add(340 * 24 * time.Hour),
		ExpiresAt:   now.Add(705 * 24 * time.Hour),
		Epoch:       9,
	}
	if err := pg.RenewIdentity(uuid, next, next.IssuedAt); err != nil {
		t.Fatalf("RenewIdentity: %v", err)
	}
	got, ok := pg.Identity(uuid)
	if !ok {
		t.Fatal("identity missing after renewal")
	}
	if got.Fingerprint != "fp-renewed" || got.PublicKey != "pub-renewed" || got.Epoch != 1 || got.Revoked() {
		t.Errorf("renewed identity = %+v, want new material at epoch 1 and not revoked", got)
	}

	if _, err := pg.Revoke(uuid, "lost", now.Add(341*24*time.Hour)); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := pg.RenewIdentity(uuid, Identity{
		Fingerprint: "fp-third", Serial: "serial-third", PublicKey: "pub-third",
	}, now.Add(342*24*time.Hour)); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("renewing a revoked identity = %v, want ErrDeviceRevoked", err)
	}
	got, _ = pg.Identity(uuid)
	if !got.Revoked() || got.Fingerprint != "fp-renewed" {
		t.Errorf("identity after refused renewal = %+v, want still revoked and unchanged", got)
	}
	if err := pg.RenewIdentity("missing-device", next, now); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("renewing an unknown device = %v, want ErrUnknownDevice", err)
	}
}
