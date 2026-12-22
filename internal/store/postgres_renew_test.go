package store

import (
	"errors"
	"testing"
	"time"
)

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
