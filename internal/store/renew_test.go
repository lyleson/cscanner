package store

import (
	"errors"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

func TestRenewIdentityKeepsEpochAndRefusesRevoked(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	if err := s.EnrollDevice(Enrollment{
		DeviceID:  "device-renew",
		TokenHash: "sha256:token-renew",
		Agent:     v1.AgentInfo{Platform: "windows", Arch: "amd64", Version: "1.2.0", Channel: "stable"},
		Identity: Identity{
			Fingerprint: "sha256:old",
			Serial:      "1",
			PublicKey:   "OLDKEY",
			IssuedAt:    now,
			ExpiresAt:   now.Add(365 * 24 * time.Hour),
		},
	}, now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}

	renewedAt := now.Add(340 * 24 * time.Hour)
	next := Identity{
		Fingerprint: "sha256:new",
		Serial:      "2",
		PublicKey:   "NEWKEY",
		IssuedAt:    renewedAt,
		ExpiresAt:   renewedAt.Add(365 * 24 * time.Hour),
		Epoch:       99, // renewal preserves the stored epoch, not the caller's
	}
	if err := s.RenewIdentity("device-renew", next, renewedAt); err != nil {
		t.Fatalf("RenewIdentity: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, ok := reopened.Identity("device-renew")
	if !ok {
		t.Fatal("the renewed identity was not persisted")
	}
	if got.Fingerprint != "sha256:new" || got.Serial != "2" || got.PublicKey != "NEWKEY" {
		t.Errorf("renewed identity = %+v, want the new certificate material", got)
	}
	if got.Epoch != 1 {
		t.Errorf("epoch after renewal = %d, want the enrollment epoch 1", got.Epoch)
	}
	if got.Revoked() {
		t.Error("renewal marked the identity revoked")
	}

	if _, err := reopened.Revoke("device-renew", "lost", renewedAt.Add(time.Hour)); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := reopened.RenewIdentity("device-renew", Identity{
		Fingerprint: "sha256:third", Serial: "3", PublicKey: "THIRDKEY",
	}, renewedAt.Add(2*time.Hour)); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("renewing a revoked identity = %v, want ErrDeviceRevoked", err)
	}
	got, _ = reopened.Identity("device-renew")
	if !got.Revoked() || got.Fingerprint != "sha256:new" {
		t.Errorf("identity after a refused renewal = %+v, want it still revoked with the previous certificate", got)
	}

	if err := reopened.RenewIdentity("missing-device", next, renewedAt); !errors.Is(err, ErrUnknownDevice) {
		t.Errorf("renewing an unknown device = %v, want ErrUnknownDevice", err)
	}
}
