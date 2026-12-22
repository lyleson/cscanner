package store

import (
	"errors"
	"testing"
	"time"
)

func TestEnrollDeviceUsesTokenGroup(t *testing.T) {
	s := NewMemory()
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	uuid := "0f5f2c1e-5b6a-4d7e-8f00-000000000038"
	e := testEnrollment(uuid, "token-group-1", now)
	e.Group = "ring-1"
	if err := s.EnrollDevice(e, now); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	if got := s.state.Devices[uuid].Group; got != "ring-1" {
		t.Errorf("device group = %q, want the token's ring-1", got)
	}

	bad := testEnrollment("0f5f2c1e-5b6a-4d7e-8f00-000000000039", "token-group-2", now)
	bad.Group = "not a group"
	if err := s.EnrollDevice(bad, now); !errors.Is(err, ErrInvalidGroup) {
		t.Errorf("invalid token group = %v, want ErrInvalidGroup", err)
	}
	if _, used := s.state.Devices["0f5f2c1e-5b6a-4d7e-8f00-000000000039"]; used {
		t.Error("an invalid group still enrolled the device")
	}
}
