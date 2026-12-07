//go:build windows

package winsvc

import (
	"context"
	"slices"
	"testing"
	"time"
)

// go test is not started by the SCM, so the wrapper must step aside instead of
// waiting for controls that will never arrive.
func TestRunStepsAsideForAConsoleProcess(t *testing.T) {
	ran := false
	handled, err := Run("cscanner-agent", func(context.Context) error { ran = true; return nil })
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if handled {
		t.Error("Run claimed a console process as a service")
	}
	if ran {
		t.Error("Run ran the agent in a console process")
	}
}

func TestRunNeedsAServiceName(t *testing.T) {
	ran := false
	handled, err := Run("", func(context.Context) error { ran = true; return nil })
	if err == nil {
		t.Error("Run without a service name succeeded")
	}
	if handled || ran {
		t.Error("Run acted without a service name")
	}
}

// A stop can arrive between the START_PENDING and RUNNING reports. The SCM must
// never be told RUNNING after STOP_PENDING, and nothing may follow STOPPED: the
// service would look like it refused to stop or came back to life.
func TestReportedStatesOnlyMoveForward(t *testing.T) {
	cases := []struct {
		name  string
		tried []uint32
		want  []uint32
	}{
		{
			name:  "a normal run is reported in full",
			tried: []uint32{stateStartPending, stateRunning, stateStopPending, stateStopped},
			want:  []uint32{stateStartPending, stateRunning, stateStopPending, stateStopped},
		},
		{
			name:  "a stop during startup drops the running report",
			tried: []uint32{stateStartPending, stateStopPending, stateRunning, stateStopped},
			want:  []uint32{stateStartPending, stateStopPending, stateStopped},
		},
		{
			name:  "a stop before the first report skips the start",
			tried: []uint32{stateStopPending, stateStartPending, stateRunning, stateStopped},
			want:  []uint32{stateStopPending, stateStopped},
		},
		{
			name:  "a stopped service reports nothing more",
			tried: []uint32{stateStartPending, stateRunning, stateStopped, stateRunning, stateStopPending},
			want:  []uint32{stateStartPending, stateRunning, stateStopped},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var state uint32
			var got []uint32
			for _, next := range tc.tried {
				if mayReport(state, next) {
					state = next
					got = append(got, next)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("reported states %v, want %v", got, tc.want)
			}
		})
	}
}

// An unknown service has to fail promptly: waiting out the helper's budget would
// leave the agent's service down for no reason.
func TestRestartServiceReportsAnUnknownService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := RestartService(ctx, "cscanner-agent-does-not-exist")
	if err == nil {
		t.Fatal("restarting a service that does not exist succeeded")
	}
	if ctx.Err() != nil {
		t.Fatalf("restarting an unknown service waited instead of failing: %v", err)
	}
}
