package v1

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)

// validSyncRequest returns a request that passes validation, so each test can
// break exactly one thing.
func validSyncRequest() *SyncRequest {
	return &SyncRequest{
		Protocol: Version,
		Agent: AgentInfo{
			UUID:     "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab",
			Version:  "1.2.0",
			Platform: "windows",
			Arch:     "amd64",
			Channel:  "stable",
		},
		SentAt: testNow,
		Queue:  QueueState{Depth: 3, Pressure: PressureNormal},
		Inventory: []InventoryItem{{
			ItemID:      "inv-1",
			CollectedAt: testNow,
			ContentHash: "sha256:abc",
			OS:          &OSInfo{Name: "Windows Server 2022", Build: "20348.2582"},
			Software:    []SoftwareItem{{Name: "OpenSSL", Version: "3.0.7"}},
		}},
		Findings: []Finding{{
			ItemID:     "fnd-1",
			Source:     SourceVuln,
			Identifier: "CVE-2024-0001",
			Severity:   SeverityHigh,
			ObservedAt: testNow,
			State:      FindingOpen,
			Evidence:   map[string]string{"package": "openssl"},
		}},
		Patch: []PatchState{{ItemID: "pat-1", CollectedAt: testNow, Missing: []string{"KB5034441"}}},
		JobResults: []JobResult{{
			ItemID:     "res-1",
			JobID:      "job-1",
			State:      JobSucceeded,
			StartedAt:  testNow,
			FinishedAt: testNow.Add(2 * time.Minute),
		}},
		Logs: []LogEntry{{ItemID: "log-1", Level: "warn", Module: "comms", At: testNow, Message: "queued"}},
	}
}

func TestSyncRequestValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*SyncRequest)
		wantErr string
	}{
		{
			name:   "valid batch passes",
			mutate: func(*SyncRequest) {},
		},
		{
			name: "valid batch with no queued items passes",
			mutate: func(r *SyncRequest) {
				r.Inventory, r.Findings, r.Patch, r.JobResults, r.Logs = nil, nil, nil, nil, nil
				r.Queue = QueueState{Depth: 0, Pressure: PressureNormal}
			},
		},
		{
			name:    "missing protocol is rejected",
			mutate:  func(r *SyncRequest) { r.Protocol = 0 },
			wantErr: "protocol is required",
		},
		{
			name:    "missing agent uuid is rejected",
			mutate:  func(r *SyncRequest) { r.Agent.UUID = "" },
			wantErr: "agent.uuid is required",
		},
		{
			name:    "missing agent version is rejected",
			mutate:  func(r *SyncRequest) { r.Agent.Version = "" },
			wantErr: "agent.version is required",
		},
		{
			name:    "missing agent platform is rejected",
			mutate:  func(r *SyncRequest) { r.Agent.Platform = "" },
			wantErr: "agent.platform is required",
		},
		{
			name:    "missing agent arch is rejected",
			mutate:  func(r *SyncRequest) { r.Agent.Arch = "" },
			wantErr: "agent.arch is required",
		},
		{
			name:    "missing sent_at is rejected",
			mutate:  func(r *SyncRequest) { r.SentAt = time.Time{} },
			wantErr: "sent_at is required",
		},
		{
			name:    "negative queue depth is rejected",
			mutate:  func(r *SyncRequest) { r.Queue.Depth = -1 },
			wantErr: "queue.depth",
		},
		{
			name:    "unknown queue pressure is rejected",
			mutate:  func(r *SyncRequest) { r.Queue.Pressure = "critical" },
			wantErr: "queue.pressure",
		},
		{
			name: "batch above the item limit is rejected",
			mutate: func(r *SyncRequest) {
				r.Logs = make([]LogEntry, MaxItemsPerSync)
				for i := range r.Logs {
					r.Logs[i] = LogEntry{ItemID: "log-bulk-" + strconv.Itoa(i), Module: "comms", At: testNow}
				}
			},
			wantErr: "the limit is 500",
		},
		{
			name:    "duplicate item id across streams is rejected",
			mutate:  func(r *SyncRequest) { r.Inventory[0].ItemID = "fnd-1" },
			wantErr: `duplicate item_id "fnd-1"`,
		},
		{
			name:    "inventory without item id is rejected",
			mutate:  func(r *SyncRequest) { r.Inventory[0].ItemID = "" },
			wantErr: "inventory item_id is required",
		},
		{
			name:    "inventory without collected_at is rejected",
			mutate:  func(r *SyncRequest) { r.Inventory[0].CollectedAt = time.Time{} },
			wantErr: "collected_at is required",
		},
		{
			name:    "inventory without content hash is rejected",
			mutate:  func(r *SyncRequest) { r.Inventory[0].ContentHash = "" },
			wantErr: "content_hash is required",
		},
		{
			name:    "unknown finding source is rejected",
			mutate:  func(r *SyncRequest) { r.Findings[0].Source = "scanner" },
			wantErr: "source",
		},
		{
			name:    "finding without identifier is rejected",
			mutate:  func(r *SyncRequest) { r.Findings[0].Identifier = "" },
			wantErr: "identifier is required",
		},
		{
			name:    "unknown severity is rejected",
			mutate:  func(r *SyncRequest) { r.Findings[0].Severity = "urgent" },
			wantErr: "severity",
		},
		{
			name:    "unknown finding state is rejected",
			mutate:  func(r *SyncRequest) { r.Findings[0].State = "triaged" },
			wantErr: "state",
		},
		{
			name:    "finding without observed_at is rejected",
			mutate:  func(r *SyncRequest) { r.Findings[0].ObservedAt = time.Time{} },
			wantErr: "observed_at is required",
		},
		{
			name:    "patch state without collected_at is rejected",
			mutate:  func(r *SyncRequest) { r.Patch[0].CollectedAt = time.Time{} },
			wantErr: "collected_at is required",
		},
		{
			name:    "job result without job id is rejected",
			mutate:  func(r *SyncRequest) { r.JobResults[0].JobID = "" },
			wantErr: "job_id is required",
		},
		{
			name:    "unknown job result state is rejected",
			mutate:  func(r *SyncRequest) { r.JobResults[0].State = "partial" },
			wantErr: "state",
		},
		{
			name:    "job result requiring timestamps is rejected",
			mutate:  func(r *SyncRequest) { r.JobResults[0].FinishedAt = time.Time{} },
			wantErr: "started_at and finished_at are required",
		},
		{
			name:    "job result finishing before it starts is rejected",
			mutate:  func(r *SyncRequest) { r.JobResults[0].FinishedAt = testNow.Add(-time.Minute) },
			wantErr: "finished_at precedes started_at",
		},
		{
			name:    "log entry without module is rejected",
			mutate:  func(r *SyncRequest) { r.Logs[0].Module = "" },
			wantErr: "module is required",
		},
		{
			name:    "log entry without timestamp is rejected",
			mutate:  func(r *SyncRequest) { r.Logs[0].At = time.Time{} },
			wantErr: "at is required",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := validSyncRequest()
			tc.mutate(req)

			err := req.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestSyncRequestTotalItems(t *testing.T) {
	req := validSyncRequest()
	if got, want := req.TotalItems(), 5; got != want {
		t.Fatalf("TotalItems() = %d, want %d", got, want)
	}

	req = &SyncRequest{}
	if got := req.TotalItems(); got != 0 {
		t.Fatalf("TotalItems() = %d, want 0", got)
	}
}
