package store

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cscanner/internal/protocol/v1"
)

// A backup has to carry the CA, the policy signing key and the TLS material as
// well as the document: an agent's enrolment and the policy it verifies depend
// on files beside state.json (UPGRADE.md §7). The round trip therefore asserts a
// non-document file survived, not just that the device came back.
func TestBackupAndRestoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, _, err := s.Apply(testRequest(), time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC), nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	caDir := filepath.Join(dir, "ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	const keyMaterial = "non-production test key material"
	if err := os.WriteFile(filepath.Join(caDir, "agent-ca.key"), []byte(keyMaterial), 0o600); err != nil {
		t.Fatalf("writing CA key: %v", err)
	}

	archive := filepath.Join(t.TempDir(), "snapshot.tar.gz")
	snap, err := s.Backup(archive)
	if err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if snap.StateVersion != schemaVersion {
		t.Errorf("backup schema version = %d, want %d", snap.StateVersion, schemaVersion)
	}
	if snap.Files < 2 {
		t.Errorf("backup captured %d files, want at least state.json and the CA key", snap.Files)
	}

	target := filepath.Join(t.TempDir(), "restored")
	restored, err := Restore(archive, target)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if restored.Files != snap.Files || restored.Bytes != snap.Bytes {
		t.Errorf("restored %d files/%d bytes, want %d/%d", restored.Files, restored.Bytes, snap.Files, snap.Bytes)
	}
	got, err := os.ReadFile(filepath.Join(target, "ca", "agent-ca.key"))
	if err != nil {
		t.Fatalf("reading restored CA key: %v", err)
	}
	if string(got) != keyMaterial {
		t.Errorf("restored CA key = %q, want %q", got, keyMaterial)
	}

	reopened, err := Open(target)
	if err != nil {
		t.Fatalf("Open(restored): %v", err)
	}
	devices := reopened.Devices()
	if len(devices) != 1 {
		t.Fatalf("restored devices = %d, want 1", len(devices))
	}
	if devices[0].UUID != testRequest().Agent.UUID || devices[0].Syncs != 1 {
		t.Errorf("restored device = %+v, want uuid %s after one sync", devices[0], testRequest().Agent.UUID)
	}
}

// TestUpgradeFromTheShippedFormat loads a document frozen in the on-disk format
// this project shipped before backup/restore existed, in the way an upgraded
// server must: opening an operator's existing data directory. It fails if a
// later change alters the format without bumping the schema and migrating,
// which is the "one version boundary" a release may cross.
func TestUpgradeFromTheShippedFormat(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "state-v1.json"))
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, stateFileName), raw, 0o600); err != nil {
		t.Fatalf("writing fixture: %v", err)
	}

	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open rejected the shipped format: %v", err)
	}
	devices := s.Devices()
	if len(devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(devices))
	}
	d := devices[0]
	if d.UUID != "0f5f2c1e-5b6a-4d7e-8f00-1234567890ab" || d.AgentVersion != "1.2.0" || d.Syncs != 3 {
		t.Errorf("device = %+v, want the recorded uuid, agent 1.2.0 and 3 syncs", d)
	}
	if len(d.Findings) == 0 {
		t.Error("findings were lost when the document was upgraded")
	}
	if d.PolicyRevision != 4 {
		t.Errorf("policy revision = %d, want the recorded 4", d.PolicyRevision)
	}
	policy, ok := s.Policy()
	if !ok || policy.Revision != 4 || len(policy.Document) == 0 || policy.Signature == "" {
		t.Errorf("published policy = %+v (present %v), want revision 4 with its signed document", policy, ok)
	}
	if len(s.Devices()) != 1 || s.Totals().Devices != 1 {
		t.Errorf("totals = %+v, want one device", s.Totals())
	}

	// The upgraded server must keep writing the same format, or the next
	// restart would read a document it cannot parse.
	if _, _, err := s.Apply(testRequest(), time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), nil); err != nil {
		t.Fatalf("Apply after upgrade: %v", err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("reopening the document this build wrote: %v", err)
	}
}

func TestRestoreRefusesAnEntryThatEscapesTheTarget(t *testing.T) {
	archive := writeArchive(t, archiveEntry{name: "../escaped.txt", body: "x"})
	target := filepath.Join(t.TempDir(), "data")
	if _, err := Restore(archive, target); err == nil {
		t.Fatal("Restore accepted an entry outside the data directory")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(target), "escaped.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("escaped.txt was written outside the target (stat error %v)", err)
	}
}

func TestRestoreRefusesAbsoluteAndLinkEntries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry archiveEntry
	}{
		{"absolute", archiveEntry{name: "/etc/cscanner/state.json", body: `{"schema_version":1}`}},
		{"drive", archiveEntry{name: `C:\cscanner\state.json`, body: `{"schema_version":1}`}},
		{"symlink", archiveEntry{name: "state.json", typeflag: tar.TypeSymlink}},
		{"hardlink", archiveEntry{name: "state.json", typeflag: tar.TypeLink}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := writeArchive(t, tc.entry)
			if _, err := Restore(archive, filepath.Join(t.TempDir(), "data")); err == nil {
				t.Fatalf("Restore accepted a %s entry", tc.name)
			}
		})
	}
}

// A destination inside the data directory makes the walk read the archive it is
// writing, so the backup would contain a truncated copy of itself. It must fail
// before anything is written rather than produce a self-containing archive.
func TestBackupRefusesADestinationInsideTheDataDirectory(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	dest := filepath.Join(dir, "snapshot.tar.gz")
	if _, err := s.Backup(dest); err == nil {
		t.Fatal("Backup wrote its archive inside the data directory it was archiving")
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused backup left an archive at %s", dest)
	}
}

// The target is inspected before the archive is opened: a populated data
// directory is the operator's problem to fix, and reporting a corrupt archive
// instead would send them looking at the wrong file.
func TestRestoreChecksTheTargetBeforeTheArchive(t *testing.T) {
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, stateFileName), []byte(`{"schema_version": 1}`), 0o600); err != nil {
		t.Fatalf("writing existing state: %v", err)
	}
	notAnArchive := filepath.Join(t.TempDir(), "snapshot.tar.gz")
	if err := os.WriteFile(notAnArchive, []byte("not a gzip stream"), 0o600); err != nil {
		t.Fatalf("writing invalid archive: %v", err)
	}
	_, err := Restore(notAnArchive, target)
	if err == nil {
		t.Fatal("Restore accepted a populated data directory")
	}
	if !strings.Contains(err.Error(), "is not empty") {
		t.Errorf("error = %v, want the populated target reported before the archive is read", err)
	}
}

func TestRestoreRefusesANewerSchema(t *testing.T) {
	archive := writeArchive(t, archiveEntry{name: "state.json", body: `{"schema_version": 99, "devices": {}}`})
	_, err := Restore(archive, filepath.Join(t.TempDir(), "data"))
	if err == nil {
		t.Fatal("Restore accepted a schema this build does not support")
	}
	if !strings.Contains(err.Error(), "schema version 99") {
		t.Errorf("error = %v, want it to name the snapshot's schema version", err)
	}
}

func TestRestoreRefusesAPopulatedDataDirectory(t *testing.T) {
	archive := writeArchive(t, archiveEntry{name: "state.json", body: `{"schema_version": 1, "devices": {}}`})
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, stateFileName), []byte(`{"schema_version": 1}`), 0o600); err != nil {
		t.Fatalf("writing existing state: %v", err)
	}
	if _, err := Restore(archive, target); err == nil {
		t.Fatal("Restore overwrote a populated data directory")
	}
}

func TestRestoreRefusesAnEmptyArchive(t *testing.T) {
	archive := writeArchive(t)
	if _, err := Restore(archive, filepath.Join(t.TempDir(), "data")); err == nil {
		t.Fatal("Restore accepted an archive with no state document")
	}
}

func TestBackupRefusesALinkInTheDataDirectory(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, stateFileName), filepath.Join(dir, "state-link.json")); err != nil {
		t.Skipf("cannot create a symlink on this host: %v", err)
	}
	archive := filepath.Join(t.TempDir(), "snapshot.tar.gz")
	if _, err := s.Backup(archive); err == nil {
		t.Fatal("Backup accepted a data directory containing a symbolic link")
	}
	if _, err := os.Stat(archive); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed backup left an archive at %s", archive)
	}
}

// The per-device history is bounded (ARCHITECTURE.md §4.3): a long-running
// endpoint must not grow the document without limit, and the newest entries are
// the ones kept.
func TestStoredLogHistoryIsBounded(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	at := time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
	req := testRequest()
	req.Logs = nil
	const total = maxLogs + 20
	for i := 0; i < total; i++ {
		req.Logs = append(req.Logs, v1.LogEntry{
			ItemID:  "log-" + strconv.Itoa(i),
			Level:   "info",
			Module:  "inventory",
			At:      at.Add(time.Duration(i) * time.Second),
			Message: "entry",
		})
	}
	if _, _, err := s.Apply(req, at, nil); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	s.mu.Lock()
	logs := s.state.Devices[req.Agent.UUID].Logs
	last := logs[len(logs)-1].ItemID
	s.mu.Unlock()
	if len(logs) != maxLogs {
		t.Errorf("stored log entries = %d, want the bound %d", len(logs), maxLogs)
	}
	if want := "log-" + strconv.Itoa(total-1); last != want {
		t.Errorf("newest stored entry = %q, want %q: the trim must drop the oldest", last, want)
	}

	// The bound has to survive the restart, not only hold in memory.
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if len(reopened.state.Devices[req.Agent.UUID].Logs) != maxLogs {
		t.Errorf("persisted log entries = %d, want %d", len(reopened.state.Devices[req.Agent.UUID].Logs), maxLogs)
	}
}

type archiveEntry struct {
	name     string
	body     string
	typeflag byte
}

// writeArchive builds a tar.gz the way a restore would read it, so a test can
// present an entry a well-behaved backup would never produce.
func writeArchive(t *testing.T, entries ...archiveEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("creating archive: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		flag := e.typeflag
		if flag == 0 {
			flag = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Typeflag: flag, Mode: 0o600, Size: int64(len(e.body))}
		switch flag {
		case tar.TypeDir:
			hdr.Mode = 0o700
		case tar.TypeSymlink, tar.TypeLink:
			hdr.Linkname = "/etc/passwd"
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("writing header %s: %v", e.name, err)
		}
		if flag == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("writing %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("closing tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("closing gzip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("closing archive: %v", err)
	}
	return path
}
