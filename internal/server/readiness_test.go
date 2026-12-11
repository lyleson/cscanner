package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"cscanner/internal/store"
)

// readyServer builds a server over data with the given free-space floor.
func readyServer(t *testing.T, data *store.Store, minFree uint64) *Server {
	t.Helper()
	s, err := New(Config{
		Data:         data,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		ReadyMinFree: minFree,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// getReady asks /readyz without credentials, as a load balancer would.
func getReady(t *testing.T, s *Server) (*http.Response, readyView) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	var view readyView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decoding the readiness answer %q: %v", rec.Body.String(), err)
	}
	return rec.Result(), view
}

func TestReadyReportsStoreSpaceAndCatalogue(t *testing.T) {
	data, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("opening the store: %v", err)
	}
	resp, view := getReady(t, readyServer(t, data, 0))

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200: a missing catalogue degrades, it does not stop the server", resp.StatusCode)
	}
	if view.Status != "degraded" {
		t.Errorf("status = %q, want degraded without a catalogue", view.Status)
	}
	if !view.Checks.Store.OK {
		t.Errorf("store = %+v, want a writable directory", view.Checks.Store)
	}
	if !view.Checks.Space.OK || view.Checks.Space.FreeBytes == 0 {
		t.Errorf("space = %+v, want the free bytes of the data directory", view.Checks.Space)
	}
	if view.Checks.Catalogue.OK {
		t.Errorf("catalogue = %+v, want it reported as missing", view.Checks.Catalogue)
	}
}

func TestReadyWithACatalogueIsReady(t *testing.T) {
	data, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("opening the store: %v", err)
	}
	s, err := New(Config{
		Data:      data,
		Catalogue: testCatalogue(t),
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	resp, view := getReady(t, s)

	if resp.StatusCode != http.StatusOK || view.Status != "ready" {
		t.Errorf("status = %d %q, want 200 ready", resp.StatusCode, view.Status)
	}
	if !view.Checks.Catalogue.OK {
		t.Errorf("catalogue = %+v, want it loaded", view.Checks.Catalogue)
	}
}

func TestReadyFailsWhenTheDataDirectoryCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	data, err := store.Open(dir)
	if err != nil {
		t.Fatalf("opening the store: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatalf("removing the data directory: %v", err)
	}
	resp, view := getReady(t, readyServer(t, data, 0))

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", resp.StatusCode)
	}
	if view.Status != "unready" || view.Checks.Store.OK {
		t.Errorf("view = %+v, want an unready store", view)
	}
	if view.Checks.Store.Reason == "" {
		t.Error("the store check has no reason, so an operator cannot act on it")
	}
}

func TestReadyFailsBelowTheFreeSpaceFloor(t *testing.T) {
	data, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("opening the store: %v", err)
	}
	resp, view := getReady(t, readyServer(t, data, ^uint64(0)))

	if resp.StatusCode != http.StatusServiceUnavailable || view.Status != "unready" {
		t.Errorf("status = %d %q, want 503 unready", resp.StatusCode, view.Status)
	}
	if view.Checks.Space.OK {
		t.Errorf("space = %+v, want the floor to fail it", view.Checks.Space)
	}
	if view.Checks.Space.MinFreeBytes != ^uint64(0) {
		t.Errorf("min_free_bytes = %d, want the configured floor", view.Checks.Space.MinFreeBytes)
	}
}

func TestReadySkipsTheFilesystemForAnInMemoryStore(t *testing.T) {
	resp, view := getReady(t, readyServer(t, store.NewMemory(), 0))

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if !view.Checks.Store.OK || !view.Checks.Space.OK {
		t.Errorf("checks = %+v, want an in-memory store to pass without a disk", view.Checks)
	}
	if view.Checks.Space.Reason != "in-memory store" {
		t.Errorf("space reason = %q, want it to say why free space is not measured", view.Checks.Space.Reason)
	}
}
