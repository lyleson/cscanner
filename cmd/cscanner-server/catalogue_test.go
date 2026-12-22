package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cscanner/internal/patch"
)

const testVendorCatalogue = `{
  "catalogue_version": "vendor-2026.12",
  "entries": [
    {"id": "KB2", "supersedes": ["KB1", "KB0"]},
    {"id": "KB1", "supersedes": ["KB0"]},
    {"id": "KB0"}
  ],
  "baselines": []
}`

func TestRunCatalogueImportWritesNormalizedFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "vendor.json")
	if err := os.WriteFile(in, []byte(testVendorCatalogue), 0o600); err != nil {
		t.Fatal(err)
	}

	var summary bytes.Buffer
	if err := runCatalogueImport(in, "", &summary); err != nil {
		t.Fatalf("validate only: %v", err)
	}
	if !strings.Contains(summary.String(), "validated catalogue vendor-2026.12: 3 entries") {
		t.Errorf("summary = %q", summary.String())
	}

	outPath := filepath.Join(dir, "catalogue.json")
	var out bytes.Buffer
	if err := runCatalogueImport(in, outPath, &out); err != nil {
		t.Fatalf("runCatalogueImport: %v", err)
	}
	for _, want := range []string{"imported catalogue vendor-2026.12: 3 entries", "input sha256", "output sha256"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output = %q, want it to contain %q", out.String(), want)
		}
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := patch.Load(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("normalized catalogue does not load: %v", err)
	}
	var kb2, kb1 patch.Entry
	for _, e := range canonical.Entries {
		switch e.ID {
		case "KB2":
			kb2 = e
		case "KB1":
			kb1 = e
		}
	}
	if got := strings.Join(kb2.Supersedes, ","); got != "KB1" {
		t.Errorf("KB2 supersedes = %q, want the reduced edge KB1", got)
	}
	if got := strings.Join(kb1.SupersededBy, ","); got != "KB2" {
		t.Errorf("KB1 superseded_by = %q, want KB2", got)
	}
	if !strings.Contains(string(data), `"superseded_by"`) {
		t.Error("normalized file does not carry the superseded_by inverse")
	}
}

func TestRunCatalogueImportRefusesCycleAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "bad.json")
	bad := `{"catalogue_version":"v","entries":[{"id":"KB1","supersedes":["KB2"]},{"id":"KB2","supersedes":["KB1"]}]}`
	if err := os.WriteFile(in, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out.json")
	err := runCatalogueImport(in, outPath, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("error = %v, want a cycle refusal", err)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Errorf("a refused import wrote %s", outPath)
	}
	if err := runCatalogueImport("", "", io.Discard); err == nil || !strings.Contains(err.Error(), "-catalogue") {
		t.Errorf("missing -catalogue error = %v", err)
	}
}
