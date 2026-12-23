package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"cscanner/internal/update"
)

// The generated repository is accepted by the real update client: it verifies
// the metadata chain, stages the target for the matching platform and refuses
// the target on another platform.
func TestGeneratedRepositoryPassesTheUpdateClient(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "cscanner-agent")
	body := []byte("development agent binary v2")
	if err := os.WriteFile(pkg, body, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "repo")
	opts := options{
		Out: out, Package: pkg, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Version: "9.9.9", Protocol: 1, Product: "CScanner",
		RootVersion: 1, Expires: 24 * time.Hour,
	}
	if err := generate(opts); err != nil {
		t.Fatalf("generate: %v", err)
	}
	for _, name := range []string{"root.json", "timestamp.json", "snapshot.json", "targets.json", filepath.Join("targets", "agent", runtime.GOOS+"-"+runtime.GOARCH)} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Errorf("generated repository is missing %s: %v", name, err)
		}
	}

	srv := httptest.NewServer(http.FileServer(http.Dir(out)))
	defer srv.Close()

	newClient := func(goos string) *update.Client {
		t.Helper()
		c, err := update.New(update.Config{
			Origin:         srv.URL,
			StateDir:       t.TempDir(),
			RootFile:       filepath.Join(out, "root.json"),
			GOOS:           goos,
			GOARCH:         runtime.GOARCH,
			Protocol:       1,
			CurrentVersion: "0.0.1",
			Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatalf("update.New: %v", err)
		}
		return c
	}

	staged, err := newClient(runtime.GOOS).Check(context.Background())
	if err != nil {
		t.Fatalf("Check against the generated repository: %v", err)
	}
	if staged == nil || staged.Version != "9.9.9" {
		t.Fatalf("staged = %+v, want version 9.9.9", staged)
	}
	sum := sha256.Sum256(body)
	if staged.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("staged sha256 = %s, want the package hash", staged.SHA256)
	}

	// Another platform finds no target for itself rather than installing this one.
	other := "windows"
	if runtime.GOOS == "windows" {
		other = "linux"
	}
	staged, err = newClient(other).Check(context.Background())
	if err != nil {
		t.Fatalf("Check for another platform: %v", err)
	}
	if staged != nil {
		t.Errorf("another platform staged %+v, want nothing", staged)
	}
}

func TestGenerateRefusesBadInputAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "agent")
	if err := os.WriteFile(pkg, []byte("binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := options{
		Out: filepath.Join(dir, "repo"), Package: pkg, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Version: "1.0.0", Protocol: 1, RootVersion: 1, Expires: time.Hour,
	}
	bad := []func(*options){
		func(o *options) { o.Package = "" },
		func(o *options) { o.Version = "" },
		func(o *options) { o.OS = "solaris" },
		func(o *options) { o.Arch = "mips" },
		func(o *options) { o.Protocol = 0 },
		func(o *options) { o.Package = filepath.Join(dir, "missing") },
	}
	for i, mutate := range bad {
		o := base
		mutate(&o)
		if err := generate(o); err == nil {
			t.Errorf("case %d: generate accepted bad options %+v", i, o)
		}
	}

	if err := generate(base); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if err := generate(base); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("generate over an existing repository = %v, want a refusal naming -force", err)
	}
	force := base
	force.Force = true
	if err := generate(force); err != nil {
		t.Fatalf("generate with -force: %v", err)
	}
}
