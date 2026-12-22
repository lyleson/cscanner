package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"cscanner/internal/patch"
)

// runCatalogueImport validates a catalogue file and, when outPath is set,
// writes its canonical normalized form atomically. It prints the catalogue
// version, counts and input/output SHA-256 hashes, so the import can be
// recorded in the operator's change history (ARCHITECTURE.md §6.1.1).
func runCatalogueImport(inPath, outPath string, out io.Writer) error {
	inPath = strings.TrimSpace(inPath)
	outPath = strings.TrimSpace(outPath)
	if inPath == "" {
		return errors.New("catalogue needs -catalogue <file>: the catalogue JSON to validate or import")
	}
	raw, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("reading catalogue %s: %w", inPath, err)
	}
	catalogue, err := patch.Load(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("validating catalogue %s: %w", inPath, err)
	}
	canonical := catalogue.Canonical()
	inSum := sha256.Sum256(raw)
	if outPath == "" {
		fmt.Fprintf(out, "validated catalogue %s: %d entries, %d baselines, input sha256 %s\n",
			canonical.Version, len(canonical.Entries), len(canonical.Baselines), hex.EncodeToString(inSum[:]))
		return nil
	}
	encoded, err := canonical.CanonicalJSON()
	if err != nil {
		return fmt.Errorf("encoding the normalized catalogue: %w", err)
	}
	if err := writeFileAtomic(outPath, encoded, 0o644); err != nil {
		return fmt.Errorf("writing normalized catalogue %s: %w", outPath, err)
	}
	outSum := sha256.Sum256(encoded)
	fmt.Fprintf(out, "imported catalogue %s: %d entries, %d baselines\n",
		canonical.Version, len(canonical.Entries), len(canonical.Baselines))
	fmt.Fprintf(out, "input sha256 %s\n", hex.EncodeToString(inSum[:]))
	fmt.Fprintf(out, "output sha256 %s written to %s\n", hex.EncodeToString(outSum[:]), outPath)
	return nil
}

// writeFileAtomic writes data to a temporary file beside path and renames it
// into place, so a failed write never leaves a half-written catalogue.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".cscanner-catalogue-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
