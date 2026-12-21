package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// Support bundle upload limits. The base64 body is larger than the decoded ZIP;
// the uncompressed cap bounds the work done while checking the manifest against
// the archive without extracting anything to disk.
const (
	maxDiagBundleRequestBytes      = 24 << 20
	maxDiagBundleBytes             = 16 << 20
	maxDiagBundleUncompressedBytes = 32 << 20
	maxDiagManifestBytes           = 64 << 10
)

// diagBundleManifest is the server's view of manifest.json inside a bundle.
type diagBundleManifest struct {
	SchemaVersion int               `json:"schema_version"`
	GeneratedAt   time.Time         `json:"generated_at"`
	AgentVersion  string            `json:"agent_version"`
	UploadNotice  string            `json:"upload_notice,omitempty"`
	Entries       []diagBundleEntry `json:"entries"`
}

type diagBundleEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Bytes       int64  `json:"bytes"`
	SHA256      string `json:"sha256"`
	Redacted    bool   `json:"redacted"`
}

// handleDiagBundle accepts POST /api/v1/diag/bundle: an operator-requested,
// redacted support bundle upload from an agent (AGENT_SPEC.md §6, §10).
//
// The request is authenticated like a sync: with enrollment on, it must arrive
// over mutual TLS with the issued certificate and a signed envelope over the
// exact body. The server validates the archive and its manifest before storing
// it; it never extracts the archive. Nothing here makes an agent upload a
// bundle: uploads happen only when an operator asks the agent's admin-only
// local diagnostics endpoint to send one.
func (s *Server) handleDiagBundle(w http.ResponseWriter, r *http.Request) {
	var req v1.DiagBundleRequest
	body, err := decodeJSONBodyLimit(w, r, &req, maxDiagBundleRequestBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	if code, message := s.authenticate(r, req.Agent.UUID, body); code != "" {
		s.log.Warn("diagnostic bundle upload refused", "agent_uuid", req.Agent.UUID, "code", code)
		writeError(w, envelopeStatus(code), code, message)
		return
	}
	if !protocol.Supports(req.Protocol) {
		writeIncompatible(w, req.Protocol)
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid, err.Error())
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.BundleBase64)
	if err != nil || len(raw) == 0 {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			"bundle_base64 must be a non-empty base64 ZIP archive")
		return
	}
	if len(raw) > maxDiagBundleBytes {
		writeError(w, http.StatusRequestEntityTooLarge, protocol.CodeSchemaInvalid,
			fmt.Sprintf("the support bundle is %d bytes; the limit is %d", len(raw), maxDiagBundleBytes))
		return
	}
	manifest, err := validateDiagBundle(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, protocol.CodeSchemaInvalid,
			"the support bundle is invalid: "+err.Error())
		return
	}
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	id := diagBundleID(req.Agent.UUID, now, hash)
	if err := s.storeDiagBundle(id, raw); err != nil {
		s.log.Error("storing diagnostic support bundle failed",
			"agent_uuid", req.Agent.UUID, "bundle_id", id, "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the support bundle could not be stored; retry the upload")
		return
	}
	s.log.Info("diagnostic support bundle stored",
		"agent_uuid", req.Agent.UUID,
		"bundle_id", id,
		"bytes", len(raw),
		"sha256", hash,
		"entries", len(manifest.Entries),
	)
	writeJSON(w, http.StatusCreated, v1.DiagBundleResponse{
		Protocol: protocol.Current,
		Stored:   true,
		ID:       id,
		SHA256:   hash,
		Bytes:    int64(len(raw)),
		Entries:  len(manifest.Entries),
	})
}

// validateDiagBundle checks that raw is a ZIP whose first member is
// manifest.json, whose manifest lists exactly the other members with matching
// sizes and SHA-256 hashes, whose members are regular files with safe single
// path components, and whose every entry is marked redacted. Nothing is written
// to disk while validating.
func validateDiagBundle(raw []byte) (*diagBundleManifest, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("not a ZIP archive: %w", err)
	}
	if len(zr.File) < 2 {
		return nil, errors.New("the archive has no manifest and content members")
	}
	if zr.File[0].Name != "manifest.json" {
		return nil, errors.New("manifest.json must be the first member")
	}
	for _, f := range zr.File {
		if !safeBundleName(f.Name) {
			return nil, fmt.Errorf("member name %q is not a safe file name", f.Name)
		}
		if f.FileInfo().IsDir() || !f.Mode().IsRegular() && f.Mode() != 0 {
			return nil, fmt.Errorf("member %q is not a regular file", f.Name)
		}
	}

	mf := zr.File[0]
	if mf.UncompressedSize64 > maxDiagManifestBytes {
		return nil, errors.New("manifest.json is too large")
	}
	mrc, err := mf.Open()
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	mraw, err := io.ReadAll(io.LimitReader(mrc, maxDiagManifestBytes+1))
	mrc.Close()
	if err != nil {
		return nil, fmt.Errorf("reading manifest.json: %w", err)
	}
	if len(mraw) > maxDiagManifestBytes {
		return nil, errors.New("manifest.json is too large")
	}
	var manifest diagBundleManifest
	if err := json.Unmarshal(mraw, &manifest); err != nil {
		return nil, fmt.Errorf("decoding manifest.json: %w", err)
	}
	if manifest.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported bundle schema version %d", manifest.SchemaVersion)
	}
	if len(manifest.Entries) == 0 {
		return nil, errors.New("the manifest lists no entries")
	}
	expected := make(map[string]diagBundleEntry, len(manifest.Entries))
	for _, e := range manifest.Entries {
		if !safeBundleName(e.Name) || e.Name == "manifest.json" {
			return nil, fmt.Errorf("manifest entry name %q is not allowed", e.Name)
		}
		if _, dup := expected[e.Name]; dup {
			return nil, fmt.Errorf("manifest lists %q more than once", e.Name)
		}
		if e.Bytes < 0 || len(e.SHA256) != 64 {
			return nil, fmt.Errorf("manifest entry %q has an invalid size or SHA-256", e.Name)
		}
		if !e.Redacted {
			return nil, fmt.Errorf("manifest entry %q is not marked redacted", e.Name)
		}
		if _, err := hex.DecodeString(e.SHA256); err != nil {
			return nil, fmt.Errorf("manifest entry %q has an invalid SHA-256", e.Name)
		}
		expected[e.Name] = e
	}

	var total uint64
	seen := make(map[string]bool, len(expected))
	for _, f := range zr.File[1:] {
		want, ok := expected[f.Name]
		if !ok {
			return nil, fmt.Errorf("member %q is not listed in the manifest", f.Name)
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("member %q appears more than once", f.Name)
		}
		seen[f.Name] = true
		if f.UncompressedSize64 > uint64(want.Bytes) {
			return nil, fmt.Errorf("member %q is larger than its manifest size", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("reading member %q: %w", f.Name, err)
		}
		sum := sha256.New()
		n, err := io.Copy(sum, io.LimitReader(rc, maxDiagBundleUncompressedBytes+1))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("reading member %q: %w", f.Name, err)
		}
		if n != want.Bytes {
			return nil, fmt.Errorf("member %q is %d bytes, manifest says %d", f.Name, n, want.Bytes)
		}
		if got := hex.EncodeToString(sum.Sum(nil)); !strings.EqualFold(got, want.SHA256) {
			return nil, fmt.Errorf("member %q does not match its manifest SHA-256", f.Name)
		}
		total += uint64(n)
		if total > maxDiagBundleUncompressedBytes {
			return nil, errors.New("the bundle expands beyond the server limit")
		}
	}
	if len(seen) != len(expected) {
		return nil, errors.New("the manifest lists a member the archive does not contain")
	}
	return &manifest, nil
}

// safeBundleName accepts a single path component: no separators, no traversal.
func safeBundleName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 128 {
		return false
	}
	if strings.ContainsAny(name, `/\`) || filepath.Base(name) != name {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// diagBundleID names a stored bundle by its device, receive time and content
// hash, with the device component reduced to filename-safe characters.
func diagBundleID(deviceID string, at time.Time, hash string) string {
	var b strings.Builder
	for _, r := range deviceID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	device := strings.Trim(b.String(), ".")
	if device == "" {
		device = "device"
	}
	short := hash
	if len(short) > 12 {
		short = short[:12]
	}
	return fmt.Sprintf("%s-%s-%s.zip", device, at.UTC().Format("20060102T150405Z"), short)
}

// storeDiagBundle writes the ZIP at 0600 under the configured directory, or
// keeps it in memory when the server has no data directory.
func (s *Server) storeDiagBundle(id string, raw []byte) error {
	if s.diagDir == "" {
		s.diagMemMu.Lock()
		defer s.diagMemMu.Unlock()
		if s.diagMem == nil {
			s.diagMem = make(map[string][]byte)
		}
		if len(s.diagMem) >= 64 {
			return errors.New("the in-memory support bundle store is full")
		}
		s.diagMem[id] = append([]byte(nil), raw...)
		return nil
	}
	if err := os.MkdirAll(s.diagDir, 0o700); err != nil {
		return fmt.Errorf("creating the support bundle directory: %w", err)
	}
	tmp, err := os.CreateTemp(s.diagDir, ".bundle-*")
	if err != nil {
		return fmt.Errorf("creating the support bundle file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(s.diagDir, id)); err != nil {
		return fmt.Errorf("storing the support bundle: %w", err)
	}
	return nil
}
