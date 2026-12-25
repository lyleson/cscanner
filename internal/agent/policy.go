package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"cscanner/internal/buildinfo"
	"cscanner/internal/policy"
	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// policyFileName is the verified policy revision inside the agent state
// directory. It is kept apart from the credential so a policy can never alter
// the identity it was delivered over.
const policyFileName = "policy.json"

// activePolicy is the policy revision the agent verified and applied.
type activePolicy struct {
	Revision      int64
	SchemaVersion int
	Document      json.RawMessage
	Signature     string
	AppliedAt     time.Time
}

// policyFile is the on-disk form. The document is base64 because the signature
// covers its exact bytes: re-indenting a JSON value on save would change what
// was signed, even though the value is equivalent.
type policyFile struct {
	Revision       int64     `json:"revision"`
	SchemaVersion  int       `json:"schema_version"`
	DocumentBase64 string    `json:"document_base64"`
	Signature      string    `json:"signature"`
	AppliedAt      time.Time `json:"applied_at"`
}

// loadActivePolicy reads the stored policy. A missing file is not an error;
// an unreadable or incomplete one is, so a damaged policy is reported instead
// of silently pinning the agent to no policy.
func loadActivePolicy(dir string) (*activePolicy, error) {
	if dir == "" {
		return nil, nil
	}
	path := filepath.Join(dir, policyFileName)
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("reading the active policy: %w", err)
	}
	var file policyFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("decoding the active policy: %w", err)
	}
	if file.Revision < 1 || file.DocumentBase64 == "" || file.Signature == "" {
		return nil, fmt.Errorf("%s is incomplete", path)
	}
	document, err := base64.StdEncoding.DecodeString(file.DocumentBase64)
	if err != nil {
		return nil, fmt.Errorf("decoding the stored policy document: %w", err)
	}
	return &activePolicy{
		Revision:      file.Revision,
		SchemaVersion: file.SchemaVersion,
		Document:      document,
		Signature:     file.Signature,
		AppliedAt:     file.AppliedAt,
	}, nil
}

// saveActivePolicy stores the verified policy atomically at 0600.
func saveActivePolicy(dir string, p *activePolicy) error {
	if dir == "" {
		return nil
	}
	raw, err := json.MarshalIndent(policyFile{
		Revision:       p.Revision,
		SchemaVersion:  p.SchemaVersion,
		DocumentBase64: base64.StdEncoding.EncodeToString(p.Document),
		Signature:      p.Signature,
		AppliedAt:      p.AppliedAt,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the active policy: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating the state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "policy-*")
	if err != nil {
		return fmt.Errorf("creating the policy file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("securing the policy file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("writing the active policy: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing the active policy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing the policy file: %w", err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, policyFileName)); err != nil {
		return fmt.Errorf("replacing the active policy: %w", err)
	}
	return nil
}

// applyPolicyRef fetches, verifies and applies a newer policy revision. Every
// failure leaves the previous revision active and is reported through the queue,
// so the server sees the refusal on the next sync (AGENT_SPEC.md §8).
func (a *Agent) applyPolicyRef(ctx context.Context, ref *v1.PolicyRef) {
	if ref == nil {
		return
	}
	switch {
	case ref.Revision == a.policyRevision:
		return
	case ref.Revision < a.policyRevision:
		a.rejectPolicy(protocol.CodePolicyUnverifiable,
			fmt.Sprintf("server offered revision %d, the agent holds %d: downgrades are refused",
				ref.Revision, a.policyRevision))
		return
	case a.credential == nil || a.credential.PolicyKeyPEM == "":
		a.rejectPolicy(protocol.CodePolicyUnverifiable,
			"no policy signing key was pinned at enrollment")
		return
	}

	key, err := policy.ParsePublicKeyPEM(a.credential.PolicyKeyPEM)
	if err != nil {
		a.rejectPolicy(protocol.CodePolicyUnverifiable, err.Error())
		return
	}
	document, signature, err := a.fetchPolicy(ctx, ref.Revision, ref.Signature)
	if err != nil {
		a.rejectPolicy(protocol.CodePolicyUnverifiable, err.Error())
		return
	}
	// The signature covers the canonical form, which is also what is stored: a
	// transport that re-encodes or escapes the JSON must not invalidate it.
	canonical, err := policy.Canonical(document)
	if err != nil {
		a.rejectPolicy(protocol.CodePolicyUnverifiable, err.Error())
		return
	}
	if err := policy.Verify(key, canonical, signature); err != nil {
		a.rejectPolicy(protocol.CodePolicyUnverifiable, err.Error())
		return
	}
	doc, err := policy.Parse(canonical)
	if err != nil {
		a.rejectPolicy(protocol.CodePolicyUnverifiable, err.Error())
		return
	}
	if doc.Revision != ref.Revision || doc.SchemaVersion != ref.SchemaVersion {
		a.rejectPolicy(protocol.CodePolicyUnverifiable,
			fmt.Sprintf("the document claims revision %d schema %d, the server named %d schema %d",
				doc.Revision, doc.SchemaVersion, ref.Revision, ref.SchemaVersion))
		return
	}

	stored := &activePolicy{
		Revision:      doc.Revision,
		SchemaVersion: doc.SchemaVersion,
		Document:      canonical,
		Signature:     signature,
		AppliedAt:     time.Now().UTC(),
	}
	if err := a.activatePolicy(stored); err != nil {
		a.rejectPolicy(protocol.CodePolicyUnverifiable, err.Error())
		return
	}
	a.log.Info("policy applied",
		"revision", a.policyRevision,
		"sync_interval", a.cfg.Interval.String(),
		"update_channel", a.cfg.Channel,
		"retention", a.queue.policy.Retention.String(),
		"inventory", a.inventoryEnabled,
		"patch", a.patchEnabled,
		"config", a.configEnabled,
	)
	a.auditLocal("policy_applied", map[string]any{
		"revision": a.policyRevision, "schema_version": a.policySchema,
	})
}

// activatePolicy makes a verified revision the active one: it is persisted
// first, so a policy the agent has not durably accepted is never the one it
// acts on.
func (a *Agent) activatePolicy(p *activePolicy) error {
	doc, err := policy.Parse(p.Document)
	if err != nil {
		return err
	}
	if doc.Revision != p.Revision || doc.SchemaVersion != p.SchemaVersion {
		return errors.New("the stored policy revision and schema do not match its document")
	}
	if err := saveActivePolicy(a.cfg.StateDir, p); err != nil {
		return err
	}
	a.policyRevision = doc.Revision
	a.policySchema = doc.SchemaVersion
	if doc.SyncIntervalSeconds > 0 {
		a.cfg.Interval = time.Duration(doc.SyncIntervalSeconds) * time.Second
	}
	if doc.UpdateChannel != "" {
		a.cfg.Channel = doc.UpdateChannel
	}
	if doc.RetentionHours != 0 {
		if err := a.queue.setRetention(time.Duration(doc.RetentionHours) * time.Hour); err != nil {
			a.log.Error("applying the policy retention window", "error", err)
		}
	}
	a.maintenanceNotBefore, a.maintenanceNotAfter = time.Time{}, time.Time{}
	if w := doc.MaintenanceWindow; w != nil {
		a.maintenanceNotBefore = w.NotBefore.UTC()
		a.maintenanceNotAfter = w.NotAfter.UTC()
	}
	if doc.Modules != nil {
		if doc.Modules.Inventory != nil {
			a.inventoryEnabled = *doc.Modules.Inventory
		}
		if doc.Modules.Patch != nil {
			a.patchEnabled = *doc.Modules.Patch
		}
		if doc.Modules.Config != nil {
			a.configEnabled = *doc.Modules.Config
		}
	}
	return nil
}

// maintenanceWindowOpen reports whether disruptive work may run at now under the
// active policy's maintenance window. No window means always open.
func (a *Agent) maintenanceWindowOpen(now time.Time) bool {
	if a.maintenanceNotBefore.IsZero() && a.maintenanceNotAfter.IsZero() {
		return true
	}
	if !a.maintenanceNotBefore.IsZero() && now.Before(a.maintenanceNotBefore) {
		return false
	}
	if !a.maintenanceNotAfter.IsZero() && now.After(a.maintenanceNotAfter) {
		return false
	}
	return true
}

// updateWindowBlock reports why an update must wait, if it must. A zero return
// means the window is open.
func (a *Agent) updateWindowBlock(now time.Time, directive *v1.UpdateDirective) (string, bool) {
	if directive != nil && !directive.NotBefore.IsZero() && now.Before(directive.NotBefore) {
		return "the release is not offered before " + directive.NotBefore.UTC().Format(time.RFC3339), true
	}
	if a.maintenanceWindowOpen(now) {
		return "", false
	}
	if !a.maintenanceNotBefore.IsZero() && now.Before(a.maintenanceNotBefore) {
		return "the policy maintenance window opens at " + a.maintenanceNotBefore.UTC().Format(time.RFC3339), true
	}
	return "the policy maintenance window closed at " + a.maintenanceNotAfter.UTC().Format(time.RFC3339), true
}

func (a *Agent) reportUpdateBlocked(reason string) {
	if a.reportedUpdateBlock == reason {
		return
	}
	a.reportedUpdateBlock = reason
	a.log.Info("update blocked (window)", "reason", reason)
	a.updateEvent("info", "update blocked (window): "+reason)
}

// fetchPolicy downloads one revision with a signed request, so the fetch is
// authenticated exactly like a sync.
func (a *Agent) fetchPolicy(ctx context.Context, revision int64, wantSignature string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	endpoint := a.endpoint.JoinPath(fmt.Sprintf("%s%d", v1.PathPolicyPrefix, revision)).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", fmt.Errorf("building the policy request: %w", err)
	}
	req.Header.Set("User-Agent", "cscanner-agent/"+buildinfo.Version)
	if a.credential != nil {
		if err := a.signRequest(req, nil); err != nil {
			return nil, "", fmt.Errorf("signing the policy request: %w", err)
		}
	}

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetching policy %d: %w", revision, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", fmt.Errorf("reading the policy response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e v1.ErrorResponse
		_ = json.Unmarshal(body, &e)
		return nil, "", fmt.Errorf("server returned %d %s for policy %d", resp.StatusCode, e.Error, revision)
	}

	var out v1.PolicyResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, "", fmt.Errorf("decoding the policy response: %w", err)
	}
	if out.Protocol != v1.Version {
		return nil, "", fmt.Errorf("server responded with protocol %d, expected %d", out.Protocol, v1.Version)
	}
	if out.Revision != revision {
		return nil, "", fmt.Errorf("asked for policy %d, the server returned %d", revision, out.Revision)
	}
	if wantSignature != "" && out.Signature != wantSignature {
		return nil, "", errors.New("the served signature differs from the one the sync response named")
	}
	return out.Document, out.Signature, nil
}

// rejectPolicy records a refused revision locally and queues a report for the
// server. It never touches the active policy.
func (a *Agent) rejectPolicy(code, detail string) {
	a.log.Error("policy revision rejected; the active revision stays in force",
		"code", code, "detail", detail, "active_revision", a.policyRevision)
	a.auditLocal("policy_rejected", map[string]any{
		"code": code, "detail": detail, "active_revision": a.policyRevision,
	})
	entry := v1.LogEntry{
		ItemID:  mustUUID(),
		Level:   "error",
		Module:  "policy",
		At:      time.Now().UTC(),
		Message: "policy rejected (" + code + "): " + detail,
	}
	if err := a.queue.enqueue(streamLog, entry.ItemID, entry.At, entry); err != nil {
		a.log.Error("queueing the policy rejection report", "error", err)
	}
}
