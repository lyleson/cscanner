// Package update implements the agent side of the TUF update pipeline
// described in AGENT_SPEC.md §9 and ARCHITECTURE.md §8.
//
// The management server is deliberately not in the trust path: repository
// metadata is signed offline with keys the server never holds, and the agent
// verifies it against a root it already trusts. This implementation consumes
// the four TUF roles as JSON metadata whose `signed` object is signed in
// canonical JSON form (sorted keys, no insignificant whitespace) with Ed25519.
// Verified metadata versions are persisted in the agent state directory, so a
// replayed older metadata set is refused across restarts rather than only for
// the lifetime of a process.
package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Metadata role names.
const (
	roleRoot      = "root"
	roleTimestamp = "timestamp"
	roleSnapshot  = "snapshot"
	roleTargets   = "targets"
)

// Bounds. Metadata is small; a target is a signed agent binary, and anything
// larger than MaxTargetBytes is refused before it is written.
const (
	maxMetadataBytes = 1 << 20
	MaxTargetBytes   = 512 << 20
	maxRootRotations = 4
)

// Error codes (AGENT_SPEC.md §12). They are the stable names an operator sees,
// not Go error strings.
const (
	CodeMetadataExpired = "metadata_expired"
	CodeRollback        = "rollback_detected"
	CodeDowngrade       = "downgrade_blocked"
	CodeVerify          = "update_verify_failed"
	// CodeNotApproved reports a verified target that is not the release the
	// management server approved for this agent's channel. The package may be
	// perfectly valid; an operator still has to approve that exact release before
	// it is installed (AGENT_SPEC.md §9).
	CodeNotApproved = "release_not_approved"
)

// Error is a refusal with a stable code and a human-readable detail.
type Error struct {
	Code   string
	Detail string
	Err    error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Code + ": " + e.Detail + ": " + e.Err.Error()
	}
	return e.Code + ": " + e.Detail
}

func (e *Error) Unwrap() error { return e.Err }

// CodeOf returns the stable code of err, or "internal_error" when the failure
// did not come from an update verification step.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "internal_error"
}

// signature and envelope are the TUF metadata envelope. Signed is kept as raw
// bytes because the signatures cover that object's canonical form.
type signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type envelope struct {
	Signed     json.RawMessage `json:"signed"`
	Signatures []signature     `json:"signatures"`
}

type tufKey struct {
	KeyType string `json:"keytype"`
	Scheme  string `json:"scheme"`
	KeyVal  struct {
		Public string `json:"public"`
	} `json:"keyval"`
}

type role struct {
	KeyIDs    []string `json:"keyids"`
	Threshold int      `json:"threshold"`
}

type rootMeta struct {
	Type        string            `json:"_type"`
	SpecVersion string            `json:"spec_version"`
	Version     int64             `json:"version"`
	Expires     time.Time         `json:"expires"`
	Keys        map[string]tufKey `json:"keys"`
	Roles       map[string]role   `json:"roles"`
}

type metaFile struct {
	Version int64             `json:"version"`
	Length  int64             `json:"length,omitempty"`
	Hashes  map[string]string `json:"hashes,omitempty"`
}

type timestampMeta struct {
	Type    string              `json:"_type"`
	Version int64               `json:"version"`
	Expires time.Time           `json:"expires"`
	Meta    map[string]metaFile `json:"meta"`
}

type snapshotMeta struct {
	Type    string              `json:"_type"`
	Version int64               `json:"version"`
	Expires time.Time           `json:"expires"`
	Meta    map[string]metaFile `json:"meta"`
}

type targetDesc struct {
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"`
	Custom json.RawMessage   `json:"custom,omitempty"`
}

type targetsMeta struct {
	Type    string                `json:"_type"`
	Version int64                 `json:"version"`
	Expires time.Time             `json:"expires"`
	Targets map[string]targetDesc `json:"targets"`
}

// targetCustom is the compatibility declaration every agent target carries
// (COMPATIBILITY.md §3).
type targetCustom struct {
	Version  string `json:"version"`
	Protocol int    `json:"protocol"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	// Product, when set, names the product this target is built for. The agent
	// refuses any value other than CScanner (COMPATIBILITY.md §3).
	Product string `json:"product,omitempty"`
	// Channel, when set, is the release channel this target belongs to. An
	// agent on another channel refuses it; empty applies to every channel.
	Channel string `json:"channel,omitempty"`
	// MinProtocol and MaxProtocol bound the agent protocol a target speaks,
	// in addition to the exact protocol field.
	MinProtocol int `json:"min_protocol,omitempty"`
	MaxProtocol int `json:"max_protocol,omitempty"`
	// MinUpdaterVersion is the oldest running agent version allowed to apply
	// this target, so a self-update format change cannot be installed by an
	// updater that cannot handle it.
	MinUpdaterVersion string `json:"min_updater_version,omitempty"`
	// Recovery marks a target an operator explicitly authorised for downgrade,
	// for example to recover an endpoint broken by a bad release.
	Recovery bool `json:"recovery,omitempty"`
}

// State is the persisted verification state. The versions are the rollback
// protection: metadata older than these is refused even after a restart.
type State struct {
	RootVersion      int64   `json:"root_version"`
	TimestampVersion int64   `json:"timestamp_version"`
	SnapshotVersion  int64   `json:"snapshot_version"`
	TargetsVersion   int64   `json:"targets_version"`
	Staged           *Staged `json:"staged,omitempty"`
	// InstalledVersion is the version Installer.Install last put in place and
	// whose health check passed. The running build keeps reporting the version
	// it replaced until the service restarts, so the version alone cannot
	// decide whether a target is new; without this record every later check
	// would install the same target again and the second install would
	// overwrite the retained rollback binary.
	InstalledVersion string `json:"installed_version,omitempty"`
	// InstalledSHA256 is the hash of the binary InstalledVersion describes, so
	// the record describes a specific file rather than a version string that
	// outlives it. A record whose hash no longer matches the installed binary
	// (an operator restored <binary>.previous, or the binary was replaced out
	// of band) is ignored instead of being trusted forever.
	InstalledSHA256 string `json:"installed_sha256,omitempty"`
	// FailedVersion and FailedSHA256 name the build a post-restart health check
	// rolled back. Those exact bytes are refused by later checks, so a release
	// that starts but cannot sync cannot be installed, rolled back and installed
	// again forever. A republished build with a different hash, or an authorised
	// recovery target, is still accepted.
	FailedVersion string `json:"failed_version,omitempty"`
	FailedSHA256  string `json:"failed_sha256,omitempty"`
}

// Staged is a verified target on local disk, ready for Installer.Install.
type Staged struct {
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	SHA256   string    `json:"sha256"`
	Length   int64     `json:"length"`
	Path     string    `json:"path"`
	StagedAt time.Time `json:"staged_at"`
}

// Config configures a Client.
type Config struct {
	// Origin is the TUF repository base URL. HTTPS is required except for a
	// loopback development origin.
	Origin string
	// StateDir is the agent state directory; the update state lives in its
	// update/ subdirectory.
	StateDir string
	// RootFile is the trusted root metadata used on first use. Once a verified
	// root has been persisted, rotations replace it and this file is only the
	// bootstrap anchor.
	RootFile string
	// LivePath is the installed agent executable. It is hashed on every check
	// so the recorded installed version is verified against the bytes on disk;
	// when it is empty the record is trusted as-is.
	LivePath string
	// GOOS and GOARCH are the platform a target must match. They default to the
	// running build.
	GOOS   string
	GOARCH string
	// Protocol is the agent protocol version the target must speak.
	Protocol int
	// Channel is the release channel this agent belongs to; a target that
	// names another channel is refused. Empty means "stable".
	Channel string
	// CurrentVersion is the installed agent version; a target that is not newer
	// is not installed unless it declares itself a recovery target.
	CurrentVersion string
	// MaxTargetBytes overrides MaxTargetBytes.
	MaxTargetBytes int64
	HTTP           *http.Client
	Now            func() time.Time
	Logger         *slog.Logger
}

// Client verifies TUF metadata and stages a verified agent target.
type Client struct {
	cfg  Config
	http *http.Client
	log  *slog.Logger
	now  func() time.Time
}

// New validates cfg and returns a client.
func New(cfg Config) (*Client, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("update client: a state directory is required")
	}
	u, err := url.Parse(strings.TrimSpace(cfg.Origin))
	if err != nil {
		return nil, fmt.Errorf("update origin %q: %w", cfg.Origin, err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("update origin %q must use https", cfg.Origin)
		}
	default:
		return nil, fmt.Errorf("update origin %q must be https", cfg.Origin)
	}
	if cfg.GOOS == "" {
		cfg.GOOS = runtime.GOOS
	}
	if cfg.GOARCH == "" {
		cfg.GOARCH = runtime.GOARCH
	}
	if cfg.Channel == "" {
		cfg.Channel = "stable"
	}
	if cfg.MaxTargetBytes <= 0 {
		cfg.MaxTargetBytes = MaxTargetBytes
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 2 * time.Minute}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Client{cfg: cfg, http: cfg.HTTP, log: cfg.Logger, now: cfg.Now}, nil
}

// TargetName is the repository path of this platform's agent target.
func (c *Client) TargetName() string {
	return "agent/" + c.cfg.GOOS + "-" + c.cfg.GOARCH
}

// Check refreshes the metadata, verifies it, and stages the target when it is
// newer than the installed version. It returns nil without an error when the
// repository holds no eligible target (up to date, or nothing for this
// platform).
// Approval is the release an operator approved for this agent's channel, as the
// management server reported it.
//
// It restricts what may be installed; it never replaces verification. The
// package is still checked against TUF metadata, its own hash and the
// compatibility rules, so an approval can only hold an update back — a server
// that approves a package the repository does not sign authorises nothing
// (AGENT_SPEC.md §9).
type Approval struct {
	Version string
	SHA256  string
}

// allows reports whether a verified target is exactly the approved release. An
// empty version or hash matches nothing: an approval without a hash would
// approve whatever the origin happens to publish under that version.
func (a Approval) allows(version, sha string) bool {
	if a.Version == "" || !strings.EqualFold(strings.TrimSpace(a.Version), version) {
		return false
	}
	return a.SHA256 != "" && strings.EqualFold(strings.TrimSpace(a.SHA256), sha)
}

// Check stages the newest verified target for this platform, if any.
func (c *Client) Check(ctx context.Context) (*Staged, error) {
	return c.CheckApproved(ctx, nil)
}

// CheckApproved is Check with the management server's approval applied: the
// target is staged only when it is exactly the approved release, so an operator
// can hold an update back without being able to authorise one. A nil approval is
// the same as Check, where the repository alone decides.
func (c *Client) CheckApproved(ctx context.Context, approved *Approval) (*Staged, error) {
	st, err := c.loadState()
	if err != nil {
		return nil, err
	}
	rootRaw, err := c.trustedRoot()
	if err != nil {
		return nil, err
	}
	rootRaw, root, err := c.refreshRoot(ctx, rootRaw)
	if err != nil {
		return nil, err
	}
	st.RootVersion = root.Version
	if err := c.fresh("root", root.Expires); err != nil {
		return nil, err
	}

	ts, err := c.fetchTimestamp(ctx, root.Keys, root.Roles[roleTimestamp])
	if err != nil {
		return nil, err
	}
	if ts.Version < st.TimestampVersion {
		return nil, rollback("timestamp", ts.Version, st.TimestampVersion)
	}
	snapEntry, ok := ts.Meta["snapshot.json"]
	if !ok {
		return nil, &Error{Code: CodeVerify, Detail: "timestamp metadata does not pin snapshot.json"}
	}

	snapRaw, err := c.get(ctx, "snapshot.json")
	if err != nil {
		return nil, wrap("fetching snapshot.json", err)
	}
	if err := verifyBytes("snapshot.json", snapRaw, snapEntry); err != nil {
		return nil, err
	}
	snapEnv, snap, err := decodeSnapshot(snapRaw)
	if err != nil {
		return nil, err
	}
	if err := verifyEnvelope(snapEnv, root.Keys, root.Roles[roleSnapshot], "snapshot"); err != nil {
		return nil, &Error{Code: CodeVerify, Detail: err.Error(), Err: err}
	}
	if err := c.fresh("snapshot", snap.Expires); err != nil {
		return nil, err
	}
	if snap.Version < st.SnapshotVersion {
		return nil, rollback("snapshot", snap.Version, st.SnapshotVersion)
	}
	targetsEntry, ok := snap.Meta["targets.json"]
	if !ok {
		return nil, &Error{Code: CodeVerify, Detail: "snapshot metadata does not pin targets.json"}
	}

	targetsRaw, err := c.get(ctx, "targets.json")
	if err != nil {
		return nil, wrap("fetching targets.json", err)
	}
	if err := verifyBytes("targets.json", targetsRaw, targetsEntry); err != nil {
		return nil, err
	}
	targetsEnv, targets, err := decodeTargets(targetsRaw)
	if err != nil {
		return nil, err
	}
	if err := verifyEnvelope(targetsEnv, root.Keys, root.Roles[roleTargets], "targets"); err != nil {
		return nil, &Error{Code: CodeVerify, Detail: err.Error(), Err: err}
	}
	if err := c.fresh("targets", targets.Expires); err != nil {
		return nil, err
	}
	if targets.Version < st.TargetsVersion {
		return nil, rollback("targets", targets.Version, st.TargetsVersion)
	}

	st.TimestampVersion = ts.Version
	st.SnapshotVersion = snap.Version
	st.TargetsVersion = targets.Version

	name := c.TargetName()
	desc, ok := targets.Targets[name]
	if !ok {
		c.log.Debug("the update repository has no target for this platform", "target", name)
		return nil, c.commitState(st)
	}
	var custom targetCustom
	if len(desc.Custom) == 0 {
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf("target %s declares no compatibility metadata", name)}
	}
	if err := json.Unmarshal(desc.Custom, &custom); err != nil {
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf("target %s compatibility metadata: %v", name, err), Err: err}
	}
	if err := c.compatible(custom); err != nil {
		return nil, err
	}
	sha := strings.ToLower(desc.Hashes["sha256"])
	if !custom.Recovery && st.FailedVersion != "" && compareVersions(custom.Version, st.FailedVersion) == 0 &&
		strings.EqualFold(st.FailedSHA256, sha) {
		return nil, &Error{Code: CodeHealthCheck, Detail: fmt.Sprintf(
			"target %s (version %s) failed its post-restart health check and will not be installed again; publish a fixed build or an authorised recovery target",
			name, custom.Version)}
	}
	live := c.liveHash()
	// The bytes on disk decide what is installed, not the record alone. An
	// install that replaced the binary but was never recorded leaves the target
	// already live, and installing it again would overwrite the retained
	// rollback binary; a restored <binary>.previous leaves an older build live
	// than the record claims, and trusting the record would refuse that update
	// for good.
	if live != "" && live == sha {
		if st.InstalledVersion != custom.Version || !strings.EqualFold(st.InstalledSHA256, live) {
			c.log.Info("the verified target is already the installed binary; recording it",
				"version", custom.Version, "sha256", live)
		}
		recordInstall(&st, custom.Version, live)
		return nil, c.commitState(st)
	}
	installed := c.installedVersion(st, live)
	cmp := compareVersions(custom.Version, installed)
	if cmp == 0 {
		return nil, c.commitState(st)
	}
	if cmp < 0 && !custom.Recovery {
		return nil, &Error{Code: CodeDowngrade, Detail: fmt.Sprintf(
			"target %s is version %s, the installed agent is %s, and it is not an authorised recovery target",
			name, custom.Version, installed)}
	}
	if cmp < 0 {
		c.log.Warn("installing an authorised recovery target", "version", custom.Version, "installed", installed)
	}
	// The server's approval is the last gate before staging: a target that is not
	// exactly the approved release is refused even though every byte of it
	// verified. A refusal here costs no download, and an approval can never make
	// an unverified package installable (AGENT_SPEC.md §9).
	if approved != nil && !approved.allows(custom.Version, sha) {
		return nil, &Error{Code: CodeNotApproved, Detail: fmt.Sprintf(
			"target %s is version %s (%s), but the server approved release %s (%s) for this agent's channel",
			name, custom.Version, sha, approved.Version, approved.SHA256)}
	}
	if err := c.commitState(st); err != nil {
		return nil, err
	}

	// A target that is still staged with the same hash is not downloaded again:
	// an agent that only stages (no -update-install) checks on every sync.
	if st.Staged != nil && st.Staged.Version == custom.Version &&
		strings.EqualFold(st.Staged.SHA256, desc.Hashes["sha256"]) {
		if _, err := os.Stat(st.Staged.Path); err == nil {
			return st.Staged, nil
		}
	}

	staged, err := c.download(ctx, name, desc, custom.Version)
	if err != nil {
		return nil, err
	}
	st.Staged = staged
	if err := c.commitState(st); err != nil {
		return nil, err
	}
	c.log.Info("update target verified and staged",
		"target", name, "version", staged.Version, "sha256", staged.SHA256)
	return staged, nil
}

// installedVersion is the newest version this agent knows to be installed: the
// build that is currently running, or a version recorded by RecordInstalled that
// the running service has not restarted into yet. A record only counts while the
// installed binary still hashes to what was recorded, so a restored older build
// is neither taken for the newer version nor blocked from updating back to it.
func (c *Client) installedVersion(st State, liveSHA string) string {
	running := c.cfg.CurrentVersion
	// An empty hash is a record from before hashes were stored (or from a client
	// that cannot read its own binary); a mismatch means the binary on disk is
	// not the build the record describes.
	if st.InstalledSHA256 != "" && liveSHA != "" && !strings.EqualFold(st.InstalledSHA256, liveSHA) {
		c.log.Warn("the recorded installed version no longer matches the binary on disk; using the running build",
			"recorded_version", st.InstalledVersion, "running_version", running)
		return running
	}
	if st.InstalledVersion != "" && compareVersions(st.InstalledVersion, running) > 0 {
		return st.InstalledVersion
	}
	return running
}

// recordInstall marks version as the installed build, described by sha. A staged
// entry for the same version is dropped: its file was renamed onto the live path
// and no longer describes a file on disk.
func recordInstall(st *State, version, sha string) {
	st.InstalledVersion, st.InstalledSHA256 = version, sha
	if st.Staged != nil && compareVersions(st.Staged.Version, version) == 0 {
		st.Staged = nil
	}
}

// liveHash is the SHA-256 of the installed binary, or "" when no live path is
// configured or the file cannot be read. Hashing it is what keeps the installed
// record honest: a crash before the record was written, or a manual restore of
// the retained binary, cannot leave the record describing a binary that is gone.
func (c *Client) liveHash() string {
	if c.cfg.LivePath == "" {
		return ""
	}
	sum, err := fileSHA256(c.cfg.LivePath)
	if err != nil {
		return ""
	}
	return sum
}

// fileSHA256 hashes a file. Every check of "is the recorded build still the one
// on disk" goes through it, so there is one definition of what a binary's hash
// means.
func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// RecordInstalled persists a target version that Installer.Install put in place
// and whose health check passed, together with the hash of the installed binary.
// The process keeps executing the previous build until it restarts, so the next
// check must take the recorded version as the installed one; otherwise it stages
// and installs the same target again and overwrites the retained previous binary
// on the second install.
func (c *Client) RecordInstalled(version string) error {
	if strings.TrimSpace(version) == "" {
		return errors.New("update client: no installed version to record")
	}
	st, err := c.loadState()
	if err != nil {
		return err
	}
	recordInstall(&st, version, c.liveHash())
	return c.commitState(st)
}

// RecordFailed remembers a build whose post-restart health check failed, so no
// later check installs those exact bytes again.
func (c *Client) RecordFailed(version, sha string) error {
	if strings.TrimSpace(version) == "" || strings.TrimSpace(sha) == "" {
		return errors.New("update client: a failed install needs both a version and a hash")
	}
	st, err := c.loadState()
	if err != nil {
		return err
	}
	st.FailedVersion, st.FailedSHA256 = version, strings.ToLower(sha)
	return c.commitState(st)
}

// compatible refuses a target that does not match this build or protocol
// (COMPATIBILITY.md §3).
func (c *Client) compatible(custom targetCustom) error {
	switch {
	case custom.Version == "":
		return &Error{Code: CodeVerify, Detail: "target declares no version"}
	case custom.Product != "" && !strings.EqualFold(custom.Product, "cscanner"):
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target is for product %q, this agent is CScanner", custom.Product)}
	case custom.Channel != "" && !strings.EqualFold(custom.Channel, c.cfg.Channel):
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target is for channel %q, this agent reports %q", custom.Channel, c.cfg.Channel)}
	case custom.OS != "" && custom.OS != c.cfg.GOOS:
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf("target is for %s, this agent runs on %s", custom.OS, c.cfg.GOOS)}
	case custom.Arch != "" && custom.Arch != c.cfg.GOARCH:
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf("target is for %s, this agent runs on %s", custom.Arch, c.cfg.GOARCH)}
	case custom.Protocol != c.cfg.Protocol:
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target speaks protocol %d, this agent speaks %d", custom.Protocol, c.cfg.Protocol)}
	case custom.MinProtocol > 0 && c.cfg.Protocol < custom.MinProtocol:
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target needs protocol %d or newer, this agent speaks %d", custom.MinProtocol, c.cfg.Protocol)}
	case custom.MaxProtocol > 0 && c.cfg.Protocol > custom.MaxProtocol:
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target supports protocol %d at most, this agent speaks %d", custom.MaxProtocol, c.cfg.Protocol)}
	case custom.MinUpdaterVersion != "" && c.cfg.CurrentVersion != "" &&
		compareVersions(c.cfg.CurrentVersion, custom.MinUpdaterVersion) < 0:
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target needs updater version %s or newer, this agent is %s", custom.MinUpdaterVersion, c.cfg.CurrentVersion)}
	}
	return nil
}

// refreshRoot follows root rotations from the repository, verifying every new
// root with the currently trusted root's root role before trusting its keys.
// A rotated root must also satisfy the new root role's own threshold, as TUF
// requires: the old root authorises the change and the new root keys
// countersign it, so a single root key alone cannot replace the trust anchor.
func (c *Client) refreshRoot(ctx context.Context, rootRaw []byte) ([]byte, rootMeta, error) {
	root, err := parseRoot(rootRaw)
	if err != nil {
		return nil, rootMeta{}, err
	}
	for i := 0; i < maxRootRotations; i++ {
		raw, err := c.get(ctx, "root.json")
		if errors.Is(err, errNotFound) {
			return rootRaw, root, nil
		}
		if err != nil {
			return nil, rootMeta{}, wrap("fetching root.json", err)
		}
		env, next, err := decodeRoot(raw)
		if err != nil {
			return nil, rootMeta{}, err
		}
		if next.Version < root.Version {
			return nil, rootMeta{}, rollback("root", next.Version, root.Version)
		}
		if next.Version == root.Version {
			return rootRaw, root, nil
		}
		if err := verifyEnvelope(env, root.Keys, root.Roles[roleRoot], "root"); err != nil {
			return nil, rootMeta{}, &Error{Code: CodeVerify, Detail: "root rotation: " + err.Error(), Err: err}
		}
		if err := verifyEnvelope(env, next.Keys, next.Roles[roleRoot], "root"); err != nil {
			return nil, rootMeta{}, &Error{Code: CodeVerify,
				Detail: "root rotation: the new root role does not authorise this root: " + err.Error(), Err: err}
		}
		if err := c.fresh("root", next.Expires); err != nil {
			return nil, rootMeta{}, err
		}
		if err := c.writeFile(c.rootPath(), raw); err != nil {
			return nil, rootMeta{}, err
		}
		rootRaw, root = raw, next
		c.log.Info("trusted TUF root rotated", "version", next.Version)
	}
	return nil, rootMeta{}, &Error{Code: CodeVerify, Detail: "too many root rotations in one check"}
}

// fetchTimestamp fetches timestamp metadata and verifies it. It is separate
// from the snapshot/targets steps because those are pinned by the role above
// them rather than trusted directly.
func (c *Client) fetchTimestamp(ctx context.Context, keys map[string]tufKey, r role) (timestampMeta, error) {
	raw, err := c.get(ctx, "timestamp.json")
	if err != nil {
		return timestampMeta{}, wrap("fetching timestamp.json", err)
	}
	env, ts, err := decodeTimestamp(raw)
	if err != nil {
		return timestampMeta{}, err
	}
	if err := verifyEnvelope(env, keys, r, "timestamp"); err != nil {
		return timestampMeta{}, &Error{Code: CodeVerify, Detail: err.Error(), Err: err}
	}
	if err := c.fresh("timestamp", ts.Expires); err != nil {
		return timestampMeta{}, err
	}
	return ts, nil
}

func decodeEnvelope(raw []byte) (envelope, error) {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return envelope{}, &Error{Code: CodeVerify, Detail: "metadata is not a TUF envelope", Err: err}
	}
	if len(env.Signed) == 0 || len(env.Signatures) == 0 {
		return envelope{}, &Error{Code: CodeVerify, Detail: "metadata has no signed object or no signatures"}
	}
	return env, nil
}

func decodeRoot(raw []byte) (envelope, rootMeta, error) {
	env, err := decodeEnvelope(raw)
	if err != nil {
		return envelope{}, rootMeta{}, err
	}
	var r rootMeta
	if err := json.Unmarshal(env.Signed, &r); err != nil {
		return envelope{}, rootMeta{}, &Error{Code: CodeVerify, Detail: "root metadata does not decode", Err: err}
	}
	if r.Type != roleRoot {
		return envelope{}, rootMeta{}, &Error{Code: CodeVerify, Detail: fmt.Sprintf("root metadata has type %q", r.Type)}
	}
	if err := validateRoot(r); err != nil {
		return envelope{}, rootMeta{}, err
	}
	return env, r, nil
}

func parseRoot(raw []byte) (rootMeta, error) {
	_, r, err := decodeRoot(raw)
	if err != nil {
		return rootMeta{}, err
	}
	return r, nil
}

// validateRoot refuses a root that could not verify anything: every role must
// name at least one key, and every named key must be an Ed25519 key whose id is
// the hash of its own value.
func validateRoot(r rootMeta) error {
	if r.Version < 1 {
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf("root metadata version %d is not valid", r.Version)}
	}
	for _, name := range []string{roleRoot, roleTimestamp, roleSnapshot, roleTargets} {
		req, ok := r.Roles[name]
		if !ok || len(req.KeyIDs) == 0 {
			return &Error{Code: CodeVerify, Detail: fmt.Sprintf("root metadata has no %s role keys", name)}
		}
		for _, id := range req.KeyIDs {
			k, ok := r.Keys[id]
			if !ok {
				return &Error{Code: CodeVerify, Detail: fmt.Sprintf("the %s role names unknown key %s", name, id)}
			}
			if got := keyID(k); got != id {
				return &Error{Code: CodeVerify, Detail: fmt.Sprintf("key %s hashes to %s", id, got)}
			}
		}
	}
	return nil
}

func decodeTimestamp(raw []byte) (envelope, timestampMeta, error) {
	env, err := decodeEnvelope(raw)
	if err != nil {
		return envelope{}, timestampMeta{}, err
	}
	var ts timestampMeta
	if err := json.Unmarshal(env.Signed, &ts); err != nil {
		return envelope{}, timestampMeta{}, &Error{Code: CodeVerify, Detail: "timestamp metadata does not decode", Err: err}
	}
	if ts.Type != roleTimestamp {
		return envelope{}, timestampMeta{}, &Error{Code: CodeVerify, Detail: fmt.Sprintf("timestamp metadata has type %q", ts.Type)}
	}
	return env, ts, nil
}

func decodeSnapshot(raw []byte) (envelope, snapshotMeta, error) {
	env, err := decodeEnvelope(raw)
	if err != nil {
		return envelope{}, snapshotMeta{}, err
	}
	var snap snapshotMeta
	if err := json.Unmarshal(env.Signed, &snap); err != nil {
		return envelope{}, snapshotMeta{}, &Error{Code: CodeVerify, Detail: "snapshot metadata does not decode", Err: err}
	}
	if snap.Type != roleSnapshot {
		return envelope{}, snapshotMeta{}, &Error{Code: CodeVerify, Detail: fmt.Sprintf("snapshot metadata has type %q", snap.Type)}
	}
	return env, snap, nil
}

func decodeTargets(raw []byte) (envelope, targetsMeta, error) {
	env, err := decodeEnvelope(raw)
	if err != nil {
		return envelope{}, targetsMeta{}, err
	}
	var targets targetsMeta
	if err := json.Unmarshal(env.Signed, &targets); err != nil {
		return envelope{}, targetsMeta{}, &Error{Code: CodeVerify, Detail: "targets metadata does not decode", Err: err}
	}
	if targets.Type != roleTargets {
		return envelope{}, targetsMeta{}, &Error{Code: CodeVerify, Detail: fmt.Sprintf("targets metadata has type %q", targets.Type)}
	}
	return env, targets, nil
}

// verifyEnvelope checks that enough keys authorised for the role signed the
// canonical form of the signed object.
func verifyEnvelope(env envelope, keys map[string]tufKey, r role, what string) error {
	if len(r.KeyIDs) == 0 {
		return fmt.Errorf("%s metadata has no authorised keys", what)
	}
	trusted := make(map[string]bool, len(r.KeyIDs))
	for _, id := range r.KeyIDs {
		k, ok := keys[id]
		if !ok {
			return fmt.Errorf("%s metadata names unknown key %s", what, id)
		}
		if keyID(k) != id {
			return fmt.Errorf("%s key %s does not hash to its id", what, id)
		}
		trusted[id] = true
	}
	canonical, err := canonicalJSON(env.Signed)
	if err != nil {
		return fmt.Errorf("%s metadata signed object: %w", what, err)
	}
	valid := 0
	for _, sig := range env.Signatures {
		if !trusted[sig.KeyID] {
			continue
		}
		pub, err := ed25519Key(keys[sig.KeyID])
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(sig.Sig)
		if err != nil {
			continue
		}
		if ed25519.Verify(pub, canonical, raw) {
			valid++
		}
	}
	threshold := r.Threshold
	if threshold < 1 {
		threshold = 1
	}
	if valid < threshold {
		return fmt.Errorf("%s metadata has %d valid signature(s), %d required", what, valid, threshold)
	}
	return nil
}

// canonicalJSON returns the deterministic encoding the signatures cover:
// object keys sorted, no insignificant whitespace, no HTML escaping. Numbers
// keep their literal form so an integer stays an integer.
func canonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// keyID is the TUF key id: the SHA-256 of the canonical key object.
func keyID(k tufKey) string {
	raw, err := json.Marshal(k)
	if err != nil {
		return ""
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func ed25519Key(k tufKey) (ed25519.PublicKey, error) {
	if k.KeyType != "ed25519" {
		return nil, fmt.Errorf("key type %q is not ed25519", k.KeyType)
	}
	if k.Scheme != "" && k.Scheme != "ed25519" {
		return nil, fmt.Errorf("key scheme %q is not ed25519", k.Scheme)
	}
	raw, err := hex.DecodeString(k.KeyVal.Public)
	if err != nil {
		return nil, fmt.Errorf("key is not hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("key length %d is not %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func verifyBytes(what string, raw []byte, m metaFile) error {
	if m.Length > 0 && int64(len(raw)) != m.Length {
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"%s is %d bytes, metadata pins %d", what, len(raw), m.Length)}
	}
	want := strings.ToLower(m.Hashes["sha256"])
	if want == "" {
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf("%s has no sha256 in the pinning metadata", what)}
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != want {
		return &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"%s hashes to %s, metadata pins %s", what, got, want)}
	}
	return nil
}

func (c *Client) fresh(what string, expires time.Time) error {
	if expires.IsZero() {
		return &Error{Code: CodeVerify, Detail: what + " metadata has no expiry"}
	}
	now := c.now().UTC()
	if !now.Before(expires.UTC()) {
		return &Error{Code: CodeMetadataExpired, Detail: fmt.Sprintf(
			"%s metadata expired at %s; a repository that cannot publish fresh metadata is not trusted",
			what, expires.UTC().Format(time.RFC3339))}
	}
	return nil
}

func rollback(what string, got, held int64) error {
	return &Error{Code: CodeRollback, Detail: fmt.Sprintf(
		"%s metadata version %d is older than the verified version %d", what, got, held)}
}

func wrap(action string, err error) error {
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	if errors.Is(err, errNotFound) {
		return &Error{Code: CodeVerify, Detail: action + ": the repository returned 404", Err: err}
	}
	return &Error{Code: CodeVerify, Detail: action, Err: err}
}

var errNotFound = errors.New("not found")

func (c *Client) get(ctx context.Context, name string) ([]byte, error) {
	endpoint := strings.TrimRight(c.cfg.Origin, "/") + "/" + strings.TrimLeft(name, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cscanner-agent-updater")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", endpoint, resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxMetadataBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", endpoint, maxMetadataBytes)
	}
	return raw, nil
}

// download streams the target into the staging directory while hashing it, so
// a corrupted or truncated download never becomes a staged binary.
func (c *Client) download(ctx context.Context, name string, desc targetDesc, version string) (*Staged, error) {
	if desc.Length <= 0 {
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf("target %s declares no length", name)}
	}
	if desc.Length > c.cfg.MaxTargetBytes {
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target %s is %d bytes, larger than the %d byte limit", name, desc.Length, c.cfg.MaxTargetBytes)}
	}
	want := strings.ToLower(desc.Hashes["sha256"])
	if want == "" {
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf("target %s has no sha256", name)}
	}
	dir := filepath.Join(c.stateDir(), "staged")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the staging directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "download-*")
	if err != nil {
		return nil, fmt.Errorf("creating the staged target: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL(c.cfg.Origin, name), nil)
	if err != nil {
		tmp.Close()
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		tmp.Close()
		return nil, &Error{Code: CodeVerify, Detail: "downloading " + name, Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		tmp.Close()
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf("downloading %s: %s", name, resp.Status)}
	}

	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(resp.Body, desc.Length+1))
	if err != nil {
		tmp.Close()
		return nil, &Error{Code: CodeVerify, Detail: "downloading " + name, Err: err}
	}
	if n != desc.Length {
		tmp.Close()
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target %s is %d bytes, metadata pins %d", name, n, desc.Length)}
	}
	got := hex.EncodeToString(sum.Sum(nil))
	if got != want {
		tmp.Close()
		return nil, &Error{Code: CodeVerify, Detail: fmt.Sprintf(
			"target %s hashes to %s, metadata pins %s", name, got, want)}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("syncing the staged target: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("closing the staged target: %w", err)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return nil, fmt.Errorf("marking the staged target executable: %w", err)
	}
	stagedPath := filepath.Join(dir, filepath.Base(name))
	if err := os.Remove(stagedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("replacing the previous staged target: %w", err)
	}
	if err := os.Rename(tmpName, stagedPath); err != nil {
		return nil, fmt.Errorf("keeping the staged target: %w", err)
	}
	return &Staged{
		Name:     name,
		Version:  version,
		SHA256:   got,
		Length:   n,
		Path:     stagedPath,
		StagedAt: c.now().UTC(),
	}, nil
}

// targetURL escapes each path segment; the repository path is data from signed
// metadata, not a URL the caller may reinterpret.
func targetURL(origin, name string) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.TrimRight(origin, "/") + "/targets/" + strings.Join(parts, "/")
}

func (c *Client) stateDir() string { return filepath.Join(c.cfg.StateDir, "update") }
func (c *Client) statePath() string {
	return filepath.Join(c.stateDir(), "state.json")
}
func (c *Client) rootPath() string {
	return filepath.Join(c.stateDir(), "root.json")
}

func (c *Client) loadState() (State, error) {
	raw, err := os.ReadFile(c.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("reading the update state: %w", err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, fmt.Errorf("decoding the update state: %w", err)
	}
	return st, nil
}

// commitState persists verified versions. Failing to persist is fatal to the
// check: without it, rollback protection does not survive a restart.
func (c *Client) commitState(st State) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the update state: %w", err)
	}
	return c.writeFile(c.statePath(), raw)
}

func (c *Client) trustedRoot() ([]byte, error) {
	raw, err := os.ReadFile(c.rootPath())
	if err == nil {
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading the trusted TUF root: %w", err)
	}
	if c.cfg.RootFile == "" {
		return nil, errors.New("no trusted TUF root: pass the initial root metadata file")
	}
	raw, err = os.ReadFile(c.cfg.RootFile)
	if err != nil {
		return nil, fmt.Errorf("reading the initial TUF root: %w", err)
	}
	if _, err := parseRoot(raw); err != nil {
		return nil, fmt.Errorf("initial TUF root %s: %w", c.cfg.RootFile, err)
	}
	if err := c.writeFile(c.rootPath(), raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// writeFile writes a small state file atomically at 0600.
func (c *Client) writeFile(path string, raw []byte) error {
	return writeFileAtomic(path, raw)
}

// writeFileAtomic replaces path with raw through a synced temporary file, so a
// crash leaves either the old content or the new one, never a half-written file.
func writeFileAtomic(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("creating the update directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "tmp-*")
	if err != nil {
		return fmt.Errorf("creating %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("syncing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	return nil
}

// compareVersions compares dotted numeric versions. A missing or non-numeric
// version (for example the development build's "dev") sorts as 0.0.0, and a
// prerelease sorts before its release. It is only used for upgrade decisions,
// never for trust.
func compareVersions(a, b string) int {
	av, bv := semverParts(a), semverParts(b)
	for i := 0; i < 3; i++ {
		switch {
		case av.nums[i] < bv.nums[i]:
			return -1
		case av.nums[i] > bv.nums[i]:
			return 1
		}
	}
	switch {
	case av.pre == bv.pre:
		return 0
	case av.pre == "":
		return 1
	case bv.pre == "":
		return -1
	default:
		return strings.Compare(av.pre, bv.pre)
	}
}

type semver struct {
	nums [3]int
	pre  string
}

func semverParts(v string) semver {
	core := strings.TrimPrefix(strings.TrimSpace(v), "v")
	var out semver
	if i := strings.IndexAny(core, "-+"); i >= 0 {
		if core[i] == '-' {
			pre := core[i+1:]
			if j := strings.IndexByte(pre, '+'); j >= 0 {
				pre = pre[:j]
			}
			out.pre = pre
		}
		core = core[:i]
	}
	for i, part := range strings.Split(core, ".") {
		if i >= 3 {
			break
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return semver{pre: out.pre}
		}
		out.nums[i] = n
	}
	return out
}
