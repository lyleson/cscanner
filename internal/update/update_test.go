package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rootSigner is one key that signs root metadata.
type rootSigner struct {
	key ed25519.PrivateKey
	id  string
}

// repo is a throwaway TUF repository: one root key, one key for the other
// roles, and a single agent target. Tests change its fields and republish.
type repo struct {
	t          *testing.T
	server     *httptest.Server
	rootKey    ed25519.PrivateKey
	targetsKey ed25519.PrivateKey
	rootID     string
	targetsID  string
	keys       map[string]tufKey
	// rootSigners sign root metadata. A rotation lists the old and the new root
	// keys, which is what a dual-signed root needs.
	rootSigners []rootSigner
	// downloads counts target fetches, so a test can prove a check did not
	// download the same binary again.
	downloads atomic.Int64

	rootVersion    int64
	tsVersion      int64
	snapVersion    int64
	targetsVersion int64
	expires        time.Time

	targetName     string
	targetBody     []byte
	targetVersion  string
	targetOS       string
	targetArch     string
	targetProtocol int
	recovery       bool
	targetProduct  string
	targetChannel  string
	minProtocol    int
	maxProtocol    int
	minUpdater     string

	rootRaw    []byte
	tsRaw      []byte
	snapRaw    []byte
	targetsRaw []byte
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	targetsPub, targetsPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootKey := tufKey{KeyType: "ed25519", Scheme: "ed25519"}
	rootKey.KeyVal.Public = hex.EncodeToString(rootPub)
	targetsKey := tufKey{KeyType: "ed25519", Scheme: "ed25519"}
	targetsKey.KeyVal.Public = hex.EncodeToString(targetsPub)

	r := &repo{
		t:              t,
		rootKey:        rootPriv,
		targetsKey:     targetsPriv,
		rootID:         keyID(rootKey),
		targetsID:      keyID(targetsKey),
		keys:           map[string]tufKey{keyID(rootKey): rootKey, keyID(targetsKey): targetsKey},
		rootVersion:    1,
		tsVersion:      1,
		snapVersion:    1,
		targetsVersion: 1,
		expires:        time.Now().Add(time.Hour),
		targetName:     "agent/" + runtime.GOOS + "-" + runtime.GOARCH,
		targetBody:     []byte("agent binary v2"),
		targetVersion:  "0.2.0",
		targetOS:       runtime.GOOS,
		targetArch:     runtime.GOARCH,
		targetProtocol: 1,
	}
	r.rootSigners = []rootSigner{{key: rootPriv, id: r.rootID}}
	r.publish()
	mux := http.NewServeMux()
	mux.HandleFunc("/root.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(r.rootRaw) })
	mux.HandleFunc("/timestamp.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(r.tsRaw) })
	mux.HandleFunc("/snapshot.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(r.snapRaw) })
	mux.HandleFunc("/targets.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(r.targetsRaw) })
	mux.HandleFunc("/targets/"+r.targetName, func(w http.ResponseWriter, _ *http.Request) {
		r.downloads.Add(1)
		_, _ = w.Write(r.targetBody)
	})
	r.server = httptest.NewServer(mux)
	t.Cleanup(r.server.Close)
	return r
}

func (r *repo) publish() {
	r.t.Helper()
	custom, err := json.Marshal(targetCustom{
		Version: r.targetVersion, Protocol: r.targetProtocol,
		OS: r.targetOS, Arch: r.targetArch, Recovery: r.recovery,
		Product: r.targetProduct, Channel: r.targetChannel,
		MinProtocol: r.minProtocol, MaxProtocol: r.maxProtocol,
		MinUpdaterVersion: r.minUpdater,
	})
	if err != nil {
		r.t.Fatal(err)
	}
	targets := targetsMeta{
		Type: roleTargets, Version: r.targetsVersion, Expires: r.expires,
		Targets: map[string]targetDesc{
			r.targetName: {
				Length: int64(len(r.targetBody)),
				Hashes: map[string]string{"sha256": sha256Hex(r.targetBody)},
				Custom: custom,
			},
		},
	}
	r.targetsRaw = signMeta(r.t, r.targetsKey, r.targetsID, targets)

	snap := snapshotMeta{
		Type: roleSnapshot, Version: r.snapVersion, Expires: r.expires,
		Meta: map[string]metaFile{"targets.json": pin(r.targetsRaw, r.targetsVersion)},
	}
	r.snapRaw = signMeta(r.t, r.targetsKey, r.targetsID, snap)

	ts := timestampMeta{
		Type: roleTimestamp, Version: r.tsVersion, Expires: r.expires,
		Meta: map[string]metaFile{"snapshot.json": pin(r.snapRaw, r.snapVersion)},
	}
	r.tsRaw = signMeta(r.t, r.targetsKey, r.targetsID, ts)

	root := rootMeta{
		Type: roleRoot, SpecVersion: "1.0.x", Version: r.rootVersion, Expires: r.expires,
		Keys: r.keys,
		Roles: map[string]role{
			roleRoot:      {KeyIDs: []string{r.rootID}, Threshold: 1},
			roleTimestamp: {KeyIDs: []string{r.targetsID}, Threshold: 1},
			roleSnapshot:  {KeyIDs: []string{r.targetsID}, Threshold: 1},
			roleTargets:   {KeyIDs: []string{r.targetsID}, Threshold: 1},
		},
	}
	r.rootRaw = signMetaMulti(r.t, r.rootSigners, root)
}

// rotateRoot replaces the root role's key. The new root is signed by the old
// key and the new key; a test can trim rootSigners before publishing to send a
// root that does not satisfy both thresholds.
func (r *repo) rotateRoot() {
	r.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		r.t.Fatal(err)
	}
	targetsKey := r.keys[r.targetsID]
	newKey := tufKey{KeyType: "ed25519", Scheme: "ed25519"}
	newKey.KeyVal.Public = hex.EncodeToString(pub)
	newID := keyID(newKey)
	old := rootSigner{key: r.rootKey, id: r.rootID}
	r.keys = map[string]tufKey{newID: newKey, r.targetsID: targetsKey}
	r.rootKey, r.rootID = priv, newID
	r.rootSigners = []rootSigner{old, {key: priv, id: newID}}
	r.rootVersion++
}

func pin(raw []byte, version int64) metaFile {
	return metaFile{Version: version, Length: int64(len(raw)), Hashes: map[string]string{"sha256": sha256Hex(raw)}}
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func signMeta(t *testing.T, priv ed25519.PrivateKey, id string, signed any) []byte {
	t.Helper()
	return signMetaMulti(t, []rootSigner{{key: priv, id: id}}, signed)
}

// signMetaMulti signs the canonical signed object with every signer, as a root
// rotation must carry signatures from both the old and the new root role.
func signMetaMulti(t *testing.T, signers []rootSigner, signed any) []byte {
	t.Helper()
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	env := envelope{Signed: raw}
	for _, s := range signers {
		env.Signatures = append(env.Signatures, signature{
			KeyID: s.id,
			Sig:   hex.EncodeToString(ed25519.Sign(s.key, canonical)),
		})
	}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// clientFor returns a client whose initial trusted root is the repository's.
func clientFor(t *testing.T, r *repo, current string) *Client {
	t.Helper()
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "initial-root.json")
	if err := os.WriteFile(rootFile, r.rootRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "cscanner-agent")
	if err := os.WriteFile(live, []byte("agent binary v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{
		Origin:         r.server.URL,
		StateDir:       filepath.Join(dir, "agent"),
		RootFile:       rootFile,
		LivePath:       live,
		Protocol:       1,
		CurrentVersion: current,
		Now:            func() time.Time { return time.Now() },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func codeIs(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s, got no error", want)
	}
	if got := CodeOf(err); got != want {
		t.Fatalf("error = %v (code %s), want %s", err, got, want)
	}
}

// The reserved target custom fields now restrict eligibility: a target for
// another product or channel, outside the agent's protocol range, or requiring a
// newer updater than the running build, is refused before any download.
func TestTargetConstraintsRefuseIneligibleTargets(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(r *repo)
		current string
		wantErr string
	}{
		{"another product", func(r *repo) { r.targetProduct = "OtherProduct" }, "0.1.0", "product"},
		{"another channel", func(r *repo) { r.targetChannel = "beta" }, "0.1.0", "channel"},
		{"protocol below the minimum", func(r *repo) { r.minProtocol = 2 }, "0.1.0", "protocol 2 or newer"},
		{"updater too old", func(r *repo) { r.minUpdater = "0.2.0" }, "0.1.0", "updater version 0.2.0 or newer"},
		{"matching product and channel", func(r *repo) {
			r.targetProduct = "CScanner"
			r.targetChannel = "stable"
			r.minProtocol = 1
			r.maxProtocol = 1
			r.minUpdater = "0.1.0"
		}, "0.1.0", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRepo(t)
			tc.setup(r)
			r.publish()
			c := clientFor(t, r, tc.current)
			staged, err := c.Check(context.Background())
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Check refused an eligible target: %v", err)
				}
				if staged == nil {
					t.Fatal("Check staged nothing for an eligible newer target")
				}
				return
			}
			codeIs(t, err, CodeVerify)
			if staged != nil {
				t.Errorf("staged = %+v, want nothing staged", staged)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want it to name %q", err, tc.wantErr)
			}
			if got := r.downloads.Load(); got != 0 {
				t.Errorf("target was downloaded %d times, want 0 for an ineligible target", got)
			}
		})
	}
}

func TestTargetProtocolCeilingIsEnforced(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	c.cfg.Protocol = 2
	err := c.compatible(targetCustom{Version: "0.2.0", Protocol: 2, MaxProtocol: 1})
	codeIs(t, err, CodeVerify)
	if !strings.Contains(err.Error(), "protocol 1 at most") {
		t.Errorf("error = %v, want the protocol ceiling named", err)
	}
	if err := c.compatible(targetCustom{Version: "0.2.0", Protocol: 2, MinProtocol: 2, MaxProtocol: 2}); err != nil {
		t.Errorf("compatible refused a protocol inside its range: %v", err)
	}
}

func TestCheckStagesVerifiedTarget(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")

	staged, err := c.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if staged == nil {
		t.Fatal("Check staged nothing for a newer target")
	}
	if staged.Version != "0.2.0" || staged.SHA256 != sha256Hex(r.targetBody) {
		t.Errorf("staged = %+v, want version 0.2.0 and the target hash", staged)
	}
	raw, err := os.ReadFile(staged.Path)
	if err != nil {
		t.Fatalf("reading the staged target: %v", err)
	}
	if string(raw) != string(r.targetBody) {
		t.Errorf("staged bytes = %q, want %q", raw, r.targetBody)
	}
	var st State
	stateRaw, err := os.ReadFile(c.statePath())
	if err != nil {
		t.Fatalf("reading the update state: %v", err)
	}
	if err := json.Unmarshal(stateRaw, &st); err != nil {
		t.Fatal(err)
	}
	if st.TimestampVersion != 1 || st.TargetsVersion != 1 || st.RootVersion != 1 {
		t.Errorf("persisted versions = %+v, want all 1", st)
	}
}

func TestCheckStagesNothingWhenUpToDate(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.2.0")
	staged, err := c.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if staged != nil {
		t.Errorf("staged %+v for an already installed version", staged)
	}
}

func TestCheckAfterInstallDoesNothing(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")

	staged, err := c.Check(context.Background())
	if err != nil || staged == nil {
		t.Fatalf("first Check: staged=%v err=%v", staged, err)
	}
	// A successful install renames the staged file onto the live path and
	// passes its health check, after which the agent records the install.
	if err := os.Remove(c.cfg.LivePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged.Path, c.cfg.LivePath); err != nil {
		t.Fatal(err)
	}
	if err := c.RecordInstalled(staged.Version); err != nil {
		t.Fatalf("RecordInstalled: %v", err)
	}
	r.downloads.Store(0)

	// A restarted process still runs the old build and reports the old version,
	// so the installed version has to come from the persisted state.
	restarted, err := New(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	again, err := restarted.Check(context.Background())
	if err != nil {
		t.Fatalf("Check after install: %v", err)
	}
	if again != nil {
		t.Errorf("Check after install staged %+v again, want nothing", again)
	}
	if n := r.downloads.Load(); n != 0 {
		t.Errorf("the target was downloaded %d more time(s) after a successful install, want 0", n)
	}

	// The recorded install also keeps downgrade protection honest while the
	// old build is still running: an older target with different bytes is
	// refused, not installed.
	r.targetBody = []byte("agent binary v1.5")
	r.targetVersion = "0.1.5"
	r.tsVersion, r.snapVersion, r.targetsVersion = 2, 2, 2
	r.publish()
	_, err = restarted.Check(context.Background())
	codeIs(t, err, CodeDowngrade)
	if n := r.downloads.Load(); n != 0 {
		t.Errorf("a refused downgrade downloaded the target %d time(s), want 0", n)
	}
}

func TestCheckRecordsAnUnrecordedInstall(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	// The install replaced the binary and the agent stopped before
	// RecordInstalled ran: the state holds no record while the target is live.
	if err := os.WriteFile(c.cfg.LivePath, r.targetBody, 0o755); err != nil {
		t.Fatal(err)
	}
	r.downloads.Store(0)

	staged, err := c.Check(context.Background())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if staged != nil {
		t.Fatalf("the already installed target was staged again: %+v", staged)
	}
	if n := r.downloads.Load(); n != 0 {
		t.Errorf("the target was downloaded %d time(s) although it is the live binary", n)
	}
	st, err := c.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if st.InstalledVersion != "0.2.0" || st.InstalledSHA256 != sha256Hex(r.targetBody) {
		t.Errorf("recorded install = %q/%q, want 0.2.0/%s",
			st.InstalledVersion, st.InstalledSHA256, sha256Hex(r.targetBody))
	}

	// A restarted process finds nothing to do as well, so the retained previous
	// binary is not overwritten by a second install of the same target.
	restarted, err := New(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := restarted.Check(context.Background()); err != nil || again != nil {
		t.Errorf("Check after recording the unrecorded install = %+v, %v; want nothing", again, err)
	}
}

func TestCheckIgnoresARecordAfterThePreviousBuildIsRestored(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	// A successful install: the target is live and recorded with its hash.
	if err := os.WriteFile(c.cfg.LivePath, r.targetBody, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.RecordInstalled("0.2.0"); err != nil {
		t.Fatalf("RecordInstalled: %v", err)
	}
	if staged, err := c.Check(context.Background()); err != nil || staged != nil {
		t.Fatalf("Check with the recorded build live = %+v, %v; want nothing", staged, err)
	}

	// An operator restores <binary>.previous by hand, so an older build is live
	// while the record still names 0.2.0.
	if err := os.WriteFile(c.cfg.LivePath, []byte("agent binary v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.downloads.Store(0)
	staged, err := c.Check(context.Background())
	if err != nil {
		t.Fatalf("the stale record blocked the update back to 0.2.0: %v", err)
	}
	if staged == nil || staged.Version != "0.2.0" {
		t.Fatalf("staged = %+v, want the target again after a manual restore", staged)
	}
	if n := r.downloads.Load(); n != 1 {
		t.Errorf("the target was downloaded %d time(s), want 1", n)
	}
	if err := os.Remove(staged.Path); err != nil {
		t.Fatal(err)
	}

	// Nor may it block a target that is newer than the restored build but older
	// than the version the stale record names.
	r.targetBody = []byte("agent binary v1.5")
	r.targetVersion = "0.1.5"
	r.tsVersion, r.snapVersion, r.targetsVersion = 2, 2, 2
	r.publish()
	r.downloads.Store(0)
	again, err := c.Check(context.Background())
	if err != nil {
		t.Fatalf("the stale record blocked 0.1.5 over the restored 0.1.0 build: %v", err)
	}
	if again == nil || again.Version != "0.1.5" {
		t.Fatalf("staged = %+v, want 0.1.5", again)
	}
}

func TestCheckRefusesAVersionThatFailedItsPostRestartCheck(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	if err := c.RecordFailed("0.2.0", sha256Hex(r.targetBody)); err != nil {
		t.Fatalf("RecordFailed: %v", err)
	}
	r.downloads.Store(0)
	_, err := c.Check(context.Background())
	codeIs(t, err, CodeHealthCheck)
	if n := r.downloads.Load(); n != 0 {
		t.Errorf("a blocked target was downloaded %d time(s), want 0", n)
	}

	// A republished build with different bytes is a different target, so a fixed
	// release does not need an operator to unblock the version.
	r.targetBody = []byte("agent binary v2 fixed")
	r.tsVersion, r.snapVersion, r.targetsVersion = 2, 2, 2
	r.publish()
	staged, err := c.Check(context.Background())
	if err != nil {
		t.Fatalf("a republished 0.2.0 was refused: %v", err)
	}
	if staged == nil || staged.Version != "0.2.0" {
		t.Errorf("staged = %+v, want the republished 0.2.0", staged)
	}
}

func TestCheckRefusesExpiredMetadata(t *testing.T) {
	r := newRepo(t)
	r.expires = time.Now().Add(-time.Minute)
	r.publish()
	c := clientFor(t, r, "0.1.0")
	_, err := c.Check(context.Background())
	codeIs(t, err, CodeMetadataExpired)
}

func TestCheckRefusesRolledBackMetadata(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	// A previous run verified timestamp version 9; the repository now serves 1.
	if err := os.MkdirAll(c.stateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := c.commitState(State{TimestampVersion: 9}); err != nil {
		t.Fatal(err)
	}
	_, err := c.Check(context.Background())
	codeIs(t, err, CodeRollback)
}

func TestCheckRefusesTamperedTarget(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	r.targetBody = []byte("a different, unsigned binary")
	_, err := c.Check(context.Background())
	codeIs(t, err, CodeVerify)
}

// The management server's approval is a restriction: a verified target that is
// not exactly the approved release is refused before it is downloaded, so an
// operator can hold an update back.
func TestCheckRefusesAReleaseTheServerHasNotApproved(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")

	_, err := c.CheckApproved(context.Background(), &Approval{
		Version: "0.3.0", SHA256: sha256Hex([]byte("another release")),
	})
	codeIs(t, err, CodeNotApproved)
	if n := r.downloads.Load(); n != 0 {
		t.Errorf("an unapproved target was downloaded %d times", n)
	}

	// The approved release itself still goes through verification and staging.
	staged, err := c.CheckApproved(context.Background(), &Approval{
		Version: "0.2.0", SHA256: sha256Hex(r.targetBody),
	})
	if err != nil {
		t.Fatalf("CheckApproved of the approved release: %v", err)
	}
	if staged == nil || staged.Version != "0.2.0" {
		t.Fatalf("staged = %+v, want the approved release", staged)
	}
}

// Approval names the artifact by hash as well as by version, so a package that
// carries the approved version string but different bytes is refused.
func TestCheckRefusesAnApprovalWithAnotherHash(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")

	_, err := c.CheckApproved(context.Background(), &Approval{
		Version: "0.2.0", SHA256: sha256Hex([]byte("substituted package")),
	})
	codeIs(t, err, CodeNotApproved)
	if n := r.downloads.Load(); n != 0 {
		t.Errorf("a target with the wrong hash was downloaded %d times", n)
	}
}

func TestCheckRefusesAnotherPlatform(t *testing.T) {
	r := newRepo(t)
	r.targetOS = "plan9"
	r.publish()
	c := clientFor(t, r, "0.1.0")
	_, err := c.Check(context.Background())
	codeIs(t, err, CodeVerify)
}

func TestCheckRefusesDowngrade(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "9.0.0")
	_, err := c.Check(context.Background())
	codeIs(t, err, CodeDowngrade)
}

func TestCheckAcceptsAuthorisedRecoveryTarget(t *testing.T) {
	r := newRepo(t)
	r.recovery = true
	r.publish()
	c := clientFor(t, r, "9.0.0")
	staged, err := c.Check(context.Background())
	if err != nil {
		t.Fatalf("an authorised recovery target was refused: %v", err)
	}
	if staged == nil || staged.Version != "0.2.0" {
		t.Errorf("staged = %+v, want the recovery target", staged)
	}
}

// A rotated root must satisfy both the old root role's threshold and the new
// root role's threshold, as TUF requires and UPGRADE.md §5 prescribes, so one
// root key alone cannot replace the trust anchor. A dual-signed rotation is
// accepted, a later rotation chains on the new key, and a root signed by only
// one side is refused.
func TestRootKeyRotationNeedsOldAndNewThresholds(t *testing.T) {
	t.Run("dual-signed rotation is accepted and chains", func(t *testing.T) {
		r := newRepo(t)
		c := clientFor(t, r, "0.1.0")
		r.rotateRoot()
		r.publish()
		if _, err := c.Check(context.Background()); err != nil {
			t.Fatalf("Check after a dual-signed root rotation: %v", err)
		}
		raw, err := os.ReadFile(c.rootPath())
		if err != nil {
			t.Fatalf("reading the trusted root: %v", err)
		}
		root, err := parseRoot(raw)
		if err != nil {
			t.Fatalf("the persisted root does not parse: %v", err)
		}
		if root.Version != 2 {
			t.Fatalf("trusted root version = %d, want 2", root.Version)
		}

		// A second rotation is signed by the v2 key and the v3 key and is
		// accepted, so the rotation procedure can be repeated.
		r.rotateRoot()
		r.publish()
		if _, err := c.Check(context.Background()); err != nil {
			t.Fatalf("Check after a second root rotation: %v", err)
		}
	})

	for name, keep := range map[string]func([]rootSigner) []rootSigner{
		"old key only": func(s []rootSigner) []rootSigner { return s[:1] },
		"new key only": func(s []rootSigner) []rootSigner { return s[1:] },
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			r := newRepo(t)
			c := clientFor(t, r, "0.1.0")
			r.rotateRoot()
			r.rootSigners = keep(r.rootSigners)
			r.publish()
			_, err := c.Check(context.Background())
			codeIs(t, err, CodeVerify)

			// The refused root did not replace the trusted one.
			raw, readErr := os.ReadFile(c.rootPath())
			if readErr != nil {
				t.Fatalf("reading the trusted root: %v", readErr)
			}
			root, parseErr := parseRoot(raw)
			if parseErr != nil {
				t.Fatalf("the persisted root does not parse: %v", parseErr)
			}
			if root.Version != 1 {
				t.Errorf("trusted root version = %d, want the refused rotation to leave 1", root.Version)
			}
		})
	}
}

func TestCheckRefusesTamperedSignature(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	// Corrupt the targets signature while keeping the hash pins consistent:
	// the snapshot must be rebuilt over the modified targets metadata.
	var env envelope
	if err := json.Unmarshal(r.targetsRaw, &env); err != nil {
		t.Fatal(err)
	}
	env.Signatures[0].Sig = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	r.targetsRaw, _ = json.Marshal(env)
	r.snapRaw = signMeta(t, r.targetsKey, r.targetsID, snapshotMeta{
		Type: roleSnapshot, Version: r.snapVersion, Expires: r.expires,
		Meta: map[string]metaFile{"targets.json": pin(r.targetsRaw, r.targetsVersion)},
	})
	r.tsRaw = signMeta(t, r.targetsKey, r.targetsID, timestampMeta{
		Type: roleTimestamp, Version: r.tsVersion, Expires: r.expires,
		Meta: map[string]metaFile{"snapshot.json": pin(r.snapRaw, r.snapVersion)},
	})
	_, err := c.Check(context.Background())
	codeIs(t, err, CodeVerify)
}

func TestRootRotationIsVerifiedAndPersisted(t *testing.T) {
	r := newRepo(t)
	c := clientFor(t, r, "0.1.0")
	r.rootVersion = 2
	r.publish()
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatalf("Check after a root rotation: %v", err)
	}
	raw, err := os.ReadFile(c.rootPath())
	if err != nil {
		t.Fatalf("reading the trusted root: %v", err)
	}
	root, err := parseRoot(raw)
	if err != nil {
		t.Fatalf("the persisted root does not parse: %v", err)
	}
	if root.Version != 2 {
		t.Errorf("trusted root version = %d, want 2", root.Version)
	}

	// A repository that serves an older root than the trusted one is refused
	// rather than silently downgrading the trust anchor.
	r.rootVersion = 1
	r.publish()
	_, err = c.Check(context.Background())
	codeIs(t, err, CodeRollback)
}
