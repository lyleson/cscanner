package accounts

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"cscanner/internal/audit"
)

// PBKDF2 is implemented in-tree, so it is checked against vectors produced by an
// independent implementation (Python's hashlib); the first two are also the
// PBKDF2-HMAC-SHA256 vectors in RFC 7914 §11.
func TestPBKDF2MatchesAnIndependentImplementation(t *testing.T) {
	for _, tc := range []struct {
		password, salt     string
		iterations, keyLen int
		want               string
	}{
		{"passwd", "salt", 1, 64,
			"55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"},
		{"Password", "NaCl", 80000, 64,
			"4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"},
		{"password", "salt", 4096, 32,
			"c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
	} {
		got := hex.EncodeToString(pbkdf2SHA256([]byte(tc.password), []byte(tc.salt), tc.iterations, tc.keyLen))
		if got != tc.want {
			t.Errorf("pbkdf2(%q, %q, %d, %d) =\n %s\nwant %s",
				tc.password, tc.salt, tc.iterations, tc.keyLen, got, tc.want)
		}
	}
}

func TestHashPasswordRoundTrips(t *testing.T) {
	const password = "correct horse battery staple"
	encoded, err := hashPassword(password, 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	iterations, salt, key, err := parseHash(encoded)
	if err != nil {
		t.Fatalf("parseHash(%q): %v", encoded, err)
	}
	if iterations != 1000 || len(salt) != saltLength || len(key) != keyLength {
		t.Errorf("parsed hash = %d iterations, %d-byte salt, %d-byte key", iterations, len(salt), len(key))
	}
	if !VerifyHash(encoded, password) {
		t.Error("the encoded hash does not verify the password it was made from")
	}
	if VerifyHash(encoded, password+"x") {
		t.Error("the encoded hash verified a wrong password")
	}
	if strings.Contains(encoded, password) {
		t.Error("the encoded hash contains the plaintext password")
	}
}

// The work factor new hashes are created with must be the documented one, and a
// short password must be refused rather than silently accepted.
func TestHashPasswordUsesTheDocumentedWorkFactor(t *testing.T) {
	encoded, err := HashPassword("a-sufficiently-long-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	iterations, _, _, err := parseHash(encoded)
	if err != nil {
		t.Fatalf("parseHash: %v", err)
	}
	if iterations != DefaultIterations {
		t.Errorf("new hash uses %d iterations, want %d", iterations, DefaultIterations)
	}
	if _, err := HashPassword("too-short"); err == nil {
		t.Error("HashPassword accepted a password shorter than the minimum")
	}
}

func TestVerifyRefusesUnknownUsersAndWrongPasswords(t *testing.T) {
	const password = "an-operator-password-here"
	hash, err := hashPassword(password, 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	set := New()
	if err := set.Add(Account{Username: "alice", Role: RoleAdmin, PasswordHash: hash}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	if _, ok := set.Verify("nobody", password); ok {
		t.Error("an unknown user name authenticated")
	}
	if _, ok := set.Verify("alice", "wrong-operator-password"); ok {
		t.Error("a wrong password authenticated")
	}
	got, ok := set.Verify(" alice ", password)
	if !ok || got.Username != "alice" || got.Role != RoleAdmin {
		t.Errorf("Verify = %+v, %v; want the admin account", got, ok)
	}
}

func TestLoadRefusesUnusableFiles(t *testing.T) {
	good := Account{Username: "alice", Role: RoleAdmin, PasswordHash: mustHash(t)}
	for name, tc := range map[string]struct {
		document string
		want     string
	}{
		"no accounts":     {`{"users":[]}`, ErrNoAccounts.Error()},
		"no admin":        {`{"users":[{"username":"vic","role":"viewer","password_hash":"` + good.PasswordHash + `"}]}`, "no admin account"},
		"unknown role":    {`{"users":[{"username":"alice","role":"owner","password_hash":"` + good.PasswordHash + `"}]}`, "unknown role"},
		"missing user":    {`{"users":[{"username":" ","role":"admin","password_hash":"` + good.PasswordHash + `"}]}`, "needs a user name"},
		"duplicate":       {`{"users":[{"username":"alice","role":"admin","password_hash":"` + good.PasswordHash + `"},{"username":"alice","role":"viewer","password_hash":"` + good.PasswordHash + `"}]}`, "already exists"},
		"bad hash":        {`{"users":[{"username":"alice","role":"admin","password_hash":"plaintext"}]}`, "password_hash"},
		"unknown field":   {`{"users":[],"admin_token":"secret"}`, "unknown field"},
		"trailing object": {`{"users":[]} {"users":[]}`, "exactly one JSON object"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(strings.NewReader(tc.document)); err == nil {
				t.Fatalf("Load accepted %s", tc.document)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestSaveFileWritesAFileLoadCanRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	set := New()
	for _, a := range []Account{
		{Username: "alice", Role: RoleAdmin, PasswordHash: mustHash(t)},
		{Username: "vic", Role: RoleViewer, PasswordHash: mustHash(t)},
	} {
		if err := set.Add(a); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
	if err := SaveFile(path, set); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("account file mode = %o, want 600", perm)
		}
	}

	loaded, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if loaded.Len() != 2 {
		t.Fatalf("loaded %d accounts, want 2", loaded.Len())
	}
	if got, ok := loaded.Lookup("vic"); !ok || got.Role != RoleViewer {
		t.Errorf("Lookup(vic) = %+v, %v; want the viewer account", got, ok)
	}
	// The hash survives the round trip, so the saved file remains usable.
	if !VerifyHash(mustLookup(t, loaded, "alice").PasswordHash, testHashPassword) {
		t.Error("the saved admin hash no longer verifies its password")
	}
}

func TestAddRefusesDuplicatesAndUnknownRoles(t *testing.T) {
	set := New()
	if err := set.Add(Account{Username: "alice", Role: RoleAdmin, PasswordHash: mustHash(t)}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := set.Add(Account{Username: "alice", Role: RoleViewer, PasswordHash: mustHash(t)}); err == nil {
		t.Error("Add accepted a duplicate user name")
	}
	if err := set.Add(Account{Username: "bob", Role: "owner", PasswordHash: mustHash(t)}); err == nil {
		t.Error("Add accepted an unknown role")
	}
}

func TestAccountGroupsScopeTheAccount(t *testing.T) {
	hash := mustHash(t)
	set := New()
	if err := set.Add(Account{
		Username: "sam", Role: RoleAdmin, PasswordHash: hash,
		Groups: []string{" ring-b ", "ring-a"},
	}); err != nil {
		t.Fatalf("Add with groups: %v", err)
	}
	got, ok := set.Lookup("sam")
	if !ok || !got.Scoped() {
		t.Fatalf("Lookup(sam) = %+v, %v; want a scoped account", got, ok)
	}
	if len(got.Groups) != 2 || got.Groups[0] != "ring-a" || got.Groups[1] != "ring-b" {
		t.Errorf("groups = %v, want sorted ring-a, ring-b", got.Groups)
	}
	for group, want := range map[string]bool{"ring-a": true, "ring-b": true, "ring-c": false, "": false} {
		if got.AllowsGroup(group) != want {
			t.Errorf("AllowsGroup(%q) = %v, want %v", group, got.AllowsGroup(group), want)
		}
	}

	unrestricted := Account{Username: "alice", Role: RoleAdmin}
	if unrestricted.Scoped() || !unrestricted.AllowsGroup("") || !unrestricted.AllowsGroup("any") {
		t.Errorf("an account with no groups must be unrestricted: %+v", unrestricted)
	}

	if err := set.Add(Account{Username: "bad", Role: RoleAdmin, PasswordHash: hash, Groups: []string{"not a group"}}); err == nil {
		t.Error("Add accepted an invalid group name")
	}
	if err := set.Add(Account{Username: "dup", Role: RoleAdmin, PasswordHash: hash, Groups: []string{"ring-a", "ring-a"}}); err == nil {
		t.Error("Add accepted a duplicate group")
	}
	if err := set.Add(Account{Username: "empty", Role: RoleAdmin, PasswordHash: hash, Groups: []string{""}}); err == nil {
		t.Error("Add accepted an empty group name")
	}
}

func TestAccountDevicesScopeTheAccount(t *testing.T) {
	hash := mustHash(t)
	set := New()
	if err := set.Add(Account{
		Username: "dana", Role: RoleAdmin, PasswordHash: hash,
		Devices: []string{" device-b ", "device-a"},
	}); err != nil {
		t.Fatalf("Add with devices: %v", err)
	}
	got, ok := set.Lookup("dana")
	if !ok || !got.Scoped() {
		t.Fatalf("Lookup(dana) = %+v, %v; want a scoped account", got, ok)
	}
	if len(got.Devices) != 2 || got.Devices[0] != "device-a" || got.Devices[1] != "device-b" {
		t.Errorf("devices = %v, want sorted device-a, device-b", got.Devices)
	}
	// A device list scopes by id only: the group is not checked when no groups
	// are listed, and an ungrouped listed device is still inside it.
	for _, tc := range []struct {
		id, group string
		want      bool
	}{
		{"device-a", "ring-a", true},
		{"device-b", "", true},
		{"device-c", "ring-a", false},
		{"", "", false},
	} {
		if got.AllowsDevice(tc.id, tc.group) != tc.want {
			t.Errorf("AllowsDevice(%q, %q) = %v, want %v", tc.id, tc.group, got.AllowsDevice(tc.id, tc.group), tc.want)
		}
	}

	// Groups and devices are both restrictions: both lists must allow the device.
	both := Account{Username: "bo", Role: RoleAdmin, Groups: []string{"ring-a"}, Devices: []string{"device-a", "device-b"}}
	for _, tc := range []struct {
		id, group string
		want      bool
	}{
		{"device-a", "ring-a", true},
		{"device-b", "ring-b", false},
		{"device-c", "ring-a", false},
	} {
		if both.AllowsDevice(tc.id, tc.group) != tc.want {
			t.Errorf("both AllowsDevice(%q, %q) = %v, want %v", tc.id, tc.group, both.AllowsDevice(tc.id, tc.group), tc.want)
		}
	}

	unrestricted := Account{Username: "alice", Role: RoleAdmin}
	if !unrestricted.AllowsDevice("anything", "anywhere") {
		t.Error("an account with no groups and no devices must allow every device")
	}

	if err := set.Add(Account{Username: "bad", Role: RoleAdmin, PasswordHash: hash, Devices: []string{"not a device"}}); err == nil {
		t.Error("Add accepted an invalid device id")
	}
	if err := set.Add(Account{Username: "dup", Role: RoleAdmin, PasswordHash: hash, Devices: []string{"device-a", "device-a"}}); err == nil {
		t.Error("Add accepted a duplicate device id")
	}
	if err := set.Add(Account{Username: "empty", Role: RoleAdmin, PasswordHash: hash, Devices: []string{""}}); err == nil {
		t.Error("Add accepted an empty device id")
	}
}

func TestAccountActionsScopeTheAccount(t *testing.T) {
	hash := mustHash(t)
	set := New()
	if err := set.Add(Account{
		Username: "ari", Role: RoleAdmin, PasswordHash: hash,
		Actions: []string{" release.approve ", ActionDeviceRevoke},
	}); err != nil {
		t.Fatalf("Add with actions: %v", err)
	}
	got, ok := set.Lookup("ari")
	if !ok {
		t.Fatalf("Lookup(ari) = %+v, %v; want the account", got, ok)
	}
	if len(got.Actions) != 2 || got.Actions[0] != ActionDeviceRevoke || got.Actions[1] != "release.approve" {
		t.Errorf("actions = %v, want sorted device.revoke, release.approve", got.Actions)
	}
	for action, want := range map[string]bool{
		ActionDeviceRevoke:     true,
		ActionReleaseApprove:   true,
		ActionReleaseReject:    false,
		ActionJobAssign:        false,
		ActionFindingTriage:    false,
		ActionVulnIntelRefresh: false,
	} {
		if got.AllowsAction(action) != want {
			t.Errorf("AllowsAction(%q) = %v, want %v", action, got.AllowsAction(action), want)
		}
	}

	unrestricted := Account{Username: "alice", Role: RoleAdmin}
	if !unrestricted.AllowsAction(ActionJobAssign) || !unrestricted.AllowsAction("any.action") {
		t.Error("an admin with no actions list must allow every action")
	}
	viewer := Account{Username: "vic", Role: RoleViewer}
	if viewer.AllowsAction(ActionJobAssign) {
		t.Error("a viewer must not be allowed an action")
	}
	// An actions list never grants an action to a viewer.
	if (Account{Username: "vic", Role: RoleViewer, Actions: []string{ActionJobAssign}}).AllowsAction(ActionJobAssign) {
		t.Error("an actions list must not grant an action to a viewer")
	}

	if err := set.Add(Account{Username: "bad", Role: RoleAdmin, PasswordHash: hash, Actions: []string{"job.delete"}}); err == nil {
		t.Error("Add accepted an unknown action")
	}
	if err := set.Add(Account{Username: "dup", Role: RoleAdmin, PasswordHash: hash, Actions: []string{ActionJobAssign, ActionJobAssign}}); err == nil {
		t.Error("Add accepted a duplicate action")
	}
	if err := set.Add(Account{Username: "empty", Role: RoleAdmin, PasswordHash: hash, Actions: []string{""}}); err == nil {
		t.Error("Add accepted an empty action")
	}
}

// The names an actions list may use must be exactly the audit action names of
// the administrative calls, so an operator writes in the file the same names
// the trail records.
func TestKnownActionsMatchTheAuditActions(t *testing.T) {
	want := []string{
		audit.ActionDeviceApprove, audit.ActionDeviceGroup, audit.ActionDeviceRevoke,
		audit.ActionFindingTriage, audit.ActionJobAssign, audit.ActionJobCancel,
		audit.ActionReleaseApprove, audit.ActionReleaseReject, audit.ActionRolloutCancel,
		audit.ActionRolloutHalt, audit.ActionRolloutResume, audit.ActionRolloutStart,
		audit.ActionVulnIntelRefresh,
	}
	sort.Strings(want)
	if got := KnownActions(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("KnownActions() = %v, want %v", got, want)
	}
}

const testHashPassword = "the-test-operator-password"

func mustHash(t *testing.T) string {
	t.Helper()
	hash, err := hashPassword(testHashPassword, 1000)
	if err != nil {
		t.Fatalf("hashPassword: %v", err)
	}
	return hash
}

func mustLookup(t *testing.T, set *Set, name string) Account {
	t.Helper()
	a, ok := set.Lookup(name)
	if !ok {
		t.Fatalf("%s is missing from the set", name)
	}
	return a
}
