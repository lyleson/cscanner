// Package accounts holds the operator accounts that authenticate the console
// and the administrative API.
//
// An account is a user name, a role and a password hash. Passwords are hashed
// with PBKDF2-HMAC-SHA256 (SECURITY.md §3.4) and verified in constant time; the
// plaintext password is never stored, logged or returned. The iteration count
// travels inside the encoded hash, so the work factor can be raised for new
// hashes without invalidating accounts that already exist.
package accounts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Role is what an operator account may do.
type Role string

const (
	// RoleAdmin may read the fleet, revoke a device and assign work. An optional
	// actions list on the account can limit which administrative actions it may
	// take (SECURITY.md §3.4).
	RoleAdmin Role = "admin"
	// RoleViewer may read the fleet and nothing else.
	RoleViewer Role = "viewer"
)

// Administrative actions an account's optional actions list may name. They are
// the same names the audit trail records for these actions, so an audit record
// and an actions list speak the same language.
const (
	ActionDeviceRevoke     = "device.revoke"
	ActionDeviceApprove    = "device.approve"
	ActionDeviceGroup      = "device.group"
	ActionJobAssign        = "job.assign"
	ActionJobCancel        = "job.cancel"
	ActionFindingTriage    = "finding.triage"
	ActionReleaseApprove   = "release.approve"
	ActionReleaseReject    = "release.reject"
	ActionRolloutStart     = "rollout.start"
	ActionRolloutHalt      = "rollout.halt"
	ActionRolloutResume    = "rollout.resume"
	ActionRolloutCancel    = "rollout.cancel"
	ActionVulnIntelRefresh = "vuln_intel.refresh"
)

// knownActions is every action an actions list may name.
var knownActions = map[string]bool{
	ActionDeviceRevoke:     true,
	ActionDeviceApprove:    true,
	ActionDeviceGroup:      true,
	ActionJobAssign:        true,
	ActionJobCancel:        true,
	ActionFindingTriage:    true,
	ActionReleaseApprove:   true,
	ActionReleaseReject:    true,
	ActionRolloutStart:     true,
	ActionRolloutHalt:      true,
	ActionRolloutResume:    true,
	ActionRolloutCancel:    true,
	ActionVulnIntelRefresh: true,
}

// KnownActions returns the actions an actions list may name, sorted.
func KnownActions() []string {
	out := make([]string, 0, len(knownActions))
	for a := range knownActions {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

const (
	// DefaultIterations is the PBKDF2 work factor new hashes are created with.
	DefaultIterations = 600000
	// MinPasswordLength is the shortest password accepted for a new account.
	MinPasswordLength = 16

	scheme     = "pbkdf2-sha256"
	saltLength = 16
	keyLength  = 32
)

// Account is one operator identity. PasswordHash is the encoded hash produced by
// HashPassword, never the password itself. Groups, when non-empty, scopes the
// account to the devices whose recorded group is one of these, and Devices,
// when non-empty, scopes it to those device ids (SECURITY.md §3.4). An account
// with neither is unrestricted; with both, a device must satisfy both lists.
// Actions, when non-empty on an admin account, limits the administrative actions
// the account may take to those named; it is a restriction and never grants an
// action to a viewer.
type Account struct {
	Username     string   `json:"username"`
	Role         Role     `json:"role"`
	PasswordHash string   `json:"password_hash"`
	Groups       []string `json:"groups,omitempty"`
	Devices      []string `json:"devices,omitempty"`
	Actions      []string `json:"actions,omitempty"`
}

// AllowsAction reports whether the account's role and optional actions list
// allow an administrative action. A viewer never acts, whatever its list says.
// An admin with no actions list may take every action; one with a list may take
// only the actions it names. Like the device lists, the actions list is a
// restriction, never a grant.
func (a Account) AllowsAction(action string) bool {
	if a.Role != RoleAdmin {
		return false
	}
	if len(a.Actions) == 0 {
		return true
	}
	for _, x := range a.Actions {
		if x == action {
			return true
		}
	}
	return false
}

// Scoped reports whether the account is limited to particular devices, by
// device group, by device id, or by both.
func (a Account) Scoped() bool { return len(a.Groups) > 0 || len(a.Devices) > 0 }

// AllowsGroup reports whether a device group is allowed by the account's group
// scope. An account with no groups allows every group (a device list, if any,
// is checked separately); an account with groups allows only the groups it
// names, so an ungrouped device is outside it.
func (a Account) AllowsGroup(group string) bool {
	if len(a.Groups) == 0 {
		return true
	}
	for _, g := range a.Groups {
		if g == group {
			return true
		}
	}
	return false
}

// AllowsDevice reports whether one device is within the account's scope. An
// account with neither groups nor devices allows every device. A group list and
// a device list are both restrictions: with groups the device's recorded group
// must be listed, with devices the device id must be listed, and with both the
// device must satisfy both.
func (a Account) AllowsDevice(id, group string) bool {
	if !a.AllowsGroup(group) {
		return false
	}
	if len(a.Devices) == 0 {
		return true
	}
	for _, d := range a.Devices {
		if d == id {
			return true
		}
	}
	return false
}

// validDeviceID accepts a server-issued device id as an account scope entry: a
// short identifier with no spaces or path separators.
func validDeviceID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == ':':
		default:
			return false
		}
	}
	return true
}

// validGroup accepts the same group names a device group uses: a short
// identifier with no spaces or path separators.
func validGroup(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// ErrNoAccounts reports a file that parses but lists no accounts. The server
// refuses it; -add-operator treats it as an empty file to fill in.
var ErrNoAccounts = errors.New("the operator account file lists no accounts")

// file is the on-disk document: {"users":[…]}, the shape -users-file reads.
type file struct {
	Users []Account `json:"users"`
}

// Set is a collection of operator accounts loaded from one file. It is read-only
// once the server holds it; Add and SaveFile exist for the -add-operator
// maintenance command, which builds a new set before writing it.
type Set struct {
	byName map[string]Account
}

// New returns an empty set. A set with no accounts is not a valid server
// configuration; it exists so the first account can be added to a new file.
func New() *Set {
	return &Set{byName: make(map[string]Account)}
}

// Len reports how many accounts the set holds.
func (s *Set) Len() int { return len(s.byName) }

// Accounts returns the accounts ordered by user name. The password hash is
// included because this is what SaveFile writes; callers must not log it.
func (s *Set) Accounts() []Account {
	out := make([]Account, 0, len(s.byName))
	for _, a := range s.byName {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// Lookup returns the account with this user name without checking a password.
func (s *Set) Lookup(username string) (Account, bool) {
	a, ok := s.byName[strings.TrimSpace(username)]
	return a, ok
}

// Verify checks a user name and password and returns the account on success.
// An unknown user name costs the same PBKDF2 work as a wrong password, so the
// two cannot be told apart by how long the answer takes.
func (s *Set) Verify(username, password string) (Account, bool) {
	a, ok := s.byName[strings.TrimSpace(username)]
	if !ok {
		VerifyHash(unknownUserHash, password)
		return Account{}, false
	}
	if !VerifyHash(a.PasswordHash, password) {
		return Account{}, false
	}
	return a, true
}

// Add inserts an account, refusing a duplicate user name, an unknown role or a
// password hash this package cannot read back.
func (s *Set) Add(a Account) error {
	name := strings.TrimSpace(a.Username)
	if name == "" {
		return errors.New("an operator account needs a user name")
	}
	if _, ok := s.byName[name]; ok {
		return fmt.Errorf("the operator account %q already exists", name)
	}
	switch a.Role {
	case RoleAdmin, RoleViewer:
	default:
		return fmt.Errorf("unknown role %q (want %q or %q)", a.Role, RoleAdmin, RoleViewer)
	}
	hash := strings.TrimSpace(a.PasswordHash)
	if _, _, _, err := parseHash(hash); err != nil {
		return fmt.Errorf("account %q: %w", name, err)
	}
	var groups []string
	if len(a.Groups) > 0 {
		seen := make(map[string]bool, len(a.Groups))
		groups = make([]string, 0, len(a.Groups))
		for _, g := range a.Groups {
			g = strings.TrimSpace(g)
			if !validGroup(g) {
				return fmt.Errorf("account %q: group %q is not a valid group name", name, g)
			}
			if seen[g] {
				return fmt.Errorf("account %q: group %q is listed twice", name, g)
			}
			seen[g] = true
			groups = append(groups, g)
		}
		sort.Strings(groups)
	}
	var devices []string
	if len(a.Devices) > 0 {
		seen := make(map[string]bool, len(a.Devices))
		devices = make([]string, 0, len(a.Devices))
		for _, d := range a.Devices {
			d = strings.TrimSpace(d)
			if !validDeviceID(d) {
				return fmt.Errorf("account %q: device %q is not a valid device id", name, d)
			}
			if seen[d] {
				return fmt.Errorf("account %q: device %q is listed twice", name, d)
			}
			seen[d] = true
			devices = append(devices, d)
		}
		sort.Strings(devices)
	}
	var actions []string
	if len(a.Actions) > 0 {
		seen := make(map[string]bool, len(a.Actions))
		actions = make([]string, 0, len(a.Actions))
		for _, act := range a.Actions {
			act = strings.TrimSpace(act)
			if !knownActions[act] {
				return fmt.Errorf("account %q: unknown action %q (known actions are %s)",
					name, act, strings.Join(KnownActions(), ", "))
			}
			if seen[act] {
				return fmt.Errorf("account %q: action %q is listed twice", name, act)
			}
			seen[act] = true
			actions = append(actions, act)
		}
		sort.Strings(actions)
	}
	s.byName[name] = Account{Username: name, Role: a.Role, PasswordHash: hash, Groups: groups, Devices: devices, Actions: actions}
	return nil
}

// LoadFile reads an account file. The file must name at least one account and at
// least one admin, because a set with no admin could not revoke a device.
func LoadFile(path string) (*Set, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Load(f)
}

// Load reads an account file from r.
func Load(r io.Reader) (*Set, error) {
	var doc file
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parsing operator accounts: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("the operator account file must contain exactly one JSON object")
	}
	set := New()
	var admins int
	for _, a := range doc.Users {
		if err := set.Add(a); err != nil {
			return nil, err
		}
		if a.Role == RoleAdmin {
			admins++
		}
	}
	if set.Len() == 0 {
		return nil, ErrNoAccounts
	}
	if admins == 0 {
		return nil, errors.New("the operator account file has no admin account, so no device could be revoked")
	}
	return set, nil
}

// SaveFile writes the set as a 0600 file, replacing path. Like the other
// maintenance commands it is not concurrent with a running server: the old file
// is removed before the new one is renamed into place, because Windows refuses to
// rename over an existing file.
func SaveFile(path string, set *Set) error {
	raw, err := json.MarshalIndent(file{Users: set.Accounts()}, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding operator accounts: %w", err)
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".operator-accounts-*.json")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replacing %s: %w", path, err)
	}
	return nil
}

// HashPassword returns an encoded hash for a new account. Passwords shorter than
// MinPasswordLength are refused: the console is reachable from the management
// network and the password is the only factor.
func HashPassword(password string) (string, error) {
	if len(password) < MinPasswordLength {
		return "", fmt.Errorf("an operator password must be at least %d characters", MinPasswordLength)
	}
	return hashPassword(password, DefaultIterations)
}

// VerifyHash reports whether password matches an encoded hash. A hash this
// package cannot parse is a failed verification, never a panic.
func VerifyHash(encoded, password string) bool {
	iterations, salt, want, err := parseHash(encoded)
	if err != nil {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iterations, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// unknownUserHash is verified against a password for an unknown user name so that
// a failed login costs the same work either way. It is generated once per
// process and never matches a real password by construction.
var unknownUserHash = func() string {
	h, err := hashPassword("cscanner-unknown-user-placeholder", DefaultIterations)
	if err != nil {
		panic("accounts: hashing the placeholder user: " + err.Error())
	}
	return h
}()

func hashPassword(password string, iterations int) (string, error) {
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generating a password salt: %w", err)
	}
	key := pbkdf2SHA256([]byte(password), salt, iterations, keyLength)
	return encodeHash(iterations, salt, key), nil
}

func encodeHash(iterations int, salt, key []byte) string {
	return fmt.Sprintf("%s$%d$%s$%s", scheme, iterations,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(key))
}

func parseHash(encoded string) (iterations int, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != scheme {
		return 0, nil, nil, fmt.Errorf("password_hash must be %s$<iterations>$<salt>$<hash>", scheme)
	}
	iterations, err = strconv.Atoi(parts[1])
	if err != nil || iterations < 1 {
		return 0, nil, nil, errors.New("password_hash has an invalid iteration count")
	}
	salt, err = base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return 0, nil, nil, errors.New("password_hash has an invalid salt")
	}
	key, err = base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(key) < 16 {
		return 0, nil, nil, errors.New("password_hash has an invalid digest")
	}
	return iterations, salt, key, nil
}

// pbkdf2SHA256 is PBKDF2 (RFC 8018 §5.2) with HMAC-SHA256 as the pseudorandom
// function. It is in-tree because the project runs without third-party
// dependencies in its authentication path; the test vectors in
// accounts_test.go come from an independent implementation.
func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	mac := hmac.New(sha256.New, password)
	hashLen := mac.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	var counter [4]byte
	for block := 1; block <= blocks; block++ {
		counter[0] = byte(block >> 24)
		counter[1] = byte(block >> 16)
		counter[2] = byte(block >> 8)
		counter[3] = byte(block)
		mac.Reset()
		mac.Write(salt)
		mac.Write(counter[:])
		u := mac.Sum(nil)
		t := make([]byte, hashLen)
		copy(t, u)
		for i := 1; i < iterations; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}
