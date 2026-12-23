// Command tuf-dev generates a throwaway local TUF repository for development
// and controlled testing (DEVELOPMENT.md §3). It is not release tooling: it
// creates fresh keys and metadata only for a local update origin, and the
// repository it writes must never be used for a production release. Production
// metadata is signed on an offline signer with keys that never reach a
// development machine (SECURITY.md §3.1, UPGRADE.md §5).
//
// Usage:
//
//	go run ./tools/tuf-dev -out ./tuf-dev -package ./dist/cscanner-agent \
//	  -version 0.4.0-dev -os linux -arch amd64
//
// The output directory holds root.json, timestamp.json, snapshot.json,
// targets.json and targets/agent/<os>-<arch>. Serve it over HTTPS (or loopback
// HTTP in development) and point an agent at it with -update-url <url>
// -tuf-root <out>/root.json.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// devNotice is printed to the operator on every run: the repository carries
// fresh non-production keys and is not release output.
const devNotice = "DEVELOPMENT ONLY: fresh non-production keys, never publish this repository"

type key struct {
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
	Type        string          `json:"_type"`
	SpecVersion string          `json:"spec_version"`
	Version     int64           `json:"version"`
	Expires     time.Time       `json:"expires"`
	Keys        map[string]key  `json:"keys"`
	Roles       map[string]role `json:"roles"`
}

type metaFile struct {
	Version int64             `json:"version"`
	Length  int64             `json:"length,omitempty"`
	Hashes  map[string]string `json:"hashes,omitempty"`
}

type signedMeta struct {
	Type    string              `json:"_type"`
	Version int64               `json:"version"`
	Expires time.Time           `json:"expires"`
	Meta    map[string]metaFile `json:"meta,omitempty"`
	Targets map[string]target   `json:"targets,omitempty"`
}

type target struct {
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"`
	Custom json.RawMessage   `json:"custom,omitempty"`
}

type targetCustom struct {
	Version  string `json:"version"`
	Protocol int    `json:"protocol"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Product  string `json:"product,omitempty"`
	Channel  string `json:"channel,omitempty"`
}

type signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type envelope struct {
	Signed     json.RawMessage `json:"signed"`
	Signatures []signature     `json:"signatures"`
}

type options struct {
	Out         string
	Package     string
	OS          string
	Arch        string
	Version     string
	Protocol    int
	Channel     string
	Product     string
	RootVersion int64
	Expires     time.Duration
	Force       bool
	Now         func() time.Time
}

func main() {
	osDefault := runtime.GOOS
	archDefault := runtime.GOARCH
	opts := options{}
	flag.StringVar(&opts.Out, "out", "", "output repository directory (required)")
	flag.StringVar(&opts.Package, "package", "", "agent binary to publish as the target (required)")
	flag.StringVar(&opts.OS, "os", osDefault, "target platform: windows or linux")
	flag.StringVar(&opts.Arch, "arch", archDefault, "target architecture: amd64 or arm64")
	flag.StringVar(&opts.Version, "version", "", "target version, for example 0.4.0-dev (required)")
	flag.IntVar(&opts.Protocol, "protocol", 1, "agent protocol the target speaks")
	flag.StringVar(&opts.Channel, "channel", "", "release channel the target belongs to; empty applies to every channel")
	flag.StringVar(&opts.Product, "product", "CScanner", "product name the target declares")
	flag.Int64Var(&opts.RootVersion, "root-version", 1, "root metadata version")
	flag.DurationVar(&opts.Expires, "expires", 7*24*time.Hour, "how long the generated metadata stays valid")
	flag.BoolVar(&opts.Force, "force", false, "replace metadata in an existing output directory")
	flag.Parse()

	if err := generate(opts); err != nil {
		fmt.Fprintln(os.Stderr, "tuf-dev:", err)
		os.Exit(1)
	}
}

func generate(opts options) error {
	if strings.TrimSpace(opts.Out) == "" {
		return errors.New("-out is required")
	}
	if strings.TrimSpace(opts.Package) == "" {
		return errors.New("-package is required")
	}
	if strings.TrimSpace(opts.Version) == "" {
		return errors.New("-version is required")
	}
	switch opts.OS {
	case "windows", "linux":
	default:
		return fmt.Errorf("-os must be windows or linux, got %q", opts.OS)
	}
	switch opts.Arch {
	case "amd64", "arm64":
	default:
		return fmt.Errorf("-arch must be amd64 or arm64, got %q", opts.Arch)
	}
	if opts.Protocol < 1 {
		return fmt.Errorf("-protocol must be at least 1, got %d", opts.Protocol)
	}
	if opts.RootVersion < 1 {
		return fmt.Errorf("-root-version must be at least 1, got %d", opts.RootVersion)
	}
	if opts.Expires <= 0 {
		return fmt.Errorf("-expires must be positive, got %s", opts.Expires)
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if err := os.MkdirAll(opts.Out, 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", opts.Out, err)
	}
	if !opts.Force {
		for _, name := range []string{"root.json", "timestamp.json", "snapshot.json", "targets.json"} {
			if _, err := os.Stat(filepath.Join(opts.Out, name)); err == nil {
				return fmt.Errorf("%s already holds %s; pass -force to replace the development repository", opts.Out, name)
			}
		}
	}

	body, err := os.ReadFile(opts.Package)
	if err != nil {
		return fmt.Errorf("reading package %s: %w", opts.Package, err)
	}
	if len(body) == 0 {
		return fmt.Errorf("package %s is empty", opts.Package)
	}

	rootKey, rootPriv, rootID, err := newKey()
	if err != nil {
		return err
	}
	roleKey, rolePriv, roleID, err := newKey()
	if err != nil {
		return err
	}
	expires := now().UTC().Add(opts.Expires).Truncate(time.Second)

	custom, err := json.Marshal(targetCustom{
		Version: opts.Version, Protocol: opts.Protocol, OS: opts.OS, Arch: opts.Arch,
		Product: opts.Product, Channel: opts.Channel,
	})
	if err != nil {
		return fmt.Errorf("encoding target custom fields: %w", err)
	}
	targetName := "agent/" + opts.OS + "-" + opts.Arch
	sum := sha256.Sum256(body)
	targetsRaw, err := sign(rolePriv, roleID, signedMeta{
		Type: "targets", Version: 1, Expires: expires,
		Targets: map[string]target{
			targetName: {
				Length: int64(len(body)),
				Hashes: map[string]string{"sha256": hex.EncodeToString(sum[:])},
				Custom: custom,
			},
		},
	})
	if err != nil {
		return err
	}
	snapRaw, err := sign(rolePriv, roleID, signedMeta{
		Type: "snapshot", Version: 1, Expires: expires,
		Meta: map[string]metaFile{"targets.json": pin(targetsRaw, 1)},
	})
	if err != nil {
		return err
	}
	tsRaw, err := sign(rolePriv, roleID, signedMeta{
		Type: "timestamp", Version: 1, Expires: expires,
		Meta: map[string]metaFile{"snapshot.json": pin(snapRaw, 1)},
	})
	if err != nil {
		return err
	}
	rootRaw, err := sign(rootPriv, rootID, rootMeta{
		Type: "root", SpecVersion: "1.0.x", Version: opts.RootVersion, Expires: expires,
		Keys: map[string]key{rootID: rootKey, roleID: roleKey},
		Roles: map[string]role{
			"root":      {KeyIDs: []string{rootID}, Threshold: 1},
			"timestamp": {KeyIDs: []string{roleID}, Threshold: 1},
			"snapshot":  {KeyIDs: []string{roleID}, Threshold: 1},
			"targets":   {KeyIDs: []string{roleID}, Threshold: 1},
		},
	})
	if err != nil {
		return err
	}

	files := []struct {
		name string
		data []byte
	}{
		{"root.json", rootRaw},
		{"timestamp.json", tsRaw},
		{"snapshot.json", snapRaw},
		{"targets.json", targetsRaw},
		{filepath.Join("targets", "agent", opts.OS+"-"+opts.Arch), body},
	}
	for _, f := range files {
		path := filepath.Join(opts.Out, filepath.FromSlash(f.name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, f.data, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", path, err)
		}
	}
	fmt.Printf("%s\n", devNotice)
	fmt.Printf("wrote development TUF repository %s (root v%d, target %s %s, expires %s)\n",
		opts.Out, opts.RootVersion, targetName, opts.Version, expires.Format(time.RFC3339))
	fmt.Printf("serve it over HTTPS or loopback HTTP and start the agent with -update-url <url> -tuf-root %s\n",
		filepath.Join(opts.Out, "root.json"))
	return nil
}

func newKey() (key, ed25519.PrivateKey, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return key{}, nil, "", fmt.Errorf("generating a development key: %w", err)
	}
	k := key{KeyType: "ed25519", Scheme: "ed25519"}
	k.KeyVal.Public = hex.EncodeToString(pub)
	id, err := keyID(k)
	if err != nil {
		return key{}, nil, "", err
	}
	return k, priv, id, nil
}

// sign wraps signed in the TUF envelope with one Ed25519 signature over its
// canonical JSON form, the same form the update client verifies.
func sign(priv ed25519.PrivateKey, id string, signed any) ([]byte, error) {
	raw, err := json.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("encoding metadata: %w", err)
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("canonicalising metadata: %w", err)
	}
	env := envelope{
		Signed: raw,
		Signatures: []signature{{
			KeyID: id,
			Sig:   hex.EncodeToString(ed25519.Sign(priv, canonical)),
		}},
	}
	out, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("encoding envelope: %w", err)
	}
	return out, nil
}

// canonicalJSON returns the deterministic encoding signatures cover: object
// keys sorted, no insignificant whitespace, no HTML escaping, numbers kept as
// their literal form.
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
func keyID(k key) (string, error) {
	raw, err := json.Marshal(k)
	if err != nil {
		return "", err
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func pin(raw []byte, version int64) metaFile {
	sum := sha256.Sum256(raw)
	return metaFile{Version: version, Length: int64(len(raw)), Hashes: map[string]string{"sha256": hex.EncodeToString(sum[:])}}
}
