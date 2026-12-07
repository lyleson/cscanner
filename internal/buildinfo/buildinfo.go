// Package buildinfo exposes the version identity of a compiled binary. Values
// are injected at build time with -ldflags, for example:
//
//	go build -ldflags "-X cscanner/internal/buildinfo.Version=1.0.0" ./cmd/cscanner-server
//
// The default "dev" version is what marks a non-release build; it gates
// development-only behaviour such as --insecure-dev-tls (see AGENT_SPEC.md §7
// and ARCHITECTURE.md §8).
package buildinfo

import "runtime"

// Version is the product version of this binary. Each product is versioned
// independently (README.md §1): server, Windows agent and Linux agent.
var Version = "dev"

// Commit is the source revision the binary was built from.
var Commit = "none"

// BuildDate is the UTC build timestamp.
var BuildDate = "unknown"

// String returns a single-line, human readable version identity.
func String() string {
	return Version + " (" + Commit + ", " + BuildDate + ", " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}

// IsRelease reports whether this is a release build. Development-only options
// must be refused when this is true.
func IsRelease() bool {
	return Version != "dev"
}
