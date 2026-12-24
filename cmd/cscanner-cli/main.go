// Command cscanner-cli is the operator client for the CScanner management
// server.
//
// It is a thin HTTP client over the same operator API the console reads:
// release approval, staged rollouts, device groups, revocation, job assignment
// and the audit trail. It holds no store and no privilege of its own. The
// account it presents decides what it may do, and the server writes the same
// audit record it writes for a browser, so the CLI cannot perform anything the
// API would refuse.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"cscanner/internal/buildinfo"
)

// envPassword is where the operator password comes from by default. There is no
// password flag: a flag is visible in a process list and in a shell history.
const envPassword = "CSCANNER_PASSWORD"

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

// config is what the global flags set. The flags come before the command, so
// the same server and account apply to every subcommand.
type config struct {
	server   string
	user     string
	ca       string
	insecure bool
	asJSON   bool
	timeout  time.Duration
}

// usageError marks a mistake in the command line or its input, which exits 2. A
// refusal by the server or a failed request exits 1, so a script can tell its
// own mistake from the server's answer.
type usageError struct{ err error }

func (u usageError) Error() string { return u.err.Error() }
func (u usageError) Unwrap() error { return u.err }

func usagef(format string, args ...any) error {
	return usageError{fmt.Errorf(format, args...)}
}

const usageText = `usage: cscanner-cli [flags] <command> [arguments]

Flags (before the command):
  -server URL        management server, default https://127.0.0.1:8443
  -user NAME         operator account (required)
  -ca FILE           PEM bundle that issued the server certificate
  -insecure-dev-tls  accept any server certificate; development builds only
  -json              print the server's JSON answer instead of a table
  -timeout DURATION  request timeout, default 30s
  -version           print the build and exit

A plain http server is accepted only on loopback, because operator credentials
must not cross a network in clear; use https everywhere else.

The password comes from CSCANNER_PASSWORD, or from standard input when it is
piped (in bash: read -rs PW, then print it without a newline into the command).
There is no password flag, so it never appears in a shell history or a process
list.

Commands:
  release list
  release approve [-reason TEXT] [-not-before RFC3339] <channel> <version> <sha256>
  release reject  [-reason TEXT] <channel> <version>
  rollout list
  rollout show <id>
  rollout plan [-starts-at RFC3339] -channel CHANNEL -wave SPEC [-wave SPEC ...]
  rollout halt   [-reason TEXT] <id>
  rollout resume [-reason TEXT] <id>
  rollout cancel [-reason TEXT] <id>
  device group <device-id> <group>
  device ungroup <device-id>
  device approve <device-id>
  device revoke [-reason TEXT] <device-id>
  job collect [-profile NAME] [-not-before RFC3339] [-not-after RFC3339] [-deadline RFC3339] <device-id>
  job cancel [-reason TEXT] <job-id>
  policy drift
  findings export [-format json|csv]
  audit [-since RFC3339] [-actor NAME] [-action NAME] [-outcome NAME] [-limit N]

A wave spec is comma-separated key=value fields; promote_on_health may stand
alone. A wave selects by percent, by device, or by group:
  -wave "percent=10,starts_after=0,window=1h"
  -wave "group=ring-1,starts_after=1h,window=2h,promote_on_health"
  -wave "device=<id>,device=<id>"

Exit status: 0 on success, 1 when the server refused or the request failed,
2 for a usage error.`

func run(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg := config{}
	flags := flag.NewFlagSet("cscanner-cli", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&cfg.server, "server", "https://127.0.0.1:8443", "management server base URL")
	flags.StringVar(&cfg.user, "user", "", "operator account")
	flags.StringVar(&cfg.ca, "ca", "", "PEM bundle that issued the server certificate")
	flags.BoolVar(&cfg.insecure, "insecure-dev-tls", false, "accept any server certificate; development only")
	flags.BoolVar(&cfg.asJSON, "json", false, "print the server's JSON answer")
	flags.DurationVar(&cfg.timeout, "timeout", 30*time.Second, "request timeout")
	showVersion := flags.Bool("version", false, "print the build and exit")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usageText+"\n")
			return 0
		}
		return fail(stderr, usagef("%v", err))
	}
	if *showVersion {
		fmt.Fprintf(stdout, "cscanner-cli %s\n", buildinfo.String())
		return 0
	}
	rest := flags.Args()
	if len(rest) == 0 {
		fmt.Fprint(stderr, usageText+"\n")
		return 2
	}
	// The command name is checked before the password is read, so a typo is
	// reported as a typo rather than as a missing password.
	switch rest[0] {
	case "release", "rollout", "device", "job", "policy", "findings", "audit":
	default:
		return fail(stderr, usagef("unknown command %q", rest[0]))
	}
	if strings.TrimSpace(cfg.user) == "" {
		return fail(stderr, usagef("no account: pass -user NAME"))
	}
	if cfg.insecure && buildinfo.IsRelease() {
		// A release build must not talk to an unverified server (SECURITY.md
		// §3.3), so the flag is refused rather than silently ignored, exactly as
		// the agent refuses it.
		return fail(stderr, usagef("-insecure-dev-tls is not permitted in release build %s", buildinfo.Version))
	}

	password, err := readPassword(getenv, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	client, err := newClient(cfg, password)
	if err != nil {
		return fail(stderr, err)
	}
	if err := command(client, cfg, rest, stdout); err != nil {
		code := fail(stderr, err)
		if isUnauthorized(err) {
			// 401 is about the credentials; a role refusal is 403 and says so.
			fmt.Fprintln(stderr, "cscanner-cli: the account or password was refused")
		}
		return code
	}
	return 0
}

// fail reports one error and returns the exit status it deserves.
func fail(stderr io.Writer, err error) int {
	var usage usageError
	if errors.As(err, &usage) {
		fmt.Fprintf(stderr, "cscanner-cli: %v\n\nrun cscanner-cli -h for the command list\n", err)
		return 2
	}
	fmt.Fprintf(stderr, "cscanner-cli: %v\n", err)
	return 1
}

// readPassword takes the password from the environment, or from stdin when it is
// piped. It refuses to read from a terminal because the standard library cannot
// switch echo off, and a password typed in the clear is worse than a refusal.
func readPassword(getenv func(string) string, stdin io.Reader) (string, error) {
	if pw := getenv(envPassword); pw != "" {
		return pw, nil
	}
	type statter interface {
		Stat() (os.FileInfo, error)
	}
	if f, ok := stdin.(statter); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return "", usagef("no password: set %s, or pipe it in (a password typed at a terminal would be echoed)", envPassword)
		}
	}
	raw, err := io.ReadAll(stdin)
	if err != nil {
		return "", fmt.Errorf("reading the password from standard input: %w", err)
	}
	pw := strings.TrimRight(string(raw), "\r\n")
	if pw == "" {
		return "", usagef("no password: set %s, or pipe it in", envPassword)
	}
	return pw, nil
}
