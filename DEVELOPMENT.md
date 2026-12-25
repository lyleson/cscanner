# Development

Conventions for working on CScanner. Read [`AGENTS.md`](AGENTS.md) first: several
architectural decisions are fixed and must not be changed incidentally.

---

## 1. Toolchain

| Tool | Version | Used for |
| --- | --- | --- |
| Go | 1.25+ (raised from 1.22 by the patched PostgreSQL driver; see §8) | Server, CLI, agents, updater |
| Node.js | 20 LTS+ | Management console build |
| PostgreSQL | 15+ | Server database (local dev via container) |
| Git | current | Version control |
| `golangci-lint` | current | Static analysis (or `go vet` minimum) |

Cross-compilation targets: `windows/amd64`, `windows/arm64`, `linux/amd64`, `linux/arm64`.

Agent and server builds are **CGO-free** so that agents are static binaries.

If `go` is not installed on a development machine, a project-local toolchain may live in
`.toolchain/go` (gitignored); add `.toolchain/go/bin` to `PATH` for build commands.

## 2. Repository layout

See [`README.md`](README.md) §4. Rules:

- `internal/` holds implementation; nothing outside the repository imports it.
- `internal/protocol` is the single source of truth for wire types; it must never import
  server or agent code.
- `cmd/*` contains only wiring: flags, configuration, lifecycle.
- One package, one responsibility. A package that needs both server and agent behaviour is a
  design smell.

## 3. Local development

```bash
# server: state lives in ./cscanner-data/state.json, console at http://127.0.0.1:8443/
# add -catalogue ./examples/catalogue.json to run a real patch assessment
go run ./cmd/cscanner-server --addr 127.0.0.1:8443 --data-dir ./cscanner-data

# agent: one collection and sync, loopback test mode (Windows or Linux)
go run ./cmd/cscanner-agent --server http://127.0.0.1:8443 --insecure-dev-tls \
  --state-dir ./cscanner-agent-state --once

# enrollment is opt-in; both files are required together (one-time tokens, operator accounts).
# -add-operator reads the password from stdin and writes the account file 0600.
echo '{"tokens":[{"token":"local-dev-token-0123456789","label":"dev","expires_at":"2027-01-01T00:00:00Z"}]}' > ./enroll-tokens.json
read -rs OPERATOR_PASSWORD
printf '%s' "$OPERATOR_PASSWORD" | go run ./cmd/cscanner-server -add-operator alice -users-file ./users.json
go run ./cmd/cscanner-server --addr 127.0.0.1:8443 --data-dir ./cscanner-data \
  --enroll-token-file ./enroll-tokens.json --users-file ./users.json
# the console and the device view answer to that account
curl -u "alice:$OPERATOR_PASSWORD" http://127.0.0.1:8443/api/v1/devices
go run ./cmd/cscanner-agent --server http://127.0.0.1:8443 --insecure-dev-tls \
  --state-dir ./cscanner-agent-state --enroll-token local-dev-token-0123456789 --once
```

The server store is currently a single JSON document written atomically
(`internal/store`). It is intentionally not a database: one process, one file, no
dependencies. A shared-database implementation must keep the `store` interface and
the `schema_version` guard, so nothing above `internal/store` may assume single-node
state before that lands.

- `--insecure-dev-tls` exists only in development builds and must be compiled out or refused
  in release builds.
- Development mode never signs releases; it uses a throwaway local TUF repository generated
  by `tools/tuf-dev/` with fresh non-production keys that exist only in the output
  directory, never in the repository or a release (see §10 increment 52):

  ```bash
  go run ./tools/tuf-dev -out ./tuf-dev -package ./dist/cscanner-agent \
    -version 0.4.0-dev -os linux -arch amd64
  # serve ./tuf-dev over HTTPS or loopback HTTP; then start the agent with
  # -update-url <url> -tuf-root ./tuf-dev/root.json
  ```
- Never point a development agent at a production update origin.

## 4. Build and test

Pushes to `master`/`main` also exercise the service recovery harnesses
on disposable hosted Windows and Linux runners. These jobs register temporary services
and run separately from the standard Go tests. Package checks build the unsigned
laboratory release `0.4.0-alpha.5`, exercise MSI installation, enrollment, service
recovery and removal on a clean Windows runner, upgrade and remove DEB and RPM
packages in containers, and probe the isolated server image over HTTPS. Linux
enrollment, queue recovery and backup restore use the extracted DEB agent and a
loopback server; the restored server must accept a sync from the already-enrolled
agent without a new token. CI writes the observed values into acceptance evidence
markdown artifacts and uploads the laboratory packages as workflow artifacts. It
does not tag, publish or create a public release; the three laboratory tags were pushed to
`origin` separately with owner approval, and on 2026-12-21 the owner approved publishing the
three GitHub prereleases `server-v0.2.0-alpha.1`, `win-agent-v0.2.0-alpha.1` and
`linux-agent-v0.2.0-alpha.1` with the unsigned CI artifacts from run 50274387577 (run #79,
commit `a2d777c`). The packages are now built and checked at laboratory release
`0.3.0-alpha.1` (increments 29-35), and on 2026-12-22 the owner approved publishing its three
GitHub prereleases from CI run 50963110716 (commit `f38ce56`). The `0.4.0-alpha.1`
prereleases were published from CI run 51488337580 (commit `e673113`). The packages are now
built and checked at laboratory release `0.4.0-alpha.2` (increment 57), and on 2026-12-24
the owner approved publishing its three GitHub prereleases from CI run 51539263509
(commit `f93fe2b`). The packages are now built and checked at laboratory release
`0.4.0-alpha.3` (increment 58), and on 2026-12-24 the owner approved publishing its three
GitHub prereleases from CI run 51549729769 (commit `d9a062f`). The packages are now built
and checked at laboratory release `0.4.0-alpha.4` (increment 59), and on 2026-12-24 the
owner approved publishing its three GitHub prereleases from CI run 51557341826 (commit
`d5d816b`). The packages are now built and checked at laboratory release `0.4.0-alpha.5`
(increment 60), and on 2026-12-25 the owner approved publishing its three GitHub prereleases
from CI run 51744860054 (commit `c25b7d7`).
No release exists for
`0.1.0-alpha.1`, and no public production release exists.

```bash
go build ./...
go vet ./...
golangci-lint run ./...
go test ./...
go test -race ./internal/...

# cross builds
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/cscanner-agent
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/cscanner-agent
```

Test expectations:

- Unit tests for parsing, validation, policy evaluation, TUF verification, scheduling,
  retention/eviction, and idempotency.
- Integration tests for enrollment, sync (including duplicate and out-of-order batches),
  incompatible-agent rejection, and policy rejection.
- Update tests must include: expired metadata, rollback attempt, downgrade attempt, hash
  mismatch, wrong architecture, tampered signature, failed health check → rollback.
- Tests must not require internet access. Fixtures use committed test keys only.
- Never weaken an assertion or skip a security test to make a build pass.

### Windows service end-to-end test

The SCM path — service dispatch, ordered status reporting and the detached
`-restart-service` helper — can be exercised against a real service on a Windows host.
From an **elevated** PowerShell window:

```powershell
scripts\windows-service-e2e.ps1
```

The harness builds the agent five times (the 1.0.0 service build, a 2.0.0 target, a 3.0.0 build
whose post-restart self-test fails, a 4.0.0 build that proves itself, and a 5.0.0 build that is
killed) plus a small generated build that cannot run at all, registers a throwaway service, starts
and stops it, installs the 2.0.0 build and lets `Installer.Restart` spawn the detached helper that
stops and starts the service, issues a stop shortly after each of ten starts, installs the failing
3.0.0 build and watches the restarted service roll itself back, installs the build that cannot run
and recovers from the dead service, registers the SCM recovery actions, installs 5.0.0, kills it
and watches the SCM restart it into the agent's window-expiry rollback, then points the service at
local sync and update origins and watches 4.0.0 clear its restart record. It prints every SCM state
it observes. Phases 1-7 need no management server or update origin: the service points at an
unreachable server, which is a transport failure and therefore never triggers a rollback; phase 8
serves both from the test process on loopback. The service is
deleted again when the harness finishes. It is skipped unless `CSCANNER_E2E=1`, so an ordinary
`go test ./...` never creates a service. The runner finds `go` itself (`.toolchain\go\bin\go.exe`
when present, otherwise `go` from `PATH`) and passes it on as `CSCANNER_E2E_GO`; use `-GoExe` to
point it at another toolchain.

#### The installer and helper are the test binary

The agent builds are only the images the service starts from. The install and the restart are
performed by the test executable: `TestMain` in `internal/update/e2e_windows_test.go` intercepts
`-restart-service <name> -state-dir <dir>` before the `testing` package parses its flags and calls
`update.RestartService`. That is what makes the real path runnable without an installed agent —
`Installer.Restart` spawns a detached copy of `os.Executable()`, which here is a copy of the test
binary, and that copy performs the SCM stop/wait/start exactly as the agent would. Success is
proved by the update audit log (`service_restarted` from the helper, then `restarted` when the
service's new process runs) and by `update/restart.json`, not by the harness reporting its own work.

#### What to expect when the SCM refuses a stop during startup

Phase 3 races ten starts with a stop. It calls `StartServiceW` in a goroutine and stops the service
through `ControlService` as soon as the SCM reports `START_PENDING`: `StartServiceW` only returns
once the service has connected, which is the end of the start window, and an `sc.exe` process starts
too slowly to land inside it. It prints the state the SCM reported when the stop was issued, what the stop
answered, and every state it observed. If no stop is issued while the SCM reports `START_PENDING`
the harness fails, because it would no longer be testing a stop during startup. The SCM only accepts controls a service advertises, and `winsvc`
advertises stop and shutdown from its `START_PENDING` report; before that report arrives the SCM
answers **1052** (`ERROR_INVALID_SERVICE_CONTROL`), which the harness retries. There are two normal
outcomes:

- the SCM accepts the control, and the sequence runs `START_PENDING`
  → `STOP_PENDING` → `STOPPED`, or `START_PENDING` → `STOPPED` when the start ends before the
  pending state would be reported;
- the SCM **refuses** it with **1052** before the service advertises its controls, **1061** (“The
  service cannot accept control messages at this time”) or **1053** (“did not respond … in a timely
  fashion”) before the agent reports running, or **1062** because the queued start has not reached
  the service. The harness retries every 1 ms and prints the refusal in the outcome, then
  `accepted on a retry`.

Neither is a failure, and both are interesting: a stop accepted during startup can end the start
early, so a `START_PENDING -> STOPPED` jump is normal, while the observed sequence must never show
`RUNNING` after `STOP_PENDING` — the agent reports forward only and drops a status the SCM has
already moved past. A refusal the SCM repeats for every retry fails the harness, and a wrong report
order would make the phase-4 start time out. States that exist for less than one ~20 ms poll can be
missing from the printed sequence; the audit log dumped at the end is the complete record of what
the agent and the helper did.

#### The rollback runs inside the restarted service (phase 5)

A build that fails its own self-test at install time never reaches its restart: the install's health
check restores the retained binary before anything else happens. The post-restart rollback is the
other case — a build that passes at install time and cannot pass once it is the running service —
and it can only be observed from inside that service, where the failed build is a running image
that Windows allows to be renamed but not deleted. Phase 5 installs a healthy 3.0.0 build, then
damages `policy.json` in the state directory before asking for the restart. The agent tolerates the
damaged policy (it warns and runs without one) while `-selftest` refuses it, which is the branch a
build that cannot pass its self-test takes, so the failure is produced without a broken binary or
any production-only switch. The restarted 3.0.0 process refuses itself, restores 2.0.0 through
`RollbackRestart`, records the refused version and hash in the update state and restarts the
service through a second detached helper (this time the agent binary itself, not the test binary).
The phase passes only when all of that is visible: `rolled_back_after_restart` naming 3.0.0 in the
audit log, `service_restarted` from the second helper, 2.0.0 at the live path with the failed bytes
at `cscanner-agent.exe.failed`, no retained `.previous` and no `restart.json`, `failed_version`/
`failed_sha256` in `update/state.json`, and the service `RUNNING` on 2.0.0 after a settle so a
reinstall of the refused build would be caught. The damage is left in place: the restored build
ignores it the same way, and phase 6 removes it before installing a build that must pass its own
self-test.

#### A build that cannot run at all (phase 6)

Phases 2-5 all end with a process that runs. This one is the failure where the service never comes
back: the installed build answers the install-time `-selftest` and then exits immediately when the
service starts it. The real agent cannot be put in that state from outside - either it passes its
self-test and runs, or it refuses the self-test at install time and is restored before any restart
- so the phase generates a small build of its own in a temporary module and compiles it with the
harness's toolchain: it returns from `-selftest` and exits 1 at every other startup. The install is
accepted, exactly as a verified build broken in production would be, and the restart is what goes
wrong: the helper stops the service, the SCM starts the new image, the process exits before it can
connect, and `StartServiceW` answers 1053, which the helper records as `restart_helper_failed` with
the SCM's message.

Nothing rolls that install back, because the only code that could is the build that will not start,
so the phase asserts what has to hold instead: the service stays `STOPPED`, no `restarted` record
was written, nothing claims `restart_verified`, `restart.json` still names 3.5.0, and the retained
2.0.0 is still at `cscanner-agent.exe.previous`. It then performs the documented operator recovery
- restoring the retained binary by hand and starting the service - and requires the stale record to
be dropped as `restart_superseded`, because the restored build hashes differently from the record
and must not take itself for the install, along with 2.0.0 running again. On Linux the same failure
has no helper to record it: `systemctl restart` runs in the process the stop then kills, so the
unit's failed state is what systemd reports. Linux phase 5 is the same scenario: the unit is
rewritten with `StartLimitIntervalSec=10`/`StartLimitBurst=3`, `Restart=on-failure` retries the
dead build three times, systemd gives up with the unit `failed` and a non-zero `Result` (both are
printed), and the operator recovery is the retained binary renamed back plus `systemctl reset-failed`
before the start - a unit that used up its start limit refuses to start otherwise.

#### The service manager retries a crashed build (phase 7)

Phase 6's dead build needs an operator because nothing can make bytes that do not run, run. The
other failure is a build that starts and then dies: the process is gone, so the only actor left is
the supervisor. Phase 7 does not restate the recovery policy: it parses
`packaging/windows/cscanner-agent.wxs`, refuses a policy that is not three `restart` actions or
whose last action would fire inside the agent's five-minute restart window, registers exactly
those actions on the throwaway service through `ChangeServiceConfig2`, and reads them back with
`QueryServiceConfig2`, so the SCM is proved to hold the packaged delay and reset period rather
than whatever the harness passed. It then installs a healthy 5.0.0 build, lets the helper start
it and waits for its `restarted` audit record. The service still
points at the unreachable origin, so nothing clears the record and only the five-minute window can
end it; crash-looping through that window is what production would do, so the recorded start is
moved back an hour (`e2eAgeRestart`), so the phase waits out the package's real retry delay —
two minutes by default — instead of five. The
recovery actions are registered here rather than at `sc create` so phase 6 observes the dead
build's failure exactly once. The phase then kills the service process with `taskkill /F /FI
"SERVICES eq <name>"` and asks for nothing: the SCM sees the service fail, the recovery action
starts the same image again, and that process finds the window used up and rolls the install back.
The phase passes only when the service is `RUNNING` on the restored 2.0.0 after the kill,
`rolled_back_after_restart` names 5.0.0, no retained `.previous` is left, and exactly one
`restarted` record was written for 5.0.0 - a retried process that earned a fresh window would
defeat the whole mechanism. There is no `sc start` in the phase, so the recovery action is the only
thing that could have brought the service back.

#### The restarted build proves itself with a real sync (phase 8)

Phase 8 is the other outcome of a restart: the build completes a sync and its record is cleared
instead of being rolled back. The harness serves both origins from the test process on loopback.
The management endpoint is the real `internal/server` in its documented local mode (no
enrollment, agents trusted by network position, which is why it is reachable only on loopback),
behind `httptest`'s TLS certificate; that certificate is written to a PEM bundle and passed to
the agent as `-server-ca`, so the transport is verified rather than skipped. The update origin is
a dev-signed TUF repository built by `newRepo`, the same keys and metadata code the unit tests
use, publishing the exact bytes of the installed 4.0.0 build: the agent verifies root, timestamp,
snapshot and targets over loopback, sees the target is already live and records it rather than
installing another build behind the test's back.

Phase 5 left the stored policy damaged; phase 7 removes it before its own install, so 4.0.0 can
pass `-selftest` at install time. Phase 8 installs 4.0.0, reconfigures the service's `binPath`
with `sc config` and restarts through the detached helper. The phase passes only when the audit log has
`restart_verified` naming 4.0.0, `restart.json` is gone, the service is `RUNNING` on 4.0.0, and
`update/state.json` records 4.0.0 with the hash of the live binary and non-zero root, timestamp,
snapshot and targets versions - the update client writes those only after verifying the signed
metadata, so they are the evidence that the repository was actually fetched and trusted.

### Linux systemd end-to-end test

The systemd path — the unit's own lifecycle and the agent restarting it after an install and a
rollback — can be exercised against a real unit on a Linux host. From a shell with root:

```bash
sudo scripts/linux-service-e2e.sh
```

The harness needs root because it writes a runtime unit to `/run/systemd/system`, starts, stops and
removes it, and reloads systemd; it also needs systemd as init, so it does not run in a container
that boots without systemd. It builds the agent five times (the 1.0.0 unit build, a 2.0.0 target,
a 2.5.0 build that is killed, a 3.0.0 build whose post-restart self-test fails, and a 4.0.0 build
that proves itself) plus the generated build that cannot run at all, installs a `Type=simple` unit
whose `ExecStart` is the live binary and whose retry policy is the packaged one, read from
`packaging/linux/cscanner-agent.service` rather than restated, and runs six phases: start/stop/start the unit; install 2.0.0 and
let `Installer.Restart` run `systemctl restart`; kill 2.5.0 and watch `Restart=on-failure` retry it
into the agent's window-expiry rollback; install the failing 3.0.0 and watch the restarted service
roll itself back; rewrite the unit with a start limit, install the build that cannot run, watch the
unit fail and recover it the way an operator would; then point the unit at local sync and update
origins and watch 4.0.0 clear its restart record. It prints every unit state it observes. Phases
1-5 point the unit at an unreachable server, which is a transport failure and therefore never
triggers a rollback; phase 6 serves both origins from the test process on loopback. The unit is
stopped, reset and removed, and systemd reloaded, when the harness finishes; that cleanup is
registered before the unit is written, so a load that fails still removes it. It is skipped unless
`CSCANNER_E2E=1`, so an ordinary `go test ./...` never installs a unit. As with the Windows
runner, `GO_EXE` (or `.toolchain/go/bin/go`) selects the toolchain and `CSCANNER_E2E_GO` passes it
to the builds.

#### There is no detached helper on Linux

`restart_linux.go` runs `systemctl restart <unit>` in the agent's own process. Stopping the unit
ends that process, but systemd has already queued the restart job in the manager before the stop
kills the service's control group, which includes the `systemctl` child, so the job still starts
the new build. Phase 4 is what proves that ordering: the failing build restores the retained 2.0.0
and asks for the restart while it is the running image, and the phase passes only when the unit is
running the restored binary's inode afterwards. A restart request that died with the agent's
control group and took the start with it would leave the failed process running, and the phase
would fail. Because the restart is synchronous there is no `service_restarted` audit event (that
event is the Windows helper's), so the Linux harness proves the replacement through the unit's
`MainPID` and `/proc/<pid>/exe` being the installed file, plus the restarted build's own
`restarted` audit record.

Phases 2-6 assert the same installed state as the Windows harness: the staged version at the live
path and the retained `.previous`; the `restart.json` record naming the installed hash; then the
rollback's `.failed` bytes, `rolled_back_after_restart` naming 3.0.0, no retained `.previous` and
no `restart.json`, and `failed_version`/`failed_sha256` in `update/state.json`; and finally
`restart_verified` naming 4.0.0 with non-zero TUF role versions and the live hash recorded as
installed. Phase 3 is the Linux retry phase and asserts the same chain as the Windows phase 7: the
unit reaches the `activating/auto-restart` state only a supervisor's own retry produces, the
crashed 2.5.0 is rolled back, and only its first process wrote a `restarted` record. The temporary
directory and the unit are removed with the test.

An unprivileged checkout can still check the harness without running it: `GOOS=linux go vet
./internal/update` and `GOOS=linux go test -c ./internal/update` compile it, which is all a
non-Linux host can do. The harness is a no-op for `go test ./...` on every platform unless
`CSCANNER_E2E=1` is set, and running it needs root and systemd.

### Packaging (increment 13)

`packaging/` builds the release artifacts. Each one stamps the version into
`internal/buildinfo` and installs the service definition with the supervisor policy in
[`DEPLOYMENT.md`](DEPLOYMENT.md) §4.

| Product | Command | Needs |
| --- | --- | --- |
| Windows agent (MSI) | `packaging/windows/build-msi.ps1 -Version 1.2.0` | WiX 5: `dotnet tool install --global wix --version 5.*` (the script adds the pinned `WixToolset.Util.wixext/5.0.2` extension itself, because the unversioned one resolves to a newer major that WiX 5 rejects) |
| Linux agent (`.deb`) | `VERSION=1.1.0 packaging/linux/build-deb.sh` | `dpkg-deb` |
| Linux agent (`.rpm`) | `VERSION=1.1.0 ARCH=x86_64 packaging/linux/build-rpm.sh` | `rpmbuild`, `systemd-rpm-macros` |
| Server image | `docker build -f packaging/server/Dockerfile --build-arg VERSION=1.0.0 -t cscanner-server:1.0.0 .` | Docker or Podman |

Neither the Go toolchain nor WiX can add a Windows version resource, and the MSI takes the `File`
table's `Version` column from it, so `internal/versioninfo` writes the resource as the COFF object
Go's linker links (a `.syso` in the package directory) and `scripts/gen-versioninfo` generates it
for the version being built. `build-msi.ps1` runs that step with the same `-Version` it passes to
`-ldflags`, so `cscanner-agent.exe` reports `1.2.0` and the package lists it as `1.2.0.0`. The
`.syso` is a build artifact: it is ignored by source control, regenerated on every build, and
linked only by `windows/amd64` builds. Any other Windows binary is stamped the same way, with its
own name:

```
go run ./scripts/gen-versioninfo -version 1.2.0 -name cscanner-server \
    -description "CScanner Server" -o cmd/cscanner-server/versioninfo_windows_amd64.syso
```

`scripts/check-packaging.sh` is the check that runs anywhere: shell syntax, that each
package installs and enables the service without starting it, and XML well-formedness of
the WiX source. The policy values are deliberately not linted there as well:
`TestShippedWindowsRecoveryPolicy` and `TestShippedLinuxUnitPolicy` read them out of the
same two files in an ordinary `go test`, so the grep would only be a second copy of the
same assertion. The script is a lint, not a package build; building and installing each
package on its own platform is part of the release checklist, and §10 records that none
of it has happened yet.

Two rules the packages encode, which a change must preserve:

- **Install the service, do not start it.** An endpoint has no device identity until it is
  enrolled and no server URL until `SERVERURL=` (MSI) or `/etc/cscanner/agent.conf` (deb/rpm)
  says so, so starting the service at install time only produces connection errors. Both
  packages enable it and leave the start to the operator.
- **The retry policy has to reach the agent's five-minute restart window.** A crashed build is
  rolled back by the retry that finds the window its first process recorded already used up,
  so the retries must continue past five minutes: the unit runs `Restart=on-failure` with
  `RestartSec=5` and `StartLimitIntervalSec=0`, and the MSI registers `restart/120000` three
  times. A tighter policy — three quick retries, or the SCM's usual
  `restart/5000/restart/5000/none/0` — gives up long before the rollback can run.

The policy values are not restated in the harnesses: `TestShippedWindowsRecoveryPolicy` and
`TestShippedLinuxUnitPolicy` parse the installer and the unit in an ordinary `go test`, and the
end-to-end phases register and wait out exactly what they parse. Both live in
`internal/update/shipped_policy_test.go`, which carries no build tag: the two artifacts are plain
files, so one `go test ./...` checks the Windows installer source on Linux and the Linux unit on
Windows, instead of each policy being checked only on the host that would run its harness. Changing
the recovery delay or the unit's `Restart=` therefore fails a test, on any OS, before it can drift
away from the rollback it exists for.

There is no MSIX package, deliberately. `desktop6:Service` declares only name, startup type,
account and arguments, so an MSIX service cannot carry the SCM recovery actions, and an MSIX
install path is immutable, so the agent's in-place install and retained `.previous` rollback
cannot work there. Shipping one would ship an agent that cannot self-update (AGENTS.md §2.5);
by owner decision of 2026-12-15 there is no MSIX for the laboratory release either, and that
blocker is closed (§10 item 5).

Product identity and version compatibility: the product name is **CScanner**; the MSI
`Manufacturer` and the `.deb` `Maintainer` are **Kline**. The owner confirmed the public
maintainer email as pinlocknet@gmail.com on 2026-12-21, so the `.deb` carries
`Maintainer: Kline <pinlocknet@gmail.com>`. The already-published `0.2.0-alpha.1` packages
were built before the email was confirmed and keep `Maintainer: Kline` without it.
The MIT licence and existing contributor attribution are unchanged.

The packages carry the MIT licence chosen by the owner, including the notice itself, which
that licence requires to travel with every copy: the RPM `License:` field and
`/usr/share/licenses/cscanner-agent/LICENSE`, the `.deb` copyright file, the MSI's installed
`LICENSE`, and the container image's `org.opencontainers.image.licenses` label plus
`/licenses/LICENSE`.

Laboratory version `0.2.0-alpha.1` compatibility: Windows Installer accepts only numeric
`ProductVersion`, so `build-msi.ps1` maps `MAJOR.MINOR.PATCH-prerelease.N` to
`MAJOR.MINOR.PATCH.N` for the MSI package version while the binary string, VERSIONINFO
string fields and artifact name keep `0.2.0-alpha.1` (file version `0.2.0.0`). RPM forbids a
hyphen in `Version`, so `build-rpm.sh` maps SemVer pre-release `-` to `~`
(`0.2.0~alpha.1`), which RPM sorts before `0.2.0`. Debian keeps `0.2.0-alpha.1`. The server
image tag is `cscanner-server:0.2.0-alpha.1`. The earlier `0.1.0-alpha.1` release keeps its
original mappings. Laboratory version `0.3.0-alpha.1` uses the same mapping: MSI
ProductVersion `0.3.0.1`, RPM `0.3.0~alpha.1`, Debian `0.3.0-alpha.1`, server image tag
`cscanner-server:0.3.0-alpha.1`. Laboratory version `0.4.0-alpha.1` uses the same mapping:
MSI ProductVersion `0.4.0.1`, RPM `0.4.0~alpha.1`, Debian `0.4.0-alpha.1`, server image tag
`cscanner-server:0.4.0-alpha.1`. Laboratory version `0.4.0-alpha.2` uses the same mapping:
MSI ProductVersion `0.4.0.2`, RPM `0.4.0~alpha.2`, Debian `0.4.0-alpha.2`, server image tag
`cscanner-server:0.4.0-alpha.2`. Laboratory version `0.4.0-alpha.3` uses the same mapping:
MSI ProductVersion `0.4.0.3`, RPM `0.4.0~alpha.3`, Debian `0.4.0-alpha.3`, server image tag
`cscanner-server:0.4.0-alpha.3`. Laboratory version `0.4.0-alpha.4` uses the same mapping:
MSI ProductVersion `0.4.0.4`, RPM `0.4.0~alpha.4`, Debian `0.4.0-alpha.4`, server image tag
`cscanner-server:0.4.0-alpha.4`. Laboratory version `0.4.0-alpha.5` uses the same mapping:
MSI ProductVersion `0.4.0.5`, RPM `0.4.0~alpha.5`, Debian `0.4.0-alpha.5`, server image tag
`cscanner-server:0.4.0-alpha.5`. The already-published `0.4.0-alpha.1`, `0.3.0-alpha.1`
and `0.2.0-alpha.1` packages keep their recorded `0.2.0.1`, `0.2.0~alpha.1` and
`0.2.0-alpha.1` values.

### Backup and restore (increment 14)

The data directory is one unit — `state.json`, `ca/`, `policy/` and `tls/` — because the CA is
what enrolled agents authenticate with and the policy key is what they verify documents with.
The server therefore backs up the directory itself instead of leaving a file list to a shell
script:

```bash
go run ./cmd/cscanner-server -data-dir ./cscanner-data -backup ./cscanner-backup.tar.gz
mv ./cscanner-data ./cscanner-data.failed
go run ./cmd/cscanner-server -data-dir ./cscanner-data -restore ./cscanner-backup.tar.gz
```

Both are maintenance commands: they act on the directory and exit without serving. The archive
is a gzip-compressed tar of regular files and directories only. `-backup` refuses a link or a
device node in the data directory, since omitting what a link points at is only discovered
during a restore. `-restore` unpacks into a staging directory and refuses an entry that would
escape the target, a link, a `schema_version` this build does not support, and a data
directory that is not absent or empty. [`DEPLOYMENT.md`](DEPLOYMENT.md) §6 is the operator's
version.

The document's `schema_version` guard is the upgrade boundary. `TestUpgradeFromTheShippedFormat`
opens `internal/store/testdata/state-v1.json`, a frozen document in the format this project
shipped before this increment — the "one version boundary" — and asserts its devices, findings
and published policy survive and that the build still writes the same format.
`TestStoredLogHistoryIsBounded` pins retention: the per-device log history is trimmed to
`maxLogs`, oldest first, and stays trimmed across a reopen. A manual check on the development
host crossed two real builds: the binary built from the previous commit wrote a synced device
into a data directory, and the current binary opened that directory and served the device with
its sync count intact; the older binary's `-backup` archive was then restored by the current
binary into an empty directory and served the same device. No enrolled agent, TLS material or
clean host was involved, so §10 item 3 keeps the operational path open.

## 5. Code conventions

- `gofmt` clean; errors wrapped with context (`fmt.Errorf("...: %w", err)`); no panics in
  services; no `log.Fatal` outside `main`.
- Structured logging (`log/slog`) with stable field names: `device_id`, `agent_uuid`,
  `module`, `job_id`, `request_id`, `item_id`.
- Contexts are passed through; every network and database call takes a `context.Context`.
- All input validated at the boundary; internal code may assume validated types.
- Timestamps are UTC (`time.Time`), never local strings.
- Secrets never in logs, errors, tests or fixtures (except dedicated test-only keys, clearly
  marked non-production).
- Public functions have doc comments; exported wire types document their version.

## 6. Branching and commits

- `main` is always buildable and releasable.
- Work happens on short-lived branches: `feat/…`, `fix/…`, `docs/…`, `chore/…`.
- Commit messages: imperative subject ≤72 chars, body explaining *why*, referencing the issue.
- A commit that changes a version relationship, protocol, schema or trust boundary must also
  update the relevant document (`COMPATIBILITY.md`, `AGENT_SPEC.md`, `ARCHITECTURE.md`,
  `THREAT_MODEL.md`).

## 7. Definition of done

- Builds for all four target platforms; tests pass with `-race` where applicable.
- Static analysis clean.
- Security review completed for changes touching auth, TLS, signing, update install,
  privilege, IPC, or deserialisation.
- Documentation updated, including compatibility rows for releases.
- Audit events added for any new security-relevant action.
- No new dependency without justification and licence review.

## 8. Releases

Independent tags per product:

| Product | Tag | Artifacts |
| --- | --- | --- |
| Server | `server-vX.Y.Z` | Static binary, container image, checksums, signature |
| Windows agent | `win-agent-vX.Y.Z` | MSI/signed binary, checksums, detached signature |
| Linux agent | `linux-agent-vX.Y.Z` | `.deb`/`.rpm`/tarball, checksums, detached signature |

Release procedure: version bump → changelog → reproducible build → tests → package → sign
with the offline release key → publish TUF metadata → record release in the server as
*unapproved* → operator approves into channels. `VERSION=1.0.0 scripts/build-release.sh` is the
reproducible-build step: it writes the per-product binaries and `SHA256SUMS` under
`dist/release/`, and stops there — packaging, signing and publication are separate steps.
`VERSION=1.0.0 scripts/package-release.sh` is the packaging step: it runs that build, makes the MSI, the `.deb`, the `.rpm` and the image on whichever host has each tool, and writes one `dist/release/SHA256SUMS` over binaries and packages built successfully in this invocation. Verify from the repository root with `sha256sum --strict -c dist/release/SHA256SUMS`. The local image ID is recorded separately in `dist/image-id.txt`. Rebuild the manifest after signing or combining artifacts across hosts. A tool that is missing is named with the host it needs, and the script exits non-zero even though it keeps what it did build, because a release with a missing package is not a release.
`scripts/sign-windows.ps1` is the Windows signing step: it signs the MSI and
`cscanner-agent.exe` with the owner's certificate (a `.pfx` or a store thumbprint), timestamps
them, verifies each with `signtool verify /pa` and prints both SHA-256 hashes. By owner
decision of 2026-12-15, trusted signing is deferred until the production `1.0.0` release;
unsigned laboratory packages are approved for controlled testing. The script is kept and the
laboratory build does not fail because the certificate is absent.
`.github/workflows/ci.yml` runs the tests, the release build, the laboratory package jobs
and the acceptance evidence jobs on every push and pull request; it uploads laboratory
packages and evidence as workflow artifacts, and does not tag, publish or create a public
release. The workflow builds with one pinned patched Go release
(`GO_VERSION`, 1.27.5 at the time of writing), not with `go.mod`'s 1.25 language minimum: build
the release with a patched toolchain. The Linux job also scans it with `govulncheck` v1.11.0,
so a called advisory in the toolchain or a dependency fails the build.
`packaging/server/Dockerfile` builds the server image on the same release
(`golang:1.27.5-bookworm`), so the container carries the patched standard library too, and
`scripts/check-packaging.sh` fails if the base image is not that one. The RPM job copies the
Git checkout into the Fedora container and mounts the same pinned Go toolchain, then checks
that the agent inside the RPM is identical to the release Linux agent binary. The RPM spec
disables Fedora's strip BRP scripts because the Go linker already strips the agent and those
scripts would rewrite its ELF bytes. The manifest
job writes `SHA256SUMS` over the binaries, packages, `RELEASE.txt`, the server image digest
(`dist/acceptance/server-image-digest.txt`) and every acceptance evidence file; verify from
the lab-artifacts root with `sha256sum --strict -c SHA256SUMS`. Because that pin leaves
`go.mod`'s minimum unbuilt, a fourth job reads `go-version-file: go.mod` and builds, vets and
tests with the minimum toolchain (1.25 at the time of writing), so the pin cannot hide a
minimum-toolchain break. See [`ARCHITECTURE.md`](ARCHITECTURE.md) §8.3
and [`UPGRADE.md`](UPGRADE.md) §3.

### Laboratory release 0.1.0-alpha.1 (owner decision, 2026-12-15)

- Product: CScanner. Publisher, manufacturer and public-facing maintainer: **Kline**.
  Maintainer email: pinlocknet@gmail.com (owner-confirmed 2026-12-21). The MIT licence and
  existing contributor attribution are preserved.
- Laboratory release version: `0.1.0-alpha.1`. Production release target: `1.0.0`.
- Tags, subject to the version mappings above: `server-v0.1.0-alpha.1`,
  `win-agent-v0.1.0-alpha.1` and `linux-agent-v0.1.0-alpha.1`. With the owner's approval they
  are pushed to `origin` and point at the final commit. No GitHub release exists.
- Packages, checksums and release manifests are built at `0.1.0-alpha.1`; CI keeps them as
  workflow artifacts. Nothing is published publicly without the owner's explicit approval.
- Trusted code signing is deferred to the production release. Unsigned laboratory packages
  are approved for controlled testing. `scripts/sign-windows.ps1` stays in the repository.
- Installation, service recovery and backup/restore acceptance use isolated, disposable
  environments. CI generates the evidence automatically wherever possible, and
  `scripts/acceptance-windows-msi.ps1` does the Windows MSI install, enrollment, service
  recovery and uninstall run on a clean runner.

### Laboratory release 0.2.0-alpha.1 (prepared 2026-12-17; published as GitHub prerelease 2026-12-21)

- Version `0.2.0-alpha.1` includes vulnerability intelligence (increment 28) and server state
  schema 5; agents keep protocol v1. Tags `server-v0.2.0-alpha.1`,
  `win-agent-v0.2.0-alpha.1` and `linux-agent-v0.2.0-alpha.1` point at commit `a2d777c`.
- Build with `VERSION=0.2.0-alpha.1 scripts/package-release.sh` on hosts with the package
  tools, or let CI produce the unsigned binaries, packages, checksums and manifest artifacts.
  On 2026-12-17 this host built the 12 static binaries and `dist/release/SHA256SUMS`; the MSI,
  `.deb`, `.rpm` and server image could not be built here because WiX, `dpkg-deb`, `rpmbuild`
  and a container engine are absent. CI run 50274387577 (run #79) built and verified all of
  them, including RPM payload parity with the release Linux agent binary.
- With the owner's explicit approval (2026-12-21), the three tags were published as GitHub
  prereleases with the unsigned CI artifacts from run #79: the workflow artifact zips, the
  MSI, `.deb`, `.rpm`, the release binaries zip, `RELEASE.txt`, `SHA256SUMS` (25 entries) and
  the acceptance evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`;
  the RPM bytes and the artifact zip keep the original name. Nothing is signed; trusted
  signing is still deferred to production. The `0.1.0-alpha.1` tags, packages and lack of a
  release stay unchanged. New public releases still need the owner's explicit approval.

### Laboratory release 0.3.0-alpha.1 (prepared 2026-12-22; published as GitHub prereleases 2026-12-22)

- Version `0.3.0-alpha.1` includes increments 29 to 35: the shared PostgreSQL store, server
  deployment configuration and commands, TUF target constraints, agent diagnostics and the
  redacted support bundle, admin-only local diagnostics IPC, authenticated support bundle
  upload, and certificate renewal with persisted revocation handling. Agent protocol stays
  v1; server state schema stays 5. Tags are `server-v0.3.0-alpha.1`,
  `win-agent-v0.3.0-alpha.1` and `linux-agent-v0.3.0-alpha.1`, subject to the mappings in §4.
- CI built and verified the unsigned binaries, MSI, `.deb`, `.rpm`, server image, checksums
  and acceptance evidence at `0.3.0-alpha.1` in run 50963110716 (all 12 jobs passed). With the
  owner's explicit approval (2026-12-22), the three tags were published as GitHub prereleases
  with the unsigned CI artifacts: the workflow artifact zips, the MSI, `.deb`, `.rpm`,
  `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance evidence. GitHub normalizes the
  `~` in the attached RPM asset name to `.`; the RPM bytes and the artifact zip keep the
  original name. Nothing is signed; trusted signing is still deferred to production. The
  `0.2.0-alpha.1` and `0.1.0-alpha.1` tags and releases stay unchanged. New public releases
  still need the owner's explicit approval.

### Laboratory release 0.4.0-alpha.1 (prepared 2026-12-24; published as GitHub prereleases 2026-12-24)

- Version `0.4.0-alpha.1` includes increments 36 to 56: job expiry and cancellation, catalogue
  import tooling, group-scoped enrollment tokens, the protected append-only agent log,
  reverse-proxy-aware operator lockout, the PostgreSQL audit trail and vulnerability
  intelligence, the certificate revocation list, enrollment approval, group- and
  device-scoped accounts, the heartbeat and update channel endpoints, TUF root rotation
  thresholds, agent clock-skew detection, queue removal counters, the development TUF
  repository tool, group-targeted policy assignment, the console policy view and the
  read-only configuration auditing module. Agent protocol stays v1; server state schema is 6
  (migrating 1-5 documents on open). Policy schema 1 gains the optional `modules.config`
  switch. Tags are `server-v0.4.0-alpha.1`, `win-agent-v0.4.0-alpha.1` and
  `linux-agent-v0.4.0-alpha.1`, subject to the mappings in §4.
- CI built and verified the unsigned binaries, MSI, `.deb`, `.rpm`, server image, checksums
  and acceptance evidence at `0.4.0-alpha.1` in run 51488337580 (all 12 jobs passed). With the
  owner's explicit approval (2026-12-24), the three tags were published as GitHub prereleases
  with the unsigned CI artifacts: the workflow artifact zips, the MSI, `.deb`, `.rpm`,
  `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the
  RPM bytes and the artifact zip keep the original name. Nothing is signed; trusted signing
  is still deferred to production. The `0.3.0-alpha.1`, `0.2.0-alpha.1` and `0.1.0-alpha.1`
  tags and releases stay unchanged. New public releases still need the owner's explicit
  approval.

### Laboratory release 0.4.0-alpha.5 (prepared 2026-12-25; published as GitHub prereleases 2026-12-25)

- Version `0.4.0-alpha.5` includes increment 60: console write actions for jobs, approvals and
  triage. The console at `/` carries plain HTML write forms (no script) for the actions an
  operator may take: assign and cancel a `collect` job, approve or reject a release,
  acknowledge, accept as an exception or reopen a vulnerability finding, and approve a
  pending enrollment. Each form carries a per-account token and hands the submission to the
  same admin API handler; a viewer sees no form. Agent protocol stays v1; server state
  schema stays 6 and policy schema stays 1; the change is additive. Tags are
  `server-v0.4.0-alpha.5`, `win-agent-v0.4.0-alpha.5` and `linux-agent-v0.4.0-alpha.5`,
  subject to the mappings in §4.
- CI built and verified the unsigned binaries, MSI, `.deb`, `.rpm`, server image, checksums
  and acceptance evidence at `0.4.0-alpha.5` in run 51744860054 (all 12 jobs passed). With the
  owner's explicit approval (2026-12-25), the three tags were published as GitHub prereleases
  with the unsigned CI artifacts: the workflow artifact zips, the MSI, `.deb`, `.rpm`,
  `RELEASE.txt`, `SHA256SUMS` (27 entries) and the acceptance evidence. GitHub normalizes the
  `~` in the attached RPM asset name to `.`; the RPM bytes and the artifact zip keep the
  original name. Nothing is signed; trusted signing is still deferred to production. The
  `0.4.0-alpha.4`, `0.4.0-alpha.3`, `0.4.0-alpha.2`, `0.4.0-alpha.1`, `0.3.0-alpha.1`,
  `0.2.0-alpha.1` and `0.1.0-alpha.1` tags and releases stay unchanged. New public releases
  still need the owner's explicit approval.

### Increment 61 — Agent-side maintenance windows (unreleased after 0.4.0-alpha.5)

- Policy schema 1 gains an optional `maintenance_window` with `not_before` and `not_after`
  (RFC 3339 UTC, `not_before <= not_after`). The field is additive within schema 1: an older
  agent that does not know it refuses the whole document (fail closed, previous revision
  stays active). The agent applies the window on policy activation and clears it when a later
  revision omits it.
- The agent enforces the window itself: a job is skipped while the policy window is closed,
  and an update is not checked for or installed before the update directive's `not_before` or
  outside the policy window; a blocked update is reported once as `blocked(window)` instead of
  staging or installing. Automatic collection continues outside the window, so offline-first
  collection and queueing are unchanged. A window that has closed stays closed until a new
  policy revision replaces or removes it.
- Agent protocol stays v1; server state schema stays 6 and policy schema stays 1; the change
  is additive. No server, protocol or storage changes.

### Laboratory release 0.4.0-alpha.4 (prepared 2026-12-24; published as GitHub prereleases 2026-12-24)

- Version `0.4.0-alpha.4` includes increment 59: per-action scope for operator accounts. An
  admin account in `users.json` may carry an optional `actions` list limiting it to the
  named administrative actions; any other action is refused with the existing `403
  forbidden` code and recorded. Agent protocol stays v1; server state schema stays 6 and
  policy schema stays 1; the change is additive. Tags are `server-v0.4.0-alpha.4`,
  `win-agent-v0.4.0-alpha.4` and `linux-agent-v0.4.0-alpha.4`, subject to the mappings in
  §4.
- CI built and verified the unsigned binaries, MSI, `.deb`, `.rpm`, server image, checksums
  and acceptance evidence at `0.4.0-alpha.4` in run 51557341826 (all 12 jobs passed). With the
  owner's explicit approval (2026-12-24), the three tags were published as GitHub prereleases
  with the unsigned CI artifacts: the workflow artifact zips, the MSI, `.deb`, `.rpm`,
  `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance evidence. GitHub normalizes the
  `~` in the attached RPM asset name to `.`; the RPM bytes and the artifact zip keep the
  original name. Nothing is signed; trusted signing is still deferred to production. The
  `0.4.0-alpha.3`, `0.4.0-alpha.2`, `0.4.0-alpha.1`, `0.3.0-alpha.1`, `0.2.0-alpha.1` and
  `0.1.0-alpha.1` tags and releases stay unchanged. New public releases still need the
  owner's explicit approval.

### Laboratory release 0.4.0-alpha.3 (prepared 2026-12-24; published as GitHub prereleases 2026-12-24)

- Version `0.4.0-alpha.3` includes increment 58: the read-only findings export over the API
  and the CLI. Agent protocol stays v1; server state schema stays 6 and policy schema stays
  1; every change is additive and read-only. Tags are `server-v0.4.0-alpha.3`,
  `win-agent-v0.4.0-alpha.3` and `linux-agent-v0.4.0-alpha.3`, subject to the mappings in
  §4.
- CI built and verified the unsigned binaries, MSI, `.deb`, `.rpm`, server image, checksums
  and acceptance evidence at `0.4.0-alpha.3` in run 51549729769 (all 12 jobs passed). With the
  owner's explicit approval (2026-12-24), the three tags were published as GitHub prereleases
  with the unsigned CI artifacts: the workflow artifact zips, the MSI, `.deb`, `.rpm`,
  `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance evidence. GitHub normalizes the
  `~` in the attached RPM asset name to `.`; the RPM bytes and the artifact zip keep the
  original name. Nothing is signed; trusted signing is still deferred to production. The
  `0.4.0-alpha.2`, `0.4.0-alpha.1`, `0.3.0-alpha.1`, `0.2.0-alpha.1` and `0.1.0-alpha.1`
  tags and releases stay unchanged. New public releases still need the owner's explicit
  approval.

### Laboratory release 0.4.0-alpha.2 (prepared 2026-12-24; published as GitHub prereleases 2026-12-24)

- Version `0.4.0-alpha.2` includes increment 57: the read-only policy drift view in the
  device view, the console and the CLI. Agent protocol stays v1; server state schema stays 6
  and policy schema stays 1; every change is additive and read-only. Tags are
  `server-v0.4.0-alpha.2`, `win-agent-v0.4.0-alpha.2` and `linux-agent-v0.4.0-alpha.2`,
  subject to the mappings in §4.
- CI built and verified the unsigned binaries, MSI, `.deb`, `.rpm`, server image, checksums
  and acceptance evidence at `0.4.0-alpha.2` in run 51539263509 (all 12 jobs passed). With the
  owner's explicit approval (2026-12-24), the three tags were published as GitHub prereleases
  with the unsigned CI artifacts: the workflow artifact zips, the MSI, `.deb`, `.rpm`,
  `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the
  RPM bytes and the artifact zip keep the original name. Nothing is signed; trusted signing
  is still deferred to production. The `0.4.0-alpha.1`, `0.3.0-alpha.1`, `0.2.0-alpha.1`
  and `0.1.0-alpha.1` tags and releases stay unchanged. New public releases still need the
  owner's explicit approval.

Versioning: SemVer per product. Pre-1.0, minor bumps may change behaviour; protocol and schema
versions still follow the deprecation policy in `COMPATIBILITY.md`.

## 9. Documentation duties

The documents in `README.md` §3 are the project's permanent source of truth. Behaviour that
contradicts them is a bug. When a decision must change, get owner approval, then update the
document in the same change as the code.

## 10. Roadmap and current status

Continue through related increments of the active milestone in one session. Keep each
checkpoint buildable and recoverable, run relevant tests, and commit code, tests and
documentation together. Record blockers and unverified scenarios, then continue independent
work. Preserve security review, compatibility, licensing and release approval requirements.
Keep `ARCHITECTURE.md` §4.4 and `README.md` §5 accurate about what runs.

| # | Increment | Status |
| --- | --- | --- |
| 1 | Patch-assessment design: supersedence, baselines, `PatchState` fields | done |
| 2 | Protocol v1 patch/inventory fields and validation | done |
| 3 | Server store: durable, atomically written, idempotent ingestion | done |
| 4 | Read-only console and `GET /api/v1/devices` | done |
| 5 | Windows inventory, WUA patch state, persisted agent identity | done |
| 6 | Patch catalogue: `patch_entry`, `os_release_baseline`, supersedence resolution, finding emission, `assessment_incomplete`/`catalogue_gap` notices | done |
| 7 | Agent enrollment: token exchange, persisted certificate, server-side device identity, revocation | done |
| 8 | Transport security: TLS, then mutual TLS and request signing | done |
| 9 | Durable local agent queue with pressure policy, retry and ordering guarantees | done |
| 10 | Linux inventory and patch state (`apt`/`dnf` security scope) | done |
| 11 | Policy fetch, verification and assignment; job dispatch and results | done |
| 12 | TUF update client, staged install, health check and rollback | done |
| 13 | Packaging: MSI for the agent, `.deb`/`.rpm` and a container image for the server | done (MSI builds; `.deb`/`.rpm` and image are recipes only, see §4) |
| 14 | Backup/restore and upgrade test across one version boundary; retention | done |
| 15 | Operator authentication for the console and device view | done (superseded by 16) |
| 16 | Per-user operator accounts, admin/viewer roles and an append-only audit trail | done (read surface added by 25) |
| 17 | Sign-in failure counting and lockout per operator account and peer address | done |
| 18 | Server-side release approval: persisted, audited channel pointers the agent refuses to install around | done |
| 19 | Staged release rollouts: waves, scheduling, per-device gating, progress and failure review | done |
| 20 | Rollout targeting by device and group, and promotion gated on the previous wave's health | done |
| 21 | Per-wave maintenance windows: a wave's window has an end, after which it stops offering the release | done |
| 22 | Console view for release approval and rollouts: decisions, waves, windows, progress and failures rendered read-only | done |
| 23 | Operator CLI over the admin API: release approval, rollout planning and state, device groups, revocation and job assignment | done |
| 24 | Readiness (`/readyz`: store writability, free space, catalogue) and one webhook for a failed rollout wave or a silent device | done |
| 25 | Read-only audit view over the API and the console, with the retention rule stated in the answer and the documents | done |
| 26 | Operator CLI `audit` command: the API's filters and retention facts in a terminal table | done |
| 27 | CI hardening: `-race` tests, a `govulncheck` scan and a Windows build-and-test job on the patched toolchain the release build uses, plus a job that builds and tests with `go.mod`'s minimum toolchain | done |
| 28 | Vulnerability intelligence: NVD, CISA KEV, EPSS and vendor feeds; local store; incremental/scheduled refresh; CVE correlation; CVSS/KEV/EPSS enrichment; finding lifecycle; feed health; console integration | done (tests and live public endpoints verified, see below) |
| 29 | Shared PostgreSQL store: `store.Postgres` behind the existing `store.Backend`, schema migrations with a version ledger and newer-schema refusal, `-database-url` and `-migrate`; JSON store stays the single-node default | done (PostgreSQL contract tests run in the CI `PostgreSQL store` job; local host has no PostgreSQL) |
| 30 | Server deployment configuration and commands: flat TOML config file with strict key checking and file → environment → flag precedence, `serve`/`migrate`/`bootstrap-admin` subcommands, first-administrator bootstrap with a one-time password | done |
| 31 | TUF target constraints: agent enforces `product`, `channel`, `min_protocol`, `max_protocol` and `min_updater_version` from the target `custom` object before any download; `min_server` and `min_os` stay reserved | done |
| 32 | Agent diagnostics and redacted support bundle: `-diag`, `-diag-connectivity` and `-support-bundle` over local state (health, module status, queue, last sync, TUF state, installed versions); manifest-first ZIP with redaction and no automatic upload | done |
| 33 | Agent local diagnostics IPC: root-only unix socket and Administrators-only named pipe, kernel peer UID / Windows client token authentication, newline-delimited JSON `ping`/`diagnostics`/`support_bundle` operations, `-diag-ipc` client mode | done |
| 34 | Support bundle upload: authenticated `POST /api/v1/diag/bundle` (agent mTLS + signed envelope), archive/manifest validation, 0600 storage in `<data-dir>/diag-bundles/`, explicit `upload_bundle` IPC operation and `-support-bundle-upload` command; elevated Windows admin-only pipe/token verification | done (real Windows admin check run on an elevated account; CI Windows runner exercises it when elevated) |
| 35 | Agent certificate renewal and revocation handling: authenticated `POST /api/v1/identity/renew` over the current enrolled identity (mTLS + signed envelope), same device id and epoch, new key recorded so the old key stops verifying, refusal of revoked or stale certificates; agent renews within 30 days of expiry, persists the `revoked` marker across restarts, and reports it in diagnostics | done |
| 36 | Job expiry and cancellation: pending jobs past their window become `expired` on a periodic sweep and late results are refused; admin-only audited `POST /api/v1/admin/jobs/{id}/cancel` closes pending work as `cancelled`; CLI `job cancel` | done |
| 37 | Catalogue import tooling: validate a catalogue file, refuse a supersedence cycle or duplicate baseline, write the canonical normalized form with the transitively reduced graph and `superseded_by` inverse, and print input/output SHA-256 | done |
| 38 | Group-scoped enrollment tokens: an optional `group` on a token puts the enrolled device in that group from the first sync; invalid group names refuse the token file; JSON and PostgreSQL stores apply the group in the enrollment write | done |
| 39 | Protected append-only agent log: `<state-dir>/agent-log.jsonl` at 0600 with redacted JSON-line records for start/stop, health transitions, enrollment, renewal, revocation, policy accept/reject, sync attempts and results, updates, queue pressure/evictions and refused local IPC callers; bounded rotation to one previous file at 1 MiB | done |
| 40 | Reverse-proxy-aware operator lockout: `-trusted-proxies` / `trusted_proxies` lists proxy IPs or CIDRs; only for a listed peer is `X-Forwarded-For` walked from the right to the first untrusted hop for the per-source lockout bucket and the audit remote address, with malformed chains falling back to the peer | done |
| 41 | PostgreSQL audit trail: with `-database-url` the trail is the `audit_records` table (store migration 2, append-only trigger refusing `UPDATE`/`DELETE`), read with the same filters/limits and backed up by `pg_dump`; the JSON store keeps `<data-dir>/audit/audit.jsonl` | done (PostgreSQL contract test runs in the CI `PostgreSQL store` job; local host has no PostgreSQL) |
| 42 | PostgreSQL vulnerability intelligence: with `-database-url` the document is the `vuln_intel` singleton row (store migration 3); reads reload the committed row and feed/config mutations reload, merge and write back under an advisory lock; the JSON store keeps `<data-dir>/vuln-intel.json` | done (PostgreSQL contract test runs in the CI `PostgreSQL store` job; local host has no PostgreSQL) |
| 43 | Certificate revocation list: `GET /api/v1/pki/crl` serves a DER X.509 CRL signed by the Agent CA with revoked certificate serials and times (valid seven days, public, no device ids); `enroll.Authority.CRL` refuses an invalid serial; `501 not_implemented` without enrollment; OCSP remains unimplemented | done |
| 44 | Enrollment approval and review queue: an enrollment token with `require_approval` records a pending device whose sync and renewal are refused with `403 device_pending_approval` until an admin approves it through audited `POST /api/v1/admin/device-approve`; revoking the identity rejects it; device view shows approval state; CLI `device approve` | done (PostgreSQL contract test runs in the CI `PostgreSQL store` job; local host has no PostgreSQL) |
| 45 | Group-scoped operator accounts: an optional `groups` list on an operator account limits its device view and console (and their totals) to devices in those groups, limits every device action to those groups, allows moving devices only within its groups, and refuses fleet-wide actions and views with audited `403 forbidden`; accounts with no groups stay unrestricted; the device read model exposes `group` | done |
| 46 | Update channel endpoint: `GET /api/v1/update/channel` returns the approved release pointer for the calling device's recorded channel to an enrolled agent over mutual TLS (refusing revoked or pending identities) and omits it when nothing is approved, not yet effective, or withheld by a rollout; local mode reads `?channel=` | done |
| 47 | Heartbeat endpoint: `POST /api/v1/heartbeat` records liveness and the reported queue for a device that already exists, without applying a batch or counting a sync; with enrollment it requires mutual TLS and a signed envelope over its own path and refuses unknown, revoked or pending identities; the agent sends one at the midpoint of a sync interval of two minutes or longer | done |
| 48 | Per-device account scope: an optional `devices` list on an operator account limits its device view, console and device actions to those device ids, and combines with `groups` as an intersection; fleet-wide actions and views stay refused for any scoped account; invalid or duplicate device ids are refused at load | done |
| 49 | TUF root key rotation: a newer root must satisfy both the trusted root role's threshold and the new root role's own threshold (dual-signed rotation per `UPGRADE.md` §5); a root signed by only one side is refused with `verify` and leaves the trusted root unchanged; later rotations chain on the new root role | done |
| 50 | Agent clock-skew detection: each sync and heartbeat `server_time` is compared with the local clock; an offset at the five-minute envelope window is reported once per episode as a warning log entry queued for the server, a `clock_skew` event in the protected local log, and a diagnostics issue from `last-sync.json`; a local clock that moves backwards is reported the same way while the queue counter keeps production order | done |
| 55 | Console policy view: the read-only console lists the published policy assignments, fleet-wide and per device group, with revision, schema version and publish time (hidden from scoped accounts with the other fleet-wide sections); `store.Backend.PolicyAssignments` returns them in a stable order for both stores | done |
| 54 | Spec alignment for configuration auditing: `AGENT_SPEC.md` §1, §7 and `ARCHITECTURE.md` §5 now state that the `config` module is not implemented in this build, that policy accepts only `inventory` and `patch`, and that vulnerability assessment runs on the server; the stale `internal/agent` package comment was corrected the same way | done |
| 53 | Group-targeted policy assignment: `-policy-group <group>=<file>` (repeatable; `policy_group` in the configuration file) publishes a signed policy revision for one device group, served to devices in that group instead of the fleet-wide `-policy`; a device in no group or in a group without a policy keeps the fleet-wide revision; revisions are unique and increasing across all streams, `GET /api/v1/policy/{revision}` serves any current revision by number, and the state document schema becomes 6 with PostgreSQL migration 4 | done |
| 52 | Development TUF repository tool: `tools/tuf-dev` generates a throwaway local repository (`root`, `timestamp`, `snapshot`, `targets` and `targets/agent/<os>-<arch>`) with fresh non-production keys for a named package, version, platform, protocol, product and optional channel; verified by the real update client in tests | done |
| 51 | Queue removal counters: cumulative counts of logs evicted under soft pressure, inventory snapshots shed over the hard limit and non-protected items removed by retention are kept in `queue.json` across restarts and reported by `-diag`; the agent has no inbound network port, so its health surface is the admin-only local IPC endpoint (documented in `AGENT_SPEC.md` §7.2, §10) | done |
| 56 | Configuration auditing (`config` module): read-only checks on Linux (SSH root login, password auth, empty passwords, sshd_config/shadow/passwd permissions) and Windows (firewall profiles, SMBv1, Guest account, Defender real-time protection, UAC) report `source = config` findings with stable `CFG:<CHECK>` identifiers, open on failure and resolved on pass; policy `modules.config` can disable it, `-diag` lists the `config` module, and checks that cannot be evaluated are omitted | done |
| 57 | Policy drift view: the device view (`GET /api/v1/devices`) compares the policy revision each device last reported holding with the revision the server offers it (`policy_state` is `current`, `behind`, `ahead` or `none` when no policy is published, with `policy_offered_revision`), computed on read; the console shows the state in a Policy column with a `Policy drift` filter, and `cscanner-cli policy drift` prints the drifted devices; both are read-only and write no audit record | done |
| 58 | Findings export: read-only `GET /api/v1/admin/findings/export` returns the merged findings of the devices in the account's scope as JSON (`format=json`, the default) or CSV (`format=csv`), flattened with the device id, group, platform and OS; either role may read it, scoped accounts see only their devices, reading writes no audit record, and CSV cells that look like spreadsheet formulas are prefixed with an apostrophe; `cscanner-cli findings export [-format json|csv]` prints the same export | done |
| 59 | Per-action operator account scope: an optional `actions` list on an admin account in `users.json` limits it to the named administrative actions (the audit action names: `device.revoke`, `device.approve`, `device.group`, `job.assign`, `job.cancel`, `finding.triage`, `release.approve`, `release.reject`, `rollout.start`, `rollout.halt`, `rollout.resume`, `rollout.cancel`, `vuln_intel.refresh`); any other action is refused with the existing `403 forbidden` code and recorded under the attempted action; unknown or duplicate names are refused at load; the list is a restriction and never grants an action to a viewer; an admin with no list keeps every action | done |
| 60 | Console write actions: plain HTML forms on `/` (no script) for assigning and cancelling a `collect` job, recording a release approval or rejection, triaging a vulnerability finding and approving a pending enrollment; each form posts back to the server and is handed to the same admin API handler, so validation, role, device scope, actions-list check and audit records are identical; a per-account form token (HMAC of the user name keyed with the stored PBKDF2 hash) is checked before the action runs and a missing or wrong token is refused `403 forbidden` and recorded as `access.refused`; forms appear only for accounts allowed to take the action (a viewer sees none); CSP allows `form-action 'self'` | done |
| 61 | Agent-side maintenance windows: policy schema 1 gains an optional `maintenance_window` (`not_before`, `not_after`, RFC 3339 UTC, `not_before <= not_after`); the agent applies it on policy activation and clears it when a later revision omits it; a job is skipped while the policy window is closed; an update is not checked for or installed before the update directive's `not_before` or outside the policy window, and is reported once as `blocked(window)`; automatic collection continues outside the window | done |

Increment 29 added a shared PostgreSQL store without changing the `store.Backend`
contract. `store.Postgres` keeps devices, enrollment tokens, policy, jobs, releases and
rollouts in separate tables; agent-reported payloads stay JSONB in the device row and the
indexed columns (channel, group, agent version, last seen) are copied out on each write.
Each decision commits in one transaction with row locks, and enrollment tokens, policy
publication and per-channel rollout creation use advisory locks so concurrent servers
cannot double-spend or double-plan. The database carries a `schema_migrations` ledger:
`OpenPostgres` applies pending migrations under an advisory lock, commits each migration
with its ledger row, and refuses a database newer than the build, the same rule the JSON
document's `schema_version` follows. `cscanner-server -database-url` (or
`CSCANNER_DATABASE_URL`) selects PostgreSQL and `-migrate` applies migrations and exits;
`-backup` and `-restore` are refused with a database because the fleet state is then in
PostgreSQL and is backed up with `pg_dump`. The Agent CA, policy signing key and TLS
material still live in `-data-dir`; increments 41 and 42 later moved the audit trail and
vulnerability intelligence into PostgreSQL when `-database-url` is set. Both backends
call shared helpers for sync merging (`applyBatch`), device summaries
(`summarizeDevice`), totals (`computeTotals`), vulnerability lifecycle and rollout gating
(`computeProgress`, `validateTargetsAgainst`, `allowsInstallWithProgress`), so their rules
cannot drift apart. `/readyz` probes the database through `Writable` and names the store
instead of calling it in-memory. The CI `PostgreSQL store` job runs the contract tests
against a `postgres:16-alpine` service container; they skip when
`CSCANNER_TEST_DATABASE_URL` is unset. `go build ./...`, `go vet ./...` and
`go test ./...` pass on the development host with those PostgreSQL tests skipped.
The module now requires `go 1.25.0` (raised from `go 1.22`): the first run of the security
scan reported GO-2026-5004 in pgx v5.7.4 and GO-2026-6629 and GO-2026-5970 in
`golang.org/x/text` v0.21.0, and the fixed releases (pgx v5.9.2+ and x/text v0.39+) require
Go 1.25. The store uses pgx v5.13.0 and x/text v0.41.0; the minimum-toolchain job reads
`go.mod` and tests with 1.25.

Increment 30 made the server deployable as `DEPLOYMENT.md` §2 describes. `-config
<server.toml>` reads the flat TOML subset of the guide: one `key = value` per line,
comments, double- or single-quoted strings, integers, booleans and duration strings.
Every key must be a supported setting, every value must parse, and a duplicate key or a
section header is an error, because a setting that is silently ignored is how a server
ends up on the wrong address or database. Precedence is file, then `CSCANNER_*`
environment, then explicit flags; `CSCANNER_DATABASE_URL` wins over the file. The keys
`external_url`, `ca_cert`, `agent_ca_key`, `policy_signing_key` and `update_origin`
remain target-only and are refused. The documented subcommands exist: `serve` (the
default), `migrate` (apply PostgreSQL migrations and exit, refused without a database)
and `bootstrap-admin` (write the first administrator to `users_file`, print a one-time
password once and refuse a file that already holds accounts). `-add-operator` still adds
accounts to an existing file. Covered by `TestParseServerConfigReadsEverySupportedShape`,
`TestParseServerConfigRefusesBadInput`,
`TestApplyServerConfigKeepsExplicitFlagsAndEnvironment` and
`TestBootstrapAdminCreatesFirstAdministratorOnce`.

Increment 31 made the reserved TUF target constraints real. The target `custom` object now
accepts optional `product`, `channel`, `min_protocol`, `max_protocol` and
`min_updater_version`. `product` must be `CScanner` (case-insensitive); `channel` must match
the agent's channel (the updater now receives the agent's channel, defaulting to `stable`);
the protocol must sit inside any declared range in addition to the existing exact `protocol`
match; and `min_updater_version` refuses a target that needs a newer running updater than
the installed build. Every refusal is `CodeVerify` and happens before the target is
downloaded. Empty fields keep the old behaviour, so existing repositories still work.
`min_server` and `min_os` remain reserved: the agent's update check has no server version
or OS version input, and `COMPATIBILITY.md` §3 says so. `TestTargetConstraintsRefuseIneligibleTargets`
and `TestTargetProtocolCeilingIsEnforced` cover the refusals and an eligible target.

Increment 32 added the agent diagnostics and support-bundle surface of `AGENT_SPEC.md` §10.
`cscanner-agent -diag -state-dir <dir>` prints the local diagnostic snapshot: health with
issues, module status for the seven built-in modules, queue depth/bytes/pressure/oldest age
(read without changing the queue), the last sync attempt, enrollment state and certificate
expiry, TUF metadata versions and staged/installed records, and installed versions. Every
sync attempt now writes `<state-dir>/last-sync.json` (0600) with its result, error, code and
accepted/rejected counts. `-diag-connectivity` adds an operator-requested `/healthz` test over
the agent's TLS trust and client certificate. `-support-bundle <file>` writes a ZIP with
`manifest.json` first, listing every member and its SHA-256; the members are
`diagnostics.json`, a config summary without tokens or keys, and the update audit log when
present. PEM blocks, bearer tokens and credential fields are redacted before anything enters
diagnostics or a bundle, and no private key, certificate, credential or enrollment token is
copied. A bundle is never uploaded automatically. Local IPC arrived in increment 33 and the
upload endpoint in increment 34. Covered by
`TestDiagnoseReportsLocalStateWithoutSecrets`, `TestDiagnoseFlagsUnreadableAndMissingState`,
`TestDiagnoseConnectivity`, `TestSupportBundleManifestAndRedaction` and
`TestSyncOnceRecordsLastSyncDetail`.

Increment 33 added the admin-only local IPC endpoint for the diagnostics surface.
The running agent serves `/run/cscanner/agent.sock` on Linux (`0700` directory, `0600`
root-owned socket) and `\\.\pipe\cscanner-agent` on Windows (DACL only LocalSystem and
Built-in Administrators, remote pipe clients rejected). `-diag-socket` changes the path;
`-diag-socket none` disables it, and a bind failure is logged without stopping sync. Linux
authenticates every caller from the kernel-reported peer UID (`SO_PEERCRED`) and accepts
only UID 0. Windows checks the client process token and accepts only LocalSystem or an
Administrator with the Administrators group enabled (not deny-only). A refused caller is
logged and answered with `unauthorized` and no diagnostics. Each connection carries one
newline-delimited JSON request/response with a 1 MiB request ceiling, 32 MiB response
ceiling and 15-second deadline; operations are `ping`, `diagnostics` (optional connectivity
test) and `support_bundle` (manifest plus base64 redacted ZIP). `-diag-ipc` makes `-diag` or
`-support-bundle` query the running endpoint through `QueryIPC`. The only new dependency is
`golang.org/x/sys` v0.29.0 (already present in the module cache), used for Linux peer
credentials and the Windows named-pipe and token APIs. Tests: `TestIPCDiagnosticsRoundTrip`,
`TestIPCSupportBundleIsRedactedAndManifestFirst`, `TestIPCRefusesUnknownOperationAndBadJSON`,
`TestReadIPCLineEnforcesLimit`, `TestAgentRunServesLocalDiagnosticsIPC`,
`TestIPCSocketIsRootOnly` and `TestIPCRefusesNonRootCaller` (Linux), plus the Windows pipe
integration tests. The real Windows production pipe DACL (read back with `GetSecurityInfo`)
and client-token path was verified with `TestWindowsIPCProductionPipeRequiresElevatedCaller`
run on an elevated Administrator account; the same test skips in a non-elevated shell.

Increment 34 added the operator-requested support bundle upload. `POST /api/v1/diag/bundle`
takes `{"protocol":1,"agent":{...},"bundle_base64":"..."}` and authenticates the agent
exactly like sync when enrollment is enabled (mutual TLS plus the signed envelope over the
exact body). It validates the ZIP without extracting it: `manifest.json` must be the first
member, the manifest must list exactly the other members with matching sizes and SHA-256,
every entry must be marked redacted, and names must be single safe path components. Limits
are 24 MiB JSON body, 16 MiB decoded archive and 32 MiB total uncompressed. A valid bundle
is written atomically at 0600 under `<data-dir>/diag-bundles/` (or kept in memory for a
server with no data directory) and the response returns id, SHA-256, bytes and entry count.
On the agent, upload is the separate IPC operation `upload_bundle`, requested only by an
authenticated local administrator through `cscanner-agent -support-bundle-upload`; it builds
the redacted bundle, signs the request with the enrolled key and calls the endpoint. The sync
loop never uploads. Tests: `TestDiagBundleUploadStoresAuthenticatedBundle`,
`TestDiagBundleUploadRequiresAgentAuthentication`, `TestDiagBundleUploadStoresOnDiskAt0600`,
`TestDiagBundleUploadRejectsInvalidBundles`, `TestUploadSupportBundleUsesSignedEnvelope`,
`TestIPCOperationsUploadOnlyWhenExplicitlyRequested` and
`TestIPCRefusedCallerCannotUploadBundle`.

Increment 35 added certificate renewal and revocation handling over the enrolled mutual TLS
identity. `POST /api/v1/identity/renew` takes `{"protocol":1,"agent":{...},"csr":"..."}`
and authenticates exactly like sync: mutual TLS with the issued certificate and the signed
envelope over the exact body. No enrollment token is used. The server requires the presented
certificate's fingerprint to match the current identity on record, issues a certificate for
the same device id, and keeps the enrollment epoch while replacing fingerprint, serial,
expiry and request-signing public key in one store write (JSON document and PostgreSQL). The
previous key therefore stops verifying request envelopes immediately, even while its
certificate is still unexpired. A revoked identity is refused with `403 device_revoked`, and
the revocation is never cleared. The agent renews during sync when the stored certificate is
within 30 days of expiry: it generates a fresh Ed25519 key and CSR, signs with the current
credential, saves the new `<state-dir>/credential.json` atomically at `0600` (keeping the
device id and pinned policy key) and drops idle connections. When the server reports
`device_revoked`, the agent writes `<state-dir>/revoked` at `0600`, stays revoked across
restarts, makes no further requests, and reports `identity.revoked` with an issue in `-diag`.
Revocation is enforced by the server from the stored identity on every request. The Agent CA
also publishes a signed X.509 CRL at `GET /api/v1/pki/crl` (increment 43); OCSP is not
provided. Tests: `TestIdentityRenewIssuesNewCertificateForSameDevice`,
`TestIdentityRenewRequiresClientCertificate`, `TestIdentityRenewRefusedForRevokedDevice`,
`TestIdentityRenewRejectsStaleCertificateAfterRenewal`,
`TestIdentityRenewRejectsMismatchedDeviceAndBadCSR`,
`TestIdentityRenewNotImplementedWithoutEnrollment`,
`TestRenewIdentityBeforeExpiryReplacesCredential`,
`TestRenewIdentitySkippedWhenCertificateNotNearExpiry`,
`TestRenewIdentityRefusedWhenRevokedPersistsState`,
`TestRenewIdentityRejectsChangedDeviceID`, `TestRenewIdentityKeepsEpochAndRefusesRevoked`
and `TestPostgresRenewIdentityAndRevocation` (PostgreSQL contract test, CI `PostgreSQL store`
job).

Increment 36 added automatic job expiry and operator cancellation. A pending job whose window
closes (`not_after`, or `deadline` when `not_after` is omitted) without a result is moved to
`expired` by a one-minute sweep started with the listener, and once at startup; a result that
arrives after the window is refused with `job_already_completed` and the job is recorded as
expired in the same sync write. `POST /api/v1/admin/jobs/{id}/cancel` (admin role, audited as
`job.cancel`, optional `reason`) closes a pending job as `cancelled` and refuses a job that
already has a result, has expired or was cancelled with `409 job_already_completed`; an
unknown id answers `404 unknown_job`. Neither terminal state is dispatched again, and the sync
response and agent protocol are unchanged. `cscanner-cli job cancel [-reason TEXT] <job-id>`
sends the same request. Covered by `TestJobExpiresWhenItsWindowCloses`,
`TestJobCancellationClosesOnlyPendingWork`, `TestJobCanBeCancelledAndExpiresAfterItsWindow`,
`TestJobCancelSendsReason` and `TestPostgresJobCancellationAndExpiry` (PostgreSQL contract
test, CI `PostgreSQL store` job).

Increment 37 added catalogue import tooling. The catalogue loader now refuses a
supersedence cycle (including one expressed through `superseded_by`) and a duplicate
baseline row, so a malformed hand-maintained file fails at startup instead of judging
devices from a loop or a shadowed baseline. `Catalogue.Canonical` returns a normalized copy
with the graph transitively reduced, the `superseded_by` inverse filled in for every
catalogued edge, duplicate edges dropped, and entries and baselines sorted, and
`CanonicalJSON` renders it deterministically. `cscanner-server catalogue -catalogue <file>`
validates and prints the version, counts and input SHA-256; with `-catalogue-out <file>` it
writes the canonical file atomically and prints the output SHA-256 as well. Covered by
`TestLoadRejectsCyclesAndDuplicateBaselines`,
`TestCanonicalReducesGraphAndFillsTheInverse`, `TestCanonicalJSONIsDeterministic`,
`TestRunCatalogueImportWritesNormalizedFile` and
`TestRunCatalogueImportRefusesCycleAndWritesNothing`. The example catalogue in
`examples/catalogue.json` was normalized with the new command before the change was
committed.

Increment 38 added group scoping to enrollment tokens. A token entry may carry an optional
`group`; the token loader refuses a name that is not a valid group identifier (the same
letters, digits, `-`, `_` and `.` rule a device group uses, at most 64 characters), and the
server passes the token's group into the enrollment write. Both stores put the new device in
that group in the same write that spends the token, so a rollout wave can target the group
from the device's first sync and the agent cannot choose its own group. A token without a
`group` enrolls the device into no group, and the operator can still change a device's group
later through `POST /api/v1/admin/device-group`. Covered by
`TestEnrollDeviceUsesTokenGroup`, `TestGroupScopedEnrollmentTokenSetsDeviceGroup`,
`TestPostgresEnrollDeviceUsesTokenGroup` (PostgreSQL contract test) and the token-loading
cases in `TestTokenSetFindsAndExpires` and `TestLoadTokensRejectsBadFiles`.

Increment 39 added the protected append-only agent log (`AGENT_SPEC.md` §11). When a state
directory is configured, the agent appends one JSON object per line to
`<state-dir>/agent-log.jsonl` (0600, directory 0700), rotates to `agent-log.jsonl.1` when
the next record would pass 1 MiB, and ignores write failures so the log can never break sync
or update work. String values pass through `redactText`, so PEM blocks, bearer tokens and
credential fields never enter the file. Hooks record agent start/stop with version, platform,
architecture and channel; enrollment success/failure; identity renewal; revocation (including
a persisted marker at startup); policy applied/rejected with revision; every sync attempt
and result with accepted/rejected counts, queue depth and rejected item codes; sync health
transitions; update outcomes; queue pressure transitions, evictions and retention removals;
and refused local IPC callers plus an unavailable IPC endpoint. Covered by
`TestLocalLogIsPrivateRotatesAndRedacts` (mode, redaction, rotation bound) and
`TestAgentLocalLogRecordsLifecycle` (a real agent run writes start, sync and stop events).

Increment 40 made the operator per-source lockout and the audit remote address aware of a
reverse proxy without letting a client choose its own bucket. `-trusted-proxies` (config key
`trusted_proxies`, comma-separated IPs or CIDR ranges) lists the proxies; only when the
direct peer is in that list is `X-Forwarded-For` read, from the right, taking the first
address that is not itself a trusted proxy. An unlisted peer never has its header read, and
a malformed or empty chain falls back to the peer address. Covered by
`TestOperatorSourceTrustedProxyRules`, `TestServerRejectsInvalidTrustedProxy` and
`TestTrustedProxyGivesEachForwardedClientItsOwnBucket` (a locked forwarded client behind the
proxy does not lock out another client behind the same proxy, and the audit record names the
forwarded client).

Increment 41 moved the audit trail into PostgreSQL when the server runs with
`-database-url`. `audit.Postgres` implements the same `audit.Trail` contract as the file
`audit.Log`: `Append` commits one `INSERT` before returning, `Read` returns newest-first
records with the same `since`/`actor`/`action`/`outcome` filters and limits, and `Span` names
the oldest record. Store migration 2 creates `audit_records` with a trigger that refuses
`UPDATE` and `DELETE` (`audit_records_append_only`), and `audit.OpenPostgres` applies the
same idempotent schema under the store's migration lock so the package also works alone;
server construction accepts any `audit.Trail`. With PostgreSQL the trail covers every
server sharing the fleet and is backed up with `pg_dump`; without it the local
`audit/audit.jsonl` trail is unchanged and `-backup` still archives it. Covered by
`TestPostgresAuditTrailAppendsReadsAndIsAppendOnly` (PostgreSQL contract test; skipped when
`CSCANNER_TEST_DATABASE_URL` is unset) and the existing file-trail tests.

Increment 42 moved vulnerability intelligence into PostgreSQL when the server runs with
`-database-url`. `vulnintel.OpenPostgres` keeps the same `Store` logic and JSON document
format but stores it in the `vuln_intel` singleton row (store migration 3; the package also
applies the idempotent schema under the store's migration lock so it works alone).
`Configure` and `ApplyFeed` reload the latest committed row, apply the change and write it
back in one transaction under an advisory lock, so two servers refreshing feeds cannot lose
each other's records; `Snapshot` and `Health` reload the row so every server sees committed
intelligence. Without `-database-url` the store keeps `<data-dir>/vuln-intel.json`
unchanged. Covered by `TestPostgresVulnIntelPersistsFeedsAndAdvisories` (PostgreSQL
contract test; skipped when `CSCANNER_TEST_DATABASE_URL` is unset) and the existing file and
in-memory intelligence tests.

Increment 43 added a certificate revocation list. `enroll.Authority.CRL` signs a DER X.509
CRL with the CA key: entries carry the revoked certificate serials and revocation times,
the list is valid for seven days, and an invalid serial is an error rather than silently
omitted. `GET /api/v1/pki/crl` serves it from the revoked identities in the store with
`Content-Type: application/pkix-crl`, sorted by serial, with no credential because a CRL is
public by design and holds no device ids, tokens or certificates; without enrollment the
endpoint answers `501 not_implemented`. Server-side refusal of revoked identities on every
request stays the primary enforcement, and OCSP is not provided. Covered by
`TestAuthoritySignsCertificateRevocationList`, `TestCRLListsOnlyRevokedCertificates` (signed
by the CA, lists the revoked serial and time, leaves an active certificate out, needs no
account) and `TestCRLRequiresEnrollment`.

PostgreSQL read hardening after increment 43: when `vulnintel.Store` cannot reload the
`vuln_intel` row, `Snapshot` keeps the cached copy but sets `ReadError`, and `Health` (and
`Snapshot.HealthOf`, which assessments use) reports `available: false`, status `stale` when
cached data exists (otherwise `unavailable`) and the read error as a reason, so a database
outage never looks like current intelligence or a clean assessment. `audit.OpenPostgres`
now creates `audit_records_append_only` only when `pg_trigger` shows it missing, so a
server start no longer drops and recreates the trigger. Covered by
`TestSnapshotReadErrorMarksHealthStale`, the reopen/read-failure checks in
`TestPostgresVulnIntelPersistsFeedsAndAdvisories` and the trigger-oid check in
`TestPostgresAuditTrailAppendsReadsAndIsAppendOnly` (PostgreSQL tests skip without
`CSCANNER_TEST_DATABASE_URL`).

Increment 44 added the enrollment approval/review queue (`THREAT_MODEL.md` TB6). An
enrollment token may set `require_approval: true`; the device still enrolls and receives its
identity, but the stored identity carries `pending_approval` and both `authenticate` (sync)
and renewal refuse it with `403 device_pending_approval` until an admin approves it. Approval
is `POST /api/v1/admin/device-approve` with `{"device_id": "…"}`, requires the `admin` role
(a `viewer` gets `403 forbidden`), is recorded in the audit trail as `device.approve` before
the change, and clears `pending_approval` with `approved_at` in one store write (JSON document
and PostgreSQL); approving an already approved device keeps its original time. Rejecting a
pending device is its existing revocation (`POST /api/v1/admin/revoke`), which also puts the
certificate on the CRL, and a revoked identity cannot be approved. The pending refusal is not
a revocation: the agent keeps its identity and retries with normal backoff, so no agent wire
change is needed. The fleet view exposes `identity.pending_approval` and `approved_at`. Also
fixes after increment 43: a failed PostgreSQL intelligence reload now sets `Snapshot.ReadError`
and `Health` reports stale/unavailable, and `audit.OpenPostgres` creates the append-only
trigger only when missing instead of dropping it on every start. Covered by
`TestEnrollmentApprovalQueue`, `TestApproveDeviceClearsPendingApproval`,
`TestPostgresEnrollmentApproval` (PostgreSQL contract test; skipped without
`CSCANNER_TEST_DATABASE_URL`), `TestSnapshotReadErrorMarksHealthStale`, the reopen/read-failure
checks in `TestPostgresVulnIntelPersistsFeedsAndAdvisories` and the trigger-oid check in
`TestPostgresAuditTrailAppendsReadsAndIsAppendOnly`.

Increment 45 added group-scoped operator accounts, closing the documented gap "authorization
finer than the two roles" (`SECURITY.md` §3.4, `ARCHITECTURE.md` §4). An account in
`users.json` may carry an optional `groups` list of device group names; names follow the same
rule a device group uses and a duplicate is refused at load. An account with no groups is
unrestricted, exactly as before. A scoped account's device view and console show only
devices whose recorded group is in its list, with header totals over those devices; the
console hides the Releases, Rollouts and Audit trail sections for it. Every device-scoped
action (`device.revoke`, `device.approve`, `device.group`, `job.assign`, `job.cancel`,
`finding.triage`) checks the target device's group first, and setting a group requires both
the device and the new group to be in scope, so a scoped account cannot move a device out of
its groups or ungroup it. Fleet-wide actions (release approval/rejection, rollout planning,
halt/resume/cancel, intelligence refresh) and fleet-wide views (`GET /api/v1/admin/audit`,
`/releases`, `/rollouts`, `/rollouts/{id}`, `/vuln-intel`) are refused with `403 forbidden`;
refusals are recorded in the audit trail, as `access.refused` for a read and under the
attempted action for a change. The device read model now includes `group`. Covered by
`TestAccountGroupsScopeTheAccount`, `TestGroupScopedAccountsSeeOnlyTheirDevices`,
`TestGroupScopedAdminIsLimitedToItsGroups` and `TestGroupScopedAdminRevokesOnlyItsDevices`.

Increment 46 implemented the agent-facing `GET /api/v1/update/channel` that
`AGENT_SPEC.md` §6 listed as not implemented, as a read of the same pointer the sync
response carries. The certificate and identity checks of `authenticate` were split into
`authenticateDevice` (client certificate, device id, enrolled, not revoked, not pending
approval), which the read endpoint shares; a mutating route additionally requires the
signed envelope it already required. With enrollment the channel is the device's recorded
one and a `?channel=` query is ignored; without enrollment the documented local mode reads
`?channel=` (default `stable`). The `update` directive has the sync shape and is omitted
when the channel has no approved release, its `not_before` has not arrived, or a rollout
withholds the release from the device; no device state is changed. Covered by
`TestUpdateChannelServesTheApprovedPointer` and
`TestUpdateChannelRequiresTheEnrolledIdentity` (no certificate, enrolled device, revoked
device, query channel ignored).

Increment 47 implemented the agent-facing `POST /api/v1/heartbeat` that `AGENT_SPEC.md`
§6 listed and the protocol types comment named as the last missing endpoint. The request
carries the sync `agent` and `queue` blocks with no items, and the answer is only `protocol`,
`server_time` and the sync limits. It is a mutating agent request, so with enrollment it uses
the same mutual TLS and signed envelope as sync over its own path; an unknown, revoked or
pending identity is refused with the sync codes. A heartbeat for a device that has never
synced answers `404 unknown_device` instead of creating one, and a valid heartbeat updates
last-seen, the reported agent fields and queue without applying items or incrementing the
sync count. The store gained `Heartbeat` (shared `applyHeartbeat` for the JSON document and
PostgreSQL). The agent gained `Heartbeat` and sends one at the midpoint of a sync interval of
two minutes or longer, after a successful sync; a failure is logged and the sync loop
continues. Covered by `TestHeartbeatLocalModeUpdatesLivenessOnly`,
`TestHeartbeatRequiresTheEnrolledIdentity` and `TestHeartbeatSendsLightweightRequest`.

Increment 48 added per-device account scope, closing the documented gap "per-device ACLs"
(`SECURITY.md` §3.4, `ARCHITECTURE.md` §4). An account in `users.json` may carry an optional
`devices` list of server-issued device ids; an invalid or duplicate id is refused at load
and the list is trimmed and sorted. `Account.AllowsDevice(id, group)` is the one check every
scoped path uses: an account with neither list allows every device, a group list restricts
by recorded group, a device list restricts by id, and with both the device must satisfy both
(the intersection). The device view, the console and its totals, and every device-scoped
action (revoke, approve, group, job assign/cancel, finding triage) now use it; a
fleet-wide action or view is still refused for any scoped account, and refusals are
audited. A device-only-scoped account may set a group on its own listed device, because no
group restriction applies to it; a group-scoped account keeps its own-group rule. The
console scoped notice now reads "device groups or listed devices". Covered by
`TestAccountDevicesScopeTheAccount` and `TestDeviceScopedAccountsSeeOnlyTheirDevices`.

Increment 49 made TUF root key rotation match the documented procedure (`AGENT_SPEC.md`
§9, `UPGRADE.md` §5). `refreshRoot` already required a newer root to satisfy the currently
trusted root role's threshold; it now also requires the signature threshold of the new
root's own root role, so the old root authorises the change and the new root keys
countersign it. A root signed only by the old key or only by the new key is refused with
`verify` before anything is persisted, and a refused root leaves the trusted root
unchanged. After an accepted rotation, later rotations are authorised by the new root role.
The test repository fixture gained `rotateRoot` and multi-signer root metadata so the dual
thresholds are exercised. Covered by `TestRootKeyRotationNeedsOldAndNewThresholds`
(dual-signed rotation accepted, a second rotation chains, old-key-only and new-key-only
roots refused with the trusted root left at version 1); the existing
`TestRootRotationIsVerifiedAndPersisted` still covers persistence and rollback refusal.

Increment 50 implemented the clock-skew notice `AGENT_SPEC.md` §7.3 described. The queue's
sequence counter already kept production order when the clock moved backwards, but the
agent never compared its clock with `server_time`, which every sync and heartbeat response
carries. `observeServerTime` now records the offset in `last-sync.json`
(`clock_skew_seconds`) and, once the offset reaches the five-minute envelope window, logs a
warning, appends a `clock_skew` event to the protected local log, and queues one `warn` log
entry (module `core`) for the server, so the management side sees the problem on the next
sync. Each episode is reported once: a standing offset does not queue a notice every sync,
and a return within the window resets the episode. `observeLocalClock` reports a local wall
clock that moved backwards during the process the same way. `Diagnose` raises a health issue
when the recorded offset reaches the window. Recorded timestamps are never rewritten.
Covered by `TestClockSkewIsReportedOncePerEpisode` and `TestHeartbeatObservesClockSkew`.

Increment 51 closed the documented gap "an evicted count is not kept yet" (`AGENT_SPEC.md`
§7.2). The queue document now keeps three cumulative counters — informational logs evicted
under soft pressure, inventory snapshots shed over the hard limit, and non-protected items
removed by age retention — across restarts, and the compaction, retention and queue-evicted
log records include the running totals. `-diag` reports them in the queue block
(`evicted_logs`, `evicted_inventory`, `retention_removed`) next to the current depth,
pressure and oldest age. The same documentation pass records what was already true about
the second half of that sentence: the agent listens on no network port (SECURITY.md §3.2),
so its health surface is the admin-only local IPC `ping` and `diagnostics` operations, and
the server sees liveness through syncs and heartbeats. Covered by
`TestQueueKeepsCumulativeRemovalCounts`.

Increment 55 added the console's read-only **Policy** section. `store.Backend.PolicyAssignments`
returns the fleet-wide policy followed by each group policy ordered by group name, from the JSON
document or the `policy` and `group_policies` tables, and the console renders the scope, revision,
schema version and publish time. The section is hidden from scoped accounts, like the other
fleet-wide sections, and the page can only read the assignments. README and AGENT_SPEC §9 now
say the console renders policy assignments while jobs stay API-only. Covered by
`TestGroupPolicyIsAssignedByTheDevicesGroup` (the rendered page) and
`TestGroupPolicyOverridesTheFleetPolicyAndPersists` (assignment order and publish time).

Increment 59 added per-action scope for operator accounts. `SECURITY.md` §3.4 and
`ARCHITECTURE.md` §4.4 said authorization was by role and device scope only, with no
per-action model. An admin account in `users.json` may now carry an optional `actions` list
naming the administrative actions it may take: the names are the audit action names of
those calls (`device.revoke`, `device.approve`, `device.group`, `job.assign`, `job.cancel`,
`finding.triage`, `release.approve`, `release.reject`, `rollout.start`, `rollout.halt`,
`rollout.resume`, `rollout.cancel`, `vuln_intel.refresh`), listed in the `accounts` package
next to the role. Every action route already passed its audit action name to
`requireAdmin`; that check now asks `Account.AllowsAction`, so the rule lives in one place.
A viewer still cannot act even if the list names actions, an admin with no list keeps every
action, and an unknown or duplicate name is refused when the file loads. An action outside
the list is refused with the existing `403 forbidden` code and recorded under the attempted
action with the reason that the actions list does not include it. Per-finding permissions
stay out of scope. Covered by `TestAccountActionsScopeTheAccount`,
`TestKnownActionsMatchTheAuditActions` (the list and the audit constants cannot drift
apart) and `TestActionScopedAdminIsLimitedToItsActions`.

Increment 60 gave the console the write actions the gap list named: jobs, approvals and
triage. The console was read-only, and `ARCHITECTURE.md` §4.4 said approval and rollout
decisions stay on the API. The page at `/` now carries plain HTML POST forms (no script) for
assigning a `collect` job to a device, cancelling a pending job, recording a release approval
or rejection, acknowledging, accepting as an exception or reopening a vulnerability finding,
and approving a pending enrollment. Each form posts to `/console/jobs`,
`/console/jobs/cancel`, `/console/releases`, `/console/findings` or
`/console/device-approve`; the handler checks the per-account form token, builds the JSON
request and hands it to the same admin API handler with the authenticated account in the
request context. Validation, role, device scope, actions-list check and audit records are
therefore the API's own, and the console adds no privilege. A success answers
`303 See Other` back to the console section; a refusal or failure re-renders the console with
the API's status and message, so the operator sees why nothing changed. Forms appear only
for accounts whose role, device scope and actions list allow the action: a viewer, a scoped
account on a fleet-wide section and an action-scoped admin without `job.assign` see no such
form. The form token is an HMAC of the user name keyed with the account's stored PBKDF2
hash, carried in the page body and the POST body only; it is stable across server instances
that load the same `users.json`, changes when the password changes, and is not a credential.
A form post with a missing or wrong token is refused with `403 forbidden` and recorded as
`access.refused` before any action runs, which is what stops another site from submitting a
form with the browser's Basic credentials. The console CSP changes from `form-action 'none'`
to `form-action 'self'`, so forms can post only back to this server, and the page still
carries no script. Rollout planning and state changes stay on the API or the CLI. No agent
wire type, policy schema, server state schema or PostgreSQL schema changes. Covered by
`TestConsoleOffersActionsOnlyToAccountsThatMayTakeThem`,
`TestConsoleFormsPerformAuditedActions`, `TestConsoleFormsRefuseAMissingOrWrongToken`,
`TestConsoleShowsTheReasonAnActionFailed`, `TestConsoleApprovesAPendingDevice`,
`TestConsoleFormsNeedOperatorAccounts`, `TestConsoleFormTokenBindsTheAccount` and
`TestViewerPostedConsoleFormIsRefusedAndAudited`.

Increment 58 added the read-only findings export. Findings live in three per-device lists
(agent findings, the patch assessment and the vulnerability assessment) and were only
visible inside `GET /api/v1/devices`; an operator who needed a report had to flatten them
by hand. `GET /api/v1/admin/findings/export` serves the same merged list (from
`store.DeviceSummary.Findings`, so the export and the device view cannot disagree) with the
device id, group, platform and OS on every row, sorted by device id, source and identifier.
`format=json` (the default) returns `FindingsExportView` in the v1 protocol package;
`format=csv` returns the same rows with a stable header. Either role may read it, a scoped
account sees only its own devices like the device view, and reading it writes no audit
record. CSV cells that start with `=`, `+`, `-`, `@`, tab or carriage return are prefixed
with an apostrophe, because identifiers, notes and summaries come from endpoints and feeds
and must not run as spreadsheet formulas. An unknown parameter or format is refused with
`400 schema_invalid`. `cscanner-cli findings export [-format json|csv]` prints the same
export. Covered by `TestFindingsExportServesJSONAndCSV`,
`TestFindingsExportIsScopedToTheAccount`, `TestFindingsExportReadsCSVAndJSON` and
`TestFindingsExportRefusesABadFormat`.

Increment 57 closed the documented "server detect drift" gap of `ARCHITECTURE.md` §4.3.
The server already stored the policy revision each agent reports; it now compares that with
the revision its own policy assignment offers the device (the group's policy when one is
published, otherwise the fleet-wide policy) on every read. The device view carries
`policy_state` — `current`, `behind`, `ahead` (the device holds a newer revision than the one
it is offered, such as a group policy kept after a group move) or `none` when no policy is
published — and `policy_offered_revision`, omitted when there is nothing to offer. Because
the comparison runs in `deviceViews`, both store backends answer it the same way and a new
publication or group change shows up without another sync. The console adds a Policy column
to the device table and a `Policy drift` filter that narrows to the devices that are behind
or ahead; the CLI `policy drift` command reads the same device view and prints those rows.
Both surfaces are read-only and reading them writes no audit record. Covered by
`TestDeviceViewShowsPolicyDrift`, `TestPolicyDriftWithoutPublishedPolicy`,
`TestPolicyDriftListsOnlyDriftedDevices` and `TestPolicyDriftReportsWhenNothingIsDrifted`.

Increment 53 closed the documented "there are no groups yet" limitation of policy
(`AGENT_SPEC.md` §8). `-policy-group <group>=<file>` publishes a signed revision for one device
group; the sync response offers that revision to devices in the group and keeps the fleet-wide
`-policy` for every other device. Membership is server-side metadata, so an agent cannot pick
its policy. The revision space is shared by the fleet-wide policy and all group policies, so a
revision number names exactly one document and `GET /api/v1/policy/{revision}` serves any
current revision; neither stream can be rolled back. The JSON state document moves to schema 6
(`group_policies`; schema 1-5 documents are read as-is and migrated on open) and PostgreSQL
migration 4 adds the `group_policies` table. Covered by `TestGroupPolicyOverridesTheFleetPolicyAndPersists`
and `TestGroupPoliciesAreIndependent` (JSON store), `TestGroupPolicyIsAssignedByTheDevicesGroup`
(server: sync assignment, byte-for-byte fetch of both revisions, return to the fleet policy
when a device leaves the group), and `TestPostgresGroupPolicies` (PostgreSQL contract test,
skipped locally without `CSCANNER_TEST_DATABASE_URL`).

Increment 52 added `tools/tuf-dev`, the development TUF repository generator that
`DEVELOPMENT.md` §3 named but did not exist. It takes an agent binary, a version, the
target platform (`windows`/`linux`, `amd64`/`arm64`), protocol, product and optional
channel, creates fresh Ed25519 keys (never committed), and writes `root.json`,
`timestamp.json`, `snapshot.json`, `targets.json` and `targets/agent/<os>-<arch>` with
the same canonical-JSON signatures and target `custom` constraints the real update
client verifies. It refuses an existing repository unless `-force` is given, prints a
non-production warning on every run, and is not release tooling. Covered by
`TestGeneratedRepositoryPassesTheUpdateClient`, which serves the generated directory and
runs `update.Client.Check` against it (staging the target and its hash for the matching
platform, staging nothing for another platform), and by
`TestGenerateRefusesBadInputAndOverwrite`.

### Vulnerability intelligence milestone acceptance criteria (increment 28)

Fixed before implementation. Every criterion is covered by automated tests in
`internal/vulnintel`, `internal/store` and `internal/server`.

1. **Automated ingestion** — NVD CVE API 2.0 JSON, CISA KEV JSON, FIRST EPSS CSV and
   repeatable `-vuln-vendor-feed name=url` advisory JSON are fetched by one scheduler.
   Feed URLs require HTTPS except loopback (tests), response bodies are size-limited, and
   one feed failing never stops the others.
2. **Local storage** — intelligence is stored in `<data-dir>/vuln-intel.json` (schema 1),
   written atomically with mode 0600, and survives a restart.
3. **Incremental and scheduled updates** — NVD requests use `lastModStartDate` /
   `lastModEndDate` after the first successful sync; feeds use ETag / Last-Modified
   conditional requests; the server refreshes at `-vuln-sync-interval` (default 6h) and on
   startup unless `-vuln-no-startup-refresh` is set.
4. **CVE correlation** — complete inventory and a complete agent patch report are required.
   Vendor package advisories match package name, distribution and release, using Debian
   (`dpkg`) ordering for Debian/Ubuntu, RPM ordering for Red Hat family and dotted build
   ordering for Microsoft builds/KBs; NVD CPE product ranges cover CVEs without a vendor
   fixed-version advisory.
5. **Enrichment** — findings carry CVSS score/vector, CISA KEV flag and due date, and EPSS
   score/percentile; a value a source did not publish is shown as not published, not invented.
6. **Findings lifecycle** — a detected CVE is open with first/last seen; a complete later
   assessment that no longer matches resolves it with `resolved_at`; a re-detected or
   manually reopened CVE reopens with a reopen count; operators can acknowledge, mark an
   exception or reopen through `POST /api/v1/admin/findings`, with an audit record.
7. **Never clean when incomplete** — an incomplete patch report, missing inventory, stale
   feed, failed feed or missing configuration makes the vulnerability assessment incomplete
   with explicit reasons; previous findings are kept untouched and never resolved.
8. **Detection accuracy** — `TestDetectionAccuracy` requires an exact finding set (zero false
   positives and zero false negatives) across vulnerable and fixed versions, wrong-vendor
   advisories, Windows KB/build resolution, NVD CPE ranges, enrichment, incomplete reports,
   stale feeds and missing feeds.
9. **Feed health and freshness** — `GET /api/v1/admin/vuln-intel` reports per-feed status
   (`fresh`, `stale`, `degraded`, `unavailable`), last success, last error and data counts;
   `POST /api/v1/admin/vuln-intel/refresh` forces a refresh for an admin and is audited.
10. **Console integration** — `/` shows feed health, actual CVE findings with CVSS, EPSS, KEV,
    matched package/fixed version, lifecycle/triage, and marks incomplete endpoints
    `not assessed` instead of clean.

Verification on this host: `go build ./...`, `go vet ./...` and `go test ./...` pass; new
tests are `internal/vulnintel/intel_test.go`, `internal/store/vuln_test.go` and
`internal/server/vulnintel_test.go`. A live refresh against the default public endpoints
succeeded on 2026-12-16: NVD returned 447,921 CVEs, CISA KEV returned 1,828 entries and
EPSS returned 427,306 scores; all three feeds reported `fresh` and health reported
`available`. The first full NVD sync took 29m55s without an API key at the NVD rate limit.
The live check found two mismatches that are now fixed: the old FIRST EPSS API URL returned
JSON (100 rows), not bulk CSV, so the default is the official gzip daily CSV with a
size-limited expander; and NVD needs 6-second page pacing plus retries for HTTP 429,
client timeouts and broken HTTP/2 streams.

A second live verification on 2026-12-17 fetched a fresh baseline into a new store
(448,786 CVEs, 1,850 KEV entries, 428,382 EPSS scores; 30m55s for the full NVD sync) and
then refreshed the same stored file. The second refresh took 19.05s: NVD sent
`lastModStartDate=2026-12-17T01:10:27.753Z` and `lastModEndDate=2026-12-17T01:43:49.809Z`
and changed 7 CVEs; CISA KEV and EPSS sent both conditional headers and each returned
`304 Not Modified` with 0 changes (EPSS after its redirect); health stayed `available`
with 448,786 CVEs. The run also caught and fixed one retry defect: a request-level
`http.Client` timeout was treated as caller cancellation, so NVD did not retry it;
`TestNVDRetriesClientTimeout` covers the fix. Ingestion still has local fixture tests for
repeatable CI.

### Release blockers and owner decisions

The owner decisions of 2026-12-15 replace the open laboratory-release blocker list. CScanner is
still a laboratory product: do not call it production-ready and do not publish a package,
binary or image publicly without the owner's explicit approval. Trusted code signing remains a
requirement for the production `1.0.0` release. What the owner approved for the laboratory
release is recorded here and in `AGENTS.md` §6.

| # | Item | Status after the owner decisions |
| --- | --- | --- |
| 1 | **Installation, enrollment, service recovery and uninstall acceptance** | Closed for the laboratory release by owner decision (2026-12-15), on condition that the automated acceptance run generates the evidence. CI builds the `0.4.0-alpha.2` MSI, `.deb`, `.rpm` and server image. The Windows job runs `scripts/acceptance-windows-msi.ps1`: clean-runner check, MSI install, service registration and recovery policy, enrollment, service sync, kill and SCM restart, sync growth and uninstall with retained state. The Linux job installs, upgrades, removes and purges the `.deb`; the RPM job does the same in Fedora; the image job probes HTTPS on loopback; the service recovery harnesses exercise real systemd and SCM restarts. Evidence markdown is uploaded as a workflow artifact. The manual `DEPLOYMENT.md` §10 runbook stays as the operator procedure on real hosts; it is no longer a gate for the laboratory release. |
| 2 | **Windows code signing** | Deferred to the production `1.0.0` release by owner decision (2026-12-15). Unsigned laboratory packages are approved for controlled testing and do not block laboratory development. `scripts/sign-windows.ps1` and its certificate methods stay in place; run it with the owner's `.pfx` or store thumbprint for a trusted production build. |
| 3 | **Backup and restore with an enrolled agent** | Closed for the laboratory release by owner decision (2026-12-15), on condition that the automated validation generates the evidence. `scripts/test-linux-enrollment.sh` enrolls a DEB-extracted agent, records identity and sync count, writes the backup, checks the archive holds the CA, policy key and audit trail, refuses a restore over a populated directory, restores into an empty directory, and proves the same enrolled agent syncs again without an enrollment token. Observed values are written to an evidence artifact. The manual `DEPLOYMENT.md` §6.1 runbook stays as the operator procedure. |
| 4 | **Laboratory tags, packages, checksums and manifests** | Prepared by owner decision (2026-12-15). The `0.1.0-alpha.1` tags `server-v0.1.0-alpha.1`, `win-agent-v0.1.0-alpha.1` and `linux-agent-v0.1.0-alpha.1` are pushed to `origin` and remain unchanged. The laboratory version `0.2.0-alpha.1` includes vulnerability intelligence; its tags `server-v0.2.0-alpha.1`, `win-agent-v0.2.0-alpha.1` and `linux-agent-v0.2.0-alpha.1` were pushed with owner approval on 2026-12-21 and published as GitHub prereleases with the unsigned CI artifacts from run 50274387577 (run #79, commit `a2d777c`), subject to the MSI/RPM version mappings in §4. Nothing is signed. Still no GitHub release exists for `0.1.0-alpha.1`. The laboratory version `0.3.0-alpha.1` includes increments 29-35; its tags and GitHub prereleases were published on 2026-12-22 from CI run 50963110716 (commit `f38ce56`), see §8. The laboratory version `0.4.0-alpha.1` includes increments 36-56; its tags and GitHub prereleases were published on 2026-12-24 from CI run 51488337580 (commit `e673113`), see §8. The laboratory version `0.4.0-alpha.2` includes increment 57; its tags and GitHub prereleases were published on 2026-12-24 from CI run 51539263509 (commit `f93fe2b`), see §8. The laboratory version `0.4.0-alpha.3` includes increment 58; its tags and GitHub prereleases were published on 2026-12-24 from CI run 51549729769 (commit `d9a062f`), see §8. The laboratory version `0.4.0-alpha.4` includes increment 59; its tags and GitHub prereleases were published on 2026-12-24 from CI run 51557341826 (commit `d5d816b`), see §8. The laboratory version `0.4.0-alpha.5` includes increment 60; its tags and GitHub prereleases were published on 2026-12-25 from CI run 51744860054 (commit `c25b7d7`), see §8. Further public publication needs the owner's explicit approval; production target is `1.0.0`. |
| 5 | **MSIX** | Closed by formal owner decision (2026-12-15): no MSIX package is provided for this release. The technical reasons remain: `desktop6:Service` cannot carry the SCM recovery actions and an immutable MSIX install path defeats in-place update and rollback. |

Closed by increment 22, and so no longer a blocker: **no console for releases or rollouts** (the
former item 3). The console at `/` now renders the release decisions and the rollouts beside
the fleet: each channel's approved or rejected release with its hash, who decided it and when,
and each plan with its state, its waves' targets, scheduled start, maintenance window closing
time, state, installed count and the update failures the devices reported. Both sections read
the same views the API returns, so a page and a script cannot disagree, and the page stayed
GET-only with no form and no script until increment 60 added write forms for jobs, release
decisions, triage and device approval.

Closed by increment 17, and so no longer a blocker: **sign-in throttling and lockout** (the
former item 3). Failures are counted per attempted account and per peer address, five
consecutive ones lock the key out, and the cooldown starts at thirty seconds, doubles with each
further failure and is capped at five minutes; a locked key is refused `429 rate_limited` before
any password is hashed, even with the right password. The residual costs — a busy hashing slot
still answers `503`, anyone who knows a user name can delay that account by five minutes at a
time, and a reverse proxy collapses every operator into one source — are recorded in
`THREAT_MODEL.md` TB1.

Increment 18 added server-side release approval, the first half of ARCHITECTURE.md §9. An admin
approves or rejects one release per channel with `POST /api/v1/admin/releases`, naming the
version and the package's SHA-256, with an optional `not_before` window; the decision
replaces the channel's pointer, is persisted in the state document (schema 2, migrated from 1 on
open), and is written to the audit trail as `release.approve`/`release.reject` before it is
applied. A viewer may read `GET /api/v1/admin/releases`. The sync response carries the approved
release for the device's channel — an agent that reports none belongs to `stable` — and the
agent refuses a verified target that is not exactly that release at that hash
(`release_not_approved`) before downloading it, so approval can withhold an update but never
authorise one: the package is still verified through TUF, and a server that sends no pointer
does not gate updates. A rejection, or a `not_before` that has not arrived, offers nothing.
Covered by `TestReleaseApprovalGatesAChannel`, `TestReleaseDecisionIsValidated`,
`TestOpenMigratesAVersionOneDocument`, `TestOpenRefusesAnUnsupportedSchema`,
`TestSyncCarriesTheApprovedRelease`, `TestReleaseDecisionIsAdminOnlyAndAudited`,
`TestCheckRefusesAReleaseTheServerHasNotApproved`,
`TestCheckRefusesAnApprovalWithAnotherHash` and
`TestSyncOnceHandsTheApprovedReleaseToTheUpdateCheck`.

Increment 19 added the rollout half of ARCHITECTURE.md §9. An admin plans a rollout with
`POST /api/v1/admin/rollouts`, naming the channel and waves that cover a share of it with start
offsets; the plan takes its release from the channel's approval, so it can only narrow it, and
is persisted in the state document (schema 3, migrated from 2 on open) and audited as
`rollout.start`. The sync response then carries the release only when the device's wave has
started, which needs no agent change: an agent cannot tell a staged rollout from a late
approval. `GET /api/v1/admin/rollouts` and `GET /api/v1/admin/rollouts/{id}` are open to a
viewer and show each wave as pending, active or complete, with the devices that reported an
update error since their wave opened; progress is counted from the version each agent reports,
so the server never invents an outcome. `POST /api/v1/admin/rollouts/{id}` halts the plan,
which withholds the release from the whole channel, resumes it or cancels it. Waves advance on
their schedule rather than on the previous wave's health, and a plan for a release the channel
no longer offers gates nothing. Covered by
`TestRolloutWavesWithholdTheReleaseUntilEachOneStarts`,
`TestRolloutStopsGatingWhenTheChannelApprovalMovesOn`, `TestRolloutIsValidated`,
`TestRolloutProgressCountsWhatTheFleetReported`, `TestRolloutProgressKeepsWavesApart`,
`TestRolloutGatesTheChannelByWaveAndReportsProgress` and
`TestRolloutDecisionsAreAdminOnlyAndAudited`.

Increment 20 added the rest of ARCHITECTURE.md §9's rollout targeting. A wave now selects its
devices by id (`device_ids`), by the group an admin set on them (`POST
/api/v1/admin/device-group`, audited as `device.group`), or by a share of the channel as
before; an explicit selection decides before the share, so a named device is not also placed by
a bucket and no device is counted or gated twice. A group is the server's record, so a device
cannot move itself into a wave, and a plan that names a device or a group the channel does not
have is refused at plan time rather than becoming a wave that reaches nobody. A wave can set
`promote_on_health`, which holds it at its window until the wave before it is complete and
reported no failure; such a wave is shown as `blocked` rather than `pending` while it waits,
and its devices are withheld through the same progress the API shows, so the gate and the view
cannot disagree. The state document is schema 4; a schema 3 document has no groups and no wave
targets and is read as-is. Covered by
`TestRolloutTargetsDevicesAndGroupsExplicitly`,
`TestRolloutWaitsForTheWaveBeforeItToBeHealthy`,
`TestRolloutRefusesTargetsTheChannelDoesNotHave`,
`TestRolloutTargetsAGroupAndPromotesOnHealth` and `TestDeviceGroupIsAdminOnlyAndAudited`.

Increment 21 gave a wave a maintenance window with an end. `window_seconds` on a wave of
`POST /api/v1/admin/rollouts` is how long, from the wave's scheduled start, it keeps offering
the release; once that time passes the wave stops offering it, so a device that was offline
through its window waits for the next plan instead of installing at any hour. A plan that leaves
the field out behaves as before and has no end, which is also how a plan stored before this
increment reads. Windows must not overlap: a window that would still be open when the next wave
starts is refused at plan time, because a later wave following a canary that has not finished is
not a staged rollout. The window is measured from the scheduled start, so a wave held by
`promote_on_health` spends its window while it waits, and a wave that finished inside its window
still counts as healthy for the wave after it once the window has closed. The view shows
`window_seconds`, `window_closes_at` and the wave state `closed`, and gating reads the same
progress the view does. Covered by
`TestRolloutWaveStopsOfferingTheReleaseWhenItsWindowCloses`,
`TestRolloutPromotesAfterTheWaveBeforeClosedItsWindow` and
`TestRolloutWaveWindowClosesAndStopsOfferingTheRelease`.

Increment 22 closed the console half of release approval and rollouts. The page at `/` now
renders, beside the fleet, a **Releases** table — each channel's decision, release, package
hash, state, who made it and when, and the optional not-before — and a **Rollouts** table with
each plan's state, the release it narrows and an expandable wave table showing the wave's
targets (share, device ids, groups), its scheduled start, when its maintenance window closes,
its state (`pending`, `blocked`, `active`, `complete` or `closed`), how many of its devices
report the release, and the update errors the devices logged. Both sections are built from the
same `releaseView` and `rolloutView` the JSON endpoints use, so the page and the API cannot
report different wave states. At that point the console was read-only: decisions and rollouts
were still made through the API, and the page carried no form and no script (increment 60
later added forms for jobs, release decisions, triage and device approval; rollout planning
and state changes stay on the API or CLI). Covered by
`TestConsoleShowsReleasesAndRollouts`, which reads the page as a viewer and asserts the
decision, the plan, a closed wave and its window.

Increment 23 added `cmd/cscanner-cli`, the operator client over the same admin API. `release
list|approve|reject`, `rollout list|show|plan|halt|resume|cancel`, `device
group|ungroup|revoke` and `job collect` each send one request with the account's Basic
credentials, so the server's role check, its audit record and the release and rollout
validation are the same ones a browser or `curl` reaches; the CLI keeps no state and adds no
privilege. Flags come before the arguments, a wave is one repeatable `-wave` spec
(`percent=10,starts_after=0,window=1h`) and an unknown field or a duration that is not whole
seconds is refused before any request is sent. The password comes from `CSCANNER_PASSWORD` or
piped standard input and never from a flag, and a terminal is refused because the standard
library cannot switch echo off; `-json` prints the server's answer unchanged. A release build
refuses `-insecure-dev-tls` and a plain-http server is accepted only on loopback, so an
operator password never crosses a network in clear, and `-version` prints the build. Covered by
`TestApproveNamesTheChannelReleaseAndHash`, `TestRejectNeedsNoHash`,
`TestPlanTurnsWaveSpecsIntoWaves`, `TestBadWaveSpecIsRefusedBeforeTheRequest`,
`TestHaltSendsTheStateAndReason`, `TestDeviceGroupAndUngroup`,
`TestRevokeSendsTheDeviceAndReason`, `TestJobCollectUsesTheOnlyImplementedKind`,
`TestServerRefusalIsReported`, `TestReleaseListShowsTheDecision`,
`TestPasswordComesFromTheEnvironmentOrAPipe`, `TestShowRolloutRendersWavesAndFailures`,
`TestReleaseBuildRefusesDevTLS`, `TestPlainHTTPIsRefusedOffLoopback` and
`TestVersionPrintsTheBuild`.

Increment 24 added the first operational signal. `GET /readyz` is open like `/healthz` and
writes and removes one temporary file in the data directory, so the answer is a real write and
not an assumption; it reads the free space against `-ready-min-free` (256 MiB by default,
because the store briefly needs room for two copies of the document), and reports whether a
catalogue is loaded. A store or space failure answers `503`; a missing catalogue answers `200`
with `degraded`, because agents still sync but no device gets a patch verdict. With
`-notify-url` the server POSTs one JSON event per failed rollout wave update, read from the
progress the API already reports, and per device whose last sync is older than
`-notify-silent-after` (24h by default); a cancelled rollout is skipped, and so is a device an
operator revoked, whose silence is the result an operator asked for. A delivery that fails
is retried on the next scan, a redirect is not followed, and a delivered event is remembered in
memory, so a restart reports an outstanding event once more rather than never; that record is
pruned to the events the stored state still holds. Covered by
`TestReadyReportsStoreSpaceAndCatalogue`, `TestReadyWithACatalogueIsReady`,
`TestReadyFailsWhenTheDataDirectoryCannotBeWritten`, `TestReadyFailsBelowTheFreeSpaceFloor`,
`TestReadySkipsTheFilesystemForAnInMemoryStore`, `TestNotifyPostsAFailedWaveOnce`,
`TestNotifyRetriesAFailedDelivery`, `TestNotifyReportsASilentDeviceOncePerEpisode`,
`TestNotifySkipsARevokedDevice`, `TestNotifyForgetsEventsTheStateNoLongerHolds`,
`TestNotifyDoesNotFollowARedirect`, `TestNotifyRefusesABadWebhookURL` and
`TestNotifyIsOffWithoutAWebhook`. The readiness answer and a live webhook delivery were also
checked against the built server.

Increment 25 made the audit trail readable. The trail was written and never read outside the
host, so an operator who needed to know who approved a release, or which account was locked
out, had to find `audit/audit.jsonl` and parse JSON lines. `GET /api/v1/admin/audit` now serves
it read-only to an operator account, and both roles may read it, because an account that may
only read must still be able to check what was done. The read walks the file backwards from the
newest record, so it never loads the trail, and it takes `since`, `actor`, `action`, `outcome`
and `limit` (1 to 1000, 100 by default); an unknown parameter or a value that is not what it
claims to be is refused with `400`, because a mistyped filter that silently matches everything
is how a mistake becomes a report. The answer carries the records as written, newest first, the
oldest record the file still holds, the count of lines that did not parse, and whether the scan
stopped at its size bound. The console's **Audit trail** section renders the newest fifty of the
same records and states the same rule.

Retention is stated rather than enforced: the server appends and never deletes, truncates or
rewrites a record, which is the append-only property `SECURITY.md` §3.4 promises, so the whole
trail is complete for as long as the file is kept. Holding at least a year and shipping a copy
off the host is the operator's duty, and `DEPLOYMENT.md` §5 now tells them how to archive or
rotate it without editing it: stop the server, move the file aside, copy it, start again. A read
is not itself a record, so reading the trail does not grow or flush it. Covered by
`TestReadReturnsTheNewestRecordsFirst`, `TestReadAppliesEveryFilter`,
`TestReadAcrossBlocksKeepsEveryRecord`, `TestReadReportsADamagedLine`,
`TestReadReportsATruncatedScan`, `TestSpanReportsTheOldestRecord`,
`TestAuditViewServesTheTrail`, `TestAuditViewRefusesABadQuery`, `TestConsoleShowsTheAuditTrail`
and `TestConsoleSaysTheAuditTrailIsOff`.

Increment 26 added `cscanner-cli audit`, so the trail is readable from a terminal without a
`curl` call. It sends one `GET /api/v1/admin/audit` with the account's Basic credentials and
the same `since`, `actor`, `action`, `outcome` and `limit` filters the API takes, so the CLI
and a script cannot select different records; the answer is printed newest first as a table of
time, actor and role, action, target, outcome and detail, and the oldest record the server
still holds, the retention rule, a damaged-line count and a truncated scan are printed with
it, so a shorter trail is never read as the whole one. A limit outside 1 to 1000, a `since`
that is not RFC3339 and an argument written where a flag belongs are refused with exit 2
before the request is sent, so the password does not cross the wire for a typo. `-since` is sent in
UTC with any fraction of a second kept, so the command does not widen the window it was given. The command is
a read: it changes nothing, either role may use it, and it is not itself a record. The view it
decodes lives in `internal/protocol/v1` (`AuditView`), shared with the server, so the two cannot
drift. Covered by `TestAuditSendsEveryFilterAndShowsTheTrail`,
`TestAuditKeepsTheFractionInSince` and `TestAuditRefusesAFilterItCannotSend`.

Increment 27 hardened the workflow that guards those increments, so a release carries less
risk. The Linux job now runs `go test -race ./...` — the race detector needs cgo and gcc, which
the runner has — and a second step scans the module with `govulncheck`, pinned to `v1.11.0`; the
step fails the job when this code calls a known vulnerability, as it should. The pin is not
`v1.1.4`: that release embeds `golang.org/x/tools` v0.29.0, whose SSA builder panics on Go 1.27
code (`panic: unexpected expr: *ast.KeyValueExpr`) instead of scanning it, which the first run of
this job proved. `v1.11.0` scans the 1.27.5 toolchain the other jobs use. The 1.22.12 job was checked the same
way on this host: `go build ./...`, `go vet ./...` and `go test ./...` all pass with
`GOTOOLCHAIN=go1.22.12`, so the new job has a passing baseline to hold. A new Windows job builds, vets and
tests on `windows-latest`, so the Windows-only files (the service dispatch, the SCM restart helper
and the Windows readiness code) compile and pass on the platform they ship to; it does not run
`-race`, which needs a separate gcc toolchain there, and the service end-to-end harness stays
skipped without `CSCANNER_E2E`, so it creates no service. All three jobs install Go 1.27.5 instead
of reading `go-version-file: go.mod`: `go.mod` keeps `go 1.22` as the language minimum, but the
1.22.12 standard library carries 54 advisories `govulncheck` reports against this code, so the
tests, the scan and the release build now share one patched toolchain, and the scan describes the
binaries the release job builds. `go 1.22` in `go.mod` still makes the compiler enforce the 1.22
language version. The job still tags, packages, signs and publishes nothing, so §10's blockers are
as they were. Checked by running the same commands on the development host: `go build ./...`,
`go vet ./...`, `go test ./...`, and `govulncheck` with three toolchains — 54 advisories under
1.22.12 (exit 3), none under 1.27.5 with `v1.1.4` or `v1.11.0` (exit 0), the last for both
`GOOS=windows` and `GOOS=linux` — plus one hosted run of the workflow, which found the `v1.1.4`
panic in the Linux job's scan step and passed every other step.

Increment 11 is done: the server publishes a signed policy revision (`-policy <file>`, revision
must increase), enrollment pins the policy public key, and the agent verifies each revision
against that key before applying it, keeping the previous one and reporting any refusal. An
operator-token endpoint assigns `collect` jobs with a window, sync dispatches the pending ones,
and the agent runs each job once, returning a result through the queue that the store accepts
only for the device the job belongs to.

Increment 12 is done: with `-update-url` and `-tuf-root` the agent verifies TUF
`root`/`timestamp`/`snapshot`/`targets` metadata (signatures, expiry, rollback and downgrade
protection, hash and length), follows root rotations and persists verified versions. A
verified target is staged; `-update-install` replaces the binary, runs `-selftest`, and
restores the retained previous version when the check fails, with an interrupted install
recovered on the next start and every attempt audited locally and queued for the server. With
`-service <name>` an install also restarts the service: `systemctl restart` on Linux, and on
Windows the agent runs under the SCM through a service wrapper while a detached copy of the
binary stops and restarts the service, because the SCM ends the agent's process to stop it. The
restarted build must complete a sync within five minutes: a build that fails its self-test, is
refused as incompatible or never syncs is rolled back, restarted into the retained version, and
its version and hash are refused from then on so the endpoint cannot loop through the same
build. The remaining rollout work (scheduling, waves and progress reporting) is listed as not
implemented in [`AGENT_SPEC.md`](AGENT_SPEC.md) §9.

Increment 13 is done, as far as this checkout can take it: `packaging/` builds the Windows
agent MSI (service plus SCM recovery actions), the Linux agent `.deb` and `.rpm` (systemd unit
with `Restart=on-failure`), and the server container image, each stamping the release version
into the binary. The packages install and enable the service without starting it before the
endpoint is configured and enrolled, and they carry the supervisor retry policy that
`DEPLOYMENT.md` §4 specifies. No package has been built here — there is no WiX, `dpkg-deb`,
`rpmbuild` or container engine on this host — so building and installing each one is the next
verification step, and §10 tracks it as a release blocker. An MSIX package is deliberately not
part of increment 13; §10 item 5 gives the two platform reasons.

Increment 14 is done: `cscanner-server -backup <archive>` writes the whole data directory —
`state.json`, the agent CA, the policy signing key and the TLS material — as one
gzip-compressed tar, and `-restore <archive>` unpacks it into a staging directory and replaces
the data directory only when every member is accepted: no link or device node, no path that
escapes the target, a `schema_version` this build supports, and a target that is absent or
empty. Both refuse to run concurrently with each other, and neither touches the store while a
server is serving from it. `TestUpgradeFromTheShippedFormat` opens a frozen document in the
pre-increment-14 format — the "one version boundary" the increment names — and asserts the
devices, findings and published policy survive and that the build still writes the same format;
`TestStoredLogHistoryIsBounded` covers retention, asserting the per-device log history is
trimmed to its bound, oldest first, and stays trimmed across a reopen. The two-build boundary
was then checked by hand on the development host: the previous commit's binary wrote a synced
device, the current binary served it, and the older build's backup restored by the current one
served the same device. What is still not verified is the operational path: no restore onto a
clean host with enrolled agents and TLS material, and no released (rather than dev-stamped)
builds (§10 item 3).

Increment 15 was done as one shared operator token (`-admin-token-file`), which closed the console and
`GET /api/v1/devices` and authorises revocation and job assignment. A browser is challenged
for Basic credentials, a script sends a bearer token, both are compared in constant time, and
a refusal logs the path without the token and serves no device data; `/healthz` stays open for
a load balancer. A non-loopback bind required enrollment and an operator token together —
otherwise either the agent API or the fleet view would be open — and passing only one of the
two files is refused. `TestConsoleAndDevicesRequireOperatorToken` covers the refusals, the
Basic and bearer successes, the CSP on the authenticated page and the open health endpoint;
the CLI refusals were run against the built binary. Increment 16 replaced that single
credential; the bearer form went with it.

The backup/restore review in the same change found two defects, both now covered by tests: a
backup destination inside the data directory made the walk archive the archive it was writing,
so it is refused before anything is written (`TestBackupRefusesADestinationInsideTheDataDirectory`),
and a restore unpacked the archive before checking its target, so a populated data directory is
now reported first (`TestRestoreChecksTheTargetBeforeTheArchive`) and the final swap removes the
empty directory before renaming over it.

Increment 16 is done: the shared console credential is gone. Each operator has an account in
`-users-file` — a user name, an `admin` or `viewer` role and a PBKDF2-HMAC-SHA256 hash (600000
iterations, 16-byte salt) — presented as HTTP Basic credentials, which a browser prompts for
and a script passes with `curl -u`. Passwords are verified in constant time, and an unknown
user name costs the same PBKDF2 work as a wrong password, so neither the trail nor the timing
says which accounts exist. A `viewer` may read the console and `GET /api/v1/devices`; only an
`admin` may revoke a device or assign work, and that refusal is `403 forbidden`.

The verification that guards those routes is bounded, because the console is several requests
and each one would otherwise hash again: one PBKDF2 runs per process at a time, a request that
cannot start one within two seconds is answered `503 busy` with `Retry-After` instead of being
queued behind an unbounded backlog, and a successful verification is reused for a minute,
keyed by an HMAC-SHA256 of the credentials under a per-process random key so the password
itself is never held. A record is a decision, not a page view: a refused authentication and
every administrative decision is appended to `<data-dir>/audit/audit.jsonl` — one JSON object
per line, written with `O_APPEND` and flushed before the call returns — naming the account,
the role, the target, the outcome and the request id, and a successful read writes nothing, so
refreshing the console does not flush the trail per page view. No password is ever written. An
action the trail cannot record is refused before it is applied, and accounts cannot be
configured without a trail. `-add-operator` writes the account file `0600`, reading the
password from stdin, and only ever adds: removing an account is an edit of `users.json`
followed by a restart. `TestOperatorAuthenticationIsAudited` (which also asserts that
authenticated reads write no record), `TestViewerCannotAdminister`, `TestAdminRevokeIsAudited`
and `TestBusyOperatorAnswer` cover the attribution, the role refusal, the audit content and the
busy answer; `internal/accounts` covers the verification bound and `internal/audit` asserts
that reopening the file extends it and that concurrent writers never split a record; PBKDF2 is
checked against vectors from an independent implementation (the first two are also RFC 7914
§11). Increment 17's coverage is `TestVerifierLocksAnAccountOut`,
`TestVerifierLocksOutASourceWithoutLockingTheAccount`, `TestVerifierBacksOffAndCapsTheCooldown`,
`TestVerifierAFailureInFlightWhenACooldownStartsDoesNotExtendIt`,
`TestVerifierDoesNotCountABusyAnswerAsAFailure`, `TestVerifierClearsFailuresOnSuccess`,
`TestVerifierFailureTableIsBounded` and `TestRepeatedSignInFailuresLockTheAccountOut` for the
count, the cooldown and the `429 rate_limited` answer, and
`TestBusyServerRefusesCorrectCredentialsAndWritesNoRecord` for a busy server that refuses a
correct password without a record.

Increment 17 counts sign-in failures per attempted account and per peer address and locks the
key out when either reaches the limit (`internal/accounts`). The cooldown starts at thirty
seconds, doubles with each further failure and is capped at five minutes; the attempt that
reaches the limit is answered `429 rate_limited` (a new additive protocol code), and so is every
attempt taken while it holds, even with the correct password, without a password being hashed.
A success clears both counts, an attempt during the cooldown does not extend it, and the counter
table is bounded and evicted least-recently-used, so the control cannot be turned into a
permanent lockout. The lock state is re-checked under the counter's lock before a failure is
counted, so two requests that passed the check before either had hashed cannot lengthen the
cooldown the first of them started. The source is the connection's own peer address; a
forwarded header is read only when that peer is a configured trusted reverse proxy
(increment 40), because otherwise a header would let a client choose its own bucket. Because a refused probe would
otherwise write a record per request, only the failure that starts a cooldown is audited
(`auth.locked`); the probes during it are logged. The verifier also gives its single hashing slot
back on every return path, including a panic while hashing, because one leaked slot would leave
the server unable to verify anyone.

The agent must keep reporting `missing`/`installed` exactly as its update stack reports
them; assessment stays server-side.
