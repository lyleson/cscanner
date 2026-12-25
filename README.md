# CScanner

**Open-source Vulnerability Management Platform.**

CScanner is an independent, self-hosted security platform for discovering, assessing and
remediating vulnerabilities and missing patches across Windows and Linux endpoints. It is
designed to run entirely inside the operator's own infrastructure, with no dependency on a
hosted service.

> **Status: laboratory release 0.4.0-alpha.5 (pre-alpha; prepared for owner-approved GitHub
> prereleases on 2026-12-25; publication is recorded in CHANGELOG.md).**
> Publisher, manufacturer and public-facing maintainer: **Kline** (maintainer email
> pinlocknet@gmail.com). Production release target: `1.0.0`. Unsigned laboratory packages are approved
> for controlled testing; trusted signing is deferred to production. Further public
> publication needs the owner's approval. The architectural source of truth and a working Go
> server/agent pair are in place: protocol
> v1 wire types, durable ingestion, Windows and Linux collection, patch assessment, the durable
> local agent queue, token-based enrollment with a server-issued device identity, and transport
> authentication (mutual TLS with signed sync envelopes), signed policy delivery, job
> dispatch and TUF-verified agent self-update with staged install and rollback, and packages
> that install the service definitions and their supervisor retry policy (Windows MSI, Linux
> `.deb`/`.rpm`, server container image). The console renders the fleet, the release
> decisions and the rollouts: [`DEVELOPMENT.md`](DEVELOPMENT.md)
> §10 lists every release blocker. Server-side vulnerability intelligence is implemented:
> NVD, CISA KEV, EPSS and vendor advisory ingestion, local storage, incremental/scheduled
> refresh, CVE correlation with vendor version matching, enrichment, finding lifecycle, feed
> health and console findings. The documents below are normative: implementation work must
> comply with them. See [`AGENTS.md`](AGENTS.md) for the change-control rules that protect them.

---

## 1. What CScanner is

CScanner is composed of two independently released products:

| Product | Role | Release identity |
| --- | --- | --- |
| **CScanner Server** | Management server, web console, API, update distribution | `server v1.0.0` |
| **CScanner Windows Agent** | Endpoint service for Windows | `win-agent v1.2.0` |
| **CScanner Linux Agent** | Endpoint service for Linux | `linux-agent v1.1.0` |

The example versions above are independent on purpose: an agent release does not force a
server release, and a server release does not force an agent release. The server supports
multiple compatible agent versions simultaneously and never forces a whole environment to
upgrade at once.

## 2. Non-negotiable design principles

These principles are permanent. They may not be removed, weakened or replaced without the
explicit approval of the project owner (see [`AGENTS.md`](AGENTS.md)).

1. **Offline-first agents.** An agent keeps collecting inventory, running permitted local
   assessments, recording findings and patch state, and queueing results when it cannot
   reach the server. It never silently discards security findings because local storage is
   full.
2. **Independent server and agent versioning.** Separate release cycles, an explicit
   compatibility matrix, and documented migration and deprecation policy. Older supported
   agents keep working.
3. **Cryptographically secure updates.** Software updates are distributed through a
   TUF-based trusted update architecture with signed metadata, offline root keys, key
   rotation and revocation, expiry, rollback and downgrade protection, and platform and
   architecture checks. A compromised management server must not become a trusted source of
   arbitrary code.
4. **Automatic, recoverable agent updates.** Central updates with scheduling, maintenance
   windows, release channels, approval gates, canary and staged rollouts, health checks,
   previous-version retention and automatic rollback where technically possible.
5. **Modular agent architecture.** Independently identifiable functional modules inside one
   signed, self-updating service. No independently downloadable executable plugins in the
   initial release, and never unsigned modules or arbitrary code execution.
6. **Reproducible, simple branding.** The name is always `CScanner`, and the logo is simple
   enough to be redrawn as a standalone vector.

## 3. Documentation index

| Document | Purpose |
| --- | --- |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Components, trust boundaries, data flows, storage, update architecture |
| [`AGENT_SPEC.md`](AGENT_SPEC.md) | Normative agent specification: identity, protocol, offline sync, updates, modules |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting, security design requirements, key management |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Adversaries, assets, attack paths and mitigations |
| [`COMPATIBILITY.md`](COMPATIBILITY.md) | Server/agent/protocol/policy/update-metadata compatibility matrix |
| [`DEVELOPMENT.md`](DEVELOPMENT.md) | Toolchain, repository layout, build, test and review conventions |
| [`DEPLOYMENT.md`](DEPLOYMENT.md) | Installation, configuration, hardening, backup and restore |
| [`UPGRADE.md`](UPGRADE.md) | Server upgrades, agent rollouts, rollback, key rotation, deprecation |
| [`AGENTS.md`](AGENTS.md) | Permanent project decisions and instructions for development agents |

## 4. Planned repository layout

The layout below is normative for `DEVELOPMENT.md`; directories appear as the corresponding
work is implemented.

```
cscanner/
  cmd/
    cscanner-server/          # management server entrypoint
    cscanner-cli/             # operator CLI
    cscanner-agent/           # agent entrypoint (Windows and Linux builds)
  internal/
    server/                   # API, policy, inventory, findings, scheduling
    agent/                    # agent core, modules, queue, sync
    protocol/                 # versioned wire types (protocol v1)
    patch/                    # patch catalogue and server-side assessment
    enroll/                   # enrollment tokens, agent CA, certificate issuance
    store/                    # persistent server state
    policy/                   # policy schema and evaluation
    updater/                  # TUF client, installer, rollback
  web/                        # management console
  docs/                       # long-form operator and design notes
    deploy/                   # service units, container and Compose examples
  examples/                 # runnable example data (patch catalogue)
  assets/                   # logo and branding vectors
  ARCHITECTURE.md SECURITY.md THREAT_MODEL.md DEVELOPMENT.md
  DEPLOYMENT.md UPGRADE.md AGENT_SPEC.md COMPATIBILITY.md CHANGELOG.md
```

## 5. Getting started

The server and agent build, run and talk to each other. Windows and Linux agents collect
real inventory, patch state and configuration audit results from the endpoint, and the server stores it and serves
an operator console at `/`.

Implemented today:

- `POST /api/v1/sync`: protocol negotiation, structural validation, idempotent
  ingestion keyed on `item_id`, durable state, and the documented response body. The
  device's patch assessment is recomputed and stored in the same durable write as the
  batch, so one sync costs one write.
- Enrollment: `POST /api/v1/enroll` spends a single-use token and returns a device id the
  server chose plus a client certificate signed by the server's agent CA;
  `POST /api/v1/admin/revoke` ends an identity for an `admin` operator account. With enrollment
  configured the server serves TLS, requires that certificate on every sync and verifies a
  per-request signature, so an unenrolled, revoked or impersonating device is refused before
  any item is applied. An enrolled agent renews its certificate over that identity before it
  expires (`POST /api/v1/identity/renew`, within 30 days of expiry), keeping the device id and
  enrollment epoch; the renewed key replaces the old one, and a revoked identity is never
  renewed. The Agent CA also publishes a signed X.509 CRL at `GET /api/v1/pki/crl` with the
  serials and times of revoked device certificates (DER, valid seven days, no credential and
  no device ids); the server's per-request refusal remains the enforcement.   The agent remembers a `device_revoked` answer in `<state-dir>/revoked` across
  restarts and reports it in diagnostics. An enrollment token may set `require_approval`:
  its device is enrolled but stays pending (its sync and renewal are refused with
  `403 device_pending_approval`) until an admin approves it through
  `POST /api/v1/admin/device-approve`, audited as `device.approve`.
- `GET /healthz`, `GET /api/v1/devices` (JSON) and `GET /` (HTML console).
  Filter the device table by platform, incomplete assessment, open findings, missing
  patches or pending reboot. Overview totals stay fleet-wide. Missing reports and
  incomplete catalogue verdicts count as incomplete assessments.
  `/healthz` stays open; the device view and the console require an operator account from
  `-users-file`, presented as HTTP Basic credentials (a browser prompts, a script passes
  `-u`). Accounts carry an `admin` or `viewer` role and may set `groups` to see and act only on
  those device groups; a refused sign-in and every
  administrative action are appended to `audit/audit.jsonl` in the data directory, and
  password hashing is bounded so a flood of requests cannot occupy every core. Repeated
  failures lock the account and the peer address out for a cooldown that starts at thirty
  seconds and doubles to a five-minute cap. An admin approves the release an agent may
  install, per channel and by package hash; a viewer may read the decisions, each one is
  audited, and the agent still verifies the package through TUF, so the server can withhold a
  release but never ship one. A rollout narrows that release to one wave at a time
  (`POST /api/v1/admin/rollouts`): a wave covers the devices an admin names, the group an admin
  puts them in (`POST /api/v1/admin/device-group`) or a share of the channel, and a wave can
  wait (`promote_on_health`) until the wave before it is complete with no failure, and can
  close after its `window_seconds`.
  `GET /api/v1/admin/rollouts/{id}` shows each wave's progress and the devices that reported a
  failed update; a halt withholds the release from the whole channel. The console at `/`
  renders the decisions and each plan's waves — targets, scheduled start, maintenance window,
  progress and failures — and offers write forms to assign or cancel a `collect` job, approve
  or reject a release, triage a finding and approve a pending enrollment; rollout planning
  stays on the API or the CLI.
- Operator CLI: `cmd/cscanner-cli` is a client over the same admin API, so approving a
  release, planning or halting a rollout, setting a device group, approving a pending
  enrollment, revoking a device and
  assigning a `collect` job, checking policy drift (`policy drift`) and exporting findings
  (`findings export [-format json|csv]`) no longer need
  hand-written `curl` calls. `audit` reads the trail
  with the same `since`, `actor`, `action`, `outcome` and `limit` filters, newest first, and
  prints the retention facts with the records. It adds no privilege of
  its own: the account's role and the server's audit record are exactly those a browser or
  `curl` reaches. The password comes from `CSCANNER_PASSWORD` or a pipe, never a flag, and
  `-json` prints the server's answer unchanged.
- Findings export: `GET /api/v1/admin/findings/export` serves the merged findings of every
  device in the account's scope read-only, with `device_id`, group, platform and OS on each
  row. `format=json` (the default) returns the API shape; `format=csv` returns the same rows
  as CSV. Either role may read it, scoped accounts see only their own devices, and reading it
  writes no audit record. `cscanner-cli findings export [-format json|csv]` prints the same
  export.
- Audit view: `GET /api/v1/admin/audit` and the console's **Audit trail** section serve the
  append-only trail read-only to an operator account — either role — newest first, filtered by
  `since`, `actor`, `action`, `outcome` and `limit`, and with the oldest record the file still
  holds. A read is not itself a record. The server never deletes, truncates or rewrites a
  record: keeping a year and shipping a copy off the host is the operator's duty
  ([`DEPLOYMENT.md`](DEPLOYMENT.md) §5).
- Readiness and notifications: `GET /readyz` is open like `/healthz` and reports whether the
  data directory accepts a write, its free space against a floor, and whether a patch catalogue
  is loaded — `503` when the store or its space fails, `200` with `degraded` when only the
  catalogue is missing. With `-notify-url` the server POSTs one JSON event per failed rollout
  wave update and per device that has not synced for `-notify-silent-after` — a revoked device
  is not reported, because its silence is the outcome an operator chose. A failed delivery is
  retried on the next scan, and an event already delivered is not repeated while the stored
  state still says the same thing.
- Agent: persisted identity, Windows inventory (OS build identity plus installed
  software) and patch state (Windows Update Agent search for applicable-and-missing
  updates, the servicing stack's installed-update list, pending reboot). A failed
  search is reported as an incomplete assessment, never as a clean one. The installed
  list is bounded by install recency, so a truncated report keeps the newest updates.
- Linux agent: distribution identity from `/etc/os-release` and the kernel release, installed
  packages from `dpkg-query` or `rpm`, and the available upgrades the update stack reports for
  the security scope (`apt-get -s upgrade` or `dnf updateinfo list --security`); `-patch-scope
  all` widens that to every upgrade. Patch items use `kind: package`, a failed or locked query
  is reported as incomplete with a reason code, never as clean, and the installed list sets
  `installed_truncated` when it reaches its bound.
- Agent queue: collected results are written to a durable local queue before they are sent
  and removed only once the server accepts them, so a restart, a crash or a long outage loses
  nothing. Batches keep production order, retries reuse the item ids, rejected items stay
  with the reason logged, and a pressure policy prunes low-value logs at the soft limit and
  sheds unsynced inventory only past the hard limit — findings and patch reports are never
  dropped — reporting `queue.pressure` to the server.
- Policy and jobs: the server publishes a signed policy revision (`-policy <file>` fleet-wide,
  or `-policy-group <group>=<file>` for one device group; a revision must increase over every
  published revision), the sync response names the revision assigned to that device, and the agent fetches it, verifies
  it against the key pinned at enrollment, then applies it — or keeps the previous revision and
  reports the refusal. Operators assign `collect` work with `POST /api/v1/admin/jobs`; the agent
  runs each job at most once, returns the result through the same durable queue, and completed
  jobs appear in `GET /api/v1/devices`. An admin cancels a pending job with
  `POST /api/v1/admin/jobs/{id}/cancel` (audited as `job.cancel`), and a job whose window closes
  without a result expires automatically; neither is dispatched again. The console renders the
  current policy assignments (fleet-wide and per-group, revision and publish time), shows each
  device's jobs with forms to assign a `collect` job or cancel a pending one, and the same jobs
  appear in `GET /api/v1/devices`. The device view and console
  compare each device's reported policy revision with the revision it is offered (`behind`,
  `ahead` or `current`), and the console filter `Policy drift` narrows the device table to
  drifted devices.
- Agent updates: with `-update-url` and `-tuf-root` the agent verifies the repository's
  `root`, `timestamp`, `snapshot` and `targets` metadata — signatures, expiry, rollback and
  downgrade protection, hash and length — and stages this platform's target. `-update-install`
  replaces the binary, runs `-selftest`, and restores the retained previous version when that
  check fails; identity and configuration are not touched. `-service <name>` also restarts the
  agent's service — a systemd unit on Linux, an SCM service the agent runs under on Windows — and
  the restarted build must complete a sync within five minutes: if it fails its self-test, is
  refused as incompatible or never syncs, the retained version is restored and restarted and the
  version and hash that failed is refused from then on (an unreachable server does not trigger a
  rollback). The server is not in the update
  trust path: it neither signs nor approves what the repository publishes yet.
- Agent diagnostics: `cscanner-agent -diag -state-dir <dir>` prints local health, module
  status, queue depth and oldest age, last sync detail, TUF metadata state and installed
  versions as JSON; `-diag-connectivity` adds an operator-requested `/healthz` test.
  `-support-bundle <file>` writes a redacted ZIP whose manifest lists every member and hash;
  no private key, certificate, credential or token is included, and nothing is uploaded
  automatically. The running agent also serves an admin-only local IPC endpoint
  (`/run/cscanner/agent.sock` on Linux, `\\.\pipe\cscanner-agent` on Windows) that
  authenticates the caller; `-diag -diag-ipc` or `-support-bundle <file> -diag-ipc` queries
  it. `-diag-socket <path>` changes the endpoint and `-diag-socket none` disables it.
  `-support-bundle-upload` explicitly uploads a redacted bundle through the local IPC
  endpoint to `POST /api/v1/diag/bundle`; the server stores it at 0600 under
  `<data-dir>/diag-bundles/`. Bundles are never uploaded automatically. The agent also keeps
  a protected append-only log at `<state-dir>/agent-log.jsonl` (0600, rotated at 1 MiB to one
  previous file) with start/stop, health transitions, enrollment, renewal, revocation, policy,
  sync, update, queue pressure and refused local IPC events, redacted like the support bundle.
- Server assessment: an optional patch catalogue (`-catalogue <file>`) resolves
  supersedence, collapses each superseded cluster into the single update that resolves
  it, applies severity with a classification floor, and checks the per-release expected
  build and end-of-support dates. Findings use stable identifiers and are shown in the
  console and `GET /api/v1/devices`; each one records the `catalogue_version` that judged
  it, so a changed verdict on unchanged device data is explained. An incomplete report
  leaves the previous findings in place, and a device with no catalogue baseline is
  reported as `catalogue_gap`, never as patched. `cscanner-server catalogue -catalogue <file>`
  validates a catalogue (refusing a supersedence cycle and a duplicate baseline); with
  `-catalogue-out <file>` it writes the normalized form with the transitively reduced
  supersedence graph and the `superseded_by` inverse and prints the input and output
  SHA-256 so the import can be recorded.

- Vulnerability intelligence: the server ingests NVD CVE API 2.0, CISA KEV, FIRST EPSS and
  repeatable vendor advisory feeds (`-vuln-feeds`, `-vuln-vendor-feed name=url`), stores data in
  `<data-dir>/vuln-intel.json`, refreshes incrementally on a schedule (`-vuln-sync-interval`,
  default 6h), and correlates each device's software and patch inventory against vendor fixed
  versions and NVD CPE ranges. Findings include CVSS, CISA KEV and EPSS enrichment, plus
  lifecycle state: open, resolved, reopened, acknowledged or exception. Operators read feed
  health at `GET /api/v1/admin/vuln-intel`, force a refresh with
  `POST /api/v1/admin/vuln-intel/refresh`, and triage findings with
  `POST /api/v1/admin/findings`; both writes are admin-only and audited. The console shows feed
  health and the actual findings, with forms to acknowledge, accept as an exception or reopen
  a finding. An incomplete endpoint report or an unavailable, failed or
  stale feed marks the assessment incomplete and never clean, and never resolves existing
  findings. Detection tests and fixed acceptance criteria are in `DEVELOPMENT.md` §10
  increment 28.
- Packaging: `packaging/` builds the Windows agent MSI (the service plus its SCM failure
  actions), the Linux agent `.deb` and `.rpm` (the systemd unit with `Restart=on-failure`) and
  the server container image, stamping the release version into each binary. The agent
  packages install and enable the service without starting it, because an endpoint is
  unconfigured and unenrolled until the operator says otherwise.

- Deployment configuration and commands: `cscanner-server -config <server.toml>` reads the
  flat TOML settings documented in `DEPLOYMENT.md` §2, with file → environment → flag
  precedence and strict refusal of unknown keys. `serve` (default), `migrate` and
  `bootstrap-admin` subcommands are available; `bootstrap-admin` writes the first
  administrator and prints a one-time password once.
- Shared store: with `-database-url` (or `CSCANNER_DATABASE_URL`) the server keeps devices,
  enrollment tokens, policy, jobs, releases and rollouts in PostgreSQL through the same
  `store.Backend` contract the JSON document uses. Schema migrations apply automatically on
  open (or with `-migrate`), each decision commits in one transaction, and a database newer
  than the build is refused. Without `-database-url` the single-node JSON document in
  `-data-dir` remains the default, so existing installations upgrade without a database.
  With `-database-url` the audit trail is the append-only `audit_records` table (a trigger
  refuses `UPDATE` and `DELETE`) and vulnerability intelligence is the `vuln_intel` row;
  otherwise they are `<data-dir>/audit/audit.jsonl` and `<data-dir>/vuln-intel.json`. The
  Agent CA, policy signing key and TLS material still live in `-data-dir`.
- Backup and restore: `cscanner-server -backup <archive>` archives the whole data directory —
  the state document, the agent CA, the policy signing key and the TLS material — and
  `-restore` puts it back into an absent or empty directory, refusing links, entries that
  escape the target and a `schema_version` the build does not support. Stored history stays
  bounded per device (log entries, job results, the idempotency ledger).

Not implemented yet, and deliberately not faked: MSIX
packaging (an MSIX service cannot carry the SCM recovery actions and its immutable install
path defeats in-place update — see [`DEVELOPMENT.md`](DEVELOPMENT.md) §10). CScanner assesses
and coordinates; the agent updates only its own verified binary.

```bash
go build ./...
go vet ./...
go test ./...

# management server without enrollment: local development only
go run ./cmd/cscanner-server -addr 127.0.0.1:8443 -data-dir ./cscanner-data

# with enrollment the server serves TLS and requires the issued certificate on sync.
# Without -tls-cert/-tls-key it generates a self-signed development certificate once under
# <data-dir>/tls; a dev-build agent accepts it with -insecure-dev-tls.
printf '{"tokens":[{"token":"dev-enrollment-token-0001","expires_at":"2027-06-01T00:00:00Z"}]}' > tokens.json
read -rs OPERATOR_PASSWORD
printf '%s' "$OPERATOR_PASSWORD" | go run ./cmd/cscanner-server -add-operator alice -users-file ./users.json
go run ./cmd/cscanner-server -addr 127.0.0.1:8443 -data-dir ./cscanner-data \
  -enroll-token-file ./tokens.json -users-file ./users.json

# one collection, enrollment and sync
go run ./cmd/cscanner-agent -server https://127.0.0.1:8443 -insecure-dev-tls \
  -state-dir ./cscanner-agent-state -enroll-token dev-enrollment-token-0001 -once

# the same operator account through the CLI (the password is never an argument)
export CSCANNER_PASSWORD="$OPERATOR_PASSWORD"
go run ./cmd/cscanner-cli -server https://127.0.0.1:8443 -insecure-dev-tls \
  -user alice release list
```

The server refuses to bind a non-loopback address unless both `-enroll-token-file` and
`-users-file` are configured, because otherwise either agent sync or the console would
be open; `-allow-unauthenticated-nonloopback` accepts that exposure explicitly. With them the
console and `GET /api/v1/devices` require an operator account and agent sync requires mutual
TLS and a signed envelope. Accounts are per-operator, carry an `admin` or `viewer` role and may
carry an optional `groups` list that scopes the account to its device groups (device view and
console filtered, device actions limited, fleet-wide views and decisions refused), and an
admin account may carry an optional `actions` list that limits it to the named
administrative actions. See
[`SECURITY.md`](SECURITY.md) §3 for the full authorization rules and what is still missing
before exposing the server.
Behind a reverse proxy, pass its address or CIDR range in `-trusted-proxies` (or
`trusted_proxies` in the file) so the per-source lockout and the audit remote address use the
forwarded client; a peer not in that list never has `X-Forwarded-For` read.

A patch catalogue is optional: pass `-catalogue <file>` to load one. Its shape is the
`patch_entry` and `os_release_baseline` entities of [`ARCHITECTURE.md`](ARCHITECTURE.md)
§6.1, as JSON; [`examples/catalogue.json`](examples/catalogue.json) is a working example you
can assess against before replacing it with vendor data. Without one, every device reports
`catalogue_gap` rather than a verdict.

Enrollment is opt-in and takes two files: `-enroll-token-file` (the single-use tokens, see
[`AGENT_SPEC.md`](AGENT_SPEC.md) §6.5) and `-users-file` (the operator accounts, one of which
must be an `admin`, because an identity that cannot be revoked is not an identity). Both are
required together. An entry in the token file may name a `group`
(`{"token":…,"label":…,"expires_at":…,"group":"ring-1"}`); the device it enrolls starts
in that group. The agent passes `-enroll-token` once; it stores the issued identity at
`0600` in `-state-dir` and reuses it from then on.

Policy is optional and requires enrollment: pass `-policy <file>` to publish a revision, or
`-policy-group <group>=<file>` (repeatable) to publish one for devices in that group. Its
`revision` must be greater than every published revision, fleet-wide or group, it is signed with the Ed25519 key under
`<data-dir>/policy`, and current revisions are served at `GET /api/v1/policy/{revision}` over the same
authenticated transport as sync. The sync response names the revision the device's group is
assigned; devices in no group, or in a group without a policy, get the fleet-wide policy. The agent pinned that key at enrollment, verifies every
revision, and refuses one it cannot verify or that moves backwards. The accepted fields are
listed in [`AGENT_SPEC.md`](AGENT_SPEC.md) §8; unknown fields are refused. Assigning a job with
`POST /api/v1/admin/jobs` also requires enrollment, because it addresses a device identity.

Release builds are produced per product with `-ldflags "-X cscanner/internal/buildinfo.Version=<version>"`
and `CGO_ENABLED=0 GOOS=<windows|linux> GOARCH=<amd64|arm64>`; see
[`DEVELOPMENT.md`](DEVELOPMENT.md) §4 and §8.

Before writing code, read:

- [`ARCHITECTURE.md`](ARCHITECTURE.md) and [`AGENT_SPEC.md`](AGENT_SPEC.md) for the
  intended system and the wire contract.
- [`DEVELOPMENT.md`](DEVELOPMENT.md) for the toolchain and conventions that new code
  must follow.
- [`AGENTS.md`](AGENTS.md) before changing anything; it defines which decisions are fixed
  and what documentation must be updated alongside code.

## 6. Security

Do not open public issues for security defects. Use the private reporting channel described
in [`SECURITY.md`](SECURITY.md). Production signing keys, enrollment secrets and agent
private keys must never be committed to this repository.

## 7. License and branding

CScanner is released under the MIT License; see [`LICENSE`](LICENSE). The same terms cover the
binaries and packages built from this repository, which carry the licence in their metadata
(the RPM `License:` field, the container image's `org.opencontainers.image.licenses` label and
the `.deb` copyright file). Existing contributor attribution is preserved.

The name **CScanner** and the vector mark in `assets/logo.svg` are the project's identity
and must be used consistently in documentation, configuration, package metadata and
release artifacts. The publisher, manufacturer and public-facing maintainer is **Kline**:
the MSI `Manufacturer` names Kline and the `.deb` `Maintainer` is
Kline <pinlocknet@gmail.com> (owner-confirmed 2026-12-21).
