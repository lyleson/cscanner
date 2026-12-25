# CScanner Architecture

Normative design document. Sections marked **MANDATORY** encode permanent project
requirements and may not be weakened without owner approval (see [`AGENTS.md`](AGENTS.md)).

---

## 1. Goals and constraints

**Goals**

- Self-hosted, independent, open-source vulnerability management for Windows and Linux.
- Trustworthy operation in segmented, intermittently connected and air-gapped networks.
- Endpoints that keep producing security value while offline.
- Updates that remain safe even if the management server is fully compromised.

**Constraints**

- The server and agents ship on independent release cycles and must interoperate across a
  documented support window.
- Agents are long-lived services installed with administrator/root privileges on endpoints.
  They are therefore a high-value target and must hold the minimum authority necessary.
- Operators may run the server without internet access; no runtime dependency on a hosted
  service, public CDN or external identity provider is permitted.

## 2. System overview

```
                    ┌─────────────────────────────────────────────┐
                    │            Management network               │
                    │                                             │
  Operator ────────▶│  Web console / API  ──▶  CScanner Server    │──▶ PostgreSQL
                    │                          (Go, single bin)   │
                    │                                 │           │──▶ Object storage
                    │                                 │           │    (packages, exports)
                    └─────────────────────────────────┼───────────┘
                                                      │  agent protocol v1 (mTLS, JSON/HTTPS)
                          ┌───────────────────────────┼───────────────────────────┐
                          │                           │                           │
                    ┌─────▼─────┐               ┌─────▼─────┐               ┌─────▼─────┐
                    │  Agent A  │               │  Agent B  │               │  Agent C  │
                    │ (Windows) │               │  (Linux)  │               │ (offline) │
                    │ local DB  │               │ local DB  │               │ local DB  │
                    └───────────┘               └───────────┘               └───────────┘

  ┌──────────────────────────────────────────────────────────────────────────────────┐
  │ Update distribution plane (separate trust domain)                                │
  │ TUF metadata + signed packages, served by a dumb static origin or removable      │
  │ media. Agents trust the embedded TUF root, not the server that points at it.     │
  └──────────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Components

| Component | Responsibility | Does **not** |
| --- | --- | --- |
| **CScanner Server** | Agent enrollment and identity, inventory and finding storage, policy authoring and assignment, assessment scheduling, update release approval and rollout orchestration, audit log | Sign software releases; execute arbitrary code on endpoints; act as the trust root for updates |
| **Web console** | Operator UI served by the server (static assets + API) | Hold signer keys |
| **CScanner CLI** | Administrative and automation surface over the same API | Bypass authorization or audit |
| **Windows / Linux agent** | Local collection, local assessment, offline queue, sync, self-update | Trust the server for code authenticity; accept unsigned modules |
| **Update repository** | Serves TUF metadata and signed packages (static HTTP origin, object storage, or offline media) | Contain signing keys |
| **Release signing workstation** | Offline/isolated environment holding root, targets, snapshot and timestamp keys | Be reachable from the internet |

### 2.2 Technology choices

| Area | Choice | Rationale |
| --- | --- | --- |
| Server language | Go (static binary) | Single-artifact deployment, straightforward cross-compilation, strong stdlib TLS/HTTP |
| Agent language | Go (CGO-free, static binary) | Same toolchain as server; atomic file replacement and service integration on both platforms |
| Database | PostgreSQL 15+ | Durable relational store, transactional audit, proven at fleet scale |
| Migrations | Embedded, sequential, forward-only | Deterministic upgrades, no external migration tool |
| Object storage | Local filesystem or S3-compatible | Package and export storage, pluggable |
| Update metadata | TUF 1.0.x metadata (root, timestamp, snapshot, targets), verified by the in-tree client in `internal/update` | Standard update security model with no third-party TUF dependency in the agent's trust path; small and reviewable as part of the agent |
| Wire format | JSON over HTTPS, protocol version in path and payload | Debuggable, versionable, easy for third parties |
| Local agent store | SQLite (WAL), bounded | Crash-safe offline queue without a database server |
| Console | Web application served by the server | No separate deployment for operators |

## 3. Trust boundaries

| # | Boundary | Trusted side | Untrusted side | Key controls |
| --- | --- | --- | --- | --- |
| TB1 | Operator ↔ server | Server | Browser session | Authentication, RBAC, CSRF/same-origin, audit log |
| TB2 | Agent ↔ server | Agent's local state | Server-provided work, policy, config | Mutual TLS, per-agent credential, signed policy envelope, schema validation, size/rate limits |
| TB3 | Server ↔ update plane | Agent's embedded TUF root | All network-provided update data | TUF verification, hash and length checks, expiry, rollback/downgrade protection |
| TB4 | Agent ↔ OS | OS kernel and admin | Agent process | Least privilege, protected key storage, no world-writable paths |
| TB5 | Release workstation ↔ repository | Offline signing keys | Repository content | Offline root, key separation, signed metadata only |
| TB6 | Local unprivileged user ↔ agent state | Agent | Local users | File permissions, no secrets readable by non-admin, authenticated local IPC |

**MANDATORY:** TB3 is the reason the update system is not server-trusted. An agent must be
able to update safely when the management server, the web console and the server's database
are all fully attacker-controlled.

## 4. Management server

### 4.1 Internal modules

| Module | Responsibility |
| --- | --- |
| `api` | Versioned HTTP surface, request validation, pagination, rate limits |
| `authn` / `authz` | Session and token authentication, RBAC, per-object authorization, audit hooks |
| `enrollment` | Enrollment tokens, agent identity issuance, revocation, signed CRL publishing |
| `inventory` | Host/software/service/asset records, change history |
| `findings` | Vulnerability findings, deduplication, triage state, exception records |
| `patch` | Patch catalogue, supersedence resolution, expected-build baselines, missing-patch state and remediation status |
| `policy` | Policy documents, schema validation, assignment, versioning, rollout |
| `assessment` | Scan profiles, schedules, job dispatch and result ingestion |
| `rollout` | Update release approval, channels, waves, maintenance windows, progress |
| `audit` | Append-only security-relevant event log |
| `notify` | Outbound notifications (optional integration) |

### 4.2 Request flow (agent sync)

1. TLS handshake with mutual authentication; agent certificate maps to a device identity.
2. `POST /api/v1/sync` with a signed batch: queued inventory, findings, patch state, logs,
   sync metadata.
3. Server validates schema and protocol version, checks idempotency keys, applies the batch
   transactionally, records ingestion in the audit log.
4. Server returns: accepted/rejected item ids, current policy revision, assigned jobs, update
   channel and approved release, next sync interval, server time.

Sync is agent-initiated. The server never opens a connection to an endpoint, which keeps
agents viable behind NAT and firewalls and avoids the server holding remote-execution
authority.

### 4.3 Concurrency and scale

- Ingestion is batched and idempotent, so retries after network failure are safe.
- Policy and rollout state are versioned; agents report the revision they hold, letting the
  server detect drift.
- The server is horizontally scalable behind a load balancer when the database is shared;
  background workers (rollout scheduling, retention, notifications) take a database advisory
  lock so only one instance performs each scheduled task.

### 4.4 Implemented today

This records the gap between the design above and running code, so neither is mistaken for
the other.

- `api`: `POST /api/v1/enroll`, `POST /api/v1/sync`, `POST /api/v1/admin/revoke`,
  `GET /healthz`, `GET /api/v1/devices`, the release and rollout endpoints of §9, and a
  server-rendered console at `/` with no external assets and no script. The console renders the
  fleet, the release decisions and the rollouts: each plan's waves with their targets,
  scheduled start, maintenance window closing time, state, installed count and the update
  failures the devices reported. Both sections read the same views the JSON endpoints return,
  so a page and a script cannot report different wave states. The console also carries plain
  HTML write forms for the actions an operator may take from the page — assigning and
  cancelling a `collect` job, recording a release approval or rejection, triaging a
  vulnerability finding and approving a pending enrollment — and each form posts back to the
  server, where the handler hands it to the same admin API handler with the same role,
  device scope, actions-list check and audit record. Every form carries a per-account token;
  a viewer sees no form, and rollout planning and state changes stay on the API or the CLI.
- `cli` (`cmd/cscanner-cli`): the operator client over the same admin API. `release
  list|approve|reject`, `rollout list|show|plan|halt|resume|cancel`, `device
  group|ungroup|approve|revoke`, `job collect`, `policy drift`, `findings export` and `audit`
  send one request each with the account's
  Basic credentials, so the role check, the audit record and the release and rollout validation are
  the server's, not the client's. It keeps no state and adds no privilege: an action the API
  refuses is refused to the CLI. The password comes from `CSCANNER_PASSWORD` or piped standard
  input, never a flag, and `-json` prints the server's answer unchanged for a script.
- `readyz` / `notify`: `GET /readyz` is open like `/healthz` and reports whether the data
  directory accepts a write, its free space against a floor, and whether a patch catalogue is
  loaded; a store or space failure answers `503`, a missing catalogue answers `200` with the
  status `degraded`. With `-notify-url` the server POSTs one JSON event per failed rollout wave
  update and per device that has not synced for `-notify-silent-after`, retrying a failed
  delivery on the next scan. A revoked device is not reported silent, because its silence is
  the outcome an operator chose; the record of what was delivered lives in memory and is
  pruned to the events the stored state still holds.
- `console auth` (`SECURITY.md` §3.4): per-user operator accounts (`-users-file`) guard the
  console, the device view and the administrative endpoints. Each account has an
  `admin` or `viewer` role and a PBKDF2-HMAC-SHA256 password hash; credentials are presented
  as HTTP Basic, which a browser answers by itself and a script passes with `-u`, and are
  verified in constant time. A `viewer` reads the fleet, an `admin` may also approve a pending
  enrollment, revoke a device and assign work, and a role refusal is `403 forbidden`.
  An enrollment token with `require_approval` leaves its device pending until an admin
  approves it; the identity view shows `pending_approval`, the console marks the device
  pending approval, and sync and renewal refuse it with `device_pending_approval`. `/healthz` stays open for a load
  balancer. There is no session cookie. Read surfaces are GET-only; the console's write forms
  are POSTs back to the same server, each carrying a per-account token (an HMAC of the user
  name keyed with the account's stored PBKDF2 hash) checked before the shared API handler
  runs. A form post with a missing or wrong token is refused with `403 forbidden` and recorded
  as `access.refused`, so another site cannot submit a form with the browser's credentials.
  Verification is bounded for the whole process: one PBKDF2 runs at a time, a request that
  cannot start one within two seconds is answered `503 busy` with `Retry-After` instead of
  being queued behind an unbounded backlog, and a successful verification is reused for sixty
  seconds so a browser's repeated reads do not re-hash. Failures are counted per attempted
  account and per peer address: the fifth consecutive one starts a cooldown of thirty seconds
  that doubles with each further failure to a five-minute cap, during which that account or
  address is answered `429 rate_limited` without hashing anything, even with the right
  password. A success clears both counts, and an attempt during a cooldown does not extend it:
  the lock state is re-checked before a failure is counted, so an attempt already in flight when
  the cooldown began cannot lengthen it either. The counters are a bounded in-memory table, so
  the limit cannot become a permanent lockout.
- `audit`: a refused operator authentication and every administrative decision is appended to
  `<data-dir>/audit/audit.jsonl` with the account, role, target, outcome, remote address and
  request id. A lockout is one record when it starts (`auth.locked`), not one per probe made
  while it holds: the probes are logged, so a refused client cannot fill the trail. A successful read of the fleet is not a record, so the console does not write to
  the file or flush it per page view; the records an investigation needs name the account that
  acted. Records are one JSON object per line written with `O_APPEND` and flushed before the
  call returns; the file only grows, and an action the trail cannot record is refused before
  it is applied. It carries no password, and `-backup` archives it with the rest of the data
  directory. With `-database-url` the trail lives in PostgreSQL instead: the `audit_records`
  table (created by store migration 2) holds the indexed fields and the JSON record, an
  append-only trigger refuses `UPDATE`/`DELETE`, and `pg_dump` backs it up with the fleet. `GET /api/v1/admin/audit` and the console's **Audit trail** section read it
  read-only for either role: the newest records, filtered by `since`, `actor`, `action`,
  `outcome` and `limit`, newest first, with the oldest record the file holds and any line that
  did not parse reported rather than hidden. The read appends nothing. Retention is a rule,
  not a job: the server never deletes, truncates or rewrites a record, so the whole trail is
  there as long as the file is kept; holding a year and shipping a copy off the host is the
  operator's duty (`DEPLOYMENT.md` §5), and archiving or rotating the file is a stop-copy-start
  step that never edits it.
- Ingestion: protocol negotiation, structural validation, idempotency on `item_id`,
  content-addressed inventory deduplication, finding upsert on `source`+`identifier`, and
  out-of-order patch items ignored in favour of the newest `collected_at`. A batch is
  persisted as a unit; a failed write restores the affected device and fails the request.
  The device's patch assessment runs inside that write, so one sync costs one durable
  write and findings cannot be stored without the report they came from.
- `assessment` (§6.1): an optional catalogue file (`-catalogue`) supplies `patch_entry`
  supersedence and `os_release_baseline` floors. A complete patch report is resolved into
  findings with the stable identifiers of §6.1.5 — satisfied set, one finding per cluster,
  severity floor, expected build, end-of-support aggregation — stored apart from the
  agent's own findings and recomputed on read for display. An incomplete report stores no
  verdict and leaves the previous findings in place; a device with no baseline is reported
  as `catalogue_gap`, never as patched.
- `vulnerability intelligence` (`internal/vulnintel`): the server fetches NVD CVE API 2.0,
  CISA KEV, FIRST EPSS and operator-configured vendor advisory feeds on a schedule
  (`-vuln-sync-interval`, default 6h), with incremental NVD `lastMod` windows and
  ETag/Last-Modified conditional requests. Data is stored locally in
  `<data-dir>/vuln-intel.json` (schema 1, atomic, 0600). Each device's inventory and complete
  patch report are correlated against vendor fixed versions (Debian/Ubuntu dpkg order, Red Hat
  RPM order, Microsoft build/KB rules) and NVD CPE ranges. Detected CVEs carry CVSS, CISA KEV
  and EPSS enrichment and a persisted lifecycle: open, resolved (with `resolved_at`), reopened
  with a reopen count, and operator acknowledgement or exception through
  `POST /api/v1/admin/findings` (audited). An incomplete report or an unavailable, failed or
  stale feed marks the assessment incomplete with reasons and never resolves previous findings
  or presents the endpoint as clean. Feed health is served at `GET /api/v1/admin/vuln-intel`,
  forced through `POST /api/v1/admin/vuln-intel/refresh`, and rendered with the actual findings
  in the console. The merged findings of the devices in the account's scope are also served
  read-only at `GET /api/v1/admin/findings/export` as JSON (default) or CSV
  (`?format=csv`), flattened with the device id, group, platform and OS; either role may
  read it, scoped accounts see only their own devices, reading writes no audit record, and
  CSV cells that start like a spreadsheet formula are prefixed with an apostrophe.
- `enrollment` (design in `AGENT_SPEC.md` §4): single-use tokens from an
  operator-supplied file, a persisted Ed25519 agent CA under the data directory, a device id
  the server issues, and a client certificate bound to it. With enrollment configured, a sync
  from an unenrolled or revoked device is refused before any item is applied. Revocation is
  an operator-token endpoint; the token ledger is persisted, so a spent token stays spent
  across restarts. The certificate is enforced on the wire, not merely recorded.
- `transport` (`AGENT_SPEC.md` §5): TLS 1.2 minimum with an operator-supplied server
  certificate (a self-signed certificate is generated once for loopback development). Every
  sync presents the issued client certificate, and every sync body carries an Ed25519
  envelope over method, path, time, nonce and body hash. The server takes the device id from
  the certificate, refuses a body or envelope naming another device, and rejects a timestamp
  outside five minutes or a nonce it has already accepted.
- `collection` (`AGENT_SPEC.md` §6.1, §6.4): Windows reads the build identity, installed
  software and Windows Update Agent state; Linux reads `/etc/os-release`, the kernel release,
  the installed package set from dpkg or rpm and available upgrades from apt or dnf, with the
  reported upgrade scope selected by `-patch-scope` (security by default, all on request).
  Each collector reports its update stack's verdict unchanged, marks a failed or locked query
  incomplete with a bounded reason code, and never installs anything.
- `policy` (`AGENT_SPEC.md` §8): a `-policy <file>` document (fleet-wide) or a
  `-policy-group <group>=<file>` document (one per device group) is validated, signed with the
  server's persisted Ed25519 policy key and published under a revision that must increase over
  every published revision. Sync responses name the revision assigned to that device (its
  group's policy when one is published, otherwise the fleet-wide policy),
  `GET /api/v1/policy/{revision}` serves the signed canonical form of any current revision, and
  the enrollment response pins the policy public key. The agent verifies signature, schema,
  revision ordering and field constraints before applying it; any failure keeps the previous
  revision active and is reported through the queue. Each device in `GET /api/v1/devices`
  also carries a read-only policy drift comparison: `policy_offered_revision` is the revision
  the server offers it and `policy_state` is `current`, `behind`, `ahead`, or `none` when no
  policy is published. The comparison is computed on read from the revision the device last
  reported and the current assignment, so a new publication or a group change shows up
  without another sync.
- `jobs` (`AGENT_SPEC.md` §8.1): an operator-token endpoint assigns one `collect` job with a
  window to one device. Sync dispatches pending work inside its window, the agent runs it at
  most once and queues a result, and the store closes the job only for a result from the device
  it was assigned to. Job state and result are visible in `GET /api/v1/devices`.
- `backup` (`DEPLOYMENT.md` §6): `-backup <archive>` writes the data directory — the document,
  the agent CA, the policy signing key and the TLS material — as one gzip-compressed tar, to a
  temporary file renamed into place, refusing a symbolic link or a non-regular file. `-restore
  <archive>` unpacks into a staging directory and replaces the data directory only when every
  member is a regular file or directory inside the target, the document's `schema_version` is
  supported, and the target is absent or empty. Both exit without serving; the data directory
  is a single unit because the CA and policy key are what agents authenticate and verify with.
- `queue` (agent, `AGENT_SPEC.md` §7): one atomically replaced JSON document in the agent
  state directory holding unsynced inventory, patch, finding, job-result and log items in
  production order with stable `item_id`s. Taking a batch does not remove anything; items
  are deleted only when the sync response accepts them, while rejected items stay with an
  attempt count. At 50 000 items / 256 MiB it prunes low-value logs only; unsynced inventory
  is shed, oldest first, only past 200 000 items / 512 MiB, and findings or patch reports
  never. Over the hard limit it reports `pressure`, stops low-value collection and keeps
  operating if only protected data remains.
  Non-finding data ages out after 90 days by default. The reported queue state is stored
  with the device and exposed in `GET /api/v1/devices`, so pressure is visible to an
  operator rather than only in the agent's own log.
- Server handlers use `store.Backend`. Two implementations exist. `store.Store` is the
  single-node JSON document: one atomically replaced document per server with a
  `schema_version` guard (currently 6). A missing document initializes a new store. An
  existing zero-byte document stops startup to protect enrollment and revocation history.
  Restore a verified backup before restarting. `store.Postgres` is the shared database:
  devices, enrollment tokens, policy (fleet-wide and per-group), jobs, releases and rollouts are rows in their own
  tables, and each decision commits in one transaction with row locks (and advisory locks
  where a channel or token must serialize). Agent-reported payloads (inventory, patch state,
  findings, logs, seen-item ledger) stay JSONB inside the device row, where they are always
  written and read as a unit; indexed columns (channel, group, agent version, last seen)
  are copied out on each write for fleet and rollout queries. The database has its own
  `schema_migrations` ledger: opening the store applies pending migrations under an
  advisory lock, each migration commits with its ledger row, and a database newer than
  the build is refused. Both implementations call the same rules for sync merging, device
  summaries, vulnerability lifecycle and rollout gating, so they cannot disagree. With
  `-database-url` (or `CSCANNER_DATABASE_URL`) the fleet state, the audit trail and the
  vulnerability intelligence document live in PostgreSQL (the `vuln_intel` singleton row,
  created by migration 3, is updated under an advisory lock so several servers cannot lose
  each other's feed results), while the data directory still holds the CA, policy signing key
  and TLS material.
- Operator accounts carry an `admin` or `viewer` role and optional `groups` and `devices`
  lists: an account with either list sees only devices that satisfy its scope and may act
  only on them, a device must satisfy both lists when both are set, and fleet-wide actions
  and views are refused for it (SECURITY.md §3.4). An admin account may also carry an
  optional `actions` list, which limits its administrative actions to the named ones (the
  audit action names of those calls); an action outside the list is refused with `403`
  and recorded. The list is a restriction: a `viewer` still cannot act, and an admin with
  no list keeps every action. Authorization is by role, device scope and action scope;
  there is no per-finding permission model. Operator lockout sources
  and audit remote addresses use the connection peer unless that peer is a configured trusted
  reverse proxy (`-trusted-proxies`), in which case the rightmost untrusted `X-Forwarded-For`
  hop is used. The agent's
  diagnostics, local IPC and support-bundle surface is implemented. A non-loopback bind
  requires both enrollment and operator
  accounts, because otherwise either the agent API or the fleet view would be open;
  `-allow-unauthenticated-nonloopback` accepts that exposure explicitly.

## 5. Agent architecture

Normative detail lives in [`AGENT_SPEC.md`](AGENT_SPEC.md); the shape is:

```
cscanner-agent (one signed service, runs as SYSTEM / root)
├── core        service lifecycle, scheduler, config, local IPC, logging
├── comms       sync client, backoff, transport security, queue flush
├── inventory   software, OS, hardware, services, listening ports
├── vuln        local assessment against delivered content
├── patch       patch level and missing-update assessment
├── config      configuration/benchmark auditing
├── policy      policy fetch, verification, local application
├── diag        health, support bundle generation, connectivity tests
└── update      TUF client, staged install, health check, rollback
```

**As implemented in this build:** the agent ships `core`, `comms`, `inventory`, `patch`,
`config`, `policy`, `diag` and `update`; vulnerability assessment (`vuln`) runs in the
management server from reported inventory and patch state (AGENT_SPEC.md §1).
`config` runs read-only local checks (SSH and file permissions on Linux; firewall, SMBv1,
Guest account, Defender real-time protection and UAC on Windows) and reports `source = config`
findings with stable `CFG:<CHECK>` identifiers (AGENT_SPEC.md §6.6). Policy can disable it
through `modules.config`.

**MANDATORY:** modules are compiled into one binary during the initial release. They are
separately identifiable (namespaced packages, per-module configuration, per-module status
and logs) so that a future signed-module mechanism can be introduced without redesign, but
no independently downloadable executable plugin exists in the initial release.

### 5.1 Agent runtime

| Concern | Design |
| --- | --- |
| Service | Windows service (`SERVICE_AUTO_START`, delayed) / systemd system unit |
| Scheduling | Local scheduler independent of server availability; jittered |
| Privilege | SYSTEM / root, with per-operation least privilege where the OS allows |
| State | SQLite (WAL) in a protected directory; atomic metadata files |
| Identity | Per-agent key pair in OS-protected storage (DPAPI/CNG on Windows; root-only file, TPM-backed where available, on Linux) |
| Comms | Outbound HTTPS only, mTLS, HTTP/2 where available, exponential backoff with jitter and a hard cap |
| Failure | Fail closed on verification, fail safe on collection; never lose findings |

## 6. Data model (core entities)

| Entity | Key fields | Notes |
| --- | --- | --- |
| `device` | id, agent uuid, platform, arch, agent version, protocol version, cert fingerprint, first/last seen, tags, group | Identity survives upgrades; revoked devices are retained for audit |
| `enrollment_token` | id, scope, group, expiry, max uses, created_by | Single-purpose, short-lived, audited |
| `inventory_snapshot` | device id, collected_at, content hash, payload | Content-addressed to deduplicate unchanged collections |
| `software_item` | snapshot ref, name, version, publisher, cpe/purl | Normalised for query and matching |
| `finding` | id, device id, source (vuln/patch/config), identifier, severity, evidence, first_seen, last_seen, state | Stable identifier for deduplication across syncs |
| `patch_state` | device id, kind (`kb`/`package`), os release/build/revision, products, installed, installed_truncated, missing, pending reboot, complete, collected_at | Supersedence is resolved on read against the catalogue, not stored per device |
| `patch_entry` | id, kind, products, classification, severity, cves, supersedes, superseded_by, released_at, catalogue_version | Server-maintained catalogue; the `supersedes` DAG collapses cumulative updates (see §6.1) |
| `os_release_baseline` | os_product, os_release, build_prefix, minimum_build, cycle_at, support_end, track | Expected build floor per release; makes a stale device visible even with no outstanding KB (see §6.1) |
| `policy` | id, revision, schema_version, document, signature, status | Versioned, immutable once published; the document may carry an optional maintenance window (`not_before`, `not_after`) that the agent enforces itself |
| `job` | id, device/group, kind, schedule, window, state, attempts | Retained with outcome for audit |
| `release` | channel, version, sha256, state (approved/rejected), not_before, decided_at, decided_by | The channel's install pointer. Approval is a server decision; authenticity is a TUF decision |
| `rollout` | id, channel, version, sha256, waves (percent, device ids, groups, promote_on_health, starts_after, window), starts_at, state (active/halted/cancelled), created_at, created_by | Narrows the channel's pointer wave by wave; progress and failures are derived from device reports, not stored |
| `device` (group) | device id, group | Set by an admin through `POST /api/v1/admin/device-group`; a wave can target the group by name, and a device cannot set its own |
| `vulnerability_intel` | feed statuses, CVEs (CVSS/KEV/EPSS/CPE), vendor advisories (package/product, fixed versions/build/KBs) | Server-local `<data-dir>/vuln-intel.json`, schema 1; never trusted by or sent to agents |
| `vuln_finding` | device id, CVE, severity, CVSS/EPSS/KEV enrichment, evidence, first/last seen, state (open/resolved/exception), acknowledged, note, resolved_at, reopens | Server-derived per device in `state.json`; lifecycle is preserved across assessments and incomplete never resolves |
| `audit_event` | actor, action, object, before/after digest, timestamp | Append-only |

Local agent tables mirror the subset the agent needs to queue results and hold policy.

### 6.1 Patch assessment model

Patch assessment answers two different questions, and CScanner answers them on different
sides of the trust boundary so that neither side guesses outside its knowledge.

| Question | Answered by | Rationale |
| --- | --- | --- |
| Which updates apply to this device? | The endpoint's own update stack: Windows Update Agent (`IUpdateSearcher`) on Windows, `apt`/`dnf`/`zypper` on Linux | Only the endpoint knows its build, architecture, language packs, installed components and driver state. A server-side reimplementation of applicability is wrong within days of a servicing change. |
| What does a missing update mean? | The server's patch catalogue | KB→CVE mapping, classification, severity, supersedence and end-of-support status are fleet-wide knowledge, maintained once rather than per endpoint. |
| Is the device behind its patch cycle? | The server, from per-release expected-build baselines | A missing-KB list goes quiet once every catalogue entry has been superseded, so a build floor is needed to catch staleness that a KB list hides. |

**MANDATORY:** the agent MUST NOT implement its own applicability logic for OS updates, and
the server MUST NOT recompute applicability from inventory. The agent reports observations;
the server supplies meaning.

#### 6.1.1 Catalogue and supersedence

Windows servicing is cumulative: each month's cumulative update supersedes the previous
month's, and it also supersedes the individual component and servicing-stack updates it
bundles. A device that installs only cumulative updates therefore never installs most
historical KBs individually, and a naive "installed set minus applicable set" comparison
reports a fully patched server as missing dozens of patches. The catalogue carries the
supersedence graph precisely to prevent that.

`patch_entry` is maintained by the server as reviewable data, stamped with a
`catalogue_version` that is recorded on every assessment so a historical verdict can be
explained later. Importing vendor data must be auditable; nothing about the catalogue is
signed or trusted by the agent, because the agent makes no decision from it.

`supersedes` forms a DAG, transitively reduced at import so the graph stays small and
queries stay cheap. `superseded_by` is the maintained inverse, used when answering "what
resolves this finding?" without a graph walk at request time. `cscanner-server catalogue
-catalogue <file> [-catalogue-out <file>]` is the import tool: it validates the file
(refusing a cycle in the supersedence graph and a duplicate baseline), writes the canonical
form with the transitively reduced graph and the `superseded_by` inverse, and prints the
input and output SHA-256 so the import can be recorded.

#### 6.1.2 Resolution rules

**MANDATORY.** An assessment must apply these rules, in this order:

1. **Satisfied set** — the transitive closure of everything reachable through `supersedes`
   from the installed set. An installed successor satisfies its ancestors.
2. **Outstanding updates** — applicable to the device's release and product scope, and not in
   the satisfied set.
3. **Cluster** — group outstanding updates by connected component of the supersedence DAG.
4. **One finding per cluster** — `identifier` is the update that actually resolves the
   cluster; the superseded chain travels in `evidence.superseded_chain` (comma-separated,
   ascending). One remediation step, one finding: never one finding per superseded KB.
5. **Severity** — the maximum severity among the cluster's mapped CVEs, with a floor from the
   update's classification (`critical`/`important` security classifications cannot be
   downgraded by a missing CVSS score). Severity is never summed across a chain.

#### 6.1.3 Per-release expected-build baseline

Each supported release has a baseline row: the build number and the lowest revision (`UBR`
on Windows, kernel/package revision on Linux) expected after the current patch cycle, the
cycle date, the vendor end-of-support date and the servicing track (LTSC, SAC, distro
channel). Assessment compares the reported build against the floor:

- **Below the floor** → a `patch_cycle_missed` finding whose identifier is the expected
  build and whose severity comes from policy, not from a CVE. This fires even when every
  catalogue update is satisfied — exactly the case a KB-only view gets wrong.
- **Past `support_end`** → an `os_end_of_life` finding, and the device's individual
  missing-CVE findings are aggregated into one `os_unsupported_unpatched` finding. An
  unsupported OS is the actionable fact; enumerating hundreds of CVEs on it buries that fact
  behind noise an operator cannot act on.
- **No baseline row** → a `catalogue_gap` notice. The server MUST NOT invent a floor, and MUST
  NOT report the device as patched when it cannot evaluate it.

#### 6.1.4 Incomplete assessment is not a clean assessment

A patch item carries `complete` and, when false, `incomplete_reasons`. A failed or partial
update search (WUA error, locked package manager, timeout) MUST be reported as such, and the
server MUST retain the previous findings for that device instead of resolving them. "No
missing updates" and "could not be assessed" are different states with opposite operational
meaning; conflating them is the failure mode that makes a vulnerability platform quietly
wrong.

#### 6.1.5 Stable identifiers

Findings from patch assessment use a namespaced identifier so that a monthly catalogue
refresh updates `last_seen` rather than churning finding ids and losing triage state:

| Finding | Identifier |
| --- | --- |
| Outstanding update cluster | `KB:<kb>` or `PKG:<name>` (the resolving update) |
| Patch cycle missed | `BASELINE:<os_release>:<cycle>` |
| Unsupported OS | `EOL:<os_release>` |

The server deduplicates patch findings on `(device, source=patch, identifier)`, the same
stable-identifier rule that applies to every other source. Every generated finding also
carries `evidence.catalogue_version`, the catalogue revision that judged it, so a verdict
that changes on unchanged device data is attributable to the data rather than the device
(`COMPATIBILITY.md` §4.1).

#### 6.1.6 Boundaries

CScanner assesses and coordinates; it does not install OS updates, and this model adds no
installation path (see §12). Remediation remains with the OS update mechanism or the
operator. The catalogue and baselines are server-side data with no code-execution reach, so
they cross no trust boundary; a compromised server can misreport patch state, which is the
already-accepted consequence of server compromise (see `THREAT_MODEL.md` §3, TB2).

## 7. Offline-first operation

**MANDATORY behaviours** (detailed in `AGENT_SPEC.md` §7):

- Collection, assessment, patch and configuration records are produced on local schedules
  and written to the local queue whether or not the server is reachable.
- Timestamps and device identity are captured at production time, not at sync time, so
  ordering and provenance survive delays.
- The queue is durable, bounded and has an explicit pressure policy that never silently
  drops security findings; when the hard limit is reached the agent escalates locally
  (health state, local log, event surfaced on next sync) instead of discarding data.
- Sync is resumable and idempotent: each queued item carries a stable client-generated id,
  so duplicate submissions after a timeout collapse on the server.
- On reconnection the agent authenticates, flushes in batches in production order where
  possible, reports synchronisation status, retrieves approved configuration changes and
  checks for approved updates.

## 8. Trusted update architecture

**MANDATORY.** The update system follows The Update Framework (TUF): its roles, signed
metadata and verification rules are required, with the verification implemented in-tree by the
agent's update client (`internal/update`) rather than a third-party TUF library (§2.2). The
client's verification paths are security-sensitive and require review like any other trust
boundary code.

### 8.1 Roles and keys

| Role | Signing | Location | Notes |
| --- | --- | --- | --- |
| `root` | Offline | Air-gapped workstation / HSM | Trust anchor; rotated with threshold signing |
| `targets` | Offline | Air-gapped workstation / HSM | Signs the release manifest of packages |
| `snapshot` | Online-capable but isolated from server | Release infrastructure | Signs snapshot metadata |
| `timestamp` | Online | Release infrastructure | Short expiry; frequent re-signing |

- The management server holds **no** TUF signing key.
- The server stores a release's *approval* state and the *pointer* to a signed metadata
  version; it cannot mint trust. If the pointer is malicious, agents reject the result.
- Root and targets keys are threshold-signed (e.g. 2-of-3) and kept offline. Online keys are
  restricted to snapshot/timestamp so their compromise degrades freshness, not authenticity.

### 8.2 Agent verification pipeline

1. Load the embedded trusted root; fetch `root.json` chain and verify up to the trusted root.
2. Verify `timestamp.json` (expiry, version ≥ cached) and `snapshot.json` (hash pins).
3. Verify `targets.json` (expiry, version ≥ cached) and select the target for
   `product` + `platform` + `architecture` + `channel`.
4. Enforce **rollback protection** (metadata version must not decrease),
   **downgrade protection** (package version must be ≥ installed, except an authorised
   recovery path — the installed version comes from the running build or from the recorded
   install, and a recorded install only counts while the binary on disk still hashes to
   it), and metadata **expiry**.
5. Check **compatibility**: target's declared `min_protocol`, `max_protocol`, `min_server` if
   relevant, OS constraints, architecture and installer requirements.
6. Download the package, verify length and hashes against `targets.json`, then verify the
   package's own detached signature with an agent-embedded release key.
7. Only then install.

Any failure aborts the update, logs an audit event and preserves the current installation.

### 8.3 Release flow

```
build (reproducible) → test → package+sign (targets key, offline) →
publish metadata to update origin → record release + metadata version in server →
administrator approves release and channel → rollout waves → agents verify and install →
progress and failures reported back
```

## 9. Agent update, rollout and recovery

**MANDATORY capabilities:** update one agent, a selection, a group, all compatible agents;
schedule; maintenance windows; release channels; approve/reject; monitor progress; review
failures; canary and staged deployments.

Installation model (per platform):

| Step | Windows | Linux |
| --- | --- | --- |
| Stage | Download to protected staging dir, verify | Same |
| Prepare | Stop service, snapshot current binary+config to `versions/<ver>` | Same |
| Replace | Atomic rename of verified binary/service files | Atomic rename (same filesystem) |
| Start | Start service, run health check | Same |
| Verify | Health check within window: service running, `selftest` OK, sync attempt succeeds | Same |
| Commit | Mark version active, prune old versions beyond retention | Same |
| Rollback | On health failure, restore previous version atomically, restart, log recovery event | Same |

**As implemented:** stage, replace, self-test and rollback are in place for every platform
(`AGENT_SPEC.md` §9). `-service <name>` adds the *Start* step: on Linux the agent restarts its systemd unit, and on
Windows it runs under the SCM through a service wrapper and restarts the service through a
detached copy of the binary (the SCM ends the agent's process to stop the service, so only a
process outside it can start the service again), so the new build takes over instead of waiting
for an operator. The restarted build
records its first start and must complete a sync within five minutes; the first success commits
the version, and a build that fails its self-test, is refused as incompatible or never syncs has
the retained version restored and restarted, with the version and hash that failed refused from
then on so the endpoint cannot loop through the same bad build. An unreachable server does not
trigger a rollback.

The release an operator approved for a channel is the pointer an agent installs: the sync
response names the version and the package's SHA-256, and a verified target that is not exactly
that release is refused with `release_not_approved` before it is downloaded. Approval is a
server decision and authenticity remains a TUF decision, so the management server can withhold
a release but cannot ship one — the property AGENTS.md §2.4 requires.

Rolling a release out is a server-side plan: waves taken one after another, each with a start
offset, an optional maintenance window that ends it, and a set of devices. A wave selects its devices by id, by the group an
operator put them in, or by a share of the channel placed by a stable hash; an explicit
selection decides before the share, so a wave can be a canary of named endpoints, a ring, or
part of the fleet that nobody has to name. The sync response offers the release only to the
devices whose wave has started, so the fleet moves in stages and an agent cannot tell a rollout
from a late approval. A wave can also end: it carries a maintenance window measured from its
start, and once that window closes the wave stops offering the release, so an endpoint that was
offline through its window waits for the next plan instead of installing at any hour. Waves
start in order and their windows do not overlap, so the fleet sees one stage at a time. A plan takes the release from the channel's approval rather than naming
one, so it can delay an approved release but never substitute one, and a plan for a release the
channel no longer offers gates nothing. A wave can also promote on health: its window opens
only once the wave before it has completed a device with no failure, so a canary that fails
stops the plan instead of the next wave inheriting it, and a wave that reached no device — a
group that emptied, say — promotes nothing. Progress is counted from what the agents
report — the version they run, and the update errors they logged since their wave opened — and
an operator can halt a plan, which withholds the release from the whole channel, resume it, or
cancel it, which returns the channel to its pointer. A group is the server's record, so a
device cannot move itself into a wave.

Identity, enrollment credential and configuration are stored outside the replaced files and
survive upgrades. A failed update must never leave an endpoint with a broken agent: if
automatic rollback also fails, the agent preserves its state, records a recovery log, and
the server surfaces the endpoint as requiring administrator-controlled recovery.

## 10. Compatibility and versioning

Five independent version axes are tracked and enforced (see
[`COMPATIBILITY.md`](COMPATIBILITY.md)):

1. Management server version
2. Windows agent version
3. Linux agent version
4. Agent protocol version (`/api/v1/...`, payload `protocol`)
5. Policy schema version and update metadata version (TUF spec version)

Rules:

- The server accepts every protocol version in its documented support window and returns a
  structured `incompatible_agent` response with the reason and required action for anything
  outside it. It never silently ignores an unknown agent.
- New server features are additive; removals require a deprecation cycle documented in
  `UPGRADE.md`.
- A new agent must remain compatible with all supported server versions.

## 11. Observability and audit

- Server: structured JSON logs, request ids, metrics (sync latency, queue depth per agent,
  ingestion failures, rollout progress), health endpoints.
- Agent: rotating local logs, a protected append-only JSON-lines log at
  `<state-dir>/agent-log.jsonl` (0600, bounded rotation, redacted) for lifecycle, security,
  policy, sync, update and pressure events, module-scoped status, support bundle for
  diagnostics, sync status and queue depth reported to the server.
- Audit: every security-relevant action (enrollment, revocation, policy publish, release
  approval, rollout change, key rotation, authentication failure) is recorded with actor,
  object and outcome, and is append-only.

## 12. Non-goals (initial release)

- Independently downloadable executable plugins/modules.
- Arbitrary remote command execution on endpoints from the server.
- Hosted SaaS operation or multi-tenant public offering.
- Agent-to-agent communication.
- Replacing the OS patch management mechanism; CScanner reports and coordinates, it does not
  silently install OS updates.
- Implementing its own OS update applicability logic; the endpoint's update stack is
  authoritative for what applies (§6.1).
