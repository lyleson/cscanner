# Changelog

CScanner published its laboratory release `0.2.0-alpha.1` (production target `1.0.0`) as
GitHub prereleases on 2026-12-21, with the owner's explicit approval.
Publisher, manufacturer and public-facing maintainer: **Kline**; the maintainer email is
pinlocknet@gmail.com (owner-confirmed 2026-12-21 for builds after the `0.2.0-alpha.1`
release; those published packages keep `Maintainer: Kline` without the email). Unsigned
laboratory packages are approved for controlled testing and
trusted signing is deferred to production. `DEVELOPMENT.md` §10 records the owner decisions
and what remains for a production release. The `0.3.0-alpha.1` GitHub prereleases were published on
2026-12-22 with the owner's explicit approval. The `0.4.0-alpha.1` GitHub prereleases were published on
2026-12-24 with the owner's explicit approval. The `0.4.0-alpha.2` GitHub prereleases were published on 2026-12-24 with the owner's explicit approval. The `0.4.0-alpha.3` GitHub prereleases were published on 2026-12-24 with the owner's explicit approval. The `0.4.0-alpha.4` GitHub prereleases were published on 2026-12-24 with the owner's explicit approval. The `0.4.0-alpha.5` GitHub prereleases were published on 2026-12-25 with the owner's explicit approval (see below).
New public releases still need the owner's
explicit approval.

## Unreleased (after 0.4.0-alpha.5)

### Agent-side maintenance windows (increment 61)

- Policy schema 1 gains an optional `maintenance_window` with `not_before` and `not_after`
  (RFC 3339 UTC, `not_before <= not_after`). The field is additive within schema 1: an older
  agent that does not know it refuses the whole document (fail closed, previous revision stays
  active).
- The agent applies the window on policy activation and clears it when a later revision omits
  it. A job is skipped while the policy window is closed; an update is not checked for or
  installed before the update directive's `not_before` or outside the policy window, and a
  blocked update is reported once as `blocked(window)`. Automatic collection continues outside
  the window. Agent protocol stays v1; server state schema stays 6 and policy schema stays 1;
  no server, protocol or storage changes.

## Laboratory release 0.4.0-alpha.5 (published as GitHub prereleases, 2026-12-25)

Release `0.4.0-alpha.5` is the laboratory release after `0.4.0-alpha.4`. It ships the three
products together for controlled testing and adds increment 60: console write actions for
jobs, approvals and triage. Agent protocol stays v1, server state schema stays 6 and policy
schema stays 1; the change is additive. MSI ProductVersion maps `0.4.0-alpha.5` to
`0.4.0.5`; RPM Version maps it to `0.4.0~alpha.5`; Debian and the server image tag keep
`0.4.0-alpha.5`. Unsigned laboratory build; trusted signing is still deferred to production.
- Published with owner approval as three prereleases on the tags `server-v0.4.0-alpha.5`,
  `win-agent-v0.4.0-alpha.5` and `linux-agent-v0.4.0-alpha.5`, all at commit `c25b7d7`.
  Assets are the exact unsigned CI bytes from workflow run 51744860054: the workflow artifact
  zips, the MSI, `.deb`, `.rpm`, `RELEASE.txt`, `SHA256SUMS` (27 entries) and the acceptance
  evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the RPM bytes and
  the artifact zip keep the original name. Nothing is signed.

### Console write actions (increment 60)

- The console at `/` now carries plain HTML write forms (no script) for the actions an
  operator may take from the page: assigning and cancelling a `collect` job, approving or
  rejecting a release, acknowledging, accepting as an exception or reopening a vulnerability
  finding, and approving a pending enrollment. Each form posts to `/console/jobs`,
  `/console/jobs/cancel`, `/console/releases`, `/console/findings` or
  `/console/device-approve` on the same server, and the handler hands it to the same admin API
  handler, so validation, role, device scope, actions-list check and audit records are the
  API's own. Forms appear only for accounts whose role, scope and actions list allow the
  action; a viewer sees none.
- Every form carries a per-account token (an HMAC of the user name keyed with the stored
  PBKDF2 hash). A form post with a missing or wrong token is refused with `403 forbidden` and
  recorded as `access.refused` before any action runs. The console CSP allows form submission
  only to this server (`form-action 'self'`). Rollout planning and state changes stay on the
  API or CLI.
- No agent protocol, policy schema, server state schema or PostgreSQL schema change.
- Documented in `ARCHITECTURE.md` §4.4, `SECURITY.md` §3.4, `THREAT_MODEL.md` TB1,
  `AGENT_SPEC.md`, `README.md`, `DEPLOYMENT.md`, `COMPATIBILITY.md` §4.10 and `DEVELOPMENT.md`.

## Laboratory release 0.4.0-alpha.4 (published as GitHub prereleases, 2026-12-24)

Release `0.4.0-alpha.4` is the laboratory release after `0.4.0-alpha.3`. It ships the three
products together for controlled testing and adds increment 59: per-action scope for
operator accounts. Agent protocol stays v1, server state schema stays 6 and policy schema
stays 1; the change is additive. MSI ProductVersion maps `0.4.0-alpha.4` to `0.4.0.4`; RPM
Version maps it to `0.4.0~alpha.4`; Debian and the server image tag keep
`0.4.0-alpha.4`. Unsigned laboratory build; trusted signing is still deferred to production.
- Published with owner approval as three prereleases on the tags `server-v0.4.0-alpha.4`,
  `win-agent-v0.4.0-alpha.4` and `linux-agent-v0.4.0-alpha.4`, all at commit `d5d816b`.
  Assets are the exact unsigned CI bytes from workflow run 51557341826: the workflow artifact
  zips, the MSI, `.deb`, `.rpm`, `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance
  evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the RPM bytes and
  the artifact zip keep the original name. Nothing is signed.

### Per-action operator account scope (increment 59)

- An admin account in `users.json` may carry an optional `actions` list naming the
  administrative actions it may take. The names are the audit action names of those calls
  (`device.revoke`, `device.approve`, `device.group`, `job.assign`, `job.cancel`,
  `finding.triage`, `release.approve`, `release.reject`, `rollout.start`, `rollout.halt`,
  `rollout.resume`, `rollout.cancel`, `vuln_intel.refresh`). An action outside the list is
  refused with `403 forbidden` and recorded under the attempted action with the reason.
  Unknown or duplicate names are refused at load. The list is a restriction and never
  grants an action to a `viewer`; an admin with no list keeps every action.
- Documented in `SECURITY.md` §3.4, `ARCHITECTURE.md` §4.4, `DEPLOYMENT.md`, `README.md`,
  `COMPATIBILITY.md` §4.9 and `DEVELOPMENT.md`.

## Laboratory release 0.4.0-alpha.3 (published as GitHub prereleases, 2026-12-24)

Release `0.4.0-alpha.3` is the laboratory release after `0.4.0-alpha.2`. It ships the three
products together for controlled testing and adds increment 58: the read-only findings
export over the API and the CLI. Agent protocol stays v1, server state schema stays 6 and
policy schema stays 1; the change is additive and read-only. MSI ProductVersion maps
`0.4.0-alpha.3` to `0.4.0.3`; RPM Version maps it to `0.4.0~alpha.3`; Debian and the server
image tag keep `0.4.0-alpha.3`. Unsigned laboratory build; trusted signing is still
deferred to production.
- Published with owner approval as three prereleases on the tags `server-v0.4.0-alpha.3`,
  `win-agent-v0.4.0-alpha.3` and `linux-agent-v0.4.0-alpha.3`, all at commit `d9a062f`.
  Assets are the exact unsigned CI bytes from workflow run 51549729769: the workflow artifact
  zips, the MSI, `.deb`, `.rpm`, `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance
  evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the RPM bytes and
  the artifact zip keep the original name. Nothing is signed.

### Findings export (increment 58, after 0.4.0-alpha.2)

- Added the read-only findings export `GET /api/v1/admin/findings/export`: the merged
  findings of every device in the account's scope (agent findings, patch assessment and
  vulnerability assessment), flattened with `device_id`, group, platform and OS. `format=json`
  (the default) returns the API shape; `format=csv` returns the same rows as CSV with a stable
  header. Both roles may read it, scoped accounts see only their own devices, and reading it
  writes no audit record. CSV cells that a spreadsheet would evaluate as a formula are
  prefixed with an apostrophe.
- `cscanner-cli findings export [-format json|csv]` prints the same export.
- Documented in `ARCHITECTURE.md`, `AGENT_SPEC.md`, `COMPATIBILITY.md` §4.8, `DEVELOPMENT.md`
  and `README.md`.

The earlier laboratory tags `server-v0.1.0-alpha.1`, `win-agent-v0.1.0-alpha.1` and
`linux-agent-v0.1.0-alpha.1` are pushed to `origin` and remain unchanged; no GitHub release
exists for `0.1.0-alpha.1`.

## Laboratory release 0.4.0-alpha.2 (published as GitHub prereleases, 2026-12-24)

Release `0.4.0-alpha.2` is the laboratory release after `0.4.0-alpha.1`. It ships the three
products together for controlled testing and adds increment 57: the read-only policy drift
view in the device view, the console and the CLI. Agent protocol stays v1, server state
schema stays 6 and policy schema stays 1; the change is additive and read-only. MSI
ProductVersion maps `0.4.0-alpha.2` to `0.4.0.2`; RPM Version maps it to
`0.4.0~alpha.2`; Debian and the server image tag keep `0.4.0-alpha.2`. Unsigned laboratory
build; trusted signing is still deferred to production.
- Published with owner approval as three prereleases on the tags `server-v0.4.0-alpha.2`,
  `win-agent-v0.4.0-alpha.2` and `linux-agent-v0.4.0-alpha.2`, all at commit `f93fe2b`.
  Assets are the exact unsigned CI bytes from workflow run 51539263509: the workflow artifact
  zips, the MSI, `.deb`, `.rpm`, `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance
  evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the RPM bytes and
  the artifact zip keep the original name. Nothing is signed.

### Policy drift view (increment 57, after 0.4.0-alpha.1)

- Compare the policy revision each device last reported holding with the revision the
  server offers it. `GET /api/v1/devices` carries the result as additive fields
  `policy_state` (`current`, `behind`, `ahead`, or `none` when no policy is published) and
  `policy_offered_revision` (omitted when there is nothing to offer), computed on read so a
  new policy publication or a device group move is visible without another sync.
- The read-only console adds a Policy column to the device table and a `Policy drift`
  filter; `cscanner-cli policy drift` prints the same drifted devices. Both are reads and
  write no audit record.
- Updated `ARCHITECTURE.md` (§4.4), `AGENT_SPEC.md` (§8, §9), `COMPATIBILITY.md` (§4.7),
  `DEVELOPMENT.md` and `README.md`.

## Laboratory release 0.4.0-alpha.1 (published as GitHub prereleases, 2026-12-24)

Release `0.4.0-alpha.1` is the laboratory release after `0.3.0-alpha.1`. It ships the three
products together for controlled testing and adds increments 36 to 56: job expiry and
cancellation, catalogue import tooling, group-scoped enrollment tokens, the protected
append-only agent log, reverse-proxy-aware operator lockout, PostgreSQL audit trail and
vulnerability intelligence, the certificate revocation list, enrollment approval, group and
device scoped accounts, the heartbeat and update channel endpoints, TUF root rotation
thresholds, agent clock-skew detection, queue removal counters, the development TUF
repository tool, group-targeted policy assignment, the console policy view and the
read-only configuration auditing module. Agent protocol stays v1, server state schema is 6
(migrating 1-5 documents on open), and policy schema 1 adds the optional `modules.config`
switch. MSI ProductVersion maps `0.4.0-alpha.1` to `0.4.0.1`; RPM Version maps it to
`0.4.0~alpha.1`; Debian and the server image tag keep `0.4.0-alpha.1`. Unsigned laboratory
build; trusted signing is still deferred to production.
- Published with owner approval as three prereleases on the tags `server-v0.4.0-alpha.1`,
  `win-agent-v0.4.0-alpha.1` and `linux-agent-v0.4.0-alpha.1`, all at commit `e673113`.
  Assets are the exact unsigned CI bytes from workflow run 51488337580: the workflow artifact
  zips, the MSI, `.deb`, `.rpm`, `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance
  evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the RPM bytes and
  the artifact zip keep the original name. Nothing is signed.

### Configuration auditing (increment 56, after 0.3.0-alpha.1)

- Added the `config` module: read-only local checks reported as `source = config` findings
  with stable identifiers `CFG:<CHECK>` and the existing finding schema. A failed check is
  `open`, a passed check is `resolved`; checks that cannot be evaluated are omitted.
  Linux checks SSH root login, password authentication, empty passwords and the permissions
  of `/etc/ssh/sshd_config`, `/etc/shadow` and `/etc/passwd`. Windows checks firewall
  profiles, SMBv1, the Guest account, Defender real-time protection and UAC.
- Policy schema 1 gains the optional `modules.config` switch (additive; older agents refuse
  a document naming it and keep their previous revision). `-diag` reports the `config`
  module. No wire type or server state schema changes.
- Updated `AGENT_SPEC.md` (§1, §6.6, §7, §8, §10), `ARCHITECTURE.md` (§5),
  `COMPATIBILITY.md` (§4.6), `DEVELOPMENT.md` and `README.md`.

### Job expiry and cancellation (increment 36, after 0.3.0-alpha.1)

- Added automatic job expiry: a pending job whose window closes (`not_after`, or `deadline`
  when `not_after` is omitted) without a result becomes `expired` on a periodic sweep. A late
  result is refused with `job_already_completed` and the job is recorded as expired.
- Added `POST /api/v1/admin/jobs/{id}/cancel` for an admin to cancel a pending job, audited as
  `job.cancel`. An already completed, expired or cancelled job is refused with `409`, and an
  unknown id answers `404 unknown_job`. Neither `cancelled` nor `expired` is dispatched again.
- Added `cscanner-cli job cancel [-reason TEXT] <job-id>`.
- Updated `AGENT_SPEC.md` (§8.1), `COMPATIBILITY.md`, `ARCHITECTURE.md`, `DEVELOPMENT.md` and
  `README.md`.

### Catalogue import and validation (increment 37, after 0.3.0-alpha.1)

- The catalogue loader now refuses a supersedence cycle and a duplicate baseline row.
- Added `cscanner-server catalogue -catalogue <file>` to validate a catalogue and, with
  `-catalogue-out <file>`, write the normalized form atomically: transitively reduced
  supersedence graph, maintained `superseded_by` inverse, sorted entries and baselines.
  It prints the input and output SHA-256 hashes so the import can be recorded.
- Normalized `examples/catalogue.json` with the new command.
- Updated `ARCHITECTURE.md` (§6.1.1, §4), `DEPLOYMENT.md`, `DEVELOPMENT.md` and `README.md`.

### Group-scoped enrollment tokens (increment 38, after 0.3.0-alpha.1)

- An enrollment token entry may carry an optional `group`. The device it enrolls starts in
  that group in the same write that spends the token, so a rollout wave can target it by
  name from the first sync. The agent cannot choose its group.
- An invalid group name in the token file is refused at load, and the token file decoder
  still rejects unknown fields.
- Updated `AGENT_SPEC.md` (§4.2), `THREAT_MODEL.md` (TB6), `DEPLOYMENT.md`, `DEVELOPMENT.md`
  and `README.md`.

### Protected append-only agent log (increment 39, after 0.3.0-alpha.1)

- Added `<state-dir>/agent-log.jsonl` (mode 0600, state directory 0700): one redacted JSON
  record per line for agent start/stop, sync health transitions, enrollment and renewal,
  revocation, policy accept/reject, sync attempts and results with rejected item codes,
  updates, queue pressure and evictions, and refused local IPC callers. Rotation to
  `agent-log.jsonl.1` at 1 MiB bounds retention to two files, and a write failure never
  breaks sync or update work.
- Updated `AGENT_SPEC.md` (§11), `ARCHITECTURE.md`, `DEVELOPMENT.md` and `README.md`.

### Reverse-proxy-aware operator lockout (increment 40, after 0.3.0-alpha.1)

- Added `-trusted-proxies` (config key `trusted_proxies`, comma-separated IPs or CIDR ranges).
  When the direct peer is in that list, the operator per-source lockout bucket and the audit
  remote address use the rightmost untrusted `X-Forwarded-For` hop; an unlisted peer never has
  the header read and a malformed chain falls back to the peer. Invalid entries refuse server
  startup.
- Updated `SECURITY.md` (§3.4), `THREAT_MODEL.md` (TB4), `DEPLOYMENT.md`, `ARCHITECTURE.md`,
  `DEVELOPMENT.md` and `README.md`.

### PostgreSQL audit trail (increment 41, after 0.3.0-alpha.1)

- With `-database-url` the audit trail is now the PostgreSQL `audit_records` table instead of a
  file on one host: store migration 2 creates it with an append-only trigger that refuses
  `UPDATE` and `DELETE`, every append commits before returning, and reads use the same
  filters and limits. The trail covers every server sharing the database and is backed up by
  `pg_dump`; the JSON store keeps `<data-dir>/audit/audit.jsonl`.
- Updated `ARCHITECTURE.md`, `SECURITY.md` (§3.4), `DEPLOYMENT.md`, `DEVELOPMENT.md` and
  `README.md`.

### PostgreSQL vulnerability intelligence (increment 42, after 0.3.0-alpha.1)

- With `-database-url` the vulnerability intelligence document is now the `vuln_intel`
  singleton row in PostgreSQL (store migration 3) instead of a file on one host. Reads reload
  the committed row; feed and configuration changes reload, merge and write back in one
  transaction under an advisory lock, so several servers can refresh feeds without losing
  each other's records. `pg_dump` backs it up with the fleet; the JSON store keeps
  `<data-dir>/vuln-intel.json`.
- Updated `ARCHITECTURE.md`, `DEPLOYMENT.md`, `DEVELOPMENT.md` and `README.md`.

### Certificate revocation list (increment 43, after 0.3.0-alpha.1)

- Added `GET /api/v1/pki/crl`, returning a DER X.509 CRL signed by the Agent CA with the
  serials and revocation times of revoked device certificates (valid seven days, sorted by
  serial, no device ids or tokens, public by design). Without enrollment the endpoint answers
  `501 not_implemented`. Server-side refusal of a revoked identity on every request remains
  the primary enforcement; OCSP is not provided.
- Updated `AGENT_SPEC.md` (§4.3), `THREAT_MODEL.md` (TB6), `COMPATIBILITY.md` (§4.2),
  `ARCHITECTURE.md`, `DEVELOPMENT.md` and `README.md`.

### Enrollment approval and review queue (increment 44, after 0.3.0-alpha.1)

- An enrollment token may set `require_approval`. Its device is enrolled and its identity
  recorded, but sync and renewal are refused with `403 device_pending_approval` until an admin
  approves it through `POST /api/v1/admin/device-approve` (audited as `device.approve`). A
  viewer is refused with `403 forbidden`; revoking the pending identity rejects it, and a
  revoked device cannot be approved. The device view shows `pending_approval` and `approved_at`.
- Added `cscanner-cli device approve <device-id>`. The device view exposes
  `identity.pending_approval` and `approved_at`, and the console marks a pending device.
- Updated `AGENT_SPEC.md` (§4.2, §4.3, §6.5, §12), `THREAT_MODEL.md` (TB6), `SECURITY.md`
  (§3.4), `COMPATIBILITY.md`, `ARCHITECTURE.md`, `DEPLOYMENT.md`, `README.md` and
  `DEVELOPMENT.md`.

### Console policy view (increment 55, after 0.3.0-alpha.1)

- The read-only console now has a **Policy** section listing the published policy assignments
  (fleet-wide and per device group) with revision, schema version and publish time. It is
  hidden from scoped accounts with the other fleet-wide sections.
- Added `store.Backend.PolicyAssignments`, implemented by the JSON store and PostgreSQL.
- README and `AGENT_SPEC.md` §9 now state that the console renders policy assignments while
  jobs remain API-only.

### Documentation: configuration auditing status (increment 54, after 0.3.0-alpha.1)

- Corrected `AGENT_SPEC.md` (§1, §7) and `ARCHITECTURE.md` (§5) to state what this build
  implements: the `config` module is not implemented yet, policy accepts only `inventory` and
  `patch`, and vulnerability assessment runs on the management server. Corrected the stale
  `internal/agent` package comment that called the rollout unimplemented.

### Group-targeted policy assignment (increment 53, after 0.3.0-alpha.1)

- Added `-policy-group <group>=<file>` (repeatable; `policy_group` in the configuration file) to
  publish a signed policy revision for one device group. A device in that group is offered the
  group policy in its sync response; a device in no group, or in a group without a policy, keeps
  the fleet-wide `-policy`. Group membership stays server-side, so an agent cannot pick its
  policy.
- Policy revisions now share one growing sequence across the fleet-wide policy and all group
  policies, so a revision number names exactly one document. `GET /api/v1/policy/{revision}`
  serves any current revision (fleet-wide or group) by number; the sync response decides which
  revision a device must apply.
- Server state document schema 6 adds `group_policies` (schema 1-5 documents migrate on open);
  PostgreSQL migration 4 adds the `group_policies` table. No wire type or policy schema changes.
- Updated `AGENT_SPEC.md` §8, `ARCHITECTURE.md`, `COMPATIBILITY.md` §4.5, `DEPLOYMENT.md`,
  `README.md`, `DEVELOPMENT.md` (increment 53).

### Development TUF repository tool (increment 52, after 0.3.0-alpha.1)

- Added `tools/tuf-dev`, which generates a throwaway local TUF repository (`root`,
  `timestamp`, `snapshot`, `targets`, `targets/agent/<os>-<arch>`) for a given agent package,
  version, platform, protocol, product and optional channel. Keys are generated fresh per run
  and never committed; the tool prints a non-production warning and refuses an existing
  repository without `-force`. It is development tooling only and was named by
  `DEVELOPMENT.md` §3 but had no implementation.
- Updated `DEVELOPMENT.md` (§3, §10 increment 52).

### Queue removal counters (increment 51, after 0.3.0-alpha.1)

- The agent queue now keeps cumulative removal counts across restarts in `queue.json`:
  informational logs evicted under soft pressure, inventory snapshots shed over the hard
  limit, and non-protected items removed by age retention. `-diag` reports them in the queue
  block (`evicted_logs`, `evicted_inventory`, `retention_removed`), and the compaction,
  retention and eviction log records include the running totals.
- `AGENT_SPEC.md` §7.2 and §10 now state that the agent listens on no network port and its
  health surface is the admin-only local IPC endpoint.

### Agent clock-skew detection (increment 50, after 0.3.0-alpha.1)

- The agent now compares its local clock with the `server_time` of every sync and
  heartbeat response. An offset at the five-minute envelope window is reported once per
  episode: as a `warn` log entry queued for the server, as a `clock_skew` event in the
  protected local log, and as a diagnostics health issue from `last-sync.json`
  (`clock_skew_seconds`). A local clock that moves backwards is reported the same way while
  the queue's sequence counter keeps production order. Recorded timestamps are never
  rewritten.
- Updated `AGENT_SPEC.md` (§7.3), `THREAT_MODEL.md` (§5) and `DEVELOPMENT.md`.

### TUF root key rotation (increment 49, after 0.3.0-alpha.1)

- A rotated TUF root now must satisfy both the currently trusted root role's threshold and
  the new root role's own threshold before it is trusted, as TUF and `UPGRADE.md` §5
  prescribe. A root signed by only the old key or only the new key is refused with `verify`
  and leaves the trusted root unchanged; after an accepted rotation, later rotations are
  authorised by the new root role.
- Updated `AGENT_SPEC.md` (§9), `SECURITY.md` (§3.1), `DEVELOPMENT.md`.

### Per-device account scope (increment 48, after 0.3.0-alpha.1)

- An operator account may carry an optional `devices` list of device ids. A device-scoped
  account sees only those devices in the device view and console (with totals over them) and
  may act only on them; a device outside its scope and every fleet-wide action or view are
  refused with `403 forbidden` and recorded. A `groups` list and a `devices` list are both
  restrictions: with both set, a device must satisfy both. An invalid or duplicate device id
  is refused at file load. An account with neither list stays unrestricted.
- Updated `SECURITY.md` (§3.4), `ARCHITECTURE.md` (§4), `DEPLOYMENT.md`, `DEVELOPMENT.md` and
  the console scoped notice.

### Heartbeat endpoint (increment 47, after 0.3.0-alpha.1)

- Added `POST /api/v1/heartbeat`, the lightweight liveness report already listed in
  `AGENT_SPEC.md` §6: it carries the sync `agent` and `queue` blocks with no items and answers
  only `protocol`, `server_time` and the sync limits. With enrollment it requires mutual TLS
  and a signed envelope over its own path and refuses unenrolled, revoked or pending
  identities with the sync codes. It updates last-seen, reported agent fields and queue
  without applying a batch or counting a sync, and a device that has never synced is refused
  with `404 unknown_device` instead of being created by a heartbeat.
- The agent sends a heartbeat at the midpoint of a sync interval of two minutes or longer,
  after a successful sync; a failed heartbeat is logged and does not stop the sync loop. An
  older server answers 404 and nothing breaks.
- Updated `AGENT_SPEC.md` (§6), `COMPATIBILITY.md`, `DEVELOPMENT.md` and the protocol types
  comment (every §6 endpoint now has its wire types).

### Update channel endpoint (increment 46, after 0.3.0-alpha.1)

- Added `GET /api/v1/update/channel`, the read-only agent-facing form of the approved
  release pointer the sync response carries. With enrollment it requires the enrolled client
  certificate, refuses unenrolled, revoked or pending identities with the sync codes, and
  reads the device's recorded channel; the local development mode reads `?channel=`. The
  answer omits `update` when nothing is approved, `not_before` has not arrived, or a rollout
  withholds it from the device, and it grants nothing: the agent still verifies TUF and
  requires exactly that release at that hash.
- Updated `AGENT_SPEC.md` (§6), `COMPATIBILITY.md` and `DEVELOPMENT.md`.

### Group-scoped operator accounts (increment 45, after 0.3.0-alpha.1)

- An operator account may carry an optional `groups` list. A scoped account sees only devices
  in those groups (device view and console, with totals over those devices), may act on those
  devices only, and may place them only in its own groups. Fleet-wide actions (release
  decisions, rollouts, feed refresh) and fleet-wide views (audit trail, releases, rollouts,
  intelligence health) are refused with `403 forbidden`; refusals are audited (`access.refused`
  for reads and the attempted action for changes). An account with no `groups` is unrestricted.
- The device read model now exposes `group`, and the console shows it in the device row.
- Updated `SECURITY.md` (§3.4), `ARCHITECTURE.md`, `THREAT_MODEL.md` (TB1), `DEPLOYMENT.md`,
  `README.md` and `DEVELOPMENT.md`.

### PostgreSQL reads and audit trigger hardening (after 0.3.0-alpha.1)

- A failed PostgreSQL reload in the vulnerability intelligence store no longer silently serves
  cached data as current: `Snapshot` carries the read error (`ReadError`) and `Health` reports
  unavailable with status `stale` (or `unavailable` when nothing is cached) and the read
  reason, so assessments stay incomplete instead of clean.
- `audit.OpenPostgres` creates the append-only trigger only when it is missing, so a server
  restart no longer drops and recreates it.
- Updated `DEVELOPMENT.md`.

## Laboratory release 0.3.0-alpha.1 (published as GitHub prereleases, 2026-12-22)

Release `0.3.0-alpha.1` is the laboratory release after `0.2.0-alpha.1`. It ships the three
products together for controlled testing and adds increments 29 to 35: the shared PostgreSQL
store, server deployment configuration and commands, TUF target constraints, agent
diagnostics and the redacted support bundle, admin-only local diagnostics IPC, authenticated
support bundle upload, and certificate renewal with persisted revocation handling. Agent
protocol stays v1 and server state schema stays 5. MSI ProductVersion maps `0.3.0-alpha.1`
to `0.3.0.1`; RPM Version maps it to `0.3.0~alpha.1`; Debian and the server image tag keep
`0.3.0-alpha.1`. Unsigned laboratory build; trusted signing is still deferred to production.
- Published with owner approval as three prereleases on the tags `server-v0.3.0-alpha.1`,
  `win-agent-v0.3.0-alpha.1` and `linux-agent-v0.3.0-alpha.1`, all at commit `f38ce56`.
  Assets are the exact unsigned CI bytes from workflow run 50963110716: the workflow artifact
  zips, the MSI, `.deb`, `.rpm`, `RELEASE.txt`, `SHA256SUMS` (25 entries) and the acceptance
  evidence. GitHub normalizes the `~` in the attached RPM asset name to `.`; the RPM bytes and
  the artifact zip keep the original name. Nothing is signed.

### Agent certificate renewal and revocation handling (increment 35, after 0.2.0-alpha.1)

- Added `POST /api/v1/identity/renew` for enrolled agents. It uses the same mutual TLS and
  signed envelope as sync, never an enrollment token, and keeps the device id and enrollment
  epoch. The server requires the current certificate on record, stores the renewed
  fingerprint, serial, expiry and public key in one write, and refuses a revoked identity
  with `device_revoked`.
- The agent renews the certificate during sync when it expires within 30 days, generating a
  new key and CSR and replacing `<state-dir>/credential.json` atomically at 0600. The old key
  stops verifying requests as soon as the renewal is recorded.
- When the server reports `device_revoked`, the agent persists `<state-dir>/revoked` across
  restarts, stops contacting the server, and reports `identity.revoked` in `-diag`.
- Updated `AGENT_SPEC.md` (§4.3, §6), `COMPATIBILITY.md` §4.2, `THREAT_MODEL.md` TB6,
  `DEVELOPMENT.md` and `README.md`.

### Support bundle upload (increment 34, after 0.2.0-alpha.1)

- Added `POST /api/v1/diag/bundle` for optional, operator-requested support bundle uploads.
  With enrollment enabled it uses the same mutual TLS and signed envelope as sync. The server
  validates the archive and manifest (manifest first, safe names, sizes, SHA-256, redacted
  flags) without extracting it, stores it at 0600 in `<data-dir>/diag-bundles/`, and returns
  the bundle id, hash, size and entry count.
- Added the local IPC operation `upload_bundle` and the `-support-bundle-upload` command. It
  is available only through the admin-only local IPC endpoint and is never called by sync.
- Updated `AGENT_SPEC.md`, `COMPATIBILITY.md`, `THREAT_MODEL.md`, `DEPLOYMENT.md`,
  `DEVELOPMENT.md` and `README.md`.
- Verified the real Windows admin-only pipe DACL and client token check on an elevated
  Administrator account with `TestWindowsIPCProductionPipeRequiresElevatedCaller`.

### Agent local diagnostics IPC (increment 33, after 0.2.0-alpha.1)

- The running agent now serves an admin-only local diagnostics endpoint:
  `/run/cscanner/agent.sock` on Linux (root-only `0600`, peer UID checked) and
  `\\.\pipe\cscanner-agent` on Windows (LocalSystem/Administrators DACL, client token
  checked, remote clients rejected). `-diag-socket <path>` changes it; `-diag-socket none`
  disables it.
- One newline-delimited JSON request/response per connection. Operations: `ping`,
  `diagnostics` (optional connectivity test) and `support_bundle` (manifest plus base64
  redacted ZIP). Request ceiling 1 MiB, response ceiling 32 MiB, deadline 15 seconds.
- Refused callers are logged and receive `unauthorized` with no data.
- `-diag-ipc` makes `-diag` and `-support-bundle` query the running agent's endpoint.
- Added `golang.org/x/sys` v0.29.0 for Linux peer credentials and Windows pipe/token APIs.

### Agent diagnostics and support bundle (increment 32, after 0.2.0-alpha.1)

- `cscanner-agent -diag -state-dir <dir>` prints a JSON diagnostic snapshot: local health,
  module status, queue depth/pressure/oldest age, last sync detail, enrollment state, TUF
  metadata state and installed versions. `-diag-connectivity` adds an operator-requested
  `/healthz` connectivity test over the agent's TLS trust and client certificate.
- Every sync attempt now records `<state-dir>/last-sync.json` (0600) with result, error,
  error code and accepted/rejected counts.
- `cscanner-agent -support-bundle <file>` writes a ZIP whose first member is `manifest.json`
  listing every member with size and SHA-256. It contains `diagnostics.json`, a redacted
  config summary and the update audit log when present; private keys, certificates,
  credentials and tokens are redacted or never copied. Bundles are written only to the path
  the operator names and are never uploaded automatically.

### TUF target constraints (increment 31, after 0.2.0-alpha.1)

- The agent now reads and enforces optional target `custom` fields: `product` (only
  `CScanner`, case-insensitive), `channel` (must match the agent's channel; empty applies to
  all), `min_protocol` and `max_protocol` (bounds in addition to the exact `protocol`), and
  `min_updater_version` (oldest running agent version allowed to apply the target). A
  mismatch is refused with `CodeVerify` before any download. Empty fields keep the previous
  behaviour.
- `min_server` and `min_os` stay reserved because the update check has no server version or
  OS version input; `COMPATIBILITY.md` §3 and `AGENT_SPEC.md` record that.

### Server deployment configuration and commands (increment 30, after 0.2.0-alpha.1)

- `cscanner-server -config <server.toml>` reads the flat TOML configuration from
  `DEPLOYMENT.md` §2 (single-line `key = value`, comments, quoted strings, numbers, booleans,
  duration strings). Unknown keys, duplicate keys, sections and values that do not parse are
  refused. Precedence is file → `CSCANNER_*` environment → explicit flags. The target-only
  keys `external_url`, `ca_cert`, `agent_ca_key`, `policy_signing_key` and `update_origin`
  are still refused until the parts they describe exist.
- Added the documented subcommands `serve` (the default), `migrate` (apply PostgreSQL
  migrations and exit; refused without a database) and `bootstrap-admin` (write the first
  administrator to `users_file`, print a one-time password once, refuse a file that already
  holds accounts).
- Updated `DEPLOYMENT.md` §2 and `DEVELOPMENT.md` §10 increment 30.

### Shared PostgreSQL store (after 0.2.0-alpha.1)

- Added `store.Postgres`, a shared PostgreSQL implementation of the existing `store.Backend`
  contract. Devices, enrollment tokens, policy, jobs, releases and rollouts are rows in
  their own tables; agent-reported payloads stay JSONB in the device row. Each decision
  commits in one transaction with row locks and advisory locks where a channel, policy or
  token must serialize. Schema migrations apply automatically on open under an advisory
  lock, each migration records itself in `schema_migrations`, and a newer database schema
  is refused rather than half-understood.
- `cscanner-server -database-url` (or `CSCANNER_DATABASE_URL`) selects PostgreSQL; the
  single-node JSON document in `-data-dir` remains the default. `-migrate` applies pending
  migrations and exits. `-backup` and `-restore` are refused with a database; back up the
  database with `pg_dump`. The Agent CA, policy signing key, audit trail, TLS material and
  vulnerability intelligence file still live in `-data-dir`.
- `/readyz` probes the database and names the store. Both backends share the sync-merge,
  device-summary, totals, vulnerability lifecycle and rollout-gating helpers. The CI
  workflow runs the PostgreSQL contract tests in a `postgres:16-alpine` service container.
- Added `github.com/jackc/pgx/v5` v5.13.0 with `golang.org/x/text` v0.41.0. The module now
  requires `go 1.25.0` (raised from `go 1.22`): govulncheck reported advisories in pgx
  v5.7.4 (GO-2026-5004) and in `x/text` v0.21.0, and the fixed releases require Go 1.25.
  The minimum-toolchain CI job reads `go.mod` and now tests with 1.25.

### Laboratory release 0.2.0-alpha.1 (published as GitHub prerelease, 2026-12-21)

- Includes server-side vulnerability intelligence and server state schema 5; agents keep
  protocol v1. The earlier `0.1.0-alpha.1` tags, artifacts and lack of a GitHub release remain
  unchanged.
- Published with owner approval as three prereleases on the tags `server-v0.2.0-alpha.1`,
  `win-agent-v0.2.0-alpha.1` and `linux-agent-v0.2.0-alpha.1`, all at commit `a2d777c`. Assets
  are the exact unsigned CI bytes from workflow run 50274387577 (run #79) as zip artifacts and
  extracted files, with `RELEASE.txt`, `SHA256SUMS` (25 entries), and the acceptance evidence.
  The packages remain unsigned; signing is still deferred to production. GitHub normalizes the
  `~` in the attached RPM file name to `.`; the RPM artifact zip keeps the original name and
  the RPM bytes match `SHA256SUMS`.
- Version compatibility: MSI ProductVersion maps `0.2.0-alpha.1` to `0.2.0.1`; RPM Version maps
  `0.2.0-alpha.1` to `0.2.0~alpha.1`; Debian keeps `0.2.0-alpha.1`; the server image tag is
  `cscanner-server:0.2.0-alpha.1`.
- Automated ingestion of NVD CVE API 2.0, CISA KEV, FIRST EPSS and repeatable vendor advisory
  JSON feeds, with HTTPS-only URLs (loopback exception for tests), response size limits, ETag /
  Last-Modified conditional requests and incremental NVD `lastMod` windows. The EPSS default is
  the official gzip daily CSV (`epss_scores-current.csv.gz`), with size-limited decompression;
  the old API URL returned JSON only. NVD pages are paced to the documented limit (6s without a
  key, 600ms with a key) and retried on HTTP 429, 5xx, client timeouts and broken response
  streams. Long initial syncs allow 60 minutes in the scheduler and manual refresh.
- Local intelligence storage at `<data-dir>/vuln-intel.json` (schema 1, atomic, 0600),
  included in backup/restore; scheduled refresh at `-vuln-sync-interval` (default 6h).
- Per-device CVE correlation using Debian/Ubuntu dpkg ordering, Red Hat RPM ordering, Microsoft
  build/KB rules and NVD CPE product ranges; findings carry CVSS, CISA KEV and EPSS enrichment.
- Finding lifecycle: open, resolved with `resolved_at`, reopened with a reopen count, and
  operator acknowledgement or exception through audited `POST /api/v1/admin/findings`. An
  incomplete endpoint report or unavailable, failed or stale feed keeps previous findings and
  is never shown as clean.
- Feed health API `GET /api/v1/admin/vuln-intel`, audited manual refresh
  `POST /api/v1/admin/vuln-intel/refresh`, and console integration showing feed freshness and
  actual CVE findings with enrichment, matched package/fixed version and lifecycle state.
  Per-feed item counts show the records loaded from each feed across incremental refreshes
  and `304 Not Modified` responses.
- Server state document schema 5 adds persisted vulnerability findings and assessment status;
  schema 1-4 documents migrate on open. No agent protocol change.
- Detection accuracy and lifecycle tests in `internal/vulnintel`, `internal/store` and
  `internal/server`; fixed acceptance criteria in `DEVELOPMENT.md` §10 increment 28. A live
  refresh on 2026-12-16 returned 447,921 NVD CVEs, 1,828 KEV entries and 427,306 EPSS scores
  with all feeds fresh; the first full NVD sync took 29m55s without an API key. A second live
  refresh on 2026-12-17 against the same stored file took 19.05s: NVD incremental `lastMod`
  updates changed 7 CVEs, CISA KEV and EPSS returned `304 Not Modified`, and health stayed
  available with 448,786 CVEs.

### Laboratory release 0.1.0-alpha.1 (tags pushed, no GitHub release)

- Product identity: MSI `Manufacturer` and `.deb` `Maintainer` are Kline; CScanner remains the
  product name. The MIT licence and contributor attribution are unchanged.
- Version compatibility: MSI ProductVersion maps `0.1.0-alpha.1` to `0.1.0.1`; RPM Version maps
  `0.1.0-alpha.1` to `0.1.0~alpha.1`; Debian keeps `0.1.0-alpha.1`; the server image tag is
  `cscanner-server:0.1.0-alpha.1`.
- Automated acceptance: CI packages the laboratory artifacts, writes acceptance evidence
  markdown, exercises Windows MSI install/enroll/sync/SCM recovery/uninstall and Linux
  DEB/RPM install/upgrade/remove. The backup/restore check proves the enrolled agent reconnects
  without re-enrollment. Packages and evidence are workflow artifacts, not a public release.
- Owner decisions recorded: installation and backup/restore accepted through disposable test
  environments with generated evidence; code signing deferred to production; no MSIX.
- Tags: with owner approval, `server-v0.1.0-alpha.1`, `win-agent-v0.1.0-alpha.1` and
  `linux-agent-v0.1.0-alpha.1` are pushed to `origin` and point at the final commit. No GitHub
  release exists; packages, checksums and manifests stay workflow artifacts.

### Server

- Protocol v1 with negotiation, structural validation, idempotent ingestion keyed on `item_id`,
  content-addressed inventory deduplication, finding upsert on `source`+`identifier`,
  out-of-order patch items resolved in favour of the newest `collected_at`, and one atomic
  durable write per batch.
- Patch assessment from an operator-supplied catalogue: supersedence, release baselines,
  clustered findings, `assessment_incomplete` and `catalogue_gap` instead of a clean verdict.
- Enrollment: single-use tokens with expiry and a persisted spent-token ledger, a persisted
  Ed25519 agent CA, a server-issued device id, and revocation that takes effect before any
  item is applied.
- Transport: TLS 1.2 minimum, the issued client certificate required on sync, and a signed
  sync envelope over method, path, time, nonce and body hash with replay and skew refusal.
- Policy: signed revisions published under a revision that must increase, with the public key
  pinned at enrollment and every revision verified by the agent.
- Jobs: operator assignment of `collect` work with a window, dispatch only inside it, and a
  result accepted only from the device the job belongs to.
- Read-only audit view: `GET /api/v1/admin/audit` serves the append-only trail newest first to
  an operator account, either role, filtered by `since`, `actor`, `action`, `outcome` and
  `limit`, with the oldest record the file still holds and any line that did not parse
  reported. The console's **Audit trail** section renders the newest records. Reading the trail
  is not itself a record. Retention is documented rather than enforced: the server never
  deletes, truncates or rewrites a record, and keeping a year and shipping a copy off the host
  is the operator's duty.
- Read-only console at `/` and `GET /api/v1/devices`, both closed behind per-user operator
  accounts (`-users-file`): PBKDF2-HMAC-SHA256 password hashes, an `admin` or `viewer` role
  and HTTP Basic credentials on the GET-only surfaces, with no session cookie. `/healthz`
  stays open, and a non-loopback bind requires enrollment and accounts together.
- An append-only audit trail (`<data-dir>/audit/audit.jsonl`): every refused operator
  authentication and every administrative decision, with actor, role, target, outcome and
  request id, flushed before the request completes. A successful read of the fleet is not a
  record, so the console does not flush the trail per page view. An action the trail cannot
  record is refused, and `-add-operator` creates an account without putting the password in a
  shell history.
- Bounded operator password verification: one PBKDF2 at a time per process, a two-second wait
  before `503 busy` with `Retry-After` instead of an unbounded queue, and a sixty-second reuse
  of a successful verification keyed by an HMAC of the credentials rather than the password.
- Sign-in failure counting and lockout: consecutive failures are counted per attempted account
  and per peer address, five of them lock the key out, and the cooldown starts at thirty
  seconds, doubles with each further failure and is capped at five minutes. A locked key is
  answered `429 rate_limited` with `Retry-After` before any password is hashed, even when the
  password is correct; a success clears both counts, an attempt during a cooldown does not
  extend it, and the failure that starts a lockout is one `auth.locked` record rather than one
  per probe.
- Server-side release approval: an admin approves or rejects an exact release per channel by
  version and package hash, the decision is persisted as the channel's install pointer and
  audited as `release.approve`/`release.reject`, and the sync response offers it to agents on
  that channel. An agent verifies the package through TUF as before and refuses anything that
  is not exactly the approved release (`release_not_approved`), so the server can hold an
  update back but cannot ship one.
- Staged release rollouts: an admin plans waves covering a share of the channel with start
  offsets, and the sync response offers the approved release only to the devices whose wave has
  started, so the fleet moves one stage at a time and no agent change is needed. Progress is
  counted from the version each agent reports and the update errors it logged since its wave
  opened; a plan is refused without an approved release, for a channel that already has one, or
  when its waves do not fit in the channel. `rollout.start`/`rollout.halt`/`rollout.resume`/
  `rollout.cancel` are audited, and a halt withholds the release from the whole channel.
- Rollout targeting and promotion: a wave covers the devices an admin names (`device_ids`), the
  group they are in (`POST /api/v1/admin/device-group`, audited as `device.group`) or a share of
  the channel, and an explicit selection decides before the share. A plan that names a device or
  group the channel does not have is refused at plan time. A wave with `promote_on_health` waits
  at its window until the wave before it has completed a device with no failure — a wave that
  reached no device promotes nothing — is shown as `blocked` while it waits, and withholds the
  release until then. The state document is schema 4.
- Per-wave maintenance windows: a wave sets `window_seconds`, and once its window closes it stops
  offering the release, so an endpoint that was offline through its window installs under the
  next plan instead of at any hour. A window that would still be open when the next wave starts
  is refused at plan time; a wave without a window has no end, as before. A wave view adds
  `window_seconds`, `window_closes_at` and the state `closed`.
- Console view for releases and rollouts: `/` renders each channel's decision (release,
  package hash, who decided it and when) and each plan with its waves' targets, scheduled
  start, maintenance window closing time, state, installed count and the update failures the
  devices reported. The sections reuse the JSON endpoints' views, and the page stays GET-only
  with no form and no script; approval and planning remain on the API.
- Console layout: a table wider than the viewport scrolls inside its own section instead of
  widening the page, a wave reads as a labelled block rather than a seven-column table nested
  in a cell, timestamps and ids never split mid-value, and below tablet width each row becomes
  a labelled stack so no column is cut off at the edge.
- Backup and restore of the whole data directory as one archive, refusing links, escaping
  paths, unsupported schema versions, a populated target, and a destination inside the
  directory being archived.
- Readiness: `GET /readyz` is open like `/healthz` and reports whether the data directory
  accepts a write, its free space against `-ready-min-free`, and whether a patch catalogue is
  loaded. A store or free-space failure answers `503`; a missing catalogue answers `200` with
  the status `degraded`.
- Notifications: with `-notify-url` the server POSTs one JSON event per failed rollout wave
  update and per device silent for `-notify-silent-after`, retries a failed delivery on the next
  scan, does not follow redirects, and does not repeat an event it has already delivered while
  the stored state still reports the same thing.

### CLI

- `cscanner-cli`, an operator client over the same admin API: `release list|approve|reject`,
  `rollout list|show|plan|halt|resume|cancel`, `device group|ungroup|revoke` and
  `job collect`. One request per command with the account's Basic credentials, so the
  server's role check, audit record and validation are unchanged; the CLI holds no state and
  adds no privilege. A wave is a repeatable `-wave` spec
  (`percent=10,starts_after=0,window=1h`), and an unknown or malformed field is refused before
  a request is sent. The password comes from `CSCANNER_PASSWORD` or a pipe, never a flag, and
  `-json` prints the server's answer unchanged. A release build refuses `-insecure-dev-tls`,
  and a plain-http server is accepted only on loopback, so an operator password is not sent
  over a network in clear. `-version` prints the build.
- `audit` reads the append-only trail over `GET /api/v1/admin/audit` with the same `since`,
  `actor`, `action`, `outcome` and `limit` filters, newest first, and prints the oldest record
  the server still holds and the retention rule with the table. A filter that cannot be sent
  is refused before any request, and `-json` prints the server's answer unchanged.

### Agent

- The agent accepts `-service` without `-update-url`, so the MSI-installed SCM service
  starts before an update origin is configured. A service name alone does not create an
  installer; it only lets a later verified update restart the service.
- Persisted device identity and a durable, bounded local queue that preserves item order,
  reports pressure, prunes low-value logs first, and never discards findings or patch reports
  inside the bounds.
- Windows inventory and Windows Update Agent patch state; Linux distribution, kernel, package
  and available-upgrade state with a selectable security or all scope.
- Signed policy verification with the pinned key, keeping the previous revision on any failure.
- TUF update client: root/timestamp/snapshot/targets verification, root rotation, rollback and
  downgrade protection, staged install, self-test, automatic rollback and a service restart
  path that survives the supervisor.

### Packaging

- Windows MSI, Linux `.deb` and `.rpm`, and a distroless server container image, each
  installing the supervisor retry policy the rollback depends on and carrying the MIT licence
  notice. The image builds on the patched Go release the workflow pins, not on a 1.22 toolchain,
  whose standard library has advisories against this code.

### Build

- `scripts/package-release.sh` builds one version's binaries, MSI, `.deb`, `.rpm` and
  container image on whichever host has each tool, and writes one `dist/release/SHA256SUMS`;
  it names a missing tool and exits non-zero, and it still tags, signs and publishes nothing.
- `scripts/sign-windows.ps1` signs the Windows MSI and its executable with the owner's
  certificate, timestamps and verifies them, and prints both hashes; trusted signing is
  deferred to the production `1.0.0` release, and unsigned laboratory packages are approved
  for controlled testing (`DEVELOPMENT.md` §10).
- `scripts/acceptance-windows-msi.ps1` runs the Windows MSI acceptance sequence on a clean
  disposable host and writes the observed values to a markdown evidence file.
- `scripts/test-linux-enrollment.sh` also checks restore refusal over a populated target and
  audit trail survival, and writes Linux/backup-restore acceptance evidence when
  `EVIDENCE_DIR` is set.
- CI (`.github/workflows/ci.yml`) runs the tests and the reproducible release build on every
  push and pull request; it neither tags nor publishes. The Linux job runs the tests under the
  race detector and scans the module with `govulncheck`, and a Windows job builds, vets and tests;
  every job uses one pinned patched Go release rather than `go.mod`'s 1.22 language minimum, so
  the scan describes the binaries the release build produces.
