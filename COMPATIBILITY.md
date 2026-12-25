# CScanner Compatibility Matrix

Normative. The server and the endpoint agents are released independently; this matrix defines
what interoperates, and the policy for changing it. Update this file in the same change as
any release that alters a version relationship.

---

## 1. Version axes

| Axis | Where it appears | Current |
| --- | --- | --- |
| Management server version | `cscanner-server --version`, release tag `server-vX.Y.Z` | `0.4.0-alpha.5` (published laboratory release, 2026-12-25); `1.0.0` production target |
| Windows agent version | Agent binary, API payload, tag `win-agent-vX.Y.Z` | `0.4.0-alpha.5` (published laboratory release, 2026-12-25); independent versioning thereafter |
| Linux agent version | Agent binary, API payload, tag `linux-agent-vX.Y.Z` | `0.4.0-alpha.5` (published laboratory release, 2026-12-25); independent versioning thereafter |
| Agent protocol version | URL prefix `/api/vN`, payload field `protocol` | `1` |
| Policy schema version | Policy document field `schema_version` | `1` |
| Update metadata version | TUF metadata `spec_version` / metadata versions | TUF 1.0.x |
| Inventory/report schema version | `content_hash` payload `schema_version` | `1` |
| Patch state schema version | `patch[]` item fields (`installed`, `complete`, …) | `1` (additive fields only; §4.1) |
| Patch catalogue version | Server `patch_entry` / `os_release_baseline` data | `1` |
| Vulnerability intelligence store schema | Server `<data-dir>/vuln-intel.json` `schema_version` | `1` |
| Server state document schema | `state.json` `schema_version` | `6` (migrated from 1-5 on open; §4.4, §4.5) |

Server, Windows agent and Linux agent versions are independent. Protocol, policy schema,
inventory schema and update metadata versions are the *contract* between them. The laboratory
release `0.4.0-alpha.5` ships the three products together for controlled testing. It adds
console write forms (§4.10, increment 60): the console at `/` posts job assignment and
cancellation, release approval and rejection, finding triage and pending enrollment approval
to operator-only form endpoints on the same server, with no agent protocol, policy schema
or state schema change. After that release, the unreleased increment 61 adds agent-side
maintenance windows (§4.11): policy schema 1 gains an optional `maintenance_window`
(`not_before`, `not_after`) and the agent enforces it, together with the update directive's
`not_before` and each job's own window, before running a job or checking for or installing
an update, with no agent protocol, state schema or PostgreSQL change. MSI package
version maps to `0.4.0.5` and RPM version maps to `0.4.0~alpha.5` for their package
managers (DEVELOPMENT.md §4); the product version strings stay `0.4.0-alpha.5`. The earlier
laboratory release `0.4.0-alpha.4` adds per-action scope for operator accounts
(increment 59): an admin account in `users.json` may carry an optional `actions` list that
limits it to the named administrative actions, and any other action is refused with the
existing `403 forbidden` code. The agent protocol remains v1, server state schema stays 6
and every change is additive. The earlier laboratory release `0.4.0-alpha.3` adds
the read-only findings export (increment 58): `GET /api/v1/admin/findings/export` returns
the merged findings as JSON or CSV, and `cscanner-cli findings export` prints the same
export. The agent protocol remains v1, server state schema stays 6 and every change is
additive and read-only. MSI package version maps to `0.4.0.3` and RPM version maps to
`0.4.0~alpha.3` for their package managers (DEVELOPMENT.md §4); the product version
strings stay `0.4.0-alpha.3`. The earlier laboratory release `0.4.0-alpha.2` adds
the read-only policy drift view (increment 57): the device view carries `policy_state` and
`policy_offered_revision`, the console shows a Policy column and a `Policy drift` filter,
and `cscanner-cli policy drift` lists drifted devices. The agent protocol remains v1,
server state schema stays 6 and every change is additive and read-only. Policy schema 1
still has the optional `modules.config` switch introduced in `0.4.0-alpha.1`. MSI package
version maps to `0.4.0.2` and RPM version maps to `0.4.0~alpha.2` for their package
managers (DEVELOPMENT.md §4); the product version strings stay `0.4.0-alpha.2`. The
earlier laboratory release `0.4.0-alpha.1` added increments 36-56: job expiry and cancellation, catalogue import tooling, group-scoped enrollment tokens, the
protected append-only agent log, reverse-proxy-aware operator lockout, the PostgreSQL audit
trail and vulnerability intelligence, the certificate revocation list, enrollment approval,
group and device scoped accounts, the heartbeat and update channel endpoints, TUF root
rotation thresholds, agent clock-skew detection, queue removal counters, the development TUF
repository tool, group-targeted policy assignment, the console policy view and the
read-only configuration auditing module (increments 36-56). The agent protocol remains v1,
server state schema is 6 (migrating 1-5 documents on open), and every wire and policy
change is additive: policy schema 1 gains the optional `modules.config` switch, which older
agents refuse while keeping their previous revision. MSI package version maps to `0.4.0.1` and RPM version maps to
`0.4.0~alpha.1` for their package managers (DEVELOPMENT.md §4); the product version strings
stay `0.4.0-alpha.1`. The earlier `0.4.0-alpha.1`, `0.3.0-alpha.1`, `0.2.0-alpha.1` and
`0.1.0-alpha.1` tags and artifacts remain unchanged.

## 2. Server ↔ agent support matrix

| Server | Protocol | Windows agent | Linux agent | Status |
| --- | --- | --- | --- | --- |
| 1.0.x | 1 | 1.0.x – 1.2.x | 1.0.x – 1.1.x | Supported |
| 1.1.x | 1 | 1.0.x – 1.3.x | 1.0.x – 1.2.x | Supported |
| 2.0.x | 1, 2 | 1.2.x – 2.x | 1.1.x – 2.x | Planned; requires protocol 2 support |

Rules enforced by the server:

- A request with a supported `protocol` and a recognised agent build is accepted.
- A request outside the window receives `409 incompatible_agent` with the reason, the
  supported protocol list, and the action required (see `AGENT_SPEC.md` §6.3). The server
  never silently accepts an unknown agent or silently drops its data.
- A new server release MUST NOT break agents inside its documented window; removals follow
  the deprecation policy in §5.

## 3. Agent ↔ update metadata compatibility

Every agent target declares its constraints in the `custom` object of its `targets.json`
entry, and the agent refuses a package that does not satisfy them:

| Field in the target `custom` | Meaning |
| --- | --- |
| `version` | Version being installed; used for downgrade protection |
| `protocol` | Agent protocol version the package speaks (exact match) |
| `os` | `windows` \| `linux` |
| `arch` | `amd64` \| `arm64` |
| `recovery` | Optional: an operator-authorised downgrade for endpoint recovery |
| `product` | Optional: must be `CScanner` (case-insensitive); another product is refused |
| `channel` | Optional: only an agent on this channel installs the target; empty applies to every channel |
| `min_protocol`, `max_protocol` | Optional bounds on the agent protocol, checked in addition to `protocol` |
| `min_updater_version` | Optional: the oldest running agent version allowed to apply the target |

The target path names the platform (`agent/<os>-<arch>`), so an agent never considers another
platform's package, and a repository with no entry for this platform stages nothing rather
than failing repeatedly. The agent enforces `product`, `channel`, `min_protocol`,
`max_protocol` and `min_updater_version` when present, refusing a mismatch with
`CodeVerify` before any download; the fields are optional, so targets published without them
behave as before. Still not read by the agent: `min_server` and `min_os`, because the agent's
update check has no server version or OS version input; release tooling must not rely on them
until this table says the agent reads them.

## 4. Policy and schema versions

| Policy schema | Supported by server | Supported by agents |
| --- | --- | --- |
| 1 | 1.0.x, 1.1.x | 1.0.x+ |

- The server refuses to publish a policy whose schema an agent in the target group cannot
  read, and explains which agents block it.
- Policy documents are closed: an unknown field is refused, not ignored, because applying part
  of a document the agent does not fully understand could silently weaken posture. An unknown
  schema version is rejected the same way (fail closed, previous revision stays active). Sync
  batches remain forward-compatible in the other direction: a server tolerates fields a newer
  agent adds, and an agent ignores fields it does not know.

### 4.1 Patch assessment schema

The patch assessment model is defined in [`ARCHITECTURE.md`](ARCHITECTURE.md) §6.1 and
[`AGENT_SPEC.md`](AGENT_SPEC.md) §6.4. It extends the report schema with **optional, additive**
fields, so the protocol version stays `1` and no support window changes:

| Addition | Compatibility rule |
| --- | --- |
| `PatchState.kind`, `products`, `installed`, `installed_truncated`, `complete`, `incomplete_reasons` | Optional. An agent that omits them is still accepted. |
| `OSInfo.release`, `OSInfo.revision` | Optional. `build` is the build number; an agent still sending the combined `build.revision` form is parsed leniently, not rejected. |
| `patch_entry`, `os_release_baseline` (server data) | Never on the wire. Changing them needs neither a protocol change nor an agent release. |

Rules:

- An agent that omits `installed` has an **unknown** installed set. The server MUST NOT read
  omission as an empty set, MUST NOT resolve supersedence for that device, and MUST NOT
  report it as fully patched; its patch assessment is recorded as capability-limited.
- An agent that omits `complete` has an unknown assessment outcome, and the server MUST NOT
  record it as a clean result.
- Adding a further optional field to patch state is additive. Changing the meaning of an
  existing field, or making a new one required, needs a patch state schema version bump and a
  new row in §2 before any server relies on it.
- Catalogue and baseline changes (new vendor data, revised build floors, end-of-support dates)
  are data updates, not schema changes. Each assessment records the `catalogue_version` used,
  so a revised verdict on unchanged device data is explained as catalogue-driven rather than
  appearing as a device change. Every generated patch finding carries it as
  `evidence.catalogue_version`, alongside the verdict-level `catalogue_version`.

### 4.2 Enrollment schema

Enrollment and device revocation were added within protocol `1`; the endpoints are additive
and no support window changes.

| Addition | Compatibility rule |
| --- | --- |
| `POST /api/v1/enroll` (`token`, `agent`, `csr`) | New endpoint. It is additive: a server with enrollment disabled answers `501 not_implemented`, and an enrolled agent's sync batch keeps exactly the §4 shape. |
| `device_id`, `certificate`, `ca`, `expires_at` in the enrollment response | The server issues the device id; a request's `agent.uuid` is informational and never an identity claim. |
| `POST /api/v1/admin/revoke` | Operator surface, HTTP Basic with an `admin` operator account. Never called by an agent, so the change from the earlier shared bearer credential does not affect any agent version. |
| `policy_key` in the enrollment response | Optional additive field: the PEM public half of the policy signing key the agent pins. A server that omits it publishes no verifiable policy, and an agent then refuses all policy revisions. |
| `GET /api/v1/policy/{revision}` and the sync response's `policy` reference | Additive. Only the current revision is served; an agent that asks for another revision gets `404 policy_not_found` and fetches the one its sync response named. The document is served in the canonical (compact) form the signature covers. |
| `POST /api/v1/admin/jobs` and the sync response's `jobs` list | Additive operator surface. The only kind is `collect`. Results travel in the existing `job_results` batch field; no new request shape. |
| `POST /api/v1/admin/jobs/{id}/cancel` and job states `cancelled`/`expired` | Additive operator surface within protocol `1`: an admin cancels pending work, audited as `job.cancel`. A job also expires when its window closes without a result. Both are terminal and never dispatched again; the sync response shape and agent protocol are unchanged, so older agents ignore the states. |
| `POST /api/v1/heartbeat` | Additive agent liveness endpoint within protocol `1`. It carries the sync `agent` and `queue` blocks with no items and answers `protocol`, `server_time` and `sync` limits only. With enrollment it is authenticated like sync (mutual TLS plus signed envelope over its own path) and refuses unenrolled, revoked or pending identities with the sync codes; a heartbeat for an unknown device is `404 unknown_device` and never creates one. It updates last-seen and reported queue without applying items or counting a sync, so the sync shape is unchanged; an older server answers 404 and nothing breaks. |
| `GET /api/v1/update/channel` | Additive agent read endpoint within protocol `1`. With enrollment it requires the enrolled client certificate (no body, so no signed envelope), refuses unenrolled, revoked or pending identities with the sync codes, and returns the approved release pointer for the device's recorded channel (not a query parameter); the local development mode reads `?channel=` (default `stable`). The body is the same `update` directive the sync response carries, absent when no release is approved, not yet effective, or withheld by a rollout. An older server answers 404 and the sync response still carries the pointer, so an older agent breaks nothing. |
| `POST /api/v1/diag/bundle` | Additive agent endpoint within protocol `1`, authenticated like sync (mutual TLS plus signed envelope over the exact body when enrollment is enabled). It is operator-initiated and outside the sync request/response, so an older server that answers 404 breaks nothing; an older agent simply never calls it. The archive is validated against its manifest and stored at 0600 in `<data-dir>/diag-bundles/`. |
| `POST /api/v1/identity/renew` (`agent`, `csr`) | Additive agent endpoint within protocol `1`, authenticated by the current enrolled identity (mutual TLS plus signed envelope over the exact body) and never by an enrollment token. It keeps the device id and enrollment epoch, records new certificate material for the same identity, refuses a revoked identity, and does not change the sync shape. An older server answers 404 and the agent's sync continues with the existing certificate until it expires. |
| `GET /api/v1/pki/crl` | Additive public endpoint within protocol `1` returning DER X.509 CRL signed by the Agent CA, listing revoked device certificate serials and revocation times (valid seven days). No credential; `501 not_implemented` when enrollment is disabled. Optional for verifiers of the agent CA; agents do not require it, and an older server answering 404 breaks nothing. |
| `require_approval` on an enrollment token, `POST /api/v1/admin/device-approve` and error code `device_pending_approval` | Additive within protocol `1`. The token field is server-side configuration; the endpoint is operator-only (admin, audited as `device.approve`); a pending device receives `403 device_pending_approval` on sync and renewal and retries with normal backoff, so an older agent that logs an unknown code is not revoked. The sync shape is unchanged. |
| Error codes `policy_not_found`, `policy_unverifiable`, `unknown_job`, `job_already_completed` | Stable v1 vocabulary; never renamed or repurposed. |
| Mutual TLS with the issued certificate, and `X-CScanner-Device`/`-Timestamp`/`-Nonce`/`-Signature` headers on `/api/v1/sync` | Added within protocol `1` when enrollment is enabled. The sync body is unchanged; the envelope signs the bytes already sent. |
| Error codes `enroll_token_invalid`, `enroll_csr_invalid`, `device_not_enrolled`, `device_revoked`, `client_certificate_required`, `device_mismatch`, `signature_invalid`, `replay_detected`, `unauthorized`, `forbidden`, `busy`, `rate_limited`, `unknown_device` | Stable v1 vocabulary; an existing code is never renamed or repurposed. `forbidden` is additive and answers an authenticated operator whose role does not allow an administrative action. `busy` is additive: `503` with `Retry-After` when the server's bounded password verification was already in use, so no credential was checked for that request; a client retries it. `rate_limited` is additive: `429` with `Retry-After` when that account or peer address has failed to sign in too often, so the password was not hashed either; a client waits out the cooldown instead of changing its credential. None of these three codes is ever returned to an agent. |

Rules:

- Enabling enrollment changes authorisation, not the wire format: an unenrolled or revoked
  device is refused before any item is applied, so its batch is never partially ingested.
- An enrolled agent's `agent.uuid` is the id the server issued. A device id supplied in a
  request body is never accepted as an identity claim.
- The agent CA and its certificates delegate client-authentication authority only. No
  signing, server-authentication or code-execution authority is delegated, so enrollment
  does not move the update trust boundary (`THREAT_MODEL.md` §3, TB3).
- An agent that predates enrollment keeps working against the server only while enrollment is
  disabled; with it enabled the agent is answered `401 client_certificate_required` until it
  enrolls, and needs a token and a release that speaks this endpoint.
- Enabling enrollment makes transport authentication mandatory: a sync must present a
  certificate the agent CA issued and a signature from the key in its enrollment request. A
  server with enrollment disabled keeps accepting unsigned syncs; that is the documented
  local development mode, not a supported deployment.

### 4.3 Update directive

The sync response's `update` member carries the release an operator approved for the agent's
channel (`AGENT_SPEC.md` §6.2, §9). `sha256` was added within protocol `1` as an optional
field, so no support window changes:

| Addition | Compatibility rule |
| --- | --- |
| `update.sha256` | Optional. An agent that receives no hash treats the directive as matching nothing, so an older server that sends only a version still gates updates. |
| `release_not_approved` (agent error code) | Agent-side only. It is reported through the existing `update` log module, so a server needs no change to receive it. |

An approval is additive in the direction that matters: a server that sends one can only
withhold a release, because the agent still verifies the package through TUF, and a server that
sends none does not gate updates at all. Neither case can make an unverified package
installable, so no compatibility row above changes.

A rollout needs no wire change at all. It decides when the server sends the same `update`
directive, and it takes its release from the channel's approval, so an agent cannot tell a
staged rollout from a slow administrator. The rollout endpoints are operator-only and no agent
calls them.

That holds for the plan's selection as well: a wave names its devices with `device_ids`, their
`groups`, or a `percent` share, and can set `promote_on_health`, so a wave waits for the one
before it. `POST /api/v1/admin/device-group` sets a device's group. All of these are operator
surface — additive fields on a request an agent never sends — and the sync response is
unchanged, so no support window moves.

A wave's maintenance window is additive in the same way: `window_seconds` is an optional field
on a wave of a rollout request, and `window_closes_at`, `window_seconds` and the wave state
`closed` are fields of a wave in the view. No agent calls these endpoints and the sync response
keeps its shape: a wave whose window has closed stops carrying the `update` directive, which an
agent reads exactly as it reads a channel with no approved release. A plan without
`window_seconds` behaves as before and has no end, so a stored schema 4 plan needs no
migration. The device group and the wave targets are stored in the
state document, which was schema 4 when groups landed; a schema 3 document has neither and is
read as-is, so the upgrade needs no manual migration. The current schema is 6 (§4.4, §4.5).

### 4.4 Vulnerability intelligence (server-side, additive)

Increment 28 adds server-side vulnerability intelligence. It changes no agent wire type:
agents keep reporting the same inventory and patch state, and the server correlates them.

| Addition | Compatibility rule |
| --- | --- |
| `GET /api/v1/admin/vuln-intel`, `POST /api/v1/admin/vuln-intel/refresh`, `POST /api/v1/admin/findings` | Operator-only, additive API. Reading health takes a viewer; refresh and triage take an admin. No agent calls them. |
| `vulnerability_assessment` on devices and enriched fields on findings (`cvss_score`, `cvss_vector`, `epss_score`, `epss_percentile`, `kev`, `kev_added`, `kev_due_date`, `resolved_at`, `acknowledged*`, `note`, `reopens`) | Additive JSON fields. Older clients ignore them. Finding states remain `open`, `resolved`, `exception`; acknowledgement is a separate boolean. |
| Error code `unknown_finding` | Stable additive v1 vocabulary for triage of a CVE the device does not hold. |
| Local intelligence store `vuln-intel.json`, schema 1 | Server-local file under the data directory, included in backup/restore. A newer schema is refused at open. It is separate from `state.json`. |
| Server state document schema 5 | Adds `vuln_findings` and `vulnerability_assessment` per device. A schema 1-4 document has none and is read and migrated on open; no existing field changes meaning. |

Feed data is untrusted input: parsers reject oversized bodies, enforce HTTPS except loopback,
and validate the whole vendor batch before merging. An unavailable, failed or stale feed never
resolves a finding or marks an endpoint clean; `COMPATIBILITY.md` support windows are
unchanged because no agent protocol version moves.

### 4.5 Per-group policy assignment (server-side, additive)

Increment 53 lets an operator publish a policy revision for one device group
(`-policy-group <group>=<file>`, repeatable) in addition to the fleet-wide `-policy`. No agent
wire type or policy schema changes.

| Addition | Compatibility rule |
| --- | --- |
| `GET /api/v1/policy/{revision}` may now return a current group policy as well as the fleet-wide one | Same request and response shape; a device asks only for the revision its sync response named. Revisions are unique across the fleet-wide policy and all group policies. |
| Sync response `policy` reference | A device in a group with a published policy receives that group's revision; any other device receives the fleet-wide policy, exactly as before. An older agent follows the named revision and is unaffected. |
| Server state document schema 6 | Adds `group_policies` (group name → policy revision). A schema 1-5 document has none and is read and migrated on open; no existing field changes meaning. |
| PostgreSQL migration 4 | Adds the `group_policies` table keyed by group name with a unique revision index. Applied automatically on server start. |

### 4.6 Configuration audit findings (additive)

Increment 56 adds the `config` module. Findings use the existing `source = config` value,
which the v1 contract already accepts (`findings[]` requires a valid source, severity, state
and identifier and no wire shape changes); the server upserts them on `(source, identifier)`
like any other agent finding.

| Addition | Compatibility rule |
| --- | --- |
| Findings with `source: config` and identifier `CFG:<CHECK>` | Additive within protocol `1`. An agent that does not implement the module reports none; the server stores and shows them like other findings, and older servers already accept the source. |
| `modules.config` in a policy document | Optional additive field within policy schema `1`. An agent that predates it refuses the whole document (fail closed, previous revision stays active), so publish a policy without the field to a fleet that mixes old and new agents. |

### 4.7 Policy drift view (additive)

Increment 57 adds a read-only comparison of the policy revision each device reports against
the revision the server offers it. No agent wire type or policy schema changes.

| Addition | Compatibility rule |
| --- | --- |
| `policy_offered_revision` and `policy_state` on each device in `GET /api/v1/devices` | Optional additive JSON fields; older clients ignore them. `policy_state` is `current`, `behind`, `ahead` or `none` (no policy published). `policy_offered_revision` is omitted when no policy is published. Both are computed on read from the stored reported revision and the current policy assignment. |
| Console Policy column and `Policy drift` filter, CLI `policy drift` | Operator-only read surfaces. Neither changes state and neither writes an audit record; no agent endpoint changes. |

### 4.8 Findings export (additive)

Increment 58 adds a read-only export of the merged per-device findings. No agent wire type,
policy schema or server state schema changes.

| Addition | Compatibility rule |
| --- | --- |
| `GET /api/v1/admin/findings/export` (`?format=json` or `?format=csv`, default `json`) | Operator-only, additive API. Either role may read it; a scoped account sees only its own devices. Reading it changes nothing and writes no audit record. The JSON body is `FindingsExportView` in the v1 protocol package; the CSV has the same rows and sort order. |
| CLI `findings export [-format json|csv]` | Operator-only read surface over the same endpoint; adds no privilege. |

### 4.9 Per-action operator account scope (additive)

Increment 59 adds an optional `actions` list to an operator account in `users.json`. No
agent wire type, policy schema, server state schema or PostgreSQL migration changes.

| Addition | Compatibility rule |
| --- | --- |
| Optional `actions` list on an operator account | An account without the field keeps its role's full behaviour, so an existing `users.json` is read unchanged. An unknown or duplicate action name is refused at load. A listed action gives an admin only those actions; an action outside the list is refused with the existing `403 forbidden` code, so no wire shape or error code changes. The list is a restriction and never grants an action to a `viewer`. |

### 4.10 Console write forms (additive)

Increment 60 lets the console record the actions an operator may take from the page. No agent
wire type, policy schema, server state schema or PostgreSQL migration changes.

| Addition | Compatibility rule |
| --- | --- |
| Operator-only form endpoints `POST /console/jobs`, `POST /console/jobs/cancel`, `POST /console/releases`, `POST /console/findings` and `POST /console/device-approve` | Server-rendered console form targets, not agent or JSON API routes. Each needs an operator account and the account's per-account form token; the handler then hands the submission to the same admin API handler, so validation, role, device scope, actions-list check and audit records are the API's own. Success answers `303 See Other` back to the console section; a refusal or failure re-renders the console with the API's status and message, and keeps the API's audit record (`access.refused` for a missing or wrong form token). No agent endpoint changes. |
| Console CSP `form-action 'self'` (was `'none'`) | Form submission is allowed only back to this server; the page still carries no script (`default-src 'none'`). A viewer still sees no form. |

### 4.11 Agent-side maintenance windows (additive)

Increment 61 adds agent-side enforcement of maintenance windows and `not_before`. No agent
protocol, state schema or PostgreSQL migration changes.

| Addition | Compatibility rule |
| --- | --- |
| Policy document field `maintenance_window` (`not_before`, `not_after`) | Optional within policy schema 1. An older agent that does not know it refuses the whole document (fail closed, previous revision stays active), as for `modules.config`. Bounds are RFC 3339 UTC timestamps with `not_before <= not_after`; both are required. |
| Update directive `not_before` | Already on the wire; the agent now refuses to check for or install an update before it and reports `blocked(window)`. Older agents ignore it, as before. |
| Job `not_before`/`not_after`/`deadline` | Already on the wire; the agent now also skips a job while the active policy maintenance window is closed. Older agents keep their existing checks. |

## 5. Deprecation and migration policy

1. A version axis is never removed in a patch release.
2. Deprecation is announced at least **two minor releases** and **180 days** before removal,
   whichever is longer.
3. During deprecation the server keeps accepting the version, warns in the console and API
   (`notices`), and reports affected devices.
4. At removal, the server returns a structured incompatibility with migration instructions,
   and `UPGRADE.md` documents the path.
5. An agent MUST remain able to update itself across a removed protocol if a compatible
   target exists; the update target's `min_agent_protocol` / `min_updater_version` decide
   this, so protocol jumps are always achievable through staged agent releases.

## 6. Maintaining this document

- Any change to a protocol, schema, target metadata field or support window requires an
  update here in the same commit.
- Each release adds a row for the new version and marks the oldest row's end-of-support date.
- Feature flags that vary by agent version are listed in the release notes and referenced
  from the row that introduced them.
