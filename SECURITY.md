# CScanner Security Policy and Security Design

This document is normative. Security requirements here may not be weakened without explicit
owner approval (see [`AGENTS.md`](AGENTS.md)).

---

## 1. Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a suspected vulnerability.**

Report privately through the repository's private security advisory channel (for example
GitHub Security Advisories → *Report a vulnerability*). The project owner must configure and
publish a dedicated security contact address before the first public release; until an
address is published, the private advisory channel is the only supported route.

Include: affected component and version, platform, reproduction steps or proof of concept,
impact, and whether the issue is already public.

**Response targets (best effort for a small project):**

| Stage | Target |
| --- | --- |
| Acknowledgement | 5 business days |
| Initial triage and severity | 10 business days |
| Fix or mitigation plan for high/critical | 30 days |
| Coordinated disclosure | by agreement, default 90 days |

Credit is given unless the reporter asks otherwise. Do not test against systems you do not
own or have written permission to test.

## 2. Supported versions

Only the latest patch release of each supported minor line receives security fixes; agent
lines are supported per [`COMPATIBILITY.md`](COMPATIBILITY.md). This table is updated at each
release:

| Product | Supported |
| --- | --- |
| CScanner Server | latest minor (pre-1.0: latest release only) |
| CScanner Windows Agent | latest minor of each supported protocol line |
| CScanner Linux Agent | latest minor of each supported protocol line |

## 3. Security-critical controls

These are permanent requirements from the project's architectural mandates.

### 3.1 Update integrity (highest priority)

- Updates use TUF with signed metadata, signed packages, hash verification, trusted root
  metadata, offline root keys, key rotation, revocation, metadata expiry, rollback
  protection, downgrade protection, compatibility/platform/architecture checks and audit
  logging.
- The management server MUST NOT hold signing keys and MUST NOT be able to mint trust. A
  compromised server must not become a trusted source of arbitrary executable code.
  Implemented: the server's control over updates can only withhold one. The channel pointer an
  operator approves names the version and the package's SHA-256, the agent refuses a verified
  target that is not exactly that release (`release_not_approved`) before downloading it, and
  the package is still verified through TUF, so the approval path adds no way to install code
  the offline keys did not sign. A rollout plan narrows that pointer further, takes its release
  from the pointer, and can only delay an approved release for the devices whose wave has not
  started, or has closed its maintenance window. A wave's targets — device ids, the groups an
  admin set on devices, or a share of the channel — its promotion on the health of the wave
  before it, and the end of its window decide only which devices see that pointer, so none of
  them can substitute a release. A policy maintenance window and the update directive's
  `not_before` can only hold an update back: the agent enforces them itself and still requires
  TUF verification and the approved release pointer, so they cannot authorise an install.
- Production signing keys live on an offline/isolated signing workstation or HSM, separate
  from application credentials and infrastructure credentials.
- Root metadata is threshold-signed, and a rotated root must satisfy both the currently
  trusted root role's threshold and the new root role's threshold before it is trusted, so
  one root key alone cannot replace the trust anchor; the rotation procedure is in
  [`UPGRADE.md`](UPGRADE.md) §5.

### 3.2 Agent autonomy and least authority

- The server has no remote-execution channel to endpoints. Agents poll; they do not accept
  inbound connections.
- Policy can configure behaviour but cannot cause arbitrary command execution or code loading.
- Unsigned modules and independently downloaded executable plugins are prohibited. Modules
  are compiled into the signed agent binary in the initial release.
- Agent private keys are held in OS-protected storage and never leave the endpoint.

### 3.3 Data protection in transit and at rest

- Mutual TLS between agent and server; server-validated certificates; no skip-verify option
  in production builds. Implemented: the server requires the certificate issued at enrollment
  for every sync, and takes the device id from that certificate rather than the request body.
- Replay-resistant signed request envelopes for mutations. Implemented for
  `POST /api/v1/sync`: an Ed25519 signature over method, path, timestamp, nonce and body
  hash, with a five-minute freshness window and a per-process nonce cache.
- Server secrets (DB credentials, session keys, TLS keys, policy signing key) come from the
  environment or a secret store, never from committed files.
- Operator passwords are hashed with PBKDF2-HMAC-SHA256 (600000 iterations, a random
  16-byte salt per account, a 32-byte digest) and never logged; the iteration count travels
  in the encoded hash so the work factor can be raised without invalidating accounts. Argon2id
  would be preferable, but it needs a dependency the authentication path does not otherwise
  have, and PBKDF2 is implemented in-tree against published vectors. There are no session
  tokens: each request carries its own credentials.

### 3.4 Authorization

- Role-based access control with per-object checks; every endpoint enforces authorization
  server-side regardless of what the UI shows.
- Agent identity is used only for agent-scoped routes; an agent cannot read other devices'
  data, policy, or releases beyond its channel.
- Enrollment is token-authorised, single-use and expiring, and the server issues the device
  id: an agent cannot assert an identity it was not given. Revocation is an administrative
  action taken with an `admin` operator account, and a revoked device's sync is refused before
  any data is applied. The issued certificate is enforced on the transport (`THREAT_MODEL.md`
  §3, TB6).
- Operators authenticate with their own account (`-users-file`): a user name, a PBKDF2 hash
  and an `admin` or `viewer` role, presented as HTTP Basic credentials on every request and
  verified in constant time. An unknown user name costs the same PBKDF2 work as a wrong
  password. A `viewer` may read the console and `GET /api/v1/devices`; revoking a device or
  assigning work requires `admin` and is otherwise `403 forbidden`. The credential rides the
  TLS connection rather than a session cookie. Read surfaces are GET-only. The console's write
  forms (assigning and cancelling collect jobs, release approval or rejection, finding triage
  and pending enrollment approval) are POSTs back to the same server; every form carries a
  per-account token, an HMAC of the user name keyed with the account's stored PBKDF2 hash. The
  token is not a credential and reveals nothing about the hash; it is stable across server
  instances that load the same account file and changes when the password changes. A form
  post with a missing or wrong token is refused with `403 forbidden` and recorded as
  `access.refused` before the shared API handler runs, so another site cannot submit a form
  with the browser's credentials. An accepted form then goes through the same handler, role,
  device scope, actions-list check and audit record as the JSON API, and the page's CSP allows
  form submission only to this server (`form-action 'self'`) and carries no script. The hashing work one request can cause is bounded: one PBKDF2
  runs per process at a time, a request that cannot start one within two seconds is answered
  `503 busy` with `Retry-After` rather than queued, and a successful verification is reused
  for sixty seconds, keyed by an HMAC of the credentials under a per-process key and never by
  the password itself. Failures are counted per attempted account and per peer address: the
  connection's own address, unless that peer is listed in `-trusted-proxies` /
  `trusted_proxies` as a reverse proxy, in which case the client is taken from the rightmost
  untrusted hop of `X-Forwarded-For`; an unlisted peer never has its forwarded header read, and
  a malformed chain falls back to the peer. The audit remote address uses the same rule. The fifth consecutive failure starts a
  cooldown of thirty seconds that doubles with each further failure to a cap of five minutes,
  during which that account or address is answered `429 rate_limited` with `Retry-After`
  before any password is hashed, even when the password is right. A success clears both counts,
  an attempt made during a cooldown does not extend it (the lock state is re-checked before a
  failure is counted, so a request already in flight when the cooldown began cannot either), and
  the counter table is bounded and evicted least-recently-used, so guessing is slow and the
  control cannot become a permanent lockout. Two costs are accepted: a client that keeps the hashing slot busy can still make
  the console answer `503` (that attempt is not counted, because nothing was checked), and
  anyone who knows a user name can delay that account by up to five minutes at a time. An
  enrollment token may set `require_approval`: its device is enrolled but stays pending, and
  its sync and renewal are refused with `403 device_pending_approval` until an admin approves
  it (`POST /api/v1/admin/device-approve`, audited as `device.approve`); a viewer is refused
  with `403 forbidden`, and revoking the identity rejects the pending device. An account may
  also carry an optional `groups` list and an optional `devices` list, which scope it to the
  devices whose recorded group is one of those names and to the device ids listed: the device
  view and console show only those devices and their totals, every device-scoped action
  (revoke, approve, assign job, cancel job, finding triage, setting a group) requires the
  target device to be in scope, a group-scoped account may only place a device in one of its
  own groups, and fleet-wide actions (release decisions, rollouts, feed refresh) and
  fleet-wide views (audit trail, release decisions, rollouts, intelligence health) are
  refused with `403 forbidden`. Both lists are restrictions: with both set a device must be in
  a listed group and in the device list. Scope refusals are recorded in the audit trail, as
  `access.refused` for a fleet-wide read and under the attempted action for a device or
  fleet-wide change; an account with neither list is unrestricted, as before. An admin
  account may also carry an optional `actions` list naming the administrative actions it
  may take (`device.revoke`, `device.approve`, `device.group`, `job.assign`, `job.cancel`,
  `finding.triage`, `release.approve`, `release.reject`, `rollout.start`, `rollout.halt`,
  `rollout.resume`, `rollout.cancel`, `vuln_intel.refresh`): it may take only those
  actions, and any other action is refused with `403 forbidden` and recorded under the
  attempted action. The list is a restriction, never a grant: it does not let a `viewer`
  act, and an admin with no list keeps every action. Authorization is by role, device
  scope and action scope; there is no per-finding permission model.
  Behind an unconfigured reverse
  proxy every operator still appears to come from the proxy's address and shares one bucket;
  listing the proxy's address or range in `trusted_proxies` gives each forwarded client its
  own bucket (see `internal/server/proxy.go`).
- All security-relevant decisions are written to an append-only audit log: with
  `-database-url`, the PostgreSQL `audit_records` table, where each `Append` is one committed
  `INSERT` and a trigger refuses `UPDATE` and `DELETE`; otherwise `<data-dir>/audit/audit.jsonl`,
  one JSON object per line, appended with `O_APPEND` and flushed before the request completes. It records the account, role, action, target,
  outcome, remote address and request id for every refused authentication and every
  administrative decision, allowed or refused; it never records a password. A successful read
  of the console or the device view is deliberately not a record, so refreshing the fleet does
  not grow the trail or flush it per page view. An action the trail cannot record is refused
  before it is applied. The trail is readable through `GET /api/v1/admin/audit` and the
  console's **Audit trail** section by either role, because an account that may only read must
  still be able to check what was done; the read itself is not a record. **Retention:** the
  server appends and never deletes, truncates or rewrites a record, so the trail is complete
  for as long as the store keeps it. Retaining at least one year is the operator's duty
  (`DEPLOYMENT.md` §5), and so is copying it off the host; with the file trail, archiving or
  rotating the file is a stop-copy-start step on the file, never an edit in place, and with
  PostgreSQL it is backed up by `pg_dump`. A read reports lines it could not parse rather than
  hiding them, and the oldest record the store still holds, so a shorter trail than expected
  is visible instead of silent.

### 3.5 Input handling

- Strict schema validation of every agent payload, with size and rate limits.
- No string interpolation into SQL; parameterised queries only.
- No `eval`, no template execution of user-supplied content, no execution of agent-supplied
  paths or commands.
- Console output is escaped; uploaded/imported data is treated as data.

## 4. Key management

| Key | Purpose | Storage | Rotation |
| --- | --- | --- | --- |
| TUF root | Trust anchor | Offline, threshold (e.g. 2-of-3) | Annual or on suspicion |
| TUF targets | Authorises release packages | Offline | Per release cycle or on suspicion |
| TUF snapshot | Pins metadata set | Isolated release infra | Quarterly/on incident |
| TUF timestamp | Freshness | Online release infra | Daily/weekly re-sign |
| Agent release signing | Detached signature on package | Offline | Per release cycle |
| Server policy signing | Signs policy documents | Server host, separate file/HSM | Quarterly |
| Server CA / mTLS | Agent certificate issuance | Server host | Documented CA rotation |
| Agent identity | Mutual TLS, request signing | Endpoint OS keystore | On re-enrollment |

Rules:

- Signing keys never appear in git, container images, CI logs or chat.
- Online keys (timestamp, snapshot) are limited in authority so their compromise causes only
  a freshness failure, not the ability to ship code.
- Compromise of any key triggers the revocation procedure in `SECURITY.md` §5 and an incident
  note in the release documentation.

## 5. Key revocation and incident response

1. **Contain:** remove affected release from channels, pause rollouts, revoke compromised
   credentials/certificates.
2. **Revoke:** publish new root/targets metadata removing the compromised key, bump versions,
   re-sign snapshot/timestamp.
3. **Re-issue:** regenerate affected keys on the offline signer; record new key ids.
4. **Notify:** security advisory with affected versions, detection guidance and required
   operator action.
5. **Verify:** confirm agents reject metadata signed only by revoked keys; confirm rollback
   protection still functions.
6. **Learn:** update `THREAT_MODEL.md` and this document.

## 6. Secure development requirements

- Security review is required for anything touching: authentication, authorization, TLS,
  signing/verification, update installation, privilege handling, local IPC, file paths, and
  deserialisation.
- New dependencies require justification, licence check and an update path; prefer the
  standard library.
- CI must run: static analysis (`go vet`, a linter/strict compiler settings), dependency
  vulnerability scanning, unit tests, and a build that produces reproducible artifacts.
- Release builds are reproducible; artifacts are published with checksums and signatures.
- No test may weaken a security assertion to pass. Failing security tests block release.

## 7. Operator hardening baseline

Detailed in [`DEPLOYMENT.md`](DEPLOYMENT.md). Minimum expectations:

- Server exposed only over TLS, on a management network, behind a reverse proxy with
  authentication limits and rate limiting.
- Database not exposed to endpoints; least-privilege database role.
- Agent state directories readable only by administrators/root.
- Backups encrypted; signing keys never included in backups of the server.
- Audit log retention configured and monitored.

## 8. Known accepted risks (initial release)

Tracked and reviewed in [`THREAT_MODEL.md`](THREAT_MODEL.md) §6. Notable accepted risks:

- An agent runs with administrator/root privilege, so local administrator compromise of an
  endpoint implies compromise of that agent's local state (not of signing keys).
- Local assessment depends on delivered content; an agent that has never synced has limited
  vulnerability coverage (it still records inventory and patch state).
- Single-node deployments have no built-in high availability.
