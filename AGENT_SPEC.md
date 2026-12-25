# CScanner Agent Specification

Normative specification for the CScanner endpoint agents (Windows and Linux).
Version: **agent protocol v1**, policy schema v1, module manifest v1 (reserved).

The word **MUST**, **MUST NOT**, **SHOULD** and **MAY** are used normatively. Requirements
in this document are permanent unless the project owner approves a documented revision.

---

## 1. Scope

One signed, self-updating agent service per endpoint, supplying these functional modules:

| Module | Identifier | Initial release |
| --- | --- | --- |
| Core communication and lifecycle | `core` | Included |
| Inventory collection | `inventory` | Included |
| Vulnerability assessment | `vuln` | Included |
| Patch assessment | `patch` | Included |
| Configuration auditing | `config` | Included |
| Policy management | `policy` | Included |
| Diagnostics | `diag` | Included |
| Update management | `update` | Included |

**As implemented in this build:** `core`, `inventory`, `patch`, `config`, `policy`, `diag` and
`update` are implemented and reported by `-diag` under `modules`; `vuln` assessment is
performed by the management server from the reported inventory and patch state instead of on
the endpoint. Configuration auditing is read-only and policy-gated (`modules.config`, §6.6,
§8).

**MANDATORY:** modules are built into the single agent binary in the initial release. No
independently downloadable executable plugin may be loaded. Module identifiers are stable
so that per-module status, configuration, logs and audit can be reported today, and so a
future signed-module mechanism can be added without changing the contract.

## 2. Platform support

| Platform | Minimum | Service manager | Privilege |
| --- | --- | --- | --- |
| Windows | Windows 10 / Server 2016 (x64, arm64) | SCM | `LocalSystem` |
| Linux | systemd-based distributions, glibc 2.28+ (x64, arm64) | systemd | `root` |

The binary MUST be statically linked and MUST NOT require a runtime (no JVM, no .NET, no
Python, no Node) on the endpoint.

## 3. Installation layout

Linux:

```
/opt/cscanner/agent/
  cscanner-agent            # active binary
  versions/<semver>/        # retained previous versions
  staging/                  # download area (0700 root)
  state/                    # identity, queue database, metadata (0700 root)
    agent.db
    identity/
    tuf/
  config/agent.toml
  logs/
/etc/cscanner/agent.toml    # operator-managed override
/run/cscanner/agent.sock    # local IPC (root only)
```

Windows:

```
C:\Program Files\CScanner\Agent\
  cscanner-agent.exe
  versions\<semver>\
  staging\
  state\
    agent.db
    identity\
    tuf\
  config\agent.toml
  logs\
C:\ProgramData\CScanner\Agent\   (state override when configured)
```

- `state/identity` holds the agent key pair and enrollment material in OS-protected storage:
  DPAPI/CNG on Windows; a root-owned `0600` file, TPM-sealed when available, on Linux.
- Directories that hold state or binaries MUST NOT be writable by non-administrators.
- Uninstall MUST require administrator privileges and MUST NOT delete queued findings
  without explicit operator confirmation.

## 4. Identity and enrollment

### 4.1 Identity

Each installed agent has a stable **agent UUID** (random v4, generated at install) and a key
pair. The identity consists of:

- `agent_uuid`
- public key / certificate fingerprint
- platform, architecture, hostname (informational)
- enrollment epoch (incremented on re-enrollment)

The identity MUST survive upgrades, rollbacks and service restarts. It MUST NOT be derived
from hardware identifiers alone, because hardware changes must not silently create a new
device identity.

### 4.2 Enrollment

1. Operator creates a single-purpose enrollment token (scoped, expiring, usage-limited) in
   the server.
2. Agent calls `POST /api/v1/enroll` with the token, its public key, platform, architecture,
   agent version, protocol version, and a signed proof of possession of its private key.
3. Server validates the token, records the device, issues an agent certificate bound to
   `agent_uuid`, returns server CA material, initial policy revision, sync interval and the
   update channel.
4. Agent stores the certificate and token-free identity, then discards the enrollment token.

Revocation on the server makes the certificate unusable; the agent detects
`401 revoked` and enters a distinct `revoked` state that requires operator action. It MUST
NOT silently re-enroll with a stale token.

**As implemented in this build** (wire format in §6.5):

- Tokens are single-use entries in a JSON file the server loads at start
  (`-enroll-token-file`), each with a `label`, an `expires_at` and an optional `group`. Only
  the token's SHA-256 is stored once it is spent, and that ledger is persisted, so a token
  enrolls exactly one device and cannot be replayed after a restart. A token that names a
  `group` enrolls its device into that group, so a rollout wave can target the group by name
  from the first sync without an operator moving the device by hand. An invalid group name
  refuses the token file at load; a token without one leaves the device in no group. A token
  may set `require_approval`: the device is enrolled and its identity recorded, but sync and
  renewal are refused with `403 device_pending_approval` until an admin approves it through
  `POST /api/v1/admin/device-approve`. A pending refusal is not a revocation: the agent keeps
  its identity and retries with normal backoff.
- Proof of possession is the PEM PKCS#10 certificate request the agent signs with the key it
  keeps; a request whose signature does not verify is refused.
- The server chooses the device id and returns it. An `agent.uuid` supplied in the request is
  informational only and is never used as an identity claim. The issued id is the `uuid` of
  every later sync and the subject of the certificate.
- The agent stores the certificate, its private key and the CA at `0600` in its state
  directory and never persists the token. A missing state directory is a configuration error,
  not a reason to enroll with an ephemeral identity.
- Revocation is `POST /api/v1/admin/revoke` with an operator bearer token. The next sync is
  refused with `403 device_revoked` (the spec's `401 revoked` is the same state; the stable
  code is `device_revoked`).

Status: enrollment and transport are enforced together. A sync must arrive over mutual TLS
with the issued certificate and carry the signed envelope of §5; the server takes the device
id from the certificate, refuses a body or envelope that names another device, and verifies
the signature against the key the certificate request carried at enrollment
(`ARCHITECTURE.md` §4.4).

### 4.3 Certificate renewal and revocation handling

An enrolled agent renews its certificate over its existing enrolled identity, before the
certificate expires: `POST /api/v1/identity/renew` carries a new PEM PKCS#10 certificate
request, arrives over mutual TLS with the current certificate, and carries the signed
envelope of §5 over the exact body. No enrollment token is involved. The server issues a
certificate for the same device id and keeps the enrollment epoch; only the certificate
fingerprint, serial, expiry and request-signing public key change. A certificate that is
not the device's current certificate on record, a missing client certificate, a revoked
identity and a body that names another device are refused before any certificate is issued.

**As implemented in this build:**

- The agent renews during a sync when the stored certificate expires within
  `DefaultRenewBefore` (30 days). It generates a new Ed25519 key and CSR, signs the
  request with the current credential, and after a valid response replaces
  `<state-dir>/credential.json` atomically at `0600`. It keeps the device id and pinned
  policy key, drops idle connections, and the next sync presents the renewed certificate.
  A credential with no recorded expiry is left alone instead of renewing on every sync.
- The server requires the presented certificate's SHA-256 fingerprint to match the
  identity on record, and records the new certificate material in one store write (JSON
  document or PostgreSQL). The old private key stops verifying request envelopes as soon
  as the renewal is recorded, even though the old certificate is still within its validity
  period; a client still presenting it is refused with `401 signature_invalid`.
- A pending-approval identity cannot be renewed: the server answers `403 device_pending_approval`.
- A revoked identity cannot be renewed: the server answers `403 device_revoked` and the
  stored identity is unchanged. On seeing `device_revoked` (from sync or renewal), the
  agent writes `<state-dir>/revoked` at `0600`, records itself as revoked, stops contacting
  the server, and keeps that state across restarts until an operator removes the marker
  and re-enrolls with a new token. `-diag` reports `identity.revoked` and an issue.
- Revocation is enforced by the server per request from the stored identity. A revoked
  device's certificate can still complete its TLS handshake while it is unexpired, but every
  authenticated agent endpoint refuses it. The Agent CA also publishes a signed X.509 CRL
  (DER, `application/pkix-crl`) at `GET /api/v1/pki/crl`: it lists the serials of revoked
  device certificates and their revocation times, is valid for seven days from issue, and
  contains no device ids or tokens. It takes no credential, because a CRL is public by
  design, and is served only when enrollment is configured (`501 not_implemented`
  otherwise). OCSP is not provided; the server's per-request refusal and the CRL are the
  revocation surface. Agents do not fetch the CRL for sync, because the server already
  refuses them by stored identity.

## 5. Transport and authentication

- Outbound HTTPS only; mutual TLS with the agent certificate; TLS 1.2 minimum, 1.3 preferred.
- Server certificate MUST be validated against the configured CA bundle; insecure skip-verify
  is not available in production builds.
- All mutating requests carry a signed payload envelope (agent key over canonical JSON plus
  nonce) so a captured request cannot be replayed by another party; server enforces nonce
  freshness.
- Every request and response carries `protocol` (integer) and a server request id used in
  logs on both sides.
- Body size limits, timeouts and bounded retries apply; the agent MUST NOT busy-loop.

Implemented today: TLS 1.2 minimum. The server presents a certificate the agent verifies
against the system trust store plus an optional `-server-ca` bundle, and requires a client
certificate signed by the agent CA for `POST /api/v1/sync`. Skip-verify is refused in release
builds and is a development flag only. Enrollment and revocation are separate: `/api/v1/enroll`
is authenticated by the one-time token (the agent has no certificate yet), and revocation by
the operator bearer token.

The envelope on a mutating agent request (today `POST /api/v1/sync`) is four headers:

| Header | Value |
| --- | --- |
| `X-CScanner-Device` | the server-issued device id |
| `X-CScanner-Timestamp` | RFC 3339 send time |
| `X-CScanner-Nonce` | at least 16 random bytes, hex |
| `X-CScanner-Signature` | base64 Ed25519 signature |

The signed bytes are `method \n path \n timestamp \n nonce \n sha256-hex(body)`, over the
exact body that was sent (not a re-encoding). The server rejects a timestamp more than five
minutes from its clock, a nonce it has already accepted, and any signature that does not
verify with the key recorded at enrollment. The nonce cache is per-process, so a restart
reopens one replay window; replaying a batch is still idempotent on `item_id`.

## 6. Protocol v1 surface

All paths are versioned. Breaking changes require `/api/v2`.

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/enroll` | Enrollment |
| `POST` | `/api/v1/identity/renew` | Renew the certificate of an enrolled identity |
| `POST` | `/api/v1/sync` | Submit queued results; receive work and state |
| `POST` | `/api/v1/heartbeat` | Liveness, health, queue depth (lightweight) |
| `GET` | `/api/v1/policy/{revision}` | Fetch a policy document and its signature |
| `POST` | `/api/v1/jobs/{id}/result` | Report job outcome |
| `GET` | `/api/v1/update/channel` | Approved release pointer for the agent's channel (§6.2, §9) |
| `POST` | `/api/v1/diag/bundle` | Optional upload of a support bundle (operator-initiated) |

**As implemented in this build:** `GET /api/v1/update/channel` returns
`{"protocol":1,"server_time":"…","channel":"stable","update":{…}}` with the same
`update` directive the sync response carries (`channel`, `release`, `sha256`, `not_before`),
and omits `update` when the channel has no approved release, its `not_before` has not
arrived, or a rollout withholds it from the device. With enrollment the caller presents its
enrolled client certificate (mutual TLS, no request body so no signed envelope) and is
refused with the sync codes when the identity is not enrolled, revoked or pending approval;
the channel is the device's recorded one, never a query parameter. Without enrollment the
local development mode reads `?channel=` (default `stable`). The answer is a read of the
pointer and grants nothing: the agent still requires exactly this release at this hash in
verified TUF metadata. An older server answers 404, and the pointer still arrives in the
sync response, so an agent that never calls this endpoint is unaffected.

`POST /api/v1/heartbeat` is the lightweight liveness report: `{"protocol":1,"agent":{…},
"sent_at":"…","queue":{…}}` with the same `agent` and `queue` blocks as sync and no items,
and the answer is `{"protocol":1,"server_time":"…","sync":{…}}` with no policy, jobs or
update pointer, which still arrive with the sync response. It updates the device's last-seen
time, reported agent fields and queue state, does not apply any item and does not increment
the sync count. It is a mutating agent request, so with enrollment it uses the same mutual
TLS and signed envelope as sync over its own path, and the sync codes refuse an unenrolled,
revoked or pending identity; an unknown device is refused with `404 unknown_device` rather
than created by a heartbeat. In local mode no credential is required. The agent sends one at
the midpoint of a sync interval of two minutes or longer, after a successful sync; a failed
heartbeat is logged and does not stop the sync loop. An older server answers 404 and the next
sync reports the same state, so an agent that never sends a heartbeat is unaffected.

`POST /api/v1/diag/bundle` accepts a JSON body
`{"protocol":1,"agent":{...},"bundle_base64":"..."}` where `agent.uuid` is the enrolled
device id and `bundle_base64` is a redacted support bundle ZIP whose first member is
`manifest.json`. With enrollment enabled it uses the same mutual TLS and signed envelope as
sync, with the envelope covering the exact request body. The server validates the archive
without extracting it: the manifest is first, lists exactly the other members with matching
sizes and SHA-256 hashes, every entry is marked redacted, and member names are single safe
path components. Limits: 24 MiB JSON body, 16 MiB decoded ZIP, 32 MiB total uncompressed.
A valid bundle is stored at 0600 as `<data-dir>/diag-bundles/<device>-<UTC time>-<hash12>.zip`
(or in memory when the server has no data directory) and answered `201` with
`{"protocol":1,"stored":true,"id":"...","sha256":"...","bytes":N,"entries":N}`.
An older server without this endpoint answers 404; the upload is outside sync, so an agent
that never requests it is unaffected.

### 6.1 Sync request

Every sync is sent with the envelope headers of §5, which sign the body shown here.

```json
{
  "protocol": 1,
  "agent": {
    "uuid": "0f5f2c1e-...",
    "version": "1.2.0",
    "platform": "windows",
    "arch": "amd64",
    "policy_revision": 42,
    "channel": "stable"
  },
  "sent_at": "2026-11-23T09:14:03Z",
  "queue": {"depth": 3, "oldest_at": "2026-11-22T18:00:00Z", "pressure": "normal"},
  "inventory": [
    {
      "item_id": "inv-7d1e...",
      "collected_at": "2026-11-23T08:00:00Z",
      "content_hash": "sha256:...",
      "os": {"name": "Windows Server 2022", "release": "21H2", "build": "20348",
             "revision": 2582},
      "software": [{"name": "OpenSSL", "version": "3.0.7", "purl": "pkg:generic/openssl@3.0.7"}]
    }
  ],
  "findings": [
    {
      "item_id": "fnd-91ab...",
      "source": "vuln",
      "identifier": "CVE-2024-0001",
      "severity": "high",
      "observed_at": "2026-11-23T08:00:00Z",
      "state": "open",
      "evidence": {"package": "openssl", "installed": "3.0.7", "fixed": "3.0.13"}
    }
  ],
  "patch": [
    {
      "item_id": "pat-33c0...",
      "kind": "kb",
      "collected_at": "2026-11-23T08:00:00Z",
      "os": {"name": "Windows Server 2022", "release": "21H2", "build": "20348",
             "revision": 2582},
      "products": ["Windows Server 2022"],
      "installed": ["KB5037771", "KB5040437"],
      "installed_truncated": false,
      "missing": ["KB5044281"],
      "pending_reboot": false,
      "complete": true
    }
  ],
  "job_results": [
    {"item_id": "job-5a2b...", "job_id": "job-5a2b...", "state": "succeeded",
     "started_at": "2026-11-23T08:00:00Z", "finished_at": "2026-11-23T08:02:11Z"}
  ],
  "logs": [
    {"item_id": "log-1c9d...", "level": "warn", "module": "comms",
     "at": "2026-11-22T18:00:00Z", "message": "server unreachable; queued"}
  ],
  "update_state": {"installed": "1.2.0", "last_attempt": "2026-11-20T02:00:00Z",
                   "last_result": "success", "rollback_count": 0}
}
```

### 6.2 Sync response

```json
{
  "protocol": 1,
  "server_time": "2026-11-23T09:14:05Z",
  "accepted": ["inv-7d1e...", "fnd-91ab...", "pat-33c0...", "log-1c9d..."],
  "rejected": [],
  "policy": {"revision": 43, "schema_version": 1, "signature": "base64:..."},
  "jobs": [
    {"id": "job-7f10...", "kind": "assessment", "profile": "weekly-baseline",
     "not_before": "2026-11-23T22:00:00Z", "not_after": "2026-11-24T02:00:00Z",
     "deadline": "2026-11-24T06:00:00Z"}
  ],
  "update": {"channel": "stable", "release": "1.3.0", "sha256": "5f0c...",
             "metadata_version": 118,
             "not_before": "2026-11-24T01:00:00Z"},
  "sync": {"next_after_seconds": 900, "max_batch_items": 500},
  "notices": [{"code": "policy_deprecated", "message": "policy schema v0 support ends 2027-01-01"}]
}
```

### 6.3 Compatibility rejection

If the agent's protocol version is outside the server's support window the server returns
HTTP `409` with:

```json
{"error": "incompatible_agent",
 "reason": "protocol 1 is not supported by this server",
 "agent_protocol": 1, "supported": [2, 3],
 "action": "upgrade agent to >= 2.0.0"}
```

The agent MUST surface this to operators (log + health + server-reported status) and MUST NOT
retry forever at full rate.

### 6.4 Patch state reporting

Patch assessment is split across the trust boundary: the endpoint's update stack is
authoritative for **applicability**, and the server is authoritative for **meaning** (see
[`ARCHITECTURE.md`](ARCHITECTURE.md) §6.1). The agent therefore reports what its update stack
says, completely and without editorialising.

| Field | Type | Requirement |
| --- | --- | --- |
| `item_id` | string | Stable id generated at production time (§7.1) |
| `kind` | `kb` \| `package` | Identifier namespace; omission means `kb` |
| `collected_at` | timestamp | UTC, production time |
| `os` | object | `name`, `release`, `build`, `revision` as reported by the OS |
| `products` | string[] | Product scopes assessed, e.g. `Windows Server 2022`, `.NET Framework 4.8` |
| `installed` | string[] | Installed updates as the update stack reports them; bounded by install recency, not by identifier order |
| `installed_truncated` | bool | `true` when `installed` was bounded |
| `missing` | string[] | Updates the stack reports applicable and not installed |
| `pending_reboot` | bool | An installed update is waiting for a restart |
| `complete` | bool | `false` when the search failed or was partial |
| `incomplete_reasons` | string[] | Bounded reason codes, e.g. `wua_search_failed`, `package_manager_locked` |

**MANDATORY** requirements:

1. `missing` MUST be the update stack's own verdict, unfiltered. The agent MUST NOT drop
   entries because it judges them low severity, already covered or irrelevant, and MUST NOT
   add entries the provider did not report. Classifying applicability outside the OS provider
   is the server's job, not something the agent pre-judges.
2. On Windows, `missing` MUST come from a Windows Update Agent search of the applicable
   software and driver categories for the installed OS product, and `installed` from that
   product's installed-update set (the servicing stack's QFE list as reported by `Get-HotFix`,
   or the WUA history set; either is acceptable as long as it is the platform's own record and
   is reported without filtering).
3. On Linux, `missing` MUST be the available upgrades the package manager reports for the
   configured security scope, and `installed` the currently installed package identifiers.
4. If the update stack cannot be queried, the agent MUST still submit the patch item with
   `complete: false` and a reason. Omitting the item, or sending an empty `missing` with
   `complete: true`, is prohibited: both turn a blind spot into a false clean result.
5. `installed` MUST be complete or explicitly truncated. The default bound is 2000 identifiers
   per item; on reaching it the agent keeps the most recently installed entries, ordered by
   the update stack's install date, and sets `installed_truncated`. An entry the stack reports
   without a date sorts below every dated entry, because a dated update is the more recent
   observation. Neither side may read a truncated set as evidence that an update is absent.
6. Patch items are protected data under §7.2 and MUST NOT be dropped, evicted or compacted to
   reclaim storage.
7. Reporting follows the local schedule and MUST also occur after a detected change (a new
   installation, completion of a pending reboot) instead of waiting a full cycle. Unchanged
   state is still reported; the server deduplicates.
8. The agent MUST NOT install OS updates. CScanner assesses and tracks patch state;
   installation stays with the OS update mechanism or the operator (`ARCHITECTURE.md` §12).

**As implemented in this build:** the Windows agent searches the Windows Update Agent and reads
`Get-HotFix`; the Linux agent reads `/etc/os-release` and the kernel release, the installed
package set from `dpkg-query` or `rpm`, and available upgrades from `apt-get -s upgrade` or
`dnf updateinfo list --security`. The reported upgrade scope is operator configuration
(`-patch-scope security` by default, `all` on request) and the security decision is always the
package manager's own origin/advisory metadata, never a version comparison by the agent.
Linux patch items use `kind: package` and send the installed package names as `installed`. A
failed or locked package-manager query submits the item with `complete: false` and a bounded
reason (`package_manager_locked`, `package_manager_unavailable`, `update_search_failed`).
`dpkg` and `rpm` expose no install date comparable to a KB list, so on Linux the 2000-identifier
bound keeps package-name order and still sets `installed_truncated`.

### 6.5 Enrollment request and response

`POST /api/v1/enroll`

```json
{
  "protocol": 1,
  "token": "<single-use enrollment token>",
  "agent": {"uuid": "<local proposal, ignored>", "version": "1.2.0",
            "platform": "windows", "arch": "amd64", "policy_revision": 0,
            "channel": "stable"},
  "csr": "-----BEGIN CERTIFICATE REQUEST-----\n…\n-----END CERTIFICATE REQUEST-----\n"
}
```

`201 Created`:

```json
{
  "protocol": 1,
  "server_time": "2026-11-24T09:14:05Z",
  "device_id": "274725d8-a560-49de-b0fc-4aa6359b76b4",
  "certificate": "-----BEGIN CERTIFICATE-----\n…",
  "ca": "-----BEGIN CERTIFICATE-----\n…",
  "expires_at": "2027-11-24T09:14:05Z",
  "sync": {"max_batch_items": 500},
  "policy_key": "-----BEGIN PUBLIC KEY-----\n…"
}
```

`policy_key` is the PEM public half of the server's policy signing key. It is additive within
protocol `1`; a server that does not sign policy omits it, and the agent then refuses to apply
policy rather than trusting an unverifiable document.

Failures use the v1 error body: `403 enroll_token_invalid` (unknown, expired or already used
— deliberately one answer for all three), `400 enroll_csr_invalid`, `409 incompatible_agent`,
and `501 not_implemented` when the server has no enrollment configured. A pending-approval
device receives `403 device_pending_approval` on sync and renewal until an admin approves it
(`POST /api/v1/admin/device-approve` with `{"device_id": "…"}`). The issued
certificate carries the client-authentication extended key usage only: it authorises TLS
client authentication and nothing else. Once enrolled, the agent presents it on every sync
and signs the envelope of §5; the certificate's subject is the device id the server issued
and the value of `X-CScanner-Device`.

The operator endpoint `POST /api/v1/admin/revoke` takes
`{"device_id": "…", "reason": "…"}` with HTTP Basic credentials for an operator account
whose role is `admin` (the browser and `curl -u` form; there is no bearer credential) and
answers `200 {"protocol":1,"device_id":…,"revoked_at":…}`. A `viewer` account receives
`403 forbidden`, an absent or wrong credential `401 unauthorized`, `503 busy` with
`Retry-After` when the server's bounded password verification was already in use, and `429
rate_limited` with `Retry-After` when that account or peer address has failed to sign in too
often. In both of those cases no credential was checked, so the request is retried after the
named delay rather than treated as a refusal of the password. It is not part of the agent
surface and an agent certificate is never sufficient to call it.

### 6.6 Configuration audit findings

Configuration auditing (`config`) reports read-only checks as findings with `source` `config`
and stable identifiers `CFG:<CHECK>`. A failed check is `open`, a passed check is `resolved`,
so fixing a setting closes the finding on the next check. `observed_at` is the check time and
`evidence` carries the observed setting (never a secret). Checks that cannot be evaluated are
omitted, never reported as passed. The agent never changes configuration and never runs a
mutating command. Checks in this build:

| Platform | Identifier | Severity | Fails when |
| --- | --- | --- | --- |
| Linux | `CFG:SSH_ROOT_LOGIN` | high | `sshd_config` sets `PermitRootLogin yes` |
| Linux | `CFG:SSH_PASSWORD_AUTH` | medium | `sshd_config` sets `PasswordAuthentication yes` |
| Linux | `CFG:SSH_EMPTY_PASSWORD` | high | `sshd_config` sets `PermitEmptyPasswords yes` |
| Linux | `CFG:SSHD_CONFIG_PERMISSIONS` | medium | `/etc/ssh/sshd_config` is group/world writable |
| Linux | `CFG:SHADOW_PERMISSIONS` | high | `/etc/shadow` is readable by group or others |
| Linux | `CFG:PASSWD_PERMISSIONS` | medium | `/etc/passwd` is world writable |
| Windows | `CFG:WIN_FIREWALL` | high | any Windows Firewall profile is disabled |
| Windows | `CFG:WIN_SMBV1` | high | the SMBv1 server setting is enabled |
| Windows | `CFG:WIN_GUEST_ACCOUNT` | medium | the built-in Guest account is enabled |
| Windows | `CFG:WIN_DEFENDER_REALTIME` | medium | Defender real-time protection is disabled |
| Windows | `CFG:WIN_UAC` | medium | `EnableLUA` is not 1 |

When `sshd_config` is absent, the three SSH checks are reported `resolved` with evidence
`reason=sshd_config_absent`. A script or file that cannot be read produces no finding for that
check.

## 7. Offline-first behaviour

**MANDATORY.** The agent MUST:

1. Continue inventory collection, permitted local assessments, patch assessment and
   configuration auditing on the local schedule when the server is unreachable (in this build:
   inventory, patch and configuration auditing continue offline because they need no server
   content; vulnerability assessment is server-side).
2. Record findings, patch information and local logs to the durable local store.
3. Queue results locally with the production timestamp and device identity preserved.
4. Retry server communication automatically using exponential backoff with jitter, capped
   (default cap 1 hour), never spamming, never giving up permanently.
5. On reconnect: authenticate, synchronise queued results in bounded batches, resolve
   duplicates, preserve event ordering where possible, report synchronisation status,
   retrieve approved configuration changes, and check for approved software updates.

### 7.1 Ordering and deduplication

- Each queued item has a stable `item_id` generated at production time (UUIDv7 preferred, so
  ids sort by creation). Retries reuse the id.
- The server treats `item_id` as idempotent per device: a repeated submission is accepted
  without creating a duplicate record.
- Batches preserve production order per source stream; the server orders persisted records by
  the item's production timestamp, not by arrival, and never reorders within a batch.
- A partially accepted batch causes the agent to drop accepted items and retry rejected ones
  with backoff; rejection reasons are logged locally.

**As implemented in this build:** the queue is one JSON document in the agent state
directory (`queue.json`), atomically replaced after every change, so a crash leaves either the
previous document or the new one. Items are appended with a monotonic local sequence number
that also orders them when the system clock steps backwards, and a batch is the oldest items
in that order up to the server's item ceiling (default 500) and the 8 MiB body limit, so
per-stream production order survives retries and reconnects. `item_id` is reused on every
retry; accepted ids are removed while the response is processed, rejected ids stay with an
attempt counter and the reason logged, and an id the server neither accepted nor rejected is
left for the next attempt. Without `-state-dir` the queue is memory-only, which is a one-shot
connectivity mode rather than an offline deployment.

### 7.2 Local storage and retention

| Control | Default | Behaviour |
| --- | --- | --- |
| Soft limit | 256 MiB or 50 000 items | Compact, prune already-synced items, prune low-value logs first, warn in health and logs |
| Hard limit | 512 MiB or 200 000 items | Enter `pressure` state: stop low-value collection (verbose logs, repeated unchanged inventory) |
| Finding protection | Always | Security findings, patch results and job results MUST NOT be dropped to reclaim space |
| Retention | 90 days local | Age-based retention for non-finding data, configurable |
| Escalation | Always | `pressure` state is reported on the next successful sync and recorded in the local audit log |

If the hard limit is reached with only protected data remaining, the agent MUST keep operating
(after shedding everything droppable), MUST set health to `degraded`, MUST emit a local
critical log and MUST report the condition to the server at the earliest opportunity. Silent
data loss is prohibited.

**As implemented in this build:** the limits above are defaults of the local queue, with
`-retention` overriding the 90-day non-finding retention (a negative value disables age
pruning). Over the soft limit the queue is compacted by pruning low-value (informational)
logs only: unsynced inventory is state the server has not seen, and the soft limit authorises
pruning already-synced items and low-value logs, not that. Unsynced inventory snapshots are
shed oldest-first only once the hard limit is exceeded, after the remaining logs; findings,
patch reports and job results are never candidates. Over the hard limit the queue reports
`pressure` on the next sync, stops queuing
informational logs and an unchanged repeated inventory snapshot, and logs the transition at
error level. When only protected items remain the agent is `degraded`: nothing is dropped,
the condition is logged, and `queue.depth`/`queue.pressure` carry it to the server on every
sync, where the last reported state is stored with the device and exposed by the devices
API. Pressure is also shown by the local diagnostics command (`-diag`, §10). Cumulative
removal counts are kept in `queue.json` across restarts: informational logs evicted under
soft pressure, inventory snapshots shed over the hard limit, and non-protected items removed
by age retention, each reported by diagnostics next to the current queue state. The agent
listens on no network port, so its health surface is the admin-only local IPC endpoint
(`ping` and `diagnostics`, §10); the server sees liveness through syncs and heartbeats.

### 7.3 Clock handling

Timestamps are recorded in UTC with an explicit offset and a monotonic ordering counter.
If the system clock moves backwards, the agent keeps production order by counter and reports
a `clock_skew` notice. Server time is used to correct scheduling, not to rewrite recorded
timestamps.

**As implemented in this build:** the queue's sequence counter orders production, so a
clock that moves backwards never reorders queued items, and the agent reports the backward
move as a `clock_skew` notice. Every sync and heartbeat response carries `server_time`; the
agent compares it with its local clock and records the offset in `last-sync.json`
(`clock_skew_seconds`, and a diagnostics health issue when it reaches the window). When the
offset reaches the five-minute envelope window, the agent logs a warning, appends a
`clock_skew` event to its protected local log, and queues one `warn` log entry for the
server so the management side sees the endpoint's clock problem on the next sync. The
notice is sent once per episode: a standing offset is not reported again every sync, and a
return within the window resets it. Recorded timestamps are never rewritten, and a server
time value is not used to change local clocks.

## 8. Policy

- Policy documents are versioned (`revision`), schema-versioned, immutable once published,
  and delivered with a detached signature from the server's policy signing key, which the
  agent pins at enrollment.
- The agent validates signature, schema version, revision ordering (no downgrade) and field
  constraints before use.
- Invalid or unverifiable policy is rejected atomically; the previous valid revision stays
  active and the rejection is reported.
- Policy can configure: sync interval, update channel, queue retention, module enablement and
  an optional maintenance window (not_before and not_after). Policy MUST NOT be able to make
  the agent execute arbitrary commands or load unsigned code.
- Not in this schema: recurring schedules, assessment profiles, resource limits and logging
  level. They remain design targets (the recommended defaults are in §13 and the agent's own
  flags), but no field carries them and the closed schema refuses a document that names them
  rather than accepting a setting no code enforces. Adding one is a schema version bump
  delivered only to agents that implement it.

**As implemented in this build:** the server publishes policy from `-policy <file>` (the
fleet-wide policy) or `-policy-group <group>=<file>` (repeatable, one policy per device group),
signs the canonical (compact) form of the file with an Ed25519 key persisted under
`<data-dir>/policy` (0600), and serves current revisions at `GET /api/v1/policy/{revision}`.
A revision must be greater than every published revision, in either stream, so neither side can
be made to move backwards and a revision number names exactly one document. The public key is
returned once, at enrollment (`policy_key`); the agent pins it, verifies the canonical form
before parsing it, and rejects a revision it cannot verify, whose schema it does not support or
that moves backwards — reporting the refusal as a queued error log while the previous revision
stays active. A device in a group with a published group policy is offered that revision in its
sync response; a device in no group, or in a group without one, is offered the fleet-wide
policy. The group is server-side metadata (set at enrollment from the token or by an admin), so
an agent cannot move itself to another policy. Policy fetch serves any current revision (fleet
or group) by number; the sync response decides which revision a device must apply. The v1 schema is closed: it accepts
only `schema_version`, `revision`, `issued_at`, `sync_interval_seconds` (60–86400),
`update_channel` (`stable`/`beta`/`lts`), `retention_hours` (1–8760, or `-1` to disable),
`modules` (`inventory`, `patch`, `config`) and an optional `maintenance_window` (`not_before`
and `not_after`, RFC 3339 UTC timestamps with `not_before <= not_after`). Unknown fields and
unknown schema versions are refused rather than partially applied. Applied settings reach the
sync interval, update channel, queue retention, module enablement and the maintenance window.
No field can name a command, path or download. Configuration auditing is enabled by default
and switched by `modules.config`; the optional field is additive within schema 1, and an older
agent that does not know it refuses the whole document (fail closed, previous revision stays
active). The maintenance window is additive in the same way. While it is active the agent
performs disruptive work — running an assigned job and checking for or installing an update —
only inside `not_before`..`not_after`; outside it a job stays pending and an update reports
`blocked(window)` instead of staging or installing. Automatic collection continues outside the
window, so offline-first collection and queueing are unchanged. A window that has closed stays
closed until a new policy revision replaces or removes it.

The server also compares the revision a device last reported holding with the revision its sync
response offers it. The device view (`GET /api/v1/devices`) carries the result as
`policy_state` (`current`, `behind`, `ahead`, or `none` when no policy is published) and
`policy_offered_revision`. The comparison is read-only and recomputed on each read, so it
changes with a new policy publication or a device group move without waiting for a sync.

### 8.1 Job dispatch and results

An operator assigns work with `POST /api/v1/admin/jobs` (operator bearer token): `device_id`,
`kind`, optional `profile` and window fields `not_before`, `not_after`, `deadline`. The only
implemented kind is `collect`, which asks the agent to run its enabled collection modules now; an
unimplemented kind is refused at assignment instead of being handed to an agent that would ignore
it. Omitted window fields default to now, one hour later and the end of the window, and the window
must satisfy `not_before <= not_after <= deadline`.

A sync response lists the jobs that are pending and inside their window for that device. The agent
checks the job's own `not_before`, `not_after` and `deadline` again and also skips a job while the
active policy's maintenance window is closed, so the agent never runs work before its scheduling
allows it. It runs each job at most once by keeping one queued result per `job_id` and skipping a job whose
result is still unsent; after running one it syncs again immediately so the result does not wait a
full interval. The result travels in `job_results` like any other queued item and is protected
from queue pressure (§7.2). The server accepts a result only from the device the job was assigned
to: an unknown or foreign `job_id` is rejected with `unknown_job`, and a second result for an
already completed job with `job_already_completed`. Completed jobs and their result are shown in
`GET /api/v1/devices` under `jobs`. An admin cancels a pending job with
`POST /api/v1/admin/jobs/{id}/cancel` (optional `reason`); the decision is audited as
`job.cancel` and the job becomes `cancelled` (`409 job_already_completed` if it is already
closed, `404 unknown_job` if it does not exist). The server also sweeps pending work: a job
whose window closes (`not_after`, or `deadline` when no `not_after` is set) without a result
becomes `expired`. `cancelled` and `expired` are terminal: neither is dispatched again, and a
late result is refused as `job_already_completed`.

## 9. Update management

Implements [`ARCHITECTURE.md`](ARCHITECTURE.md) §8 and the TUF verification pipeline.

### 9.1 States

```
idle → checking → available → blocked(compat|window|approval|failed)
     → downloading → verifying → staging → installing → verifying_health
     → restarting → verifying_sync → (ok) active
                                  ↘ (failure) rolling_back → (ok) previous_version
                                                           → (failure) recovery_required
```

### 9.2 Requirements

- Verify metadata (root chain, timestamp, snapshot, targets) before trusting any package.
- Enforce metadata expiry, rollback protection and downgrade protection.
- Verify package hash/length and the package's own signature; verify platform and architecture.
- Check declared compatibility (protocol, OS, architecture, minimum server) before installing.
- Respect maintenance windows and `not_before` scheduling from the server.
- Install atomically where the platform allows; retain the previous version.
- Health check after start (service running, `selftest` passes, sync attempt succeeds) within
  a bounded window (default 5 minutes); roll back automatically on failure.
- Preserve agent identity, enrollment and configuration across upgrade and rollback.
- Record every attempt in the local audit log and report the result on next sync.
- Automatic rollback failure raises `recovery_required` and an administrator-controlled
  recovery path (reinstall from verified package, or explicit restore of a retained version).

The agent MUST NOT downgrade to satisfy a server pointer unless the pointer is delivered by a
valid TUF metadata set with an explicitly authorised recovery target.

**As implemented in this build:** the agent has a TUF client (`-update-url`, `-tuf-root`) that
verifies `root` → `timestamp` → `snapshot` → `targets` against the trusted root, follows root
rotations, enforces metadata expiry and persists every verified version, so a replayed older
metadata set is refused after a restart as well as within one process. Metadata is signed in
canonical JSON form with Ed25519, and a signature is checked before any field of the metadata
is used. The target is this platform's `agent/<os>-<arch>` entry; its `custom` object declares
`version`, `protocol`, `os`, `arch`, optional `product`, `channel`, `min_protocol`,
`max_protocol` and `min_updater_version`, and an optional `recovery` flag. A target whose hash
or length does not match, that names another product or channel, that speaks another protocol
or platform or falls outside the declared protocol range, that needs a newer running updater
than this build, or that is not newer than the installed version (unless it is an authorised
recovery target) is refused with the code from §12. A verified target is streamed into `<state-dir>/update/staged` while being hashed.

When the management server reports an approved release for the agent's channel, that approval
is the install pointer: a verified target that is not exactly that release at that SHA-256 is
refused with `release_not_approved` before anything is downloaded. Approval can only withhold a
release — it never authorises a package the TUF metadata above did not sign — so a compromised
server can freeze an update but cannot ship one. A server that sends no approval does not gate
updates, which keeps an older server working with a newer agent.

A rollout narrows that pointer without changing anything here: the server offers the release
only to the devices whose wave has started, so an agent sees the same directive, later. A plan
names no release of its own — it takes the channel's approved version and hash — so a rollout
can delay an update for part of a fleet but can never offer one that was not approved. A
halted plan withholds the release from every device until it is resumed or cancelled.

A wave targets its devices in one of three ways: by device id, by the group an operator put the
device in, or by a share of the channel placed by a stable hash. An explicit selection decides
before the share, so a named device is not also placed by a bucket, and a device belongs to at
most one wave. The group is the server's record, set through `POST
/api/v1/admin/device-group`, so a device cannot move itself into a wave. A wave can also
promote on health: its window opens only once the wave before it is complete and reported no
failures, so a bad canary stops the plan instead of the next wave inheriting it. A wave that
reached no device has reported nothing about the release, so it does not promote the next wave
either: a group that emptied must not pass as a canary. A wave held back that way is `blocked`,
not `pending`, and its devices are withheld until the wave before it is healthy.

`-update-install` keeps a verified target: the running binary is moved to
`<binary>.previous`, the staged file takes its place, and `<binary> -selftest` (bounded at 5
minutes) checks the state directory, stored identity, policy and queue. A failed self-test
restores the previous binary and reports `health_check_failed`; an interrupted install is
finished or undone on the next start from a marker file; and a rollback that cannot restore
anything reports `recovery_required` instead of pretending the endpoint is healthy. Identity,
enrollment and configuration are never touched, because only the executable is replaced.
Every attempt is appended to `<state-dir>/update/audit.log` and queued as an `update` log
entry, so the server sees it on the next sync; a target already staged with the same hash is
reused instead of downloaded again, and its report is not queued twice. The running process
keeps the old code until it is restarted, so an install takes effect on the next service
start; because the running build therefore still reports the replaced version, a successful
install records the installed version in `<state-dir>/update/state.json` together with the
SHA-256 of the binary it describes, and later checks treat that version as installed only
while the installed binary still hashes to it. The bytes on disk therefore decide: a target
that is already the live binary is recorded and not installed again (so a crash between the
install and the record cannot overwrite `<binary>.previous`), and a record whose hash no
longer matches the binary (an operator restored `<binary>.previous`, or the binary was
replaced out of band) is ignored, so the restored build is neither taken for the newer
version nor left unable to update again.

The install is not finished when the binary is replaced: it has to be shown to run. `-service
<name>` makes the agent restart the service that runs it — `systemctl restart <unit>` on Linux,
`ControlService`/`StartService` on the SCM service on Windows — so the new build takes over
instead of waiting for an operator. On Windows the agent *is* that service: it runs under the
service control manager through a service wrapper that reports start-pending, running and stopped in
that order (a stop that arrives during startup drops the running report rather than sending it
after stop-pending), turns a stop request into a cancelled sync loop (the queue write in flight finishes first) and
reports an error from the agent as a non-zero exit code. Stopping the service ends that process,
so the stop and the start cannot both come from it: `-service` restarts spawn a detached copy of
the binary (`-restart-service`, an internal flag) that stops the service, waits for
`SERVICE_STOPPED` and starts it again, and whatever build is at the live path is the one it
starts. The helper's outcome can only be observed by itself, so it is appended to the same audit
log (`service_restarted`, or `restart_helper_failed` with the SCM's error). Every install writes
`<state-dir>/update/restart.json` naming the version and the SHA-256 of the installed binary; the
first process that starts with those bytes live records its own start once, and the timestamp is
never refreshed afterwards, so a build that crash-loops uses up its window instead of earning a
fresh one on every start. The restarted build must complete a sync with the server within five
minutes (a service is not required for this part: an endpoint restarted by hand, a reboot or a
supervisor is verified the same way). A successful sync clears the record, audits
`restart_verified` and reports `update active: <version>`. A restarted build that fails its local
self-test, that the server refuses as incompatible, or that has used up its window without a
successful sync while the server answered is rolled back: the retained binary is restored over
the live path, the failed build is kept aside as `<binary>.failed`, the record is cleared and the
rollback is audited and reported, and the service is restarted again into the previous version.
The version and hash that failed are then refused by the update check (`health_check_failed`), so
an endpoint cannot install, roll back and install the same build
forever; a republished build with different bytes, or an explicitly authorised recovery target,
is still accepted. A server that is merely unreachable does not roll an install back while the
build runs: an outage on the management side must not turn into a fleet-wide rollback. A start
that finds the window already used up still rolls the build back before trying to sync again,
because that is what a crash loop looks like. A rollback that cannot restore anything reports
`recovery_required`.

One failure cannot be rolled back by the endpoint itself: a build that passes its install-time
self-test and then cannot start at all. The only process that could perform the rollback is the
build that does not start, so nothing is rolled back automatically — on Windows the detached helper
records the SCM's refusal as `restart_helper_failed`, on Linux `systemctl restart` fails in the
process the stop then kills and the unit's state is left to systemd. The install is not claimed to
have succeeded: `restart.json` and the retained `<binary>.previous` stay in place for the
documented recovery, and restoring that binary makes the restored build drop the stale record as
`restart_superseded` instead of reporting itself verified.

The service manager's retry policy is the recovery for the crash rather than the failed start:
`Restart=on-failure` on Linux and SCM recovery actions on Windows start the same image again, so a
crash loop uses up the `started_at` written by its first process and one of those restarts finds the
window gone and rolls the install back through the path above. The retry is not evidence about the
build: a build that cannot start at all is retried the same way and then left failed
(`StartLimitBurst`) or stopped (the SCM's final `none` action) for the operator, because the retry
starts the very bytes that do not run.

The console at `/` renders the current policy assignments (fleet-wide and per device group,
with revision, schema version and publish time), release approval and rollouts, from
the same views the API returns: each channel's decision and each plan's waves with their targets, scheduled
start, maintenance window closing time, state, progress and reported failures. The console
also carries write forms for the actions an admin account may take from the page — assigning
and cancelling a `collect` job, recording a release approval or rejection, triaging a
vulnerability finding and approving a pending enrollment — with a per-account form token and
the same API handler, role, device scope, actions-list check and audit record as the JSON
endpoints. A viewer sees no form. Rollout planning and state changes stay on the API or the
CLI. The device
table shows each device's policy drift — reported against offered revision, marked `behind`,
`ahead` or `current` — and a `Policy drift` filter narrows the table to drifted devices;
the CLI `policy drift` command prints the same rows. The merged findings of the devices in the
account's scope are available read-only at `GET /api/v1/admin/findings/export` as JSON or CSV
(`format=csv`), and `cscanner-cli findings export [-format json|csv]` prints the same export;
reading it writes no audit record. Release
approval and staged rollouts are
implemented: the server names the release and hash an agent may install, decides which devices
may install it and when — by device id, by group, by share of the channel, by the health of the
wave before it, and by the end of the wave's maintenance window — and anything else is refused
in `blocked(approval)`. Also not implemented: the packaging that
installs the service definitions and
starts the agent with `-service` (the systemd unit with its `Restart=` policy, the SCM service
with its recovery actions; `DEVELOPMENT.md` §10), detached package signatures and OS package
installers. The agent now enforces the delivery window itself: it does not check for or install
an update before the update directive's `not_before` or outside the policy maintenance window
(`blocked(window)`), and it does not run a job outside its own window or the policy maintenance
window. A rollout wave's window is still enforced by the server withholding the directive, and
the agent-side checks are an additional defence, not a substitute.

Root key rotation is implemented: a newer root is accepted only when it satisfies both the
currently trusted root role's threshold and the new root role's own threshold, so the old
root authorises the change and the new root keys countersign it (`UPGRADE.md` §5). A root
signed by only one side is refused with `verify`, and a refused root leaves the trusted one
unchanged; after an accepted rotation, later rotations are authorised by the new root role.

## 10. Diagnostics

- `diag` module exposes: local health, module status, queue depth/age, last sync detail,
  connectivity test, TUF metadata state, installed versions, and support-bundle generation.
- Support bundles are redacted (no private keys, no credentials, no tokens) and are only
  uploaded when an operator explicitly requests it. Bundle contents are listed in the bundle
  manifest before upload.
- Local IPC (named pipe / unix socket) is restricted to administrators and MUST authenticate
  the caller.

**As implemented in this build:** the `diag` surface is an operator-invoked command over the
local state directory or the running agent's admin-only local IPC endpoint.
`cscanner-agent -diag -state-dir <dir>`
prints `Diagnostics` JSON with local health, module status for `core`, `inventory`, `patch`,
`config`, `policy`, `update` and `diag`, queue depth/bytes/pressure/oldest age and the cumulative
eviction and retention removal counts (read without mutating the queue), the last sync
attempt (success or failure, recorded in `<state-dir>/last-sync.json`, including the last
measured clock offset),
identity enrollment state and certificate expiry, TUF metadata versions and staged/installed
records, and installed versions. `-diag-connectivity` adds an operator-requested test of the
server's `/healthz` endpoint over the agent's TLS trust and client certificate;
`-support-bundle <file>` writes a ZIP whose first member is `manifest.json`, listing every
member with its size and SHA-256. The bundle holds `diagnostics.json`, a config summary without
secrets, and the update audit log when present. Every string is redacted before it enters
diagnostics or a bundle: PEM blocks, bearer tokens and credential fields never appear, and no
private key, certificate, credential or enrollment token is copied. A bundle is written only to
the path an operator names and is never uploaded automatically. An explicit upload is the
local IPC operation `upload_bundle`, requested by an authenticated administrator with
`cscanner-agent -support-bundle-upload` (or an IPC client). The running agent sends the
redacted bundle to `POST /api/v1/diag/bundle` with its enrolled identity and signed envelope
(as described in §6); the server validates the archive and manifest, stores it under
`<data-dir>/diag-bundles/` at 0600, and answers `201` with the bundle id, SHA-256, size and
entry count. The sync loop never calls the upload path. An upload request from a refused
local caller is rejected with `unauthorized` before any bundle is built or sent.

The local IPC endpoint is admin-only and authenticates its caller. The agent serves it while
running: `/run/cscanner/agent.sock` on Linux (directory `0700`, socket `0600`, owner root) and
`\\.\pipe\cscanner-agent` on Windows (DACL grants access only to LocalSystem and the built-in
Administrators group, and remote pipe clients are rejected). `-diag-socket <path>` changes the
endpoint and `-diag-socket none` disables it; a failed bind is logged and does not stop the
agent's sync work. On Linux the server reads the kernel-reported peer UID (`SO_PEERCRED`) and
accepts only UID 0. On Windows the server reads the client process token and accepts only
LocalSystem or an Administrator whose Administrators group is enabled (not deny-only). A
refused caller is logged and receives a structured `unauthorized` answer with no diagnostics.
One newline-delimited JSON request and response are exchanged per connection, with a 1 MiB
request ceiling, a 32 MiB response ceiling and a 15-second deadline. Operations are `ping`,
`diagnostics` (with optional `connectivity: true` for the `/healthz` test),
`support_bundle` (returns the manifest and the redacted ZIP as base64) and `upload_bundle`
(explicitly sends the redacted bundle to the management server and returns the manifest and
upload receipt). `-diag-ipc` makes `-diag` or `-support-bundle` query the running agent's
endpoint instead of reading the state directory directly; the server still authenticates the
caller, so a non-admin user is refused.

## 11. Audit and logging

Every agent records locally, in a protected append-only log. As implemented, the agent
appends one JSON object per line to `<state-dir>/agent-log.jsonl` (file mode 0600, state
directory 0700) and rotates to `agent-log.jsonl.1` at 1 MiB, so retention is bounded to two
files. A write failure is ignored so an unwritable log never breaks sync or update work.
String values pass through the same redaction the diagnostics surface uses, and the log is
never uploaded automatically. Records cover:

- start/stop with version, platform, architecture and channel; health transitions between
  a successful and a failed sync
- enrollment and enrollment failure, identity renewal, revocation detection (including a
  persisted revoked marker found at startup)
- policy accept with revision and schema version, policy reject with code and detail
- every sync attempt and result, with accepted/rejected counts, queue depth and rejected
  item ids with their codes; update outcomes (check, verify, stage, install, rollback,
  recovery)
- storage pressure transitions, queue evictions under pressure and retention removals
- authorization failures on local IPC, and an unavailable local IPC endpoint

The log MUST NOT contain private keys or enrollment tokens; redaction replaces PEM blocks,
bearer tokens and credential fields before a record is written.

## 12. Error model

Errors are structured: `code`, `module`, `severity`, `message`, `retryable`, `detail`.
Codes are stable and documented; unknown codes are logged verbatim rather than dropped.
Standard codes include `server_unreachable`, `tls_failure`, `auth_failed`,
`client_certificate_required`, `device_mismatch`, `device_not_enrolled`, `device_revoked`,
`device_pending_approval`,
`signature_invalid`, `replay_detected`, `enroll_token_invalid`, `enroll_csr_invalid`,
`incompatible_agent`, `schema_invalid`, `unauthorized`, `forbidden`, `busy`, `rate_limited`,
`metadata_expired`,
`rollback_detected`, `downgrade_blocked`, `update_verify_failed`, `release_not_approved`,
`health_check_failed`,
`recovery_required`, `storage_pressure`, `clock_skew`, `assessment_incomplete`,
`not_implemented`, `internal_error`.

## 13. Resource limits

- Default CPU ceiling during collection: 25% of one core; I/O concurrency bounded.
- Assessment respects a configurable throttle and yields to interactive load.
- Memory ceiling: 256 MiB resident target, enforced by streaming collection and bounded
  result sets rather than buffering entire inventories.
- The agent MUST NOT hold the server connection open idle; sync is periodic.

## 14. Future module mechanism (reserved, not implemented)

When signed modules are introduced, all of the following are required:
cryptographically signed modules, trusted module manifests, version compatibility checks,
dependency verification, integrity verification, restricted execution permissions,
isolation where practical, module rollback, and audit logging. Unsigned modules and
arbitrary code execution through the module system are permanently prohibited.
