# CScanner Threat Model

Method: asset-driven, adversary-driven analysis aligned with STRIDE. Reviewed whenever the
architecture, update system or agent privilege model changes. Normative mitigations are
referenced from [`ARCHITECTURE.md`](ARCHITECTURE.md), [`AGENT_SPEC.md`](AGENT_SPEC.md) and
[`SECURITY.md`](SECURITY.md).

---

## 1. Assets

| Asset | Why it matters | Impact if compromised |
| --- | --- | --- |
| **Release signing keys** (root, targets, package) | They authorise code that runs as root/SYSTEM | Total fleet compromise |
| Agent binaries/packages in distribution | Executed with highest privilege | Same as above |
| Management server code and database | Fleet inventory, findings, policy | Data disclosure, false assurance, disruptive policy |
| Agent identity keys / certs | Authenticate a device | Impersonation, false data, traffic injection |
| Enrollment tokens | Bootstrap trust | Unauthorised device enrollment |
| Inventory and findings data | Reveals unpatched, exploitable hosts | Attacker target list |
| Policy documents | Change endpoint behaviour | Deliberate weakening of posture |
| Audit log | Accountability and forensics | Loss of detection and non-repudiation |
| Operator credentials/sessions | Administrative control | Full administrative compromise |
| Update metadata (TUF) | Gate for installations | Rollback/replay, stale-content attacks |

## 2. Adversaries

| Adversary | Capability | Motivation |
| --- | --- | --- |
| **A1 Network attacker** | MITM, replay, traffic analysis on agent↔server and agent↔update paths | Credential theft, false data, blocking updates |
| **A2 Compromised management server** | Full control of server code, DB, API responses, release pointers, policy | Turn fleet into attacker-controlled execution platform |
| **A3 Compromised update origin** | Serve arbitrary metadata/packages | Same as A2 if TUF were absent |
| **A4 Malicious/compromised insider with server admin** | Change policy, approvals, targeting | Disrupt or mislead; cannot sign code |
| **A5 Local unprivileged user on endpoint** | Read/write where permitted, local IPC attempts | Escalate to SYSTEM/root via agent |
| **A6 Local administrator on endpoint** | Full local control, can stop/alter agent | Suppress findings; not fleet-wide |
| **A7 Supply-chain attacker** | Compromise a dependency or build | Backdoor release |
| **A8 Release-workstation attacker** | Access offline signer | Sign malicious releases (highest impact) |
| **A9 Unauthorised device** | Attempt enrollment/sync | Pollute data, gain access |

## 3. Trust boundaries and primary threats

### TB2 — Agent ↔ Management server

| Threat | STRIDE | Mitigation |
| --- | --- | --- |
| Impersonate server to agent | Spoofing | mTLS with pinned/validated CA, no skip-verify |
| Impersonate agent | Spoofing | Agent certificate, signed request envelope, nonce freshness |
| Replay a captured sync | Tampering | Nonce + timestamp window; idempotent `item_id` |
| Forged findings to hide exposure | Tampering | Per-device authentication, audit, anomaly signals; server records provenance |
| Server instructs agent to run arbitrary commands | Elevation | No remote-execution channel; policy schema is declarative and closed |
| Cross-device data access by an agent | Info disclosure | Agent-scoped authorization, no device id from client accepted for other devices |
| Server pushes unverifiable policy | Tampering | Signed policy envelope, pinned policy key, revision monotonicity, closed schema |
| Server dispatches work repeatedly to exhaust an endpoint | DoS | One queued result per job id (each job runs at most once), bounded collection, queue protection |
| DoS by oversized/malformed payloads | DoS | Schema validation, size/rate limits, bounded batches |

### TB3 — Server/agent ↔ Update plane (the critical boundary)

| Threat | STRIDE | Mitigation |
| --- | --- | --- |
| Server points agents at attacker-chosen package | Tampering | TUF `targets` signed offline; server cannot mint trust. An approved release is a pointer by version and hash, so it can withhold a target but never substitute one. A rollout narrows that pointer wave by wave and takes its release from the pointer, so it can delay a release but never substitute one. A wave's targets — device ids, groups an admin set, a share of the channel — its promotion on the previous wave's health and the end of its maintenance window decide only which devices see the pointer |
| Update origin serves modified package | Tampering | Hash/length pinning in `targets.json`, plus detached package signature |
| Replay old signed metadata/package | Tampering | Rollback protection (metadata versions), downgrade protection (installed version, verified against the installed binary's hash) |
| Freeze attack (serve nothing new) | DoS | Timestamp expiry forces failure rather than indefinite stale trust; operators alerted |
| Expired metadata accepted | Tampering | Hard expiry check, fail closed |
| Wrong platform/architecture package | Elevation/DoS | Explicit platform, arch and compatibility checks in targets metadata |
| Signing-key compromise | Spoofing | Offline threshold root, separated roles, rotation/revocation procedure |
| Compromised snapshot/timestamp key | Tampering (limited) | Online keys limited to freshness; cannot authorise new targets |

### TB4 — Agent process ↔ Operating system

| Threat | STRIDE | Mitigation |
| --- | --- | --- |
| Unprivileged local user reads identity keys | Info disclosure | OS keystore / `0600` root-only state dir |
| Local user tampers with queued findings | Tampering | Protected directories, no ACL inheritance, integrity checks |
| Local IPC abused to reconfigure agent | Elevation | Admin-only IPC, caller authentication |
| Support bundle leaks secrets or uploads without an operator | Info disclosure | Bundles are redacted before they enter diagnostics or the archive (no private keys, certificates, credentials or tokens); upload is a separate explicit `upload_bundle` IPC operation behind the admin caller check, never part of sync; the server validates the manifest, member names, sizes and hashes, never extracts the archive, and stores it at 0600 under `<data-dir>/diag-bundles/` |
| Symlink/path traversal during install | Elevation | Fixed install paths, no client-supplied paths, atomic rename in same directory |
| Non-atomic replacement leaves broken agent | DoS | Stage + verify + atomic rename + health check + rollback |
| Detached restart helper restarts a service it should not | Elevation | The helper acts only on the `-service` name it was given, which must match the service-name pattern; it holds no privileges of its own and the SCM applies the agent's, so a caller without service rights is refused |
| Rollback to vulnerable version | Elevation | Downgrade protection, retained versions restricted to recovery path |
| Agent crash-loop after bad update | DoS | Health-check-gated commit, automatic rollback, `recovery_required` state; the post-restart window runs from the first start, so repeated starts do not extend it |
| New build starts but cannot work (no sync, incompatible protocol) | DoS | The restarted build must complete a sync within its window: a refusal, or a window used up while the server answered, restores and restarts the retained version and reports the failure on the next sync. An unreachable server is waited out instead of rolling a fleet back |
| Bad release installed in a loop (install → rollback → install) | DoS | The version and hash that failed its post-restart check is refused (`health_check_failed`) until a republished build with different bytes or an authorised recovery target appears |

### TB1 — Operator ↔ Management server

| Threat | STRIDE | Mitigation |
| --- | --- | --- |
| Stolen session/cookie | Spoofing | Short-lived sessions, rotation, HttpOnly/Secure/SameSite, re-auth for sensitive ops |
| CSRF on mutating endpoints | Tampering | Same-origin checks + CSRF tokens |
| Privilege escalation between roles | Elevation | Server-side RBAC on every object/action |
| XSS via imported inventory strings | Elevation | Output escaping, CSP, no `eval`, treat imported data as data |
| Brute force / credential stuffing | Spoofing | Rate limiting, lockout/backoff, audited failures, strong password policy |
| Missing accountability | Repudiation | Append-only audit with actor, object, outcome |

**Status.** The console and `GET /api/v1/devices` require a per-user operator account, and
revoking a device or assigning work additionally requires the `admin` role: a browser is
challenged for Basic credentials, a script passes `-u`, and the password is verified against a
PBKDF2 hash in constant time (row 3, at the granularity of two roles). An account may also
carry a `groups` list, which bounds both what it can see (device view and console filtered to
those groups) and what it can change (device actions only inside those groups; fleet-wide
actions and views refused with `403 forbidden`), and every scope refusal is audited. Refused credentials and
every administrative decision are appended to an append-only audit trail naming the account
(row 6); a successful read is not recorded, because a record per page view would say nothing
that an action record does not. The trail is readable through `GET /api/v1/admin/audit` and the
console's **Audit trail** section by either role and by nothing else, so the answer that
answers row 6 is itself behind an operator account; it carries the account, the remote address
and the action, never a password. The server never deletes a record, so the trail cannot be
shortened through the API, and the size of the file is bounded by the operator's own retention
policy (`DEPLOYMENT.md` §5). One read scans at most 64 MiB and holds the trail's write lock
while it does, so either role can delay an audited action by at most one scan; that cost is
the price of never reading a half-written record, and it is stated rather than left out. The
read routes are GET-only and no session cookie exists, so
there is no cookie to steal (row 1). The console's write forms are POSTs back to this server
with a per-account token (an HMAC of the user name keyed with the account's stored PBKDF2
hash, carried in the page body and the POST body, never in a URL or cookie), checked before
the shared API handler runs; the page's CSP sets `form-action 'self'` and disallows script.
A form post without the account's token is refused `403` and recorded as `access.refused`
(row 2), and an accepted form is validated, authorised and audited by the API handler itself
(rows 3 and 6). The hashing work one request can cause is bounded: one
verification runs at a time process-wide, a request waits at most two seconds before `503
busy`, and a success is reused for sixty seconds.

The operator CLI (`cmd/cscanner-cli`) sits on the same trust boundary and adds no authority of
its own: it holds no credential store, takes the password from `CSCANNER_PASSWORD` or piped
standard input rather than a flag (so it cannot be read out of a shell history or a process
list), and sends one request at a time with the same Basic credentials, so the server's role
check and audit record decide what it may do and what is recorded. A release build refuses
`-insecure-dev-tls`, and a plain-http server is accepted only on loopback, so a release binary
cannot be pointed at an unverified server or carry an operator password over a network in
clear.

`GET /readyz` is open like `/healthz` and carries no device data: it reports the data
directory's writability, its free space and whether a patch catalogue is loaded. The
notification webhook is operator-configured, outbound only, and does not follow redirects; its
body names a device and the failure text that device reported, so the endpoint it reaches is as
sensitive as the console it complements and belongs on the management network.

Vulnerability intelligence feeds are untrusted external input: they are fetched over HTTPS
(plain HTTP only on loopback for tests), response bodies are capped at 64 MiB, vendor batches
are validated before merging, URLs are operator-configured rather than device-supplied, and the
feed URL and parse results are never treated as code or sent to agents. A stale, failed or
missing feed makes vulnerability assessment incomplete rather than clean, and feed and triage
administrative actions are audited (`vuln_intel.refresh`, `finding.triage`).

Row 5 is covered as well: failures are counted per attempted account and per peer address, and
at five consecutive failures the key is locked out with a cooldown of thirty seconds that
doubles per further failure and stops at five minutes. A locked key is refused `429
rate_limited` with `Retry-After` before any password is hashed, even when the password is
correct; a success clears both counts, and an attempt made during a cooldown does not extend
it — the lock state is re-checked before a failure is counted, so one already in flight when the
cooldown began does not either — so a lockout always ends on its own. The failure that starts a cooldown is one audit record
(`auth.locked`); the probes refused while it holds are logged but not recorded, so a refused
client cannot grow the trail at network speed (row 6). The counters are in memory, bounded and
evicted least-recently-used, so they are lost on restart and an attacker able to make very many
distinct attempts could evict an older lockout. Three residual costs are named rather than
hidden: a client that keeps the hashing slot busy still makes the console answer `503` until it
stops (that attempt is not counted, because nothing was checked); anyone who knows a user name
can delay that account by up to five minutes at a time; and behind an unconfigured reverse
proxy every operator shares the proxy's peer address, so the per-source counter covers the
proxy rather than the client. An operator who lists the proxy's address or CIDR range in
`-trusted-proxies` / `trusted_proxies` makes the server walk `X-Forwarded-For` from the right
and key on the first address that is not itself a trusted proxy; a request whose direct peer is
not listed never has its header read, and a malformed chain falls back to the peer, so an
untrusted client cannot choose its own bucket. The audit remote address follows the same rule.
Console XSS is constrained by the escaping and CSP of the served page (row 4), not by an
import-time sanitiser.

### TB5 — Release workstation ↔ Repository

| Threat | STRIDE | Mitigation |
| --- | --- | --- |
| Signer connected to internet | Elevation | Air-gapped signer; media transfer only |
| Single compromised signer key | Spoofing | Threshold signing (e.g. 2-of-3), separate custodians |
| Signed artifact differs from reviewed source | Tampering | Reproducible builds, checksum comparison in CI |
| Accidental publication of private key | Info disclosure | Key material never on repo hosts; pre-commit/CI secret scanning |

### TB6 — Enrollment

| Threat | STRIDE | Mitigation |
| --- | --- | --- |
| Token leak/reuse | Elevation | Short expiry, scoped, usage-limited, single-purpose, audited, revocable |
| Rogue device enrollment (A9) | Spoofing | Token scope + admin approval option + device review queue |
| Re-enrollment to reset identity | Repudiation | Enrollment epoch recorded; old identity retained/revoked explicitly |

**Status.** Implemented: single-use tokens with expiry, spent-token ledger persisted, a
server-issued device id (the agent cannot choose the identity it is recorded under), an
Ed25519 agent CA whose certificates carry client-authentication EKU only, operator-token
revocation, and refusal of any sync from a device that is not enrolled or is revoked.
Transport authentication is now enforced: a sync must present the issued certificate over
mutual TLS and carry a signed envelope, so a caller cannot claim another device id in the
body and a captured batch cannot be replayed (`AGENT_SPEC.md` §5). An enrolled agent renews
its certificate over that identity before the 365-day expiry (`AGENT_SPEC.md` §4.3); the
server requires the current certificate on record, keeps the device id and epoch, records
the new key so the previous key can no longer sign requests, and refuses a revoked identity.
The agent persists a `revoked` marker when the server reports `device_revoked` and stops
contacting the server across restarts. An enrollment token may name a group, and the device
it enrolls starts in that group, which a rollout wave can target by name; the group is the
server's record and the agent cannot choose it. The Agent CA publishes a signed X.509 CRL at `GET /api/v1/pki/crl` with the serials and
times of revoked device certificates (valid seven days, no device ids or tokens, public by
design); server-side revocation from the stored identity on every request remains the
primary enforcement. A token may also set `require_approval`: its device is enrolled and its
identity recorded, but sync and renewal are refused with `403 device_pending_approval` until
an admin approves it through `POST /api/v1/admin/device-approve` (audited as
`device.approve`); the device view and console show the pending state, and a pending device
is rejected by revoking its identity. Not implemented
from this table: OCSP (the CRL is the distribution mechanism).

## 4. Supply chain (A7)

| Threat | Mitigation |
| --- | --- |
| Malicious dependency update | Pinned versions, lockfile, dependency review, vulnerability scanning in CI |
| Compromised build environment | Reproducible builds, build provenance, independent rebuild comparison before release |
| Tampered release artifact | Package signature (offline key) + TUF hash pinning + published checksums |
| Typosquatted dependency | Reviewed allowlist for new direct dependencies |

## 5. Offline and availability threats

| Threat | Mitigation |
| --- | --- |
| Long disconnection loses findings | Bounded durable queue, protection of security data, pressure state instead of silent deletion |
| Clock manipulation to fit maintenance window | Server time in each sync and heartbeat response, a `clock_skew` notice to the local log, the server log and diagnostics when the local clock differs by the five-minute envelope window, and a monotonic queue counter that keeps production order when the clock moves backwards |
| Stampede on server recovery | Jittered backoff, per-agent rate limits, `next_after_seconds` |
| Storage exhaustion on endpoint | Soft/hard limits, eviction order prioritising low-value data, `degraded` health |
| Server DB loss | Backup/restore procedure in `DEPLOYMENT.md`, migrations, audit retention |

## 6. Residual and accepted risks

| Risk | Rationale / compensating control |
| --- | --- |
| Endpoint local admin can stop or tamper with the agent | Requires admin; server detects missing heartbeats and reports staleness; tamper-evidence is a future enhancement |
| Compromise of an endpoint exposes that endpoint's identity key | Key confined to one device; revocable; no fleet-wide authority |
| Update content (vulnerability definitions) freshness cadence | Content signed and versioned; staleness surfaced in UI and agent health |
| Single-node server is a single point of failure | Documented deployment guidance; HA is a roadmap item |
| No hardware attestation of agent integrity in v1 | Roadmap; relies on verified TUF package trust and OS protections |
| Offline agents cannot receive new policy | Explicitly acceptable per offline-first mandate; local schedules continue |

## 7. Explicitly out of scope (v1)

- Protecting against an attacker who holds the offline root/targets keys (that incident is
  handled by the key compromise procedure, not by architecture).
- Kernel-level or firmware rootkits on endpoints.
- Physical attacks on the server host.
- Multi-tenant hostile isolation between unrelated customers.
