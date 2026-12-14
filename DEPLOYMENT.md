# Deployment

Deployment guide for a self-hosted CScanner installation. Commands are normative once the
corresponding binaries exist; the requirements here are permanent.

> **Status of this guide.** It describes the target deployment. The current build takes
> flags only and keeps its state in `--data-dir` (`state.json`, single node). The patch
> catalogue is a JSON file passed with `--catalogue` (entities in
> [`ARCHITECTURE.md`](ARCHITECTURE.md) §6.1); without one, devices report `catalogue_gap`.
> PostgreSQL, `migrate`, `bootstrap-admin` and the TOML configuration file described below are
> **not implemented yet**, so §1–§2 cannot be followed literally and the process is
> configured with flags. TLS, agent authentication and operator authentication **are**
> implemented: with `-enroll-token-file` and `-users-file` the server serves TLS,
> requires the issued client certificate on every sync, verifies a signed request envelope and
> closes the console behind per-user operator accounts. Pass `-tls-cert` and `-tls-key`; otherwise a
> self-signed development certificate is generated once under `<data-dir>/tls`. Without
> enrollment the server is a local development tool that refuses a non-loopback bind unless
> `-allow-unauthenticated-nonloopback` is passed. See [`ARCHITECTURE.md`](ARCHITECTURE.md)
> §4.4 for the implemented surface.

---

## 1. Support matrix

| Component | Requirement |
| --- | --- |
| Server host | Linux x64/arm64 (container supported), 2 vCPU, 4 GiB RAM, 20 GiB disk minimum |
| Database | None today: `-data-dir` holds one atomically replaced JSON document (PostgreSQL is the design target for scale, not implemented; see the status note above) |
| Network | Agents reach the server on one HTTPS port only; agents never accept inbound |
| TLS | X.509 server certificate from an operator CA or a public CA; private key never in git |
| Reverse proxy | Optional but recommended (TLS termination, rate limiting, request size limits) |
| Update origin | Static HTTPS origin for TUF metadata and packages, or offline media |
| Signing | Separate offline workstation/HSM; not part of the deployment |

Sizing: assume ~10–40 KiB of storage per device per day of findings/inventory churn; plan
database growth and retention accordingly.

## 2. Single-node installation

1. **Create the database.**

   ```sql
   CREATE ROLE cscanner LOGIN PASSWORD '<strong-secret>';
   CREATE DATABASE cscanner OWNER cscanner;
   ```

2. **Install the server binary** to `/usr/local/bin/cscanner-server` (mode `0755`, root-owned)
   or run the container image.

3. **Create the configuration** at `/etc/cscanner/server.toml` (mode `0640`, owned by the
   service user):

   ```toml
   listen = "127.0.0.1:8443"
   external_url = "https://cscanner.example.internal"
   database_url = "postgres://cscanner@localhost:5432/cscanner?sslmode=require"
   tls_cert = "/etc/cscanner/tls/server.crt"
   tls_key  = "/etc/cscanner/tls/server.key"
   ca_cert  = "/etc/cscanner/tls/agent-ca.crt"
   agent_ca_key = "/etc/cscanner/tls/agent-ca.key"   # protect as a secret
   policy_signing_key = "/etc/cscanner/keys/policy-signing.key"
   update_origin = "https://updates.example.internal/cscanner/"
   data_dir = "/var/lib/cscanner"
   log_level = "info"
   ```

   Configuration precedence: file → environment (`CSCANNER_*`) → flags. Secrets may be
   supplied through environment variables or a secret store instead of the file.

4. **Initialise** (creates schema, CA, and the first administrator):

   ```bash
   cscanner-server migrate --config /etc/cscanner/server.toml
   cscanner-server bootstrap-admin --config /etc/cscanner/server.toml --email admin@example.internal
   ```

   The bootstrap command prints a one-time password or enrollment link; it is not stored.

5. **Service unit** (systemd):

   ```ini
   [Unit]
   Description=CScanner Server
   After=network-online.target postgresql.service

   [Service]
   Type=simple
   User=cscanner
   Group=cscanner
   ExecStart=/usr/local/bin/cscanner-server serve --config /etc/cscanner/server.toml
   Restart=on-failure
   RestartSec=5
   NoNewPrivileges=yes
   PrivateTmp=yes
   ProtectSystem=strict
   ProtectHome=yes
   ReadWritePaths=/var/lib/cscanner /var/log/cscanner
   AmbientCapabilities=CAP_NET_BIND_SERVICE

   [Install]
   WantedBy=multi-user.target
   ```

6. **Verify:** `systemctl status cscanner`, `curl -fsS https://cscanner.example.internal/healthz`,
   then sign in to the console and confirm it lists the fleet. A successful read is not an
   audit record: the trail shows the administrative action you take next (§4) and any refused
   sign-in.

### Container image (the install that exists today)

`packaging/server/Dockerfile` builds the implemented server: a static binary on a distroless,
non-root runtime image. It takes flags, not the TOML file above.

```bash
docker build -f packaging/server/Dockerfile --build-arg VERSION=1.0.0 -t cscanner-server:1.0.0 .

mkdir -p /etc/cscanner/tls
# Place these before the container starts:
#   /etc/cscanner/tls/server.crt, server.key   operator TLS certificate
#   /etc/cscanner/enroll-tokens.json           single-use tokens (0600)
#   /etc/cscanner/users.json                   operator accounts (0600), created with:
#     docker run --rm -i -v /etc/cscanner:/etc/cscanner cscanner-server:1.0.0 \
#       -add-operator alice -role admin -users-file /etc/cscanner/users.json

docker run -d --name cscanner-server -p 8443:8443 \
  -v /etc/cscanner:/etc/cscanner:ro \
  -v cscanner-data:/data \
  cscanner-server:1.0.0
```

- The image starts with `-addr 0.0.0.0:8443` and the enrollment and TLS flags. Without the
  token files the server exits instead of serving an unauthenticated non-loopback listener, so
  a missing mount fails closed.
- It runs as the distroless `nonroot` user (65532). A named volume for `/data` inherits that
  owner from the image; a bind mount must be `chown 65532:65532` itself.
- `/data` holds `state.json`, the agent CA and the policy signing key. Back it up as one unit
  (§6) and treat it as a server secret.
- The console and `GET /api/v1/devices` answer only to an operator account from
  `users.json`, presented as HTTP Basic credentials: a browser prompts for them and a script
  passes `curl -u alice`. An `admin` account may also revoke a device and assign work; a
     `viewer` may only read. A refused sign-in and every administrative action are appended to
  `/data/audit/audit.jsonl`, inside the data directory and therefore part of the backup; a
  successful read of the fleet is not recorded. Password verification is bounded — one hash at
  a time, a two-second wait before `503 busy` with `Retry-After`, and a minute of reuse per
  success — and repeated failures lock that account and address out with `429 rate_limited` for
  a cooldown capped at five minutes. A release is installable only after an admin approves it
  for its channel: `POST /api/v1/admin/releases` with
  `{"channel":"stable","release":"0.3.0","sha256":"<hex>"}`, and
  `GET /api/v1/admin/releases` lists the decisions. A viewer may read the list; deciding needs
  `admin` and is audited. The agent still verifies the package through TUF, so an approval can
  withhold a release but never ship one. Roll it out in stages with `POST
  /api/v1/admin/rollouts` and
  `{"channel":"stable","waves":[{"percent":10},{"percent":90,"starts_after_seconds":3600}]}`:
  the sync response offers the release only to the devices whose wave has started. A wave can
  also end its window: `{"percent":10,"window_seconds":3600}` gives the first wave one hour,
  after which it stops offering the release. A window must close before the next wave starts.
  `GET /api/v1/admin/rollouts/{id}` shows each wave's progress and the devices that reported a
  failed update, and `POST /api/v1/admin/rollouts/{id}` with `{"state":"halted"}` withholds
  the release from the whole channel. A wave can name the devices it covers instead of a share,
  by id or by group:
  `{"channel":"stable","waves":[{"device_ids":["<id>"]},{"groups":["ring-1"],"promote_on_health":true,"starts_after_seconds":600}]}`.
  `POST /api/v1/admin/device-group` with `{"device_id":"<id>","group":"ring-1"}` puts a
  device in a group; an empty `group` takes it out. A wave with `promote_on_health` stays
  `blocked` until the wave before it is complete and reported no failure, and its devices are
  not offered the release until then. The console at `/` shows the same decisions and every
  plan's waves — targets, windows, state, progress and failures — read-only; approve and plan
  through the API or `cscanner-cli` ([`README.md`](README.md) §5). Publish 8443 to the
  management network only
  ([`DEVELOPMENT.md`](DEVELOPMENT.md) §10).
- Monitoring: `GET /readyz` is open, like `/healthz`, and carries no device data. It reports
  whether the data directory accepts a write, its free space against `-ready-min-free` (256 MiB
  by default; the store briefly needs room for two copies of the document), and whether a
  catalogue is loaded. A store or free-space failure answers `503`; a missing catalogue answers
  `200` with `"status":"degraded"`, because agents still sync but no device gets a patch
  verdict. Point the load balancer at `/readyz` and the liveness check at `/healthz`. With
  `-notify-url` the server POSTs one JSON event per failed rollout wave update and per device
  silent for `-notify-silent-after` (24h by default) to a webhook you run. A device an
  operator revoked is not reported silent, because its silence is the outcome you chose.
  Redirects are not followed, a failed delivery is retried each minute, and the record of what
  was sent is in memory, so a restart reports an outstanding event once more; it is pruned to
  the events the stored state still holds, so it does not grow. The body carries the event name,
  time, device id and, for a failed wave, the rollout, channel, release, wave number and the
  device's error message.

## 3. Update origin

The origin serves **only** static files: `metadata/` (root, timestamp, snapshot, targets) and
`targets/` (signed packages). It must not require a token that would let the management
server become the gate for authenticity — authenticity comes from TUF, availability from the
origin.

- Serve over HTTPS with a stable URL recorded in agent configuration.
- Publish atomically: upload packages first, then metadata, newest last.
- Never edit published metadata in place; publish a new version.
- For air-gapped sites, mirror the origin to removable media and import it via the operator
  console; agents then point at the local mirror.

## 4. Agent installation

**Windows** (elevated shell), packaged by `packaging/windows/build-msi.ps1`:

```powershell
msiexec /i cscanner-agent-1.2.0-x64.msi SERVERURL=https://cscanner.example.internal
# Optional extra flags for the service, appended verbatim to its ImagePath:
#   AGENTARGS="-update-url https://updates.example.internal/cscanner -tuf-root C:\ProgramData\CScanner\Agent\tuf-root.json -update-install"

& 'C:\Program Files\CScanner\Agent\cscanner-agent.exe' -server https://cscanner.example.internal `
  -state-dir 'C:\ProgramData\CScanner\Agent' -enroll-token <one-time-token> -once
sc.exe start cscanner-agent
```

The MSI installs to `C:\Program Files\CScanner\Agent`, registers the `cscanner-agent` SCM
service (automatic start, LocalSystem) with the recovery actions below, and keeps the issued
identity and the durable queue under `C:\ProgramData\CScanner\Agent`. It does not start the
service, because an endpoint has no identity until it is enrolled. Uninstalling removes the
service and the program files and leaves that directory in place.

**Linux** (root), packaged by `packaging/linux/build-deb.sh` or `build-rpm.sh`:

```bash
dpkg -i cscanner-agent_1.1.0_amd64.deb        # or: rpm -U cscanner-agent-1.1.0-1.x86_64.rpm
sed -i 's#https://cscanner.example.invalid#https://cscanner.example.internal#' /etc/cscanner/agent.conf

/usr/libexec/cscanner/cscanner-agent -server https://cscanner.example.internal \
  -state-dir /var/lib/cscanner-agent -enroll-token <one-time-token> -once
systemctl enable --now cscanner-agent
```

Both packages install the unit, its default `/etc/cscanner/agent.conf` and the supervisor
policy below, enable the unit, and leave the start to the operator. The unit takes its
site-specific flags from that file; the binary path, `-service cscanner-agent` and
`-state-dir /var/lib/cscanner-agent` are fixed by the package, so the agent's own update can
restart the right unit. `/var/lib/cscanner-agent` is created by the unit's `StateDirectory=`, and
neither package removes it on uninstall.

- Enrollment tokens must be short-lived and scoped to a group; never reuse one across hosts.
- For fleets, distribute deployment scripts that mint a token per host.

Currently implemented enrollment (the packages under `packaging/` install the service; there is
no `install` subcommand, so configuration, enrollment and start are the three steps above):

```bash
# one single-use token per host, in a file the server reads at start
# operator accounts first: -add-operator reads the password from stdin, so use
# `read -rs` rather than typing it into the command line
read -rs OPERATOR_PASSWORD
printf '%s' "$OPERATOR_PASSWORD" | cscanner-server -add-operator alice -role admin \
  -users-file /etc/cscanner/users.json

cscanner-server -addr 127.0.0.1:8443 -data-dir /var/lib/cscanner \
  -catalogue /etc/cscanner/catalogue.json \
  -policy /etc/cscanner/policy.json \
  -tls-cert /etc/cscanner/tls/server.crt -tls-key /etc/cscanner/tls/server.key \
  -enroll-token-file /etc/cscanner/enroll-tokens.json \
  -users-file /etc/cscanner/users.json

cscanner-agent -server https://cscanner.example.internal -state-dir /var/lib/cscanner-agent \
  -server-ca /etc/cscanner/tls/server-ca.crt -enroll-token <one-time-token>
```

- `enroll-tokens.json` is `{"tokens":[{"token":"…","label":"host-01","expires_at":"…"}]}`.
  A spent token is recorded (as a hash) in the server's state document and cannot be reused.
- `users.json` is `{"users":[{"username":"alice","role":"admin","password_hash":"pbkdf2-sha256$…"}]}`.
  Create and extend it with `-add-operator <user> [-role admin|viewer] -users-file <path>`, which
  hashes the password, writes the file `0600` and keeps it out of a shell history. At least one
  `admin` is required; a `viewer` can read the fleet and nothing else.
- The issued certificate is required on the wire. The agent verifies the server against the
  system trust store plus `-server-ca`, presents its certificate, and signs each sync. Server
  and agent clocks must agree within five minutes or the envelope is refused.
- The server creates an Ed25519 agent CA at `<data-dir>/ca/agent-ca.crt` and
  `agent-ca.key` on first use. Treat the key as a server secret and restore both files on
  recovery — replacing them invalidates every issued device certificate.
- Revoke a lost or retired host with an `admin` account. `curl -u alice` prompts for the
  password, so it never appears in the command line:

  ```bash
  curl -fsS -u alice -X POST https://cscanner.example.internal/api/v1/admin/revoke \
    -H 'Content-Type: application/json' \
    -d '{"device_id": "<uuid>", "reason": "host retired"}'
  ```

  The operator CLI sends the same request: `cscanner-cli -server
  https://cscanner.example.internal -user alice device revoke -reason "host retired" <uuid>`.
  The device's next sync is refused with `403 device_revoked`; it does not re-enroll on its
  own.
- To update agents in place, run them as the service named after `-service` (for example
  `cscanner-agent`) — a systemd unit on Linux, an SCM service on Windows — and pass `-update-url`,
  `-tuf-root` and `-update-install`. A successful install restarts that service; the restarted
  build must complete a sync within five minutes or the retained previous version is restored and
  restarted, and the version that failed is refused by later checks. Give the service the supervisor
  policy below, so a build that dies is started again instead of leaving the endpoint down:

  ```ini
  # systemd agent unit, as installed by the .deb/.rpm
  [Unit]
  StartLimitIntervalSec=0

  [Service]
  Restart=on-failure
  RestartSec=5
  ```

  ```bat
  :: SCM service recovery actions, as registered by the MSI
  sc failure cscanner-agent reset= 86400 actions= restart/120000/restart/120000/restart/120000
  ```

  Both retry the same image, and the spacing is what makes the policy work: the agent rolls a
  bad install back when a retry finds the five-minute window its first process recorded already
  used up, so a retry has to happen more than five minutes after the crash. systemd therefore
  has no start limit (five-second retries for as long as it takes), and the SCM's three actions
  are two minutes apart, which puts the third one past the window. A tighter policy — three
  quick retries, or the SCM's usual `restart/5000/restart/5000/none/0` — gives up after ten
  seconds, long before the rollback can run, and leaves the endpoint down with the bad build
  installed. A build that cannot start at all is retried and then left failed (the systemd
  start limit, if you set one) or stopped (after the SCM's last action), never swapped silently. The
  retained `<binary>.previous` is the operator's restore path if it never comes up: rename it back
  over the live binary and start the service, running `systemctl reset-failed` first on Linux,
  because a unit that used up its start limit refuses to start. The stale `restart.json` is left in
  place so the restored build drops it as `restart_superseded`. On Windows the restart runs a detached copy of the agent binary
  (`-restart-service`), so the agent must be started with `-service <name>` for its installs to
  restart the service.
- Before trusting the restart path on a Windows host, run `scripts\windows-service-e2e.ps1`
  from an elevated PowerShell. It registers a throwaway service, prints the SCM state
  transitions for a start, a stop, an install restart through the detached helper and a stop
  issued while the service is starting, then removes the service. A stop issued before the agent
  reports running is often refused with 1061 until the SCM can queue it; the harness prints and
  retries that, and expects no `RUNNING` after `STOP_PENDING` (see `DEVELOPMENT.md` §4).
- The agent must be able to resolve and reach the server and the update origin; no inbound
  firewall rule is required on endpoints.

## 5. Hardening checklist

- [ ] Server reachable only from the management network; database reachable only from the server.
- [ ] TLS enforced with an operator certificate (`-tls-cert`/`-tls-key`), not the generated
      development one; agent hosts trust its CA (`-server-ca`); weak protocols disabled;
      HSTS if a browser-facing hostname is used.
- [ ] Reverse proxy rate-limits `/api/` and enforces body size limits.
- [ ] The agent CA private key, `<data-dir>/policy/policy-signing-key.pem` and `tls_key` are
      `0600`/`0640`, owned by the service user, and excluded from backups where possible
      (regenerate/document instead). A replaced policy key must be re-pinned by re-enrollment.
- [ ] `-enroll-token-file` and `-users-file` are `0600`, contain no reused token and no
      shared password; the spent-token ledger, the agent CA and `audit/audit.jsonl` live in
      `data_dir` and are backed up. Each operator has their own account, so a departure
      removes that account instead of rotating a credential everybody shares: edit
      `users.json`, delete the entry and restart the server. `-add-operator` only adds — it
      refuses an existing name and has no option that removes or edits one — so there is no
      removal command to look for.
- [ ] No signing keys, enrollment tokens or agent private keys anywhere in the repository.
- [ ] Audit log retention ≥ 1 year and shipped to a separate log store where available. The
      server never deletes, truncates or rewrites a record, so retention is yours to hold:
      `GET /api/v1/admin/audit` and the console's **Audit trail** section read the newest
      records and report the oldest one the file still holds. To archive or rotate, stop the
      server, move `audit/audit.jsonl` aside, copy it to the log store and start the server
      again; it appends to a new file. Do not edit the file in place, and do not delete it
      while it is the only copy.
- [ ] Data-directory backups encrypted and tested with `-restore` (§6).
- [ ] Time synchronisation (NTP/chrony) on server and endpoints; skew is reported by agents.
- [ ] Administrators use individual accounts with MFA at the proxy or identity layer if available.
- [ ] Console sessions require re-authentication for high-impact actions (release approval, key rotation).

## 6. Backup and restore

Back up the **whole data directory** as one unit: `state.json`, the agent CA, the policy
signing key, the TLS material and `audit/audit.jsonl`. The CA is what enrolled agents authenticate against and the
policy key is what they verify documents with, so a backup of the document alone is not a
restore path: agents would have to enroll again and policy signatures would change
(`UPGRADE.md` §7). Release signing keys are offline and are never part of this backup.

The server copies the directory itself, so nothing is left to a shell script's assumptions:

```bash
cscanner-server -data-dir /var/lib/cscanner -backup /backup/cscanner-$(date +%F).tar.gz
```

- `-backup <archive>` writes a gzip-compressed tar and exits. The document is written to a
temporary file and renamed into place, so the copy is one the server could have written; the
archive itself is renamed into place too, so an interrupted backup never replaces a complete
one.
- It refuses a data directory that does not exist, contains a symbolic link, or holds
  anything that is not a regular file or directory. A backup that silently omits what a link
  points at would only be discovered during a restore.
- It also refuses a destination inside the data directory: the walk would read the archive
  while it is being written, so the backup would contain a truncated copy of itself. Write
  the archive outside `data_dir`.
- The archive is a server secret: it carries the CA private key and the policy signing key.
  Store it encrypted and separately from the host.

Restore onto a host running the same or a newer server version:

```bash
systemctl stop cscanner
mv /var/lib/cscanner /var/lib/cscanner.failed    # keep the old directory; do not delete it yet
cscanner-server -data-dir /var/lib/cscanner -restore /backup/cscanner-2026-12-07.tar.gz
systemctl start cscanner
```

`-restore <archive>` unpacks into a staging directory beside the target and only moves it into
place when every member has been accepted: an entry that would escape the target, or that is
not a regular file or directory, is refused; so is a `state.json` whose `schema_version` this
build does not support (restore it with the server version that wrote it, after upgrading).
The target is inspected before the archive is opened: it must be absent or empty, so a restore
cannot merge two servers' state, and a restore that finds it populated reports that instead of
a corrupt archive. The final swap removes the empty directory and renames the staging
directory over it, so a server started in the meantime keeps its directory rather than losing
it underneath.

After a restore, verify `/healthz`, the console, and one sync per platform. Enrolled agents
keep their identity because the CA travelled with the backup.

## 7. High availability and scale

- HA is not required for a valid deployment; single-node is supported with backups.
- Horizontal scaling requires a shared database, sticky-free API (no in-process session
  state), and object storage for packages. Background workers use database advisory locks so
  only one instance performs each scheduled task.
- Use a load balancer with health checks on `/healthz`.

## 8. Monitoring

Minimum signals: sync error rate, per-agent queue depth and staleness, devices not seen in
24 h, rollout failure count, metadata expiry remaining time, database size and latency, disk
space, TLS certificate expiry.

Alert on: any agent in `recovery_required`, TUF metadata within 48 h of expiry, repeated
`signature_invalid`/`rollback_detected` events, and sustained ingestion failures.

### The audit trail

`GET /api/v1/admin/audit` serves the trail read-only to an operator account, and both an
`admin` and a `viewer` may read it. It takes `limit` (1 to 1000, 100 by default), `since` (an RFC3339
time), `actor`, `action` and `outcome`; any other parameter is refused with `400`, so a
mistyped filter is a mistake you see rather than a wider answer you do not. Records are the
ones the server wrote, newest first, with the account, role, action, target, outcome, remote
address and request id. The answer also states the retention rule and the oldest record the
file still holds, and it reports `damaged` lines, which a crash can leave behind, instead of
silently dropping them.

```bash
curl -u alice: "$SERVER/api/v1/admin/audit?since=2026-12-01T00:00:00Z&action=release.approve&limit=20"
```

The operator CLI reads the same view and prints the same retention facts with the table:

```bash
cscanner-cli -server https://cscanner.example.internal -user alice \
  audit -since 2026-12-01T00:00:00Z -action release.approve -limit 20
```

Reading the trail is not itself a record: the trail holds decisions, and a page view is not
one. The retention rule is stated in `SECURITY.md` §3.4: the server appends and never deletes,
truncates or rewrites a record, so keep a year of it and ship a copy off the host. The size of
`audit/audit.jsonl` is the one thing to watch. A `damaged` count above zero means that many
lines could not be parsed: a torn write after a crash leaves one, and so does an edit made
outside this server. The count is reported, never hidden.

## 9. Uninstall

1. Remove agents first: `msiexec /x cscanner-agent-<version>-x64.msi` on Windows, or
   `dpkg -r cscanner-agent` / `rpm -e cscanner-agent` on Linux. The service is stopped and
   removed, and the state directory is kept: it holds the device identity and queued findings,
   which are never discarded silently. Export what matters, then remove
   `C:\ProgramData\CScanner\Agent` or `/var/lib/cscanner-agent` by hand.
2. Uninstall the agent before the server, so no endpoint is left queueing for a server that no
   longer exists.
3. Stop the server (`docker stop cscanner-server`); export an audit archive.
4. Delete the database and the `data_dir` volume only after the archive is verified.
