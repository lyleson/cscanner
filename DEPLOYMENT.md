# Deployment

Deployment guide for a self-hosted CScanner installation. Commands are normative once the
corresponding binaries exist; the requirements here are permanent.

> **Status of this guide.** It describes the target deployment. The current build reads the
> flat `server.toml` subset shown in §2 with `-config` (flat `key = value`, no sections),
> and `cscanner-server serve|migrate|bootstrap-admin --config …` are implemented. It keeps
> its fleet state either in `-data-dir` (`state.json`, single node) or in PostgreSQL when
> `-database-url` (or `CSCANNER_DATABASE_URL`) is set; PostgreSQL is the shared store and
> the default target. Schema migrations apply automatically on open and
> `-migrate` applies them and exits. The patch catalogue is a JSON file passed with
> `-catalogue` (entities in [`ARCHITECTURE.md`](ARCHITECTURE.md) §6.1), prepared with
> `cscanner-server catalogue` (§2 step 4); without one, devices report `catalogue_gap`.
> The Agent CA, policy signing key and TLS material still live in `-data-dir`; with
> `-database-url` the audit trail (`audit_records`) and vulnerability intelligence
> (`vuln_intel`) live in PostgreSQL and are backed up with `pg_dump`, otherwise at
> `<data-dir>/audit/audit.jsonl` and `<data-dir>/vuln-intel.json`; `external_url`,
> `ca_cert`, `agent_ca_key`, `policy_signing_key` and `update_origin` remain target-only
> keys and are refused by the configuration parser. TLS, agent authentication and operator authentication **are**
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
| Database | PostgreSQL 15+ with `-database-url` (shared store, schema migrations applied on open) or, for a single-node development install, no database: `-data-dir` holds one atomically replaced JSON document |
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
   database_url = "postgres://cscanner@localhost:5432/cscanner?sslmode=require"
   data_dir = "/var/lib/cscanner"
   tls_cert = "/etc/cscanner/tls/server.crt"
   tls_key  = "/etc/cscanner/tls/server.key"
   users_file = "/etc/cscanner/users.json"
   enroll_token_file = "/etc/cscanner/enroll-tokens.json"
   log_level = "info"
   ```

   Supported keys: `listen`, `data_dir`, `database_url`, `catalogue`, `policy`, `policy_group`,
   `enroll_token_file`, `users_file`, `tls_cert`, `tls_key`, `log_level`, `notify_url`,
   `notify_silent_after`, `vuln_feeds`, `vuln_sync_interval`, `vuln_max_age`,
   `vuln_no_startup_refresh`, `ready_min_free`, `allow_unauthenticated_nonloopback` and
   `trusted_proxies` (comma-separated proxy IPs or CIDR ranges, for example
   `"10.0.0.0/8,192.168.10.5"`; only these peers have `X-Forwarded-For` read for the operator
   per-source lockout and audit remote address, and empty trusts none).
   Unknown keys and sections are refused, not ignored. Configuration precedence: file →
   environment (`CSCANNER_DATABASE_URL`, `CSCANNER_NVD_API_KEY`) → explicit flags. Secrets
   may be supplied through environment variables or a secret store instead of the file.

4. **Initialise** (creates schema, CA, and the first administrator):

   ```bash
   cscanner-server migrate --config /etc/cscanner/server.toml
   cscanner-server bootstrap-admin --config /etc/cscanner/server.toml --email admin@example.internal
   ```

   `migrate` applies pending PostgreSQL schema migrations and exits. `bootstrap-admin`
   writes the first administrator to `users_file` and prints a one-time password; the
   password is not stored and the command refuses a file that already holds accounts.
   Without `-database-url` the JSON document store migrates itself on open and `migrate`
   is refused.

   A patch catalogue is validated and normalized before it is served:

   ```bash
   cscanner-server catalogue -catalogue vendor.json -catalogue-out /etc/cscanner/catalogue.json
   ```

   The command refuses a supersedence cycle and a duplicate baseline, writes the normalized
   catalogue with the transitively reduced supersedence graph and the `superseded_by`
   inverse, and prints the input and output SHA-256 hashes for the change record. Without
   `-catalogue-out` it only validates and prints the summary.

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
  the audit trail — `/data/audit/audit.jsonl` inside the data directory, or `audit_records`
  in PostgreSQL with `-database-url` — and are therefore part of the backup; a successful
  read of the fleet is not recorded. Password verification is bounded — one hash at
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
  plan's waves — targets, windows, state, progress and failures — and offers forms for the
  actions an account may take there: assign or cancel a `collect` job, approve or reject a
  release, triage a finding and approve a pending enrollment. Those forms use the same
  handlers, checks and audit records as the API; plan or change rollouts through the API or
  `cscanner-cli` ([`README.md`](README.md) §5). Publish 8443 to the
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

- `enroll-tokens.json` is `{"tokens":[{"token":"…","label":"host-01","expires_at":"…","group":"win-servers","require_approval":true}]}`.
  `group` is optional; when present the device starts in that group, so a rollout wave can
  target it by name. `require_approval` is optional: the device enrolls but its sync and
  renewal are refused with `403 device_pending_approval` until an admin approves it with
  `POST /api/v1/admin/device-approve` (`cscanner-cli … device approve <uuid>`). Revoking the
  pending identity rejects it. A spent token is recorded (as a hash) in the server's state document and
  cannot be reused.
- `users.json` is `{"users":[{"username":"alice","role":"admin","password_hash":"pbkdf2-sha256$…"}]}`.
  Create and extend it with `-add-operator <user> [-role admin|viewer] -users-file <path>`, which
  hashes the password, writes the file `0600` and keeps it out of a shell history. At least one
  `admin` is required; a `viewer` can read the fleet and nothing else. An account may carry an
  optional `"groups":["ring-a"]` list and an optional `"devices":["<uuid>"]` list (edited in
  the file, followed by a restart) to scope it to devices in those groups and to those device
  ids: it then sees only those devices, may act on them (an admin) and is refused fleet-wide
  views and decisions with `403 forbidden`. When both lists are set, a device must be in a
  listed group and in the device list. An `admin` account may also carry an optional
  `"actions":["release.approve","finding.triage"]` list (edited in the file, followed by a
  restart): it may take only the named administrative actions and is refused any other with
  `403 forbidden`. The names are the audit action names listed in `SECURITY.md` §3.4; the
  list never grants an action to a `viewer`, and an admin with no list keeps every action.
- `-policy <file>` publishes the fleet-wide policy revision. `-policy-group <group>=<file>`
  (repeatable; one `policy_group` value in the configuration file) publishes a revision for one
  device group: devices in that group are offered it in their sync response, and every other
  device keeps the fleet-wide policy. A revision must be newer than every published revision,
  fleet-wide or group, and the group name follows the same rule as a rollout target. Group
  membership is set at enrollment from the token or by an admin, never by the agent.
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
      shared password; the spent-token ledger and the agent CA live in `data_dir` and are
      backed up, and the audit trail is backed up with them (file) or by `pg_dump`
      (PostgreSQL). Each operator has their own account, so a departure
      removes that account instead of rotating a credential everybody shares: edit
      `users.json`, delete the entry and restart the server. `-add-operator` only adds — it
      refuses an existing name and has no option that removes or edits one — so there is no
      removal command to look for.
- [ ] No signing keys, enrollment tokens or agent private keys anywhere in the repository.
- [ ] Audit log retention ≥ 1 year and shipped to a separate log store where available. The
      server never deletes, truncates or rewrites a record, so retention is yours to hold:
      `GET /api/v1/admin/audit` and the console's **Audit trail** section read the newest
      records and report the oldest one the store still holds. For the file trail, to archive
      or rotate, stop the server, move `audit/audit.jsonl` aside, copy it to the log store and
      start the server again; it appends to a new file. With `-database-url`, back up
      `audit_records` with `pg_dump` and copy the dump off the host. Do not edit the trail in
      place, and do not delete it while it is the only copy.
- [ ] Uploaded support bundles in `<data-dir>/diag-bundles/` are `0600` files containing
      redacted diagnostics, config summary and update audit log; treat them as sensitive
      fleet data, include them in access review and retention, and delete them when no longer
      needed. They are only uploaded when an administrator runs
      `cscanner-agent -support-bundle-upload`.
- [ ] Data-directory backups encrypted and tested with `-restore` (§6).
- [ ] Time synchronisation (NTP/chrony) on server and endpoints; skew is reported by agents.
- [ ] Administrators use individual accounts with MFA at the proxy or identity layer if available.
- [x] Console sessions require re-authentication for high-impact actions (release approval, key rotation). There is no console session to re-authenticate: every console read and every console form post carries the operator's Basic credentials and is verified on that request, and a form post also needs the account's per-account form token. Release approval, job assignment and cancellation, finding triage and enrollment approval from the console or the API therefore check the credential, role, device scope and actions list each time and are audited each time. Rollout changes and key rotation stay on the API, CLI or offline procedure. If a session cookie is ever added, require re-authentication for these actions.

## 6. Backup and restore

When the server uses PostgreSQL (`-database-url`), the fleet state is in the database:
back it up with `pg_dump` and restore it with `pg_restore` or `psql`. `-backup` and
`-restore` act on the local data directory only and are refused while `-database-url` is
set, because an archive of the CA and keys without the database would be a backup that
loses the fleet. The audit trail and vulnerability intelligence live in the database too, so
`pg_dump` covers them. Also copy the data directory (Agent CA, policy signing key, TLS
material) as its own backup.

For the JSON document store, back up the **whole data directory** as one unit: `state.json`, the agent CA, the policy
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

### 6.1 Restore onto a real host (owner-approved automated evidence)

By owner decision of 2026-12-15, the laboratory release accepts the automated backup/restore
validation in `scripts/test-linux-enrollment.sh` (run by CI) as evidence: it backs up a
server, refuses a restore over a populated target, restores into an empty directory and proves
the enrolled agent syncs again without re-enrolling. The observed values go to the CI evidence
artifact. This manual run on the server from §10 remains the operator procedure for a real
host; write the observed value into §6.2.

Use the same shell as §10.3–10.4, with the same `cscanner-test` name and certificate.

1. **Take a backup and record its hash.** The archive must be written outside the data
directory, so it is a separate volume; `/backup` must be writable by the image's user (65532).

   ```bash
   sudo mkdir -p /backup && sudo chown 65532:65532 /backup
   sudo docker run --rm \
     -v cscanner-data:/data -v /backup:/backup \
     cscanner-server:1.0.0 -data-dir /data -backup /backup/cscanner-restore-test.tar.gz
   sudo chown "$USER" /backup/cscanner-restore-test.tar.gz
   sha256sum /backup/cscanner-restore-test.tar.gz
   sudo tar tzf /backup/cscanner-restore-test.tar.gz
   ```

   The listing must contain `state.json`, `ca/agent-ca.crt`, `ca/agent-ca.key`,
   `policy/policy-signing-key.pem` and `audit/audit.jsonl`. An archive without the CA is not a
   restore path: every agent would have to enroll again.

2. **Record what the server holds now**, so the restore can be compared with it:

   ```bash
   curl -fsS -u alice: --cacert server.crt https://cscanner-test:8443/api/v1/devices
   curl -fsS -u alice: --cacert server.crt 'https://cscanner-test:8443/api/v1/admin/audit?limit=5'
   ```

   Write down the device `id`, its `syncs` count and the newest audit record.

3. **Remove the server and its data.** This is the point of the run: the old directory is gone,
   so nothing can be served from it.

   ```bash
   sudo docker rm -f cscanner-server
   sudo docker volume rm cscanner-data
   ```

   On a bare-metal host, keep the old directory instead (`mv /var/lib/cscanner /var/lib/cscanner.failed`),
   as §6 says, in case the restore has to be abandoned.

4. **Restore into an empty data directory.** A new named volume is empty, which is what
   `-restore` requires; it refuses a populated target rather than merging two servers' state.

   ```bash
   sudo docker volume create cscanner-data
   sudo docker run --rm \
     -v cscanner-data:/data -v /backup:/backup \
     cscanner-server:1.0.0 -data-dir /data -restore /backup/cscanner-restore-test.tar.gz
   ```

5. **Start it again** with the command from §10.4, then run the checks.

6. **Make the enrolled agent sync, without enrolling again.** On the endpoint, from §10.6,
   run only the `-once` command — no `-enroll-token`, because the device already has its
   identity and the restored CA is the one that issued it:

   ```powershell
   & 'C:\Program Files\CScanner\Agent\cscanner-agent.exe' `
     -server https://cscanner-test:8443 `
     -state-dir 'C:\ProgramData\CScanner\Agent' `
     -server-ca 'C:\ProgramData\CScanner\server-ca.pem' -once
   ```

   A sync accepted here is the evidence blocker 3 asks for: the restored server still trusts a
   certificate it issued before the backup, and a device that never re-enrolled is served.

| Check | Command | Expected |
| --- | --- | --- |
| Backup written outside the data directory | step 1 | `built /backup/...` and a hash |
| Archive holds the CA and the audit trail | `tar tzf` in step 1 | `ca/agent-ca.crt`, `ca/agent-ca.key`, `policy/policy-signing-key.pem`, `audit/audit.jsonl` |
| Restore accepts the empty target | step 4 | exits 0, no `not empty` error |
| Server starts after the restore | `docker ps --filter name=cscanner-server` | `Up`, not restarting |
| Liveness | `curl -fsS --cacert server.crt https://cscanner-test:8443/healthz` | HTTP 200 |
| Operator sign-in still works | `curl -fsS -u alice: --cacert server.crt https://cscanner-test:8443/api/v1/devices` | `200`; the same account, from the restored `users.json` |
| Device identity survived | the same read | the same device `id` as step 2 |
| The agent syncs without re-enrolling | step 6 | `"msg":"sync completed"`, no enrollment or `device_not_enrolled` error |
| The server accepted that sync | the device read again | `syncs` is higher than in step 2 |
| Audit trail survived | the audit read from step 2 | the newest record from step 2 is still there; the new sync adds nothing |
| A second restore is refused | repeat step 4 against the populated volume | non-zero exit and a message naming the target as not empty |

### 6.2 Record the result

A `Pass` needs the observed value, not a tick.

| # | Check | Expected | Observed | Pass |
| --- | --- | --- | --- | --- |
| 1 | Backup archive hash | recorded | | |
| 2 | Archive holds the CA, policy key and audit trail | all three present | | |
| 3 | Restore into an empty directory | exit 0 | | |
| 4 | Server starts and answers `/healthz` | 200 | | |
| 5 | Operator account survived | sign-in works | | |
| 6 | Device id unchanged | same id | | |
| 7 | Enrolled agent syncs without re-enrolling | sync completed | | |
| 8 | Server accepted the sync (`syncs` grew) | higher count | | |
| 9 | Audit trail is the restored one | newest record still present | | |
| 10 | Restore over a populated target is refused | non-zero exit | | |

What this does **not** prove: a restore onto different hardware or another OS build (the
container hides that difference, which is why the `-backup` refusal cases are tested
in-process), a restore across two real server versions (that is the upgrade test in
`UPGRADE.md` §7), or any `.deb`/`.rpm` install. When the table is complete for a production host, record which
host, which version and which agent synced after the restore. The laboratory release accepts
the automated CI evidence instead (`DEVELOPMENT.md` §10 item 3).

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
With the JSON store, `audit/audit.jsonl` is the one thing to watch. A `damaged` count above
zero means that many lines could not be parsed: a torn write after a crash leaves one, and
so does an edit made outside this server. The count is reported, never hidden. With
`-database-url`, the trail is the `audit_records` table; a trigger refuses `UPDATE` and
`DELETE`, so it is append-only in the database as well as in the server.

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

## 10. First installation check (owner-approved automated evidence)

By owner decision of 2026-12-15, the laboratory release accepts the automated CI acceptance
runs as evidence for installation, enrollment, service recovery and uninstallation. On a
disposable Windows runner, `scripts/acceptance-windows-msi.ps1` installs the MSI, enrolls the
agent, starts the service, kills it, waits for the SCM recovery action, checks the restarted
agent syncs and uninstalls; Linux jobs install/upgrade/remove the `.deb` and `.rpm`, enroll the
DEB agent and validate backup/restore; the image job probes HTTPS. Observed values are written
to CI evidence artifacts. This manual runbook remains the operator procedure for a real
endpoint and server: one clean Windows endpoint with the agent MSI, one server with a packaged
server, and the SCM recovery policy watched restarting a killed agent. Run every step and write
the observed value into §10.9. A step that is not run is not evidence; record it as skipped
with the reason.

What this run does **not** prove: that the `.deb` and `.rpm` install (they are a different
package from the container image, so install each on its own host if you have one), that the
binaries are signed (trusted signing is deferred to production, `DEVELOPMENT.md` §10 item 2), that an update installs and rolls back
(that is `scripts/windows-service-e2e.ps1` and the Linux harness in `DEVELOPMENT.md` §4), or that
a backup restores onto this host (the automated check is described in §6.1).

### 10.1 What you need

| Item | Detail |
| --- | --- |
| Endpoint | One Windows 10/11 x64 machine that has never had CScanner. Nothing is installed on it before step 10.5. |
| Server | One host that can run the container image (Docker or Podman). The server has **no MSI**: it ships as this container image and as `.deb`/`.rpm`. |
| Build machine | The checkout, Go, and WiX (`dotnet tool install --global wix --version 5.*`) for the MSI. |
| Recorded facts | Version, date, host names, both artifact hashes, and every observed value in §10.9. |

Choose one server name or address that the endpoint can resolve, for example `cscanner-test`,
and use it everywhere below. `SERVERURL` must match a name in the server certificate, or the
agent refuses the connection.

### 10.2 Build and identify the artifacts

On the build machine:

```powershell
powershell -ExecutionPolicy Bypass -File packaging/windows/build-msi.ps1 -Version 1.0.0
Get-FileHash dist\cscanner-agent-1.0.0-x64.msi -Algorithm SHA256
```

On the server host, from the repository root:

```bash
docker build -f packaging/server/Dockerfile --build-arg VERSION=1.0.0 -t cscanner-server:1.0.0 .
docker image inspect --format '{{.Id}}' cscanner-server:1.0.0
```

Record both hashes. A run without them cannot be repeated.

### 10.3 Make the server certificate and the operator account

The server image takes its certificate from `/etc/cscanner/tls`; without one it makes a
development certificate that names only `127.0.0.1` and `localhost`, which no other host can use.
Make a certificate for your server name. `openssl` is present on any Linux host and in Git Bash:

```bash
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -keyout server.key -out server.crt \
  -subj "/CN=cscanner-test" \
  -addext "subjectAltName=DNS:cscanner-test,IP:10.0.0.50"
```

Put `DNS:` for the name and `IP:` for the address the endpoint uses, then copy both files to
`/etc/cscanner/tls/server.crt` and `/etc/cscanner/tls/server.key` on the server. This is a test
certificate: label it as one and do not reuse it in production.

```bash
sudo mkdir -p /etc/cscanner/tls
sudo cp server.crt server.key /etc/cscanner/tls/
sudo chmod 755 /etc/cscanner
# The image runs as the distroless nonroot user (65532), so it must be able to read these.
sudo chown -R 65532:65532 /etc/cscanner
sudo chmod 600 /etc/cscanner/tls/server.key
```

Write one single-use enrollment token. Give it a short life, because a spent token is the only
thing that stops a copy of it enrolling a second host:

```bash
sudo tee /etc/cscanner/enroll-tokens.json >/dev/null <<'EOF'
{"tokens":[{"token":"first-install-token-0001","label":"win-endpoint-01","expires_at":"2026-12-16T00:00:00Z"}]}
EOF
sudo chown 65532:65532 /etc/cscanner/enroll-tokens.json
sudo chmod 600 /etc/cscanner/enroll-tokens.json
```

Add the operator account. `-add-operator` reads the password from stdin, so it stays out of the
shell history:

```bash
read -rs OPERATOR_PASSWORD
printf '%s' "$OPERATOR_PASSWORD" | sudo docker run --rm -i \
  -v /etc/cscanner:/etc/cscanner cscanner-server:1.0.0 \
  -add-operator alice -role admin -users-file /etc/cscanner/users.json
```

### 10.4 Start the server and check it

```bash
docker run -d --name cscanner-server --restart unless-stopped -p 8443:8443 \
  -v /etc/cscanner:/etc/cscanner:ro \
  -v cscanner-data:/data \
  cscanner-server:1.0.0
```

| Check | Command | Expected |
| --- | --- | --- |
| Image starts | `docker ps --filter name=cscanner-server` | `Up`, not restarting |
| No development certificate | `docker logs cscanner-server` | no line containing `development TLS certificate` |
| Liveness | `curl -fsS --cacert server.crt https://cscanner-test:8443/healthz` | HTTP 200 |
| Readiness | `curl -sS --cacert server.crt -o /dev/null -w '%{http_code}\n' https://cscanner-test:8443/readyz` | `200`. The body says `degraded` when no catalogue is loaded, which is expected here |
| Operator sign-in works | `curl -fsS -u alice: --cacert server.crt https://cscanner-test:8443/api/v1/devices` | `{"devices":[]}` — prompts for the password |
| Unauthenticated read is refused | `curl -sS -o /dev/null -w '%{http_code}\n' --cacert server.crt https://cscanner-test:8443/api/v1/devices` | `401`. A request with no credentials leaves no record |
| A wrong password is refused and recorded | `curl -sS -o /dev/null -w '%{http_code}\n' -u alice:wrong-password --cacert server.crt https://cscanner-test:8443/api/v1/devices` | `401` |
| Audit trail answers | `curl -fsS -u alice: --cacert server.crt 'https://cscanner-test:8443/api/v1/admin/audit?limit=5'` | JSON with a `records` list and a `retention` object; the wrong password appears as action `auth.refused` with outcome `refused` |

Keep `server.crt`; the endpoint needs a copy as its `-server-ca`.

### 10.5 Confirm the endpoint is clean, then install the MSI

In an elevated PowerShell on the endpoint, before anything is copied there:

```powershell
Get-Service cscanner-agent -ErrorAction SilentlyContinue   # expect nothing
Test-Path 'C:\Program Files\CScanner'                      # expect False
Test-Path 'C:\ProgramData\CScanner'                        # expect False
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -MaxEvents 5 |
  Format-Table TimeCreated, Id, Message                    # note the newest event id and time
```

Copy the MSI and `server.crt` to `C:\Temp\`, and put the certificate where the service can read
it without a space in the path, because `AGENTARGS` is inserted into the service command line
verbatim:

```powershell
New-Item -ItemType Directory -Force 'C:\ProgramData\CScanner' | Out-Null
Copy-Item C:\Temp\server.crt 'C:\ProgramData\CScanner\server-ca.pem' -Force
Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
  '/i','C:\Temp\cscanner-agent-1.0.0-x64.msi',
  'SERVERURL=https://cscanner-test:8443',
  'AGENTARGS="-server-ca C:\ProgramData\CScanner\server-ca.pem"',
  '/l*v','C:\Temp\cscanner-msi-install.log')
```

`-PassThru` gives you the exit code: `0` is success, `3010` is success that wants a restart.
Any other value means the install failed; read `C:\Temp\cscanner-msi-install.log`.

| Check | Command | Expected |
| --- | --- | --- |
| Files installed | `Get-ChildItem 'C:\Program Files\CScanner\Agent'` | `cscanner-agent.exe`, `LICENSE` |
| Service registered | `sc.exe qc cscanner-agent` | `START_TYPE : 4 AUTO_START`, `SERVICE_START_NAME : LocalSystem`, command line with `-service "cscanner-agent" -state-dir "C:\ProgramData\CScanner\Agent" -server "https://cscanner-test:8443"` and your `-server-ca` |
| Recovery policy registered | `sc.exe qfailure cscanner-agent` | reset period 86400 and three `RESTART` actions, each `Delay = 120000 milliseconds` |
| Service not started | `sc.exe query cscanner-agent` | `STATE : 1  STOPPED` — the package does not start it, because there is no identity yet |
| State directory created | `Test-Path 'C:\ProgramData\CScanner\Agent'` | `True` |
| Registry points at it | `Get-ItemProperty 'HKLM:\Software\CScanner\Agent'` | `StateDir` = `C:\ProgramData\CScanner\Agent` |
| Token is not in the command line | `sc.exe qc cscanner-agent` | the output contains no enrollment token |

### 10.6 Enroll, then start the service

```powershell
& 'C:\Program Files\CScanner\Agent\cscanner-agent.exe' `
  -server https://cscanner-test:8443 `
  -state-dir 'C:\ProgramData\CScanner\Agent' `
  -server-ca 'C:\ProgramData\CScanner\server-ca.pem' `
  -enroll-token first-install-token-0001 -once
sc.exe start cscanner-agent
sc.exe query cscanner-agent
```

The `-once` run prints JSON lines and ends with `"msg":"sync completed"`. Then:

| Check | Command | Expected |
| --- | --- | --- |
| Identity persisted | `Get-ChildItem 'C:\ProgramData\CScanner\Agent'` | `agent-id`, `credential.json` |
| Service runs | `sc.exe query cscanner-agent` | `STATE : 4  RUNNING` |
| Device enrolled on the server | `curl -fsS -u alice: --cacert server.crt https://cscanner-test:8443/api/v1/devices` | one device with `"platform":"windows"`, `"agent_version":"1.0.0"` and `syncs` of 1 or more |
| Service syncs on its own | wait one minute, then repeat the device read | `syncs` and `last_seen` have moved on |
| Console shows the device | open `https://cscanner-test:8443/` in a browser and sign in as `alice` | the endpoint is listed with its OS and patch state |

The agent writes its log to stdout. As a service, stdout goes nowhere, so the server's device view
is how you see whether the service is working. That is deliberate: there is no log file on the
endpoint yet, and this run does not add one.

### 10.7 Watch the SCM restart a killed agent (the blocker's third part)

This takes about two and a half minutes. Record the clock times.

```powershell
$before = Get-Process cscanner-agent
$before.Id, $before.StartTime, $before.Path
Stop-Process -Name cscanner-agent -Force
Get-Date -Format o                       # the kill time
sc.exe query cscanner-agent              # expect STOPPED or STOP_PENDING
```

Wait, and watch the System event log. The SCM writes a 7031 (`terminated unexpectedly` plus the
corrective action it will take) and then restarts the service 120 seconds later:

```powershell
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -MaxEvents 10 |
  Format-Table TimeCreated, Id, Message
```

| Check | Command | Expected |
| --- | --- | --- |
| The crash is recorded | the event table above | a 7031 for `CScanner Agent` at the kill time, naming a corrective action of 120000 milliseconds |
| The restart is recorded | the event table above | a 7036 saying the service is running, about 120 s after the kill |
| The service is back | `sc.exe query cscanner-agent` | `STATE : 4  RUNNING` |
| It is a new process | `(Get-Process cscanner-agent).Id`, `StartTime` | a new PID and a start time after the kill |
| It synced again | the device read from 10.6 | `syncs` has grown by one since the restart |
| No restart loop | repeat the event table after five minutes | no further 7031 or 7034 for this service |

A service that stays STOPPED here, or that comes back but never syncs, does not close the
blocker. Send back the event table and the device read in that case.

### 10.8 Optional: uninstall and check what is left

```powershell
Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/x','C:\Temp\cscanner-agent-1.0.0-x64.msi','/l*v','C:\Temp\cscanner-msi-remove.log'
sc.exe query cscanner-agent                  # expect "The specified service does not exist"
Test-Path 'C:\Program Files\CScanner\Agent'  # expect False
Test-Path 'C:\ProgramData\CScanner\Agent'    # expect True: queued findings are kept on purpose
```

### 10.9 Record the result

Fill this in and keep it with the release record. A `Pass` needs the observed value, not a tick.

| # | Check | Expected | Observed | Pass |
| --- | --- | --- | --- | --- |
| 1 | MSI hash | recorded | | |
| 2 | Container image id | recorded | | |
| 3 | Server starts with the supplied certificate | no development certificate in the log | | |
| 4 | `/healthz` answers 200 | 200 | | |
| 5 | `/readyz` answers | 200, `degraded` without a catalogue | | |
| 6 | Unauthenticated device read refused | 401, and no audit record | | |
| 7 | Wrong password is in the audit trail | one `auth.refused` record, outcome `refused` | | |
| 8 | Endpoint was clean before install | no service, no directories | | |
| 9 | MSI exit code | 0 | | |
| 10 | Service command line and recovery policy | as in 10.5 | | |
| 11 | Service stopped after install | `STOPPED` | | |
| 12 | Enrollment succeeded | `agent-id` and `credential.json` written | | |
| 13 | Service started and synced | `RUNNING`, device listed, `syncs` ≥ 1 | | |
| 14 | Killed agent restarted by the SCM | running again after about 120 s | | |
| 15 | Restarted agent synced | `syncs` grew | | |
| 16 | Uninstall (optional) | service gone, state directory kept | | |

When this table is complete for a production host, record what was installed, on which host and
OS build, with which hashes, and which packages were not covered. The laboratory release accepts
the automated CI evidence instead (`DEVELOPMENT.md` §10 item 1).
