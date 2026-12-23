# Upgrade Guide

Covers server upgrades, agent rollouts, rollback, signing-key rotation and deprecation.
Compatibility rules referenced here are defined in [`COMPATIBILITY.md`](COMPATIBILITY.md).

---

## 1. Principles

- Server and agents upgrade independently. Never require a fleet-wide simultaneous upgrade.
- An agent update must not require a server upgrade unless a documented compatibility
  requirement makes it unavoidable.
- Every upgrade must be reversible where the platform allows, and must never leave an
  endpoint with a permanently broken agent.
- Agent identity, enrollment credentials and configuration survive upgrades and rollbacks.

## 2. Server upgrade

1. **Read** the release notes and `COMPATIBILITY.md` for the target version; confirm every
   agent version in production is inside the new support window.
2. **Back up** the data directory with `cscanner-server -data-dir … -backup …`
   ([`DEPLOYMENT.md`](DEPLOYMENT.md) §6) and record the current server version
   (`cscanner-server -version`). The backup must include the CA and policy key, or agents
   cannot authenticate to the upgraded server.
3. **Check migration notes**: the document carries a `schema_version` and the server refuses
   one it does not support instead of guessing at it, so migrations are forward-only. A
   downgrade across a migration is not supported; roll back by restoring the backup taken in
   step 2. One version boundary is exercised by
   `TestUpgradeFromTheShippedFormat` against a frozen document in the shipped format.

   The state document moved from schema 1 to 2 when release approvals were added, to 3 when
   staged rollouts were added, to 5 when vulnerability findings were added and to 6 when
   per-group policy revisions were added: an older document opens unchanged and is written back in the
   current shape on the next change, so no manual migration is needed; a downgrade to a build
   that reads only an older schema is not supported.
4. **Stop** the service, replace the binary and start it again against the same `-data-dir`.
   There is no separate migrate step: opening the data directory accepts the supported schema
   version and refuses a newer one. With PostgreSQL (`-database-url`), back up the database
   with `pg_dump` in step 2; opening the store applies pending schema migrations under an
   advisory lock, `cscanner-server -database-url … -migrate` applies them and exits, and a
   database newer than the build is refused. Database migrations are forward-only: roll
   back by restoring the `pg_dump` archive.
5. **Verify**: `/healthz`, console login, audit log, one agent sync per platform, and that
   no device shows `incompatible_agent`.
6. **Monitor** ingestion errors and queue depth for the first hour.

Rollback: stop, restore the pre-upgrade binary, restore the backup taken in step 2, start.
Structured maintenance window recommended; agents keep working and queue results meanwhile.

## 3. Agent rollout

Use the server's rollout facility rather than manual reinstalls. Supported scope: one agent,
selected agents, a group, all compatible agents.

1. **Publish** the signed release to the update origin (packages first, then metadata).
2. **Record** the release in the server; it starts *unapproved*.
3. **Approve** it for a channel (`beta` → `stable` → `lts`), optionally with a `not_before`.
4. **Canary:** target 1–5 agents (mixed platforms) and a short maintenance window.
5. **Observe** for a least one sync interval plus a restart cycle: installed version, health,
   sync success, rollback count, finding throughput.
6. **Stage** to 5–10%, then 50%, then the remainder, with automatic pause on failure rate
   above the configured threshold.
7. **Complete** when all targeted agents report the new version; review failures
   individually.

Schedule updates inside maintenance windows; respect `not_before`/`not_after`; chunk large
fleets to avoid a stampede on the update origin.

### 3.1 Agent update mechanics

Agents verify TUF metadata, package hash and signature, compatibility, then stage, stop,
atomically replace, start, run a health check, and commit or roll back automatically. Failed
health ⇒ restore previous version and report the failure. Identity and configuration live
outside replaced files.

### 3.2 Failed or stuck updates

| Symptom | Action |
| --- | --- |
| `blocked(compat)` | Not eligible for that target; leave it, or upgrade the agent to a bridge version first |
| `blocked(window)` | Outside maintenance window; reschedule |
| `verification_failed` | Investigate metadata/package integrity; do not retry blindly; confirm update origin contents |
| `rollback_detected` / `downgrade_blocked` | Server/agent state mismatch or malicious pointer; check audit and metadata version |
| `health_check_failed` → rolled back | Agent is on the previous version; collect support bundle, open an issue |
| `recovery_required` | Automatic rollback failed; use administrator recovery: `cscanner-agent recover --version <retained>` or reinstall from the verified package, preserving state |

## 4. Protocol and schema migrations

- Protocol changes ship behind a new `/api/vN`; the server serves both supported versions.
- Policy schema changes are additive within a supported schema; a new schema requires a new
  number and agent-side support before the server may publish it to those agents.
- Deprecations follow `COMPATIBILITY.md` §5: announcement, dual support, warnings, removal.

## 5. Signing-key rotation

**TUF root / targets keys (offline):**

1. Generate new keys on the air-gapped signer; record key ids and custodians.
2. Create new `root.json` signed by the old threshold **and** the new threshold (two-phase
   rotation).
3. Publish the new root version; confirm agents across each supported version accept it by
   reporting their trusted root version.
4. Complete the rotation in a second root version signed only by the new keys.
5. Retire the old keys; destroy or archive per policy; update `SECURITY.md` §4.

**Snapshot/timestamp keys (online):** replace, publish new metadata, verify agents refresh
within the timestamp expiry window. No root change required.

**Policy signing key:** generate a new key, publish the new public key through a signed
server update, then rotate the private key. Agents that pin the old key keep rejecting
unsigned documents — coordinate before rotating.

**Revocation:** follow `SECURITY.md` §5. Metadata signed only by a revoked key must fail
verification on every supported agent version; test this before announcing.

## 6. Metadata expiry operations

Timestamp metadata expires quickly by design. If the signing pipeline stops:

- Agents fail closed and report `metadata_expired`; existing installations keep running.
- Restore signing promptly, or perform an emergency re-sign with documented key custody.
- Alert at 48 hours before expiry; treat missed re-signing as an operational incident.

## 7. Disaster recovery

| Scenario | Procedure |
| --- | --- |
| Server host lost | Restore DB + `data_dir` on a new host with the same certificate/CA; agents reconnect and flush queued data |
| Update origin lost | Rebuild from signed artifacts (verify checksums against release records); agents retry with backoff |
| Signing workstation lost | Recover from offline key backups in the documented custody scheme; never regenerate root keys without a rotation plan |
| CA key compromise | Revoke the CA, issue a new one, re-enroll agents with fresh tokens (requires endpoint access); audit retained |
| Agent key compromise | Revoke device certificate; agent enters `revoked`; re-enroll after operator investigation |

## 8. Checklist for every upgrade

- [ ] Backup verified
- [ ] Compatibility checked against all production agent versions
- [ ] Audit export taken
- [ ] Maintenance window scheduled and communicated
- [ ] Canary completed before broad rollout
- [ ] Rollback path known and tested in staging
- [ ] Post-upgrade monitoring window observed
- [ ] `COMPATIBILITY.md` updated with the new version row
