# AGENTS.md — Permanent Project Instructions

This file is binding for every human and automated contributor (including AI coding agents)
working in this repository. It records the project owner's permanent architectural decisions
and the change-control rules that protect them.

## 1. Read this first

Before changing anything, read:

1. `README.md` — identity, principles, documentation index
2. `ARCHITECTURE.md` — components, trust boundaries, update architecture
3. `AGENT_SPEC.md` — normative agent behaviour
4. `COMPATIBILITY.md` — version relationships you may not break
5. `DEVELOPMENT.md` — toolchain and conventions

## 2. Fixed decisions (do not weaken without owner approval)

These are mandatory and must survive future conversations, refactors and agents:

1. **Identity** — the project is **CScanner**, an **open-source, independent, self-hosted
   Vulnerability Management Platform**. All code, config, docs, package metadata and release
   artifacts use the name `CScanner`. Keep the logo simple enough to reproduce as a standalone
   vector.
2. **Independent versioning** — the management server and each agent (Windows, Linux) have
   independent release cycles and versions. Never force a simultaneous fleet upgrade. Maintain
   `COMPATIBILITY.md`; the server supports multiple compatible agent versions.
3. **Offline-first agents** — agents keep collecting inventory, running permitted local
   assessments, recording findings and patch state, logging locally and queueing results while
   disconnected, preserving timestamps and device identity, and retry automatically. On
   reconnect they authenticate, sync, deduplicate, preserve ordering where possible, report
   sync status, fetch approved configuration and check for approved updates. Local storage is
   bounded with retention controls, and important security findings are **never silently
   discarded**.
4. **Trusted updates (TUF)** — updates use signed metadata and signed packages with hash
   verification, trusted root metadata, offline root keys, rotation, revocation, expiry,
   rollback protection, downgrade protection, compatibility/platform/architecture checks and
   audit logging. **The online management server must not be able to mint trust or ship
   arbitrary executables.** Production signing keys are separate from application and
   infrastructure credentials.
5. **Automatic, recoverable agent updates** — central updates for one/selected/group/all
   compatible agents with scheduling, maintenance windows, channels, approval/rejection,
   progress monitoring, failure review, canary and staged rollouts, recoverable installation,
   atomic replacement, health checks, previous-version retention, automatic rollback where
   possible, recovery logs and administrator-controlled recovery. Identity, enrollment and
   configuration survive upgrades.
6. **Modular agent** — modules: core comms, inventory, vulnerability assessment, patch
   assessment, configuration auditing, policy management, diagnostics, update management. The
   initial release is **one signed, self-updating service**; no independently downloadable
   executable plugins. Never allow unsigned modules or arbitrary code execution via the module
   system. Future modules require signed manifests, compatibility/dependency/integrity checks,
   restricted permission, isolation where practical, rollback and audit.
7. **Compatibility discipline** — detect and explain incompatible agents; never silently
   break older supported agents; keep migration and deprecation policy current.
8. **Documentation is source of truth** — `README.md`, `ARCHITECTURE.md`, `SECURITY.md`,
   `THREAT_MODEL.md`, `DEVELOPMENT.md`, `DEPLOYMENT.md`, `UPGRADE.md`, `AGENT_SPEC.md`,
   `COMPATIBILITY.md` must be maintained. Behaviour that contradicts them is a bug.

## 3. Change rules

- Do not remove, weaken or reinterpret a requirement in §2. If a change is genuinely
  necessary, stop and ask the project owner; record the approval in the same pull request.
- Any change to a protocol, schema, target metadata field, support window or trust boundary
  updates `COMPATIBILITY.md` / `AGENT_SPEC.md` / `ARCHITECTURE.md` / `THREAT_MODEL.md` in the
  same change.
- Security-sensitive areas require a security review: authentication, authorization, TLS,
  signing/verification, update install path, privilege handling, local IPC, file paths,
  deserialisation.
- Never commit secrets, private keys, enrollment tokens, certificates' private halves or
  production credentials. Dev/test keys must be clearly labelled non-production fixtures.
- Never make a failing security test pass by weakening the assertion, skipping it or
  suppressing the check.
- Prefer the smallest change that fully satisfies the request. No unrequested features,
  dependencies or refactors.
- Keep the tree buildable and tests green; `gofmt`/lint clean.

## 4. Working agreements

- Take instruction scope literally; do not invent extra pages, services, auth systems or
  deployment steps that were not asked for.
- When information is missing and cannot be discovered from the repository, make the
  smallest reasonable assumption, state it, and continue.
- Verify changes with the narrowest meaningful check (build/typecheck/test for the touched
  component), and report honestly what was and was not verified.
- Preserve existing dependencies and configuration; do not upgrade or replace them
  incidentally.

The product owner authorises multiple related development increments within one session.
Do not stop after each increment or ask again for work already authorised. Keep each
checkpoint buildable and recoverable, run relevant tests, and commit code, tests and
documentation together. Record blockers and unverified scenarios, then continue independent
work. Preserve security review, compatibility, licensing and release approval requirements.
If an external dependency prevents completion, document the exact blocker and continue with
independent tasks.

## 5. Escalation

Ask the project owner when a request would: weaken a §2 decision; change signing or key
custody; alter the update trust model; change the licensing of the project; or introduce
remote code execution or executable plugin loading.

## 6. Product owner decisions (2026-12-15)

These decisions are recorded with the owner's approval. They do not weaken §2.

- The product name is **CScanner**. The publisher, manufacturer and public-facing maintainer
  is **Kline**. The maintainer email is pinlocknet@gmail.com (owner-confirmed 2026-12-21) and
  must not be replaced with an invented one. The MIT licence and existing contributor
  attribution are preserved.
- The first laboratory release is `0.1.0-alpha.1`, with its tags and artifacts unchanged. The `0.2.0-alpha.1` GitHub prereleases were published on 2026-12-21 (unsigned). The `0.3.0-alpha.1` GitHub prereleases were published on 2026-12-22 with the owner's approval (unsigned). The `0.4.0-alpha.1` GitHub prereleases were published on 2026-12-24 with the owner's approval (unsigned). The `0.4.0-alpha.2` GitHub prereleases were published on 2026-12-24 with the owner's approval (unsigned). The `0.4.0-alpha.3` GitHub prereleases were published on 2026-12-24 with the owner's approval (unsigned). The `0.4.0-alpha.4` GitHub prereleases were published on 2026-12-24 with the owner's approval (unsigned). The next laboratory release is `0.4.0-alpha.5` (prepared 2026-12-25 with the owner's approval to publish, unsigned); the production release target is `1.0.0`.
- Trusted code signing is deferred until the production release. Unsigned laboratory
  packages are approved for controlled testing; `scripts/sign-windows.ps1` and the signing
  steps stay in place and are not removed.
- Acceptance for installation, service recovery and backup/restore may use isolated,
  disposable test environments that generate the evidence automatically into
  `DEPLOYMENT.md` tables. Evidence must come from a real run and must not be marked verified
  when it was not run.
- No MSIX package is provided for this laboratory release. This is a closed product owner
  decision, not an open release blocker.
- Preparing the laboratory tags, packages, checksums and manifests does not permit public
  publication. Public release still needs the owner's explicit approval.
