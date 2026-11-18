# Security Policy

## Reporting a vulnerability

If you discover a security vulnerability in `bulletproof-governance-plugin`,
please report it responsibly:

- Open a [private security advisory](https://github.com/BulletproofSoftwareAI/bulletproof-governance-plugin/security/advisories/new)
  on GitHub (preferred), or
- Open a regular issue **only** if the vulnerability is already public.

Please include:

- a description of the vulnerability and its impact,
- the affected component (e.g. audit bus, policy engine, memory governor, a hook,
  a runtime-security module),
- steps to reproduce, and
- any suggested remediation.

We aim to acknowledge reports within a few business days and to provide a
remediation timeline after triage.

## Supported versions

This project is pre-1.0 (the `0.3.x` line). Security fixes are applied to the
`main` branch. Pin to a commit SHA if you need a stable reference.

## Scope

In scope:

- The governance enforcement logic (manifest resolution, trust brokering, policy
  evaluation, memory-write classification).
- The append-only audit store and its access controls.
- The hooks that run inside the Claude Code host process.
- The read-only HITL API and the optional security dashboard API.

Out of scope:

- Vulnerabilities in third-party dependencies (report those upstream; we track
  them via Dependabot and address them by version bump).
- The security of the separate Qdrant / Ollama backends you deploy.

## Trust boundary of the default (plugin-only) install

The hooks run as the same user as the session they govern. On a plugin-only install
that user owns the plugin files, `hooks/hooks.json` and the approver config file, so the
default tier resists mistakes and injected instructions that work through tool inputs or
environment variables; it does not resist a session that deliberately edits those files.
What the default tier does guarantee since the 2026-11-10 review fixes:

- The approval gate takes nothing that decides an approval from the environment: not the
  API base, the bot token, the approver id, the interpreter or the import path.
- Code and config under `~/.claude/scripts/governance` and
  `/usr/local/governance-lib` are used only when root-owned.
- When the approval gate cannot run, outbound tool calls are denied.
- The `web` approver (0.3.7) is selected by a config file only, and accepts a decision
  only from a file another account owns, in a directory the requesting account cannot
  write, bound to the request's id and text (docs/CONFIGURATION.md, "The `web`
  approver"). Not checked: ACLs on that directory. The approver config file follows the
  Telegram config's rule (owner, no group or other write bit; a root-owned 0644 file is
  accepted): it holds no secret. Known limitations of this backend, accepted after its
  second review round (2026-11-18): the user-tier config path can be moved with
  `GOVERNANCE_APPROVER_ENV`, as the Telegram config's can, so a project `env` block can
  switch the user tier between the two approvers (it cannot produce an approval; install
  the root-owned file to remove the choice); and a Telegram tap that arrives in the last
  seconds of a web request can be consumed by a check the hook no longer waits for, so the
  operator has to approve again (it fails closed).
- A killed hook lets the call go on, so no step of the approval gate may block without a
  bound. Since 0.3.7 a file named by the tool input is read only when it is a regular file
  (a FIFO there used to hold the hook until its timeout), and with the web approver on,
  every Telegram call and every write under `requests/` is bounded. Still unbounded on a
  Telegram-only install: the Telegram approver's own state files under `~/.claude/state`
  (`guards/telegram_approval.py` reads them with a plain open), which the session's
  account can replace.

To take the approver's identity and the gate code out of the session's reach, install
them root-owned ([docs/HARDENED-MODE.md](docs/HARDENED-MODE.md)). Reports that depend on
the session rewriting files its own user owns on a plugin-only install are known
limitations, not vulnerabilities; reports that defeat the root-owned tier are in scope.

## Dependency hygiene

Dependencies are monitored weekly via `.github/dependabot.yml`. Known-vulnerable
dependencies are remediated by bumping to the first patched version.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
