# Hardened mode — root-owned enforcement layer

> **Status: Proposed — not implemented.** This document describes the design for a
> generic, opt-in installer for the root-owned enforcement layer. What exists today is
> listed under [What ships today](#what-ships-today): the engines and the per-host
> installer scripts the design will replace, with their account-specific HOST
> CONSTANTS set to an example account. Nothing in a normal plugin install runs as
> root, and `claude plugin update` never touches this layer. Hardened mode is for macOS only.

## Why a second tier exists

A Claude Code plugin is installed into a directory the session's own user owns. Any
gate that lives there can, in principle, be edited, renamed or disabled by the same
session it governs (for example by a project-level `disableAllHooks: true`, a project
`env` block that changes how an interpreter starts, or a write to the gate file). The
plugin tier is therefore *advisory against a determined agent*: it stops accidents and
casual drift, not deliberate tampering.

Hardened mode closes that gap with three properties:

1. **Root-owned code.** Gate scripts are installed into a root-owned directory chain
   (`~/.claude/scripts/governance`, with `/usr/local/governance-lib` for shared
   launchers), so the governed account cannot modify them.
2. **Managed settings.** Hooks are registered in Claude Code's root-owned managed
   settings file (macOS: `/Library/Application Support/ClaudeCode/managed-settings.json`),
   which a user or project settings file cannot override or disable.
3. **A clean, verified launch.** Every managed hook command is
   `case "$(/usr/bin/id -u)" in <uid>) ;; *) exit 0 ;; esac; exec /usr/bin/env -i <audited allowlist> /bin/sh -c '...'`
   and Python gates run through `verified_run.py`, which refuses to run a script whose
   directory chain is not root-owned, pins a root-owned bytecode cache, and disables
   user site-packages. `disable_all_hooks_tripwire.py` denies attempts to switch hooks
   off from project settings or the environment.

## What ships today

| Component | State |
|---|---|
| `scripts/verified_run.py`, `scripts/disable_all_hooks_tripwire.py`, `scripts/hook_env_wrap.py`, `scripts/governance_pycache.py` | **Generic engines.** The governed account's home comes from the password database, never from `$HOME`. Unit-tested in `scripts/tests/`. |
| `change_impact/` (gate, ledger, classifier, `build_settings_candidate.py`, `smoke.py`) | **Generic engine** with an operator catalogue in `estate.json` ([CONFIGURATION.md](CONFIGURATION.md)). Tested by `change_impact/tests/run_all.sh`. |
| `guards/` | **Generic opt-in guards** ([guards/README.md](../guards/README.md)), runnable from user settings or installed root-owned. |
| `/usr/local/governance-lib/governance-approval-bot.env` | **Root-owned approver config (manual step, no installer).** When this file exists the approval gate reads the bot token and approver id from it and from nowhere else, and refuses it unless it and its directory are root-owned and not group/other-writable. It has to be readable by the hook, which runs as the governed user, so the session can read the token but cannot change which bot or approver the gate trusts. Create it as root with the two `KEY=value` lines from [CONFIGURATION.md](CONFIGURATION.md). |
| `scripts/install-change-impact-gate.sh`, `scripts/change-impact-ctl.sh`, `scripts/harden-hook-env.sh`, `scripts/install-second-workstation-core-guards.sh`, `scripts/build-governance-venv.sh`, `scripts/verify-governance-venv.sh`, `scripts/harden-governance-ownership.sh`, `scripts/pin-governance-interpreters.sh`, `scripts/pin-sessionend-python.sh`, `scripts/move-hooks-to-managed.sh`, `scripts/add-tripwire-to-managed.sh` | **Per-host installers (sudo).** Each one was written for one machine and names the governed account literally in a HOST CONSTANTS block (account name, home, uid, default checkout path). The repo ships them for the EXAMPLE account `alice` (home `/Users/alice`, uid 501). `harden-managed-hook-paths.sh` is superseded and refuses to run. |
| `scripts/set-host-constants.py`, `scripts/repin-installers.py` | Helpers: rewrite the HOST CONSTANTS for your account, then recompute the sha256 pins the installers check. |

### Using the per-host installers today (advanced, macOS only)

Only do this if you understand each script; read it fully before running it with sudo.

> **`harden-hook-env.sh` installs only on the host it was written for.** Its pin list
> includes two user scripts of that host, `~/.claude/scripts/memory-first-gate.sh`
> and `~/.claude/scripts/block_manual_memory_writes.sh`, which this repo does not ship, and
> it refuses unless `~/.claude/scripts/governance/completion_claim_gate.py` already exists
> with one of eleven reviewed hashes: the reviewed base, the current vendored patch, the
> superseding gate, or one of the eight earlier reviewed patches. `--upgrade-v7b` also needs managed settings that it has
> already hardened. On any other host it stops with `Refusing: … missing` before it changes
> anything. `--status` runs anywhere; `--dry-run` needs an existing managed settings file.
> A generic hardened installer is the
> proposal below; it is not implemented.

```bash
git clone <this repo> && cd bulletproof-governance-plugin
git checkout <a release tag>                          # never an unreviewed branch
python3 scripts/set-host-constants.py --user "$(id -un)"   # rewrites the constants AND re-pins
python3 scripts/repin-installers.py --check           # must print "repin-installers: OK"
git diff                                              # review: only constants and pins changed
git commit -m "host constants" -- <the files git diff lists>
/bin/sh scripts/harden-hook-env.sh --status           # read-only, no sudo
```

**Tripwire setting: `CODEX_PATH`.** `disable_all_hooks_tripwire.py` refuses tool calls
while a project `env` block (or a `--settings` argument) sets a code-loading key or a
governance knob. A few knobs are allowed with a value that only strengthens a gate, for
example `COMPLETION_GATE_FAIL_CLOSED=1`. By default `CODEX_PATH` is not a knob: a project may
set it to any value. To pin the Codex binary that projects may name, add
`--codex-path <absolute path>` to the `set-host-constants.py` run. It writes
`CODEX_PATH_ALLOWED` in the tripwire and re-pins the installers. From then on, a project env
may set `CODEX_PATH` only to that path; the comparison ignores case and surrounding
whitespace. Any other value is a governance knob, so tool calls are refused. The tripwire
walks from the project up to `/`, so it also reads your own `~/.claude/settings.json` and
`settings.local.json`. If one of them sets `CODEX_PATH` to a different value,
`set-host-constants.py` refuses the `--codex-path` (exit 2) instead of installing a tripwire
that would refuse every tool call: pass the value your settings use, or change the setting.

**Tripwire setting: watched plugin ids.** The tripwire also refuses tool calls while project
settings disable an enforcing plugin (`enabledPlugins`). It watches the install ids the repo
documents (`governance@bulletproof`, `governance@governance`, `context-guard@bulletproof`,
`context-guard@context-guard`, `claude-memory-plugin@claude-memory-plugin`). If you install an
enforcing plugin from a marketplace with another name, add its id with
`--enforcing-plugin <plugin>@<marketplace>` (repeatable) to the `set-host-constants.py` run. It
writes `EXTRA_ENFORCING_PLUGINS` in the tripwire and re-pins the installers. The shipped ids
stay watched.

Two rules keep the installers' integrity checks consistent:

- **Install the commit, not the working tree.** `install-change-impact-gate.sh` stages
  its manifest from the git objects of the commit you pass it and compares them with
  the sha256 pins in the installer. Rewritten constants that are not committed fail
  with `MANIFEST PIN MISMATCH`.
- **Launcher first.** The change-impact installer also checks the launcher already
  installed on the host (`/usr/local/governance-lib/verified_run.py`) against
  `LAUNCHER_SHA256`, which is the sha256 of `scripts/verified_run.py` in this tree.
  Host constants do not change that file. A host that still runs another launcher
  gets `verified_run.py does not match LAUNCHER_SHA256` until `harden-hook-env.sh
  --upgrade-v7b` (or `install-second-workstation-core-guards.sh --upgrade-v7b`) installs this one.

`scripts/tests/test_host_constants_repin.py` checks this end to end for a sample
account: it applies the constants in a temporary clone, commits, and runs the
installer's own launcher and manifest checks against the staged files.

Then copy the reviewed tree to a **root-owned** staging directory before any `sudo`
run (an installer run with sudo from a user-writable directory can be swapped
mid-run), and follow each script's own header (`--status`, `--check`, `--dry-run`,
`--revert`). The change-impact gate's operator commands are documented in
`change_impact/docs/spec.md`; its emergency switch is `change-impact-ctl.sh
--shadow | --live | --revert`.

## Proposed design (not implemented)

### Goals

- One opt-in command installs, updates, verifies and reverts the whole root layer for
  the account that runs it.
- No account-specific literals in the repo; everything host-specific is computed at
  install time or read from a root-owned operator overlay.
- Every installed byte is traceable to a signed release.
- Several products can contribute managed hooks without overwriting each other.

### Components

1. **`governance-install` (sudo, opt-in).**
   - Refuses to run from a user-writable directory; the documented flow is: download
     the release tarball, verify its signature and `SHA256SUMS`, extract into a
     root-owned staging directory, run from there.
   - Determines the governed account from `SUDO_USER`/`SUDO_UID` (never `$HOME`),
     refuses `root`, and renders the account name, home, uid and paths into the
     installed files (template substitution at install time). This replaces the
     HOST CONSTANTS blocks and `set-host-constants.py`.
   - Installs scripts root-owned (`0755` dirs, `0644`/`0755` files) into the
     governance directory and `/usr/local/governance-lib`, builds the root-owned
     bytecode cache (`governance_pycache.py`) and the root-owned venv
     (`build-governance-venv.sh`).
   - Copies operator overlay files (`estate.json`, `stop-gates.json`,
     `redact-globs.txt`, `estate.yaml`) from a path the operator names, root-owned.
2. **Per-release sha256 manifest.** Each release publishes `MANIFEST.sha256` listing
   every file the installer may place, with its digest. The installer verifies staged
   files against it (today: per-installer pins maintained by `repin-installers.py`).
   `verified_run.py` keeps checking ownership and the parent chain at every hook run;
   an optional in-launcher digest check is a Blocker decision (it makes every update
   a root-owned manifest rewrite).
3. **Managed settings composed from fragments.** Each product ships a hook fragment
   (`managed-hooks.d/<product>.json`). The installer renders managed settings from
   *all* fragments present (this plugin's, plus memory, observability, orchestrator,
   validation-gate fragments), validates the result
   (`build_settings_candidate.py`'s validator already does this for the change-impact
   entries), smoke-tests it as the governed account, and swaps it in atomically with a
   backup. No product rewrites another product's hooks.
4. **`--status`** diffs every installed file against the release manifest and reports
   managed-settings drift — the tamper-evidence report. Exit non-zero on any drift.
5. **`--revert`** restores the last backup of managed settings and removes files the
   installer placed, leaving operator overlay files in place.
6. **`governance-update`** = verify new release → stage root-owned → re-run the
   installer's render/validate/smoke/swap → `--status`. User-mode
   `claude plugin update` never touches this layer.

### Platform notes

Hardened mode is for macOS only; there is no Linux version. On Linux, managed settings
live in `/etc/claude-code/managed-settings.json` (the Bulletproof suite's workspace image
ships its root-owned policy mode there; CONFIGURATION.md, "Root-owned policy
directory") and `dscl`/`/Library` paths do not exist.

### Open decisions

- Scope: does this repo own managed-settings composition for every product, or does a
  separate installer package own it with each product contributing a fragment?
- Launcher digest pinning: ownership-only (today) vs. an in-launcher manifest check.
- Release signing mechanism (Sigstore/cosign vs. GPG-signed tags + checksums).

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
