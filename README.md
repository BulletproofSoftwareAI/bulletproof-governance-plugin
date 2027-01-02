# bulletproof-governance-plugin

**An agent-governance framework for Claude Code: identity, trust, audit, policy, and memory governance.**

![bulletproof-governance-plugin — overview](docs/media/infographic.png)

`bulletproof-governance-plugin` adds a governance layer to Claude Code — agent identity
manifests, a trust broker, a hash-chained append-only audit bus, a policy engine, and a memory
governor that classifies and guards what gets written to memory. It installs as a
Claude Code plugin with pre/post-tool hooks.

> **Since 0.2.0** this plugin carries the production line: an external-communication
> approval gate, a ledger-backed change-impact gate, opt-in guards, and the engines of
> an optional root-owned hardened mode. See [CHANGELOG.md](CHANGELOG.md) — including
> the upgrade notes — before updating.

## What it does

- **Identity manifests** — every agent has a declared manifest (kept in the data directory's `manifests/`)
  defining its capabilities and permissions.
- **Trust broker** — validates agent identity and brokers cross-agent trust.
- **Audit bus** — audit log of governance-relevant events and session steps, each with its
  session id, tool-use id and timestamp. The governance hooks record their decision,
  refusal and gate verdict rows; the prompt, tool call, tool result and stop rows come from
  `hooks/audit_step_run.sh`, armed on install on every step event (observe-only; it never blocks). Every row is hash-chained (bp-chain v1) and checkpointed; append-only
  triggers refuse edits, and `scripts/governance-audit verify` names the first broken link.
  `governance-audit export --session <id> --format jsonl|md` exports one session. See
  [commands/governance-audit.md](commands/governance-audit.md).
- **Policy engine** — evaluates tool calls against policy (host allowlists, data
  classification, approval gates).
- **Memory governor** — classifies content (public/internal/…) and enforces rules
  before memory writes.
- **HITL API** — a human-in-the-loop review surface for gated actions.
- **Approval gate** — outbound sends (Artifact publish, email, calendar invites) need the operator's
  out-of-band approval of that exact content hash. Fails closed. The third-party-data
  hard stop runs only when `CLAUDE_DATA_CLASSIFICATION_GATE=1` is in the environment
  Claude Code starts with: it applies to the whole session, not per skill, because a
  skill cannot set a hook's environment. ([CONFIGURATION.md](docs/CONFIGURATION.md#approval-gate-and-the-approver))
  The approver is Telegram (`guards/telegram_approval.py`) and, since 0.3.7, a `web` backend
  (`guards/web_approval.py`) for an approver who works in a local web page run by another
  account; when both are configured, both are asked and the first decision wins. The `web`
  backend is off unless a config file selects it, never the environment.
  ([CONFIGURATION.md](docs/CONFIGURATION.md#the-web-approver-since-037))
- **Change-impact gate** — risky changes (keys, ssh, hooks/settings, launchd/systemd,
  cron, firewall, destructive docker...) are denied until a ledger entry records what
  depends on the target. ([change_impact/docs/spec.md](change_impact/docs/spec.md))
- **Guards** — four are armed on install, each with its own off switch: destructive-action,
  secret-output redaction, credential-write and self-kill. The estate-constraint, dead-end
  and open-ended-question gates and (since 0.3.8) the install gate stay opt-in: you register
  them one at a time. Since 0.3.11 the secret-output guard also wraps and redacts reads of a
  container's `/secrets` mount, and fails closed when its redactor is missing.
  ([guards/README.md](guards/README.md))

### Two tiers

| Tier | What | Install |
|---|---|---|
| **Plugin** (default) | Commands, libraries, the hooks in `hooks/hooks.json` | `claude plugin install` — no root |
| **Hardened mode** (optional, macOS) | Gates run root-owned from managed settings through a verifying launcher, so the governed session cannot edit or disable them | Per-host sudo installers today; a generic installer is **proposed** in [docs/HARDENED-MODE.md](docs/HARDENED-MODE.md) |

**Armed by default:** the approval gate, the trust-broker pre-tool check, and four guards
that protect a new install from the start:

| Guard | Runs on | What it stops |
|---|---|---|
| destructive-action | every tool | irreversible actions (recursive deletes outside temp dirs, force pushes, `git reset --hard`, `DROP DATABASE`, `git add .`, destructive cloud CLIs and MCP tools) until you confirm |
| secret-output | `Bash`, `Monitor` | secrets printed by a command: the command is rewritten so its output passes through the redactor |
| credential-write | `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `memory_store` | a real-looking credential value written into a file or a memory |
| self-kill | `Bash` | `kill`/`pkill` aimed at the Claude Code session itself or its parents |

Each guard has its own off switch, a key in `~/.claude/governance/guards.json`, for
example `{"destructive_action_guard": false}` ([CONFIGURATION.md](docs/CONFIGURATION.md#guards-armed-on-install)).
Edit that file by hand, outside the session: the session's own attempts to change it are refused.
The self-kill guard has a known false alarm: text that contains `sh -c "kill 0"`. The secret-output guard knows
an env file by its name, and one with an unlisted ending is shown
([which endings are listed](docs/CONFIGURATION.md#guards-armed-on-install)). The guards protect against accidents: not every way to print the environment, and not every way to end the session, is recognised.
The guards need only a Python 3.9+ (stock `/usr/bin/python3` is enough); with none they
pass. They never approve a call on your behalf, so Claude Code's own permission prompts
are unchanged. The pre-tool check needs a Python 3.9+ (standard library only; PyYAML is optional). It
tries `GOVERNANCE_PYTHON`, the governance venv, the `python3` on your PATH, then
`/usr/bin/python3`; with none it says once per session that it is not evaluating and
lets tool calls through. The other hooks ship on disk but are not registered — arming
every hook at once once blocked all tool calls. See
[Arming more hooks](docs/HOW-TO-USE.md#arming-more-hooks).

## Install (as a Claude Code plugin)

governance installs on its own from the Bulletproof plugin catalog; this pulls governance only:

```bash
claude plugin marketplace add BulletproofSoftwareAI/bulletproof-marketplace
claude plugin install governance@bulletproof
# later: claude plugin update governance@bulletproof   (read CHANGELOG.md first)
```

`governance@bulletproof` is the plugin's one install name, alone or with the rest of the suite, and
its data directory is `~/.claude/plugins/data/governance-bulletproof/`. This repository is also a
single-plugin marketplace for development (`claude plugin marketplace add /path/to/this/checkout`,
then `governance@governance`); that id keeps a **separate** data directory and audit trail
(`governance-governance`), so pick one and stay with it. Ports and install names of every
Bulletproof product: [PORTS.md](https://github.com/BulletproofSoftwareAI/bulletproof-marketplace/blob/main/PORTS.md).

> [!WARNING]
> **`claude plugin uninstall` deletes the audit trail.** Claude Code removes the plugin's
> data directory (`~/.claude/plugins/data/governance-<marketplace>/`, which holds
> `audit.db`, the logs and your edited policy files) when you uninstall from the last
> scope, and prints nothing about it. To keep it, uninstall with
> `claude plugin uninstall --keep-data governance@<marketplace>`. To keep the audit trail
> whatever happens to the plugin, set `GOVERNANCE_DATA_DIR` to a directory outside
> `~/.claude/plugins/data/` in the environment Claude Code starts with. Set it before the
> first session, or move the existing data directory there with no session running:
> governance does not copy an existing data directory to a new location.

The hooks self-register via `hooks/hooks.json`. Point `GOVERNANCE_PYTHON` at a Python
3.11+ that has `requirements.txt` installed if the `python3` on your PATH does not
(the pre-tool check wrapper tries the interpreters listed above and uses the first that
is a usable Python 3.9+). The approval gate does not read `GOVERNANCE_PYTHON`: its launcher,
`hooks/approval_gate_run.sh`, runs a system Python 3.9+ from a fixed list
(`/usr/bin/python3` first) in isolated mode, needs only the standard library, and denies
an outbound call if the gate cannot run.
Every setting is documented in [docs/CONFIGURATION.md](docs/CONFIGURATION.md); a
placeholder template is in [config/](config/).

## Configuration

Since 0.3.0 the audit trail, the hook logs and your editable policy files live in a
per-user **data directory** outside the plugin, so a plugin update keeps them: Claude
Code's `${CLAUDE_PLUGIN_DATA}` (`~/.claude/plugins/data/governance-<marketplace>/`), or
`${CLAUDE_CONFIG_DIR:-~/.claude}/governance/` for a git checkout. State left inside an
older version's plugin directory is copied there once, automatically. Details and
overrides: [docs/CONFIGURATION.md](docs/CONFIGURATION.md#where-governance-keeps-its-data).

The plugin's `state/*.yaml` are read-only templates; on first run each is copied to the
data directory, and that copy is the one to edit (updates never overwrite it):

- **`host-allowlist.yaml`** — the network allowlist the policy engine enforces.
  Ships with example entries; **replace with your own** servers/domains.
- **`classification-patterns.yaml`** — data-classification patterns.
- **`tool-tiers.yaml`**, **`security-config.yaml`** — tool tiers and monitor thresholds.
- **`manifests/unknown.yaml`** — the shipped manifest for the top-level session;
  add per-agent manifests beside it in the data directory.
- **`change_impact/estate.json`**, **`guards/stop-gates.json`**, **`guards/redact-globs.txt`**
  — your private estate/wording files, read from beside the code (examples ship as
  `*.example.*`). See [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

**Root-owned policy mode (since 0.3.13).** With `GOVERNANCE_POLICY_DIR` set (set it only
through a root-owned source, such as managed settings: the plugin does not check where it came
from), the four policy YAMLs and the agent manifests are read from that directory, not the
data directory, and only when it, every parent and the file are root-owned with no group or
other write. Anything else is refused and the guard uses its strict default. In that mode the
environment no longer chooses the hooks' code, interpreter, secrets helper or kill switches,
provided the installed plugin copy is root-owned too. Some settings are still read from the
environment; CONFIGURATION.md lists them.
([CONFIGURATION.md](docs/CONFIGURATION.md#root-owned-policy-directory-governance_policy_dir))

## Security collections

`scripts/create_security_collections.py` provisions the Qdrant collections the
governance layer uses. It reads `QDRANT_API_KEY` from the environment, else from the
env file named by `BPM_ENV_FILE` (default `~/.bulletproof-memory/.env`), and connects to
`QDRANT_URL` (default `http://localhost:6333`).

## Development

```bash
python3.11 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.venv/bin/pytest            # unit tests + guard suites + change-impact suites
```

Thirteen change-impact cases (ten in `change_impact/tests/test_root_scripts.py`, three in
`test_build_settings_candidate.py`) exercise the installed hardened layer, or the live
files, of the account the HOST CONSTANTS name. They print `SKIP` when that layer is not
installed or another account runs them (a contributor checkout, CI); on the configured
host itself a skip is a failure. The timing cases scale their bounds with the load average (capped at
8x) and measure a miss again, at most three times in total (each one logged as `TIMING-RETRY`), so a very
busy machine can still fail them.

## Documentation

- [docs/OVERVIEW.md](docs/OVERVIEW.md) — architecture and components
- [docs/INSTALL.md](docs/INSTALL.md) — install and configuration
- [docs/HOW-TO-USE.md](docs/HOW-TO-USE.md) — day-to-day usage and commands
- [docs/ADMINISTRATOR.md](docs/ADMINISTRATOR.md) — operations and the HITL API
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) — every environment variable and config file
- [docs/HARDENED-MODE.md](docs/HARDENED-MODE.md) — the optional root-owned tier (proposed installer)
- [guards/README.md](guards/README.md) — the guards: four armed on install, the rest opt-in
- [docs/audit-ingest-receiver.md](docs/audit-ingest-receiver.md) — the audit-ingest receiver
- [CHANGELOG.md](CHANGELOG.md) — releases and upgrade notes
- [docs/SBOM.md](docs/SBOM.md) — software bill of materials (CycloneDX snapshot of the full lock, 2026-11-10)
- [docs/scan/scan-report.md](docs/scan/scan-report.md) — security scan results. The "0 critical / 0 high" figure is from the
  Code Hardener scan of 0.1.x on 2026-07-24 (scan `ae9709d8`). Dependency result, for 0.2.0 on 2026-10-29 and again
  for the 0.3.5 locks on 2026-11-10: trivy 0.69.1 reports 0 HIGH / 0 CRITICAL in both `requirements.txt` (after the certifi and urllib3 bumps) and
  `requirements-dev.txt` (after the PyJWT 2.13.0 → 2.15.1 bump). The full 12-scanner Code Hardener scan has not been
  re-run for 0.2.0. trivy's pip analyzer only reads files named `requirements.txt`, so a plain
  `trivy fs --skip-dirs .venv .` silently skips `requirements-dev.txt`; scan each lock file as a copy:

  ```bash
  for f in requirements*.txt; do
    d=$(mktemp -d); cp "$f" "$d/requirements.txt"
    echo "== $f"; trivy fs --scanners vuln --severity HIGH,CRITICAL "$d"
  done
  ```

## Media

An explainer video, briefing doc, and [slide deck](media/bulletproof-governance-plugin-deck.pdf)
live in [`media/`](media/). The overview infographic is `docs/media/infographic.png` (shown above).
The infographic, the briefing and the deck describe 0.8.0. The video was generated with NotebookLM for
0.3.14 and may contain minor spelling artifacts.

## Known issues in this release

- **The approval-bot configuration is still writable by the session on a plugin-only install.** 0.3.5 stops reading the bot token and the approver id from environment variables, but a config file or plugin copy owned by the session's user can be rewritten by that session. Only the root-owned `/usr/local/governance-lib/governance-approval-bot.env` closes this (see `docs/CONFIGURATION.md`).
- **A file can change between the approval gate's read and the tool's read.** The approval hash covers the canonical tool input and the whole of every referenced file as the gate read it. A file replaced after that is outside what a hook can prevent.
- **Hardened mode is for macOS only.** Its installers use macOS accounts and paths, and there is no Linux version (see `docs/HARDENED-MODE.md`). The plugin itself runs on macOS and Linux.
- **Updating the plugin does not update installed hardened copies.** They are root-owned and stay as installed. After each update read the `CHANGELOG.md` entries for changed installer pins; when pinned files changed, set the host constants (see `docs/HARDENED-MODE.md`) and run that release's installers again. Once the host constants are set, `/bin/sh scripts/harden-hook-env.sh --status` compares the files that installer manages with this checkout's pins. It does not cover the other installers: some have a `--status` of their own, the change-impact gate has `change-impact-ctl.sh --status`, and some have none (see each script's header).
- **The timing yardstick's reference is derived, not measured on a quiet machine.** The tests scale their timing bounds by how much slower the machine runs a fixed yardstick than `YARDSTICK_REF_MS` (1.2 ms), a value computed from a run in low-power mode (`change_impact/tests/_harness.py` says how). It should be measured on a quiet machine; the comment above `YARDSTICK_REF_MS` gives the steps.

## Place in the Bulletproof suite

governance is one of the Claude Code plugins in the
[Bulletproof suite](https://github.com/BulletproofSoftwareAI/bulletproofsoftware). What suite release
[v1.1.0](https://github.com/BulletproofSoftwareAI/bulletproofsoftware/releases/tag/v1.1.0) records:

- `components.lock` pins this repository at tag `governance--v0.8.0`, commit
  `2b7c623b02ebed549b5714ede9b80f2d494647dd` (the commit that tag points to), for the
  `workspace` image.
- `build/components/governance.files` lists the paths copied into that image. `tests/`,
  `media/`, `docs/media/`, `.github/`, `launchd/` (macOS only) and the development files are
  left out.
- The plugin is installed from the suite's own local marketplace, `bulletproof`
  (`build/components/claude-seed.json`). The seed settings set `GOVERNANCE_DATA_DIR` to
  `/data/claude/governance`, outside the plugin data directory that an uninstall removes.
- The suite's managed settings set `GOVERNANCE_POLICY_DIR` to `/opt/bp/etc/governance/policy`,
  so the plugin runs in its root-owned policy mode (0.3.13, see Configuration). The image
  copies this plugin's own policy templates and manifests there, root-owned and read-only
  (`images/workspace/Dockerfile`).
- Four of the guards are registered through those managed settings, not through this
  plugin's `hooks/hooks.json`: destructive-action, credential-write, secret-output and the
  install gate. Each runs from a root-owned copy through the suite's launcher
  (`images/workspace/rootfs/etc/claude-code/managed-settings.json`,
  `images/workspace/rootfs/opt/bp/libexec/bp-guard-run`). Since this plugin arms
  destructive-action, credential-write and secret-output itself, those three also run from
  the plugin there unless an administrator's `guards.json` beside the plugin's guards
  switches the plugin's copies off (docs/CONFIGURATION.md, "Guards armed on install").

## Security

See [SECURITY.md](SECURITY.md) for the vulnerability-reporting policy.

## License

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
