# Install — bulletproof-governance-plugin

`bulletproof-governance-plugin` is a Claude Code plugin plus a small Python
package (`governance`). This guide covers installing the plugin, installing the
Python package, and configuring the environment.

## Requirements

- **Python** >= 3.11 (the hooks import the `governance` package).
- **Claude Code** with plugin support (the hooks self-register via
  `hooks/hooks.json`).
- Core Python dependency: none (standard library). `pyyaml` is optional: when installed it
  parses the policy files, otherwise `governance/lib/yamlcompat.py` does.
- Runtime-security modules additionally require: `httpx`, `numpy`,
  `qdrant-client`, and (for a reachable backend) a **Qdrant** instance. The
  optional dashboard API also needs `fastapi` and `PyJWT` >= 2.14.0
  (`pip install fastapi 'PyJWT>=2.14.0'`; see docs/ADMINISTRATOR.md).

## 1. Install the Python package

```bash
git clone https://github.com/BulletproofSoftwareAI/bulletproof-governance-plugin.git
cd bulletproof-governance-plugin
pip install -e .
```

`pip install -e .` installs the plugin package (no third-party dependency;
`pip install -e '.[yaml]'` adds PyYAML). To pull in the runtime-security dependencies as well:

```bash
pip install -r requirements.txt
```

`requirements.txt` is a full hashed lock (`pip-compile --generate-hashes`) of
`pyyaml`, `httpx`, `numpy`, `qdrant-client` and their dependencies. `setuptools` is
listed in `requirements.in` but left out of the lock as an unsafe package.

## 2. Register the plugin with Claude Code

Install it from the Bulletproof plugin catalog (this installs governance only):

```bash
claude plugin marketplace add BulletproofSoftwareAI/bulletproof-marketplace
claude plugin install governance@bulletproof
```

`governance@bulletproof` is the one install name, whether you install governance alone or with the
rest of the suite. For development, this repository is also its own single-plugin marketplace
(`.claude-plugin/marketplace.json`): `claude plugin marketplace add /path/to/bulletproof-governance-plugin`,
then `claude plugin install governance@governance`. That install id has its own data directory
(`~/.claude/plugins/data/governance-governance/`), so its audit trail is separate from
`governance@bulletproof`'s.

The hooks self-register through `hooks/hooks.json`. **Armed by default:** the
external-communication / data-classification approval gate (`approval_gate_hook.py`),
the trust-broker pre-tool check (`pre_tool_check_wrapper.sh`), the observe-only
audit-step hook (`audit_step_run.sh`), and four guards run
through `hooks/guard_run.sh` — destructive actions, secrets in command output,
credentials written to files or memory, and a session signalling itself. The guards need
only a Python 3.9+ and pass when none is found; each has its own off switch in
`~/.claude/governance/guards.json`
([CONFIGURATION.md](CONFIGURATION.md#guards-armed-on-install)). The other hooks ship on
disk but are deliberately not registered: arming them all at once once blocked every
tool call. See
[HOW-TO-USE.md](HOW-TO-USE.md#arming-more-hooks) to arm them one at a time, and
[CONFIGURATION.md](CONFIGURATION.md) for every setting.

> **The approval gate fails closed.** Until an out-of-band approver is configured
> (the bundled one is Telegram, see CONFIGURATION.md), an `Artifact` publish, an
> email send/draft or a calendar invite is denied with an explanation. Other outbound categories (git
> push, deploys, web fetches) are recorded, not blocked.

The plugin metadata lives in `.claude-plugin/plugin.json` (the version source) and
`.claude-plugin/marketplace.json`.

### Updating

`claude plugin update governance@bulletproof` pulls a new release. Claude Code skips
the update when the version number is unchanged, so every release bumps the version
in `.claude-plugin/plugin.json` (`tests/test_version_sync.py` checks that
`plugin.json`, `marketplace.json` and `pyproject.toml` agree). Read
[CHANGELOG.md](../CHANGELOG.md) before updating: it lists any configuration you must
migrate. Updating the plugin never touches the optional root-owned hardened layer
([HARDENED-MODE.md](HARDENED-MODE.md)).

## 3. Configure the environment

The hook commands and modules read the following environment variables:

| Variable | Purpose | Default |
|----------|---------|---------|
| `GOVERNANCE_PLUGIN_ROOT` | Root of the plugin code on disk, for the slash commands. Does not affect where state is written. | `${CLAUDE_PLUGIN_ROOT}` |
| `GOVERNANCE_DATA_DIR` | Per-user data directory (audit trail, logs, policy files). See [CONFIGURATION.md](CONFIGURATION.md#where-governance-keeps-its-data). | `CLAUDE_PLUGIN_DATA`, else `${CLAUDE_CONFIG_DIR:-~/.claude}/governance` |
| `CLAUDE_PLUGIN_ROOT` | Used by the hook scripts to bootstrap the import path. | Parent of the `hooks/` directory. |
| `GOVERNANCE_MANIFESTS_DIR` | Directory holding static agent manifests. | `<data dir>/manifests` |
| `BPM_ENV_FILE` | Env file `scripts/create_security_collections.py` reads `QDRANT_API_KEY` from. | `~/.bulletproof-memory/.env` |
| `GOVERNANCE_PYTHON` | Interpreter for the hook wrappers (must have `requirements.txt` installed). Not read by the approval gate. | `/usr/local/governance-venv/bin/python3`, then the `python3` on `PATH`, then `/usr/bin/python3` |
| `GOVERNANCE_SECRETS_HELPER` | Bash file defining `vault_export_secrets NAME...`, sourced by the hook wrappers when `QDRANT_API_KEY` is not already set. | `~/.claude/scripts/vault-env.sh` |
| `CONDUCTOR_STATE_PATH` | Path to `conductor-state.json`, read to determine the current conductor tier. | `conductor-state.json` |
| `GOVERNANCE_AUDIT_REQUIRE_TOKEN` | When truthy (`1`/`true`/`yes`/`on`), enforce the audit service-token write gate. Advisory by default. Run `scripts/governance-audit init-token` first, or the hooks' audit records are refused, except the background records of low-risk calls and the buffer replay. See [ADMINISTRATOR.md](ADMINISTRATOR.md#audit-bus). | unset (advisory) |

> The approval gate in `hooks/hooks.json` runs through `hooks/approval_gate_run.sh`,
> which takes its interpreter from a fixed list (`/usr/bin/python3`, `/bin/python3`,
> `/usr/local/bin/python3`, `/opt/homebrew/bin/python3`; the first that is Python 3.9+)
> and starts it with `-I`, so `GOVERNANCE_PYTHON`, `PATH` and `PYTHONPATH` cannot swap or
> redirect it. It needs the standard library only. If none of those interpreters works,
> or the gate exits with an error, outbound tool calls are denied and every other call
> passes with a note on stderr. The pre-tool check wrapper tries
> `GOVERNANCE_PYTHON`, `/usr/local/governance-venv/bin/python3`, the `python3` on your
> `PATH` and `/usr/bin/python3`, in that order, and uses the first that is a usable
> Python 3.9+; with none it says once per session that the check is not evaluating and lets
> tool calls through. To use a dedicated interpreter (e.g. a virtualenv), set
> `GOVERNANCE_PYTHON` to its absolute path. It must be Python 3.11+ with the plugin's
> requirements installed.

## 4. (Optional) Provision the security Qdrant collections

The runtime-security modules use nine Qdrant collections. Provision them with:

```bash
python scripts/create_security_collections.py
```

This connects to Qdrant (`QDRANT_URL`, default `http://localhost:6333`) using
`QDRANT_API_KEY` from your environment or the env file named by `BPM_ENV_FILE`, and creates any missing collections
(768-dimension vectors, cosine distance):

`agent_behavioral_baselines`, `agent_identity_sessions`, `memory_quarantine`,
`memory_rejected`, `knowledge_anchors`, `injection_signatures`,
`coordination_scores`, `guardian_audit_log`, `forensic_events`.

If you do not run the security modules, this step is not required — the
security hooks fail open (skip) when their dependencies or backend are absent.

## 5. Configure policy inputs

The plugin's `state/*.yaml` are read-only templates. On first run each is copied to
the data directory (`python -m governance.lib.paths --ensure` creates it and prints
where it is); edit those copies, which updates never overwrite:

- **`tool-tiers.yaml`** — which tools are `exempt` / `standard` /
  `elevated` (plus `elevated_patterns`).
- **`host-allowlist.yaml`** — approved outbound hosts. **Ships with
  example entries; replace with your own.**
- **`classification-patterns.yaml`** — content-classification regexes.
- **`security-config.yaml`** — behavioral-monitor and Guardian thresholds.

See [ADMINISTRATOR.md](ADMINISTRATOR.md) for details on each file.

## 6. Verify

```bash
python3.11 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt -r requirements-dev.txt
.venv/bin/pytest
```

`pytest` from the repository root runs the unit tests (`tests/`, `scripts/tests/`)
and, through `tests/test_script_suites.py`, the plain-script suites for the
guards (`guards/tests/`) and the change-impact gate (`change_impact/tests/run_all.sh`,
which needs `/usr/bin/python3`). Every suite runs under a scratch `HOME`.
Thirteen change-impact cases need the installed hardened layer (or the live files) of the
account the HOST CONSTANTS name and print `SKIP` elsewhere (a skip is a failure only on that
host).

## Uninstall

Remove the plugin from your Claude Code plugin configuration and
`pip uninstall governance`. Runtime state (audit DB, session state, active manifests,
logs, your policy files) lives in the data directory, not in the plugin; see
[CONFIGURATION.md](CONFIGURATION.md#where-governance-keeps-its-data). Claude Code
deletes `CLAUDE_PLUGIN_DATA` on uninstall unless you pass `--keep-data`.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
