# Bulletproof Governance Plugin 0.3.14 Briefing Document

Note: This document describes bulletproof-governance-plugin 0.3.14 in Bulletproof suite v1.0.0, released 2026-11-28, public at github.com/BulletproofSoftwareAI/bulletproof-governance-plugin, open for anyone to install.

---

## Executive Summary

The **bulletproof-governance-plugin** is an enterprise-grade agent-governance framework designed for Claude Code. It inserts a comprehensive control and audit layer between the AI model and its tool execution environment. Built entirely in pure Python (version 3.11 or higher), the framework operates via Claude Code's native pre-tool and post-tool hook system. It provides agent identity verification, cross-agent trust brokering, tamper-evident audit logging, host and tier policy enforcement, memory write classification, out-of-band communication gates, change-impact analysis, and interactive safety guards.

In Bulletproof suite release **v1.0.0** (released on **2026-11-28**), the plugin is included at version **0.3.14**. The repository is fully public under the GitHub organization `BulletproofSoftwareAI` at `github.com/BulletproofSoftwareAI/bulletproof-governance-plugin`, and installation is open to all users via the catalog `BulletproofSoftwareAI/bulletproof-marketplace` using the plugin identifier `governance@bulletproof`.

Version 0.3.14 delivers critical security enhancements to the destructive-action guard, introducing shell-accurate lexing, linear-time git global option parsing, dynamic alias resolution, and exact subcommand tracking to prevent evasion of git safety rules. Combined with the root-owned policy directory mode introduced in 0.3.13, the governance layer provides deterministic protection against accidental drift and hostile prompt injection across single-agent and multi-agent workflows.

---

## Key Themes Analysis

### 1. Product Purpose and Architecture (What It Is)

The plugin acts as a control plane for AI agent execution, establishing identity boundaries and preventing unauthorized filesystem, network, or process modifications. 

#### Core Pillars of Governance
*   **Identity Manifests:** Static YAML declarations kept in the data directory (`manifests/`) that define an agent's permissions, capabilities, and permitted tool lists.
*   **Trust Broker:** Mediates inter-agent delegation (`Task` calls), enforcing autonomy depth budgets, session breadth caps, classification boundaries, and trust-level ceilings.
*   **Audit Bus:** A SQLite-backed, append-only event store running in WAL mode with `0600` file permissions. Uses `INSERT OR IGNORE` logic and includes an in-memory fallback JSON buffer.
*   **Policy Engine:** Categorizes tools into exempt, standard, or elevated tiers, enforces network host allowlists, and applies conductor tier matrices.
*   **Memory Governor:** Classifies memory-write content into public, internal, confidential, or restricted tiers, enforcing agent classification ceilings before persistence.
*   **HITL API:** A read-only HTTP surface providing observability over gated actions without exposing remote write or approval endpoints.
*   **Approval Gate:** Fails closed; requires out-of-band operator SHA-256 content approval for outbound communications (Artifact publishing, email drafting/sending, calendar invites).
*   **Change-Impact Gate:** Denies high-risk environment changes (keys, SSH, hooks/settings, systemd/launchd, cron, firewalls, Docker) until a ledger entry documents target dependencies and mitigations.
*   **Opt-in Safety Guards:** Specialized protection modules targeting destructive command forms, credential writes, secret output redaction (including container `/secrets` mounts), process self-termination, and tool installation.
*   **Hardened Mode:** An optional macOS security tier that executes gates under root ownership through managed settings, preventing governed sessions from tampering with policy files.

---

### 2. Operational Mechanics (How It Works)

The plugin hooks into Claude Code's tool execution workflow. When a tool call is initiated, registered hooks evaluate the context before execution (`PreToolUse`) or process the output after execution (`PostToolUse`).

#### Default Hook Configuration
To prevent tool blockages, only two `PreToolUse` hooks are armed by default in `hooks/hooks.json`:
1.  `approval_gate_hook.py`: Evaluates external communication and data classification for outbound tool calls.
2.  `pre_tool_check_wrapper.sh`: Runs `pre_tool_check.py` to evaluate trust broker delegation and policy engine constraints.

Other hooks ship on disk but remain unarmed by default, including `session_start.py` (`SessionStart`), `pre_tool_security.py` (`PreToolUse`), `memory_integrity_hook.py` (`PreToolUse`), `post_tool_metrics.py` (`PostToolUse`), `post_tool_security.py` (`PostToolUse`), and `post_task_cleanup.py` (`PostToolUse`).

#### Tool Tier Hierarchy
*   **Exempt:** Always allowed, audited asynchronously (e.g., `Read`, `Glob`, `Grep`). Unknown tools are never exempt and default to elevated.
*   **Standard:** Subject to manifest permissions and tier matrix checks (e.g., `Edit`, `Write`, `Bash`, `Task`).
*   **Elevated:** Highest scrutiny (e.g., `mcp__claude-memory__memory_forget` or `mcp__bulletproof-memory__memory_forget`, `NotebookEdit`). Under a `MAJOR` conductor tier, elevated tools automatically trigger a human gate.

#### Memory-Write Pipeline
When an agent calls `memory_store` (registered as `claude-memory` or `bulletproof-memory`), content is evaluated against regex classification patterns:
*   **Public / Internal:** Allowed immediately and tagged with provenance metadata.
*   **Confidential:** Marked `pending_review` and queued for manual inspection via `/governance-review`.
*   **Restricted:** Blocked from persistence until explicit out-of-session approval.
*   **Above Agent Ceiling:** Blocked if the content classification exceeds the calling agent's declared `data_classification`.

#### Data Directory Layout
State lives outside the plugin code directory to ensure survival across updates. Resolved via `GOVERNANCE_DATA_DIR`, `CLAUDE_PLUGIN_DATA` (`~/.claude/plugins/data/governance-bulletproof/`), or `${CLAUDE_CONFIG_DIR}/governance`.

| Data Directory Path | Function |
| :--- | :--- |
| `audit.db` | SQLite append-only audit event store (`0600` permissions, WAL mode). |
| `audit-buffer.json` | Fallback JSON storage when the database is temporarily locked or unavailable. |
| `active-manifests.json` | Session-scoped active manifest registry (3600-second TTL, file-locked). |
| `session-state.json` | Current session ID, conductor manifest hash, and pending human gate state. |
| `manifests/` | Per-agent static YAML manifests (seeded with `unknown.yaml`). |
| `audit.token` | 64-character hex key of the audit write gate, created by `governance-audit init-token`. |
| `logs/` | Hook logs (`hook-wrapper.log`, `policy-errors.log`, `security-errors.log`). |

---

### 3. Design and Safety Properties

#### Fail-Safe Behaviors

| Module | Failure Mode | Behavior on Exception or Error |
| :--- | :--- | :--- |
| `approval_gate_hook.py` | **Fail Closed** | Denies outbound tools (`PUBLISH`, `MAIL`) if gate cannot execute or approver is unconfigured. |
| `pre_tool_check.py` | **Fail Open** | Logs exception and allows tool call so bugs do not block session execution. Policy verdicts (deny/human_gate) are strictly enforced. |
| `pre_tool_security.py` | **Fail Closed / Open** | Fails closed on policy parsing errors; fails open on missing dependencies or infrastructure (Qdrant/DB) outages. |
| `memory_integrity_hook.py` | **Fail Open** | Logs error to `memory-integrity-errors.log` and allows write unless blocked by explicit pipeline verdict. |
| `redact-secrets.py` | **Fail Closed** | Denies execution and withholds output if redactor script is missing or Python path is non-absolute. |

#### Dual Approver Architecture
Outbound communications in the enforced tier require external approval of the canonical SHA-256 digest of the tool input and referenced files:
*   **Telegram Backend (`guards/telegram_approval.py`):** Polling-based approver checking bot interactive responses.
*   **Web Backend (`guards/web_approval.py`):** Added in 0.3.7. Interacts with a local web interface run by a separate user account. Requests write to `approvals/requests/<id>.json` and poll `approvals/decisions/<id>.json`. The decision file is valid only if written by another user ID (`GOVERNANCE_WEB_APPROVER_UIDS`) with `0640` mode and matching SHA-256 request signatures.

When both approvers are configured, both are polled simultaneously and the first valid decision wins.

#### Root-Owned Policy Mode (Since 0.3.13)
When `GOVERNANCE_POLICY_DIR` is set via root-managed settings:
*   Policy YAMLs (`tool-tiers.yaml`, `host-allowlist.yaml`, `classification-patterns.yaml`, `security-config.yaml`) and agent manifests are loaded exclusively from the configured root directory.
*   The directory, every parent directory, and all files must be owned by `root` with no group or world write bits. Symlinks are checked with `O_NOFOLLOW` and `fstat`. Any permission defect triggers fallback to strict built-in security defaults.
*   Environment variable overrides (`SECURITY_CONFIG_PATH`, `GUARDIAN_AUTONOMY_LEVEL`, `MEMORY_ANOMALY_THRESHOLD`, `INJECTION_SIMILARITY_THRESHOLD`, `FORENSIC_RETENTION_DAYS`, `GOVERNANCE_MANIFESTS_DIR`) are ignored.
*   Hook wrappers strip `PATH` down to `/usr/bin:/bin`, run Python with `-I` (isolated mode), and restrict interpreters to root-owned virtual environments (`/usr/local/governance-venv/bin/python3`) or system Python (`/usr/bin/python3`).

---

### 4. Installation and Registration

Installation instructions follow the authoritative catalog release flow:

#### 1. Requirements
*   Python >= 3.11 with `pyyaml`.
*   Claude Code environment supporting plugin hooks.
*   Optional security dependencies: `httpx`, `numpy`, `qdrant-client`, `fastapi`, `PyJWT >= 2.14.0`.

#### 2. Plugin Registration via Catalog
To register and install the plugin from the Bulletproof marketplace catalog:

```bash
claude plugin marketplace add BulletproofSoftwareAI/bulletproof-marketplace
claude plugin install governance@bulletproof
```

To update an existing installation:
```bash
claude plugin update governance@bulletproof
```

#### 3. Core Package Installation (Development / Standalone)
If installing the Python package directly from a cloned repository:

```bash
pip install -e .
pip install -r requirements.txt
```

#### 4. Optional Security Qdrant Provisioning
To initialize the nine Qdrant vector collections used by runtime security modules:

```bash
python scripts/create_security_collections.py
```

This provisions `agent_behavioral_baselines`, `agent_identity_sessions`, `memory_quarantine`, `memory_rejected`, `knowledge_anchors`, `injection_signatures`, `coordination_scores`, `guardian_audit_log`, and `forensic_events` (768-dimension vectors, cosine distance) at `http://localhost:6333`.

---

### 5. Configuration, Administration, and Usage

#### Interactive Slash Commands
*   `/governance-status`: Displays audit DB event totals, pending review counts, recent policy denials, active manifests, and buffer backlog status.
*   `/governance-audit`: Performs queries against the audit trail. Supports filtering by agent, event type, or outcome, and includes JSONL export capabilities (`/governance-audit export`).
*   `/governance-review`: Interactive CLI utility to inspect confidential memory writes marked `pending_review`, allowing operators to approve, deny, or skip items.

#### HITL Observability API
Launched via `scripts/run-hitl-api.sh` (running `governance/lib/hitl_api.py`), this service exposes read-only endpoints on `127.0.0.1:8126` (requires `Authorization: Bearer $GOVERNANCE_HITL_TOKEN`):
*   `GET /hitl/health`: Returns database connectivity, gate counts, and pending gate totals.
*   `GET /hitl/gates`: Lists recent gate evaluations and latency metrics.
*   `GET /hitl/pending`: Lists unresolved human gates.

#### Audit Ingest Receiver
For containerized workloads, `governance/lib/audit_ingest_api.py` runs an HTTP receiver on `127.0.0.1:8127` managed by `scripts/run-audit-ingest.sh`. It accepts HMAC-SHA256 signed JSON batches (up to 200 events, maximum 512 KB) under strict namespace constraints:
*   `economics-api` key ID: Permits only `economics.*` event types.
*   `runtime-security` key ID: Permits only `security.*` event types.

---

### 6. What Is New in Version 0.3.14

Version 0.3.14 (released 2026-11-24 in suite v1.0.0) addresses evasion vulnerabilities in the destructive-action guard identified during testing.

#### Primary Fixes and Enhancements

1.  **Git Global Options Parsing:**
    *   Previously, git checks expected subcommands directly after the `git` binary, allowing commands like `git -C <dir> push --force origin HEAD:main` to bypass refusal rules.
    *   The guard now parses global options inserted between `git` and the subcommand, including `-C <path>`, `-c <k=v>`, `--git-dir`, `--work-tree`, `--namespace`, `--shallow-file`, `--no-pager`, and `--bare`.
    *   Handles quoted or escaped values, nested `$()`, `${}`, backticks, backslash-newlines, `$IFS`, and binary invocations like `/usr/bin/git`, `"git"`, or `\git`.
    *   Evaluates commands in linear time per segment, eliminating quadratic evaluation overhead present in earlier force-push checks.

2.  **Dynamic Command and Alias Resolution:**
    *   Evaluates `-c` inline aliases (e.g., `-c alias.x='push --force'`) and external `!cmd` aliases as their underlying commands.
    *   Inspects push refspecs (`+...`) and mirror settings.
    *   Refuses unreadable config sources, such as `--config-env` or `include.path` / `includeIf.*.path` directives.

3.  **Shell-Accurate Command Lexing:**
    *   Correctly parses single quotes (where only closing quotes terminate), double quotes (evaluating escapes, `${}`, `$()`, backticks), heredoc bodies, comments (`#`), and redirections (`2>&1`).
    *   Re-evaluates quoted strings containing `git` as standalone commands.
    *   Strips quotes and backslashes to evaluate hidden flags (e.g., `--for''ce`).

4.  **Read-Only Exemption Corrections:**
    *   Accurately isolates subcommands by skipping global options and their parameters (preventing `git -C status push --force` from being exempted as `status`).
    *   Disallows read-only exemptions if `-c`, `--config-env`, or `--exec-path` are set (except standard identity overrides like `-c user.name=` or `-c user.email=`).

5.  **Scratch Path Exemption Tightening:**
    *   Force-pushes are no longer exempted simply because the local working directory is in a temporary or scratch location (such as `/private/tmp/claude-*/clone`), because the remote target remains non-scratch.

6.  **Expanded Destructive Pattern Coverage:**
    *   Detects refspecs with leading plus signs (`+HEAD:main`), `--mirror` flags, and short option clusters (`-uf`).
    *   Supports arbitrary flag ordering for `git reset -q --hard`, `git branch -f -D`, `git clean -d -f`, and `git tag --delete`.
    *   Enforces case-sensitive matching for `git branch -D` to prevent safe branch deletions (`git branch -d`) from being incorrectly refused.

#### Known Limitations in Version 0.3.14
The text-based guard retains specific edge-case limitations that are mitigated by Claude Code's standard approval prompts and main rulesets:
*   Comments inside expansion strings (e.g., `${#x}`).
*   Escaped quotes within comment blocks or quoted heredoc delimiters.
*   Subcommand or binary variable expansions (e.g., `$NOPE push`, `${G:-git}`).
*   Nested git executions like `git submodule foreach git -C . push --force`.
*   Unrefused forms such as `git push --delete`, `git branch -M/-C`, or `.git/config` internal aliases.

---

## Important Quotes with Context

1.  **On Core Architectural Purpose:**
    > "bulletproof-governance-plugin adds a governance layer to Claude Code — agent identity manifests, a trust broker, an audit bus that only appends (by convention), a policy engine, and a memory governor that classifies and guards what gets written to memory."
    *   *Context:* Defines the essential control components integrated into the Claude Code environment.

2.  **On Audit Trail Persistence and Data Directory Protection:**
    > "claude plugin uninstall deletes the audit trail. Claude Code removes the plugin's data directory... when you uninstall from the last scope, and prints nothing about it. To keep it, uninstall with claude plugin uninstall --keep-data..."
    *   *Context:* Warns operators about default uninstall behavior in Claude Code, emphasizing the need to set `GOVERNANCE_DATA_DIR` outside the default cache directory.

3.  **On Conservative Hook Arming:**
    > "By default only two PreToolUse hooks are armed — the external-communication / data-classification approval gate (approval_gate_hook.py) and the trust-broker pre-tool check (pre_tool_check_wrapper.sh). The other hooks ship on disk but are deliberately not registered: arming them all at once once blocked every tool call."
    *   *Context:* Highlights the operational rationale behind registering a minimal default hook set to ensure stability upon initial deployment.

4.  **On Read-Only HITL API Design:**
    > "No external approval control point. The HITL API (governance/lib/hitl_api.py) is deliberately read-only — it exposes gate observability, not an approve/deny endpoint. A policy-engine human_gate blocks the call and is recorded; the operator resolves it outside the session..."
    *   *Context:* Explains the deliberate architectural decision to omit remote write endpoints in order to eliminate remote approval injection risks.

5.  **On Root-Owned Policy Hardening (0.3.13):**
    > "With GOVERNANCE_POLICY_DIR set... the four policy YAMLs and the agent manifests are read from that directory, not the data directory, and only when it, every parent and the file are root-owned with no group or other write. Anything else is refused and the guard uses its strict default."
    *   *Context:* Outlines the enterprise security mode introduced in version 0.3.13 to prevent agent sessions from altering governance rules.

6.  **On Destructive Guard Flag Interception (0.3.14):**
    > "Every git check needed the subcommand straight after git, so git -C <dir> push --force origin HEAD:main was not refused... The force-push, reset --hard, clean, branch -D, tag -d, filter-branch/ filter-repo and wildcard-staging checks now also match with -C <path>, -c <k=v>, --git-dir, --work-tree, --namespace, --shallow-file... and other global options in between."
    *   *Context:* Details the primary security fix in version 0.3.14, resolving global option parsing bypasses in git tool evaluations.

---

## Actionable Insights

1.  **Catalog Installation:**
    *   Deploy the plugin using the official marketplace catalog via `claude plugin marketplace add BulletproofSoftwareAI/bulletproof-marketplace` followed by `claude plugin install governance@bulletproof`.
    *   Set `GOVERNANCE_DATA_DIR` to an external directory before launching sessions to ensure audit logs survive plugin uninstalls or cache purges.

2.  **Policy Customization and Hardening:**
    *   On first run, copy templates from `state/` into the data directory. Replace placeholder entries in `host-allowlist.yaml` with authorized corporate domains and registries.
    *   In production deployments, enable Root-Owned Policy Mode by pointing `GOVERNANCE_POLICY_DIR` to a root-owned directory structure (`0755` directories, `0644` files) via system-level managed settings.

3.  **Out-of-Band Approval Setup:**
    *   Configure approver credentials using dedicated configuration files (`/usr/local/governance-lib/governance-approval-bot.env` or `/usr/local/governance-lib/governance-approver.env`) rather than environment variables, ensuring files are mode `0600` and root-owned.
    *   Ensure operators understand that unconfigured approval gates fail closed for all outbound tools in the enforced tier (`PUBLISH`, `MAIL`).

4.  **Controlled Hook Expansion:**
    *   Arm additional hooks (such as `pre_tool_security_wrapper.sh` or `memory_integrity_hook.py`) incrementally by editing `hooks/hooks.json`.
    *   Always bump the version string in `.claude-plugin/plugin.json` when modifying hooks to force Claude Code to reload the updated hook configuration.

5.  **Git Command Monitoring (0.3.14):**
    *   Verify that custom continuous integration scripts do not rely on `--config-env` or external `include.path` git directives, as version 0.3.14 explicitly refuses these forms to prevent alias obfuscation.