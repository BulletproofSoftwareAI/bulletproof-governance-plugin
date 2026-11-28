# Briefing Document: bulletproof-governance-plugin 0.3.14

*This document describes bulletproof-governance-plugin 0.3.14 in Bulletproof suite v1.0.0, released 2026-11-28, public at github.com/BulletproofSoftwareAI/bulletproof-governance-plugin, open for anyone to install.*

---

## Executive Summary

**bulletproof-governance-plugin** provides an agent-governance framework for Claude Code, inserting an identity, trust, audit, policy, and memory governance layer between non-human AI agents and host operating system tools. Shipped as a Claude Code plugin with pre- and post-tool execution hooks, it enforces operational boundaries without requiring changes to underlying agent prompt logic.

In Bulletproof suite release v1.0.0, the governance plugin is included at version **0.3.14** (tagged 2026-11-24, source commit `4b54cf8`). The product is published by Bulletproof Software (`bulletproofsoftware.ai`) under the Apache-2.0 license and is publicly available for installation.

The framework operates under a two-tier architecture:
1. **Plugin Tier (Default):** Runs within user space without root permissions. It handles tool governance, approval routing, and audit logging via hooks self-registered in `hooks/hooks.json`.
2. **Hardened Mode Tier (Optional/Proposed):** Utilizes root-owned code, macOS managed settings, and a launcher (`verified_run.py`) to prevent a session from altering or disabling its governing policies.

By default, the plugin executes a conservative safety model where only two pre-tool hooks are armed: the external-communication approval gate (`approval_gate_hook.py`) and the trust-broker pre-tool check (`pre_tool_check_wrapper.sh`). Version 0.3.14 significantly strengthens the opt-in destructive-action guard by implementing global option parsing and shell-accurate tokenization for `git` execution trees, eliminating previous guard bypass vectors.

---

## Detailed Analysis of Key Themes

### 1. What It Is & Core Capabilities

The governance layer provides comprehensive security controls across several core functional domains:

* **Identity Manifests (`governance/lib/manifest.py`):** Establishes static YAML manifests for every agent (stored in the data directory's `manifests/` folder), defining allowed tools (`permitted_tools`), data classification ceilings, and capability boundaries. It resolves inheritance chains and computes SHA-256 hashes for tamper evidence.
* **Trust Broker (`governance/lib/trust_broker.py`):** Mediates cross-agent delegation (via `Task` calls). It enforces session breadth limits, autonomy-depth budgets (`max_autonomy_depth`), classification boundaries, and trust-level ceilings before issuing ephemeral delegation tokens.
* **Audit Bus (`governance/lib/audit_bus.py`):** A single-writer SQLite event log operating in WAL mode. It enforces append-only semantics using `INSERT OR IGNORE` queries and strict `0600` file permissions. An optional service-token write gate (`GOVERNANCE_AUDIT_REQUIRE_TOKEN=1`) ensures only authorized callers write to `audit.db`.
* **Policy Engine (`governance/lib/policy_engine.py`):** Categorizes tools into `exempt`, `standard`, and `elevated` tiers. It cross-references tool calls against host allowlists, manifest permissions, and conductor tier matrices to issue `allow`, `deny`, or `human_gate` verdicts.
* **Memory Governor (`governance/lib/memory_governor.py`):** Classifies memory-write content into `public`, `internal`, `confidential`, or `restricted` tiers. Writes exceeding an agent's classification ceiling or marked `restricted` are blocked, while `confidential` writes are queued for human review.
* **External-Communication Approval Gate (`governance/lib/approval_gates.py`):** Implements a fail-closed check on high-risk outbound actions (such as publishing artifacts or drafting emails). Actions require an out-of-band SHA-256 approval of the exact tool input and payload files. Supported approver backends include Telegram (`guards/telegram_approval.py`) and a local web app IPC backend (`guards/web_approval.py`).
* **Change-Impact Gate (`change_impact/`):** Denies high-risk environment modifications (such as modifications to SSH keys, hooks, systemd/launchd, cron, or firewalls) unless supported by an explicit ledger entry detailing dependent services.
* **Opt-in Guards (`guards/`):** Specialized security modules including destructive-action protection, credential-write prevention, secret-output redaction, self-kill protection, estate-constraint validation, interactive stop gates, and an install-gate guard.

### 2. Architecture & How It Works

The plugin interfaces directly with Claude Code's lifecycle via lifecycle hook definitions:

```
[Agent Tool Call] 
       │
       ▼
[PreToolUse Hooks]
  ├── approval_gate_hook.py (Outbound external send check -> Fail-Closed)
  └── pre_tool_check_wrapper.sh -> pre_tool_check.py (Trust Broker & Policy Engine -> Fail-Open)
       │
       ▼
[Tool Execution]
       │
       ▼
[PostToolUse Hooks (Opt-in)]
  ├── post_tool_metrics.py (Updates baselines)
  ├── post_tool_security.py (Scans response for injection/leakage)
  └── post_task_cleanup.py (Deregisters agent on Task completion)
```

Data flows into a centralized audit pipeline managed by singletons (`governance/lib/singletons.py`). External systems (such as Docker containers running security microservices) transmit HMAC-signed audit batches to a host-side HTTP receiver (`governance/lib/audit_ingest_api.py`) listening strictly on `127.0.0.1:8127`. This design preserves the single-writer invariant for `audit.db`.

Vector operations and threat detection rely on optional Qdrant collections (using 768-dimensional vectors with cosine distance) and local Ollama instances (`nomic-embed-text`).

### 3. Design and Safety Properties

The system is architected around strict safety invariants and operational fallbacks:

| Component | Default Error Strategy | Operational Rationale |
| :--- | :--- | :--- |
| **`approval_gate_hook.py`** | Fail-Closed | Prevents unauthorized external data exfiltration or unreviewed outbound actions during failure modes. |
| **`pre_tool_check.py`** | Fail-Open | Logs errors to `pre-tool-check-failopen.log` while allowing execution so runtime code errors do not brick internal tool workflow. |
| **`pre_tool_security.py`** | Fail-Closed on policy errors; Fail-Open on infra outages | Blocks explicit threat matches but avoids systemic failure if local Qdrant or Ollama services are down. |
| **`memory_integrity_hook.py`** | Fail-Open on internal exception | Logs exceptions to `memory-integrity-errors.log` and allows write, but enforces pipeline block/quarantine verdicts. |
| **Secret Redactor (`redact-secrets.py`)** | Fail-Closed | Withholds output entirely if redactor processing fails or interpreter paths are missing/non-absolute. |

#### Storage & Root Governance
* **Persistent Data Directory:** Since version 0.3.0, runtime data (`audit.db`, logs, manifests, session state, and editable policy copies) is stored outside the plugin installation directory in `CLAUDE_PLUGIN_DATA` (`~/.claude/plugins/data/governance-<marketplace>/`) or `GOVERNANCE_DATA_DIR`. This ensures plugin upgrades do not purge historical audit records or local configuration edits.
* **Root-Owned Policy Directory Mode (`GOVERNANCE_POLICY_DIR`):** Introduced in 0.3.13, when `GOVERNANCE_POLICY_DIR` is configured via a root-owned source (such as `/etc/claude-code/managed-settings.json`), policy YAML files and manifests are loaded exclusively from that location. The loader requires root ownership and `0700`/`0600` permissions across the entire directory path. In this mode, environment variable overrides (e.g., `SECURITY_CONFIG_PATH`, `GUARDIAN_AUTONOMY_LEVEL`, `CLAUDE_AGENT_ID`) are explicitly ignored to prevent non-root user sessions from altering governance rules.

### 4. Installation & Setup

#### Prerequisites
* **Python:** Version >= 3.11 with `pyyaml` (core). Optional security modules require `httpx`, `numpy`, `qdrant-client`, `fastapi`, and `PyJWT` (>= 2.14.0).
* **Claude Code:** Installed with plugin support.

#### Standard Plugin Installation
```bash
# Register repository as a marketplace
claude plugin marketplace add /path/to/bulletproof-governance-plugin
claude plugin install governance@governance
```

#### Data Directory Resolution Order
1. `GOVERNANCE_DATA_DIR` (if explicitly set).
2. `CLAUDE_PLUGIN_DATA` (`~/.claude/plugins/data/governance-<marketplace>/`).
3. Worked-out cache path relative to executable scripts.
4. `${CLAUDE_CONFIG_DIR:-~/.claude}/governance/`.

On first initialization, default policy templates (`tool-tiers.yaml`, `host-allowlist.yaml`, `classification-patterns.yaml`, `security-config.yaml`, and `manifests/unknown.yaml`) are automatically copied from `state/` into the active data directory.

#### Provisioning Security Collections
To initialize the nine Qdrant collections (`agent_behavioral_baselines`, `agent_identity_sessions`, `memory_quarantine`, `memory_rejected`, `knowledge_anchors`, `injection_signatures`, `coordination_scores`, `guardian_audit_log`, `forensic_events`), run:
```bash
python scripts/create_security_collections.py
```
This script reads credentials from `QDRANT_API_KEY` or `BPM_ENV_FILE` (default `~/.bulletproof-memory/.env`) and connects to `QDRANT_URL` (default `http://localhost:6333`).

### 5. Usage & Administration

#### Core Slash Commands
* **/governance-status:** Provides a read-only health summary detailing event counts in `audit.db`, active buffer backlogs, pending memory reviews, and recent policy denials.
* **/governance-audit:** Queries the audit store. Supports filtering parameters such as `agent=<id>`, `type=<event_type>`, `outcome=<outcome>`, or exporting logs via `/governance-audit export` (outputs JSONL).
* **/governance-review:** Interactive interface to inspect confidential memory writes marked `pending_review`, allowing operators to approve, deny, or skip items.

#### HITL Observability API
Running `scripts/run-hitl-api.sh` launches a read-only HTTP server (`governance/lib/hitl_api.py`) on port `8126`. It exposes endpoints (`/hitl/health`, `/hitl/gates`, `/hitl/pending`) to inspect gate states. It intentionally contains **no approve/deny write endpoint**, enforcing out-of-band resolution. Authenticated via `GOVERNANCE_HITL_TOKEN` in the `Authorization: Bearer` header.

#### Arming Additional Hooks
To register hooks shipped on disk but unarmed by default (e.g., `pre_tool_security_wrapper.sh`, `memory_integrity_hook.py`), modify `hooks/hooks.json` and bump the plugin version in `.claude-plugin/plugin.json` (verified via `tests/test_version_sync.py`).

### 6. Configuration & Policy Management

Policy files located in the data directory control runtime behavior:

* **`tool-tiers.yaml`:** Categorizes tools. Exempt tools (e.g., `Read`, `Glob`, `Grep`) pass without scrutiny. Elevated tools (e.g., `NotebookEdit`, `mcp__claude-memory__memory_forget`) require explicit authorization. Unknown tools default to `elevated`.
* **`host-allowlist.yaml`:** Lists permitted outbound domain names and IP ranges. Shipped with initial sample values (`example.com`, `bulletproofsoftware.ai`) that must be customized.
* **`classification-patterns.yaml`:** Defines regular expressions for data matching (API keys, JWT tokens, PII, internal IP structures) to assign classification tiers.
* **`security-config.yaml`:** Configures threshold parameters for behavioral monitors, injection similarity scores (`0.85`), anomaly detection (`4.5`), and Guardian autonomy levels (`SEMI_AUTONOMOUS`).

#### Approval Gate Backends
1. **Telegram Approver (`guards/telegram_approval.py`):** Configured via `GOVERNANCE_APPROVAL_BOT_ENV` (default `~/.claude/state/governance-approval-bot.env`). Requires `GOVERNANCE_BOT_TOKEN` and `GOVERNANCE_APPROVER_ID`.
2. **Web Approver (`guards/web_approval.py`):** Configured via `GOVERNANCE_APPROVER_ENV` (default `~/.claude/state/governance-approver.env`). Uses file-system IPC within a specified `GOVERNANCE_WEB_APPROVAL_DIR` (e.g., `/data/approvals`). Polls `<approvals>/decisions/<id>.json` for up to 480 seconds, strictly requiring decision files to be owned by authorized non-requester account UIDs (`GOVERNANCE_WEB_APPROVER_UIDS`).

### 7. What Is New in Version 0.3.14

Version 0.3.14 (released 2026-11-24) introduces structural updates to the destructive-action guard (`guards/destructive_action_guard.py`) to prevent shell evasion tricks while optimizing performance:

* **Git Global Options Parsing:** The guard tokenizes `git` commands and strips global options before evaluation. Commands containing flags like `-C <path>`, `-c <k=v>`, `--git-dir`, `--work-tree`, `--namespace`, `--shallow-file`, `--no-pager`, and `--bare` (including quoted, backslash-escaped, or shell-expanded forms) are evaluated accurately.
* **Alias & Config-Value Resolution:** The guard parses `-c` flag command aliases (e.g., `-c alias.x='push --force'`). It resolves aliases in bounded loops, interprets `!cmd` aliases as standalone commands, and rejects unreadable aliases supplied via `--config-env` or `include.path`.
* **Shell-Faithful Parsing:** Emulates shell parsing rules (handling single/double quotes, heredocs, `#` comments, `2>&1` redirections, and quoted flags like `--for''ce`). Nested `git` executions inside quotes or heredocs (e.g., `ssh host 'git -C ...'`) are unnested and evaluated independently.
* **Refined Subcommand Inspection:** Global options are skipped along with their argument values when determining subcommands for the read-only exemption. Commands utilizing `-c`, `--config-env`, or `--exec-path` lose read-only exemptions (with an exception for basic `user.name` and `user.email` commits).
* **Remote Scratch-Path Rules:** A force-push command specifying a scratch path (`git -C /private/tmp/scratch push --force`) is no longer permitted under the scratch-path exemption, as the remote repository state is not scratch.
* **Expanded Force-Push & Branch Matchers:** Explicitly detects refspecs with leading `+` (e.g., `+HEAD:main`), `--mirror`, and short-flag clusters like `-uf`. Distinguishes case-sensitively between `git branch -D` (refused) and `git branch -d` (allowed for merged branches).
* **Performance Optimization:** Each `git` rule is evaluated once per command segment after global option removal, achieving linear processing time $O(n)$ compared to the quadratic complexity $O(n^2)$ of prior versions.

#### Known Limitations in 0.3.14
The text-based guard retains known edge-case limitations documented in `SECURITY.md`:
* Comments containing `#` inside `${ }` expansions (e.g., `${#x}`) can confuse line-end comment parsing.
* Quoted heredoc delimiters containing spaces or backslash-newlines inside words may trigger misinterpretations.
* Commands containing subcommands expanded via variables (e.g., `$NOPE push`) or commands nested past 6 quoting layers are not parsed by the text guard.
*(Note: Claude Code's native permission prompts and primary rulesets remain active behind the guard; full argv-wrapper extraction is planned for release two).*

---

## Important Quotes with Context

### 1. On Data Retention and Plugin Uninstallation
> *"claude plugin uninstall deletes the audit trail. Claude Code removes the plugin's data directory (~/.claude/plugins/data/governance-<marketplace>/, which holds audit.db, the logs and your edited policy files) when you uninstall from the last scope, and prints nothing about it."*
> — **Excerpts from `bulletproof-governance-plugin__README.md`**

**Context:** This highlights a critical operational behavior of Claude Code's native plugin manager. Because default plugin storage resides within `CLAUDE_PLUGIN_DATA`, uninstalling the plugin silently purges security audit logs and customized policy configurations. Administrators are advised to specify `GOVERNANCE_DATA_DIR` pointing to an external path or execute `claude plugin uninstall --keep-data`.

### 2. On Threat-Model Limits of the Plugin Tier
> *"A Claude Code plugin is installed into a directory the session's own user owns. Any gate that lives there can, in principle, be edited, renamed or disabled by the same session it governs... The plugin tier is therefore advisory against a determined agent: it stops accidents and casual drift, not deliberate tampering."*
> — **Excerpts from `bulletproof-governance-plugin__docs_HARDENED-MODE.md`**

**Context:** This quote establishes the core security boundary of the architecture. It explains why the optional Hardened Mode exists: standard plugin-level hooks run in user space and cannot guarantee security enforcement if an AI agent gains arbitrary file-write privileges over its own execution tree.

### 3. On Out-of-Band Human Approval Design
> *"The HITL API is a read-only HTTP surface over the approval-gate audit trail. It has no approve/deny endpoint by design — the gate has no external control point, so a write-back endpoint would be a fake control."*
> — **Excerpts from `bulletproof-governance-plugin__docs_ADMINISTRATOR.md`**

**Context:** Explains the design philosophy behind `hitl_api.py`. The framework deliberately avoids offering an HTTP API endpoint to toggle gate approvals within an active session, as an API endpoint exposed to the host could be targeted by an agent. Approvals must occur out-of-band via independent channels (Telegram or secure local file-based IPC).

### 4. On Root-Owned Policy Mode Integrity
> *"With GOVERNANCE_POLICY_DIR set... policy files come only from that directory... The directory, every directory and symlink on the way to it, and each file must be owned by root with no group or other write... In that mode the environment overrides that could loosen the guard are ignored."*
> — **Excerpts from `bulletproof-governance-plugin__CHANGELOG.md` (0.3.13)**

**Context:** Details the security hardening introduced in version 0.3.13. When operating under enterprise-managed settings, environment variables that could otherwise be modified by an agent (such as `SECURITY_CONFIG_PATH` or `GUARDIAN_AUTONOMY_LEVEL`) are neutralized unless backed by root-owned filesystem permissions.

### 5. On Evasion Protection in Version 0.3.14
> *"The destructive-action guard reads git's global options. Every git check needed the subcommand straight after git, so git -C <dir> push --force origin HEAD:main was not refused... The guard reads the command once, layer by layer, without recursion, and matches each git call with its global options removed as well as the original text."*
> — **Excerpts from `bulletproof-governance-plugin__CHANGELOG.md` (0.3.14)**

**Context:** Explains the primary vulnerability resolved in version 0.3.14. Previously, inserting global flags like `-C` between the binary name `git` and destructive subcommands like `push --force` allowed commands to bypass the guard's regex matching. The updated engine strips global arguments prior to rule matching.

---

## Actionable Insights & Operational Recommendations

### For Security Administrators & System Operators

1. **Deploy Outside the Plugin Cache Directory:**
   Set `GOVERNANCE_DATA_DIR=/var/log/governance` (or another dedicated persistent directory outside `~/.claude/`) in the environment where Claude Code starts to ensure `audit.db` and log files survive plugin uninstalls and updates.

2. **Customize Default Network and Host Allowlists:**
   Immediately replace the default template entries in `<data_dir>/host-allowlist.yaml` (`example.com`, `bulletproofsoftware.ai`) with your organization's specific endpoints, registries, and internal proxy addresses.

3. **Enforce Root-Owned Policy Directory Mode in Production:**
   In managed desktop or server environments, deploy policy configuration YAML files to a root-owned directory (e.g., `/opt/bp/etc/governance/policy`) and specify `GOVERNANCE_POLICY_DIR` inside `/etc/claude-code/managed-settings.json`. Ensure directories are locked to `chmod 700` and files to `chmod 600` under `root:root`.

4. **Arm Opt-in Guards Incrementally:**
   Do not arm all shipping hooks at once. Register optional hooks (such as `pre_tool_security_wrapper.sh` or `guards/install_gate_guard.py`) individually in `hooks/hooks.json` or managed settings. Validate operational latency and functionality in a test session after each addition.

5. **Configure Fail-Closed Out-of-Band Approvals:**
   Set up Telegram or Web approver backends for the approval gate. Ensure the approval configuration file (e.g., `/usr/local/governance-lib/governance-approval-bot.env`) is root-owned so agent sessions cannot point the approver bot to an arbitrary account.

6. **Validate Upgrade Paths to 0.3.14:**
   When upgrading to 0.3.14, audit all custom automated scripts using `git` commands. Ensure standard administrative branch deletions use lowercase `-d` (`git branch -d`) rather than forced deletion `-D` (`git branch -D`), as version 0.3.14 enforces strict case sensitivity on destructive flag patterns.

---

## Comparative Reference Summary

| Feature / Component | Version 0.3.13 | Version 0.3.14 |
| :--- | :--- | :--- |
| **Git Global Option Parsing (`-C`, `-c`, `--git-dir`)** | Bypassed if global flags inserted before subcommand | Fully parsed, stripped, and evaluated |
| **Git Alias & Refspec Inspection** | Limited evaluation of alias chains | Resolves `-c alias.x`, `!cmd`, and `+refspec` forms |
| **Force Push Scratch-Path Exemption** | Allowed `git -C /tmp/... push --force` | Explicitly refused (remote is not scratch) |
| **`git branch -d` Handling** | Case-insensitively matched `-D` rule (refused) | Case-sensitive matching (allows merged branch deletion) |
| **Guard Match Processing Time** | Quadratic $O(n^2)$ time on complex commands | Linear $O(n)$ evaluation time |
| **Audit Log Storage** | Persistent per-user Data Directory | Persistent per-user Data Directory |
| **Root-Owned Policy Support (`GOVERNANCE_POLICY_DIR`)** | Enabled (ignores hostile env variables) | Retained & enforced |