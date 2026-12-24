# Overview — bulletproof-governance-plugin

`bulletproof-governance-plugin` is an **agent-governance framework for Claude Code**.
It installs as a Claude Code plugin and inserts a governance layer between the model
and its tools. In the default install two gates run before every tool call, the
approval gate for outbound sends and the trust and policy check, together with four
guards: destructive actions, secrets in command output, credentials written to files or
memory, and a session signalling itself (each with its own off switch). Identity, memory
integrity and threat-scanning hooks ship on disk but are not registered until you arm
them (HOW-TO-USE.md, "Arming more hooks"). Governance decisions are written to an audit
log that the audit bus only appends to: every row is hash-chained (bp-chain v1,
governance/lib/audit_chain.py), append-only triggers refuse edits, and
`governance-audit verify` reports the first broken link.

The framework is pure Python (>= 3.11; the hooks and the audit path also run on the
3.9 system Python), needs only the standard library at its core (`pyyaml` is used for
the policy files when installed, otherwise a built-in parser reads them)
(with `httpx`, `numpy`, and `qdrant-client` for the runtime-security modules),
and self-registers its hooks through `hooks/hooks.json`.

## The problem it addresses

Multi-agent Claude Code workflows delegate work to sub-agents, write to shared
memory, and call tools that can touch the filesystem, the network, and external
services. Without a governance layer there is no consistent record of *which*
agent did *what*, no enforced ceiling on what a delegated agent may do, and no
classification gate on what gets persisted to memory. This plugin adds those
controls as hooks so they apply uniformly, without changing agent code.

## Core components

All core objects share a single `AuditBus` instance and are lazily initialized
by `governance/lib/singletons.py`.

| Component | Module | Responsibility |
|-----------|--------|----------------|
| **Identity manifests** | `governance/lib/manifest.py` | Load static YAML manifests, resolve inheritance chains, enforce the parent ceiling, derive restrictive child manifests, compute SHA-256 tamper-evidence hashes. Also anchors human attribution and MFA attestation onto a session. |
| **Trust broker** | `governance/lib/trust_broker.py` | Mediate inter-agent delegation: breadth limits, autonomy-depth budget, classification boundaries, trust-escalation checks, permitted targets. Issues delegation tokens. Includes a session-scoped, TTL-purged `ManifestRegistry`. |
| **Audit bus** | `governance/lib/audit_bus.py` | SQLite-backed, append-only (`INSERT OR IGNORE`) event store in WAL mode. Bounded async queue plus a JSON buffer fallback. File mode forced to `0600`; optional service-token write gate. |
| **Policy engine** | `governance/lib/policy_engine.py` | Classify tools into `exempt`/`standard`/`elevated` tiers, check the calling manifest's `permitted_tools`, and apply the conductor tier matrix to produce `allow` / `deny` / `human_gate` decisions. |
| **Memory governor** | `governance/lib/memory_governor.py` | Classify memory-write content (`public`/`internal`/`confidential`/`restricted`), enforce the agent's classification ceiling, tag provenance, block restricted writes, and queue confidential writes for review. |

## Runtime-security modules (`governance/lib/security/`)

An optional layer (requires `httpx`, `numpy`, `qdrant-client`) that adds
behavioral and threat monitoring. Each is lazily initialized via `singletons.py`
and degrades to fail-open if its dependencies or backends are unavailable.

| Module | Purpose |
|--------|---------|
| `behavioral_monitor.py` | 8-metric per-agent baselines (Welford's online algorithm) with z-score anomaly detection; minimum 10 sessions before activation. |
| `identity_lifecycle.py` | 6-state identity machine (PROVISION → AUTHENTICATE → AUTHORIZE → MONITOR → SUSPEND → REVOKE) with ephemeral per-session credentials and rotation. |
| `memory_integrity.py` | 4-stage pipeline (provenance → semantic consistency → fact verification → anomaly scoring) with a quarantine workflow; wraps the memory governor. |
| `threat_detection.py` | 5 sub-detectors: prompt injection, privilege escalation, data exfiltration, tool abuse, memory poisoning. Critical threats block execution. |
| `coordination_scorer.py` | Inter-agent Component Synergy Score (CSS) and Tool Utilization Efficacy (TUE) over rolling windows. |
| `guardian_agent.py` | 3 autonomy levels and a 5-tier decision matrix (LOG_ONLY → NOTIFY → THROTTLE → SUSPEND → TERMINATE); self-protection prevents self-termination. |
| `forensic_replay.py` | Session-timeline reconstruction from Qdrant `forensic_events` and SQLite `audit_events`. Events are stamped with a 90-day retention date; nothing purges them. |
| `compliance_reporter.py` | SOC 2 Type II control evidence packages and state DOI disclosure reports (JSON/PDF). |
| `dashboard_api.py` | Optional FastAPI monitoring API (requires `fastapi` + `PyJWT`, not in the core `requirements.txt`). |
| `qdrant_client.py` | Shared wrapper for the 9 security Qdrant collections. |
| `security_config.py` | Loads `state/security-config.yaml` (`forensic_retention_days` and `dashboard_port` are loaded and not used; see ADMINISTRATOR.md). |

## Hooks

Registered by `hooks/hooks.json` (`PreToolUse`; the audit-step hook also on seven other events):

- `approval_gate_hook.py` — the external-communication / data-classification approval
  gate (fail-closed).
- `pre_tool_check_wrapper.sh` → `pre_tool_check.py` — trust + policy evaluation
  (fail-open).
- `guard_run.sh` → four guards from `guards/`: `destructive_action_guard`,
  `secret_output_guard`, `self_kill_guard` and `credential_write_guard`
  ([guards/README.md](../guards/README.md)).
- `audit_step_run.sh` → `audit_step.py` — one hash-chained audit row per session step
  (observe-only, never blocks).

Shipped but not registered (arm them one at a time, HOW-TO-USE.md): `session_start.py`
(SessionStart), `pre_tool_security.py` and `memory_integrity_hook.py` (PreToolUse),
`post_tool_metrics.py`, `post_tool_security.py` and `post_task_cleanup.py` (PostToolUse).

## Commands

- `/governance-status` — read-only health and session status.
- `/governance-audit` — forensic query and JSONL export of audit events.
- `/governance-review` — review confidential memory writes awaiting approval.

## What is NOT included

- **No external approval control point.** The HITL API (`governance/lib/hitl_api.py`)
  is deliberately **read-only** — it exposes gate observability, not an
  approve/deny endpoint. A policy-engine `human_gate` blocks the call and is recorded;
  the operator resolves it outside the session (`GOVERNANCE_HUMAN_GATE_MODE=audit`
  records and allows instead). Governance requests no permission prompt.
- **No bundled Qdrant/Ollama.** The security modules connect to a Qdrant
  instance (`QDRANT_URL`, default `localhost:6333`) and, where used, Ollama
  (`localhost:11434`) that you run separately.
- **No per-agent manifests.** They are environment-specific: you add them to the
  data directory's `manifests/` (CONFIGURATION.md, "Where governance keeps its data").
  The repo tracks only the templates under `state/`: the four policy YAMLs and
  `state/manifests/unknown.yaml`, the manifest for the top-level session.

## See also

- [INSTALL.md](INSTALL.md) — installation and configuration
- [HOW-TO-USE.md](HOW-TO-USE.md) — day-to-day usage and commands
- [ADMINISTRATOR.md](ADMINISTRATOR.md) — operations, config, and the HITL API
- [SBOM.md](SBOM.md) — software bill of materials
- [scan/scan-report.md](scan/scan-report.md) — security scan results

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
