---
name: governance-audit
description: Forensic query, verification and export of governance audit events
user_invocable: true
---

# /governance-audit — Forensic Event Query, Verify and Export

Search, verify and export the governance audit trail. Every row is hash-chained
(bp-chain v1, `governance/lib/audit_chain.py`): it stores the previous row's hash, its own
hash covers every column, and checkpoints commit to RFC 6962 Merkle roots. The steps of a
session are recorded as `decision`, `refusal` and `gate_verdict` rows by the governance
hooks, and as `prompt`, `tool_call`, `tool_result` and `stop` rows by
`hooks/audit_step_run.sh` where it is registered, each with the session id, the build id, the tool-use id
(tool steps) and a timestamp. Free text (the prompt, tool input and output) is redacted,
clipped and kept outside the chain in `audit_payloads`; the row carries its SHA-256.

The command line tool needs only Python 3.9+ (no PyYAML):

```bash
GOVERNANCE_DATA_DIR="${CLAUDE_PLUGIN_DATA}" python3 "${CLAUDE_PLUGIN_ROOT}/scripts/governance-audit" <command>
```

(Outside Claude Code, `GOVERNANCE_DATA_DIR` or `GOVERNANCE_AUDIT_DB` picks the database; or
pass `--db PATH`.)

## Usage

`/governance-audit [filters | verify | export [format] | checkpoint]`

- `/governance-audit` — show the last 20 events of the current session
- `/governance-audit agent=conductor-builder` / `type=refusal` / `outcome=deny` /
  `session=<id>` / `tool_use=<id>` — filter
- `/governance-audit verify` — check the whole chain; names the first broken link
- `/governance-audit export` — export the current session as JSONL (bp-chain v1)
- `/governance-audit export md` — the same session as a Markdown report
- `/governance-audit checkpoint` — checkpoint the chain now

## Steps

1. **Resolve the session id.** Claude Code passes it to hooks, not to commands: use the
   `session=` filter when given, else the `audit_session_id` in
   `${CLAUDE_PLUGIN_DATA}/session-state.json`, else ask the user which session.

2. **verify:** run `governance-audit verify` and show its output. Exit 0 means the chain
   is intact; exit 1 prints `FIRST BROKEN LINK: seq=… id=… event_id=…` and the reason
   (an edited, deleted or inserted row, a rewritten history caught by a checkpoint).
   Warnings list rows not yet covered by a checkpoint and rows that predate the chain.
   To check against a checkpoint kept outside the database, add `--checkpoint FILE`.

3. **export:** run
   `governance-audit export --session <id> --format jsonl --out governance-audit-<id8>.jsonl`
   (or `--format md --out governance-audit-<id8>.md`, or `--build <id>` for a whole build).
   The JSONL holds every chain row in order, with other sessions' rows elided to
   `{seq, prev_hash, hash, elided}`, then the checkpoints, so it verifies on its own:
   `governance-audit verify --export FILE`. `--payloads FILE` also writes the matching rows'
   stored content. Report the path and the row count the tool prints. Exit 1 means the
   chain is broken: the file is still written; say so plainly.

4. **checkpoint:** run `governance-audit checkpoint --out <file outside the data dir>` and
   tell the user to keep that file where the agent cannot write it: it is what detects a
   later rewrite of the whole database.

5. **Query (filters):**
   ```python
   import os, sys
   sys.path.insert(0, os.environ.get("GOVERNANCE_PLUGIN_ROOT") or "${CLAUDE_PLUGIN_ROOT}")
   if not "${CLAUDE_PLUGIN_DATA}".startswith("$"):
       os.environ.setdefault("GOVERNANCE_DATA_DIR", "${CLAUDE_PLUGIN_DATA}")
   from governance.lib.singletons import get_audit_bus, load_session_state
   bus = get_audit_bus()
   filters = parsed_filters or {"audit_session_id": load_session_state().get("audit_session_id")}
   events = bus.query(filters, limit=20)
   ```
   Filter keys: `agent=` → `agent_id`, `type=` → `event_type`, `outcome=` → `outcome`,
   `session=` → `audit_session_id`, `build=` → `build_id`, `tool_use=` → `tool_use_id`.

6. **Display results** in table format:
   ```
   Seq   Time                 Type          Tool   tool_use_id   Outcome
   ───── ──────────────────── ───────────── ────── ───────────── ────────
   41    2026-03-04T12:00:00  tool_call     Bash   toolu_01…     info
   42    2026-03-04T12:00:00  refusal       Bash   toolu_01…     deny
   ```

## Valid event_type values
Session steps: prompt, tool_call, tool_result, decision, refusal, gate_verdict, stop.
Governance: tool_invoked, delegation_event, context_pressure, memory_write, memory_read,
policy_check, policy_deny, human_gate, human_gate_response, agent_escalate,
manifest_loaded, manifest_derived, trust_check, trust_deny, circuit_break, buffer_replay,
and the `security.*` / `economics.*` events.

## Valid outcome values
allow, deny, info, warn, error, escalate
