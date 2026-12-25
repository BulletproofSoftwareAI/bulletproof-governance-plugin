# How to Use — bulletproof-governance-plugin

Once installed (see [INSTALL.md](INSTALL.md)), the governance layer runs
automatically through Claude Code hooks. You interact with it mainly through
three slash commands and by editing the policy YAMLs. This guide covers the
day-to-day flow.

## What happens automatically

**Armed by default** (see `hooks/hooks.json`): seven `PreToolUse` hooks — the two
gates below, four guards and the observe-only audit-step hook, which also runs on seven
other events.

- `approval_gate_hook.py` — the external-communication / data-classification
  approval gate. Outbound sends in the enforced tier (`Artifact` publish, email
  send/draft, calendar invites) are denied until the operator approves that exact
  content hash out of band; other outbound categories are logged to
  `~/.claude/state/outbound-observed.log`. **Fails closed.**
- `pre_tool_check_wrapper.sh` → `pre_tool_check.py` — trust broker + policy engine
  (described in step 2 below). **Fails open, and logs that it did.**
- `guard_run.sh` → four guards from `guards/`: `destructive_action_guard` (every tool), `secret_output_guard` (`Bash` and `Monitor`), `self_kill_guard` (`Bash`), and `credential_write_guard` (`Write`, `Edit`, `MultiEdit`, `NotebookEdit` and the memory server's `memory_store`). A guard that blocks tells Claude why
  and how to proceed (for a destructive action: explain it to you, wait for your yes,
  then re-run with `CONFIRMED_DESTRUCTIVE=1`). Each has its own off switch in
  `~/.claude/governance/guards.json`
  ([CONFIGURATION.md](CONFIGURATION.md#guards-armed-on-install)).

Everything else below describes the hooks that ship on disk **but are not armed by
default**. See [Arming more hooks](#arming-more-hooks).

1. **Session start.** `session_start.py` initializes the audit bus, registers the
   `conductor` manifest for the session, validates all static manifests, and
   writes `<data dir>/session-state.json` (keyed on Claude Code's `session_id`, the
   same id the other hooks read from their input). Session start is never blocked.

2. **Before each tool call** (`PreToolUse`):
   - `pre_tool_security.py` runs threat detection (prompt injection, privilege
     escalation, exfiltration, tool abuse, memory poisoning). A blocking threat
     returns `{"decision": "block"}`. **Fails closed** on unknown errors,
     fail-open on missing deps / infra outages.
   - For `memory_store` calls, `memory_integrity_hook.py` runs the 4-stage
     integrity pipeline. A reject or quarantine verdict blocks the write. **Fails
     open** on an exception (logged to `memory-integrity-errors.log`).
   - `pre_tool_check.py` runs the trust broker (for `Task` delegations) and the
     policy engine (for all tools), producing `allow` / `deny` / `human_gate`.
     **Fails open.**

3. **After each tool call** (`PostToolUse`):
   - `post_tool_metrics.py` records behavioral metrics and updates baselines.
   - `post_tool_security.py` scans the tool's *response* for secondary prompt
     injection and credential/PII leakage, and injects a warning into the next
     turn if it finds any.
   - After a `Task` completes, `post_task_cleanup.py` deregisters that agent.

## Tool tiers and permissions

A tool call is allowed only if the calling agent's manifest lists it in
`permitted_tools` (fnmatch patterns supported), *and* it passes the tier rules
in `state/tool-tiers.yaml`:

- **exempt** — always allowed, audited asynchronously (e.g. `Read`, `Glob`,
  `Grep`). Unknown tools are **not** exempt; they default to `elevated`
  ("fail toward scrutiny").
- **standard** — subject to manifest permission + tier-matrix checks
  (e.g. `Edit`, `Write`, `Bash`, `Task`).
- **elevated** — highest scrutiny (e.g. `mcp__claude-memory__memory_forget` /
  `mcp__bulletproof-memory__memory_forget`,
  `NotebookEdit`, and anything matched by `elevated_patterns`). With a `MAJOR`
  conductor tier, an elevated tool always triggers a human gate.

## Delegation (Task) governance

When an agent uses `Task` to delegate, the trust broker evaluates the request in
order and can `allow`, `deny`, or `escalate`:

- **breadth** — the source may not exceed its `max_delegation_count` for the
  session. The session is Claude Code's own (`session_id` in the hook input), so each
  new session starts a new count; `<data dir>/session-state.json` is only the fallback
  for a hook input without one;
- **depth** — `max_autonomy_depth` must be > 0 (else escalate for human
  approval);
- **classification boundary** — the target may not exceed the source's data
  classification;
- **trust escalation** — the target's `trust_level` may not exceed the source's;
- **permitted targets** — the target must match a pattern in the source's
  `permitted_delegations`.

On allow, the broker issues a delegation token, registers the resolved target
manifest, and emits a `delegation_event`.

## Memory-write governance

The memory tools are listed and matched under both registration names of the memory
server: `claude-memory` and `bulletproof-memory` (the name the bulletproof-memory docs
use). Claude Code names an MCP tool after the registration, so
`mcp__claude-memory__memory_store` and `mcp__bulletproof-memory__memory_store` are the
same tool, and every guard, tier and exclusion below treats them alike.

When an agent calls `memory_store`, the memory governor
classifies the content and gates it:

| Classification | Action |
|----------------|--------|
| `public` / `internal` | **allow**, tagged with provenance metadata. |
| `confidential` | **queue-and-proceed** — persists with `gov_approval_status: pending_review` and opens a scheduled human gate. Review with `/governance-review`. |
| `restricted` | **block** — never persisted before human approval. |
| above the agent's ceiling | **block** — an agent cannot write content classified higher than its own `data_classification`. |

## Slash commands

### `/governance-status`
Read-only health and session status: audit-DB event count, buffer backlog, last
event timestamp, active manifest count, pending-review count, recent denials, and
session totals by event type.

### `/governance-audit`
Forensic query and export of audit events. Examples:

```
/governance-audit                              # last 20 events, current session
/governance-audit agent=conductor-builder      # filter by agent
/governance-audit type=policy_deny             # filter by event type
/governance-audit outcome=deny                 # filter by outcome
/governance-audit export                        # export session to JSONL
```

Valid event types include: `tool_invoked`, `delegation_event`, `memory_write`,
`policy_check`, `policy_deny`, `human_gate`, `manifest_loaded`, `trust_deny`,
`circuit_break`, `buffer_replay`. Valid outcomes: `allow`, `deny`, `escalate`,
`error`.

### `/governance-review`
Reviews memory writes classified `confidential` and tagged
`gov_approval_status: pending_review`. For each item you can **approve** (updates
the metadata to `approved`), **deny** (removes it from Qdrant), or **skip**.

## Arming more hooks

The default set is deliberately small. A release that armed all seven hooks at once
blocked every tool call.

**Armed by default** (`hooks/hooks.json`; all `PreToolUse` except the audit-step hook):

- `approval_gate_hook.py`: the external-communication / data-classification approval gate.
- `pre_tool_check_wrapper.sh`: the trust-broker pre-tool check. Its `human_gate`
  verdict blocks the call (the policy engine writes a `human_gate` event to audit.db).
  There is no approve/deny endpoint, so the way through is an operator change to the
  manifest or conductor tier; `GOVERNANCE_HUMAN_GATE_MODE=audit` makes a human gate an
  audited allow instead (ignored with a root-owned policy dir, `GOVERNANCE_POLICY_DIR`). To revert it, delete its one object from
  `hooks/hooks.json` and bump the plugin version.
- Four guards through `hooks/guard_run.sh`: `destructive_action_guard` (every tool), `secret_output_guard` (`Bash` and `Monitor`), `self_kill_guard` (`Bash`), and `credential_write_guard` (`Write`, `Edit`, `MultiEdit`, `NotebookEdit` and the memory server's `memory_store`). Switch one off with its key in
  `~/.claude/governance/guards.json`; no plugin edit needed
  ([CONFIGURATION.md](CONFIGURATION.md#guards-armed-on-install)).
  `tests/test_guards_armed_on_install.py` runs a set of more than 50 ordinary tool calls
  through every armed hook and requires that none is blocked.
- `audit_step_run.sh` on `UserPromptSubmit`, `PreToolUse`, `PostToolUse`,
  `PostToolUseFailure`, `PermissionDenied`, `Stop`, `SubagentStop` and `StopFailure`, every
  tool: one hash-chained audit row per step (prompt, tool call, tool result, refusal, stop).
  Observe-only: it always answers `{}` within about 6 s, so it never blocks or changes a
  call. Prompt, tool input and tool output text is redacted, clipped and stored beside the
  chain; `GOVERNANCE_AUDIT_CONTENT=hash` keeps only hashes and lengths. To stop it, delete
  its objects from `hooks/hooks.json` and bump the plugin version.

**Deliberately not registered.** Re-arm them one at a time, each with its own
fresh-session probe, never as a batch:

| Hook | Event and matcher | Notes |
|---|---|---|
| `pre_tool_security_wrapper.sh` | `PreToolUse`, `""` | Guardian threat detection. Needs `GOVERNANCE_PYTHON` pointing at an interpreter with `qdrant_client`, and `QDRANT_API_KEY` (or `GOVERNANCE_SECRETS_HELPER`). Fails CLOSED on policy errors; measure its latency before arming. |
| `memory_integrity_hook.py` | `PreToolUse`, your memory-store MCP tool (`mcp__bulletproof-memory__memory_store` or `mcp__claude-memory__memory_store`, as registered; the matcher `mcp__.*memory_store` covers both) | Takes the session from the hook input's `session_id` (Claude Code always sends it), so it no longer needs `session_start.py` for provenance; a hook input without one falls back to the id `session_start.py` records, and with neither every memory write is blocked ("Missing provenance fields"). |
| `post_tool_metrics.py`, `post_tool_security.py`, `post_task_cleanup.py` | `PostToolUse` | Harmless in principle but unmeasured, so they stay out of the default. |
| `session_start.py` | `SessionStart` | Skip it if another plugin already injects session-start context, or the context is duplicated. |

**History** (this used to live in `_history` / `_staged_out` keys inside `hooks/hooks.json`;
Claude Code reports unknown keys there as errors on every start, so it moved here in 0.3.0):

- A release that armed all seven hooks at once caused a complete tool blockage (every
  tool call denied) and had to be disabled as an emergency. The hooks were then re-armed
  one at a time, each proven in a fresh session first.
- `claude plugin update` skips when the plugin version is unchanged, so every change to
  `hooks/hooks.json` must ship with a version bump or installed copies keep the old set.
- `pre_tool_security_wrapper.sh` was later unregistered again: measured cost ~1 s on
  every tool call, and the sampled PROMPT_INJECTION/DATA_EXFILTRATION blocks were false
  positives. The wrapper and `pre_tool_security.py` remain on disk for operators who want them.

To arm another hook:

1. Pick ONE hook from the "Deliberately not registered" table above (it says which
   event and matcher each one needs).
2. Add its entry under that event in `hooks/hooks.json`, copying the shape of the
   armed entries, e.g. for the Guardian threat detector:

   ```json
   {"type": "command", "command": "/bin/bash -p \"${CLAUDE_PLUGIN_ROOT}/hooks/pre_tool_security_wrapper.sh\"", "timeout": 10}
   ```

3. Bump the version in `.claude-plugin/plugin.json` (and the other version files;
   `tests/test_version_sync.py` checks them) so `claude plugin update` actually
   rebuilds the installed copy.
4. Open a FRESH session and exercise a few ordinary tools (Bash, Read, Edit, Task)
   before arming the next one. Measure the latency it adds.

The opt-in **guards** (`guards/`) are separate scripts you register yourself in
`~/.claude/settings.json` (or managed settings); see [guards/README.md](../guards/README.md).

## Approvals are Claude Code's own prompts

There is **no external approve/deny endpoint**. When the policy engine returns a
`human_gate`, the hook blocks the call and the `human_gate` event is recorded in
audit.db (with `GOVERNANCE_HUMAN_GATE_MODE=audit` it is recorded and allowed).
Governance does not request a permission prompt; whatever prompt you see is
Claude Code's own permission mode.
The HITL API (`governance/lib/hitl_api.py`) exposes gate *observability* only —
see [ADMINISTRATOR.md](ADMINISTRATOR.md).

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
