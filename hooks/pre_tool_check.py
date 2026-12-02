#!/usr/bin/env python3
"""Governance PreToolUse hook — policy and trust evaluation.

Runs trust broker for the subagent-dispatch tool (`Task`, named `Agent` in current
Claude Code) for delegation mediation, then policy engine for all tools.

Terminal actions: `deny` blocks; `human_gate` blocks (set
GOVERNANCE_HUMAN_GATE_MODE=audit to record it and allow instead). An exception inside
this hook fails OPEN and is logged: that is this hook's documented stance
(docs/ADMINISTRATOR.md), because a bug here would otherwise stop every tool call. The
approval gate is the fail-closed hook.
"""

import json
import os
import sys
from pathlib import Path

# Bootstrap import path
# With a root-owned policy dir (GOVERNANCE_POLICY_DIR set) the environment does not pick
# the code that runs: the hook's own location does (CLAUDE_PLUGIN_ROOT is ignored).
_OWN_ROOT = str(Path(__file__).resolve().parent.parent)
PLUGIN_ROOT = Path(_OWN_ROOT if os.environ.get("GOVERNANCE_POLICY_DIR") is not None
                   else os.environ.get("CLAUDE_PLUGIN_ROOT", _OWN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT))

DELEGATION_TOOLS = ("Task", "Agent")


def main():
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print(json.dumps({}))
            return

        input_data = json.loads(raw)
        tool_name = input_data.get("tool_name", "")
        tool_input = input_data.get("tool_input", {})

        from governance.lib.audit_bus import EventType
        from governance.lib.manifest import (
            DEFAULT_RESTRICTIVE_MANIFEST,
            resolve_manifest,
        )
        from governance.lib.policy_engine import load_conductor_tier
        from governance.lib.singletons import (
            get_audit_bus,
            get_policy_engine,
            get_registry,
            get_trust_broker,
            load_session_state,
            session_id_for,
        )
        from governance.lib.trust_broker import _extract_target_agent

        from governance.lib.paths import hook_agent_id
        raw_agent_id = hook_agent_id()
        agent_id = raw_agent_id if raw_agent_id else "unknown"
        session_state = load_session_state()
        session_id = session_id_for(input_data, session_state)

        # Resolve manifest — try registry, then static files, then allow-all fallback
        manifest = None
        if session_id:
            registry = get_registry()
            manifest = registry.get_active(agent_id, session_id)

        if not manifest:
            manifest = resolve_manifest(agent_id)

        # The TOP-LEVEL session (CLAUDE_AGENT_ID unset -> "unknown") falls back to the
        # shipped state/manifests/unknown.yaml, so a fresh install is not a total tool
        # blockage. A NAMED agent with no manifest keeps the restrictive default: it used
        # to be swapped for that same wildcard, trust-5 manifest, which made "no manifest"
        # the most privileged state an agent could be in (2026-11-10 review).
        if not manifest.get("permitted_tools") and agent_id == "unknown":
            manifest = resolve_manifest("unknown")

        manifest["agent_id"] = agent_id
        if session_id:
            manifest["audit_session_id"] = session_id

        # Trust broker for delegation events
        # Claude Code renamed the subagent tool from Task to Agent; state/tool-tiers.yaml
        # already lists both. Matching only "Task" skipped delegation mediation entirely.
        if tool_name in DELEGATION_TOOLS:
            target_agent_id = _extract_target_agent(tool_input)
            if target_agent_id is None:
                # Unresolvable target — deny
                audit_bus = get_audit_bus()
                audit_bus.emit(
                    EventType.TRUST_DENY, manifest,
                    tool_name=tool_name, outcome="deny",
                    detail={
                        "deny_reason": "unresolvable_target",
                        "tool_input_keys": list(tool_input.keys()),
                    })
                print(json.dumps({
                    "decision": "block",
                    "reason": ("[Governance] Cannot resolve delegation "
                               "target — no subagent_type field"),
                }))
                return

            task_description = tool_input.get("prompt", "")
            broker = get_trust_broker()
            trust_decision = broker.evaluate_delegation(
                manifest, target_agent_id, task_description)

            if trust_decision.action == "deny":
                print(json.dumps({
                    "decision": "block",
                    "reason": f"[Governance] {trust_decision.reason}",
                }))
                return
            if trust_decision.action == "escalate":
                print(json.dumps({
                    "decision": "block",
                    "reason": f"[Governance] {trust_decision.reason}",
                }))
                return

        # Policy engine for all tools
        engine = get_policy_engine()
        decision = engine.evaluate(
            manifest, tool_name, tool_input, load_conductor_tier())

        if decision.action == "allow":
            print(json.dumps({}))
        elif decision.action == "deny":
            print(json.dumps({
                "decision": "block",
                "reason": f"[Governance] {decision.reason}",
            }))
        elif decision.action == "human_gate":
            # A human gate BLOCKS. It used to degrade to allow because the HITL API
            # (governance.lib.hitl_api) is read-only and has no approve endpoint, so
            # every gate the policy engine could raise (human_required, exhausted
            # autonomy depth, MAJOR tier + elevated tool) was an audited allow, and the
            # engine could not stop anything it was configured to stop.
            #
            # There is still no in-band approval: the way through a block is an
            # operator decision made outside the session (change the manifest, lower the
            # conductor tier, or run the tool themselves). An operator who prefers the
            # old behaviour sets GOVERNANCE_HUMAN_GATE_MODE=audit; the event is recorded
            # on the audit chain either way.
            # Ignored with a root-owned policy dir: the agent could set it.
            if os.environ.get("GOVERNANCE_HUMAN_GATE_MODE", "").strip().lower() == "audit" \
                    and os.environ.get("GOVERNANCE_POLICY_DIR") is None:
                print(json.dumps({}))
            else:
                print(json.dumps({
                    "decision": "block",
                    "reason": (f"[Governance] Human approval required: {decision.reason}. "
                               "This is an operator decision; there is no in-session "
                               "approval. Tell the operator what you were about to do and "
                               "stop. (Operator: adjust the agent manifest or conductor "
                               "tier, or set GOVERNANCE_HUMAN_GATE_MODE=audit to record "
                               "human gates without blocking.)"),
                }))

    except Exception:
        # Fail-open on any exception — but NEVER silently.
        #
        # An unlogged exception here emits exactly the same `{}` as a clean
        # allow, so a CRASHED gate is indistinguishable from a PERMITTING one.
        # That is the actual defect (scanner rule F-05): not that the hook
        # degrades to allow, but that the degradation leaves no trace.
        #
        # The terminal action is deliberately UNCHANGED (still allow) so no
        # caller is stranded by a governance bug. Only visibility is added.
        try:
            import traceback
            from datetime import datetime, timezone

            detail = traceback.format_exc()
            # Deliberately NOT security-errors.log. That file is written by
            # pre_tool_security.py's threat-detection path and reached 616 MB
            # / ~14.4M lines of repeated infra faults. Gate-degradation
            # records for THIS hook are rare and individually important;
            # burying them in that volume is how the last one went unnoticed
            # for four months. Separate file, separate signal.
            from governance.lib import paths
            log_path = paths.log_dir() / "pre-tool-check-failopen.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    "\n=== {ts} pre_tool_check FAIL-OPEN tool={tool!r} ===\n".format(
                        ts=datetime.now(timezone.utc).isoformat(),
                        tool=locals().get("tool_name", "<unset>"),
                    )
                )
                fh.write(detail)
            # stderr so the failure is visible in the current session too,
            # not only to whoever later reads the log.
            print(detail, file=sys.stderr)
        except Exception:
            # Logging must never convert a fail-open into a crash.
            pass
        print(json.dumps({}))


if __name__ == "__main__":
    main()
