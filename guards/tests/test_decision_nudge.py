#!/usr/bin/env python3
"""Tests for decision_nudge.py (PostToolUse AskUserQuestion: record the ruling).

Runs the real hook as a subprocess. Positive control: an answered AskUserQuestion
gets the advisory note. Negative controls: other tools, subagents and the kill
switches stay silent. The note must never carry question or answer text.

Run: python3 guards/tests/test_decision_nudge.py
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

GATE = Path(os.environ.get("GUARD") or Path(__file__).resolve().parent.parent / "decision_nudge.py")
SCRATCH = Path(tempfile.mkdtemp(prefix="decision-nudge-test-"))
FAILURES = []
SECRET_Q = "Which vendor-zebra-7731 database?"
SECRET_A = "answer-quokka-4410"


def payload(tool="AskUserQuestion", n=2, **extra):
    p = {"hook_event_name": "PostToolUse", "tool_name": tool, "session_id": "sess-12345678",
         "tool_input": {"questions": [{"question": SECRET_Q, "options": [{"label": SECRET_A}]}] * n},
         "tool_response": {"answers": {SECRET_Q: SECRET_A}}}
    p.update(extra)
    return p


def run(p, extra_env=None, state=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("DECISION_NUDGE_", "MEMORY_GUARDS_"))}
    env["HOME"] = str(SCRATCH)
    env["DECISION_NUDGE_STATE"] = str(state or SCRATCH / "state")
    env["MEMORY_GUARDS_CONFIG"] = str(SCRATCH / "absent.json")
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, str(GATE)], input=json.dumps(p) if not isinstance(p, str) else p,
                          capture_output=True, text=True, timeout=20, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"hook exited {proc.returncode}: {proc.stderr}")
    return proc.stdout.strip()


def context(out):
    if not out:
        return None
    hso = json.loads(out).get("hookSpecificOutput", {})
    assert hso.get("hookEventName") == "PostToolUse", out
    assert "permissionDecision" not in hso and "decision" not in json.loads(out), "must never block"
    return hso.get("additionalContext")


def check(name, cond, detail=""):
    if cond:
        print(f"  ok    {name}")
    else:
        FAILURES.append(f"{name}: {detail}")
        print(f"  FAIL  {name}: {detail}")


def main():
    print(f"Testing {GATE}\n")

    state = SCRATCH / "state-main"
    out = run(payload(n=2), state=state)
    ctx = context(out) or ""
    check("answered AskUserQuestion -> advisory note", "2 question(s)" in ctx, out)
    check("note uses neutral default wording", ctx.startswith("[decision-log] The user answered")
          and "memory_store" in ctx, ctx)
    check("note never echoes question or answer text",
          SECRET_Q not in out and SECRET_A not in out and "zebra" not in out, out)
    logs = list(state.glob("*.jsonl"))
    rows = [json.loads(x) for x in logs[0].read_text().splitlines()] if logs else []
    check("one log row with the count only",
          len(rows) == 1 and rows[0]["questions"] == 2 and SECRET_Q not in logs[0].read_text(), str(rows))
    if logs:
        check("log file is 0600", stat.S_IMODE(logs[0].stat().st_mode) == 0o600,
              oct(logs[0].stat().st_mode))

    check("other tool -> silent", run(payload(tool="Bash")) == "")
    check("subagent (agent_id) -> silent", run(payload(agent_id="agent-1")) == "")
    check("DECISION_NUDGE_DISABLED=1 -> silent",
          run(payload(), extra_env={"DECISION_NUDGE_DISABLED": "1"}) == "")
    check("DECISION_NUDGE_SKIP_HEADLESS=1 -> silent",
          run(payload(), extra_env={"DECISION_NUDGE_SKIP_HEADLESS": "1"}) == "")
    check("garbage stdin -> silent", run("{nope") == "")

    cfg = SCRATCH / "memory-guards.json"
    cfg.write_text(json.dumps({"operator_name": "Dana",
                               "decision_record_hint": "the team decision log"}))
    ctx = context(run(payload(n=1), extra_env={"MEMORY_GUARDS_CONFIG": str(cfg)})) or ""
    check("config words the note", "Dana answered 1 question(s)" in ctx
          and "record it now with the team decision log" in ctx, ctx)
    cfg.write_text("{broken")
    ctx = context(run(payload(n=1), extra_env={"MEMORY_GUARDS_CONFIG": str(cfg)})) or ""
    check("unreadable config -> defaults", "The user answered 1 question(s)" in ctx, ctx)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S)")
        for x in FAILURES:
            print(f"  - {x}")
        sys.exit(1)
    print("all decision_nudge tests passed")


if __name__ == "__main__":
    main()
