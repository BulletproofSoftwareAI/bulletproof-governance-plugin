#!/usr/bin/env python3
"""Tests for the *_SKIP_HEADLESS switches on the four interactive Stop gates.

Headless agents can run Claude Code unattended (e.g. over SSH). A Stop gate
demanding an AskUserQuestion has no reader there -- the agent spends its final
turn answering the gate and its real closing comment is lost. The headless
launcher exports one switch per gate; each gate must pass through when its
switch is "1".

Every case runs the real hook as a subprocess, JSON on stdin. Each gate is first
shown to BLOCK the fixture with the switch unset (positive control), so a pass
with the switch set proves the switch did it, not a weak fixture.

Run: python3 guards/tests/test_stop_gates_skip_headless.py
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# STOP_GATES_DIR lets a staged patch be tested before it is installed, since the
# live governance dir is root-owned (memory 94b6dbe4).
GOV = Path(os.environ.get("STOP_GATES_DIR") or Path(__file__).resolve().parent.parent)
FAKE_HOME = tempfile.mkdtemp(prefix="stop-gates-headless-test-home-")
FAILURES = []

# This repo ships two of the interactive Stop gates. The completion-claim gate and the
# spec-mirror gate have the same switch contract; their cases live with those gates.
SWITCHES = [
    "DEAD_END_GATE_SKIP_HEADLESS",
    "OPEN_ENDED_QUESTION_GATE_SKIP_HEADLESS",
]


def user(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def tool_result(text="ok"):
    return {"type": "user", "message": {"role": "user",
            "content": [{"type": "tool_result", "content": text}]}}


def assistant(text=None, tools=None):
    content = [{"type": "tool_use", "name": n, "input": i} for n, i in tools or []]
    if text is not None:
        content.append({"type": "text", "text": text})
    return {"type": "assistant", "message": {"role": "assistant", "content": content}}


def write_transcript(entries):
    fh = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
    for e in entries:
        fh.write(json.dumps(e) + "\n")
    fh.close()
    return fh.name


OPEN_QUESTION = "I looked at the config. How would you like me to proceed?"
DEAD_END = ("I patched the parser and the unit tests pass. The migration still "
            "needs to be written and the docs are not yet done.")

CASES = {
    "dead_end_gate.py": dict(
        switch="DEAD_END_GATE_SKIP_HEADLESS",
        entries=[user("fix the parser"),
                 assistant(tools=[("Edit", {"file_path": "/tmp/p.py"})]),
                 tool_result(), assistant(DEAD_END)],
        last=DEAD_END,
        env={},
    ),
    "open_ended_question_gate.py": dict(
        switch="OPEN_ENDED_QUESTION_GATE_SKIP_HEADLESS",
        entries=[user("look at the config"),
                 assistant(tools=[("Read", {"file_path": "/tmp/c.yaml"})]),
                 tool_result(), assistant(OPEN_QUESTION)],
        last=OPEN_QUESTION,
        env={},
    ),
}


def run(gate, case, switch_value):
    env = {k: v for k, v in os.environ.items() if k not in SWITCHES}
    # Sibling helpers (stop_chain, masking) are imported from the gate's own dir;
    # a staged copy still needs the live ones or it fails open.
    env.update(case["env"], HOME=FAKE_HOME,
               PYTHONPATH=str(Path(__file__).resolve().parent.parent))
    if switch_value is not None:
        env[case["switch"]] = switch_value
    payload = {"transcript_path": write_transcript(case["entries"]),
               "stop_hook_active": False, "session_id": "headless-test",
               "last_assistant_message": case["last"]}
    proc = subprocess.run([sys.executable, str(GOV / gate)], input=json.dumps(payload),
                          capture_output=True, text=True, timeout=60, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"exit {proc.returncode}: {proc.stderr[-400:]}")
    out = json.loads(proc.stdout or "{}")
    return "block" if out.get("decision") == "block" else "pass"


def expect(name, got, want):
    ok = got == want
    print(f"  {'ok  ' if ok else 'FAIL'} {name}: {got} (want {want})")
    if not ok:
        FAILURES.append(name)


for gate, case in CASES.items():
    print(gate)
    try:
        expect(f"{gate} switch unset blocks (control)", run(gate, case, None), "block")
        expect(f"{gate} switch=1 passes", run(gate, case, "1"), "pass")
        expect(f"{gate} switch=0 still blocks", run(gate, case, "0"), "block")
    except Exception as exc:  # noqa: BLE001
        print(f"  ERROR {gate}: {exc!r}")
        FAILURES.append(gate)

print(f"\n{len(FAILURES)} failure(s)")
sys.exit(1 if FAILURES else 0)
