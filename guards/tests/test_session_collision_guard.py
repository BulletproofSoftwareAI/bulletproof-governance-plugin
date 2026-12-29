#!/usr/bin/env python3
"""Tests for session_collision_guard.py (stale reads and concurrent writers).

Runs the real hook as a subprocess with the PostToolUse(Read) / PreToolUse(Write...)
payload shapes. State goes to a scratch directory via SESSION_COLLISION_STATE.
Each detection is shown to deny when enforcing (positive control) and to stay silent
when nothing changed (negative control).

Run: python3 guards/tests/test_session_collision_guard.py
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# GUARD=<path> tests a staged copy before it is installed.
GATE = Path(os.environ.get("GUARD") or Path(__file__).resolve().parent.parent / "session_collision_guard.py")
SCRATCH = Path(tempfile.mkdtemp(prefix="session-collision-test-"))
FAILURES = []


def run(payload, state, enforce=False, args=()):
    env = {k: v for k, v in os.environ.items() if not k.startswith("SESSION_COLLISION_")}
    env["SESSION_COLLISION_STATE"] = str(state)
    env["HOME"] = str(SCRATCH)
    if enforce:
        env["SESSION_COLLISION_ENFORCE"] = "1"
    proc = subprocess.run([sys.executable, str(GATE), *args],
                          input=payload if isinstance(payload, str) else json.dumps(payload),
                          capture_output=True, text=True, timeout=20, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"guard exited {proc.returncode}: {proc.stderr}")
    return proc.stdout.strip()


def read(path, session, state):
    return run({"hook_event_name": "PostToolUse", "tool_name": "Read", "session_id": session,
                "tool_input": {"file_path": str(path)}}, state)


def wrote(path, session, state, tool="Edit", key="file_path"):
    return run({"hook_event_name": "PostToolUse", "tool_name": tool, "session_id": session,
                "tool_input": {key: str(path)}}, state)


def write(path, session, state, enforce=True, tool="Write", key="file_path"):
    return run({"hook_event_name": "PreToolUse", "tool_name": tool, "session_id": session,
                "tool_input": {key: str(path), "content": "x"}}, state, enforce=enforce)


def decision(out):
    if not out:
        return None
    return json.loads(out).get("hookSpecificOutput", {}).get("permissionDecision")


def check(name, cond, detail=""):
    if cond:
        print(f"  ok    {name}")
    else:
        FAILURES.append(f"{name}: {detail}")
        print(f"  FAIL  {name}: {detail}")


def fresh(name):
    state = SCRATCH / name
    f = SCRATCH / f"{name}.txt"
    f.write_text("original\n")
    return state, f


def main():
    print(f"Testing {GATE}\n")

    # --- stale read: positive control (enforce) ---
    state, f = fresh("stale")
    read(f, "session-aaaa1111", state)
    f.write_text("rewritten by someone else, longer\n")
    out = write(f, "session-aaaa1111", state)
    check("stale read denies when enforcing", decision(out) == "deny", out)
    check("stale read reason names STALE READ", "STALE READ" in out, out)

    # --- stale read: negative control (file unchanged) ---
    state, f = fresh("unchanged")
    read(f, "session-aaaa1111", state)
    out = write(f, "session-aaaa1111", state)
    check("unchanged file passes silently", out == "", out)

    # --- the session's own edit is not somebody else's ---
    for tool, key in (("Edit", "file_path"), ("Write", "file_path"), ("MultiEdit", "file_path"),
                      ("NotebookEdit", "notebook_path")):
        state, f = fresh(f"own-{tool}")
        read(f, "session-aaaa1111", state)
        write(f, "session-aaaa1111", state, tool=tool, key=key)
        f.write_text("my own first edit, longer\n")
        wrote(f, "session-aaaa1111", state, tool=tool, key=key)
        out = write(f, "session-aaaa1111", state, tool=tool, key=key)
        check(f"read, {tool}, {tool} passes", out == "", out)
        check(f"read, {tool}, {tool} is not logged as a hit", not (state / "shadow.jsonl").exists())
        f.write_text("and then somebody else wrote it, longer still\n")
        out = write(f, "session-aaaa1111", state, tool=tool, key=key)
        check(f"a foreign write after the own {tool} still denies", decision(out) == "deny", out)

    # --- shadow mode: detects, logs, does not deny ---
    state, f = fresh("shadow")
    read(f, "session-aaaa1111", state)
    f.write_text("changed underneath, different size\n")
    out = write(f, "session-aaaa1111", state, enforce=False)
    check("shadow mode emits nothing", out == "", out)
    shadow = state / "shadow.jsonl"
    rows = [json.loads(x) for x in shadow.read_text().splitlines()] if shadow.exists() else []
    check("shadow mode logs the would-be block", len(rows) == 1 and rows[0]["mode"] == "shadow",
          str(rows))

    # --- concurrent writer: positive and negative ---
    state, f = fresh("concurrent")
    write(f, "session-aaaa1111", state)
    out = write(f, "session-bbbb2222", state)
    check("second session on same path denies", decision(out) == "deny", out)
    check("concurrent reason names CONCURRENT WRITER", "CONCURRENT WRITER" in out, out)
    state, f = fresh("same-session")
    write(f, "session-aaaa1111", state)
    out = write(f, "session-aaaa1111", state)
    check("same session writing twice passes", out == "", out)
    state, f = fresh("other-path")
    write(f, "session-aaaa1111", state)
    other = SCRATCH / "other-path-2.txt"
    other.write_text("y")
    out = write(other, "session-bbbb2222", state)
    check("other session on a different path passes", out == "", out)

    # --- NotebookEdit names its file notebook_path ---
    state, f = fresh("notebook")
    run({"hook_event_name": "PostToolUse", "tool_name": "Read", "session_id": "session-aaaa1111",
         "tool_input": {"file_path": str(f)}}, state)
    f.write_text("notebook changed elsewhere\n")
    out = write(f, "session-aaaa1111", state, tool="NotebookEdit", key="notebook_path")
    check("NotebookEdit stale read denies", decision(out) == "deny", out)

    # --- non-write tool and fail-open ---
    state, f = fresh("bash")
    out = run({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s",
               "tool_input": {"command": "ls"}}, state, enforce=True)
    check("Bash is ignored", out == "", out)
    out = run("{not json", SCRATCH / "garbage", enforce=True)
    check("garbage stdin fails open silently", out == "", out)
    trav = SCRATCH / "traversal" / "state"
    read(f, "../../escaped", trav)
    reads = sorted(p.name for p in trav.glob("reads-*.json"))
    check("hostile session id stays inside the state dir",
          len(reads) == 1 and not list(SCRATCH.glob("escaped*"))
          and not list((SCRATCH / "traversal").glob("escaped*")), str(reads))

    # --- state files are the owner's only, also after the session's own edit ---
    before = os.umask(0)
    try:
        state, f = fresh("modes")
        read(f, "s", state)
        write(f, "s", state)
        wrote(f, "s", state)
    finally:
        os.umask(before)
    modes = {p.name: oct(p.stat().st_mode & 0o777) for p in state.iterdir() if p.is_file()}
    check("state files are the owner's only", modes and set(modes.values()) == {"0o600"}, str(modes))

    # --- report ---
    out = run("", SCRATCH / "shadow", args=("--report",))
    check("--report prints the fire rate", "observations : 1" in out and "FIRE RATE" in out, out)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S)")
        for x in FAILURES:
            print(f"  - {x}")
        sys.exit(1)
    print("all session_collision_guard tests passed")


if __name__ == "__main__":
    main()
