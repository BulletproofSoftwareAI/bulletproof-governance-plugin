#!/usr/bin/env python3
"""Tests for memory_markup_guard.py (leaked tool-call markup in memory writes).

Runs the real hook as a subprocess with the PreToolUse payload shape. Positive controls:
content whose tail is leaked tool-call structure is denied. Negative controls: prose
that discusses the markers, quoted mentions, other tools and non-string content pass.
Markup strings are assembled from parts so this file is not itself a leaked record.

Run: python3 guards/tests/test_memory_markup_guard.py
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

GATE = Path(os.environ.get("GUARD") or Path(__file__).resolve().parent.parent / "memory_markup_guard.py")
SCRATCH = Path(tempfile.mkdtemp(prefix="memory-markup-test-"))
FAILURES = []
STORE = "mcp__bulletproof-memory__memory_store"
LEGACY_STORE = "mcp__claude-memory__memory_store"

CLOSE_CONTENT = "</" + "content>"
PARAM = "<" + 'parameter name="'
CLOSE_PARAM = "</" + "parameter>"


def run(tool, content, extra_env=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("MEMORY_GUARDS_", "MEMORY_MARKUP_"))}
    env["HOME"] = str(SCRATCH)
    env["MEMORY_GUARDS_CONFIG"] = str(SCRATCH / "absent.json")
    env["MEMORY_MARKUP_GUARD_LOG"] = str(SCRATCH / "guard.log")
    env.update(extra_env or {})
    p = {"hook_event_name": "PreToolUse", "tool_name": tool,
         "tool_input": {"content": content, "type": "fact"}}
    proc = subprocess.run([sys.executable, str(GATE)], input=json.dumps(p),
                          capture_output=True, text=True, timeout=20, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"guard exited {proc.returncode}: {proc.stderr}")
    out = proc.stdout.strip()
    if not out:
        return None, ""
    hso = json.loads(out)["hookSpecificOutput"]
    assert hso.get("hookEventName") == "PreToolUse", out
    return hso.get("permissionDecision"), hso.get("permissionDecisionReason", "")


def check(name, got, expect, contains=None):
    decision, reason = got
    ok = decision == expect and (contains is None or contains in reason)
    if ok:
        print(f"  ok    {name} -> {decision}")
    else:
        FAILURES.append(f"{name}: expected {expect}, got {decision} {reason[:200]!r}")
        print(f"  FAIL  {name}: expected {expect}, got {decision}")


def main():
    print(f"Testing {GATE}\n")
    body = "The deploy script needs the staging flag before it runs migrations."

    # --- must DENY ---
    check("closing content tag then a parameter tag", run(
        STORE, body + CLOSE_CONTENT + "\n" + PARAM + 'type">fact'), "deny",
        "Detected: " + CLOSE_CONTENT)
    check("closing content tag butted against more structure, prose after", run(
        STORE, body + CLOSE_CONTENT + "\n" + PARAM + 'source">the operator told us this '
        'during the review session'), "deny", "butted directly against tool-call structure")
    check("bare closing parameter tag ends the record", run(
        STORE, body + CLOSE_PARAM), "deny")
    check("prose-free markup tail with field values", run(
        STORE, body + "\n" + PARAM + 'tags">["deploy","staging"]' + CLOSE_PARAM), "deny")
    check("legacy registration name is inspected too", run(
        LEGACY_STORE, body + CLOSE_CONTENT + "\n" + PARAM + 'project">ops'), "deny")
    _, reason = run(STORE, body + CLOSE_CONTENT + "\n" + PARAM + 'type">fact')
    check("reason shows where the body should end", ("deny", reason), "deny",
          "migrations.")
    log = SCRATCH / "guard.log"
    if log.exists() and "DENIED" in log.read_text():
        print("  ok    denial logged")
    else:
        FAILURES.append("denial not logged to MEMORY_MARKUP_GUARD_LOG")
        print("  FAIL  denial not logged")

    # --- must PASS ---
    check("plain prose", run(STORE, body), None)
    check("prose discussing the markers with words between", run(
        STORE, "Records ended with " + CLOSE_CONTENT + " and then a stray " + PARAM.strip('"')
        + " fragment, which the repair job later trimmed from every affected record."), None)
    check("markers quoted in backticks", run(
        STORE, "Quote leaked tags as `" + CLOSE_CONTENT + "` and `" + CLOSE_PARAM
        + "` in notes about the bug."), None)
    check("markers in a fenced block", run(
        STORE, "Example of the corruption:\n```\nbody" + CLOSE_CONTENT + "\n" + PARAM
        + 'type">fact\n```\nKeep examples fenced.'), None)
    check("another tool is not inspected", run(
        "mcp__bulletproof-memory__memory_recall", body + CLOSE_PARAM), None)
    check("non-string content fails open", run(STORE, ["not", "a", "string"]), None)

    # --- configurable tool names ---
    cfg = SCRATCH / "memory-guards.json"
    cfg.write_text(json.dumps({"store_tools": ["mcp__my-mem__save"]}))
    env = {"MEMORY_GUARDS_CONFIG": str(cfg)}
    check("configured store tool is inspected", run(
        "mcp__my-mem__save", body + CLOSE_PARAM, env), "deny")
    check("default name not inspected once replaced", run(
        STORE, body + CLOSE_PARAM, env), None)
    cfg.write_text("{broken")
    check("unreadable config -> defaults", run(STORE, body + CLOSE_PARAM, env), "deny")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S)")
        for x in FAILURES:
            print(f"  - {x}")
        sys.exit(1)
    print("all memory_markup_guard tests passed")


if __name__ == "__main__":
    main()
