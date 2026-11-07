#!/usr/bin/env python3
"""Tests for dead_end_gate.py (the no-dead-end Stop gate).

Builds synthetic transcripts, runs the real hook as a subprocess exactly the
way Claude Code runs it (JSON on stdin, JSON on stdout), and asserts the
decision. No mocking of the gate itself.

Run: python3 ~/.claude/scripts/governance/tests/test_dead_end_gate.py
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

GATE = Path(__file__).resolve().parent.parent / "dead_end_gate.py"

FAILURES = []
TIMINGS = []

# The gate's only use of Path.home() is its shadow log. Point HOME at a scratch
# dir so tests never write into the real ~/.claude/state.
FAKE_HOME = tempfile.mkdtemp(prefix="dead-end-gate-test-home-")
SHADOW_DIR = Path(FAKE_HOME) / ".claude" / "state" / "dead-end-shadow"


# --- transcript builders -------------------------------------------------

def user(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def tool_result(text="ok"):
    return {
        "type": "user",
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "content": text}],
        },
    }


def assistant(text=None, tools=None, sidechain=False):
    content = []
    for t in tools or []:
        if isinstance(t, str):
            content.append({"type": "tool_use", "name": t, "input": {}})
        else:
            content.append({"type": "tool_use", "name": t[0], "input": t[1]})
    if text is not None:
        content.append({"type": "text", "text": text})
    entry = {"type": "assistant", "message": {"role": "assistant", "content": content}}
    if sidechain:
        entry["isSidechain"] = True
    return entry


def stop_feedback(text):
    """A blocked Stop hook's reason, injected back the way the harness does it.

    Shape taken from a real transcript: role "user",
    content a bare string, first line "Stop hook feedback:".
    """
    return {
        "type": "user",
        "isMeta": True,
        "message": {"role": "user", "content": f"Stop hook feedback:\n{text}"},
    }


COMPLETION_FEEDBACK = stop_feedback(
    "COMPLETION CLAIM BLOCKED. Verifier (gemma4:26b-32k) verdict: FAIL. "
    "Missing evidence: no command output for the merge."
)
OWN_FEEDBACK = stop_feedback(
    "DEAD END. You are ending the turn with work still outstanding and nothing "
    "for the user to select. The no-dead-end rule in your instructions forbids this."
)


def todowrite(*statuses):
    todos = [
        {"content": f"task {i}", "status": s, "activeForm": f"doing {i}"}
        for i, s in enumerate(statuses)
    ]
    return ("TodoWrite", {"todos": todos})


def run_gate(entries, stop_hook_active=False, transcript_path=None, mode=None,
             session_id="test-session"):
    if transcript_path is None:
        fh = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
        for e in entries:
            fh.write(json.dumps(e) + "\n")
        fh.close()
        transcript_path = fh.name
    payload = {
        "transcript_path": transcript_path,
        "stop_hook_active": stop_hook_active,
        "session_id": session_id,
    }
    env = dict(os.environ, HOME=FAKE_HOME)
    if mode is None:
        env.pop("DEAD_END_GATE_CONTINUATION_MODE", None)
    else:
        env["DEAD_END_GATE_CONTINUATION_MODE"] = mode
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(GATE)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=20,
        env=env,
    )
    TIMINGS.append(time.perf_counter() - t0)
    if proc.returncode != 0:
        raise AssertionError(f"gate exited {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout or "{}")


def check(name, entries, expect, **kw):
    try:
        out = run_gate(entries, **kw)
    except Exception as exc:  # noqa: BLE001
        FAILURES.append(f"{name}: raised {exc!r}")
        print(f"  ERROR {name}: {exc!r}")
        return
    got = "block" if out.get("decision") == "block" else "pass"
    if got != expect:
        FAILURES.append(f"{name}: expected {expect}, got {got}")
        print(f"  FAIL  {name}: expected {expect}, got {got}")
        if got == "block":
            print(f"        reason head: {out.get('reason','')[:160]}")
    else:
        print(f"  ok    {name} -> {got}")


# --- the cases -----------------------------------------------------------

def main():
    print(f"Testing {GATE}\n")

    # 1. THE REGRESSION THIS GATE EXISTS FOR: status report, no question, work
    #    left over. The open-ended-question gate passes this; this one must not.
    check(
        "dead-end status report with open-work language",
        [
            user("finish the hardening pass"),
            assistant(tools=["Edit"]),
            tool_result(),
            assistant(
                "Committed the four fixes and pushed.\n\n"
                "The rate-limit middleware is still not wired into the router."
            ),
        ],
        "block",
    )

    # 2. Same message, but options were offered -> no dead end.
    check(
        "open work but AskUserQuestion was called",
        [
            user("finish the hardening pass"),
            assistant(tools=["Edit"]),
            tool_result(),
            assistant(tools=["AskUserQuestion"]),
            tool_result(),
            assistant("The rate-limit middleware is still not wired in."),
        ],
        "pass",
    )

    # 3. Enumerated fallback form satisfies it too.
    check(
        "open work but enumerated option list present",
        [
            user("finish the hardening pass"),
            assistant(tools=["Edit"]),
            tool_result(),
            assistant(
                "Rate limiting is still not wired in. Next steps:\n"
                "1. Wire it into the router now (recommended)\n"
                "2. Park it and stop here\n"
            ),
        ],
        "pass",
    )

    # 4. Genuinely finished, nothing outstanding -> the one clean stop.
    check(
        "clean completion with evidence, no markers",
        [
            user("fix the typo"),
            assistant(tools=["Edit"]),
            tool_result(),
            assistant("Fixed at src/app.py:42. `pytest -q` reports 118 passed."),
        ],
        "pass",
    )

    # 5. Todo list still has open items after real work -> block.
    check(
        "pending todos after substantive work",
        [
            user("do the migration"),
            assistant(tools=[todowrite("completed", "in_progress", "pending")]),
            tool_result(),
            assistant(tools=["Bash"]),
            tool_result(),
            assistant("Ran the first migration step. Schema v3 is live."),
        ],
        "block",
    )

    # 6. Pending todos but the turn was pure Q&A -> not a unit of work, pass.
    check(
        "pending todos but no substantive tool this turn",
        [
            user("do the migration"),
            assistant(tools=[todowrite("pending", "pending")]),
            tool_result(),
            user("what does the schema version mean?"),
            assistant("It is the monotonic counter in the migrations table."),
        ],
        "pass",
    )

    # 7. All todos done and no markers -> pass.
    check(
        "all todos completed",
        [
            user("do the migration"),
            assistant(tools=[todowrite("completed", "completed")]),
            tool_result(),
            assistant(tools=["Bash"]),
            tool_result(),
            assistant("Migration applied. `SELECT version` returns 3."),
        ],
        "pass",
    )

    # 8. "TODO" only inside a code fence is sample text, not a claim.
    check(
        "TODO only inside a fenced code block",
        [
            user("show me the stub"),
            assistant(tools=["Bash"]),
            tool_result(),
            assistant("Here is the current stub:\n\n```python\n# TODO: implement\npass\n```\n\nThat is the whole file."),
        ],
        "pass",
    )

    # 9. Open-work phrase only inside a markdown table cell.
    check(
        "open-work phrase only in a table row",
        [
            user("summarize the audit"),
            assistant(tools=["Bash"]),
            tool_result(),
            assistant(
                "Audit summary:\n\n"
                "| Check | State |\n"
                "|---|---|\n"
                "| TLS | not yet done |\n"
            ),
        ],
        "pass",
    )

    # 10. Never loop: once OUR reason is in the chain, we are spent. Asserted in
    #     live mode, because shadow would pass this for the wrong reason.
    check(
        "our own block already in the chain does not fire again",
        [
            user("finish it"),
            assistant(tools=["Edit"]),
            tool_result(),
            assistant("Two items remain."),
            OWN_FEEDBACK,
            assistant("Three items are still outstanding."),
        ],
        "pass",
        stop_hook_active=True,
        mode="live",
    )

    # 11. A subagent's leftovers are for the parent agent to report.
    check(
        "open-work language only in a sidechain entry",
        [
            user("dispatch the scout"),
            assistant(tools=["Task"]),
            assistant("Scout found three files. Next steps for it: none.", sidechain=True),
            tool_result(),
            assistant("Scout reported back: the parser lives in src/parse.py:88."),
        ],
        "pass",
    )

    # 12. Fail OPEN when the transcript is missing.
    check(
        "missing transcript fails open",
        [],
        "pass",
        transcript_path="/nonexistent/path/to/transcript.jsonl",
    )

    # 13. Evidence-only turn produced for the completion-claim gate, with a
    #     deferred item left open.
    check(
        "evidence-only turn with a deferred item",
        [
            user("prove it"),
            assistant(tools=["Bash"]),
            tool_result(),
            assistant(
                "Evidence: `curl -sI https://example.test` returns 200.\n"
                "The cache-header work is deferred to a later pass."
            ),
        ],
        "block",
    )

    # 14. Quoting an open-work phrase is not claiming one (two typical
    #     false-positive shapes).
    check(
        "open-work phrase only inside a quotation",
        [
            user("clean up the stale memory"),
            assistant(tools=["Bash"]),
            tool_result(),
            assistant(
                'Deleted one memory: a thin duplicate asserting the fix was '
                '"not yet verified by an actual reboot". Stale and redundant.'
            ),
        ],
        "pass",
    )
    check(
        "open-work phrase quoted while being refuted",
        [
            user("correct the record"),
            assistant(tools=["Edit"]),
            tool_result(),
            assistant(
                'routing-rules.yaml corrected. This supersedes the now-false '
                '"still present / not fixed" clauses in the earlier note.'
            ),
        ],
        "pass",
    )
    # 15. But an unquoted claim in the SAME message still blocks -- quote
    #     stripping must not become a blanket escape hatch.
    check(
        "quoted phrase plus a real unquoted claim still blocks",
        [
            user("clean up and finish"),
            assistant(tools=["Edit"]),
            tool_result(),
            assistant(
                'Deleted the duplicate that said "not yet verified".\n'
                "The nginx vhost is still not deployed."
            ),
        ],
        "block",
    )

    # --- OI-18: continuation turns ----------------------------------------
    #
    # 16. THE REGRESSION. The completion-claim gate blocked; the evidence turn
    #     leaves open work and offers nothing. In live mode the gate must now fire.
    evidence_turn_dead_end = [
        user("prove OI-17 is closed"),
        assistant(tools=["Bash"]),
        tool_result(),
        assistant("OI-17 is closed."),
        COMPLETION_FEEDBACK,
        assistant(tools=["Bash"]),
        tool_result(),
        assistant(
            "Evidence: `ls hooks/_staged_out/` lists pre_tool_security.py.\n"
            "OI-17 is not closed -- the hook is still unregistered."
        ),
    ]
    check(
        "OI-18: evidence turn after a DIFFERENT gate's block fires in live mode",
        evidence_turn_dead_end,
        "block",
        stop_hook_active=True,
        mode="live",
    )

    # 17. Same input, default mode. OI-10 says the new pathway ships shadow.
    check(
        "OI-18: the same turn only logs while the pathway is in shadow",
        evidence_turn_dead_end,
        "pass",
        stop_hook_active=True,
        session_id="shadow-probe",
    )

    # 18. The walk stops at a genuine user message. Our signature from an
    #     EARLIER chain must not spend this chain's budget.
    check(
        "OI-18: our signature before the last real user message does not count",
        [
            user("first ask"),
            assistant("Two items remain."),
            OWN_FEEDBACK,
            assistant(tools=["Edit"]),
            tool_result(),
            user("second ask"),
            assistant(tools=["Bash"]),
            tool_result(),
            COMPLETION_FEEDBACK,
            assistant("Done. The migration is still not deployed."),
        ],
        "block",
        stop_hook_active=True,
        mode="live",
    )

    # 19. A continuation turn that DID hand the operator something still passes --
    #     the new pathway must not punish compliance.
    check(
        "OI-18: continuation turn offering options passes in live mode",
        [
            user("prove it"),
            assistant("Done."),
            COMPLETION_FEEDBACK,
            assistant(
                text="Evidence pasted. Next steps are yours to pick.",
                tools=["Bash", "AskUserQuestion"],
            ),
        ],
        "pass",
        stop_hook_active=True,
        mode="live",
    )

    # 20. The shadow log is the artifact OI-10 judges the pathway on. A verdict
    #     nobody can count is not a shadow run.
    try:
        rows = []
        for p in sorted(SHADOW_DIR.glob("*.jsonl")):
            for line in p.read_text().splitlines():
                rows.append(json.loads(line))
        probe = [r for r in rows if r.get("session_id") == "shadow-probe"]
        if not probe:
            raise AssertionError(f"no shadow row for the shadow-probe run (saw {len(rows)})")
        if not probe[-1].get("would_block"):
            raise AssertionError(f"expected would_block=true, got {probe[-1]}")
        if probe[-1].get("mode") != "shadow":
            raise AssertionError(f"expected mode=shadow, got {probe[-1].get('mode')}")
        passes = [r for r in rows if r.get("would_block") is False]
        if not passes:
            raise AssertionError("no pass rows logged -- fire rate would have no denominator")
        mode_bits = SHADOW_DIR.stat().st_mode & 0o777
        if mode_bits != 0o700:
            raise AssertionError(f"shadow dir is {oct(mode_bits)}, expected 0o700")
        print(f"  ok    OI-18: shadow log records verdicts -> {len(rows)} rows, "
              f"{len(probe)} probe, {len(passes)} pass rows, dir {oct(mode_bits)}")
    except Exception as exc:  # noqa: BLE001
        FAILURES.append(f"OI-18 shadow log: {exc}")
        print(f"  FAIL  OI-18: shadow log: {exc}")

    print()
    if TIMINGS:
        print(f"slowest run: {max(TIMINGS)*1000:.1f} ms (n={len(TIMINGS)})")
    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURE(S):")
        for f in FAILURES:
            print(f"  - {f}")
        sys.exit(1)
    print(f"\nAll {len(TIMINGS)} cases passed.")


if __name__ == "__main__":
    main()
