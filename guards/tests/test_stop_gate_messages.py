#!/usr/bin/env python3
"""Tests for the open-ended-question gate and the configurable wording of both
interactive Stop gates (dead_end_gate.py, open_ended_question_gate.py).

Each case runs the real hook as a subprocess with a synthetic transcript, the way
Claude Code runs it. The wording cases prove three things:
  1. with no config the block reason carries the neutral defaults;
  2. a stop-gates.json (via STOP_GATES_CONFIG) changes the WORDING only -- the
     verdict for the same transcript is identical;
  3. the open-ended gate's own-block signature follows the configured operator
     name, so a continuation turn after its own block still passes (no loop).

Run: python3 guards/tests/test_stop_gate_messages.py
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

GUARDS = Path(__file__).resolve().parent.parent
DEAD_END = GUARDS / "dead_end_gate.py"
OPEN_ENDED = GUARDS / "open_ended_question_gate.py"
FAKE_HOME = tempfile.mkdtemp(prefix="stop-gate-messages-home-")
FAILURES = []
PASSES = 0


def user(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def assistant(text="", tools=()):
    content = [{"type": "tool_use", "id": f"t{i}", "name": n, "input": {}}
               for i, n in enumerate(tools)]
    if text:
        content.append({"type": "text", "text": text})
    return {"type": "assistant", "message": {"role": "assistant", "content": content}}


def feedback(text):
    return user("Stop hook feedback:\n" + text)


def run(gate, entries, config=None, stop_hook_active=False):
    fh = tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False)
    for e in entries:
        fh.write(json.dumps(e) + "\n")
    fh.close()
    env = {k: v for k, v in os.environ.items()
           if k not in ("STOP_GATES_CONFIG", "DEAD_END_GATE_SKIP_HEADLESS",
                        "OPEN_ENDED_QUESTION_GATE_SKIP_HEADLESS", "DEAD_END_GATE_CONTINUATION_MODE")}
    env["HOME"] = FAKE_HOME
    if config is not None:
        cf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        cf.write(config if isinstance(config, str) else json.dumps(config))
        cf.close()
        env["STOP_GATES_CONFIG"] = cf.name
    payload = {"transcript_path": fh.name, "stop_hook_active": stop_hook_active,
               "session_id": "msg-test"}
    proc = subprocess.run([sys.executable, str(gate)], input=json.dumps(payload),
                          capture_output=True, text=True, timeout=20, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"{gate.name} exited {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout or "{}")


def check(name, cond, detail=""):
    global PASSES
    if cond:
        PASSES += 1
        print(f"  ok    {name}")
    else:
        FAILURES.append(f"{name} {detail}")
        print(f"  FAIL  {name} {detail}")


QUESTION = [user("please tidy the repo"), assistant("I looked at the layout.\n\nHow would you like me to proceed?")]
DEAD_END_TURN = [user("fix the build"),
                 assistant("I fixed two of the three errors. The linker step is not yet done.", tools=["Bash"])]
CUSTOM = {"operator_name": "Dana", "dead_end_rule": "section 11 of the team handbook",
          "open_ended_rule": "section 10 of the team handbook", "ask_tool": "AskUserQuestion",
          "next_step_options": "ship it / park it", "context_hint": "link the design doc first"}


def main():
    # --- open-ended gate: verdicts ---------------------------------------
    out = run(OPEN_ENDED, QUESTION)
    check("open-ended: bare question at the end blocks", out.get("decision") == "block", str(out)[:200])
    out = run(OPEN_ENDED, [user("tidy"), assistant("Which option?", tools=["AskUserQuestion"])])
    check("open-ended: AskUserQuestion this turn passes", out.get("decision") != "block")
    out = run(OPEN_ENDED, [user("tidy"), assistant("Pick one:\n1. Keep the layout\n2. Flatten it\n\nWhich do you prefer?")])
    check("open-ended: enumerated option list passes", out.get("decision") != "block")
    out = run(OPEN_ENDED, [user("tidy"), assistant("Done. The repo layout is flat now.")])
    check("open-ended: statement without a question passes", out.get("decision") != "block")
    out = run(OPEN_ENDED, [user("tidy"), assistant("```\nwhat now?\n```\nDone.")])
    check("open-ended: question inside a code fence ignored", out.get("decision") != "block")

    # --- open-ended gate: wording ------------------------------------------
    out = run(OPEN_ENDED, QUESTION)
    reason = out.get("reason", "")
    check("open-ended default wording names 'the user'", "asking the user an open-ended question" in reason, reason[:120])
    check("open-ended default wording carries no operator-specific text",
          "The operator" not in reason and "CLAUDE.md" not in reason and "Obsidian" not in reason)
    out = run(OPEN_ENDED, QUESTION, config=CUSTOM)
    reason = out.get("reason", "")
    check("open-ended custom config: same verdict", out.get("decision") == "block")
    check("open-ended custom config: operator name used", "asking Dana an open-ended question" in reason, reason[:120])
    check("open-ended custom config: rule and hint used",
          "Section 10 of the team handbook" in reason and "Link the design doc first" in reason, reason[:400])
    # Own-block signature follows the configured name: after its own block the
    # continuation turn passes instead of blocking again.
    own = feedback("You ended the turn by asking Dana an open-ended question. ...")
    out = run(OPEN_ENDED, QUESTION + [own, assistant("Still unsure. What should I do?")],
              config=CUSTOM, stop_hook_active=True)
    check("open-ended custom config: own block in chain -> pass (no loop)", out.get("decision") != "block", str(out)[:160])
    # Negative control: a SIBLING gate's block does not spend this gate's budget, so the
    # same continuation turn blocks. Proves the pass above came from the signature match.
    other = feedback("COMPLETION CLAIM BLOCKED. Missing evidence.")
    out = run(OPEN_ENDED, QUESTION + [other, assistant("Still unsure. What should I do?")],
              config=CUSTOM, stop_hook_active=True)
    check("open-ended custom config: sibling block in chain -> still blocks", out.get("decision") == "block", str(out)[:160])
    # And the DEFAULT signature does not match a custom-name block (no cross-talk).
    out = run(OPEN_ENDED, QUESTION + [own, assistant("Still unsure. What should I do?")], stop_hook_active=True)
    check("open-ended default config: other-name block is not ours -> blocks", out.get("decision") == "block")
    out = run(OPEN_ENDED, QUESTION, config="{not json")
    check("open-ended malformed config: defaults, still blocks",
          out.get("decision") == "block" and "asking the user" in out.get("reason", ""))

    # --- dead-end gate: wording -------------------------------------------
    out = run(DEAD_END, DEAD_END_TURN)
    reason = out.get("reason", "")
    check("dead-end default: blocks", out.get("decision") == "block", str(out)[:200])
    check("dead-end default wording", "nothing for the user to select" in reason
          and "The no-dead-end rule in your instructions forbids this" in reason, reason[:200])
    check("dead-end default wording carries no operator-specific text",
          "The operator" not in reason and "CLAUDE.md" not in reason and "conductor" not in reason)
    out = run(DEAD_END, DEAD_END_TURN, config=CUSTOM)
    reason = out.get("reason", "")
    check("dead-end custom config: same verdict", out.get("decision") == "block")
    check("dead-end custom config: wording used",
          "nothing for Dana to select" in reason and "Section 11 of the team handbook forbids this" in reason
          and "ship it / park it" in reason, reason[:300])
    out = run(DEAD_END, [user("fix the build"), assistant("All three errors are fixed and the build passes.", tools=["Bash"])],
              config=CUSTOM)
    check("dead-end custom config: finished turn still passes", out.get("decision") != "block")

    print(f"\n{PASSES} passed, {len(FAILURES)} failed")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
