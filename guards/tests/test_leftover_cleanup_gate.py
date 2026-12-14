#!/usr/bin/env python3
"""Tests for leftover_cleanup_gate.py (Stop gate: nothing this session started left running).

Builds synthetic transcripts, runs the real hook as a subprocess (JSON on stdin, JSON on
stdout) and asserts the decision. Liveness is real where it can be without privileges:
an async agent's output file is a fresh or missing file; a background shell's output file
is held open by a real child process (lsof case, skipped with a note when lsof is absent);
docker is a stub script named by LEFTOVER_CLEANUP_DOCKER, so no daemon is needed.

Run: python3 guards/tests/test_leftover_cleanup_gate.py
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

GATE = Path(os.environ.get("GATE_PATH") or Path(__file__).resolve().parent.parent / "leftover_cleanup_gate.py")
SCRATCH = Path(tempfile.mkdtemp(prefix="leftover-gate-test-"))
FAILURES = []


def user(text):
    return {"type": "user", "message": {"role": "user", "content": text}}


def assistant(text=None, tools=None):
    content = [{"type": "tool_use", "id": i, "name": n, "input": inp} for i, n, inp in tools or []]
    if text is not None:
        content.append({"type": "text", "text": text})
    return {"type": "assistant", "message": {"role": "assistant", "content": content}}


def tool_result(tool_use_id, text, tur=None, is_error=False):
    e = {"type": "user", "message": {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": tool_use_id, "content": text, "is_error": is_error}]}}
    if tur is not None:
        e["toolUseResult"] = tur
    return e


def stop_feedback(text):
    return {"type": "user", "isMeta": True,
            "message": {"role": "user", "content": f"Stop hook feedback:\n{text}"}}


def agent_launch(agent_id, output_file, desc="audit the parser"):
    return [
        assistant(tools=[("tu_a", "Agent", {"description": desc, "prompt": "x"})]),
        tool_result("tu_a", "Async agent launched", tur={
            "status": "async_launched", "agentId": agent_id, "description": desc,
            "outputFile": output_file}),
    ]


def run(entries, stop_hook_active=False, extra_env=None):
    path = SCRATCH / f"t{time.time_ns()}.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in entries))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("STOP_GATES_", "LEFTOVER_CLEANUP_"))}
    env["HOME"] = str(SCRATCH)
    env["STOP_GATES_CONFIG"] = str(SCRATCH / "absent.json")
    env.update(extra_env or {})
    proc = subprocess.run([sys.executable, str(GATE)], capture_output=True, text=True, timeout=30,
                          input=json.dumps({"transcript_path": str(path),
                                            "stop_hook_active": stop_hook_active}), env=env)
    if proc.returncode != 0:
        raise AssertionError(f"gate exited {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout or "{}")


def check(name, out, expect_block, contains=None):
    blocked = out.get("decision") == "block"
    ok = blocked == expect_block and (contains is None or contains in out.get("reason", ""))
    if ok:
        print(f"  ok    {name}")
    else:
        FAILURES.append(f"{name}: got {out}")
        print(f"  FAIL  {name}: got {out}")


def fake_docker(policy):
    p = SCRATCH / f"docker-{policy}"
    p.write_text("#!/bin/sh\n"
                 "if [ \"$1\" = inspect ]; then printf '/scratch-web\\ttrue\\t%s\\n'; exit 0; fi\n"
                 "exit 0\n" % policy)
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


def main():
    print(f"Testing {GATE}\n")
    live = SCRATCH / "agent-live.output"
    live.write_text("still writing")

    base = [user("check the parser")] + agent_launch("a1b2c3d4e5", str(live))

    # --- agents ---
    check("live agent, not mentioned -> block",
          run(base + [assistant("All done here.")]), True, "LEFTOVERS STILL RUNNING.")
    check("block names the agent id",
          run(base + [assistant("All done here.")]), True, "agent a1b2c3d4e5")
    check("live agent named by id -> pass",
          run(base + [assistant("Agent a1b2c3d4e5 is still running the audit; it reports back.")]),
          False)
    check("agent closed by a task notification -> pass",
          run(base + [user("<task-notification><task-id>a1b2c3d4e5</task-id>"
                           "<status>completed</status></task-notification>"),
                      assistant("Finished.")]), False)
    check("agent whose output file is gone -> pass",
          run([user("go")] + agent_launch("ffff0000aa", str(SCRATCH / "missing.output"))
              + [assistant("Finished.")]), False)
    check("named three turns ago no longer counts -> block",
          run(base + [assistant("Agent a1b2c3d4e5 is still running."), user("next"),
                      assistant("ok"), user("next"), assistant("ok"), user("next"),
                      assistant("Finished.")]), True)

    # --- loop safety via the shared stop_chain walk ---
    own = stop_feedback("LEFTOVERS STILL RUNNING. 1 started this session: agent a1b2c3d4e5.")
    check("own block already in this chain -> pass",
          run(base + [assistant("Done."), own, assistant("Done.")], stop_hook_active=True), False)
    sibling = stop_feedback("DEAD END. You are ending the turn with work outstanding.")
    check("only a sibling gate blocked -> still evaluates (block)",
          run(base + [assistant("Done."), sibling, assistant("Done.")], stop_hook_active=True), True)

    # --- wording comes from stop-gates.json ---
    cfg = SCRATCH / "stop-gates.json"
    cfg.write_text(json.dumps({"operator_name": "Dana"}))
    check("operator_name from STOP_GATES_CONFIG",
          run(base + [assistant("Done.")], extra_env={"STOP_GATES_CONFIG": str(cfg)}),
          True, "Never hand Dana the cleanup")

    # --- containers (stub docker) ---
    dock = [user("try it"),
            assistant(tools=[("tu_d", "Bash", {"command": "docker run -d --name scratch-web nginx"})]),
            tool_result("tu_d", "0123abcd"), assistant("Started it.")]
    check("throwaway container running -> block",
          run(dock, extra_env={"LEFTOVER_CLEANUP_DOCKER": fake_docker("no")}),
          True, "container scratch-web")
    check("service container (restart always) -> pass",
          run(dock, extra_env={"LEFTOVER_CLEANUP_DOCKER": fake_docker("always")}), False)
    errored = dock[:2] + [tool_result("tu_d", "Error: no such image", is_error=True),
                          assistant("Failed.")]
    check("docker call that errored -> pass",
          run(errored, extra_env={"LEFTOVER_CLEANUP_DOCKER": fake_docker("no")}), False)
    check("docker unavailable -> fail open",
          run(dock, extra_env={"LEFTOVER_CLEANUP_DOCKER": str(SCRATCH / "no-docker")}), False)

    # --- background shells (real file holder; needs lsof) ---
    lsof = shutil.which("lsof") or next((p for p in ("/usr/sbin/lsof", "/usr/bin/lsof")
                                         if os.access(p, os.X_OK)), None)
    out_file = SCRATCH / "bg1.output"
    shell = [user("watch it"),
             assistant(tools=[("tu_s", "Bash", {"command": "tail -f app.log",
                                                "description": "tail app log",
                                                "run_in_background": True})]),
             tool_result("tu_s", "Command running in background with ID: bx91kq. Output is being "
                                 f"written to: {out_file}"),
             assistant("Watching.")]
    if lsof:
        fh = open(out_file, "a")
        holder = subprocess.Popen(["sleep", "60"], stdout=fh)
        try:
            check("background shell still running -> block",
                  run(shell, extra_env={"LEFTOVER_CLEANUP_LSOF": lsof}), True, "shell bx91kq")
            check("running shell named in the reply -> pass",
                  run(shell[:-1] + [assistant("bx91kq stays up: it tails the log you asked for.")],
                      extra_env={"LEFTOVER_CLEANUP_LSOF": lsof}), False)
        finally:
            holder.kill()
            holder.wait()
            fh.close()
        check("background shell finished -> pass",
              run(shell, extra_env={"LEFTOVER_CLEANUP_LSOF": lsof}), False)
    else:
        print("  note  lsof not found: background-shell liveness cases not run")
    out_file.touch()
    check("lsof unavailable -> fail open",
          run(shell, extra_env={"LEFTOVER_CLEANUP_LSOF": str(SCRATCH / "no-lsof")}), False)

    # --- fail open on bad input ---
    proc = subprocess.run([sys.executable, str(GATE)], input="{bad", capture_output=True,
                          text=True, timeout=20)
    check("garbage stdin -> pass", json.loads(proc.stdout or "{}"), False)
    check("no transcript -> pass", run([]), False)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S)")
        for x in FAILURES:
            print(f"  - {x}")
        sys.exit(1)
    print("all leftover_cleanup_gate tests passed")


if __name__ == "__main__":
    main()
