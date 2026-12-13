"""Run the whole audit path with nothing but the standard library: a session's steps
through the real hooks, then verify, export, tamper and re-verify through the CLI.

A plain script (no pytest, no PyYAML), so it runs under any bare interpreter:

    python3 -I tests/audit_stdlib_smoke.py [WORKDIR]

tests/test_audit_clean_venv.py runs it in a fresh venv that has no third-party packages,
and the CI py39 job runs it under Python 3.9 (the macOS system Python). Exit 0 when every
check passes; otherwise the first failure is printed and the exit code is 1.
"""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SID = "5e55a000-0000-4000-8000-000000000001"
OTHER = "5e55a000-0000-4000-8000-000000000002"


def fail(msg):
    print("FAIL: " + msg)
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)
    print("ok   " + msg)


def run(args, env, stdin=None):
    return subprocess.run(args, input=stdin, capture_output=True, text=True, env=env,
                          cwd=str(ROOT), timeout=120)


def main():
    work = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="gov-audit-"))
    work.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GOVERNANCE_", "CLAUDE_", "BP_", "PYTHON"))}
    env.update(GOVERNANCE_DATA_DIR=str(work / "data"), CLAUDE_PLUGIN_ROOT=str(ROOT),
               CLAUDE_CONFIG_DIR=str(work / "claude"), HOME=str(work / "home"),
               QDRANT_URL="http://127.0.0.1:9", OLLAMA_URL="http://127.0.0.1:9/api/generate")
    py = sys.executable

    r = run([py, "-I", "-c", "import yaml"], env)
    print("info PyYAML importable: %s" % (r.returncode == 0))

    steps = [
        {"hook_event_name": "UserPromptSubmit", "prompt": "add login; api_key=abcd1234efgh5678"},
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": "ls"}, "tool_use_id": "toolu_A"},
        {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"},
         "tool_response": {"stdout": "README.md"}, "tool_use_id": "toolu_A"},
        {"hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
         "tool_input": {"command": "false"}, "tool_use_id": "toolu_B", "error": "Exit code 1"},
        {"hook_event_name": "PermissionDenied", "tool_name": "Bash",
         "tool_input": {"command": "shutdown now"}, "tool_use_id": "toolu_C",
         "reason": "[Irreversible]"},
        {"hook_event_name": "Stop", "stop_hook_active": False, "last_assistant_message": "done"},
    ]
    for step in steps:
        step.update(session_id=SID, cwd=str(work))
        r = run([py, "-I", str(ROOT / "hooks" / "audit_step.py")], env, json.dumps(step))
        check(r.returncode == 0 and r.stdout.strip() == "{}",
              "audit_step %s answers {} (stderr: %s)" % (step["hook_event_name"], r.stderr.strip()))
        check("not recorded" not in r.stderr, "audit_step %s recorded" % step["hook_event_name"])
    other = {"hook_event_name": "UserPromptSubmit", "prompt": "another session",
             "session_id": OTHER, "cwd": str(work)}
    run([py, "-I", str(ROOT / "hooks" / "audit_step.py")], env, json.dumps(other))

    # The registered PreToolUse governance hook: an allowed call is a decision row.
    call = {"hook_event_name": "PreToolUse", "session_id": SID, "cwd": str(work),
            "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "toolu_A"}
    r = run([py, "-I", str(ROOT / "hooks" / "pre_tool_check.py")], env, json.dumps(call))
    check(r.returncode == 0 and json.loads(r.stdout or "null") == {},
          "pre_tool_check allows ls (stderr: %s)" % r.stderr.strip()[-300:])
    # A named agent with no manifest gets the restrictive default: a refusal row.
    env_named = dict(env, CLAUDE_AGENT_ID="no-such-agent")
    call["tool_use_id"] = "toolu_D"
    r = run([py, "-I", str(ROOT / "hooks" / "pre_tool_check.py")], env_named, json.dumps(call))
    check(json.loads(r.stdout or "{}").get("decision") == "block",
          "pre_tool_check blocks an agent without a manifest")

    db = work / "data" / "audit.db"
    check(db.is_file(), "audit DB written at %s" % db)
    conn = sqlite3.connect(str(db))
    rows = conn.execute("SELECT event_type, audit_session_id, tool_use_id, timestamp, chain_seq "
                        "FROM audit_events WHERE audit_session_id = ? ORDER BY chain_seq",
                        (SID,)).fetchall()
    types = [r[0] for r in rows]
    for t in ("prompt", "tool_call", "tool_result", "refusal", "stop", "decision"):
        check(t in types, "a %s row exists" % t)
    check(all(r[3] for r in rows), "every row has a timestamp")
    by_use = {r[2] for r in rows if r[2]}
    check({"toolu_A", "toolu_B", "toolu_C", "toolu_D"} <= by_use, "tool_use_ids recorded")
    stored = " ".join(c for (c,) in conn.execute("SELECT content FROM audit_payloads"))
    check("abcd1234efgh5678" not in stored, "the secret in the prompt was redacted")
    conn.close()

    cli = [py, "-I", str(ROOT / "scripts" / "governance-audit")]
    r = run(cli + ["verify"], env)
    check(r.returncode == 0 and "OK" in r.stdout, "verify passes: %s" % r.stdout.strip()[:200])

    out = work / "export.jsonl"
    r = run(cli + ["export", "--session", SID, "--format", "jsonl", "--out", str(out)], env)
    check(r.returncode == 0 and out.is_file(), "jsonl export written (%s)" % r.stderr.strip())
    lines = [json.loads(x) for x in out.read_text().splitlines() if x.strip()]
    full = [x for x in lines if "seq" in x and not x.get("elided")]
    check(len(full) == len(rows), "export holds every row of the session (%d)" % len(full))
    check(any(x.get("elided") for x in lines), "the other session's rows are elided")
    check(any(x.get("kind") == "chain" and "note" in x for x in lines), "export carries checkpoints")
    r = run(cli + ["verify", "--export", str(out)], env)
    check(r.returncode == 0, "the export verifies offline: %s" % r.stdout.strip())

    md = work / "export.md"
    r = run(cli + ["export", "--session", SID, "--format", "md", "--out", str(md)], env)
    check(r.returncode == 0 and "| seq |" in md.read_text(), "markdown export written")

    # Tamper: an attacker with file access drops the trigger and edits one row.
    conn = sqlite3.connect(str(db))
    seq, eid = conn.execute("SELECT chain_seq, event_id FROM audit_events WHERE event_type = "
                            "'refusal' AND audit_session_id = ?", (SID,)).fetchone()
    conn.execute("DROP TRIGGER audit_events_no_update")
    conn.execute("UPDATE audit_events SET outcome = 'allow' WHERE chain_seq = ?", (seq,))
    conn.commit()
    conn.close()
    r = run(cli + ["verify"], env)
    check(r.returncode == 1, "verify fails after the edit")
    check(("seq=%d " % seq) in r.stdout and eid in r.stdout,
          "verify names the edited row (seq %d): %s" % (seq, r.stdout.strip()[-300:]))
    print("PASS: audit path works with the standard library only (%s)" % sys.version.split()[0])


if __name__ == "__main__":
    main()
