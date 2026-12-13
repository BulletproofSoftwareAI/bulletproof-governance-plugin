#!/usr/bin/env python3
"""Tests for memory_first_gate.py (recall memory before infra commands / broad searches).

Runs the real hook as a subprocess. Each half has a positive control (denies or
advises before a recall) and negative controls (local work, code searches, and
everything after a recall in the same session pass silently). State goes to a scratch
directory via MEMORY_FIRST_STATE; config via MEMORY_GUARDS_CONFIG.

Run: python3 guards/tests/test_memory_first_gate.py
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

GATE = Path(os.environ.get("GUARD") or Path(__file__).resolve().parent.parent / "memory_first_gate.py")
SCRATCH = Path(tempfile.mkdtemp(prefix="memory-first-test-"))
FAILURES = []
RECALL = "mcp__bulletproof-memory__memory_recall"
LEGACY_RECALL = "mcp__claude-memory__memory_recall"
_n = [0]


def new_state():
    _n[0] += 1
    return SCRATCH / f"state{_n[0]}"


def run(p, state, cfg=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("MEMORY_GUARDS_", "MEMORY_FIRST_"))}
    env["HOME"] = str(SCRATCH)
    env["MEMORY_FIRST_STATE"] = str(state)
    if cfg is None:
        env["MEMORY_GUARDS_CONFIG"] = str(SCRATCH / "absent.json")
    else:
        path = SCRATCH / f"cfg{_n[0]}-{abs(hash(json.dumps(cfg, sort_keys=True)))}.json"
        path.write_text(cfg if isinstance(cfg, str) else json.dumps(cfg))
        env["MEMORY_GUARDS_CONFIG"] = str(path)
    proc = subprocess.run([sys.executable, str(GATE)],
                          input=p if isinstance(p, str) else json.dumps(p),
                          capture_output=True, text=True, timeout=20, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"gate exited {proc.returncode}: {proc.stderr}")
    out = proc.stdout.strip()
    return (json.loads(out).get("hookSpecificOutput", {}) if out else {}), proc.stderr


def bash(cmd, session="sess-aaaa"):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": session,
            "tool_input": {"command": cmd}}


def search(tool, session="sess-aaaa", **inp):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "session_id": session,
            "tool_input": inp}


def recall(session="sess-aaaa", tool=RECALL):
    return {"hook_event_name": "PostToolUse", "tool_name": tool, "session_id": session,
            "tool_input": {"query": "staging firewall"}, "tool_response": {}}


def check(name, cond, detail=""):
    if cond:
        print(f"  ok    {name}")
    else:
        FAILURES.append(f"{name}: {detail}")
        print(f"  FAIL  {name}: {detail}")


def denied(hso):
    return hso.get("permissionDecision") == "deny"


def main():
    print(f"Testing {GATE}\n")

    # --- infra half ---
    st = new_state()
    hso, _ = run(bash("ssh deploy@build-01 uptime"), st)
    check("ssh before recall -> deny", denied(hso), hso)
    check("deny names the default recall tool", RECALL in hso.get("permissionDecisionReason", ""), hso)
    for cmd in ("systemctl restart nginx", "docker compose up -d", "iptables -L",
                "rsync -a ./dist/ deploy@web:/srv/app/", "launchctl kickstart gui/501/x"):
        hso, _ = run(bash(cmd), st)
        check(f"infra command before recall -> deny: {cmd}", denied(hso), hso)
    for cmd in ("git status", "npm test", "python3 -m pytest", "ls -la", "cat README.md",
                "echo ssh deploy@build-01", "ssh-keygen -l -f key.pub", "docker ps"):
        hso, _ = run(bash(cmd), st)
        check(f"local work -> silent: {cmd}", hso == {}, hso)
    run(recall(), st)
    hso, _ = run(bash("ssh deploy@build-01 uptime"), st)
    check("after recall the same session -> silent", hso == {}, hso)
    hso, _ = run(bash("ssh deploy@build-01 uptime", session="sess-bbbb"), st)
    check("another session is still gated", denied(hso), hso)
    st2 = new_state()
    run(recall(session="sess-cccc", tool=LEGACY_RECALL), st2)
    hso, _ = run(bash("systemctl status x", session="sess-cccc"), st2)
    check("legacy registration name counts as a recall", hso == {}, hso)
    st3 = new_state()
    run(recall(tool="mcp__bulletproof-memory__memory_store"), st3)
    hso, _ = run(bash("systemctl status x"), st3)
    check("a non-recall tool does not open the gate", denied(hso), hso)

    # --- infra configuration ---
    cfg = {"extra_infra_patterns": [{"pattern": r"\bkubectl\s+apply\b", "label": "Kubernetes change"}],
           "recall_hint": "Known trap: the staging firewall drops ICMP by design."}
    hso, _ = run(bash("kubectl apply -f deploy.yaml"), new_state(), cfg)
    check("extra pattern denies", denied(hso) and "Kubernetes change" in hso["permissionDecisionReason"], hso)
    check("recall_hint appended", "drops ICMP" in hso.get("permissionDecisionReason", ""), hso)
    hso, _ = run(bash("ssh deploy@build-01 uptime"), new_state(), cfg)
    check("extra patterns keep the defaults", denied(hso), hso)
    cfg = {"infra_patterns": [{"pattern": r"\bterraform\s+apply\b", "label": "Terraform"}]}
    hso, _ = run(bash("ssh deploy@build-01 uptime"), new_state(), cfg)
    check("infra_patterns replaces the defaults (ssh now silent)", hso == {}, hso)
    hso, _ = run(bash("terraform apply"), new_state(), cfg)
    check("replacement pattern denies", denied(hso), hso)
    cfg = {"extra_infra_patterns": [{"pattern": "([unclosed", "label": "bad"}]}
    hso, err = run(bash("git status"), new_state(), cfg)
    check("invalid pattern is skipped and reported", hso == {} and "invalid pattern" in err, (hso, err))
    cfg = {"recall_tools": ["mcp__my-mem__recall"]}
    st4 = new_state()
    hso, _ = run(bash("systemctl restart x"), st4, cfg)
    check("deny names the configured recall tool",
          "mcp__my-mem__recall" in hso.get("permissionDecisionReason", ""), hso)
    run(recall(tool="mcp__my-mem__recall"), st4, cfg)
    hso, _ = run(bash("systemctl restart x"), st4, cfg)
    check("configured recall tool opens the gate", hso == {}, hso)

    # --- search half ---
    st = new_state()
    hso, _ = run(search("Grep", pattern="listen_port", path="/srv/configs"), st)
    check("broad Grep before recall -> advisory context",
          "additionalContext" in hso and "permissionDecision" not in hso, hso)
    hso, _ = run(search("Glob", pattern="**/*.conf"), st)
    check("broad Glob before recall -> advisory context", "additionalContext" in hso, hso)
    for name, tool, inp in (
            ("short pattern", "Grep", {"pattern": "abc"}),
            ("code glob", "Grep", {"pattern": "def handler", "glob": "*.py"}),
            ("code type", "Grep", {"pattern": "def handler", "type": "py"}),
            ("path is a source file", "Grep", {"pattern": "handler", "path": "/w/app/main.go"}),
            ("path inside src/", "Grep", {"pattern": "handler", "path": "/w/proj/src"}),
            ("Glob for code files", "Glob", {"pattern": "**/*.ts"})):
        hso, _ = run(search(tool, **inp), st)
        check(f"code search -> silent: {name}", hso == {}, hso)
    hso, _ = run(search("Grep", pattern="handler", path="/w/appliance/notes"), st)
    check("/appliance/ is not /app (still broad)", "additionalContext" in hso, hso)
    run(recall(), st)
    hso, _ = run(search("Grep", pattern="listen_port", path="/srv/configs"), st)
    check("after recall broad search -> silent", hso == {}, hso)
    hso, _ = run(search("Grep", pattern="listen_port"), new_state(), {"search_mode": "deny"})
    check("search_mode deny -> deny", denied(hso), hso)
    hso, _ = run(search("Grep", pattern="listen_port"), new_state(), {"search_mode": "off"})
    check("search_mode off -> silent", hso == {}, hso)
    hso, _ = run(search("Grep", pattern="listen_port"), new_state(), {"search_mode": "bogus"})
    check("unknown search_mode -> advise", "additionalContext" in hso, hso)

    # --- fail open ---
    hso, err = run("{nope", new_state())
    check("garbage stdin -> silent", hso == {}, (hso, err))
    hso, _ = run(bash("ssh deploy@build-01 uptime"), new_state(), "{broken")
    check("unreadable config -> defaults (ssh still gated)", denied(hso), hso)
    st5 = new_state()
    run(recall(session="../../escaped"), st5)
    check("hostile session id stays inside the state dir",
          len(list(st5.glob("*.json"))) == 1 and not list(SCRATCH.glob("escaped*")),
          sorted(p.name for p in st5.glob("*")))

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S)")
        for x in FAILURES:
            print(f"  - {x}")
        sys.exit(1)
    print("all memory_first_gate tests passed")


if __name__ == "__main__":
    main()
