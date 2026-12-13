"""The hooks armed by default must not block ordinary work on a FRESH install.

A release that armed every hook at once once denied every tool call. The default set
is now the approval gate + pre_tool_check (hooks/hooks.json). This runs both exactly as
Claude Code does -- a subprocess, JSON on stdin -- against a copy of the plugin with no
runtime state, under a scratch HOME, and asserts:
  * ordinary tools (Bash, Read, Write, Edit) pass both hooks;
  * the approval gate still denies an outbound Artifact publish with no approver
    configured (fail closed), so the "pass" results are not a dead hook.
"""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TRACKED = ["governance", "hooks", "guards", "state/manifests/unknown.yaml", "state/tool-tiers.yaml",
           "state/host-allowlist.yaml", "state/classification-patterns.yaml", "state/security-config.yaml"]


@pytest.fixture()
def fresh_plugin(tmp_path):
    root = tmp_path / "plugin"
    for rel in TRACKED:
        src = ROOT / rel
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "tests", "state"))
        else:
            shutil.copy(src, dst)
    home = tmp_path / "home"
    home.mkdir()
    return root, home


def _hooks_from_manifest():
    cfg = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    cmds = [h["command"] for grp in cfg["hooks"]["PreToolUse"] for h in grp["hooks"]]
    return cmds


def _run(cmd_template, root, home, payload):
    cmd = (cmd_template.replace("${CLAUDE_PLUGIN_ROOT}", str(root))
           .replace("${GOVERNANCE_PYTHON:-python3}", sys.executable))
    env = {"HOME": str(home), "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "CLAUDE_PLUGIN_ROOT": str(root), "GOVERNANCE_PYTHON": sys.executable}
    p = subprocess.run(["/bin/bash", "-c", cmd], input=json.dumps(payload), capture_output=True,
                       text=True, timeout=60, env=env, cwd=str(home))
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout or "{}")


def _blocked(out):
    hso = out.get("hookSpecificOutput") or {}
    return out.get("decision") == "block" or hso.get("permissionDecision") == "deny"


AUDIT_EVENTS = {"UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure",
                "PermissionDenied", "Stop", "SubagentStop", "StopFailure"}


def test_default_set_is_the_two_gates_and_four_guards():
    """Approval gate + pre_tool_check, the four guards armed on install (see
    tests/test_guards_armed_on_install.py for their matchers and off switches), and the
    observe-only audit-step hook."""
    cmds = _hooks_from_manifest()
    assert len(cmds) == 7
    assert sum("audit_step_run.sh" in c for c in cmds) == 1
    assert any("approval_gate_hook.py" in c for c in cmds)
    assert any("pre_tool_check_wrapper.sh" in c for c in cmds)
    guards = sorted(c.rsplit(" ", 1)[1] for c in cmds if "guard_run.sh" in c)
    assert guards == ["credential_write_guard", "destructive_action_guard",
                      "secret_output_guard", "self_kill_guard"]
    cfg = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    assert set(cfg["hooks"]) == AUDIT_EVENTS


def test_audit_step_is_armed_once_on_every_step_event_and_is_the_only_hook_there():
    """#62 shipped hooks/audit_step_run.sh unregistered, so no prompt, tool call, tool
    result, refusal or stop row was ever written. It is armed on each event its docstring
    names, once, with no tool filter; outside PreToolUse it is the only hook."""
    cfg = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    for event in AUDIT_EVENTS:
        hooks = [(grp.get("matcher", ""), h) for grp in cfg["hooks"][event] for h in grp["hooks"]]
        audit = [(m, h) for m, h in hooks if "audit_step_run.sh" in h["command"]]
        assert len(audit) == 1, (event, hooks)
        matcher, hook = audit[0]
        assert matcher == "", (event, matcher)
        assert hook["command"].startswith("/bin/bash -p "), hook
        assert isinstance(hook["timeout"], int) and 7 <= hook["timeout"] <= 60, hook
        if event != "PreToolUse":
            assert len(hooks) == 1, (event, hooks)


def test_hook_timeouts_are_seconds():
    """Claude Code reads a hook `timeout` in SECONDS. 10000 was meant as 10 s and held a
    hung hook for up to 2.8 hours.

    pre_tool_check fails open anyway, so it gets 10 s. The approval gate must NOT be cut
    short: a hook killed by its timeout emits nothing, and nothing means allow, so a short
    budget would turn a slow Telegram round trip into an unreviewed outbound send. Its
    worst case on the Telegram path is about 127 s (getUpdates 5 s, then two request
    attempts of up to two 30 s sendMessage calls each, 1.5 s apart). Since 0.3.7 the web
    approver may hold the hook for up to 550 s in all (guards/web_approval.py, MAX_TOTAL;
    tests/test_web_approver.py pins the relation), so it gets 600 s: the value Claude Code
    documents as the default for command hooks, and the largest this test accepts."""
    cfg = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    budgets = {("approval" if "approval_gate_hook.py" in h["command"] else
                "check" if "pre_tool_check_wrapper.sh" in h["command"] else
                "audit" if "audit_step_run.sh" in h["command"] else
                h["command"].rsplit(" ", 1)[1]): h.get("timeout")
               for grp in cfg["hooks"]["PreToolUse"] for h in grp["hooks"]}
    assert set(budgets) == {"approval", "check", "destructive_action_guard", "secret_output_guard",
                            "credential_write_guard", "self_kill_guard", "audit"}, budgets
    for name, b in budgets.items():
        if name != "approval":
            assert isinstance(b, int) and 1 <= b <= 60, (name, budgets)
    assert isinstance(budgets["check"], int) and 1 <= budgets["check"] <= 60, budgets
    assert isinstance(budgets["approval"], int) and 130 <= budgets["approval"] <= 600, budgets


@pytest.mark.parametrize("tool,tool_input", [
    ("Bash", {"command": "ls -la"}),
    ("Read", {"file_path": "/tmp/x.txt"}),
    ("Write", {"file_path": "/tmp/x.txt", "content": "hello"}),
    ("Edit", {"file_path": "/tmp/x.txt", "old_string": "a", "new_string": "b"}),
])
def test_ordinary_tools_pass_on_fresh_install(fresh_plugin, tool, tool_input):
    root, home = fresh_plugin
    payload = {"session_id": "fresh", "hook_event_name": "PreToolUse", "cwd": str(home),
               "tool_name": tool, "tool_input": tool_input}
    for cmd in _hooks_from_manifest():
        out = _run(cmd, root, home, payload)
        assert not _blocked(out), (cmd, out)


def _stock_host(root, home, path_python):
    """A host with no GOVERNANCE_PYTHON and no /usr/local/governance-venv: the copy's
    default venv path is pointed at a file that does not exist, and PATH's python3 is
    path_python."""
    w = root / "hooks" / "pre_tool_check_wrapper.sh"
    w.write_text(w.read_text().replace("/usr/local/governance-venv/bin/python3",
                                       str(home / "no-such-venv" / "python3")))
    bindir = home / "bin"
    bindir.mkdir(exist_ok=True)
    # A launcher script, not a symlink: a symlink to a venv's python outside the venv
    # does not find the venv's site-packages.
    shim = bindir / "python3"
    shim.write_text('#!/bin/sh\nexec "%s" "$@"\n' % path_python)
    shim.chmod(0o755)
    return {"HOME": str(home), "PATH": "%s:/usr/bin:/bin" % bindir,
            "CLAUDE_PLUGIN_ROOT": str(root), "CLAUDE_PLUGIN_DATA": str(home / "pd")}


def _wrapper(root, home, env, payload):
    p = subprocess.run(["/bin/bash", str(root / "hooks" / "pre_tool_check_wrapper.sh")],
                       input=json.dumps(payload), capture_output=True, text=True,
                       timeout=60, env=env, cwd=str(home))
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout or "{}"), p.stderr


_BASH_CALL = {"session_id": "stock", "hook_event_name": "PreToolUse",
              "tool_name": "Bash", "tool_input": {"command": "ls"}}


def _policy_checks(home):
    db = home / "pd" / "audit.db"
    if not db.exists():
        return []
    c = sqlite3.connect(str(db))
    try:
        return c.execute("SELECT tool_name, event_type FROM audit_events "
                         "WHERE event_type = 'policy_check'").fetchall()
    finally:
        c.close()


def _decisions(home):
    c = sqlite3.connect(str(home / "pd" / "audit.db"))
    try:
        return c.execute("SELECT tool_name, outcome FROM audit_events "
                         "WHERE event_type = 'decision'").fetchall()
    finally:
        c.close()


def test_pre_tool_check_uses_path_python3_without_governance_python(fresh_plugin):
    """The documented default: with no GOVERNANCE_PYTHON the check runs under the python3
    on PATH (where the docs install requirements.txt), so it really evaluates: the call
    leaves its policy_check event in audit.db. Before 0.3.4 the wrapper fell back to
    /usr/bin/python3, which has no PyYAML on stock macOS, so every call was an ImportError
    and an allow, and nothing was recorded."""
    root, home = fresh_plugin
    env = _stock_host(root, home, sys.executable)
    out, err = _wrapper(root, home, env, _BASH_CALL)
    assert not _blocked(out), out
    assert "Traceback" not in err, err[-2000:]
    assert _policy_checks(home) == [("Bash", "policy_check")], err[-2000:]
    assert _decisions(home) == [("Bash", "allow")], err[-2000:]


@pytest.mark.skipif(subprocess.run(["/usr/bin/python3", "-c", "import yaml"],
                                   capture_output=True).returncode == 0
                    if os.path.exists("/usr/bin/python3") else True,
                    reason="needs a /usr/bin/python3 without PyYAML (stock macOS)")
def test_stock_python_without_pyyaml_evaluates_every_call(fresh_plugin):
    """A stock /usr/bin/python3 with no PyYAML is enough. Up to 0.4.1 the wrapper refused
    any interpreter that could not import yaml, so on a clean machine the check said it was
    NOT evaluating and nothing reached the audit trail. Now every call is evaluated and
    recorded, with no traceback and no note."""
    root, home = fresh_plugin
    env = _stock_host(root, home, "/usr/bin/python3")
    for _ in range(3):
        out, err = _wrapper(root, home, env, _BASH_CALL)
        assert out == {}, out
        assert "Traceback" not in err, err[-2000:]
        assert "NOT evaluating" not in err, err[-2000:]
    assert _policy_checks(home) == [("Bash", "policy_check")] * 3
    assert _decisions(home) == [("Bash", "allow")] * 3


def test_outbound_publish_still_fails_closed(fresh_plugin):
    root, home = fresh_plugin
    page = home / "page.html"
    page.write_text("<p>hello</p>")
    payload = {"session_id": "fresh", "hook_event_name": "PreToolUse", "cwd": str(home),
               "tool_name": "Artifact", "tool_input": {"file_path": str(page)}}
    gate = [c for c in _hooks_from_manifest() if "approval_gate_hook.py" in c][0]
    out = _run(gate, root, home, payload)
    assert _blocked(out), out
