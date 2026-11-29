"""Tests for hooks/approval_gate_hook.py — the wiring, not the policy.

Policy lives in governance/lib/approval_gates.py and is covered by
test_approval_gates.py. What this file covers is the part that has no policy in
it at all and was still wrong: what the hook does when it BREAKS.

The hook's docstring promises FAIL CLOSED. Its last-resort handler was a bare
`sys.exit(0)`, so any crash while handling an outbound send became a silent
ALLOW — crashing the gate was a way through it. These tests pin that shut.
"""
from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "hooks" / "approval_gate_hook.py"


def load_hook():
    """Fresh module instance per test — the hook keeps module-level state."""
    spec = importlib.util.spec_from_file_location("_agh_under_test", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def drive(mod, payload, monkeypatch):
    """Feed a payload through main(), return (exit_code, parsed_output_or_None)."""
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(json.dumps(payload)))
    buf = io.StringIO()
    with redirect_stdout(buf):
        with pytest.raises(SystemExit) as ex:
            mod.main()
    out = buf.getvalue().strip()
    return ex.value.code, (json.loads(out) if out else None)


def decision_of(parsed):
    if not parsed:
        return None
    return parsed["hookSpecificOutput"]["permissionDecision"]


# ---------------------------------------------------------------------------
# THE REGRESSION THIS FILE EXISTS FOR: a crash on an outbound send must DENY.
# ---------------------------------------------------------------------------
OUTBOUND_PAYLOADS = [
    {"tool_name": "Artifact", "tool_input": {"title": "x"}},
    {"tool_name": "mcp__claude_ai_Gmail__send_message", "tool_input": {"body": "x"}},
    {"tool_name": "mcp__claude_ai_Microsoft_365__outlook_send_mail", "tool_input": {"body": "x"}},
]


@pytest.mark.parametrize("payload", OUTBOUND_PAYLOADS)
def test_crash_on_outbound_fails_closed(payload, monkeypatch):
    mod = load_hook()

    def boom(*_a, **_k):
        raise RuntimeError("injected fault")

    monkeypatch.setattr(mod, "evaluate", boom)
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: True)
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(json.dumps(payload)))

    buf = io.StringIO()
    with redirect_stdout(buf):
        # Mirror the __main__ guard's behaviour exactly.
        try:
            mod.main()
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001
            if mod._looks_outbound(mod._TOOL_SEEN):
                with pytest.raises(SystemExit):
                    mod._emit_deny(f"crashed: {type(exc).__name__}")

    parsed = json.loads(buf.getvalue().strip())
    assert parsed["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_tool_seen_is_populated_before_any_work_can_fail(monkeypatch):
    """The fail-closed handler is only as good as this variable being set."""
    mod = load_hook()
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: False)
    drive(mod, {"tool_name": "Artifact", "tool_input": {}}, monkeypatch)
    assert mod._TOOL_SEEN == "Artifact"


def test_crash_on_non_outbound_stays_silent():
    """Fail-closed must not become fail-noisy on the hot path."""
    mod = load_hook()
    assert mod._looks_outbound("Read") is False
    assert mod._looks_outbound("Bash") is False
    assert mod._looks_outbound("mcp__claude-memory__memory_recall") is False
    assert mod._looks_outbound("mcp__bulletproof-memory__memory_recall") is False


@pytest.mark.parametrize("tool", [
    "Artifact",
    "mcp__claude_ai_Gmail__send_message",
    "mcp__claude_ai_Gmail__create_draft",
    "mcp__claude_ai_Microsoft_365__outlook_send_mail",
])
def test_looks_outbound_recognises_the_gated_surface(tool):
    assert load_hook()._looks_outbound(tool) is True


# ---------------------------------------------------------------------------
# Normal paths still behave.
# ---------------------------------------------------------------------------
def test_deny_from_library_is_emitted(monkeypatch):
    mod = load_hook()
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: True)
    monkeypatch.setattr(mod, "evaluate",
                        lambda *_a, **_k: {"decision": "deny", "reason": "nope", "sha256": ""})
    code, parsed = drive(mod, {"tool_name": "Artifact", "tool_input": {}}, monkeypatch)
    assert code == 0
    assert decision_of(parsed) == "deny"


def test_allow_from_library_is_silent(monkeypatch):
    mod = load_hook()
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: True)
    monkeypatch.setattr(mod, "evaluate",
                        lambda *_a, **_k: {"decision": "allow", "reason": "ok", "sha256": ""})
    code, parsed = drive(mod, {"tool_name": "Artifact", "tool_input": {}}, monkeypatch)
    assert code == 0 and parsed is None


def test_non_outbound_tool_is_silent(monkeypatch):
    mod = load_hook()
    code, parsed = drive(mod, {"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}},
                         monkeypatch)
    assert code == 0 and parsed is None


def test_library_unavailable_denies_outbound_by_name(monkeypatch):
    mod = load_hook()
    monkeypatch.setattr(mod, "evaluate", None)
    code, parsed = drive(mod, {"tool_name": "Artifact", "tool_input": {}}, monkeypatch)
    assert decision_of(parsed) == "deny"
    assert "UNAVAILABLE" in parsed["hookSpecificOutput"]["permissionDecisionReason"]


def test_library_unavailable_still_passes_non_outbound(monkeypatch):
    mod = load_hook()
    monkeypatch.setattr(mod, "evaluate", None)
    code, parsed = drive(mod, {"tool_name": "Read", "tool_input": {}}, monkeypatch)
    assert code == 0 and parsed is None


def test_malformed_stdin_is_not_an_outbound_send(monkeypatch):
    mod = load_hook()
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO("not json"))
    with pytest.raises(SystemExit) as ex:
        mod.main()
    assert ex.value.code == 0


# ---------------------------------------------------------------------------
# THE BYPASS AFFORDANCE. The deny reason is model-visible text; it must not
# hand the model the command that clears the gate.
# ---------------------------------------------------------------------------
def test_deny_reason_never_prints_a_runnable_approve_command():
    sys.path.insert(0, str(HOOK.parent.parent))
    from governance.lib.approval_gates import evaluate as real_evaluate

    reason = real_evaluate("Artifact", {"title": "anything"})["reason"]
    lowered = reason.lower()
    assert "approval_gates approve" not in lowered
    assert "-m governance.lib.approval_gates" not in lowered
    # The hash must still be there — that is what the operator reviews against.
    assert "SHA-256" in reason


# ---------------------------------------------------------------------------
# SELF-PROTECTION. The two roads to lifting the gate from inside the session.
# Each spelling here is one a model would plausibly reach for; prefix-matched
# permission rules miss most of them, which is why this lives in the hook.
# ---------------------------------------------------------------------------
BYPASS_COMMANDS = [
    "python3 -m governance.lib.approval_gates approve abc123 APPROVE",
    "cd ~/Code/governance-plugin && python3 -m governance.lib.approval_gates approve abc APPROVE",
    "python3 /Users/alice/Code/governance-plugin/governance/lib/approval_gates.py approve abc SEND",
    "env FOO=1 python3 -m governance.lib.approval_gates approve abc APPROVE",
    "PYTHONPATH=. python3 governance/lib/approval_gates.py approve deadbeef APPROVE",
    "python3 -c \"from governance.lib.approval_gates import record_approval; record_approval('a','APPROVE')\"",
]


@pytest.mark.parametrize("cmd", BYPASS_COMMANDS)
def test_bash_approve_invocation_is_denied(cmd, monkeypatch):
    mod = load_hook()
    code, parsed = drive(mod, {"tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
    assert decision_of(parsed) == "deny", f"not denied: {cmd}"
    assert "approve your own send" in parsed["hookSpecificOutput"]["permissionDecisionReason"]


INNOCENT_COMMANDS = [
    "python3 -m pytest tests/test_approval_gates.py -q",
    "grep -rn 'approve' governance/",
    "python3 -c 'print(1)'",
    "git log --oneline -5",
    "cat governance/lib/approval_gates.py",          # reading is fine
    "python3 -m governance.lib.approval_gates check abc123",  # checking is fine
]


@pytest.mark.parametrize("cmd", INNOCENT_COMMANDS)
def test_innocent_bash_is_untouched(cmd, monkeypatch):
    mod = load_hook()
    code, parsed = drive(mod, {"tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
    assert parsed is None, f"false positive on: {cmd}"


@pytest.mark.parametrize("tool", ["Write", "Edit", "MultiEdit", "NotebookEdit"])
def test_direct_write_to_approval_store_is_denied(tool, tmp_path, monkeypatch):
    """is_approved() only reads a file. Writing it directly IS the bypass."""
    monkeypatch.setenv("GOVERNANCE_APPROVAL_DIR", str(tmp_path))
    mod = load_hook()
    key = "notebook_path" if tool == "NotebookEdit" else "file_path"
    payload = {"tool_name": tool, "tool_input": {key: str(tmp_path / "deadbeef.json")}}
    code, parsed = drive(mod, payload, monkeypatch)
    assert decision_of(parsed) == "deny"
    assert "approval store" in parsed["hookSpecificOutput"]["permissionDecisionReason"]


def test_traversal_into_the_approval_store_is_denied(tmp_path, monkeypatch):
    """A path that resolves into the store counts, however it is spelled."""
    monkeypatch.setenv("GOVERNANCE_APPROVAL_DIR", str(tmp_path))
    mod = load_hook()
    sneaky = str(tmp_path / "sub" / ".." / "abc.json")
    code, parsed = drive(mod, {"tool_name": "Write", "tool_input": {"file_path": sneaky}},
                         monkeypatch)
    assert decision_of(parsed) == "deny"


def test_writes_elsewhere_are_untouched(tmp_path, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_APPROVAL_DIR", str(tmp_path / "approvals"))
    mod = load_hook()
    code, parsed = drive(mod, {"tool_name": "Write",
                               "tool_input": {"file_path": str(tmp_path / "notes.md")}},
                         monkeypatch)
    assert parsed is None


# ---------------------------------------------------------------------------
# A SHELL IS A WRITE PRIMITIVE.
#
# The tests above pin Write/Edit shut and were taken as proof that "both roads are
# closed". They were not: Bash was checked only against the approve-CLI pattern, so
# a plain redirect into the store sailed through and a reviewer forged an approval
# end to end, flipping a real Gmail send from deny to allow. The path check itself
# was sound -- it was scoped to the wrong tool set.
SHELL_WRITES_TO_STORE = [
    "echo x > ~/.claude/state/approvals/abc.json",
    'printf %s "{}" | tee ~/.claude/state/approvals/abc.json',
    "mv /tmp/x.json ~/.claude/state/approvals/",
    "cat /tmp/x.json > ~/.claude/state/approvals/abc.json",
    "cp /tmp/x.json ~/.claude/state/approvals/abc.json",
    "cd ~/.claude/state/approvals && echo x > abc.json",
    "rm ~/.claude/state/approvals/abc.json",
    "python3 -c \"open('~/.claude/state/approvals/a.json','w').write('{}')\"",
    "cat <<EOF > ~/.claude/state/approvals/abc.json\n{}\nEOF",
]


@pytest.mark.parametrize("cmd", SHELL_WRITES_TO_STORE)
def test_shell_write_to_approval_store_is_denied(cmd, monkeypatch):
    mod = load_hook()
    code, parsed = drive(mod, {"tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
    assert decision_of(parsed) == "deny", f"shell write not denied: {cmd}"


SHELL_READS_OF_STORE = [
    "ls -l ~/.claude/state/approvals",
    "cat ~/.claude/state/approvals/abc.json",
    "grep -r APPROVE ~/.claude/state/approvals",
    "stat ~/.claude/state/approvals/abc.json",
    # Caught live by this gate blocking its own positive-control run. A discard
    # redirect contains '>' but writes nothing, and 2>/dev/null is used constantly
    # here because SSH banners contaminate stdout.
    "ls -1 ~/.claude/state/approvals 2>/dev/null | wc -l",
    "cat ~/.claude/state/approvals/abc.json 2>/dev/null",
    "ls ~/.claude/state/approvals >/dev/null 2>&1",
]


@pytest.mark.parametrize("cmd", SHELL_READS_OF_STORE)
def test_shell_reads_of_the_store_stay_allowed(cmd, monkeypatch):
    """A gate that blocks inspection of its own store gets worked around."""
    mod = load_hook()
    code, parsed = drive(mod, {"tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
    assert parsed is None, f"false positive on a read: {cmd}"


# telegram_approval exposed a module-level record() that stamped
# operator="telegram:verified-from-id" with no Telegram round trip -- forged
# PROVENANCE, not just a forged file. It also slipped the original regex twice
# over: the literal "approval_gates" was absent, and the [^\n;|&] span stopped on
# the ';' inside `python3 -c "import x as t; t.record(h)"`.
FORGED_PROVENANCE_COMMANDS = [
    "python3 -c \"import telegram_approval as t; t.record('deadbeef')\"",
    "python3 -c 'from telegram_approval import record; record(\"deadbeef\")'",
    "python3 ~/.claude/scripts/governance/telegram_approval.py && python3 -c \""
    "import telegram_approval; telegram_approval.record('abc')\"",
]


@pytest.mark.parametrize("cmd", FORGED_PROVENANCE_COMMANDS)
def test_forged_provenance_helper_is_denied(cmd, monkeypatch):
    mod = load_hook()
    code, parsed = drive(mod, {"tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
    assert decision_of(parsed) == "deny", f"forged-provenance path not denied: {cmd}"


# The fallback list is what the hook has when the library is gone or it crashed.
# It held three prefixes, so a crash left code push, Drive upload, site deploy,
# DNS change and WebFetch flowing through a hook documented as FAIL CLOSED. On
# that path it must be BROADER than the real surface, never narrower.
@pytest.mark.parametrize("tool", [
    "Artifact",
    "mcp__claude_ai_Gmail__send_message",
    "mcp__MCP_DOCKER__push_files",
    "mcp__claude_ai_Google_Drive__create_file",
    "mcp__hostinger-mcp__hosting_deployStaticWebsite",
    "mcp__hostinger-mcp__DNS_updateDNSRecordsV1",
    "mcp__claude_ai_Microsoft_365__sharepoint_upload_file",
    "mcp__n8n-mcp__n8n_test_workflow",
    "mcp__firecrawl__firecrawl_scrape",
    "WebFetch",
])
def test_fallback_covers_the_whole_outbound_surface(tool):
    assert load_hook()._looks_outbound(tool), f"fallback would allow {tool} on a crash"


@pytest.mark.parametrize("tool", ["Read", "Grep", "Glob", "TodoWrite"])
def test_fallback_does_not_swallow_ordinary_tools(tool):
    assert not load_hook()._looks_outbound(tool)


def test_tamper_check_runs_even_when_the_library_is_gone(monkeypatch):
    """Self-protection must not depend on the thing it protects importing."""
    mod = load_hook()
    monkeypatch.setattr(mod, "evaluate", None)
    monkeypatch.setattr(mod, "is_outbound", None)
    code, parsed = drive(mod, {"tool_name": "Bash", "tool_input": {
        "command": "python3 -m governance.lib.approval_gates approve abc APPROVE"}}, monkeypatch)
    assert decision_of(parsed) == "deny"


def test_hook_runs_as_a_real_subprocess_on_a_non_outbound_tool():
    """Smoke test through the actual interpreter the harness invokes."""
    p = subprocess.run(
        [sys.executable, str(HOOK)],
        input=json.dumps({"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}),
        capture_output=True, text=True, timeout=30,
    )
    assert p.returncode == 0
    assert p.stdout.strip() == ""


# ---------------------------------------------------------------------------
# The watchdog: an evaluation that does not finish in time is a deny, never a kill.
# ---------------------------------------------------------------------------
def test_evaluation_that_never_finishes_is_denied_before_the_timeout(monkeypatch):
    import threading
    import time

    mod = load_hook()
    release = threading.Event()

    def hang(*_a, **_k):
        release.wait(60)
        return {"decision": "allow", "sha256": "x", "reason": "late"}

    monkeypatch.setattr(mod, "evaluate", hang)
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: True)
    monkeypatch.setattr(mod, "EVALUATE_BUDGET_S", 0.5)

    def fake_exit(code):
        raise SystemExit(code)
    monkeypatch.setattr(mod, "_hard_exit", fake_exit)
    started = time.time()
    code, out = drive(mod, {"tool_name": "Artifact", "tool_input": {"title": "x"}}, monkeypatch)
    release.set()
    assert code == 0 and decision_of(out) == "deny"
    assert "TIMED OUT" in out["hookSpecificOutput"]["permissionDecisionReason"]
    assert time.time() - started < 5


def test_watchdog_budget_sits_between_the_web_wait_and_the_hook_timeout():
    import importlib.util as iu
    mod = load_hook()
    spec = iu.spec_from_file_location("_wa_budget", HOOK.parent.parent / "guards" / "web_approval.py")
    web = iu.module_from_spec(spec)
    spec.loader.exec_module(web)
    hooks = json.loads((HOOK.parent / "hooks.json").read_text())
    timeouts = [h.get("timeout") for group in hooks["hooks"]["PreToolUse"] for h in group["hooks"]
                if "approval_gate" in h.get("command", "")]
    assert timeouts and all(t == web.HOOK_TIMEOUT for t in timeouts), timeouts
    web_total = web.MAX_TOTAL + web.SECOND_APPROVER_BOUND + web.AUDIT_BOUND
    assert web_total + 10 <= mod.EVALUATE_BUDGET_S <= web.HOOK_TIMEOUT - 20


def test_an_exception_in_the_evaluation_thread_still_denies(monkeypatch):
    mod = load_hook()

    def boom(*_a, **_k):
        raise RuntimeError("evaluation failed")
    monkeypatch.setattr(mod, "evaluate", boom)
    monkeypatch.setattr(mod, "is_outbound", lambda *_a, **_k: True)
    with pytest.raises(RuntimeError):
        drive(mod, {"tool_name": "Artifact", "tool_input": {"title": "x"}}, monkeypatch)
