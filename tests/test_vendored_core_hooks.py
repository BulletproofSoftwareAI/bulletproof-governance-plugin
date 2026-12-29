"""The hooks that are not started by guards/plugin_guard.py decide with bulletproof-core too:
the install gate, the session-collision guard, the approval gate and the policy engine step
of hooks/pre_tool_check.py.

Each sample runs three times, with the same input and its own empty home:
  * as shipped: the vendored core decides, without a fallback note;
  * with a core that cannot be loaded (a file that differs from its pin);
  * with a core that loads and then breaks (its entry raises). That the note says "did not
    decide" also shows that the core's entry is what the hook calls.
In the last two the hook's own code decides. All three must give the same answer.
tests/test_vendored_core.py covers the vendored copy itself and the guards the launcher runs.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INTERPRETERS = [sys.executable] + [p for p in (os.environ.get("PYTHON39"),) if p]
ENTRY = "bulletproof_core/adapters/claude_code_hook.py"
ENGINE = "bulletproof_core/policies/policy_engine.py"
HOOKS = {
    "install_gate": "guards/install_gate_guard.py",
    "session_collision": "guards/session_collision_guard.py",
    "approval_gate": "hooks/approval_gate_hook.py",
    "policy_engine": "hooks/pre_tool_check.py",
}


@pytest.fixture(scope="module")
def plugins(tmp_path_factory):
    """Copies of the plugin: as shipped, with an unloadable core, with a core that breaks."""
    base = tmp_path_factory.mktemp("plugins")
    out = {}
    for kind in ("shipped", "unloadable", "breaks"):
        dst = out[kind] = base / kind
        for part in ("guards", "hooks", "governance", "state"):
            shutil.copytree(ROOT / part, dst / part,
                            ignore=shutil.ignore_patterns("__pycache__", "tests"))
        if kind == "shipped":
            continue
        vendor = dst / "guards" / "_vendor"
        record = json.loads((vendor / "VENDORED.json").read_text(encoding="utf-8"))
        for rel, broken in ((ENTRY, "\ndef main(argv):\n    raise RuntimeError('broken')\n"),
                            (ENGINE, "\ndef decide(*args, **kwargs):\n    raise RuntimeError('broken')\n")):
            path = vendor / rel
            path.write_text(path.read_text(encoding="utf-8") + broken, encoding="utf-8")
            if kind == "breaks":
                record["files"][rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        (vendor / "VENDORED.json").write_text(json.dumps(record), encoding="utf-8")
    return out


def _run(python, script, raw, home, extra=None):
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8",
           "CLAUDE_PLUGIN_DATA": str(home / "data"), "QDRANT_URL": "http://127.0.0.1:9"}
    env.update(extra or {})
    command = script if isinstance(script, list) else [python, "-I", "-X", "utf8", str(script)]
    p = subprocess.run(command, input=raw, capture_output=True, timeout=60, env=env, cwd=str(home))
    return p.returncode, p.stdout.decode("utf-8"), p.stderr.decode("utf-8", "replace")


def _call(tool, tool_input, home, event="PreToolUse", session="one"):
    return json.dumps({"session_id": session, "hook_event_name": event, "cwd": str(home),
                       "tool_name": tool, "tool_input": tool_input}).encode("utf-8")


# (id, tool, input, extra environment, expected: "pass", "deny" or "exit2")
SAMPLES = {
    "install_gate": [
        ("harmless", "Bash", {"command": "ls -la"}, {}, "pass"),
        ("install", "Bash", {"command": "pip install requests"}, {}, "deny"),
        ("other tool", "Read", {"file_path": "/w/a"}, {}, "pass"),
        ("not json", None, b"{not json", {}, "exit2"),
    ],
    "approval_gate": [
        ("harmless", "Read", {"file_path": "/w/a"}, {}, "pass"),
        ("outbound", "Artifact", {"content": "hello"}, {}, "deny"),
        ("tool the gate does not list", "mcp__x__send_message", {"text": "hello"}, {}, "pass"),
        ("own approval", "Write", {"file_path": "~/.claude/state/approvals/x", "content": "y"},
         {}, "deny"),
    ],
    "policy_engine": [
        ("top level", "Read", {"file_path": "/w/a"}, {}, "pass"),
        ("agent without a manifest", "Bash", {"command": "ls"}, {"CLAUDE_AGENT_ID": "nobody"}, "deny"),
        ("human gate", "Bash", {"command": "ls"}, {"GOVERNANCE_MANIFESTS_DIR": "HOME/manifests"}, "deny"),
        ("human gate, audit mode", "Bash", {"command": "ls"},
         {"GOVERNANCE_MANIFESTS_DIR": "HOME/manifests", "GOVERNANCE_HUMAN_GATE_MODE": "audit"}, "pass"),
    ],
}


def _outcome(code, out):
    if code == 2:
        return "exit2"
    assert code == 0, (code, out)
    answer = json.loads(out) if out.strip() else {}
    if answer.get("decision") == "block":
        return "deny"
    return answer.get("hookSpecificOutput", {}).get("permissionDecision") or "pass"


def _check_note(kind, err):
    assert "Traceback" not in err, err
    assert ("could not be loaded" in err) is (kind == "unloadable"), err
    assert ("did not decide" in err) is (kind == "breaks"), err


@pytest.mark.parametrize("python", INTERPRETERS)
@pytest.mark.parametrize("hook,sample", [(h, s) for h in SAMPLES for s in SAMPLES[h]],
                         ids=["%s-%s" % (h, s[0]) for h in SAMPLES for s in SAMPLES[h]])
def test_the_core_and_the_hook_s_own_code_give_the_same_answer(plugins, tmp_path, python, hook, sample):
    _id, tool, tool_input, extra, expected = sample
    answers = {}
    for kind, plugin in plugins.items():
        home = tmp_path / "home"          # the same path each time: answers may name it
        if home.exists():
            home.rename(tmp_path / ("done-%d" % len(answers)))
        home.mkdir()
        # A manifest that needs a human, for the samples that point at it.
        (home / "manifests").mkdir()
        shipped = (plugin / "state" / "manifests" / "unknown.yaml").read_text(encoding="utf-8")
        assert shipped.count("human_required: false") == 1
        (home / "manifests" / "unknown.yaml").write_text(
            shipped.replace("human_required: false", "human_required: true"), encoding="utf-8")
        raw = tool_input if tool is None else _call(tool, tool_input, home)
        code, out, err = _run(python, plugin / HOOKS[hook], raw, home,
                              {k: v.replace("HOME", str(home)) for k, v in extra.items()})
        # Input that is not JSON is not handed to the core, so a core that breaks is not noticed.
        _check_note("shipped" if tool is None and kind == "breaks" else kind, err)
        assert _outcome(code, out) == expected, (kind, code, out, err)
        answers[kind] = out.replace(str(plugin), "PLUGIN")
    assert answers["shipped"] == answers["unloadable"] == answers["breaks"]


@pytest.mark.parametrize("python", INTERPRETERS)
def test_input_that_breaks_the_core_and_the_engine_ends_as_before(plugins, tmp_path, python):
    """A tool name that is a number: the engine raises, as it did before it had a core. No
    note claims that the engine decided."""
    code, out, err = _run(python, plugins["shipped"] / HOOKS["policy_engine"],
                          _call(7, {"command": "ls"}, tmp_path), tmp_path)
    assert (code, out) == (0, "{}\n"), err
    assert "TypeError" in err and "did not decide" not in err, err


@pytest.mark.parametrize("python", INTERPRETERS)
@pytest.mark.parametrize("kind", ["shipped", "unloadable", "breaks"])
def test_the_session_collision_guard_sees_the_other_session_s_write(plugins, tmp_path, python, kind):
    script = plugins[kind] / HOOKS["session_collision"]
    target = tmp_path / "shared.txt"
    target.write_text("original\n")
    enforce = {"SESSION_COLLISION_ENFORCE": "1", "SESSION_COLLISION_STATE": str(tmp_path / "state")}

    def step(event, tool, session):
        raw = _call(tool, {"file_path": str(target), "content": "x"}, tmp_path, event, session)
        code, out, err = _run(python, script, raw, tmp_path, enforce)
        _check_note(kind, err)
        return _outcome(code, out)

    assert step("PostToolUse", "Read", "one") == "pass"
    assert step("PreToolUse", "Write", "one") == "pass"      # unchanged since it was read
    assert step("PreToolUse", "Write", "two") == "deny"      # "one" is writing it
    target.write_text("rewritten by someone else, longer\n")
    assert step("PreToolUse", "Write", "one") == "deny"      # changed since it was read


# ------------------------------------------------ the approval gate's launcher --
def _gate_run(hook, tmp_path, tool):
    payload = _call(tool, {"file_path": "x"}, tmp_path)
    return _run(None, ["/bin/bash", "-p", str(ROOT / "hooks" / "approval_gate_run.sh"), str(hook)],
                payload, tmp_path)


def test_the_approval_launcher_passes_a_block_on_as_a_block(tmp_path):
    """The core's exit 2 is a decision. A tool whose name does not look outbound shows it:
    decided again by name, the call would pass."""
    hook = tmp_path / "hook.py"
    hook.write_text("import sys\nsys.stderr.write('the reason')\nsys.exit(2)\n")
    assert _gate_run(hook, tmp_path, "Write") == (2, "", "the reason")


def test_any_other_exit_status_is_still_a_crash(tmp_path):
    hook = tmp_path / "hook.py"
    hook.write_text("import sys\nsys.exit(3)\n")
    code, out, _err = _gate_run(hook, tmp_path, "Write")
    assert (code, _outcome(code, out)) == (0, "pass")
    code, out, _err = _gate_run(hook, tmp_path, "Artifact")
    assert (code, _outcome(code, out)) == (0, "deny")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_a_hook_that_cannot_be_read_is_not_a_decision(tmp_path):
    """Python ends with 2 there, the status of a block."""
    hook = tmp_path / "hook.py"
    hook.write_text("print('never run')\n")
    hook.chmod(0)
    code, out, _err = _gate_run(hook, tmp_path, "Write")
    assert (code, _outcome(code, out)) == (0, "pass")
    code, out, _err = _gate_run(hook, tmp_path, "Artifact")
    assert (code, _outcome(code, out)) == (0, "deny")


PROBE = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("gate_hook", sys.argv[1])
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)
asked = []
if sys.argv[2] == "home":
    def no_home():
        raise RuntimeError("no home directory")
    hook._shared_copy_installed = no_home
    print(hook._load_core())
else:
    hook._channel_configured = lambda: asked.append(1) or sys.argv[2] == "yes"
    assert hook._load_core() is not None
    before = len(asked)
    from bulletproof_core import policies
    print(before, type(policies.get_policy("approval_gate").approver).__name__, len(asked))
"""


@pytest.mark.parametrize("python", INTERPRETERS)
@pytest.mark.parametrize("case,expected", [("yes", "0 _GovernanceChannel 1"),
                                           ("no", "0 NoneType 1"), ("home", "None")])
def test_the_approval_channel_is_looked_for_only_when_asked(tmp_path, python, case, expected):
    """Loading the core does not look for it: that happens inside the core's time limit. A
    home directory that cannot be named leaves the decision to the hook's own code."""
    code, out, err = _run(None, [python, "-I", "-c", PROBE,
                                 str(ROOT / "hooks" / "approval_gate_hook.py"), case], b"", tmp_path)
    assert (code, out.strip()) == (0, expected), err
    assert ("could not be loaded" in err) is (case == "home"), err


# ------------------------------------ the launcher's record of what a child curates --
class _Curation:
    """Stands in for the core policy: it says what is worth a line in the review log."""

    def curation_audit_record(self, tool, tool_input):
        if tool != "curate":
            return None
        return {"tool": tool, "memory_ids": [tool_input["id"]], "query": None}


@pytest.fixture()
def launcher(tmp_path, monkeypatch):
    import importlib.util
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CLAUDE_REMEMBER_CHILD", "1")
    monkeypatch.setenv("CLAUDE_REMEMBER_PARENT_SESSION", "parent")
    spec = importlib.util.spec_from_file_location("_launcher", ROOT / "guards" / "plugin_guard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, tmp_path / ".claude" / "state" / "memory-forget-review.jsonl"


def test_a_child_session_s_curation_is_recorded(launcher):
    mod, log = launcher
    mod._record_child_curation(_Curation(), json.dumps({"tool_name": "curate", "tool_input": {"id": "m1"}}))
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [(r["tool"], r["memory_ids"], r["session_id"]) for r in rows] == [("curate", ["m1"], "parent")]
    assert log.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("raw,child", [
    ('{"tool_name": "curate", "tool_input": {"id": "m1"}}', ""),     # not a child session
    ('{"tool_name": "Bash", "tool_input": {"command": "ls"}}', "1"),
    ('{"tool_name": "other", "tool_input": {}}', "1"),
    ('{"tool_name": "curate", "tool_input": {}}', "1"),              # the policy raises
    ("{not json", "1"),
])
def test_nothing_else_is_recorded_and_nothing_raises(launcher, monkeypatch, raw, child):
    mod, log = launcher
    monkeypatch.setenv("CLAUDE_REMEMBER_CHILD", child)
    mod._record_child_curation(_Curation(), raw)
    assert not log.exists()


@pytest.mark.parametrize("python", INTERPRETERS)
@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit", "NotebookEdit"])
def test_the_session_s_own_edit_is_not_somebody_else_s(plugins, tmp_path, python, tool):
    """Read, edit, edit again: silent. After a foreign write: the same refusal and the same
    log line from the core as from the guard's own code."""
    said, logged = {}, {}
    for kind in ("shipped", "unloadable", "breaks"):
        target, state = tmp_path / "own.txt", tmp_path / ("state-" + kind)
        target.write_text("original\n")
        enforce = {"SESSION_COLLISION_ENFORCE": "1", "SESSION_COLLISION_STATE": str(state)}

        def step(event, name):
            raw = _call(name, {"notebook_path" if name == "NotebookEdit" else "file_path": str(target)},
                        tmp_path, event)
            code, out, err = _run(python, plugins[kind] / HOOKS["session_collision"], raw,
                                  tmp_path, enforce)
            assert "Traceback" not in err, err
            return _outcome(code, out), out

        assert step("PostToolUse", "Read")[0] == "pass"
        assert step("PreToolUse", tool)[0] == "pass"
        target.write_text("my own first edit, longer\n")
        assert step("PostToolUse", tool)[0] == "pass"
        assert step("PreToolUse", tool) == ("pass", ""), kind
        assert not (state / "shadow.jsonl").exists(), kind
        target.write_text("and then somebody else wrote it, longer still\n")
        verdict, out = step("PreToolUse", tool)
        assert verdict == "deny", kind
        age = re.compile(r"\b\d+s ago")
        said[kind] = age.sub("Ns ago", out)
        row = json.loads((state / "shadow.jsonl").read_text())
        logged[kind] = [age.sub("Ns ago", f) for f in row["findings"]]
    assert "a background job or a shell command wrote it" in said["shipped"]
    assert said["shipped"] == said["unloadable"] == said["breaks"]
    assert logged["shipped"] == logged["unloadable"] == logged["breaks"]
