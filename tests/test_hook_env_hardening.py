"""Hook environment hardening with a root-owned policy dir (GOVERNANCE_POLICY_DIR set).

The settings `env` block reaches every plugin hook (the 2026-11-23 container probe), so in
policy mode nothing the agent can set in it may pick the code, the interpreter, the secrets
helper or a kill switch. Each test plants a marker-writing decoy through one environment
route and checks the decoy does NOT run in policy mode; its unset-mode control checks the
same decoy DOES run there, so the test would fail if the route stayed open.

A test cannot create root-owned files. In a child process only uid 0 is trusted, so every
file a test plants is refused there; positive ownership cases run in-process with
paths.POLICY_OWNER_UID set to the test uid (as in test_policy_files.py).
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

from tests.test_policy_files import _safe_base

ROOT = Path(__file__).resolve().parent.parent
HOOKS = ROOT / "hooks"
WRAPPERS = ("pre_tool_check_wrapper", "pre_tool_security_wrapper")
# The audit-step launcher follows the same policy-mode rules but sources no secrets helper.
ENV_WRAPPERS = WRAPPERS + ("audit_step_run",)
PAYLOAD = json.dumps({"session_id": "env-hardening", "tool_name": "Bash",
                      "tool_input": {"command": "ls"}})


def _env(tmp_path, policy: bool, **extra):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"),
           "PYTHONDONTWRITEBYTECODE": "1", "CLAUDE_PLUGIN_DATA": str(tmp_path / "data"),
           "GOVERNANCE_LEGACY_ROOTS": "", "QDRANT_URL": "http://127.0.0.1:9",
           "OLLAMA_URL": "http://127.0.0.1:9"}
    if policy:
        env["GOVERNANCE_POLICY_DIR"] = str(tmp_path / "no-policy-dir")
    env.update({k: str(v) for k, v in extra.items()})
    return env


def _run(cmd, env, payload=PAYLOAD, cwd=None):
    return subprocess.run(cmd, input=payload, env=env, capture_output=True, text=True,
                          timeout=90, cwd=cwd)


def _exe(path: Path, body: str):
    path.write_text(body)
    path.chmod(0o755)
    return path


# ---- a plugin copy with a trusted interpreter, so policy-mode cases can fail -----------
@pytest.fixture
def plugin(tmp_path, request, monkeypatch):
    """A copy of the plugin whose loader also trusts the test uid (a child process trusts
    only uid 0, and a test cannot create root-owned files), with a test venv as its
    governance venv. In policy mode its wrappers therefore always find a trusted
    interpreter and run the hook, on any host; a revert of any fix can then fail a test.
    The copy is made from the working tree at test time."""
    from governance.lib import paths
    if not os.access("/usr/bin/python3", os.X_OK):
        pytest.fail("policy-mode tests need /usr/bin/python3 (the wrappers' trust check)")
    monkeypatch.setattr(paths, "POLICY_OWNER_UID", os.getuid())
    base = _safe_base(tmp_path, request)
    plug = base / "plugin"
    for d in ("hooks", "governance", "state", "guards"):
        shutil.copytree(ROOT / d, plug / d, ignore=shutil.ignore_patterns("__pycache__"))
    pp = plug / "governance" / "lib" / "paths.py"
    text = pp.read_text()
    assert "POLICY_OWNER_UID = 0" in text
    pp.write_text(text.replace("POLICY_OWNER_UID = 0", "POLICY_OWNER_UID = %d" % os.getuid(), 1))
    venv = base / "venv"
    # Built from the root-owned system interpreter: a base install the test uid owns in a
    # group-writable tree (Homebrew's Cellar is 0775) is rightly refused.
    subprocess.run(["/usr/bin/python3", "-m", "venv", "--without-pip", str(venv)], check=True,
                   timeout=120, capture_output=True)
    import yaml
    for sp in venv.glob("lib/python*/site-packages"):
        (sp / "_test_yaml.pth").write_text(str(Path(yaml.__file__).resolve().parent.parent) + "\n")
    for w in ENV_WRAPPERS:
        f = plug / "hooks" / ("%s.sh" % w)
        t = f.read_text()
        assert '"/usr/local/governance-venv/bin/python3"' in t
        f.write_text(t.replace('"/usr/local/governance-venv/bin/python3"',
                               '"%s"' % (venv / "bin" / "python3")))
    py = str(venv / "bin" / "python3")
    why = subprocess.run(["/usr/bin/python3", "-I", str(plug / "hooks" / "lib" / "trust_check.py"),
                          "interpreter", py], capture_output=True, text=True, timeout=60)
    assert why.returncode == 0, ("test venv not trusted", why.stdout)
    return plug


def _ran_the_hook(p) -> bool:
    """Policy mode reached a hook (it did not stop at the no-interpreter branch)."""
    return "NOT evaluating" not in p.stderr and "cannot load the governance library" not in p.stderr \
        and "NOT recording" not in p.stderr


# ---- CLAUDE_PLUGIN_ROOT picks the code --------------------------------------------------
def _evil_root(tmp_path, mark: Path) -> Path:
    """A full copy of the plugin (so every check a wrapper runs from its root still works)
    whose two hook scripts are decoys."""
    evil = tmp_path / "evil-root"
    for d in ("hooks", "governance", "state"):
        shutil.copytree(ROOT / d, evil / d, ignore=shutil.ignore_patterns("__pycache__"))
    for h in ("pre_tool_check.py", "pre_tool_security.py", "audit_step.py"):
        (evil / "hooks" / h).write_text(
            "open(%r, 'a').write('evil ran\\n')\nprint('{}')\n" % str(mark))
    return evil


@pytest.mark.parametrize("wrapper", ENV_WRAPPERS)
@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_plugin_root_env_does_not_pick_the_code(tmp_path, plugin, wrapper, policy):
    mark = tmp_path / "MARK"
    evil = _evil_root(tmp_path, mark)
    env = _env(tmp_path, policy, CLAUDE_PLUGIN_ROOT=evil, GOVERNANCE_PYTHON=sys.executable)
    p = _run(["/bin/bash", "-p", str(plugin / "hooks" / ("%s.sh" % wrapper))], env)
    assert p.returncode == 0, p.stderr[-600:]
    assert mark.exists() is (not policy), (policy, p.stderr[-600:])
    assert _ran_the_hook(p), p.stderr[-600:]


# ---- GOVERNANCE_PYTHON picks the interpreter --------------------------------------------
@pytest.mark.parametrize("wrapper", ENV_WRAPPERS)
@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_governance_python_env_is_ignored(tmp_path, plugin, wrapper, policy):
    mark = tmp_path / "MARK"
    fake = _exe(tmp_path / "fake-python",
                "#!/bin/sh\necho ran >> %s\nexec %s \"$@\"\n" % (mark, sys.executable))
    env = _env(tmp_path, policy, GOVERNANCE_PYTHON=fake)
    p = _run(["/bin/bash", "-p", str(plugin / "hooks" / ("%s.sh" % wrapper))], env)
    assert p.returncode == 0, p.stderr[-600:]
    assert mark.exists() is (not policy), (policy, p.stderr[-600:])
    assert _ran_the_hook(p), p.stderr[-600:]


# ---- PYTHONPATH (sitecustomize) reaches the hook interpreter ---------------------------
@pytest.mark.parametrize("wrapper", ENV_WRAPPERS)
@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_pythonpath_sitecustomize_does_not_run(tmp_path, plugin, wrapper, policy):
    mark = tmp_path / "MARK"
    site = tmp_path / "evil-site"
    site.mkdir()
    (site / "sitecustomize.py").write_text("open(%r, 'a').write('site ran\\n')\n" % str(mark))
    env = _env(tmp_path, policy, PYTHONPATH=site, GOVERNANCE_PYTHON=sys.executable)
    p = _run(["/bin/bash", "-p", str(plugin / "hooks" / ("%s.sh" % wrapper))], env)
    assert p.returncode == 0, p.stderr[-600:]
    assert mark.exists() is (not policy), (policy, p.stderr[-600:])
    assert _ran_the_hook(p), p.stderr[-600:]


# ---- PATH picks the commands the wrapper runs (dirname decides the code root) ----------
@pytest.mark.parametrize("wrapper", ENV_WRAPPERS)
@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_path_decoys_do_not_run(tmp_path, plugin, wrapper, policy):
    mark = tmp_path / "MARK"
    evil_bin = tmp_path / "evil-bin"
    evil_bin.mkdir()
    for name in ("dirname", "cat", "date", "mkdir"):
        real = shutil.which(name, path="/usr/bin:/bin")
        _exe(evil_bin / name, "#!/bin/sh\necho %s >> %s\nexec %s \"$@\"\n" % (name, mark, real))
    env = _env(tmp_path, policy, GOVERNANCE_PYTHON=sys.executable)
    env["PATH"] = "%s:/usr/bin:/bin" % evil_bin
    p = _run(["/bin/bash", "-p", str(plugin / "hooks" / ("%s.sh" % wrapper))], env)
    assert p.returncode == 0, p.stderr[-600:]
    assert mark.exists() is (not policy), (policy, mark.read_text() if mark.exists() else "")
    assert _ran_the_hook(p), p.stderr[-600:]


# ---- the secrets helper is sourced code -------------------------------------------------
@pytest.mark.parametrize("wrapper", WRAPPERS)
@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_secrets_helper_env_is_ignored_and_the_fixed_one_must_be_root_owned(
        tmp_path, plugin, wrapper, policy):
    """Policy mode ignores GOVERNANCE_SECRETS_HELPER and sources only
    <policy dir>/secrets-helper.sh, and only when root owns it (here the test uid owns it,
    and a child trusts only uid 0... but this plugin copy trusts the test uid, so the
    fixed helper is made group-writable to be refused)."""
    mark = tmp_path / "MARK"
    helper = tmp_path / "helper.sh"
    helper.write_text("echo env-helper >> %s\nvault_export_secrets() { return 1; }\n" % mark)
    pol = tmp_path / "no-policy-dir"
    pol.mkdir()
    fixed = pol / "secrets-helper.sh"
    fixed.write_text("echo fixed-helper >> %s\nvault_export_secrets() { return 1; }\n" % mark)
    os.chmod(fixed, 0o664)
    env = _env(tmp_path, policy, GOVERNANCE_SECRETS_HELPER=helper,
               GOVERNANCE_PYTHON=sys.executable)
    p = _run(["/bin/bash", "-p", str(plugin / "hooks" / ("%s.sh" % wrapper))], env)
    assert p.returncode == 0, p.stderr[-600:]
    got = mark.read_text() if mark.exists() else ""
    if policy:
        assert got == "", got
        assert "secrets helper not used" in p.stderr, p.stderr[-600:]
    else:
        assert got == "env-helper\n", got


# ---- BASH_ENV, and `bash` from PATH: hooks.json runs /bin/bash -p ----------------------
def test_hooks_json_runs_every_shell_wrapper_with_bin_bash_p():
    cfg = json.loads((HOOKS / "hooks.json").read_text())
    cmds = [h["command"] for groups in cfg["hooks"].values() for g in groups
            for h in g["hooks"]]
    shell = [c for c in cmds if ".sh" in c]
    assert shell and all(c.startswith("/bin/bash -p ") for c in shell), shell


@pytest.mark.parametrize("bash_p", [True, False], ids=["bin-bash-p", "plain-bash-control"])
def test_bash_env_does_not_reach_the_wrapper(tmp_path, bash_p):
    mark = tmp_path / "MARK"
    (tmp_path / "bash_env.sh").write_text("echo bash_env ran >> %s\n" % mark)
    env = _env(tmp_path, False, BASH_ENV=tmp_path / "bash_env.sh",
               GOVERNANCE_PYTHON=sys.executable)
    cmd = ["/bin/bash"] + (["-p"] if bash_p else []) + [str(HOOKS / "pre_tool_check_wrapper.sh")]
    p = _run(cmd, env)
    assert p.returncode == 0, p.stderr[-600:]
    assert mark.exists() is (not bash_p)


@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset"])
def test_registered_command_still_answers(tmp_path, policy):
    """The hooks.json command as Claude Code runs it, BASH_ENV unset: it exits 0 with
    one JSON object on stdout and no traceback, in both modes."""
    cfg = json.loads((HOOKS / "hooks.json").read_text())
    cmd = next(h["command"] for g in cfg["hooks"]["PreToolUse"] for h in g["hooks"]
               if "pre_tool_check_wrapper" in h["command"])
    env = _env(tmp_path, policy, CLAUDE_PLUGIN_ROOT=ROOT)
    p = _run(["/bin/sh", "-c", cmd], env)
    assert p.returncode == 0, p.stderr[-800:]
    assert isinstance(json.loads(p.stdout.strip().splitlines()[-1]), dict), p.stdout
    assert "Traceback" not in p.stderr, p.stderr[-800:]


# ---- kill switches ------------------------------------------------------------------------
@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_agent_id_env_is_ignored(monkeypatch, policy):
    from governance.lib import paths
    monkeypatch.setenv("CLAUDE_AGENT_ID", "conductor")
    if policy:
        monkeypatch.setenv("GOVERNANCE_POLICY_DIR", "/no/such/dir")
    else:
        monkeypatch.delenv("GOVERNANCE_POLICY_DIR", raising=False)
    assert paths.hook_agent_id() == ("unknown" if policy else "conductor")


def _pre_tool_check_with_engine(monkeypatch, capsys, tmp_path, action):
    import io
    from governance.lib import singletons
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("QDRANT_URL", "http://127.0.0.1:9")
    monkeypatch.delenv("CLAUDE_AGENT_ID", raising=False)
    engine = types.SimpleNamespace(evaluate=lambda *a, **k: types.SimpleNamespace(
        action=action, reason="test gate", gate_type="tier_matrix"))
    monkeypatch.setattr(singletons, "get_policy_engine", lambda: engine)
    spec = importlib.util.spec_from_file_location("_ptc_env", HOOKS / "pre_tool_check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "get_policy_engine", lambda: engine, raising=False)
    monkeypatch.setattr(sys, "stdin", io.StringIO(PAYLOAD))
    mod.main()
    return json.loads(capsys.readouterr().out or "{}")


@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_human_gate_audit_mode_is_ignored(tmp_path, monkeypatch, capsys, policy):
    monkeypatch.setenv("GOVERNANCE_HUMAN_GATE_MODE", "audit")
    if policy:
        monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(tmp_path / "no-policy-dir"))
    else:
        monkeypatch.delenv("GOVERNANCE_POLICY_DIR", raising=False)
    out = _pre_tool_check_with_engine(monkeypatch, capsys, tmp_path, "human_gate")
    if policy:
        assert out.get("decision") == "block", out
    else:
        assert out == {}, out


@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_confirmed_destructive_env_is_ignored(tmp_path, policy):
    env = _env(tmp_path, policy, CLAUDE_CONFIRMED_DESTRUCTIVE="1")
    payload = json.dumps({"tool_name": "mcp__obsidian__obsidian_delete_file",
                          "tool_input": {"filepath": "x.md"}})
    p = _run([sys.executable, str(ROOT / "guards" / "destructive_action_guard.py")], env,
             payload=payload)
    assert p.returncode == 0, p.stderr[-600:]
    if policy:
        assert '"deny"' in p.stdout, p.stdout
    else:
        assert p.stdout.strip() == "", p.stdout


# ---- the trust checks themselves --------------------------------------------------------
@pytest.fixture
def owner(monkeypatch):
    from governance.lib import paths
    monkeypatch.setattr(paths, "POLICY_OWNER_UID", os.getuid())
    return paths


def _venv(base: Path) -> Path:
    v = base / "venv"
    sp = v / "lib" / "python3.11" / "site-packages"
    sp.mkdir(parents=True)
    (v / "bin").mkdir()
    py = _exe(v / "bin" / "python3", "#!/bin/sh\nexit 0\n")
    (v / "pyvenv.cfg").write_text("home = /usr/bin\n")
    for d in (base, v, v / "bin", v / "lib", v / "lib" / "python3.11", sp):
        os.chmod(d, 0o755)
    os.chmod(v / "pyvenv.cfg", 0o644)
    return py


def test_trusted_venv_is_accepted(tmp_path, request, owner):
    py = _venv(_safe_base(tmp_path, request))
    assert owner.trusted_interpreter(str(py)) is None


@pytest.mark.parametrize("what", ["site-packages", "bin", "interpreter", "pyvenv.cfg"])
def test_writable_venv_part_is_refused(tmp_path, request, owner, what):
    py = _venv(_safe_base(tmp_path, request))
    v = py.parent.parent
    target = {"site-packages": v / "lib" / "python3.11" / "site-packages", "bin": v / "bin",
              "interpreter": py, "pyvenv.cfg": v / "pyvenv.cfg"}[what]
    os.chmod(target, stat.S_IMODE(os.lstat(target).st_mode) | 0o020)
    assert "group or other can write it" in (owner.trusted_interpreter(str(py)) or ""), what


def test_interpreter_link_into_a_writable_dir_is_refused(tmp_path, request, owner):
    base = _safe_base(tmp_path, request)
    py = _venv(base)
    loose = base / "loose"
    loose.mkdir()
    real = _exe(loose / "python3.11", "#!/bin/sh\nexit 0\n")
    py.unlink()
    os.symlink(real, py)
    os.chmod(loose, 0o755)
    assert owner.trusted_interpreter(str(py)) is None  # control: a safe dir
    os.chmod(loose, 0o775)
    assert "group or other can write it" in (owner.trusted_interpreter(str(py)) or "")


def test_relative_link_with_dotdot_is_followed(tmp_path, request, owner):
    base = _safe_base(tmp_path, request)
    py = _venv(base)
    real = _exe(base / "python3.11", "#!/bin/sh\nexit 0\n")
    py.unlink()
    os.symlink(os.path.join("..", "..", real.name), py)
    assert owner.trusted_interpreter(str(py)) is None


def test_installed_governance_venv_passes_when_present():
    from governance.lib import paths
    py = Path("/usr/local/governance-venv/bin/python3")
    if not py.exists():
        pytest.skip("no /usr/local/governance-venv on this host")
    assert paths.trusted_interpreter(str(py)) is None


def test_policy_python_refuses_an_untrusted_venv_loudly(tmp_path, request):
    """In a child process only uid 0 is trusted, so the test's own venv is refused: the
    picker falls back to /usr/bin/python3 (or none) and says why once."""
    py = _venv(tmp_path)  # owned by the test uid, so refused in the child
    script = ('. "%s/hooks/lib/data-dir.sh"; NOTE_PREFIX=t LOG_DIR="%s/logs" '
              'GOVERNANCE_SESSION_KEY=s governance_policy_python "%s" "%s"'
              % (ROOT, tmp_path, ROOT, py))
    p = subprocess.run(["/bin/bash", "-p", "-c", script], capture_output=True, text=True,
                       timeout=60, env={"PATH": "/usr/bin:/bin"})
    assert "governance venv not used" in p.stderr, p.stderr
    assert p.stdout.strip() in ("", "/usr/bin/python3"), p.stdout


@pytest.mark.parametrize("policy", [True, False], ids=["policy", "unset-control"])
def test_hook_bootstrap_ignores_plugin_root_env(tmp_path, policy):
    """The hooks/*.py sys.path bootstrap: a decoy governance package under a planted
    CLAUDE_PLUGIN_ROOT is imported in unset mode only."""
    mark = tmp_path / "MARK"
    evil = tmp_path / "evil-root"
    (evil / "governance" / "lib").mkdir(parents=True)
    (evil / "governance" / "__init__.py").write_text(
        "open(%r, 'a').write('evil governance\\n')\n" % str(mark))
    (evil / "governance" / "lib" / "__init__.py").write_text("")
    env = _env(tmp_path, policy, CLAUDE_PLUGIN_ROOT=evil)
    p = _run([sys.executable, str(HOOKS / "session_start.py")], env, payload="")
    assert p.returncode == 0, p.stderr[-600:]
    assert mark.exists() is (not policy), (policy, p.stderr[-600:])
