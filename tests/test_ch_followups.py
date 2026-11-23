"""Code Hardener follow-ups after #30 (lane 5 triage of 7a1abef, coordinator ruling).

- security_config: a config or allowlist YAML that cannot be loaded logs a warning that
  names the file, and never its content (sec-llm.md idx 929).
- self_kill_guard: ps is called by absolute path, so PATH cannot pick the ancestor chain
  the guard decides on (sec-lint.md B607, idx 3216).
- hook_env_wrap.validate_transform and outbound_surface's tier check still refuse under
  python -O, which strips assert statements (sec-lint.md B101, idx 3175-3179, 3220).
"""
from __future__ import annotations

import ast
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_config(monkeypatch, path):
    monkeypatch.setenv("SECURITY_CONFIG_PATH", str(path))
    from governance.lib.security import security_config

    return security_config.load_security_config()


def test_unreadable_security_config_logs_the_file_not_its_content(monkeypatch, tmp_path, caplog):
    bad = tmp_path / "security-config.yaml"
    bad.write_text("guardian:\n  notify_webhook: https://hooks.example/T0K3N-in-file\n  : [\n")
    with caplog.at_level(logging.WARNING, logger="governance.security.security_config"):
        cfg = _load_config(monkeypatch, bad)
    msgs = [r.getMessage() for r in caplog.records if r.name == "governance.security.security_config"]
    assert len(msgs) == 1, msgs
    assert str(bad) in msgs[0] and "using defaults" in msgs[0]
    assert "T0K3N" not in msgs[0] and "hooks.example" not in msgs[0]
    assert cfg.host_allowlist == []


def test_unreadable_host_allowlist_logs_the_file(monkeypatch, tmp_path, caplog):
    cfg_file = tmp_path / "security-config.yaml"
    cfg_file.write_text("host_allowlist_path: hosts.yaml\n")
    (tmp_path / "hosts.yaml").write_text("allowed_hosts: [a, b\n")
    with caplog.at_level(logging.WARNING, logger="governance.security.security_config"):
        cfg = _load_config(monkeypatch, cfg_file)
    msgs = [r.getMessage() for r in caplog.records if r.name == "governance.security.security_config"]
    assert len(msgs) == 1 and "'hosts.yaml'" in msgs[0] and str(cfg_file) in msgs[0], msgs
    assert cfg.host_allowlist == []


def test_readable_security_config_logs_nothing(monkeypatch, tmp_path, caplog):
    good = tmp_path / "security-config.yaml"
    good.write_text("dashboard_port: 8101\n")
    with caplog.at_level(logging.WARNING, logger="governance.security.security_config"):
        _load_config(monkeypatch, good)
    assert not [r for r in caplog.records if r.name == "governance.security.security_config"]


@pytest.mark.parametrize("value", ["123", "true", "[a, b]", "{x: 1}"])
def test_non_string_allowlist_path_is_logged_not_raised(monkeypatch, tmp_path, caplog, value):
    cfg_file = tmp_path / "security-config.yaml"
    cfg_file.write_text("host_allowlist_path: %s\n" % value)
    with caplog.at_level(logging.WARNING, logger="governance.security.security_config"):
        cfg = _load_config(monkeypatch, cfg_file)
    assert cfg.host_allowlist == []
    msgs = [r.getMessage() for r in caplog.records if r.name == "governance.security.security_config"]
    assert len(msgs) == 1 and "allowlist is empty" in msgs[0], msgs


@pytest.mark.parametrize("hosts", ['"example.com"', "null", "[a, 1]", "{a: 1}"])
def test_allowed_hosts_must_be_a_list_of_strings(monkeypatch, tmp_path, caplog, hosts):
    cfg_file = tmp_path / "security-config.yaml"
    cfg_file.write_text("host_allowlist_path: hosts.yaml\n")
    (tmp_path / "hosts.yaml").write_text("allowed_hosts: %s\n" % hosts)
    with caplog.at_level(logging.WARNING, logger="governance.security.security_config"):
        cfg = _load_config(monkeypatch, cfg_file)
    assert cfg.host_allowlist == []
    msgs = [r.getMessage() for r in caplog.records if r.name == "governance.security.security_config"]
    assert len(msgs) == 1 and "not a list of strings" in msgs[0], msgs


def test_allowed_hosts_list_is_kept(monkeypatch, tmp_path):
    cfg_file = tmp_path / "security-config.yaml"
    cfg_file.write_text("host_allowlist_path: hosts.yaml\n")
    (tmp_path / "hosts.yaml").write_text("allowed_hosts: [a.example, b.example]\n")
    assert _load_config(monkeypatch, cfg_file).host_allowlist == ["a.example", "b.example"]


@pytest.mark.parametrize("body", ["- a\n- b\n", "just a string\n", "42\n"])
def test_config_that_is_not_a_mapping_uses_defaults(monkeypatch, tmp_path, caplog, body):
    cfg_file = tmp_path / "security-config.yaml"
    cfg_file.write_text(body)
    with caplog.at_level(logging.WARNING, logger="governance.security.security_config"):
        cfg = _load_config(monkeypatch, cfg_file)
    assert cfg.host_allowlist == []
    msgs = [r.getMessage() for r in caplog.records if r.name == "governance.security.security_config"]
    assert len(msgs) == 1 and "not a mapping" in msgs[0], msgs


def test_self_kill_guard_runs_ps_by_absolute_path():
    src = (ROOT / "guards" / "self_kill_guard.py").read_text()
    tree = ast.parse(src)
    argv0 = [c.args[0].elts[0] for c in ast.walk(tree)
             if isinstance(c, ast.Call) and getattr(c.func, "attr", "") == "run"
             and c.args and isinstance(c.args[0], ast.List) and c.args[0].elts]
    assert len(argv0) == 1 and isinstance(argv0[0], ast.Name) and argv0[0].id == "_PS", argv0
    sys.path.insert(0, str(ROOT / "guards"))
    try:
        import self_kill_guard
    finally:
        sys.path.pop(0)
    assert self_kill_guard._PS in ("/bin/ps", "/usr/bin/ps")
    assert os.path.isabs(self_kill_guard._PS)


def _run_optimized(code):
    env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-O", "-c", code], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=60)


def test_validate_transform_refuses_under_python_O():
    code = """
import json, sys
sys.path.insert(0, "scripts/tests"); sys.path.insert(0, "scripts")
import hook_env_wrap as W
from test_hook_env_wrap import OLD, profile
doc = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": OLD + "/usr/bin/true"}]}]}}
new = W.transform_settings(doc, profile())
cases = []
bad = json.loads(json.dumps(new)); bad["env"]["PATH"] = "/tmp"; cases.append(bad)
bad = json.loads(json.dumps(new)); bad["hooks"]["Stop"][0]["matcher"] = "x"; cases.append(bad)
bad = json.loads(json.dumps(new)); bad["hooks"]["Stop"][0]["hooks"][0]["command"] += " ; /usr/bin/true"; cases.append(bad)
refused = 0
for b in cases:
    try:
        W.validate_transform(doc, b, profile())
    except AssertionError:
        refused += 1
# The last two checks run on the wrapped inner command; reach each one alone by making
# the earlier checks pass (unwrap/wrap as identity, nothing else changed).
W.unwrap = lambda c, prof: c
W.wrap = lambda c, prof: c
W.unwrap_inner = lambda c: c
W.restore_inner = lambda c, prof: c
W.is_governance = lambda c, prof: True
gate = W.RELOCATED_GATES[0]
prof = profile()
for cmd in ("/usr/bin/python3 /x/not-launched.py",  # governance command not via launcher
            prof.launcher + " " + prof.uscripts + "/" + gate):  # relocated gate from user dir
    d = {"env": dict(W.ENV_PINS), "hooks": {"Stop": [{"hooks": [{"type": "command", "command": cmd}]}]}}
    o = {"hooks": d["hooks"]}
    cases.append(d)
    try:
        W.validate_transform(o, d, prof)
    except AssertionError:
        refused += 1
# "not in canonical wrapped form": unwrap succeeds but wrapping it again differs.
W.unwrap = lambda c, prof: c.rstrip()
d = {"env": dict(W.ENV_PINS), "hooks": {"Stop": [{"hooks": [{"type": "command",
                                                             "command": prof.launcher + " x "}]}]}}
cases.append(d)
try:
    W.validate_transform({"hooks": {"Stop": [{"hooks": [{"type": "command",
                                                         "command": prof.launcher + " x"}]}]}}, d, prof)
except AssertionError as e:
    refused += "canonical" in str(e)
print("optimize=%d refused=%d/%d" % (sys.flags.optimize, refused, len(cases)))
"""
    r = _run_optimized(code)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "optimize=1 refused=6/6", r.stdout + r.stderr


def test_outbound_surface_tier_check_survives_python_O():
    """With a category left out of every tier, the import must still fail under -O."""
    src = (ROOT / "guards" / "outbound_surface.py").read_text()
    marker = "_ALL_TIERED = set(TIER_ENFORCE) | set(TIER_OBSERVE)"
    assert src.count(marker) == 1
    broken = src.replace(marker, marker + "\n_ALL_TIERED = set(list(_ALL_TIERED)[1:])", 1)
    code = "import sys; src = sys.stdin.read()\ntry:\n    exec(compile(src, 'outbound_surface.py', 'exec'), {'__name__': 'x'})\nexcept AssertionError as e:\n    print('refused', sys.flags.optimize)\n"
    r = subprocess.run([sys.executable, "-O", "-c", code], cwd=str(ROOT / "guards"), input=broken,
                       env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"},
                       capture_output=True, text=True, timeout=60)
    assert r.stdout.strip() == "refused 1", r.stdout + r.stderr
