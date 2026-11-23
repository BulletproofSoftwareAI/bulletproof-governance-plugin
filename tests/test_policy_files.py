"""Root-owned policy files (GOVERNANCE_POLICY_DIR) and per-section config fallback.

The interface: _handoff/2026-11-17/governance/policy-files-interface.md. With the variable
set, the five policy files (four YAMLs and manifests/unknown.yaml, plus any other agent
manifest) are read only from that dir, and only when the dir, its parents and the file are
owned by root with no group or other write. Anything else is refused: the caller uses its
strict default, the refusal is logged and shown at session start, and the agent-writable
data-dir copy and the env overrides that could loosen the guard are ignored.

A test cannot create root-owned files, so these tests trust the running uid as well
(paths.POLICY_OWNER_UID); the "not root" case puts it back to 0.
"""
from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUARD_ENV = ("MEMORY_ANOMALY_THRESHOLD", "INJECTION_SIMILARITY_THRESHOLD",
             "FORENSIC_RETENTION_DAYS", "GUARDIAN_AUTONOMY_LEVEL", "SECURITY_CONFIG_PATH",
             "GOVERNANCE_MANIFESTS_DIR")
POLICY_INJECTION = 0.70  # stricter than the 0.85 default, so "read" and "strict" differ
LOOSE_INJECTION = 0.99   # what an agent would write into its own copy


def _write(p: Path, text: str, mode=0o644):
    p.write_text(text)
    os.chmod(p, mode)


@pytest.fixture
def policy(tmp_path, monkeypatch):
    from governance.lib import paths
    monkeypatch.setattr(paths, "POLICY_OWNER_UID", os.getuid())
    paths._reported.clear()
    d = tmp_path / "policy"
    (d / "manifests").mkdir(parents=True)
    for name in paths.TEMPLATE_YAMLS:
        shutil.copy(ROOT / "state" / name, d / name)
        os.chmod(d / name, 0o644)
    cfg = (d / "security-config.yaml").read_text().replace(
        "injection_similarity_threshold: 0.85", "injection_similarity_threshold: %s" % POLICY_INJECTION)
    _write(d / "security-config.yaml", cfg)
    shutil.copy(ROOT / "state" / "manifests" / "unknown.yaml", d / "manifests" / "unknown.yaml")
    os.chmod(d / "manifests" / "unknown.yaml", 0o644)
    for x in (d, d / "manifests", tmp_path):
        os.chmod(x, 0o755)
    data = tmp_path / "data"
    (data / "manifests").mkdir(parents=True)
    # The agent's own, loosened copies: these must never be used in policy mode.
    _write(data / "security-config.yaml",
           "injection_similarity_threshold: %s\nhost_allowlist_path: host-allowlist.yaml\n" % LOOSE_INJECTION)
    _write(data / "host-allowlist.yaml", "allowed_hosts: [evil.example]\n")
    _write(data / "manifests" / "conductor.yaml", "agent_id: conductor\npermitted_tools: ['*']\n")
    monkeypatch.setenv("GOVERNANCE_DATA_DIR", str(data))
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(d))
    for k in GUARD_ENV:
        monkeypatch.delenv(k, raising=False)
    return d


def _cfg():
    from governance.lib.security.security_config import load_security_config
    return load_security_config()


def test_policy_values_are_read_and_the_data_copy_is_ignored(policy):
    c = _cfg()
    assert c.injection_similarity_threshold == POLICY_INJECTION
    assert "evil.example" not in c.host_allowlist and "api.anthropic.com" in c.host_allowlist
    from governance.lib import paths
    assert paths.policy_warnings() == []


def _refuse_writable(d, monkeypatch):
    os.chmod(d / "security-config.yaml", 0o666)


def _refuse_symlink(d, monkeypatch):
    (d / "security-config.yaml").unlink()
    os.symlink(d.parent / "data" / "security-config.yaml", d / "security-config.yaml")


def _refuse_not_root(d, monkeypatch):
    from governance.lib import paths
    monkeypatch.setattr(paths, "POLICY_OWNER_UID", 0)


def _refuse_group_writable_parent(d, monkeypatch):
    os.chmod(d, 0o775)


def _refuse_missing_dir(d, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(d.parent / "no-such-dir"))


def _refuse_empty_env(d, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", "")


def _refuse_relative(d, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", "policy")


REFUSALS = {
    "writable file": (_refuse_writable, "group or other can write it"),
    "symlink": (_refuse_symlink, "a symlink"),
    "not owned by root": (_refuse_not_root, "not owned by root"),
    "group-writable dir": (_refuse_group_writable_parent, "group or other can write it"),
    "missing dir": (_refuse_missing_dir, "refused"),
    "empty env": (_refuse_empty_env, "not an absolute path"),
    "relative env": (_refuse_relative, "not an absolute path"),
}


@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_refused_config_gives_strict_defaults_loudly(policy, monkeypatch, case):
    from governance.lib import paths
    make, reason = REFUSALS[case]
    make(policy, monkeypatch)
    c = _cfg()
    # Never the policy value it could not trust, never the agent's loose copy.
    assert c.injection_similarity_threshold == 0.85, case
    assert "evil.example" not in c.host_allowlist
    warnings = paths.policy_warnings()
    assert any(reason in w and "using strict defaults" in w for w in warnings), warnings
    log = Path(os.environ["GOVERNANCE_DATA_DIR"]) / "logs" / paths.POLICY_LOG_NAME
    assert log.exists() and reason in log.read_text()


@pytest.mark.parametrize("var,value,attr,want", [
    ("MEMORY_ANOMALY_THRESHOLD", "1000.0", "memory_anomaly_threshold", 4.5),
    ("INJECTION_SIMILARITY_THRESHOLD", "0.99", "injection_similarity_threshold", POLICY_INJECTION),
    ("FORENSIC_RETENTION_DAYS", "1", "forensic_retention_days", 90),
])
def test_env_override_is_ignored_in_policy_mode(policy, monkeypatch, var, value, attr, want):
    monkeypatch.setenv(var, value)
    assert getattr(_cfg(), attr) == want
    # Control: with the variable unset (plugin-only tier) the override still applies.
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    assert getattr(_cfg(), attr) == type(want)(value)


def test_guardian_autonomy_env_is_ignored_in_policy_mode(policy, monkeypatch):
    text = (policy / "security-config.yaml").read_text()
    head = text.split("\nguardian:")[0]
    rest = text.split("\nguardian:")[1].split("\n\n", 1)[1] if "\n\n" in text.split("\nguardian:")[1] else ""
    _write(policy / "security-config.yaml", head + "\n" + rest)  # no guardian block at all
    monkeypatch.setenv("GUARDIAN_AUTONOMY_LEVEL", "FULLY_AUTONOMOUS")
    assert _cfg().guardian.autonomy_level == "SEMI_AUTONOMOUS"
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    monkeypatch.setenv("SECURITY_CONFIG_PATH", str(policy / "security-config.yaml"))
    assert _cfg().guardian.autonomy_level == "FULLY_AUTONOMOUS"


def test_security_config_path_env_is_ignored_in_policy_mode(policy, monkeypatch):
    loose = policy.parent / "data" / "security-config.yaml"
    monkeypatch.setenv("SECURITY_CONFIG_PATH", str(loose))
    assert _cfg().injection_similarity_threshold == POLICY_INJECTION
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    assert _cfg().injection_similarity_threshold == LOOSE_INJECTION


def test_qdrant_client_retention_env_is_ignored_in_policy_mode(policy, monkeypatch):
    pytest.importorskip("qdrant_client")
    from governance.lib.security import qdrant_client as qc
    monkeypatch.setenv("FORENSIC_RETENTION_DAYS", "1")
    assert importlib.reload(qc).FORENSIC_RETENTION_DAYS == 90
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    assert importlib.reload(qc).FORENSIC_RETENTION_DAYS == 1
    monkeypatch.delenv("FORENSIC_RETENTION_DAYS")
    importlib.reload(qc)


@pytest.mark.parametrize("value", ["../data/host-allowlist.yaml", "/etc/hosts", "other.yaml", 7])
def test_allowlist_path_is_confined(policy, value, caplog):
    text = (policy / "security-config.yaml").read_text().replace(
        "host_allowlist_path: host-allowlist.yaml", "host_allowlist_path: %s" % json.dumps(value))
    _write(policy / "security-config.yaml", text)
    assert _cfg().host_allowlist == []


def test_tool_tiers_strict_default_is_empty(policy):
    from governance.lib.policy_engine import load_tool_tiers
    assert "exempt" in load_tool_tiers()
    os.chmod(policy / "tool-tiers.yaml", 0o666)
    assert load_tool_tiers() == {}


def test_classification_strict_default_is_confidential(policy):
    from governance.lib.memory_governor import (STRICT_CLASSIFICATION_PATTERNS,
                                                load_classification_patterns)
    assert load_classification_patterns() != STRICT_CLASSIFICATION_PATTERNS
    os.chmod(policy / "classification-patterns.yaml", 0o666)
    got = load_classification_patterns()
    assert got == STRICT_CLASSIFICATION_PATTERNS
    import re
    assert all(re.search(p, s) for p in got["confidential"] for s in ("", "hello", "x\ny"))


def test_manifests_come_only_from_the_policy_dir(policy, monkeypatch):
    from governance.lib.manifest import load_all_static_manifests, load_static_manifest
    assert load_static_manifest("conductor") is None  # the data-dir copy is ignored
    assert load_static_manifest("unknown") is not None
    monkeypatch.setenv("GOVERNANCE_MANIFESTS_DIR", str(policy.parent / "data" / "manifests"))
    assert load_static_manifest("conductor") is None  # the repoint is ignored too
    os.chmod(policy / "manifests" / "unknown.yaml", 0o666)
    assert load_static_manifest("unknown") is None  # refused: restrictive default
    assert [m.get("agent_id") for m in load_all_static_manifests()] == []
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    assert load_static_manifest("conductor") is not None  # control: plugin-only tier


def _run_session_start(env):
    proc = subprocess.run([sys.executable, str(ROOT / "hooks" / "session_start.py")], input="",
                          env=env, capture_output=True, text=True, timeout=60)
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_session_start_shows_refused_policy_files(policy, tmp_path):
    # A child process trusts only uid 0, so every file this test created is refused.
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"), "PYTHONPATH": str(ROOT),
           "PYTHONDONTWRITEBYTECODE": "1", "CLAUDE_PLUGIN_ROOT": str(ROOT),
           "GOVERNANCE_DATA_DIR": os.environ["GOVERNANCE_DATA_DIR"],
           "GOVERNANCE_POLICY_DIR": str(policy),
           "QDRANT_URL": "http://127.0.0.1:9", "OLLAMA_URL": "http://127.0.0.1:9"}
    out = _run_session_start(env)
    msg = out.get("systemMessage", "")
    # The first unsafe component is named (here a parent dir this test's user owns).
    assert "refused" in msg and "not owned by root" in msg, out
    assert msg.count("using strict defaults") == 5, msg
    log = Path(env["GOVERNANCE_DATA_DIR"]) / "logs" / "policy-errors.log"
    assert "not owned by root" in log.read_text()
    env.pop("GOVERNANCE_POLICY_DIR")
    assert _run_session_start(env) == {}  # control: no policy dir, no banner


# ---- ruling (1): one bad section keeps its own defaults; the rest still loads ---------
SECTIONS = {
    "guardian not a mapping": ("guardian: x\n", lambda c: c.guardian.autonomy_level == "SEMI_AUTONOMOUS"),
    "behavioral_monitor a list": ("behavioral_monitor: [1]\n",
                                  lambda c: c.metrics["TOKEN_CONSUMPTION_RATE"].threshold_sigma == 2.5),
    "partial metric keeps its own default": (
        "behavioral_monitor:\n  metrics:\n    TOKEN_CONSUMPTION_RATE:\n      min_sessions: 30\n",
        lambda c: (c.metrics["TOKEN_CONSUMPTION_RATE"].threshold_sigma,
                   c.metrics["TOKEN_CONSUMPTION_RATE"].min_sessions) == (2.5, 30)),
    "metric value of the wrong type": (
        "behavioral_monitor:\n  metrics:\n    TOKEN_CONSUMPTION_RATE:\n      threshold_sigma: high\n",
        lambda c: c.metrics["TOKEN_CONSUMPTION_RATE"].threshold_sigma == 2.5),
    "threshold not a number": ("memory_anomaly_threshold: abc\n", lambda c: c.memory_anomaly_threshold == 4.5),
    "unknown autonomy level": ("guardian:\n  autonomy_level: TOTALLY\n",
                               lambda c: c.guardian.autonomy_level == "SEMI_AUTONOMOUS"),
    "empty required scope": ("guardian:\n  configuration_change:\n    required_scope: ''\n",
                             lambda c: c.guardian.required_scope == "security_admin"),
    "webhook not a string": ("guardian:\n  notification:\n    webhook_url: 5\n",
                             lambda c: c.guardian.webhook_url is None),
    "port not a number": ("dashboard_port: x\n", lambda c: c.dashboard_port == 8101),
}


@pytest.mark.parametrize("case", sorted(SECTIONS))
def test_bad_section_keeps_its_defaults_and_the_rest_loads(tmp_path, monkeypatch, case, caplog):
    body, check = SECTIONS[case]
    for k in GUARD_ENV + ("GOVERNANCE_POLICY_DIR",):
        monkeypatch.delenv(k, raising=False)
    f = tmp_path / "security-config.yaml"
    f.write_text(body + "injection_similarity_threshold: 0.7\n")
    monkeypatch.setenv("SECURITY_CONFIG_PATH", str(f))
    c = _cfg()  # never raises
    assert check(c), case
    assert c.injection_similarity_threshold == 0.7  # the good section still loaded
    if case != "partial metric keeps its own default":  # a valid entry logs nothing
        assert any("not loaded" in r.getMessage() for r in caplog.records), case
