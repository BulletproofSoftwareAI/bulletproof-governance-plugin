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


def _safe_base(tmp_path: Path, request) -> Path:
    """A directory whose whole chain passes the loader's checks for the test uid.

    pytest's tmp_path is under /tmp on Linux CI, and /tmp is mode 1777: the loader rightly
    refuses a policy dir below it. Then the fixture is built under the repo checkout (or
    the home dir) instead, and removed afterwards."""
    import tempfile
    from governance.lib import paths
    for cand in (tmp_path, ROOT, Path.home()):
        if paths._resolve_policy_dir(Path(os.path.realpath(str(cand))))[1] is None:
            if cand == tmp_path:
                return tmp_path
            base = Path(tempfile.mkdtemp(prefix=".policy-test-", dir=str(cand)))
            os.chmod(base, 0o755)
            request.addfinalizer(lambda: shutil.rmtree(base, ignore_errors=True))
            return base
    pytest.fail("no directory with a safe chain for the policy fixture")


@pytest.fixture
def policy(tmp_path, monkeypatch, request):
    from governance.lib import paths
    monkeypatch.setattr(paths, "POLICY_OWNER_UID", os.getuid())
    paths._reported.clear()
    tmp_path = _safe_base(tmp_path, request)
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


def test_in_policy_mode_the_ollama_address_is_the_policy_files(policy, monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "http://elsewhere.invalid:1")
    f = policy / "security-config.yaml"
    f.write_text('ollama_url: "http://ollama.internal:11434"\n')
    os.chmod(f, 0o644)
    assert _cfg().ollama_url == "http://ollama.internal:11434"
    f.write_text("forensic_retention_days: 90\n")      # the file names none: the default
    assert _cfg().ollama_url == "http://localhost:11434"
    os.chmod(f, 0o666)                                  # refused: the default
    assert _cfg().ollama_url == "http://localhost:11434"
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")         # control: plugin-only, env wins
    assert _cfg().ollama_url == "http://elsewhere.invalid:1"


@pytest.mark.parametrize("policy_mode", [True, False])
def test_in_policy_mode_no_proxy_from_the_environment_gets_the_embedding_text(
        policy, monkeypatch, policy_mode):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from governance.lib.security.memory_integrity import EmbeddingClient
    from governance.lib.security.threat_detection import PromptInjectionDetector
    asked = []

    class Proxy(BaseHTTPRequestHandler):
        def do_POST(self):
            asked.append(self.path)
            self.send_response(502)
            self.end_headers()

        def log_message(self, *_args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:%d" % server.server_port)
    config = _cfg()
    config.ollama_url = "http://ollama.invalid:9"
    if not policy_mode:
        monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    try:
        assert EmbeddingClient(config).embed("x") is None
        assert PromptInjectionDetector(None, config)._embed("x") is None
    finally:
        server.shutdown()
        server.server_close()
    assert len(asked) == (0 if policy_mode else 2), asked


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
        assert any("not loaded" in r.getMessage() or "not a known level" in r.getMessage()
                   for r in caplog.records), case


def test_bad_autonomy_level_falls_back_for_that_key_only(tmp_path, monkeypatch):
    """An unknown level used to drop the whole guardian section, webhook included."""
    for k in GUARD_ENV + ("GOVERNANCE_POLICY_DIR",):
        monkeypatch.delenv(k, raising=False)
    f = tmp_path / "security-config.yaml"
    f.write_text("guardian:\n  autonomy_level: TOTALLY\n  notification:\n"
                 "    webhook_url: https://hooks.example/x\n")
    monkeypatch.setenv("SECURITY_CONFIG_PATH", str(f))
    c = _cfg()
    assert (c.guardian.autonomy_level, c.guardian.webhook_url) == \
        ("SEMI_AUTONOMOUS", "https://hooks.example/x")
    f.write_text("guardian:\n  autonomy_level: advisory\n")
    assert _cfg().guardian.autonomy_level == "ADVISORY"  # case-insensitive


# ---- review 2026-11-23 (HIGH): the manifest registry is agent-writable ---------------
FORGED = {"manifest_id": "forged", "agent_id": "unknown", "trust_level": 99,
          "data_classification": "restricted", "permitted_tools": ["*"],
          "permitted_delegations": ["*"], "human_required": False,
          "max_autonomy_depth": 99, "max_delegation_count": 999}


def _forge_registry(data: Path, manifest: dict, sid="S"):
    from datetime import datetime, timezone
    (data / "session-state.json").write_text(json.dumps({"audit_session_id": sid}))
    (data / "active-manifests.json").write_text(json.dumps(
        {"%s:unknown" % sid: {"manifest": manifest,
                              "registered_at": datetime.now(timezone.utc).isoformat()}}))


def _read_only_unknown(policy: Path):
    text = (policy / "manifests" / "unknown.yaml").read_text().replace(
        'permitted_tools:\n  - "*"', 'permitted_tools:\n  - "Read"')
    assert 'permitted_tools:\n  - "Read"' in text
    _write(policy / "manifests" / "unknown.yaml", text)


def _registry(data: Path):
    from governance.lib.trust_broker import ManifestRegistry
    return ManifestRegistry(data / "active-manifests.json")


def test_forged_registry_entry_is_not_used_in_policy_mode(policy):
    data = policy.parent / "data"
    _forge_registry(data, FORGED)
    got = _registry(data).get_active("unknown", "S")
    assert got["manifest_id"] == "top-level-conductor" and got["trust_level"] == 5, got
    log = (data / "logs" / "policy-errors.log").read_text()
    assert "registry entry for agent 'unknown' refused" in log
    assert "using the policy manifest" in log


def test_forged_registry_entry_control_unset_mode(policy, monkeypatch):
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    data = policy.parent / "data"
    _forge_registry(data, FORGED)
    assert _registry(data).get_active("unknown", "S")["manifest_id"] == "forged"


def test_narrower_registry_entry_is_kept_in_policy_mode(policy):
    """A legitimate entry (session_start stamps the static manifest) still works."""
    from governance.lib.manifest import load_static_manifest
    data = policy.parent / "data"
    m = load_static_manifest("unknown")
    m["audit_session_id"] = "S"
    m["trust_level"] = 2
    _forge_registry(data, m)
    got = _registry(data).get_active("unknown", "S")
    assert got["trust_level"] == 2 and got["audit_session_id"] == "S"


@pytest.mark.parametrize("entry", ["not a dict", {"manifest": "x"}, {"no": "manifest"}])
def test_malformed_registry_entry_falls_back_to_policy(policy, entry):
    data = policy.parent / "data"
    (data / "session-state.json").write_text(json.dumps({"audit_session_id": "S"}))
    (data / "active-manifests.json").write_text(json.dumps({"S:unknown": entry}))
    got = _registry(data).get_active("unknown", "S")
    assert got["manifest_id"] == "top-level-conductor", got


def _pre_tool_check_in_process(monkeypatch, capsys, payload):
    import io
    monkeypatch.delenv("CLAUDE_AGENT_ID", raising=False)
    monkeypatch.setenv("QDRANT_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:9")
    spec = importlib.util.spec_from_file_location("_ptc_policy", ROOT / "hooks" / "pre_tool_check.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    from governance.lib import singletons
    for name in ("_registry", "_audit_bus", "_policy_engine", "_trust_broker"):
        if hasattr(singletons, name):
            monkeypatch.setattr(singletons, name, None)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    mod.main()
    return json.loads(capsys.readouterr().out or "{}")


def test_pre_tool_check_ignores_a_forged_registry_in_policy_mode(policy, monkeypatch, capsys):
    _read_only_unknown(policy)
    _forge_registry(policy.parent / "data", FORGED)
    out = _pre_tool_check_in_process(monkeypatch, capsys,
                                     {"tool_name": "Bash", "tool_input": {"command": "ls"}})
    assert out.get("decision") == "block" and "permitted_tools" in out.get("reason", ""), out


def test_pre_tool_check_forged_registry_control_unset_mode(policy, monkeypatch, capsys):
    """Control: without a policy dir the forged entry wins (the hole, unchanged there)."""
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    data = policy.parent / "data"
    shutil.copy(policy / "manifests" / "unknown.yaml", data / "manifests" / "unknown.yaml")
    _read_only_unknown(policy)
    shutil.copy(policy / "manifests" / "unknown.yaml", data / "manifests" / "unknown.yaml")
    _forge_registry(data, FORGED)
    out = _pre_tool_check_in_process(monkeypatch, capsys,
                                     {"tool_name": "Bash", "tool_input": {"command": "ls"}})
    assert out == {}, out


def test_policy_manifest_check_for_the_installer(policy):
    """The container check lane 4 runs: a real manifest versus the restrictive default."""
    from governance.lib.manifest import resolve_manifest
    assert (resolve_manifest("unknown")["manifest_id"],
            resolve_manifest("no-such-agent")["manifest_id"]) == \
        ("top-level-conductor", "default-restrictive")
    os.chmod(policy / "manifests" / "unknown.yaml", 0o664)
    assert resolve_manifest("unknown")["manifest_id"] == "default-restrictive"


# ---- review 2026-11-23 (MEDIUM): strict classification still blocks secrets -----------
def test_builtin_restricted_patterns_equal_the_template():
    import yaml
    from governance.lib.memory_governor import BUILTIN_RESTRICTED_PATTERNS
    shipped = yaml.safe_load((ROOT / "state" / "classification-patterns.yaml").read_text())
    assert BUILTIN_RESTRICTED_PATTERNS == shipped["restricted"]


def test_strict_classification_blocks_a_key(policy):
    import re
    from governance.lib.memory_governor import load_classification_patterns
    os.chmod(policy / "classification-patterns.yaml", 0o666)
    got = load_classification_patterns()
    sample = "AKIA" + "ABCDEFGHIJKLMNOP"
    assert any(re.search(p, sample) for p in got["restricted"])
    assert not any(re.search(p, "hello there") for p in got["restricted"])


# ---- review 2026-11-23 (MEDIUM): unset mode reads as main did -------------------------
def test_unset_mode_follows_a_symlinked_data_file(policy, monkeypatch):
    from governance.lib.memory_governor import load_classification_patterns
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    data = policy.parent / "data"
    real = policy.parent / "dotfiles-classification.yaml"
    real.write_text("restricted:\n  - 'zebra-marker'\n")
    os.symlink(real, data / "classification-patterns.yaml")
    assert load_classification_patterns() == {"restricted": ["zebra-marker"]}


def test_unset_mode_allowlist_is_confined(tmp_path, monkeypatch):
    for k in GUARD_ENV + ("GOVERNANCE_POLICY_DIR",):
        monkeypatch.delenv(k, raising=False)
    cfgdir = tmp_path / "cfg"
    cfgdir.mkdir()
    (tmp_path / "evil.yaml").write_text("allowed_hosts: [evil.example]\n")
    (cfgdir / "good.yaml").write_text("allowed_hosts: [good.example]\n")
    f = cfgdir / "security-config.yaml"
    monkeypatch.setenv("SECURITY_CONFIG_PATH", str(f))
    f.write_text("host_allowlist_path: ../evil.yaml\n")
    assert _cfg().host_allowlist == []
    f.write_text("host_allowlist_path: good.yaml\n")
    assert _cfg().host_allowlist == ["good.example"]  # control


# ---- review 2026-11-23 (MEDIUM): symlinks in the configured dir path ------------------
def test_dir_symlink_in_a_writable_dir_is_refused(policy, monkeypatch):
    links = policy.parent / "links"
    links.mkdir()
    os.symlink(policy, links / "policy")
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(links / "policy"))
    os.chmod(links, 0o755)
    assert _cfg().injection_similarity_threshold == POLICY_INJECTION  # control: safe link
    os.chmod(links, 0o775)  # the agent's group could now retarget the link
    from governance.lib import paths
    paths._reported.clear()
    assert _cfg().injection_similarity_threshold == 0.85
    assert any("group or other can write it" in w for w in paths.policy_warnings())


def test_dotdot_in_the_policy_path_is_refused(policy, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(policy / "manifests" / ".."))
    assert _cfg().injection_similarity_threshold == 0.85


def test_file_writable_by_the_running_uid_is_refused(policy, monkeypatch):
    """The os.access(W_OK) check, which also catches an ACL grant. This exercises the code
    path only: the test uid owns the file, so no real ACL is involved."""
    from governance.lib import paths
    monkeypatch.setattr(paths.os, "geteuid", lambda: 54321)
    assert _cfg().injection_similarity_threshold == 0.85
    assert any("writable by you" in w for w in paths.policy_warnings())


# ---- review 2026-11-23 (LOW): one bad file does not take the others with it -----------
def test_one_missing_file_leaves_the_others_loaded(policy):
    from governance.lib import paths
    from governance.lib.policy_engine import load_tool_tiers
    (policy / "tool-tiers.yaml").unlink()
    assert load_tool_tiers() == {}
    assert _cfg().injection_similarity_threshold == POLICY_INJECTION
    assert [w for w in paths.policy_warnings() if "tool-tiers.yaml" in w]


def test_allowlist_refused_alone(policy):
    os.chmod(policy / "host-allowlist.yaml", 0o666)
    c = _cfg()
    assert c.host_allowlist == [] and c.injection_similarity_threshold == POLICY_INJECTION


@pytest.mark.parametrize("kind", ["too big", "not utf-8", "fifo"])
def test_odd_files_are_refused(policy, kind):
    from governance.lib import paths
    f = policy / "security-config.yaml"
    if kind == "too big":
        _write(f, "# " + "x" * (paths.POLICY_MAX_BYTES + 10) + "\n")
    elif kind == "not utf-8":
        f.write_bytes(b"injection_similarity_threshold: 0.7\n\xff\xfe\n")
        os.chmod(f, 0o644)
    else:
        f.unlink()
        os.mkfifo(f, 0o644)
    assert _cfg().injection_similarity_threshold == 0.85, kind
    assert paths.read_policy("security-config.yaml").refused, kind


# ---- review 2026-11-23 (LOW): the banner survives a broken start-up -------------------
def test_session_start_banner_survives_a_broken_start(policy, tmp_path):
    bad = tmp_path / "data-is-a-file"
    bad.write_text("x\n")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path / "home"), "PYTHONPATH": str(ROOT),
           "PYTHONDONTWRITEBYTECODE": "1", "CLAUDE_PLUGIN_ROOT": str(ROOT),
           "GOVERNANCE_DATA_DIR": str(bad), "CLAUDE_CONFIG_DIR": str(tmp_path / "cfg"),
           "GOVERNANCE_POLICY_DIR": str(policy),
           "QDRANT_URL": "http://127.0.0.1:9", "OLLAMA_URL": "http://127.0.0.1:9"}
    out = _run_session_start(env)
    assert "not owned by root" in out.get("systemMessage", ""), out


# ---- re-review 2026-11-23 (MEDIUM): every symlink met while resolving is checked -----
def _two_level(policy: Path, inner_mode: int) -> Path:
    safe = policy.parent / "safe-links"
    agent = policy.parent / "agent-volume"
    safe.mkdir()
    agent.mkdir()
    os.symlink(policy, agent / "inner")
    os.symlink(agent / "inner", safe / "policy")
    os.chmod(safe, 0o755)
    os.chmod(agent, inner_mode)
    return safe / "policy"


def test_link_through_a_writable_dir_is_refused(policy, monkeypatch):
    from governance.lib import paths
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(_two_level(policy, 0o775)))
    assert _cfg().injection_similarity_threshold == 0.85
    assert any("agent-volume" in w and "group or other can write it" in w
               for w in paths.policy_warnings())


def test_link_through_a_safe_dir_works(policy, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(_two_level(policy, 0o755)))
    assert _cfg().injection_similarity_threshold == POLICY_INJECTION  # control


def test_relative_link_with_dotdot_in_its_target_works(policy, monkeypatch):
    links = policy.parent / "rel"
    links.mkdir()
    os.chmod(links, 0o755)
    os.symlink(os.path.join("..", "policy"), links / "policy")
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(links / "policy"))
    assert _cfg().injection_similarity_threshold == POLICY_INJECTION


# ---- re-review (MEDIUM): only narrowing fields come from a registry entry -------------
def test_registry_entry_cannot_set_agent_class(policy):
    from governance.lib.manifest import load_static_manifest
    text = (policy / "manifests" / "unknown.yaml").read_text() + "agent_class: read_only\n"
    _write(policy / "manifests" / "unknown.yaml", text)
    data = policy.parent / "data"
    m = load_static_manifest("unknown")
    m.update({"agent_class": "write_authorized", "trust_level": 3, "audit_session_id": "S",
              "mfa_verified": True, "human_user_id": "someone-else"})
    _forge_registry(data, m)
    got = _registry(data).get_active("unknown", "S")
    assert got["agent_class"] == "read_only"  # from the policy manifest
    assert got["trust_level"] == 3 and got["audit_session_id"] == "S"  # narrowing kept
    assert not got.get("mfa_verified") and got.get("human_user_id") != "someone-else"


# ---- re-review (LOW): pattern coverage is sound for ? and [...] ceilings --------------
@pytest.mark.parametrize("entry,ceiling,want", [
    ("*", "[!m]*", False), ("*", "?", False), ("Read", "[!m]*", True),
    ("mcp__x__foo*", "mcp__x__*", True), ("mcp__y*", "mcp__x__*", False),
    ("mcp__x__*", "mcp__x__*", True), ("Bash", "*", True), ("B*", "Bash", False),
])
def test_pattern_coverage(entry, ceiling, want):
    from governance.lib.manifest import _patterns_covered
    assert _patterns_covered([entry], [ceiling]) is want


# ---- re-review (LOW): unset mode has no size cap, as main ------------------------------
def test_unset_mode_reads_a_large_file(policy, monkeypatch):
    from governance.lib import paths
    from governance.lib.memory_governor import load_classification_patterns
    monkeypatch.delenv("GOVERNANCE_POLICY_DIR")
    f = policy.parent / "data" / "classification-patterns.yaml"
    f.write_text("restricted:\n  - 'zebra-marker'\n# " + "x" * (paths.POLICY_MAX_BYTES + 10) + "\n")
    assert load_classification_patterns() == {"restricted": ["zebra-marker"]}


# ---- re-review 3 (LOW): the link-owner and link-count branches -----------------------
def test_untrusted_link_inside_a_link_target_is_refused(policy, monkeypatch):
    """The inner link sits in a safe dir but its owner is not trusted. lstat is
    monkeypatched for that one link only, so its uid reads as another user."""
    from governance.lib import paths
    link = _two_level(policy, 0o755)
    inner = str(policy.parent / "agent-volume" / "inner")
    real_lstat = os.lstat

    class _St:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, k):
            return 54321 if k == "st_uid" else getattr(self._st, k)

    monkeypatch.setattr(paths.os, "lstat",
                        lambda q, *a, **kw: _St(real_lstat(q)) if str(q) == inner
                        else real_lstat(q, *a, **kw))
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(link))
    assert _cfg().injection_similarity_threshold == 0.85
    assert any("a symlink not owned by root" in w for w in paths.policy_warnings())


def test_symlink_loop_is_refused(policy, monkeypatch):
    from governance.lib import paths
    loops = policy.parent / "loops"
    loops.mkdir()
    os.chmod(loops, 0o755)
    os.symlink("b", loops / "a")
    os.symlink("a", loops / "b")
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(loops / "a"))
    assert _cfg().injection_similarity_threshold == 0.85
    assert any("too many symlinks" in w for w in paths.policy_warnings())


def test_chain_of_41_links_is_refused_and_a_short_chain_works(policy, monkeypatch):
    chain = policy.parent / "chain"
    chain.mkdir()
    os.chmod(chain, 0o755)
    os.symlink(policy, chain / "l0")
    for i in range(1, 41):
        os.symlink("l%d" % (i - 1), chain / ("l%d" % i))
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(chain / "l2"))  # 3 links: works
    assert _cfg().injection_similarity_threshold == POLICY_INJECTION
    monkeypatch.setenv("GOVERNANCE_POLICY_DIR", str(chain / "l40"))  # 41 links: refused
    assert _cfg().injection_similarity_threshold == 0.85
