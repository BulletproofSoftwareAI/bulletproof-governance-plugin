"""Shared helpers for the gate suites (test_gate_pre, test_gate_stop,
test_gate_session_start). The gate runs as a subprocess under
``/usr/bin/python3 -I`` with ``CHANGE_IMPACT_TEST_HOME`` pointing at a temp
home, so the real ~/.claude/state is never touched (spec §10)."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile

from _harness import GOV_DIR, PY

GATE = os.path.join(GOV_DIR, "change_impact_gate.py")
LEDGER_PY = os.path.join(GOV_DIR, "impact_ledger.py")
# The shared modules the gate imports in an installed layout (stop_chain, text_masking).
# In this repo they ship under guards/ (stop_chain vendored in guards/_vendor/).
_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHARED_SOURCES = {"stop_chain.py": os.path.join(_REPO, "guards", "_vendor", "stop_chain.py"),
                  "text_masking.py": os.path.join(_REPO, "guards", "text_masking.py")}
SID = "11111111-2222-4333-8444-555555555555"
# Must match impact_ledger.VAULT_REL with no estate.json overlay (the default).
VAULT_REL = "Documents/Notes"
MANAGED_REL = "Library/Application Support/ClaudeCode/managed-settings.json"
SENTINEL_REL = "usr/local/governance-lib/change-impact-gate.mode"
_ROOTS = []


def tmpdir(prefix="ci-gate-") -> str:
    d = tempfile.mkdtemp(prefix=prefix)
    _ROOTS.append(d)
    return d


def cleanup() -> None:
    for d in _ROOTS:
        for root, dirs, _files in os.walk(d):
            for x in dirs:
                try:
                    os.chmod(os.path.join(root, x), 0o700)
                except OSError:
                    pass
        shutil.rmtree(d, ignore_errors=True)


def new_home(with_shared=True) -> str:
    """A temp home. With ``with_shared``, the installed shared modules
    (stop_chain, text_masking) are copied into <home>/.claude/scripts/governance,
    where the gate looks for them in test mode."""
    h = tmpdir()
    if with_shared:
        g = os.path.join(h, ".claude", "scripts", "governance")
        os.makedirs(g)
        for name in ("stop_chain.py", "text_masking.py"):
            src = SHARED_SOURCES[name]
            if os.path.isfile(src):
                shutil.copy(src, os.path.join(g, name))
    return h


def gate_env(home, extra=None):
    env = {"PATH": "/usr/bin:/bin", "CHANGE_IMPACT_TEST_HOME": home}
    if extra:
        env.update(extra)
    return env


def run_gate(home, payload, mode="--pre", env_extra=None, gate=None, raw=None, timeout=60, interp_flags=("-I",)):
    data = raw if raw is not None else json.dumps(payload)
    return subprocess.run([PY] + list(interp_flags) + [gate or GATE, mode], input=data, capture_output=True,
                          text=True, env=gate_env(home, env_extra), timeout=timeout, cwd="/")


def run_cli(home, args, env_extra=None, timeout=30):
    return subprocess.run(args, capture_output=True, text=True, env=gate_env(home, env_extra), timeout=timeout,
                          cwd="/")


def bash(cmd, sid=SID, cwd="/Users/alice/Code/x", **extra):
    p = {"session_id": sid, "transcript_path": "/nonexistent/%s.jsonl" % sid, "cwd": cwd,
         "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}
    p.update(extra)
    return p


def tool(name, inp, sid=SID, cwd="/Users/alice/Code/x", **extra):
    p = {"session_id": sid, "transcript_path": "/nonexistent/%s.jsonl" % sid, "cwd": cwd,
         "hook_event_name": "PreToolUse", "tool_name": name, "tool_input": inp}
    p.update(extra)
    return p


def deny_reason(r):
    out = json.loads(r.stdout)
    hso = out["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse", out
    assert hso["permissionDecision"] == "deny", out
    return hso["permissionDecisionReason"]


def shadow_rows(home):
    d = os.path.join(home, ".claude", "state", "change-impact-shadow")
    rows = []
    if not os.path.isdir(d):
        return rows
    for name in sorted(os.listdir(d)):
        with open(os.path.join(d, name)) as fh:
            rows.extend(json.loads(ln) for ln in fh if ln.strip())
    return rows


def ledger_dir(home):
    return os.path.join(home, ".claude", "state", "impact-ledgers")


def now_dt():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def write_ledger(home, key, entries, **top):
    d = ledger_dir(home)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    lg = {"schema": "change-impact-ledger/v1", "ledger_key": key, "created_at": iso(now_dt()),
          "updated_at": iso(now_dt()), "last_stop_check": None, "last_stop_block_at": None, "entries": entries}
    lg.update(top)
    p = os.path.join(d, key + ".json")
    with open(p, "w") as fh:
        json.dump(lg, fh)
    os.chmod(p, 0o600)
    return p


def read_ledger(home, key):
    with open(os.path.join(ledger_dir(home), key + ".json")) as fh:
        return json.load(fh)


def dep(n=1, name="smoke dashboard", action="fix", state="planned", ts=None, **over):
    d = {"n": n, "name": name, "impact": "loses its data source entirely", "action": action, "state": state,
         "obsidian_note": None, "acceptance_quote": None, "verification": None,
         "history": [{"ts": ts or iso(now_dt()), "from": None, "to": state}]}
    d.update(over)
    return d


def entry(eid="E1", targets=("systemd:local:smoke-a.service",), created=None, **over):
    e = {"id": eid, "created_at": created or iso(now_dt()), "status": "open", "closed_at": None,
         "close_reason": None, "targets": list(targets),
         "change_description": "Stop the smoke containers for the canary test",
         "dependents_search": {"commands": ["docker network inspect bridge"],
                               "summary": "Nothing on the bridge network references the smoke containers"},
         "none_reason": None, "dependents": [dep()], "applications": []}
    e.update(over)
    return e


def verification(cmd, evidence):
    return {"command": cmd, "evidence": evidence, "evidence_sha256": hashlib.sha256(evidence.encode()).hexdigest(),
            "recorded_at": iso(now_dt())}


def write_note(home, rel, body):
    p = os.path.join(home, VAULT_REL, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(body)
    return p


def write_managed_settings(home, mode=None, raw=None):
    p = os.path.join(home, MANAGED_REL)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    data = raw if raw is not None else json.dumps({"env": {"CHANGE_IMPACT_GATE_MODE": mode}, "hooks": {}})
    with open(p, "w") as fh:
        fh.write(data)
    return p


def write_sentinel(home, content="shadow\n"):
    p = os.path.join(home, SENTINEL_REL)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    os.chmod(os.path.dirname(p), 0o755)
    with open(p, "w") as fh:
        fh.write(content)
    os.chmod(p, 0o644)
    return p


RUNTIME_MODULES = ("change_impact_gate.py", "change_impact_classifier.py", "impact_ledger.py",
                   "change_impact_fingerprint.py", "change_impact_probe.py")


def stage(drop=(), classifier_patch=None) -> str:
    """Copy the runtime modules into a temp dir; drop some, or append code to
    the classifier (to make it raise)."""
    d = tmpdir("ci-stage-")
    for name in RUNTIME_MODULES:
        if name in drop:
            continue
        shutil.copy(os.path.join(GOV_DIR, name), os.path.join(d, name))
    if classifier_patch:
        with open(os.path.join(d, "change_impact_classifier.py"), "a") as fh:
            fh.write("\n" + classifier_patch + "\n")
    return d


def fmode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)
