"""[T18-FIX] Test isolation: a process that carries CHANGE_IMPACT_TEST_HOME can never read or
write the real ~/.claude/state, even when its test-mode predicate is wrong.

Why: the T13 mutation run stubs every ``-> bool`` function, including ``compute_test_mode``
and ``_under`` in impact_ledger.py and the gate. With test mode forced off, ``resolve_home``
would fall back to the pw home, so the ledger and gate suites would write their fixture
ledgers (session 11111111-..., other-session) into the REAL impact-ledgers dir, and every
new SessionStart would list them. The guard (``isolation_guard`` in both modules) is independent of
the test-mode predicate: CHANGE_IMPACT_TEST_HOME set means the state home must BE that dir.
"""
from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import tempfile

from _harness import GOV_DIR, PY, check, eq, main

REAL_HOME = pwd.getpwuid(os.getuid()).pw_dir
REAL_STATE = [os.path.join(REAL_HOME, ".claude", "state", d) for d in ("impact-ledgers", "change-impact-shadow")]
MARKERS = ("isolation-probe-", "change-impact-smoke-", "agent-session-x", "11111111-2222-4333-8444-555555555555", "other-session", "smoke-session",
           "smoke-stop")
SID = "isolation-probe-%d" % os.getpid()


def snapshot():
    out = {}
    for d in REAL_STATE:
        if not os.path.isdir(d):
            continue
        for name in os.listdir(d):
            p = os.path.join(d, name)
            if os.path.isfile(p) and not os.path.islink(p):
                with open(p, "rb") as fh:
                    out[p] = fh.read()
    return out


def leaked(before, after):
    """Files added or changed between the snapshots whose NEW bytes carry a test/smoke marker.
    An append-only file (the shadow log, written by live sessions meanwhile) is judged only by
    what was appended during the run, so rows written earlier never count."""
    bad = []
    for p, data in after.items():
        old = before.get(p)
        if old == data:
            continue
        if any(m in os.path.basename(p) for m in MARKERS):
            bad.append(p)
            continue
        new = data[len(old):] if old is not None and data.startswith(old) else data
        if any(m.encode() in new for m in MARKERS):
            bad.append(p)
    return bad


def mutant_copy(test_mode_value="False"):
    """The gate, ledger and classifier copied to a temp dir with compute_test_mode stubbed,
    the way the T13 predicate mutant M-P-*-compute_test_mode-F does it."""
    d = tempfile.mkdtemp(prefix="ci-iso-mut-")
    for name in ("change_impact_gate.py", "impact_ledger.py", "change_impact_classifier.py"):
        with open(os.path.join(GOV_DIR, name)) as fh:
            src = fh.read()
        sig = "def compute_test_mode(file_path: str, home: str) -> bool:\n"
        if sig in src:
            src = src.replace(sig, sig + "    return %s\n" % test_mode_value, 1)
        with open(os.path.join(d, name), "w") as fh:
            fh.write(src)
    return d


def _env(home):
    return {"PATH": "/usr/bin:/bin", "CHANGE_IMPACT_TEST_HOME": home}


def _add(mdir, home):
    return subprocess.run([PY, "-I", os.path.join(mdir, "impact_ledger.py"), "add", "--session", SID,
                           "--target", "docker:local:iso-a", "--change", "Stop the iso-a container for the probe",
                           "--searched", "docker network inspect bridge",
                           "--search-summary", "Nothing on the bridge network references iso-a at all",
                           "--dep", "iso dashboard :: loses its feed :: fix"],
                          capture_output=True, text=True, env=_env(home), timeout=30, cwd="/")


def _gate(mdir, home, mode, payload):
    return subprocess.run([PY, "-I", os.path.join(mdir, "change_impact_gate.py"), mode], input=json.dumps(payload),
                          capture_output=True, text=True, env=_env(home), timeout=60, cwd="/")


def case_ledger_refuses_real_home_when_test_mode_is_wrong():
    before = snapshot()
    mdir, home = mutant_copy(), tempfile.mkdtemp(prefix="ci-iso-home-")
    try:
        r = _add(mdir, home)
        check(r.returncode != 0, "the mutated ledger CLI must refuse, rc=%d out=%r" % (r.returncode, r.stdout[-200:]))
        check("CHANGE_IMPACT_TEST_HOME" in r.stderr, "says why: %r" % r.stderr[-300:])
    finally:
        shutil.rmtree(mdir, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)
    eq(leaked(before, snapshot()), [], "nothing written to the real state dirs")


def case_gate_refuses_real_home_when_test_mode_is_wrong():
    before = snapshot()
    mdir, home = mutant_copy(), tempfile.mkdtemp(prefix="ci-iso-home-")
    try:
        pre = {"session_id": SID, "transcript_path": "/nonexistent/%s.jsonl" % SID, "cwd": "/",
               "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": "launchctl bootout gui/501/com.example.iso-probe"}}
        r = _gate(mdir, home, "--pre", pre)
        check("CHANGE_IMPACT_TEST_HOME" in r.stderr, "the mutated gate says why: rc=%d %r" % (r.returncode, r.stderr[-300:]))
        stop = {"session_id": SID, "transcript_path": "/nonexistent/%s.jsonl" % SID, "cwd": "/",
                "hook_event_name": "Stop", "stop_hook_active": False}
        r = _gate(mdir, home, "--stop", stop)
        eq(r.stdout.strip(), "{}", "--stop passes (spec §1 internal-error fail-open)")
        rows = []
        sd = os.path.join(home, ".claude", "state", "change-impact-shadow")
        for name in (os.listdir(sd) if os.path.isdir(sd) else []):
            with open(os.path.join(sd, name)) as fh:
                rows += [json.loads(x) for x in fh if x.strip()]
        outs = [(x.get("path"), x.get("outcome")) for x in rows]
        check(("stop", "isolation_refused") in outs and ("pre", "isolation_refused") in outs,
              "CISO R3: each refusal leaves an isolation_refused row in the TEST home: %r" % outs)
    finally:
        shutil.rmtree(mdir, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)
    eq(leaked(before, snapshot()), [], "nothing written to the real state dirs")


def case_unmutated_copy_still_uses_the_test_home():
    mdir, home = mutant_copy("compute_test_mode.__code__ and True"), tempfile.mkdtemp(prefix="ci-iso-home-")
    try:
        r = _add(mdir, home)
        eq(r.returncode, 0, "rc (%r)" % r.stderr[-300:])
        check(os.path.isfile(os.path.join(home, ".claude", "state", "impact-ledgers", SID + ".json")),
              "the ledger lands in the test home")
    finally:
        shutil.rmtree(mdir, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)


def case_guard_functions_exist_and_are_not_predicates():
    """T13 stubs every -> bool function; the guard must not be one."""
    for name in ("change_impact_gate.py", "impact_ledger.py"):
        with open(os.path.join(GOV_DIR, name)) as fh:
            src = fh.read()
        check("def isolation_guard(" in src, "%s has isolation_guard" % name)
        line = [ln for ln in src.splitlines() if ln.startswith("def isolation_guard(")][0]
        check("-> bool" not in line, "%s: isolation_guard is not a -> bool predicate" % name)


def case_test_mode_without_variable_is_isolated():
    """CISO R4 (review of 3a9459f): a copy outside the installed dir that runs WITHOUT
    CHANGE_IMPACT_TEST_HOME uses a fresh isolated home, never the real one."""
    before = snapshot()
    mdir = mutant_copy("compute_test_mode.__code__ and True")
    try:
        r = subprocess.run([PY, "-I", os.path.join(mdir, "impact_ledger.py"), "add", "--session", SID,
                            "--target", "docker:local:iso-a", "--change", "Stop the iso-a container for the probe",
                            "--searched", "docker ps -a --filter name=iso-a",
                            "--search-summary", "Nothing on the bridge network references iso-a at all",
                            "--dep", "iso dashboard :: loses its feed :: fix"],
                           capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, timeout=30, cwd="/")
        eq(r.returncode, 0, "rc (%r)" % r.stderr[-300:])
        check(REAL_HOME + "/.claude" not in r.stdout and "change-impact-isolated-" in r.stdout,
              "the ledger went to an isolated home: %r" % r.stdout)
        pre = {"session_id": SID, "transcript_path": "/nonexistent/x.jsonl", "cwd": "/",
               "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": "launchctl bootout gui/501/com.example.iso-probe"}}
        subprocess.run([PY, "-I", os.path.join(mdir, "change_impact_gate.py"), "--pre"], input=json.dumps(pre),
                       capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, timeout=60, cwd="/")
    finally:
        shutil.rmtree(mdir, ignore_errors=True)
    eq(leaked(before, snapshot()), [], "nothing written to the real state dirs")


CASES = [
    ("guard_functions_exist_and_are_not_predicates", case_guard_functions_exist_and_are_not_predicates),
    ("ledger_refuses_real_home_when_test_mode_is_wrong", case_ledger_refuses_real_home_when_test_mode_is_wrong),
    ("gate_refuses_real_home_when_test_mode_is_wrong", case_gate_refuses_real_home_when_test_mode_is_wrong),
    ("unmutated_copy_still_uses_the_test_home", case_unmutated_copy_still_uses_the_test_home),
    ("test_mode_without_variable_is_isolated", case_test_mode_without_variable_is_isolated),
]

if __name__ == "__main__":
    main("test_test_isolation", CASES)
