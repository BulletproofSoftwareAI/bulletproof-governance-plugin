#!/usr/bin/env python3
"""Regression suite for estate_constraint_gate.py.

Fixtures live in this FILE, not in Bash arguments, so running the suite is itself a
benign command — the same technique the destructive_action_guard suite uses, for the
same reason: a guard cannot be tested with commands that trip the guard.

Set GATE_PATH to test a candidate build before installing it; defaults to the
copy in this repo. Runs against guards/examples/estate.example.yaml in a scratch HOME.

Layers:
  1. evaluate() called directly — every static case.
  2. stateful cases (rate_limit, precondition) with the state dir manipulated directly.
  3. end-to-end through stdin, proving the JSON contract Claude Code actually reads.
  4. kind coverage: every predicate kind the engine implements has an enforced
     constraint in the example model, and every one of those constraints fired in
     layers 1-2 (so a change to the example cannot silently drop a kind).
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time

import tempfile

_GUARDS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = os.environ.get("GATE_PATH", os.path.join(_GUARDS, "estate_constraint_gate.py"))

# Isolation: the gate reads ~/.claude/ontology/estate.yaml and keeps rate/probe state in
# ~/.claude/state/estate-gate, and clear_state() deletes that state dir. So the whole
# suite runs under a scratch HOME holding the SYNTHETIC example model -- never the
# operator's real model or state. ESTATE_MODEL=<path> tests another model file.
_FAKE_HOME = tempfile.mkdtemp(prefix="estate-gate-test-home-")
os.makedirs(os.path.join(_FAKE_HOME, ".claude", "ontology"))
# The example model and the cases below name the example account home /Users/alice; both
# are re-rooted onto the scratch HOME so literal and ~ forms resolve to the same tree.
with open(os.environ.get("ESTATE_MODEL") or os.path.join(_GUARDS, "examples", "estate.example.yaml")) as _fh:
    _model_text = _fh.read().replace("/Users/alice", _FAKE_HOME)
with open(os.path.join(_FAKE_HOME, ".claude", "ontology", "estate.yaml"), "w") as _fh:
    _fh.write(_model_text)
os.environ["HOME"] = _FAKE_HOME


def _rehome(cases):
    out = []
    for tool, arg, expected, note in cases:
        if isinstance(arg, str):
            arg = arg.replace("/Users/alice", _FAKE_HOME)
        elif isinstance(arg, dict):
            arg = {k: (v.replace("/Users/alice", _FAKE_HOME) if isinstance(v, str) else v)
                   for k, v in arg.items()}
        out.append((tool, arg, expected, note))
    return out

spec = importlib.util.spec_from_file_location("gate_under_test", GATE)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

MODEL = gate.load_model()
BASH = "Bash"

# Constraint ids named by any decision in layers 1-2 (messages say "constraint `<id>`").
FIRED = set()


def _eval(tool, tool_input, model=None):
    import re
    result = gate.evaluate(tool, tool_input, MODEL if model is None else model)
    if result and model is None:
        FIRED.update(re.findall(r"constraint `([^`]+)`", result[1]))
    return result

# (tool_name, tool_input, expected severity or None, why this case exists)
CASES = [
    # --- must fire -------------------------------------------------------
    (BASH, "ssh db1 apt-get install -y nginx",
     "deny", "public-ingress component on db1 — the canonical forbidden-role violation"),
    (BASH, "ssh root@192.0.2.23 docker run cloudflared tunnel run",
     "deny", "tunnel on db1, reached by public address rather than alias"),
    (BASH, "ssh edge1 'apt install -y rabbitmq-server'",
     "deny", "message-broker role on edge1, a different host's forbidden list"),
    (BASH, "ssh -p 22 root@app1 uptime",
     "deny", "port 22 on a fleet host that listens on 2200"),
    (BASH, "ssh build1 'docker compose up -d'",
     "ask", "new containers on build1, a closed host — judgment call, so ask"),
    (BASH, "ssh edge1 'systemctl enable grafana-server'",
     "ask", "new unit on edge1, not one of its existing services"),
    (BASH, "ssh build1 'docker login -u ci registry.example.com'",
     "deny", "build1's registry token expired"),
    (BASH, "ssh build1 'docker login registry.example.com && systemctl enable newsvc'",
     "deny", "expired token outranks the placement ask — deny wins"),

    # --- must stay silent (false-positive guards) -------------------------
    (BASH, "ssh db1 'tail -50 /var/log/nginx/access.log'",
     None, "reading a log that names a role token is not installing it"),
    (BASH, "ssh app1 'docker compose up -d'",
     None, "app1 accepts new services — placement rule must not fire there"),
    (BASH, "grep -rn nginx ~/notes",
     None, "local grep mentioning a role token, no remote invocation"),
    (BASH, "ssh db1 'systemctl enable pgbackrest'",
     None, "pgbackrest is an existing db1 service — maintenance, not new placement"),
    (BASH, "ssh app1 'apt-get install -y nginx'",
     None, "app1 declares no forbidden roles"),
    (BASH, 'echo "ssh db1 apt install nginx"',
     None, "benign override — echoing a command is not running it"),
    (BASH, "ssh -p 2200 root@db1 uptime",
     None, "correct port"),
    (BASH, "ssh build1 'docker ps'",
     None, "read-only container listing"),
    (BASH, "ssh edge1 'cat /etc/caddy/Caddyfile'",
     None, "reading a config is not standing up a service"),
    (BASH, "ssh app1 'docker login registry.example.com'",
     None, "app1's token has no recorded expiry — unknown is not expired"),
    (BASH, "cd ~/Code && npm install && npm run build",
     None, "ordinary local development"),
    (BASH, "ssh db1 'patronictl list'",
     None, "reading cluster status is not a failover"),
    ("mcp__example-dns__listZones", None,
     None, "read-only zone listing must not be rate-limited"),

    # --- forbidden_path: writes refused, reads and copies OUT allowed ------
    (BASH, "mkdir -p /Users/alice/Releases/published/v2.0",
     "deny", "creating a new release directory in the published tree"),
    (BASH, "git clone https://github.com/x/y.git ~/Releases/published/y",
     "deny", "cloning into the published tree"),
    (BASH, "echo hi > ~/Releases/published/notes.txt",
     "deny", "redirect into the published tree"),
    (BASH, "cp ~/Releases/staging/app.tar.gz ~/Releases/published/app.tar.gz",
     "deny", "copying INTO the tree — destination position"),
    (BASH, "cp ~/Releases/published/app.tar.gz ~/Releases/staging/app.tar.gz",
     None, "copying OUT of the tree is a read of it, must not be blocked"),
    (BASH, "rm -rf ~/Releases/published/junk",
     None, "deleting from the tree is allowed — rm is not a write verb here"),
    (BASH, "ls -la ~/Releases/published",
     None, "listing is a read"),
    (BASH, "grep -rn TODO /Users/alice/Releases/published",
     None, "reading the published tree"),
    (BASH, "mkdir -p ~/Releases/staging/v2.0",
     None, "the canonical location is unrestricted"),
]

# (tool, tool_input, expected, note) — file tools name their target outright
FILE_TOOL_CASES = [
    ("Write", {"file_path": "/Users/alice/Releases/published/app/manifest.json", "content": "x"},
     "deny", "Write into the published tree"),
    ("Edit", {"file_path": os.path.expanduser("~/Releases/published/a/b.txt")},
     "deny", "Edit into the published tree, tilde form"),
    ("Write", {"file_path": "/Users/alice/Releases/staging/app/manifest.json", "content": "x"},
     None, "Write into the canonical tree"),
    ("Write", {"file_path": "/Users/alice/Releases/notes.md", "content": "x"},
     None, "Releases/ outside published/ is unrelated"),
]

CASES = _rehome(CASES)
FILE_TOOL_CASES = _rehome(FILE_TOOL_CASES)


def clear_state():
    shutil.rmtree(gate.STATE_DIR, ignore_errors=True)


def run_static():
    clear_state()
    passed = failed = 0
    for tool, cmd, expected, note in CASES:
        ti = {"command": cmd} if cmd is not None else {}
        result = _eval(tool, ti)
        actual = result[0] if result else None
        ok = actual == expected
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        label = (cmd or tool)[:60]
        print(f"  [{'PASS' if ok else 'FAIL'}] {actual or 'allow':5} (want {expected or 'allow':5})  {label}")
        if not ok:
            print(f"         ^ {note}")
            if result:
                print(f"         reason: {result[1].splitlines()[0]}")
    return passed, failed


def run_file_tools():
    clear_state()
    passed = failed = 0
    for tool, ti, expected, note in FILE_TOOL_CASES:
        result = _eval(tool, ti)
        actual = result[0] if result else None
        ok = actual == expected
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        print(f"  [{'PASS' if ok else 'FAIL'}] {actual or 'allow':5} (want {expected or 'allow':5})  "
              f"{tool} {ti['file_path']}")
        if not ok:
            print(f"         ^ {note}")
    return passed, failed


def run_rate_limit():
    """First publish allowed and starts the window; an immediate repeat denied."""
    clear_state()
    tool = "mcp__example-dns__publishZone"
    checks = []

    first = _eval(tool, {})
    checks.append(("first publish allowed (opens the window)", first is None))

    second = _eval(tool, {})
    checks.append(("immediate repeat denied", second is not None and second[0] == "deny"))

    other = _eval("mcp__example-dns__rollbackZone", {})
    checks.append(("sibling rollback also denied (shared window)",
                   other is not None and other[0] == "deny"))

    # Age the window past its limit and confirm it reopens.
    st = gate.read_state("rate", "dns-zone-publish-cooldown")
    st["last_invoked_at"] = time.time() - 3600
    gate.write_state("rate", "dns-zone-publish-cooldown", st)
    reopened = _eval(tool, {})
    checks.append(("window reopens after it elapses", reopened is None))

    passed = failed = 0
    for note, ok in checks:
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        print(f"  [{'PASS' if ok else 'FAIL'}] {note}")
    return passed, failed


def run_precondition():
    """db failover: no evidence -> ask, failed probe -> deny, fresh pass -> allow."""
    cmd = "ssh db1 'patronictl switchover --force'"
    checks = []

    clear_state()
    r = _eval(BASH, {"command": cmd})
    checks.append(("no evidence -> ask", r is not None and r[0] == "ask"))

    gate.write_state("probe", "replica-lag", {
        "checked_at": time.time() - 99999, "checked_at_human": "long ago",
        "observed": "ok", "expect": "ok", "passed": True})
    r = _eval(BASH, {"command": cmd})
    checks.append(("stale evidence -> ask", r is not None and r[0] == "ask"))

    gate.write_state("probe", "replica-lag", {
        "checked_at": time.time(), "checked_at_human": "now",
        "observed": "lagging", "expect": "ok", "passed": False})
    r = _eval(BASH, {"command": cmd})
    checks.append(("fresh FAILED probe -> deny", r is not None and r[0] == "deny"))

    gate.write_state("probe", "replica-lag", {
        "checked_at": time.time(), "checked_at_human": "now",
        "observed": "ok", "expect": "ok", "passed": True})
    r = _eval(BASH, {"command": cmd})
    checks.append(("fresh PASSING probe -> allow", r is None))

    r = _eval(BASH, {"command": "ssh db1 'pg_ctl status'"})
    checks.append(("status read never triggers the precondition", r is None))

    clear_state()
    r = _eval(BASH, {"command": "ssh db1 'pg_ctl promote -D /var/lib/postgresql/data'"})
    checks.append(("the second trigger shape (pg_ctl promote) also needs evidence",
                   r is not None and r[0] == "ask"))

    passed = failed = 0
    for note, ok in checks:
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        print(f"  [{'PASS' if ok else 'FAIL'}] {note}")
    return passed, failed


def run_messages():
    """The engine holds no estate facts: where-to-deploy advice names the MODEL's accepting
    hosts, never a host name written into the engine."""
    import copy
    m = copy.deepcopy(MODEL)
    for h in m["hosts"].values():
        h["accepts_new_services"] = False
    m["hosts"]["box9"] = {"address": "198.51.100.9", "aliases": ["box9"], "ssh_port": 2222,
                          "roles": [], "forbidden_roles": [], "accepts_new_services": True}
    checks = []
    clear_state()
    for cmd, want in (("ssh db1 apt-get install -y nginx", "deny"),
                      ("ssh build1 'docker compose up -d'", "ask")):
        r = gate.evaluate(BASH, {"command": cmd}, m)
        msg = r[1] if r else ""
        advice = msg.rsplit("\n\n", 1)[-1]
        checks.append((f"{want}: advice names the model's accepting host ({cmd[:28]})",
                       r is not None and r[0] == want and "box9" in advice))
        checks.append((f"{want}: advice names no host the model does not accept ({cmd[:28]})",
                       r is not None and "app1" not in advice))
    passed = failed = 0
    for note, ok in checks:
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        print(f"  [{'PASS' if ok else 'FAIL'}] {note}")
    return passed, failed


def run_e2e():
    clear_state()
    probes = [
        ({"tool_name": BASH, "tool_input": {"command": "ssh db1 apt-get install -y nginx"}}, "deny"),
        ({"tool_name": BASH, "tool_input": {"command": "ssh build1 'docker ps'"}}, "allow"),
        ({"tool_name": BASH, "tool_input": {"command": "ssh db1 'patronictl failover'"}}, "ask"),
    ]
    passed = failed = 0
    for payload, expected in probes:
        proc = subprocess.run([sys.executable, GATE], input=json.dumps(payload),
                              capture_output=True, text=True, timeout=20)
        try:
            decision = json.loads(proc.stdout)["hookSpecificOutput"]["permissionDecision"]
        except Exception as exc:
            decision = f"UNPARSEABLE ({exc}): {proc.stdout[:80]!r}"
        ok = decision == expected
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        label = payload["tool_input"].get("command", payload["tool_name"])[:44]
        print(f"  [{'PASS' if ok else 'FAIL'}] rc={proc.returncode} decision={decision} "
              f"(want {expected})  {label}")
        if proc.stderr.strip():
            print(f"         stderr: {proc.stderr.strip()[:160]}")
    return passed, failed


def run_kind_coverage():
    """Every implemented kind has an enforced constraint in the model, each of those fired
    above, all three `enforced` states appear, and --coverage prints every constraint."""
    cons = MODEL.get("constraints") or []
    enforced = [c for c in cons if c.get("enforced") is True]
    kinds = {c.get("kind") for c in enforced}
    checks = [("model has an enforced constraint of every implemented kind (%s)"
               % ", ".join(sorted(gate.IMPLEMENTED_KINDS)), gate.IMPLEMENTED_KINDS <= kinds),
              ("every enforced kind is implemented", kinds <= gate.IMPLEMENTED_KINDS),
              ("model shows all three enforced states (true, external, false)",
               {True, "external", False} <= {c.get("enforced") for c in cons})]
    for c in enforced:
        checks.append(("constraint %s (%s) fired in a case above" % (c["id"], c["kind"]),
                       c["id"] in FIRED))
    proc = subprocess.run([sys.executable, GATE, "--coverage"], capture_output=True, text=True,
                          timeout=20)
    checks.append(("--coverage exits 0 and lists every constraint id",
                   proc.returncode == 0 and all(c["id"] in proc.stdout for c in cons)))
    passed = failed = 0
    for note, ok in checks:
        passed, failed = (passed + 1, failed) if ok else (passed, failed + 1)
        print(f"  [{'PASS' if ok else 'FAIL'}] {note}")
    return passed, failed


if __name__ == "__main__":
    print(f"gate under test: {GATE}\n")
    totals = [0, 0]
    for title, fn in [("static: evaluate()", run_static),
                      ("file tools: forbidden_path", run_file_tools),
                      ("stateful: rate_limit", run_rate_limit),
                      ("stateful: precondition", run_precondition),
                      ("messages: advice comes from the model", run_messages),
                      ("end-to-end: stdin -> JSON decision", run_e2e),
                      ("kind coverage: every implemented kind exercised", run_kind_coverage)]:
        print(f"=== {title} ===")
        p, f = fn()
        totals[0] += p
        totals[1] += f
        print()
    clear_state()
    print(f"{totals[0]}/{sum(totals)} passed, {totals[1]} failed")
    sys.exit(1 if totals[1] else 0)
