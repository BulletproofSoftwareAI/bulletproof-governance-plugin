#!/usr/bin/env python3
"""Every message the change-impact gate and ledger show states the rule itself.

The texts an agent or a user sees (the PreToolUse deny, the TAMPER deny, the Stop
blocks, the SessionStart context, the printed repairs and the ledger's --help) must not
point at a private instruction file ("CLAUDE.md", a section sign), at one operator's
incident history, or at one person through gendered pronouns.

Run: /usr/bin/python3 tests/test_neutral_messages.py
"""
from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, PY, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402

LAUNCH = "launchctl bootout gui/501/com.example.change-impact-smoke"
# A private instruction file, a section reference, a dated incident, a gendered pronoun.
FORBIDDEN = re.compile(r"CLAUDE\.md|\u00a7\s*\d|2026-09-29|\b(he|him|his|himself)\b", re.I)


def ts(minutes=0):
    return G.iso(G.now_dt() + datetime.timedelta(minutes=minutes))


def neutral(text, where):
    hits = sorted({m.group(0) for m in FORBIDDEN.finditer(text)})
    check(not hits, "%s cites %r:\n%s" % (where, hits, text))


def _tx(home, entries):
    d = os.path.join(home, "projects", "-w")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, G.SID + ".jsonl")
    with open(p, "w") as fh:
        for e in entries:
            fh.write(json.dumps(e) + "\n")
    return p


def _stop(home, tp):
    payload = {"session_id": G.SID, "transcript_path": tp, "hook_event_name": "Stop",
               "stop_hook_active": False, "cwd": "/w"}
    r = G.run_gate(home, payload, mode="--stop")
    out = json.loads(r.stdout)
    eq(out.get("decision"), "block", "decision")
    notice = out["reason"]
    neutral(notice, "Stop notice")
    # The full text (items, repairs) is in the detail file the notice's last line names.
    last = notice.split("\n")[-1]
    pointer = " for each item's problem and exact repair command, resolve them, then end the turn."
    if last.startswith("Read ") and last.endswith(pointer):
        with open(last[len("Read "):-len(pointer)], encoding="utf-8") as fh:
            return fh.read().rstrip("\n")
    return notice


def case_high_deny_is_neutral():
    home = G.new_home()
    reason = G.deny_reason(G.run_gate(home, G.bash(LAUNCH)))
    check("Why: " in reason and "Do this, in order:" in reason, reason)
    neutral(reason, "HIGH deny")


def case_tamper_deny_is_neutral():
    home = G.new_home()
    reason = G.deny_reason(G.run_gate(home, G.bash("mv ~/.claude/settings.json /tmp/x")))
    check("TAMPER-GOVSURFACE" in reason and "no ledger entry can cover" in reason, reason)
    neutral(reason, "TAMPER deny")


def case_stop_ledger_open_is_neutral():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry(dependents=[G.dep(ts=ts(-10))])])
    tp = _tx(home, [{"type": "user", "message": {"role": "user", "content": "go"}, "timestamp": ts(-20),
                     "isSidechain": False}])
    reason = _stop(home, tp)
    check(reason.startswith("CHANGE-IMPACT LEDGER OPEN"), reason)
    check("accepted_by_operator" in reason, reason)
    neutral(reason, "Stop LEDGER OPEN block")


def case_stop_unverifiable_is_neutral():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry(dependents=[G.dep(
        ts=ts(-10), state="verified",
        verification=G.verification("docker ps -a --filter name=smoke", "CONTAINER ID   IMAGE   smoke-a   Exited (0) 2 minutes ago"))])])
    reason = _stop(home, "/nonexistent/x.jsonl")
    check(reason.startswith("CHANGE-IMPACT EVIDENCE UNVERIFIABLE"), reason)
    neutral(reason, "Stop UNVERIFIABLE block")


def case_session_start_is_neutral():
    home = G.new_home()
    key = "aaaaaaaa-1111-4333-8444-555555555555"
    G.write_ledger(home, key, [G.entry(dependents=[G.dep(ts=ts(-60))], created=ts(-60))],
                   last_stop_check=ts(1))
    r = G.run_gate(home, {"session_id": "99999999-2222-4333-8444-555555555555",
                          "hook_event_name": "SessionStart", "source": "startup"}, mode="--session-start")
    ctx = json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]
    check(ctx.startswith("CHANGE-IMPACT: 1 open downstream-impact item(s)"), ctx)
    neutral(ctx, "SessionStart context")


def case_every_printed_repair_is_neutral():
    sys.path.insert(0, GOV_DIR)
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_gate_neutral", os.path.join(GOV_DIR, "change_impact_gate.py"))
    gm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gm)
    for prefix, tmpl in gm.REPAIRS:
        neutral(tmpl, "repair for %r" % prefix)


def case_repair_placeholders_are_rejected_as_text():
    """Every <placeholder> a repair or deny prints is one the ledger refuses as free text."""
    sys.path.insert(0, GOV_DIR)
    import impact_ledger as L
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_gate_neutral2", os.path.join(GOV_DIR, "change_impact_gate.py"))
    gm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gm)
    quote = [t for p, t in gm.REPAIRS if p.startswith("accepted_by_operator")]
    eq(len(quote), 1, "one accepted_by_operator repair")
    ph = re.findall(r"'(<[^']+>)'", quote[0])
    check(ph, "the quote repair prints a placeholder: %r" % quote[0])
    for p in ph:
        check(any(m in p for m in L.PLACEHOLDER_MARKERS), "placeholder %r is not refused as text" % p)


def case_ledger_help_is_neutral():
    r = subprocess.run([PY, "-I", os.path.join(GOV_DIR, "impact_ledger.py"), "--help"],
                       capture_output=True, text=True, timeout=30)
    check("impact_ledger.py" in r.stdout, r.stdout + r.stderr)
    neutral(r.stdout, "impact_ledger.py --help")


CASES = [
    ("high_deny_is_neutral", case_high_deny_is_neutral),
    ("tamper_deny_is_neutral", case_tamper_deny_is_neutral),
    ("stop_ledger_open_is_neutral", case_stop_ledger_open_is_neutral),
    ("stop_unverifiable_is_neutral", case_stop_unverifiable_is_neutral),
    ("session_start_is_neutral", case_session_start_is_neutral),
    ("every_printed_repair_is_neutral", case_every_printed_repair_is_neutral),
    ("repair_placeholders_are_rejected_as_text", case_repair_placeholders_are_rejected_as_text),
    ("ledger_help_is_neutral", case_ledger_help_is_neutral),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_neutral_messages", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
