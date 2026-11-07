"""[LIVE-closed-entry] A closed entry whose evidence the Stop gate rejects must be repairable.

The dead end this prevents: an entry is closed once both dependents are verified. Stop then
rejects dep 1's evidence ("evidence text also appears in a tool input"), `update` refuses
(closed entry) and `close --superseded-by` refuses ("already closed"), so every turn of the
session is blocked.

(1) PREVENT: `update --state verified --evidence` runs the gate's provenance checks against the
    session transcript and refuses evidence the gate would reject.
(2) REPAIR: on a closed entry, `update --dep N --verify-cmd … --evidence …` re-evidences a
    verified dependent, and `close --superseded-by E<m>` works when E<m> is valid, covers every
    target and lists every dependent.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402
from test_gate_stop import bash_run, block_reason, is_pass, stop, ts, user  # noqa: E402

TARGET = "launchd:local:com.claude.a2a-gateway"
DEP = "a2a-gateway-8420"
VAR = "GATEWAY_LISTEN_MODE_V2"
PS = "ps eww 4242 | grep -o %s" % VAR                     # the var name is in the INPUT
HEALTH = "curl -s -o /dev/null -w 'http_code=%{http_code}' http://127.0.0.1:8420/health"
HEALTH_OUT = "http_code=200 at 2026-10-06T13:56:43.879936+00:00"
APP = [{"ts": "2026-10-06T13:50:00Z", "tool": "Bash", "trigger_id": "H-LAUNCHCTL", "target": TARGET,
        "input_sha256": "0" * 64}]
SEARCH = "grep -rn a2a-gateway ~/Library/LaunchAgents"


def _entry(eid="E2", dep_over=None, **over):
    d = G.dep(1, name=DEP, state="verified", action="fix", verification=G.verification(PS, VAR))
    d.update(dep_over or {})
    e = G.entry(eid, targets=(TARGET,), dependents=[d], applications=list(APP),
                change_description="Restart the a2a gateway with the new listen mode env",
                dependents_search={"commands": [SEARCH],
                                   "summary": "Only the gateway health check reads a2a-gateway on port 8420"})
    e.update(over)
    return e


def _tx(home, extra=()):
    """The transcript where the CLI and the gate find it: <home>/.claude/projects/-w/<SID>.jsonl."""
    d = os.path.join(home, ".claude", "projects", "-w")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, G.SID + ".jsonl")
    rows = [user("go", t=ts(-30))] + bash_run("s1", SEARCH, "") + bash_run("p1", PS, VAR) \
        + bash_run("h1", HEALTH, HEALTH_OUT) + list(extra)
    with open(p, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    return p


def _cli(home, *args):
    return G.run_cli(home, ["/usr/bin/python3", "-I", G.LEDGER_PY] + list(args))


def case_update_rejects_agent_written_evidence():
    """(1) the live repro: the evidence string also appears in a tool INPUT."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [_entry(dep_over={"state": "planned", "verification": None})])
    _tx(home)
    r = _cli(home, "update", "--session", G.SID, "--entry", "E2", "--dep", "1", "--state", "verified",
             "--verify-cmd", PS, "--evidence", VAR)
    check(r.returncode != 0, "agent-written evidence must be refused at update time: %r" % r.stdout)
    out = r.stdout + r.stderr
    check("tool input" in out and "paste an excerpt of command OUTPUT, not text you typed" in out, out)
    eq(G.read_ledger(home, G.SID)["entries"][0]["dependents"][0]["state"], "planned", "nothing written")
    r = _cli(home, "update", "--session", G.SID, "--entry", "E2", "--dep", "1", "--state", "verified",
             "--verify-cmd", HEALTH, "--evidence", HEALTH_OUT)
    eq(r.returncode, 0, "output evidence accepted (%r)" % (r.stdout + r.stderr))


def case_closed_entry_re_evidence():
    """(2) re-evidence a verified dependent of a closed entry; it stays closed, history-logged."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [_entry(status="closed", closed_at=ts(-5))])
    tp = _tx(home)
    reason = block_reason(stop(home, tp))
    check("appears in a tool input" in reason, reason)
    r = _cli(home, "update", "--session", G.SID, "--entry", "E2", "--dep", "1", "--verify-cmd", HEALTH,
             "--evidence", HEALTH_OUT)
    eq(r.returncode, 0, "re-evidence on a closed entry (%r)" % (r.stdout + r.stderr))
    e = G.read_ledger(home, G.SID)["entries"][0]
    eq((e["status"], e["dependents"][0]["state"]), ("closed", "verified"), "still closed and verified")
    check(any(h.get("event") == "re_evidenced" for h in e.get("history") or []), "audit-logged")
    check(is_pass(stop(home, tp)), "Stop passes after the repair")


def case_closed_entry_re_evidence_only():
    home = G.new_home()
    G.write_ledger(home, G.SID, [_entry(status="closed", closed_at=ts(-5))])
    _tx(home)
    for args in (["--dep", "1", "--state", "planned"], ["--add-dep", "x :: y z :: fix"],
                 ["--dep", "1", "--action", "accepted_by_operator", "--quote", "fine"]):
        r = _cli(home, "update", "--session", G.SID, "--entry", "E2", *args)
        check(r.returncode != 0, "%s must stay refused on a closed entry" % args)


def case_close_superseded_by_on_closed_entry():
    """(2) a closed E2 superseded by E3, which lists the same dependent with output evidence.
    [REVIEW-364e4b0 H1] E2's own dependents are still checked: re-evidence is their repair."""
    home = G.new_home()
    e3 = _entry("E3", dep_over={"verification": G.verification(HEALTH, HEALTH_OUT)}, applications=[])
    G.write_ledger(home, G.SID, [_entry(status="closed", closed_at=ts(-5)), e3])
    tp = _tx(home)
    check(not is_pass(stop(home, tp)), "blocks on E2 before the repair")
    r = _cli(home, "close", "--session", G.SID, "--entry", "E2", "--superseded-by", "E3")
    eq(r.returncode, 0, "supersede an already-closed entry (%r)" % (r.stdout + r.stderr))
    eq(G.read_ledger(home, G.SID)["entries"][0].get("superseded_by"), "E3", "recorded")
    reason = block_reason(stop(home, tp))
    check("appears in a tool input" in reason, "E2's own dependent is still checked: %r" % reason)
    r = _cli(home, "update", "--session", G.SID, "--entry", "E2", "--dep", "1", "--verify-cmd", HEALTH,
             "--evidence", HEALTH_OUT)
    eq(r.returncode, 0, "re-evidence the superseded entry (%r)" % (r.stdout + r.stderr))
    check(is_pass(stop(home, tp)), "Stop passes once E2's dependent has output evidence")


def case_supersede_does_not_launder_evidence():
    """[REVIEW-364e4b0 H1] the adversarial repro: an OLDER entry with a same-named verified
    dependent must not stand in for fabricated evidence of a later change."""
    home = G.new_home()
    e1 = _entry("E1", dep_over={"verification": G.verification(HEALTH, HEALTH_OUT)}, applications=[],
                status="closed", closed_at=ts(-20), change_description="earlier unrelated tweak")
    e2 = _entry("E2", dep_over={"state": "planned", "verification": None},
                change_description="second dangerous change")
    G.write_ledger(home, G.SID, [e1, e2])
    tp = _tx(home)
    r = _cli(home, "update", "--session", G.SID, "--entry", "E2", "--dep", "1", "--state", "verified",
             "--verify-cmd", "curl -s http://127.0.0.1:9999/never-run", "--evidence", "http_code=200 fabricated output")
    eq(r.returncode, 0, "the update-time check fails open on a never-run command (%r)" % (r.stdout + r.stderr))
    r = _cli(home, "close", "--session", G.SID, "--entry", "E2", "--superseded-by", "E1")
    eq(r.returncode, 0, "supersede accepted (%r)" % (r.stdout + r.stderr))
    reason = block_reason(stop(home, tp))
    check("never run this session" in reason, "fabricated evidence still blocks: %r" % reason)


def case_supersede_needs_every_dependent():
    home = G.new_home()
    e3 = _entry("E3", dependents=[], none_reason="nothing depends on the gateway restart at all, checked",
                applications=[])
    G.write_ledger(home, G.SID, [_entry(status="closed", closed_at=ts(-5)), e3])
    _tx(home)
    r = _cli(home, "close", "--session", G.SID, "--entry", "E2", "--superseded-by", "E3")
    check(r.returncode != 0 and DEP in (r.stdout + r.stderr), "E3 must list E2's dependents: %r" % r.stdout)


CASES = [
    ("update_rejects_agent_written_evidence", case_update_rejects_agent_written_evidence),
    ("closed_entry_re_evidence", case_closed_entry_re_evidence),
    ("closed_entry_re_evidence_only", case_closed_entry_re_evidence_only),
    ("close_superseded_by_on_closed_entry", case_close_superseded_by_on_closed_entry),
    ("supersede_needs_every_dependent", case_supersede_needs_every_dependent),
    ("supersede_does_not_launder_evidence", case_supersede_does_not_launder_evidence),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_closed_entry_repair", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
