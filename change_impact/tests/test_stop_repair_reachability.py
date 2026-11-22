"""[LIVE-closed-entry] (3) Rule P8: every reason the Stop check can emit has a sanctioned repair.

The reasons are generated from change_impact_gate.py's AST (every problem tuple appended in
ledger_problems, transcript_problems and unverifiable_items, and every `p = ...` reason in the
verified branch), never from a hand list. Each must map to a repair in gate.REPAIRS, and each
repair class is proven by a CLI sequence after which Stop passes (here, or in the named suite).
"""
from __future__ import annotations

import ast
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402
from test_gate_stop import block_reason, is_pass, stop, ts, user, write_tx  # noqa: E402

FNS = ("ledger_problems", "transcript_problems", "unverifiable_items", "_fingerprint_check")


def _leading_text(node, consts):
    """The literal text a reason expression starts with ('' when it starts with a variable)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in consts:
        return consts[node.id]
    if isinstance(node, ast.BinOp):
        return _leading_text(node.left, consts)
    if isinstance(node, ast.IfExp):
        return _leading_text(node.body, consts) + "\0" + _leading_text(node.orelse, consts)
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant))
    return ""


def emitted_reasons():
    src = open(os.path.join(GOV_DIR, "change_impact_gate.py")).read()
    tree = ast.parse(src)
    consts = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and isinstance(n.value, (ast.Constant, ast.BinOp)):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    try:
                        consts[t.id] = ast.literal_eval(n.value) if isinstance(n.value, ast.Constant) else \
                            "".join(c.value for c in ast.walk(n.value) if isinstance(c, ast.Constant)
                                    and isinstance(c.value, str))
                    except ValueError:
                        pass
    out = set()
    for f in tree.body:
        if not (isinstance(f, ast.FunctionDef) and f.name in FNS):
            continue
        for n in ast.walk(f):
            expr = None
            if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "append" and n.args \
                    and isinstance(n.args[0], ast.Tuple) and len(n.args[0].elts) == 4:
                expr = n.args[0].elts[3]
            elif isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "p" for t in n.targets):
                expr = n.value
            if expr is None or (isinstance(expr, ast.Name) and expr.id == "p") or \
                    (isinstance(expr, ast.Constant) and expr.value is None):
                continue
            for text in _leading_text(expr, consts).split("\0"):
                out.add(text)
    return sorted(out)


def case_every_emitted_reason_has_a_repair():
    sys.path.insert(0, GOV_DIR)
    import change_impact_gate as GT
    reasons = emitted_reasons()
    check(len(reasons) >= 12, "the AST walk found the reasons: %r" % reasons)
    check("" not in reasons, "every reason starts with literal text (a reason built from a variable alone "
                             "cannot be mapped): %r" % reasons)
    missing = [r for r in reasons if not GT.repair_for(r, "E1", 1, "K")]
    eq(missing, [], "reasons without a sanctioned repair (rule P8)")


def case_block_prints_the_repair_per_item():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry()])          # one planned fix dependent
    reason = block_reason(stop(home, write_tx(home, [user("go", t=ts(-20))])))
    check("repair: " in reason and "--state verified" in reason, reason)


def _cli(home, *args):
    return G.run_cli(home, ["/usr/bin/python3", "-I", G.LEDGER_PY] + list(args))


def case_repair_still_planned():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry()])
    tp = write_tx(home, [user("go", t=ts(-20))])
    check(not is_pass(stop(home, tp)), "blocks")
    eq(_cli(home, "update", "--session", G.SID, "--entry", "E1", "--dep", "1", "--action", "carried_forward",
            "--note", "Projects/Example Project/cf.md").returncode != 0, True,
       "a carried_forward note must exist first")
    G.write_note(home, "Projects/Example Project/cf.md", "- [ ] smoke dashboard rewire\n")
    r = _cli(home, "update", "--session", G.SID, "--entry", "E1", "--dep", "1", "--action", "carried_forward",
             "--note", "Projects/Example Project/cf.md")
    eq(r.returncode, 0, r.stdout + r.stderr)
    check(is_pass(stop(home, tp)), "passes after the printed repair")


def case_repair_entry_invalid():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry(change_description="short")])
    tp = write_tx(home, [user("go", t=ts(-20))])
    check("entry invalid" in block_reason(stop(home, tp)), "blocks")
    eq(_cli(home, "repair", "--session", G.SID).returncode, 0, "repair sets the bad ledger aside")
    check(is_pass(stop(home, tp)), "passes after repair")


def case_repair_abandoned_but_applied():
    home = G.new_home()
    e1 = G.entry(dependents=[], none_reason="Nothing uses the canary container at all, checked",
                 status="abandoned", closed_at=ts(-5), close_reason="plan changed, the container stays up")
    G.write_ledger(home, G.SID, [e1])
    sd = os.path.join(home, ".claude", "state", "change-impact-shadow")
    os.makedirs(sd, mode=0o700, exist_ok=True)
    sp = os.path.join(sd, G.now_dt().strftime("%Y-%m-%d") + ".jsonl")
    with open(sp, "w") as fh:
        fh.write(json.dumps({"ts": G.iso(G.now_dt()), "session_id": G.SID, "ledger_key": G.SID, "path": "pre",
                             "outcome": "allowed_covered", "target_sha12": [], "target_masked": [],
                             "entries": [{"id": e1["id"], "created_at": e1["created_at"]}]}) + "\n")
    os.chmod(sp, 0o600)
    tp = write_tx(home, [user("go", t=ts(-20))] +
                  __import__("test_gate_stop").bash_run("s1", "systemctl list-dependencies smoke-a.service", ""))
    r = stop(home, tp)
    if is_pass(r):
        raise AssertionError("fixture did not produce ABANDONED_APPLIED")
    check("abandoned" in block_reason(r), block_reason(r))
    e2 = G.entry("E2", dependents=[], none_reason="Nothing uses the canary container at all, checked",
                 dependents_search={"commands": ["systemctl list-dependencies smoke-a.service"],
                                    "summary": "No unit lists smoke-a.service as a dependency here"})
    lg = G.read_ledger(home, G.SID)
    G.write_ledger(home, G.SID, lg["entries"] + [e2])
    r = _cli(home, "close", "--session", G.SID, "--entry", "E1", "--superseded-by", "E2")
    eq(r.returncode, 0, r.stdout + r.stderr)
    check(is_pass(stop(home, tp)), "passes after the supersede: %r" % stop(home, tp).stdout[-400:])


def case_other_classes_proven_elsewhere():
    """verified-but / search / accepted / unverifiable repairs are proven by named cases."""
    here = os.path.dirname(os.path.abspath(__file__))
    want = {"test_closed_entry_repair.py": ("case_closed_entry_re_evidence", "case_close_superseded_by_on_closed_entry"),
            "test_search_evidence.py": ("case_update_searched_re_evidences", "case_closed_entry_can_be_re_evidenced",
                                        "case_close_superseded_by"),
            "test_gate_stop.py": ("def case_",)}
    for f, names in want.items():
        src = open(os.path.join(here, f)).read()
        for n in names:
            check(n in src, "%s lacks %s" % (f, n))


CASES = [
    ("every_emitted_reason_has_a_repair", case_every_emitted_reason_has_a_repair),
    ("block_prints_the_repair_per_item", case_block_prints_the_repair_per_item),
    ("repair_still_planned", case_repair_still_planned),
    ("repair_entry_invalid", case_repair_entry_invalid),
    ("repair_abandoned_but_applied", case_repair_abandoned_but_applied),
    ("other_classes_proven_elsewhere", case_other_classes_proven_elsewhere),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_stop_repair_reachability", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
