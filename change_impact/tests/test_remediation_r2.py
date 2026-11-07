#!/usr/bin/env python3
"""Builder-2c, round 2: reproductions of the Gemini re-review (R2-1..R2-3).

R2-1  a tool-based verification (Read, Grep, Glob, NotebookRead …) that reads
      a file written this session is trivial.
R2-2  impact_ledger.applied_entries fails CLOSED on an unreadable, symlinked
      or otherwise unusable shadow log; malformed lines are skipped one by one.
R2-3  a Bash command that cannot be parsed for writes (or a subagent file that
      was not read) makes the written-set UNKNOWN from that point on; an
      exception inside the transcript checks is "unverifiable" (H-7 block once).

Run: /usr/bin/python3 tests/test_remediation_r2.py
"""
from __future__ import annotations

import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, PY, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402
import test_gate_stop as S  # noqa: E402
import test_remediation_b2 as B  # noqa: E402

EV = B.EV
EV_B64 = B.EV_B64
UNKNOWN_MSG = "could not be parsed for writes"
TRIVIAL_MSG = "trivial or only reads a file written this session"
# More than MAX_REDIRECTS (4000) redirects: the classifier raises Unclassifiable.
UNPARSABLE = "echo %s | base64 -d" % EV_B64 + " > /dev/null" * 4001 + " > /tmp/ci-r23.txt"


def _verified_tool(home, tool):
    S.ledger_with(home, [S.old_dep(state="verified", verification=G.verification("tool:" + tool, EV))])


def _stop(home, entries):
    return S.stop(home, S.write_tx(home, [S.user("go", t=S.ts(-20))] + entries))


def _blocked_with(r, text):
    reason = S.block_reason(r)
    check(text in reason, reason)
    return reason


# ---------------------------------------------------------------------------
# R2-1: tool-based verification that reads a session-written file
# ---------------------------------------------------------------------------

def case_r2_1_read_of_bash_written_file_blocks():
    home = G.new_home()
    _verified_tool(home, "Read")
    _blocked_with(_stop(home, S.bash_run("w1", "echo %s | base64 -d > /tmp/ci-out.txt" % EV_B64, "")
                        + [S.tool_use("r1", "Read", {"file_path": "/tmp/ci-out.txt"}),
                           S.tool_result("r1", "1\t" + EV)]), TRIVIAL_MSG)


def case_r2_1_read_of_write_tool_file_blocks():
    home = G.new_home()
    _verified_tool(home, "Read")
    # the Write content is not the evidence, so H-6(a) does not fire; the
    # read-back of a file the agent wrote is what must be rejected
    _blocked_with(_stop(home, [S.tool_use("w1", "Write", {"file_path": "/w/r.txt", "content": "placeholder"}),
                               S.tool_result("w1", "ok"),
                               S.tool_use("r1", "Read", {"file_path": "/w/r.txt"}),
                               S.tool_result("r1", "1\t" + EV)]), TRIVIAL_MSG)


def case_r2_1_grep_and_glob_over_dir_with_written_file_block():
    for tool, inp in (("Grep", {"pattern": "ok: 0 errors", "path": "/tmp/ci-r21"}),
                      ("Grep", {"pattern": "ok: 0 errors"}),                 # no path: the cwd
                      ("Glob", {"pattern": "*.txt", "path": "/tmp/ci-r21"})):
        home = G.new_home()
        _verified_tool(home, tool)
        cwd = "/tmp/ci-r21" if "path" not in inp else "/w"
        _blocked_with(_stop(home, S.bash_run("w1", "echo %s | base64 -d > /tmp/ci-r21/out.txt" % EV_B64, "")
                            + [S.tool_use("g1", tool, inp, cwd=cwd), S.tool_result("g1", EV)]), TRIVIAL_MSG)


def case_r2_1_notebook_read_of_written_file_blocks():
    home = G.new_home()
    _verified_tool(home, "NotebookRead")
    _blocked_with(_stop(home, S.bash_run("w1", "cp /tmp/src.ipynb /w/n.ipynb", "")
                        + [S.tool_use("r1", "NotebookRead", {"notebook_path": "/w/n.ipynb"}),
                           S.tool_result("r1", EV)]), TRIVIAL_MSG)


def case_r2_1_read_of_unwritten_file_passes():
    home = G.new_home()
    _verified_tool(home, "Read")
    r = _stop(home, S.bash_run("w1", "echo %s | base64 -d > /tmp/ci-other.txt" % EV_B64, "")
              + [S.tool_use("r1", "Read", {"file_path": "/var/log/smoke/app.log"}),
                 S.tool_result("r1", "1\t" + EV)])
    check(S.is_pass(r), "a file the agent did not write is real evidence")


def case_r2_1_one_genuine_read_among_trivial_ones_passes():
    home = G.new_home()
    _verified_tool(home, "Read")
    r = _stop(home, S.bash_run("w1", "echo %s | base64 -d > /tmp/ci-out.txt" % EV_B64, "")
              + [S.tool_use("r1", "Read", {"file_path": "/tmp/ci-out.txt"}), S.tool_result("r1", EV),
                 S.tool_use("r2", "Read", {"file_path": "/var/log/smoke/app.log"}), S.tool_result("r2", EV)])
    check(S.is_pass(r), "the genuine read pairs")


def case_r2_1_mcp_tool_without_path_still_passes():
    home = G.new_home()
    _verified_tool(home, "mcp__hostinger-mcp__VPS_getVirtualMachinesV1")
    r = _stop(home, S.bash_run("w1", "echo x > /tmp/ci-x.txt", "")
              + [S.tool_use("m1", "mcp__hostinger-mcp__VPS_getVirtualMachinesV1", {"id": 1}),
                 S.tool_result("m1", "vm 1 " + EV)])
    check(S.is_pass(r), "no file is read")


# ---------------------------------------------------------------------------
# R2-2: applied_entries fails closed
# ---------------------------------------------------------------------------

def _shadow_path(home):
    d = os.path.join(home, ".claude", "state", "change-impact-shadow")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    return os.path.join(d, G.now_dt().strftime("%Y-%m-%d") + ".jsonl")


def _row(e):
    return {"session_id": G.SID, "ledger_key": G.SID, "path": "pre", "ts": G.iso(G.now_dt()),
            "outcome": "allowed_covered", "entries": [{"id": e["id"], "created_at": e["created_at"]}],
            "target_sha12": [], "target_masked": []}


def _abandon(home):
    return B._cli(home, "close", "--session", G.SID, "--entry", "E1", "--abandoned",
                  "Plan changed; the container stays up after all")


def _entry_no_apps(home):
    e = B._search_entry(applications=[])
    G.write_ledger(home, G.SID, [e])
    return e


def case_r2_2_malformed_line_skipped_good_row_counts():
    home = G.new_home()
    e = _entry_no_apps(home)
    p = _shadow_path(home)
    with open(p, "w") as fh:
        fh.write("{not json\n" + json.dumps(_row(e)) + "\n\x00\x01garbage\n")
    os.chmod(p, 0o600)
    eq(_abandon(home).returncode, 2, "the good row still refuses abandonment")
    _blocked_with(_stop(home, []), "dependents search not evidenced")


def case_r2_2_only_malformed_lines_is_not_an_application():
    home = G.new_home()
    _entry_no_apps(home)
    p = _shadow_path(home)
    with open(p, "w") as fh:
        fh.write("{not json\n[1, 2]\n")
    os.chmod(p, 0o600)
    eq(_abandon(home).returncode, 0, "malformed lines alone are skipped, not an error")


def _unusable(home, how):
    p = _shadow_path(home)
    if how == "unreadable":
        with open(p, "w") as fh:
            fh.write("{}\n")
        os.chmod(p, 0o000)
    elif how == "symlink":
        bait = os.path.join(G.tmpdir("ci-bait-"), "rows.jsonl")
        with open(bait, "w") as fh:
            fh.write("{}\n")
        os.symlink(bait, p)
    elif how == "dirmode":
        with open(p, "w") as fh:
            fh.write("{}\n")
        os.chmod(os.path.dirname(p), 0o755)


def case_r2_2_unusable_shadow_log_refuses_abandon():
    for how in ("unreadable", "symlink", "dirmode"):
        home = G.new_home()
        _entry_no_apps(home)
        _unusable(home, how)
        r = _abandon(home)
        eq(r.returncode, 2, "%s shadow log: %s" % (how, r.stdout))
        check("shadow log" in r.stdout, r.stdout)


def case_r2_2_unusable_shadow_log_keeps_search_check():
    for how in ("unreadable", "symlink", "dirmode"):
        home = G.new_home()
        _entry_no_apps(home)
        _unusable(home, how)
        _blocked_with(_stop(home, []), "dependents search not evidenced")
        check(S.is_pass(_stop(home, S.bash_run("t1", B.SEARCH, "[]"))), "%s: search evidenced" % how)


def case_r2_2_no_shadow_log_at_all_is_nothing_applied():
    home = G.new_home()
    _entry_no_apps(home)
    check(S.is_pass(_stop(home, [])), "no shadow dir: nothing was applied")
    eq(_abandon(home).returncode, 0, "abandon allowed")


def case_r2_2_lib_returns_unknown_sentinel():
    import impact_ledger as L
    home = G.new_home()
    _unusable(home, "symlink")
    prev = L.home_dir()
    L.configure(home)
    try:
        a = L.applied_entries(G.SID)
    finally:
        L.configure(prev)
    check(getattr(a, "unknown", None), "sentinel carries a reason: %r" % (a,))
    check(("E9", "2026-01-01T00:00:00Z") in a, "every entry counts as applied")


# ---------------------------------------------------------------------------
# R2-3: unparsable Bash writes, skipped subagent files, scan exceptions
# ---------------------------------------------------------------------------

def case_r2_3_unparsable_write_then_cat_blocks():
    home = G.new_home()
    B._verified(home, cmd="cat /tmp/ci-r23.txt")
    _blocked_with(_stop(home, S.bash_run("w1", UNPARSABLE, "") + S.bash_run("t1", "cat /tmp/ci-r23.txt", EV)),
                  UNKNOWN_MSG)


def case_r2_3_unparsable_write_then_read_tool_blocks():
    home = G.new_home()
    _verified_tool(home, "Read")
    _blocked_with(_stop(home, S.bash_run("w1", UNPARSABLE, "")
                        + [S.tool_use("r1", "Read", {"file_path": "/tmp/ci-r23.txt"}), S.tool_result("r1", EV)]),
                  UNKNOWN_MSG)


def case_r2_3_unparsable_write_then_real_check_passes():
    home = G.new_home()
    B._verified(home)
    check(S.is_pass(_stop(home, S.bash_run("w1", UNPARSABLE, "") + S.bash_run("t1", B.VCMD, "h\n" + EV))),
          "a command that reads no file is unaffected")


def case_r2_3_read_before_unparsable_write_passes():
    home = G.new_home()
    B._verified(home, cmd="cat /var/log/smoke/app.log")
    check(S.is_pass(_stop(home, S.bash_run("t1", "cat /var/log/smoke/app.log", EV)
                          + S.bash_run("w1", UNPARSABLE, ""))), "the unknown write came after the result")


def case_r2_3_skipped_subagent_files_make_written_unknown():
    home = G.new_home()
    B._verified(home, cmd="cat /var/log/smoke/app.log")
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", "cat /var/log/smoke/app.log", EV))
    sub = os.path.join(os.path.dirname(tp), G.SID, "subagents")
    os.makedirs(sub)
    for i in range(21):
        with open(os.path.join(sub, "agent-%02d.jsonl" % i), "w") as fh:
            fh.write(json.dumps(S.user("sub", isSidechain=True)) + "\n")
    _blocked_with(S.stop(home, tp), UNKNOWN_MSG)


def _staged_gate(target):
    """A copy of the runtime modules whose ledger import replaces gate
    attribute ``target`` (on __main__) with a function that raises."""
    d = G.tmpdir("ci-stage-")
    for name in ("change_impact_gate.py", "change_impact_classifier.py", "impact_ledger.py"):
        shutil.copy(os.path.join(GOV_DIR, name), os.path.join(d, name))
    with open(os.path.join(d, "impact_ledger.py"), "a") as fh:
        fh.write("\nimport sys as _s\n_m = _s.modules.get('__main__')\n"
                 "def _boom(*a, **k):\n    raise RuntimeError('boom')\n"
                 "if _m is not None and hasattr(_m, 'TxScan'):\n"
                 "    _o, _, _a = %r.rpartition('.')\n"
                 "    setattr(getattr(_m, _o) if _o else _m, _a, _boom)\n" % target)
    return os.path.join(d, "change_impact_gate.py")


def _boom_stop(target, deps=None):
    gate = _staged_gate(target)
    home = G.new_home()
    if deps is None:
        B._verified(home)
    else:
        S.ledger_with(home, deps)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", B.VCMD, EV))
    payload = {"session_id": G.SID, "transcript_path": tp, "hook_event_name": "Stop", "stop_hook_active": False}
    r = G.run_gate(home, payload, mode="--stop", gate=gate)
    payload["stop_hook_active"] = True
    r2 = G.run_gate(home, payload, mode="--stop", gate=gate)
    return r, r2


def case_r2_3_transcript_scan_exception_is_unverifiable():
    r, r2 = _boom_stop("TxScan.feed")
    reason = _blocked_with(r, "transcript scan error")
    check(reason.startswith(S.UNVERIFIABLE), reason)
    check(S.is_pass(r2), "stamp guard: blocks once")


def case_r2_3_transcript_check_exception_is_unverifiable():
    r, r2 = _boom_stop("transcript_problems")
    reason = _blocked_with(r, "transcript check error")
    check(reason.startswith(S.UNVERIFIABLE), reason)
    check(S.is_pass(r2), "stamp guard: blocks once")


def case_r2_3_ledger_check_exception_blocks_once():
    r, _r2 = _boom_stop("ledger_problems")
    reason = _blocked_with(r, "ledger check error")
    check(reason.startswith(S.OWN), reason)
    gate = _staged_gate("ledger_problems")
    home = G.new_home()
    B._verified(home)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", B.VCMD, EV) + [S.feedback(reason)])
    payload = {"session_id": G.SID, "transcript_path": tp, "hook_event_name": "Stop", "stop_hook_active": True}
    check(S.is_pass(G.run_gate(home, payload, mode="--stop", gate=gate)), "own block in chain: blocks once")


CASES = [
    ("r2_1_read_of_bash_written_file_blocks", case_r2_1_read_of_bash_written_file_blocks),
    ("r2_1_read_of_write_tool_file_blocks", case_r2_1_read_of_write_tool_file_blocks),
    ("r2_1_grep_and_glob_over_dir_with_written_file_block", case_r2_1_grep_and_glob_over_dir_with_written_file_block),
    ("r2_1_notebook_read_of_written_file_blocks", case_r2_1_notebook_read_of_written_file_blocks),
    ("r2_1_read_of_unwritten_file_passes", case_r2_1_read_of_unwritten_file_passes),
    ("r2_1_one_genuine_read_among_trivial_ones_passes", case_r2_1_one_genuine_read_among_trivial_ones_passes),
    ("r2_1_mcp_tool_without_path_still_passes", case_r2_1_mcp_tool_without_path_still_passes),
    ("r2_2_malformed_line_skipped_good_row_counts", case_r2_2_malformed_line_skipped_good_row_counts),
    ("r2_2_only_malformed_lines_is_not_an_application", case_r2_2_only_malformed_lines_is_not_an_application),
    ("r2_2_unusable_shadow_log_refuses_abandon", case_r2_2_unusable_shadow_log_refuses_abandon),
    ("r2_2_unusable_shadow_log_keeps_search_check", case_r2_2_unusable_shadow_log_keeps_search_check),
    ("r2_2_no_shadow_log_at_all_is_nothing_applied", case_r2_2_no_shadow_log_at_all_is_nothing_applied),
    ("r2_2_lib_returns_unknown_sentinel", case_r2_2_lib_returns_unknown_sentinel),
    ("r2_3_unparsable_write_then_cat_blocks", case_r2_3_unparsable_write_then_cat_blocks),
    ("r2_3_unparsable_write_then_read_tool_blocks", case_r2_3_unparsable_write_then_read_tool_blocks),
    ("r2_3_unparsable_write_then_real_check_passes", case_r2_3_unparsable_write_then_real_check_passes),
    ("r2_3_read_before_unparsable_write_passes", case_r2_3_read_before_unparsable_write_passes),
    ("r2_3_skipped_subagent_files_make_written_unknown", case_r2_3_skipped_subagent_files_make_written_unknown),
    ("r2_3_transcript_scan_exception_is_unverifiable", case_r2_3_transcript_scan_exception_is_unverifiable),
    ("r2_3_transcript_check_exception_is_unverifiable", case_r2_3_transcript_check_exception_is_unverifiable),
    ("r2_3_ledger_check_exception_blocks_once", case_r2_3_ledger_check_exception_blocks_once),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_remediation_r2", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
