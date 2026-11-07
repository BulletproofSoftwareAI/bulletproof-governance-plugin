#!/usr/bin/env python3
"""Builder-2c: reproductions of the Gemini review of Builder-2 (G1-G6, L3-L6)
and the spec-floor checks. Each case is either a reproduction of a real defect
(red before the fix) or a pin that the claim is refuted for the payload shapes
Claude Code actually sends (the V-3 fixture; docs/verification.md, section 1).

Run: /usr/bin/python3 tests/test_remediation_b2.py
"""
from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import PY, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402
import test_gate_stop as S  # noqa: E402

EV = "ok: 0 errors, all 14 checks passed"
EV_B64 = "b2s6IDAgZXJyb3JzLCBhbGwgMTQgY2hlY2tzIHBhc3NlZA=="  # base64 of EV, so EV never appears in an input
VCMD = S.VCMD
# CISO R2 (review of 3a9459f): a search must name the target (smoke-a).
SEARCH = "docker ps -a --filter name=smoke-a"
APP = S.APP
ROOT = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
LONG_DIR = "/Users/alice/Code/x/averyveryverylongdirectoryname0123"
LONG_T = "file:local:/users/alice/code/x/averyveryverylongdirectoryname0123/.env"
HOLDER = ("import fcntl, os, sys, time\nfd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
          "fcntl.flock(fd, fcntl.LOCK_EX)\nprint('held', flush=True)\ntime.sleep(float(sys.argv[2]))\n")


def _lib():
    import impact_ledger as L
    return L


def _gate_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_gate_b2", G.GATE)
    gm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gm)
    return gm


def _cli(home, *args):
    return G.run_cli(home, [PY, G.LEDGER_PY] + list(args))


def _pre_with_lock_held(home, payload):
    """Run --pre while another process holds the ledger lock (gate timeout 1 s)."""
    os.makedirs(G.ledger_dir(home), mode=0o700, exist_ok=True)
    key = G.SID
    p = subprocess.Popen([PY, "-c", HOLDER, os.path.join(G.ledger_dir(home), key + ".lock"), "4"],
                         stdout=subprocess.PIPE, text=True)
    try:
        eq(p.stdout.readline().strip(), "held", "holder")
        r = G.run_gate(home, payload)
    finally:
        p.kill()
        p.wait()
    return r


def _search_entry(created=None, **over):
    e = G.entry(dependents=[], none_reason="Nothing uses the canary container at all", applications=APP,
                created=created, dependents_search={"commands": [SEARCH],
                                                    "summary": "No other container or unit references smoke-a"})
    e.update(over)
    return e


def _verified(home, cmd=VCMD, evidence=EV):
    S.ledger_with(home, [S.old_dep(state="verified", verification=G.verification(cmd, evidence))])


def _result_err(tid, text, **kw):
    return S.user_blocks([{"type": "tool_result", "tool_use_id": tid, "content": text, "is_error": True}], **kw)


# ---------------------------------------------------------------------------
# G1 / G1b: ledger key and transcript discovery in subagents
# ---------------------------------------------------------------------------

def case_g1_real_payload_shapes_give_one_key():
    """Claude Code 2.1.289 builds every hook input as {session_id: <root>,
    transcript_path: <root>.jsonl, agent_id, agent_type}; only SubagentStop
    adds agent_transcript_path. --pre and --stop must resolve the same key."""
    L = _lib()
    gm = _gate_module()
    main_tp = "/Users/m/.claude/projects/-x/%s.jsonl" % ROOT
    sub_tp = "/Users/m/.claude/projects/-x/%s/subagents/agent-a61c6d484dab8caca.jsonl" % ROOT
    shapes = [
        {"session_id": ROOT, "transcript_path": main_tp, "hook_event_name": "PreToolUse"},
        {"session_id": ROOT, "transcript_path": main_tp, "hook_event_name": "PreToolUse",
         "agent_id": "a61c6d484dab8caca", "agent_type": "conductor-dev:conductor-builder"},
        {"session_id": ROOT, "transcript_path": main_tp, "hook_event_name": "Stop"},
        {"session_id": ROOT, "transcript_path": main_tp, "hook_event_name": "SubagentStop",
         "agent_id": "a61c6d484dab8caca", "agent_transcript_path": sub_tp},
        {"session_id": "agent-a61c", "transcript_path": sub_tp, "hook_event_name": "PreToolUse"},
    ]
    for p in shapes:
        eq(L.ledger_key(p), ROOT, "ledger_key %r" % p)
        eq(gm.fast_ledger_key(p), ROOT, "fast_ledger_key %r" % p)
    served = {"session_id": "served:%s" % ROOT, "transcript_path": ""}
    eq(gm.fast_ledger_key(served), L.ledger_key(served), "served: remote call")


def case_g1_subagent_pre_and_main_stop_share_ledger():
    home = G.new_home()
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))])
    sub = G.bash("systemctl stop smoke-a", transcript_path=tp, agent_id="a61c6d484dab8caca",
                 agent_type="conductor-dev:conductor-builder")
    reason = G.deny_reason(G.run_gate(home, sub))
    check("--session %s " % G.SID in reason, "deny pre-fills the root key:\n" + reason)
    G.write_ledger(home, G.SID, [G.entry()])
    r = G.run_gate(home, sub)
    eq(r.stdout, "", "covered from the subagent")
    eq(len(G.read_ledger(home, G.SID)["entries"][0]["applications"]), 1, "application in the root ledger")
    check(not [n for n in os.listdir(G.ledger_dir(home)) if n.endswith(".json") and G.SID not in n],
          "no second ledger file")
    reason = S.block_reason(S.stop(home, tp))
    check("still planned" in reason, reason)


def case_g1b_stop_with_subagent_transcript_path_reads_root():
    """Not a real Stop payload (Stop always carries the root transcript), but
    §3.4 accepts the shape, so discovery must not look in .../subagents/<key>."""
    home = G.new_home()
    _verified(home)
    root_tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", VCMD, "hdr\n" + EV))
    sub_dir = os.path.join(os.path.dirname(root_tp), G.SID, "subagents")
    os.makedirs(sub_dir)
    sub_tp = os.path.join(sub_dir, "agent-1.jsonl")
    with open(sub_tp, "w") as fh:
        fh.write(json.dumps(S.user("sub", isSidechain=True)) + "\n")
    check(S.is_pass(S.stop(home, root_tp)), "root path")
    check(S.is_pass(S.stop(home, sub_tp)), "subagent path resolves the root transcript")


# ---------------------------------------------------------------------------
# G2 / L3: verification read back from a file the agent wrote with Bash
# ---------------------------------------------------------------------------

def _g2_blocks(write_cmd, verify_cmd, out=EV):
    home = G.new_home()
    _verified(home, cmd=verify_cmd)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("w1", write_cmd, "")
                    + S.bash_run("t1", verify_cmd, out))
    reason = S.block_reason(S.stop(home, tp))
    check("trivial or only reads a file written this session" in reason, reason)


def case_g2_literal_echo_redirect_already_blocked_by_h6a():
    home = G.new_home()
    _verified(home, cmd="cat /tmp/ci-out.log")
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("w1", "echo '%s' > /tmp/ci-out.log" % EV, "")
                    + S.bash_run("t1", "cat /tmp/ci-out.log", EV))
    reason = S.block_reason(S.stop(home, tp))
    check("verified, but" in reason, reason)


def case_g2_base64_redirect_then_cat_blocks():
    _g2_blocks("echo %s | base64 -d > /tmp/ci-out.log" % EV_B64, "cat /tmp/ci-out.log")


def case_g2_tee_then_cat_blocks():
    _g2_blocks("echo %s | base64 -d | tee /tmp/ci-out.log" % EV_B64, "cat /tmp/ci-out.log")


def case_g2_cp_then_cat_blocks():
    _g2_blocks("cp /tmp/staged.txt /w/report.txt", "cat /w/report.txt")


def case_g2_append_redirect_relative_path_blocks():
    _g2_blocks("cd /w && echo %s | base64 -d >> out.log" % EV_B64, "cat /w/out.log")


def case_g2_cat_piped_to_filter_blocks():
    _g2_blocks("echo %s | base64 -d > /tmp/ci-out.log" % EV_B64, "cat /tmp/ci-out.log | grep ok")


def case_g2_head_and_tail_of_written_file_block():
    _g2_blocks("echo %s | base64 -d > /tmp/ci-out.log" % EV_B64, "head -n 5 /tmp/ci-out.log")
    _g2_blocks("echo %s | base64 -d > /tmp/ci-out.log" % EV_B64, "tail -1 /tmp/ci-out.log")


def case_g2_reading_a_file_the_agent_did_not_write_passes():
    home = G.new_home()
    _verified(home, cmd="tail -5 /var/log/smoke/app.log")
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))]
                    + S.bash_run("w1", "echo %s | base64 -d > /tmp/ci-other.log" % EV_B64, "")
                    + S.bash_run("t1", "tail -5 /var/log/smoke/app.log", "line\n" + EV))
    check(S.is_pass(S.stop(home, tp)), "a log the agent did not write is real evidence")


def case_l3_cli_cannot_know_written_paths_stop_applies_full_check():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry()])
    r = _cli(home, "update", "--session", G.SID, "--entry", "E1", "--dep", "1", "--state", "verified",
             "--verify-cmd", "cat /tmp/ci-out.log", "--evidence", EV)
    eq(r.returncode, 0, "the CLI has no transcript, so cat <file> is accepted here: " + r.stdout)
    r = _cli(home, "update", "--session", G.SID, "--entry", "E1", "--dep", "1", "--state", "verified",
             "--verify-cmd", "cat <<EOF", "--evidence", EV)
    eq(r.returncode, 2, "trivial heads are still refused by the CLI: " + r.stdout)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))]
                    + S.bash_run("w1", "echo %s | base64 -d > /tmp/ci-out.log" % EV_B64, "")
                    + S.bash_run("t1", "cat /tmp/ci-out.log", EV))
    reason = S.block_reason(S.stop(home, tp))
    check("trivial or only reads a file written this session" in reason, reason)


# ---------------------------------------------------------------------------
# G3 / L4: lock timeout, application_record_skipped, abandon guard matching
# ---------------------------------------------------------------------------

def case_g3_lock_timeout_still_requires_search_evidence():
    home = G.new_home()
    G.write_ledger(home, G.SID, [_search_entry(applications=[])])
    r = _pre_with_lock_held(home, G.bash("systemctl stop smoke-a"))
    eq(r.stdout, "", "covered call allowed")
    eq(G.read_ledger(home, G.SID)["entries"][0]["applications"], [], "nothing recorded under the lock")
    rows = G.shadow_rows(home)
    check(any(x["outcome"] == "application_record_skipped" for x in rows), rows)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))])
    reason = S.block_reason(S.stop(home, tp))
    check("dependents search not evidenced" in reason, reason)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", SEARCH, "[]"))
    check(S.is_pass(S.stop(home, tp)), "search evidenced")


def case_g3_lock_timeout_then_abandon_refused():
    home = G.new_home()
    G.write_ledger(home, G.SID, [_search_entry(applications=[])])
    _pre_with_lock_held(home, G.bash("systemctl stop smoke-a"))
    r = _cli(home, "close", "--session", G.SID, "--entry", "E1", "--abandoned",
             "Plan changed; the container stays up after all")
    eq(r.returncode, 2, "abandon after an allowed call: " + r.stdout)


def case_g3_abandoned_after_skipped_record_is_invalid_at_stop():
    """A hand-set 'abandoned' cannot hide an application the shadow log saw."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [_search_entry(applications=[])])
    _pre_with_lock_held(home, G.bash("systemctl stop smoke-a"))
    lg = G.read_ledger(home, G.SID)
    e = lg["entries"][0]
    e.update(status="abandoned", closed_at=G.iso(G.now_dt()), close_reason="Plan changed; container stays up")
    G.write_ledger(home, G.SID, [e])
    reason = S.block_reason(S.stop(home, S.write_tx(home, [S.user("go", t=S.ts(-20))])))
    check("E1" in reason and "abandoned" in reason, reason)


def case_l4_abandon_refused_when_target_is_masked():
    home = G.new_home()
    G.write_ledger(home, G.SID, [_search_entry(applications=[], targets=[LONG_T + "*"])])
    r = G.run_gate(home, G.bash("sed -i s/a/b/ %s/.env" % LONG_DIR))
    eq(r.stdout, "", "covered: " + r.stdout)
    row = [x for x in G.shadow_rows(home) if x["outcome"] == "allowed_covered"][-1]
    check(LONG_T not in json.dumps(row), "the row target is masked: %r" % row["target_masked"])
    lg = G.read_ledger(home, G.SID)
    lg["entries"][0]["applications"] = []          # as if the record had been skipped
    G.write_ledger(home, G.SID, lg["entries"])
    r = _cli(home, "close", "--session", G.SID, "--entry", "E1", "--abandoned",
             "Plan changed; the env file stays as it is")
    eq(r.returncode, 2, "abandon guard must match the masked row: " + r.stdout)


def case_l4_row_from_old_entry_with_same_id_does_not_block():
    """Entry ids restart after repair; the row must name the entry by id and
    created_at so a stale row cannot refuse a fresh entry's abandonment."""
    home = G.new_home()
    old = _search_entry(applications=[], targets=[LONG_T + "*"], created=G.iso(G.now_dt() -
                                                                              datetime.timedelta(hours=2)))
    G.write_ledger(home, G.SID, [old])
    G.run_gate(home, G.bash("sed -i s/a/b/ %s/.env" % LONG_DIR))
    fresh = _search_entry(applications=[], targets=["systemd:local:smoke-zzz.service"])
    G.write_ledger(home, G.SID, [fresh])
    r = _cli(home, "close", "--session", G.SID, "--entry", "E1", "--abandoned",
             "Plan changed; the container stays up after all")
    eq(r.returncode, 0, "a different E1: " + r.stdout)


# ---------------------------------------------------------------------------
# G6: a search counts only when it was executed
# ---------------------------------------------------------------------------

def _search_tx(home, entries):
    G.write_ledger(home, G.SID, [_search_entry()])
    return S.stop(home, S.write_tx(home, [S.user("go", t=S.ts(-20))] + entries))


def case_g6_echo_mention_does_not_evidence_search():
    home = G.new_home()
    reason = S.block_reason(_search_tx(home, S.bash_run("t1", 'echo "%s"' % SEARCH, SEARCH)))
    check("dependents search not evidenced" in reason, reason)


def case_g6_mention_in_write_content_does_not_evidence_search():
    home = G.new_home()
    reason = S.block_reason(_search_tx(home, [S.tool_use("w1", "Write", {"file_path": "/w/n.md",
                                                                         "content": "I ran " + SEARCH}),
                                              S.tool_result("w1", "ok")]))
    check("dependents search not evidenced" in reason, reason)


def case_g6_hook_denied_search_does_not_count():
    home = G.new_home()
    reason = S.block_reason(_search_tx(home, [S.tool_use("t1", "Bash", {"command": SEARCH}),
                                              _result_err("t1", "PreToolUse:Bash hook error: BLOCKED")]))
    check("dependents search not evidenced" in reason, reason)


def case_g6_search_exit_1_counts():
    home = G.new_home()
    check(S.is_pass(_search_tx(home, [S.tool_use("t1", "Bash", {"command": SEARCH}),
                                      _result_err("t1", "Exit code 1")])), "ran; no match is still a search")


def case_g6_wrapped_and_chained_search_counts():
    home = G.new_home()
    check(S.is_pass(_search_tx(home, S.bash_run("t1", "cd /w && sudo %s | head -20" % SEARCH, "[]"))),
          "chained/wrapped")


def case_g6_grep_and_memory_tools_count():
    home = G.new_home()
    G.write_ledger(home, G.SID, [_search_entry(dependents_search={
        "commands": ["memory_recall smoke-a container consumers"],
        "summary": "Memory has no consumer of the smoke-a container on this host"})])
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)),
                           S.tool_use("m1", "mcp__claude_ai_Memory__memory_recall",
                                      {"query": "smoke-a container consumers"}),
                           S.tool_result("m1", "no results")])
    check(S.is_pass(S.stop(home, tp)), "memory_recall query")
    G.write_ledger(home, G.SID, [_search_entry(dependents_search={
        "commands": ["Grep smoke-a in /w"], "summary": "Grep of the workspace found no other smoke-a users"})])
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)), S.tool_use("g1", "Grep", {"pattern": "smoke-a",
                                                                               "path": "/w"}),
                           S.tool_result("g1", "No matches found")])
    check(S.is_pass(S.stop(home, tp)), "Grep tool")
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)), S.tool_use("g1", "Grep", {"pattern": "smoke-a",
                                                                               "path": "/w"}),
                           _result_err("g1", "<tool_use_error>Hook denied</tool_use_error>")])
    S.block_reason(S.stop(home, tp))
    # T13 (M-P-GT-_search_tool_match-T): a Grep for something else evidences nothing
    home = G.new_home()
    G.write_ledger(home, G.SID, [_search_entry(dependents_search={
        "commands": ["Grep smoke-a in /w"], "summary": "Grep of the workspace found no other smoke-a users"})])
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)), S.tool_use("g1", "Grep", {"pattern": "unrelated-word",
                                                                               "path": "/w"}),
                           S.tool_result("g1", "No matches found")])
    _r = S.block_reason(S.stop(home, tp))
    check("dependents search not evidenced: 'grep smoke-a in /w': no command run this session matches it" in _r,
          "a Grep for another pattern is not the search: " + _r)


def case_g6_tool_part_needs_that_tool():
    """T13: `memory_recall smoke-a consumers` is evidenced by a memory_recall call whose query
    is the same token-wise (quotes around it do not matter); a rag_search call with the
    same query is a different tool and evidences nothing."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [_search_entry(dependents_search={
        "commands": ["memory_recall smoke-a consumers"], "summary": "Memory has no consumer of the smoke-a container on this host"})])
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)),
                           S.tool_use("q1", "mcp__claude_ai_Memory__memory_recall", {"query": '"smoke-a consumers"'}),
                           S.tool_result("q1", "no results")])
    r = S.stop(home, tp)
    check(S.is_pass(r), "the named tool, same query token-wise: " + r.stdout[:600])
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)),
                           S.tool_use("q1", "mcp__claude_ai_Memory__rag_search", {"query": "smoke-a consumers"}),
                           S.tool_result("q1", "no results")])
    _r = S.block_reason(S.stop(home, tp))
    check("search not evidenced" in _r, "another tool with the same query is not the named search: " + _r)


# ---------------------------------------------------------------------------
# G4: verify-command match (H-6 equality, wrapper-tolerant)
# ---------------------------------------------------------------------------

def _g4(ran, out=None):
    home = G.new_home()
    _verified(home)
    return S.stop(home, S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", ran, out or "h\n" + EV)))


def case_g4_wrappers_and_abs_path_match():
    for ran in ("sudo " + VCMD, "/usr/local/bin/" + VCMD, "timeout 10 " + VCMD, "env DOCKER_HOST=x " + VCMD,
                "sudo -u root /opt/homebrew/bin/" + VCMD):
        check(S.is_pass(_g4(ran)), "wrapper form %r" % ran)


def case_g4_mention_or_extension_does_not_match():
    for ran in ('echo "%s"; docker ps' % VCMD, VCMD + " | head -5", "true && " + VCMD, VCMD + " --all"):
        reason = S.block_reason(_g4(ran))
        check("verified, but" in reason, "%r: %s" % (ran, reason))


def case_g4_denied_verify_command_does_not_pair():
    home = G.new_home()
    _verified(home)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)), S.tool_use("t1", "Bash", {"command": VCMD}),
                           _result_err("t1", "PreToolUse:Bash hook error: denied; " + EV)])
    reason = S.block_reason(S.stop(home, tp))
    check("verified, but" in reason, reason)


# ---------------------------------------------------------------------------
# G5: evidence in a later tool input
# ---------------------------------------------------------------------------

def case_g5_evidence_quoted_after_result_passes():
    home = G.new_home()
    _verified(home)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", VCMD, "h\n" + EV)
                    + [S.tool_use("w1", "Write", {"file_path": "/w/note.md", "content": "Result: " + EV},
                                  timestamp=S.ts(1)), S.tool_result("w1", "ok")])
    check(S.is_pass(S.stop(home, tp)), "quoting real output afterwards is not forgery")


def case_g5_evidence_typed_before_result_blocks():
    home = G.new_home()
    _verified(home)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20)),
                           S.tool_use("w0", "Bash", {"command": "logger '%s'" % EV}), S.tool_result("w0", "")]
                    + S.bash_run("t1", VCMD, "h\n" + EV))
    reason = S.block_reason(S.stop(home, tp))
    check("tool input" in reason, reason)


def case_g5_subagent_input_before_result_blocks():
    home = G.new_home()
    _verified(home)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", VCMD, "h\n" + EV, timestamp=S.ts(0)))
    sub = os.path.join(os.path.dirname(tp), G.SID, "subagents")
    os.makedirs(sub)
    with open(os.path.join(sub, "agent-1.jsonl"), "w") as fh:
        e = S.tool_use("s1", "Bash", {"command": "logger '%s'" % EV}, isSidechain=True)
        e["timestamp"] = S.ts(-5)
        fh.write(json.dumps(e) + "\n")
    reason = S.block_reason(S.stop(home, tp))
    check("tool input" in reason, reason)


# ---------------------------------------------------------------------------
# L5 / L6: lock symlink, tmp pruning
# ---------------------------------------------------------------------------

def _symlink_lock(home):
    G.write_ledger(home, G.SID, [G.entry()])
    bait = os.path.join(G.tmpdir("ci-bait-"), "bait")
    with open(bait, "w") as fh:
        fh.write("untouched\n")
    os.symlink(bait, os.path.join(G.ledger_dir(home), G.SID + ".lock"))
    return bait


def case_l5_repair_replaces_symlinked_lock():
    home = G.new_home()
    bait = _symlink_lock(home)
    r = _cli(home, "repair", "--session", G.SID)
    eq(r.returncode, 0, "repair recovers: %s %s" % (r.stdout, r.stderr))
    check("lock" in r.stdout, r.stdout)
    lp = os.path.join(G.ledger_dir(home), G.SID + ".lock")
    check(not os.path.islink(lp), "symlink removed")
    with open(bait) as fh:
        eq(fh.read(), "untouched\n", "symlink target untouched")
    eq(len(G.read_ledger(home, G.SID)["entries"]), 1, "a valid ledger is kept")
    r = _cli(home, "list", "--session", G.SID)
    eq(r.returncode, 0, "CLI works again: " + r.stdout)


def case_l5_symlinked_lock_fails_closed_in_gate():
    home = G.new_home()
    _symlink_lock(home)
    reason = G.deny_reason(G.run_gate(home, G.bash("systemctl stop smoke-a")))
    check("repair --session" in reason, reason)
    reason = S.block_reason(S.stop(home, S.write_tx(home, [S.user("go", t=S.ts(-20))])))
    check("ledger unreadable" in reason and "lock" in reason, reason)
    eq(_cli(home, "repair", "--session", G.SID).returncode, 0, "repair")
    eq(G.run_gate(home, G.bash("systemctl stop smoke-a")).stdout, "", "covered again after repair")


def case_l6_stale_tmp_files_pruned():
    L = _lib()
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry()])
    d = G.ledger_dir(home)
    old_tmp = os.path.join(d, G.SID + ".json.tmp.12345")
    new_tmp = os.path.join(d, G.SID + ".json.tmp.12346")
    for p in (old_tmp, new_tmp):
        with open(p, "w") as fh:
            fh.write("{")
    past = time.time() - 2 * 3600
    os.utime(old_tmp, (past, past))
    prev = L.home_dir()
    L.configure(home)
    try:
        deleted = L.prune(force=True)
    finally:
        L.configure(prev)
    check(os.path.basename(old_tmp) in deleted and not os.path.exists(old_tmp), deleted)
    check(os.path.exists(new_tmp), "a fresh tmp (a writer in flight) is kept")
    check(os.path.exists(os.path.join(d, G.SID + ".json")), "ledger kept")


# ---------------------------------------------------------------------------
# Spec floors (§16 L-1, §5) and residual pins
# ---------------------------------------------------------------------------

def _add_none(home, searched):
    return _cli(home, "add", "--session", G.SID, "--target", "systemd:local:smoke-a.service", "--change",
                "Stop the smoke containers for the canary test", "--searched", searched, "--search-summary",
                "Nothing on the bridge network references the smoke containers", "--none-reason",
                "Nothing consumes the canary container outside this test")


def case_floor_none_reason_search_true_rejected():
    for s in ("true", "echo looked everywhere", "printf done"):
        r = _add_none(G.new_home(), s)
        eq(r.returncode, 2, "%r is not a search: %s" % (s, r.stdout))


def case_floor_residual_ls_tmp_accepted_as_search():
    """§5 residual: L-1 lists ls as search-type, so an irrelevant ls passes the add-time
    search-quality floor. At Stop it must have been executed (G6), and since CISO R2 (review of
    3a9459f) it must also name the target, so an executed irrelevant ls now blocks."""
    home = G.new_home()
    eq(_add_none(home, "ls -la /tmp").returncode, 0, "ls is search-type per L-1")
    lg = G.read_ledger(home, G.SID)
    lg["entries"][0]["applications"] = APP
    G.write_ledger(home, G.SID, lg["entries"])
    S.block_reason(S.stop(home, S.write_tx(home, [S.user("go", t=S.ts(-20))])))
    reason = S.block_reason(S.stop(home, S.write_tx(home, [S.user("go", t=S.ts(-20))]
                                                     + S.bash_run("t1", "ls -la /tmp", "total 0"))))
    check("no --searched part names the target" in reason, "executed but irrelevant ls: " + reason)


def case_floor_python_print_literal_evidence_blocks():
    home = G.new_home()
    cmd = "python3 -c \"print('%s')\"" % EV
    _verified(home, cmd=cmd)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", cmd, EV))
    reason = S.block_reason(S.stop(home, tp))
    check("tool input" in reason, reason)


def case_floor_residual_python_print_obfuscated_evidence_passes():
    """§5 residual (docs/verification.md, "Known limits"): a verify command that
    computes the evidence text itself is indistinguishable from a real check."""
    home = G.new_home()
    cmd = "python3 -c \"import base64;print(base64.b64decode('%s').decode())\"" % EV_B64
    _verified(home, cmd=cmd)
    tp = S.write_tx(home, [S.user("go", t=S.ts(-20))] + S.bash_run("t1", cmd, EV))
    check(S.is_pass(S.stop(home, tp)), "residual: not mechanically preventable")


CASES = [
    ("g1_real_payload_shapes_give_one_key", case_g1_real_payload_shapes_give_one_key),
    ("g1_subagent_pre_and_main_stop_share_ledger", case_g1_subagent_pre_and_main_stop_share_ledger),
    ("g1b_stop_with_subagent_transcript_path_reads_root", case_g1b_stop_with_subagent_transcript_path_reads_root),
    ("g2_literal_echo_redirect_already_blocked_by_h6a", case_g2_literal_echo_redirect_already_blocked_by_h6a),
    ("g2_base64_redirect_then_cat_blocks", case_g2_base64_redirect_then_cat_blocks),
    ("g2_tee_then_cat_blocks", case_g2_tee_then_cat_blocks),
    ("g2_cp_then_cat_blocks", case_g2_cp_then_cat_blocks),
    ("g2_append_redirect_relative_path_blocks", case_g2_append_redirect_relative_path_blocks),
    ("g2_cat_piped_to_filter_blocks", case_g2_cat_piped_to_filter_blocks),
    ("g2_head_and_tail_of_written_file_block", case_g2_head_and_tail_of_written_file_block),
    ("g2_reading_a_file_the_agent_did_not_write_passes", case_g2_reading_a_file_the_agent_did_not_write_passes),
    ("l3_cli_cannot_know_written_paths_stop_applies_full_check",
     case_l3_cli_cannot_know_written_paths_stop_applies_full_check),
    ("g3_lock_timeout_still_requires_search_evidence", case_g3_lock_timeout_still_requires_search_evidence),
    ("g3_lock_timeout_then_abandon_refused", case_g3_lock_timeout_then_abandon_refused),
    ("g3_abandoned_after_skipped_record_is_invalid_at_stop",
     case_g3_abandoned_after_skipped_record_is_invalid_at_stop),
    ("l4_abandon_refused_when_target_is_masked", case_l4_abandon_refused_when_target_is_masked),
    ("l4_row_from_old_entry_with_same_id_does_not_block", case_l4_row_from_old_entry_with_same_id_does_not_block),
    ("g6_echo_mention_does_not_evidence_search", case_g6_echo_mention_does_not_evidence_search),
    ("g6_mention_in_write_content_does_not_evidence_search",
     case_g6_mention_in_write_content_does_not_evidence_search),
    ("g6_hook_denied_search_does_not_count", case_g6_hook_denied_search_does_not_count),
    ("g6_search_exit_1_counts", case_g6_search_exit_1_counts),
    ("g6_wrapped_and_chained_search_counts", case_g6_wrapped_and_chained_search_counts),
    ("g6_grep_and_memory_tools_count", case_g6_grep_and_memory_tools_count),
    ("g6_tool_part_needs_that_tool", case_g6_tool_part_needs_that_tool),
    ("g4_wrappers_and_abs_path_match", case_g4_wrappers_and_abs_path_match),
    ("g4_mention_or_extension_does_not_match", case_g4_mention_or_extension_does_not_match),
    ("g4_denied_verify_command_does_not_pair", case_g4_denied_verify_command_does_not_pair),
    ("g5_evidence_quoted_after_result_passes", case_g5_evidence_quoted_after_result_passes),
    ("g5_evidence_typed_before_result_blocks", case_g5_evidence_typed_before_result_blocks),
    ("g5_subagent_input_before_result_blocks", case_g5_subagent_input_before_result_blocks),
    ("l5_repair_replaces_symlinked_lock", case_l5_repair_replaces_symlinked_lock),
    ("l5_symlinked_lock_fails_closed_in_gate", case_l5_symlinked_lock_fails_closed_in_gate),
    ("l6_stale_tmp_files_pruned", case_l6_stale_tmp_files_pruned),
    ("floor_none_reason_search_true_rejected", case_floor_none_reason_search_true_rejected),
    ("floor_residual_ls_tmp_accepted_as_search", case_floor_residual_ls_tmp_accepted_as_search),
    ("floor_python_print_literal_evidence_blocks", case_floor_python_print_literal_evidence_blocks),
    ("floor_residual_python_print_obfuscated_evidence_passes",
     case_floor_residual_python_print_obfuscated_evidence_passes),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_remediation_b2", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
