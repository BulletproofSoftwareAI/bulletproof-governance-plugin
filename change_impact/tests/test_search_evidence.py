"""[T18-FIX] Stop-gate search evidence: --searched is a list of commands, and an applied entry
whose search was recorded badly can be repaired (re-evidenced or superseded).

The dead end this prevents: an agent runs its dependents search as ONE Bash call with echo
helpers, plus a memory_recall MCP call, then records E1 with
--searched 'launchctl list | grep -i X; grep -rn X ~/Library/LaunchAgents ~/.claude/scripts;
memory_recall "..."'. E1 is applied (the retry was allowed), so close --abandoned is refused;
if no update option could change --searched and a correctly evidenced E2 did not help, the
Stop gate would block every turn of that session forever.

Rule (spec §7.3 as amended): each --searched value is split into parts on top-level ; && ||
and newlines (a pipe stays inside its part); echo/printf helper parts and redirections are
ignored. A shell part is evidenced when its canonical segments appear, contiguously, in a
Bash command that ran (and was not refused) this session. A part whose head names a tool
(memory_recall, mcp__x__memory_recall, Grep, ...) is evidenced by an executed call of that
tool whose input contains the rest of the part. An entry is evidenced when it has at least
one part and EVERY part is evidenced: a part that matches nothing that ran is fabricated.
"""
from __future__ import annotations

import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402
from test_gate_stop import (block_reason, bash_run, is_pass, stop, tool_result, tool_use, ts,  # noqa: E402
                            user, write_tx)

LABEL = "com.alice.t18-nonexistent-probe"
TARGET = "launchd:local:" + LABEL
RAN = ("launchctl list | grep -i t18-nonexistent-probe; echo \"launchctl list exit=$?\"; "
       "grep -rn 't18-nonexistent-probe' ~/Library/LaunchAgents ~/.claude/scripts 2>/dev/null; echo \"grep exit=$?\"")
QUERY = "mac launchd com.alice.t18-nonexistent-probe launchctl bootout change-impact gate"
E1_SEARCHED = ("launchctl list | grep -i t18-nonexistent-probe; grep -rn t18-nonexistent-probe ~/Library/LaunchAgents "
               "~/.claude/scripts; memory_recall \"%s\"" % QUERY)
APP = [{"ts": "2026-10-05T19:53:15Z", "tool": "Bash", "trigger_id": "H-LAUNCHCTL", "target": TARGET,
        "input_sha256": "1d89e9c79813ffa11bdc9eb0ab69ce80ac2c6155e0d4f28e7ed4acdbe3be3392"}]
NONE = "probe of a launchd label that does not exist; searched launchctl list and ~/Library/LaunchAgents"


def e1(**over):
    e = G.entry("E1", targets=(TARGET,), dependents=[], none_reason=NONE, applications=list(APP),
                change_description="launchctl bootout gui/501/%s (probe of a launchd label that does not exist)" % LABEL,
                dependents_search={"commands": [E1_SEARCHED],
                                   "summary": "no matches: launchctl list exit=1, grep exit=1, no memory references "
                                              "the label"})
    e.update(over)
    return e


def e2(**over):
    e = G.entry("E2", targets=(TARGET,), dependents=[], none_reason=NONE, applications=[],
                change_description="launchctl bootout gui/501/%s (probe; bootout returned 3: No such process)" % LABEL,
                dependents_search={"commands": [RAN],
                                   "summary": "no matches: launchctl list exit=1, grep exit=1; memory_recall on the "
                                              "label returned nothing relevant"})
    e.update(over)
    return e


def repro_tx(home, extra=()):
    """The live-proof transcript: the deny, the first search refused by another hook, the memory
    recall, the search that ran, the ledger add, the allowed retry."""
    add = "/usr/bin/python3 %s add --session %s --target %s --searched %s" % (
        G.LEDGER_PY, G.SID, TARGET, shlex.quote(E1_SEARCHED))
    rows = [user("probe the gate", t=ts(-20))]
    rows += [tool_use("t0", "Bash", {"command": "launchctl bootout gui/501/" + LABEL}),
             G_err("t0", "PreToolUse:Bash hook error: CHANGE-IMPACT GATE — denied")]
    rows += [tool_use("t1", "Bash", {"command": RAN}),
             G_err("t1", "PreToolUse:Bash hook error: BLOCKED — infrastructure command before consulting memory")]
    rows += [tool_use("t2", "mcp__claude-memory__memory_recall", {"query": QUERY, "include_all_projects": True}),
             tool_result("t2", "{\"success\": true, \"results\": []}")]
    rows += bash_run("t3", RAN, "launchctl list exit=1\ngrep exit=1")
    rows += bash_run("t4", add, "E1 added")
    rows += [tool_use("t5", "Bash", {"command": "launchctl bootout gui/501/" + LABEL}),
             tool_result("t5", "Exit code 3\nBoot-out failed: 3: No such process")]
    rows += list(extra)
    return write_tx(home, rows)


def G_err(tid, text):
    return G_user_blocks([{"type": "tool_result", "tool_use_id": tid, "content": "<tool_use_error>%s</tool_use_error>"
                           % text, "is_error": True}])


def G_user_blocks(blocks):
    from test_gate_stop import user_blocks
    return user_blocks(blocks)


def case_repro_e1_is_evidenced_as_is():
    """(a)+(e): E1 exactly as recorded live is evidenced by what actually ran."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1()])
    r = stop(home, repro_tx(home))
    check(is_pass(r), "E1 as recorded must pass: %r" % r.stdout[-600:])


def case_repro_with_e2_passes():
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1(), e2()])
    r = stop(home, repro_tx(home))
    check(is_pass(r), "E1 + E2 must pass: %r" % r.stdout[-600:])


def case_fabricated_part_blocks():
    """A part that matches nothing that ran is fabricated: the entry is not evidenced."""
    home = G.new_home()
    fake = E1_SEARCHED + "; rg -n t18-nonexistent-probe /etc"
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": [fake], "summary": "x" * 45})])
    reason = block_reason(stop(home, repro_tx(home)))
    check("dependents search not evidenced" in reason and "rg -n t18-nonexistent-probe /etc" in reason, reason)


def case_mcp_part_needs_a_matching_call():
    home = G.new_home()
    s = "launchctl list | grep -i t18-nonexistent-probe; memory_recall \"a query that was never asked\""
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": [s], "summary": "x" * 45})])
    reason = block_reason(stop(home, repro_tx(home)))
    check("never asked" in reason, reason)


def case_refused_run_does_not_evidence():
    """A search refused by another hook (tool_use_error) evidences nothing."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1()])
    add = "/usr/bin/python3 %s add --session %s --searched x" % (G.LEDGER_PY, G.SID)
    rows = [user("go", t=ts(-20)), tool_use("t1", "Bash", {"command": RAN}),
            G_err("t1", "PreToolUse:Bash hook error: BLOCKED")] + bash_run("t4", add, "E1 added")
    reason = block_reason(stop(home, write_tx(home, rows)))
    check("dependents search not evidenced" in reason, reason)


def case_repeated_flags_each_split():
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1(dependents_search={
        "commands": ["launchctl list | grep -i t18-nonexistent-probe",
                     "grep -rn t18-nonexistent-probe ~/Library/LaunchAgents ~/.claude/scripts",
                     "memory_recall \"%s\"" % QUERY],
        "summary": "no matches: launchctl list exit=1, grep exit=1, no memory references the label"})])
    check(is_pass(stop(home, repro_tx(home))), "three --searched flags, each evidenced")


def _cli(home, *args):
    return G.run_cli(home, ["/usr/bin/python3", "-I", G.LEDGER_PY] + list(args))


def case_update_searched_re_evidences():
    """(b) update --entry E --searched ... --search-summary ... replaces the search, logged in history."""
    home = G.new_home()
    bad = "launchctl list | grep -i some-other-label"
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": [bad], "summary": "x" * 45})])
    tp = repro_tx(home)
    check(not is_pass(stop(home, tp)), "blocks before the repair")
    r = _cli(home, "update", "--session", G.SID, "--entry", "E1", "--searched", RAN,
             "--search-summary", "no matches: launchctl list exit=1, grep exit=1; re-recorded verbatim")
    eq(r.returncode, 0, "update rc (%r %r)" % (r.stdout, r.stderr))
    e = G.read_ledger(home, G.SID)["entries"][0]
    eq(e["dependents_search"]["commands"], [RAN], "search replaced")
    hist = e.get("history") or []
    check(any(h.get("event") == "searched_replaced" and h.get("from", {}).get("commands") == [bad] for h in hist),
          "the old search is kept in the entry history: %r" % hist)
    check(is_pass(stop(home, tp)), "passes after the repair")


def case_update_searched_needs_summary():
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1()])
    r = _cli(home, "update", "--session", G.SID, "--entry", "E1", "--searched", RAN)
    check(r.returncode != 0 and "--search-summary" in (r.stdout + r.stderr), r.stdout + r.stderr)


def case_close_superseded_by():
    """(c) close --entry E1 --superseded-by E2: E2 covers all of E1's targets; Stop then checks E2."""
    home = G.new_home()
    bad = "launchctl list | grep -i some-other-label"
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": [bad], "summary": "x" * 45}), e2()])
    tp = repro_tx(home)
    check(not is_pass(stop(home, tp)), "blocks before the repair")
    r = _cli(home, "close", "--session", G.SID, "--entry", "E1", "--superseded-by", "E2")
    eq(r.returncode, 0, "close rc (%r %r)" % (r.stdout, r.stderr))
    e = G.read_ledger(home, G.SID)["entries"][0]
    eq((e["status"], e.get("superseded_by")), ("closed", "E2"), "E1 closed, superseded by E2")
    check("E2" in (e.get("close_reason") or ""), "close reason names E2")
    check(is_pass(stop(home, tp)), "passes after the supersede")


def case_close_superseded_by_refusals():
    home = G.new_home()
    other = e2(targets=["launchd:local:com.example.other"])
    G.write_ledger(home, G.SID, [e1(), other, e2(id="E3", status="abandoned", closed_at=ts(),
                                                  close_reason="never applied, the plan changed entirely")])
    for args, why in ((["--superseded-by", "E2"], "does not cover"), (["--superseded-by", "E1"], "itself"),
                      (["--superseded-by", "E9"], "no entry"), (["--superseded-by", "E3"], "abandoned"),
                      (["--superseded-by", "E2", "--abandoned", "x" * 30], "not both")):
        r = _cli(home, "close", "--session", G.SID, "--entry", "E1", *args)
        check(r.returncode != 0 and why in (r.stdout + r.stderr), "%s: %r" % (args, r.stdout + r.stderr))


def case_superseded_entry_still_needs_a_valid_successor():
    """A superseded E1 whose E2 is itself unevidenced still blocks (on E2)."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1(status="closed", closed_at=ts(), close_reason="superseded by E2",
                                    superseded_by="E2"),
                                 e2(dependents_search={"commands": ["rg -n never-ran /etc"], "summary": "x" * 45})])
    reason = block_reason(stop(home, repro_tx(home)))
    check("E2" in reason and "dependents search not evidenced" in reason, reason)


def case_messages_say_repeatable_and_repairs():
    """(d) the deny template and the Stop block message."""
    home = G.new_home()
    r = G.run_gate(home, G.bash("launchctl bootout gui/501/" + LABEL))
    reason = G.deny_reason(r)
    check("--searched is repeatable" in reason and "verbatim" in reason, reason)
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": ["rg -n never-ran /etc"], "summary": "x" * 45})])
    reason = block_reason(stop(home, repro_tx(home)))
    for want in ("--searched is repeatable", "verbatim", "update --session", "--search-summary", "--superseded-by"):
        check(want in reason, "block message lacks %r: %s" % (want, reason))


def case_generic_parts_alone_block():
    """CISO R2 (review of 3a9459f): a part proves something ran, not that it searched for the
    target. At least one evidenced part must name the target (an identifier from the target
    string); generic parts alone block, and the message says so."""
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": ["launchctl list", "ls ~/Library/LaunchAgents"],
                                                       "summary": "x" * 45})])
    rows = [user("go", t=ts(-20))] + bash_run("t1", "launchctl list", "123 0 com.apple.x") + \
        bash_run("t2", "ls ~/Library/LaunchAgents", "a.plist")
    reason = block_reason(stop(home, write_tx(home, rows)))
    check("no --searched part names the target" in reason and "t18-nonexistent-probe" in reason, reason)
    check("must name the target" in reason, "the block message states the requirement: " + reason)


def case_tool_part_naming_target_suffices():
    home = G.new_home()
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": ["memory_recall \"%s\"" % QUERY],
                                                       "summary": "x" * 45})])
    check(is_pass(stop(home, repro_tx(home))), "a memory_recall whose query names the label is enough")


def case_target_idents():
    import impact_ledger as L
    ids = L.target_idents(TARGET)
    check("com.alice.t18-nonexistent-probe" in ids and "t18-nonexistent-probe" in ids, ids)
    for generic in ("local", "launchd", "com", "alice"):
        check(generic not in ids, (generic, ids))
    check("smoke-a" in L.target_idents("docker:local:smoke-a"), "container name")
    check("settings.json" in L.target_idents("file:local:/Users/alice/.claude/settings.json"), "path basename")


def case_closed_entry_can_be_re_evidenced():
    """Adversarial D1 (review of 3a9459f): an applied entry closed normally with a bad --searched
    was a new dead end (update, --superseded-by and --abandoned all refused). update --searched
    now works on a closed entry, logged in the history."""
    home = G.new_home()
    bad = "launchctl list | grep -i some-other-label"
    G.write_ledger(home, G.SID, [e1(status="closed", closed_at=ts(),
                                    dependents_search={"commands": [bad], "summary": "x" * 45})])
    tp = repro_tx(home)
    check(not is_pass(stop(home, tp)), "blocks before the repair")
    r = _cli(home, "update", "--session", G.SID, "--entry", "E1", "--searched", RAN,
             "--search-summary", "no matches: launchctl list exit=1, grep exit=1; re-recorded verbatim")
    eq(r.returncode, 0, "update on a closed entry (%r %r)" % (r.stdout, r.stderr))
    e = G.read_ledger(home, G.SID)["entries"][0]
    eq(e["status"], "closed", "still closed")
    check(any(h.get("event") == "searched_replaced" for h in e.get("history") or []), "audit-logged")
    check(is_pass(stop(home, tp)), "passes after the repair")
    r = _cli(home, "update", "--session", G.SID, "--entry", "E1", "--none-reason", "x" * 40)
    check(r.returncode != 0, "other updates on a closed entry are still refused")


def case_mcp_part_matches_query_tokenwise():
    """Adversarial D2: an MCP part's argument must equal the call's query token-wise; a substring
    or a bare tool name is not evidence."""
    for searched, want in (("memory_recall \"%s\"" % QUERY, True),
                           ("memory_recall \"mac launchd com.alice.t18-nonexistent-probe\"", False),
                           ("memory_recall", False),
                           ("memory_recall '%s'" % QUERY.upper(), True)):
        home = G.new_home()
        G.write_ledger(home, G.SID, [e1(dependents_search={"commands": [searched], "summary": "x" * 45})])
        eq(is_pass(stop(home, repro_tx(home))), want, searched)


def _one(home, searched, ran, result="out", is_error=False, targets=None):
    over = {"targets": list(targets)} if targets else {}
    G.write_ledger(home, G.SID, [e1(dependents_search={"commands": [searched], "summary": "x" * 45}, **over)])
    rows = [user("go", t=ts(-20)), tool_use("t1", "Bash", {"command": ran})]
    if is_error == "exit":
        # a Bash non-zero exit, as Claude Code records it: plain "Exit code N" text, is_error set
        rows.append(G_user_blocks([{"type": "tool_result", "tool_use_id": "t1", "content": result, "is_error": True}]))
    elif is_error:
        rows.append(G_err("t1", result))
    else:
        rows.append(tool_result("t1", result))
    return is_pass(stop(home, write_tx(home, rows)))


def case_pipeline_matched_as_a_unit():
    """Adversarial D3: `rg x | wc` is not evidenced by `rg x; wc`."""
    lab = "t18-nonexistent-probe"
    check(_one(G.new_home(), "rg %s ~/x | wc -l" % lab, "rg %s ~/x | wc -l" % lab), "same pipeline")
    check(not _one(G.new_home(), "rg %s ~/x | wc -l" % lab, "rg %s ~/x; wc -l" % lab), "not across ;")
    check(_one(G.new_home(), "launchctl list | grep -i %s" % lab, "launchctl list | grep -i %s | head" % lab),
          "a pipeline inside a longer pipeline")


def case_short_circuit_counts_only_when_it_ran():
    lab = "t18-nonexistent-probe"
    check(not _one(G.new_home(), "grep -rn %s ~/x" % lab, "false || grep -rn %s ~/x" % lab), "after || never")
    check(not _one(G.new_home(), "grep -rn %s ~/x" % lab, "false && grep -rn %s ~/x" % lab,
                   "Exit code 2", is_error="exit"), "&& chain that failed (exit 2)")
    check(_one(G.new_home(), "grep -rn %s ~/x" % lab, "cd / && grep -rn %s ~/x" % lab, "hit"),
          "a pure && chain that exited 0 ran every unit")
    check(not _one(G.new_home(), "grep -rn %s ~/x" % lab, "cd / && grep -rn %s ~/x; true" % lab, "hit"),
          "&& mixed with ; : in doubt, the plain form is required")


def case_spaced_redirect_ignored():
    lab = "t18-nonexistent-probe"
    check(_one(G.new_home(), "grep -rn %s ~/x" % lab, "grep -rn %s ~/x 2> /dev/null" % lab), "2> /dev/null")


def _reason(home, searched, ran, result="out", is_error=False, targets=None):
    _one(home, searched, ran, result, is_error, targets)
    rows = [user("go", t=ts(-20)), tool_use("t1", "Bash", {"command": ran})]
    rows.append(G_err("t1", result) if is_error else tool_result("t1", result))
    r = stop(home, write_tx(home, rows))
    return "" if is_pass(r) else block_reason(r)


def case_unnameable_targets_are_exempt():
    """Adversarial N1 (review of 1a48a56): targets with nothing nameable (cron:local:self,
    cmd:* synthetic or hash targets) are exempt from the must-name rule; they still need an
    evidenced search-type part."""
    for target, searched in (("cron:local:self", "crontab -l"),
                             ("cron:local:self", "crontab -l | grep -i backup"),
                             ("cmd:local:h-launchctl:0123456789ab", "launchctl list | grep -i memory"),
                             ("cmd:local:unclassifiable-service", "grep -rn 'launchctl bootout' ~/.claude/scripts")):
        check(_one(G.new_home(), searched, searched, targets=[target]), "%s / %s" % (target, searched))
    check(not _one(G.new_home(), "crontab -l", "echo nothing", targets=["cron:local:self"]),
          "an exempt target still needs the search to have run")
    import impact_ledger as L
    check(L.target_exempt("cron:local:self") and L.target_exempt("cmd:local:h-launchctl:0123456789ab"), "exempt")
    check(not L.target_exempt(TARGET), "a named launchd label is not exempt")


def case_redirect_forms_parse():
    """Adversarial N2: 2>&1, >&2, &>file, 2>>file and <&0 are redirections, not separators."""
    lab = "t18-nonexistent-probe"
    for ran in ("cd /w && grep -rn %s . 2>&1" % lab, "cd /w && grep -rn %s . 2>&1 | head" % lab,
                "grep -rn %s . >&2" % lab, "grep -rn %s . &>/tmp/o" % lab, "grep -rn %s . 2>>/tmp/e" % lab,
                "grep -rn %s . <&0" % lab, "grep -rn %s . 2> /tmp/e" % lab):
        check(_one(G.new_home(), "grep -rn %s ." % lab, ran, "hit"), ran)
    check(_one(G.new_home(), "rg %s /w" % lab, "rg %s /w 2>&1 | head" % lab, "hit"), "rg 2>&1 | head")
    import impact_ledger as L
    eq(L.canon_command("cd /w && grep x . 2>&1")[1], ("&&",), "one separator only")


def case_no_match_exit_1_counts():
    """Adversarial N3: a search that exits 1 with no output (no match) after && ran."""
    lab = "t18-nonexistent-probe"
    check(_one(G.new_home(), "grep -rn %s ." % lab, "cd ~/.claude/scripts && grep -rn %s ." % lab,
               "Exit code 1", is_error="exit"), "no-match grep after &&")
    check(not _one(G.new_home(), "grep -rn %s ." % lab, "cd /nope && grep -rn %s ." % lab,
                   "Exit code 1\ncd: no such file or directory: /nope", is_error="exit"), "cd failed")


def case_block_names_part_reason_and_repair():
    lab = "t18-nonexistent-probe"
    r = _reason(G.new_home(), "rg -n %s /etc" % lab, "ls /tmp")
    check("'rg -n %s /etc'" % lab in r and "no command run this session matches it" in r and "update --session" in r, r)
    r = _reason(G.new_home(), "grep -rn %s ." % lab, "false || grep -rn %s ." % lab)
    check("did not run" in r, r)
    r = _reason(G.new_home(), "launchctl list", "launchctl list", "x")
    check("no --searched part names the target" in r and "update --session" in r, r)


CASES = [
    ("repro_e1_is_evidenced_as_is", case_repro_e1_is_evidenced_as_is),
    ("repro_with_e2_passes", case_repro_with_e2_passes),
    ("fabricated_part_blocks", case_fabricated_part_blocks),
    ("mcp_part_needs_a_matching_call", case_mcp_part_needs_a_matching_call),
    ("refused_run_does_not_evidence", case_refused_run_does_not_evidence),
    ("repeated_flags_each_split", case_repeated_flags_each_split),
    ("update_searched_re_evidences", case_update_searched_re_evidences),
    ("update_searched_needs_summary", case_update_searched_needs_summary),
    ("close_superseded_by", case_close_superseded_by),
    ("close_superseded_by_refusals", case_close_superseded_by_refusals),
    ("superseded_entry_still_needs_a_valid_successor", case_superseded_entry_still_needs_a_valid_successor),
    ("messages_say_repeatable_and_repairs", case_messages_say_repeatable_and_repairs),
    ("generic_parts_alone_block", case_generic_parts_alone_block),
    ("tool_part_naming_target_suffices", case_tool_part_naming_target_suffices),
    ("target_idents", case_target_idents),
    ("closed_entry_can_be_re_evidenced", case_closed_entry_can_be_re_evidenced),
    ("mcp_part_matches_query_tokenwise", case_mcp_part_matches_query_tokenwise),
    ("pipeline_matched_as_a_unit", case_pipeline_matched_as_a_unit),
    ("short_circuit_counts_only_when_it_ran", case_short_circuit_counts_only_when_it_ran),
    ("spaced_redirect_ignored", case_spaced_redirect_ignored),
    ("unnameable_targets_are_exempt", case_unnameable_targets_are_exempt),
    ("redirect_forms_parse", case_redirect_forms_parse),
    ("no_match_exit_1_counts", case_no_match_exit_1_counts),
    ("block_names_part_reason_and_repair", case_block_names_part_reason_and_repair),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_search_evidence", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
