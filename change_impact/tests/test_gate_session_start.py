#!/usr/bin/env python3
"""T10b (+R3-T8, R4-T2 part): change_impact_gate.py --session-start (spec §7.4,
§16 M-1, M-5, M-6, M-7, §16b R4-NF).

Run: /usr/bin/python3 tests/test_gate_session_start.py
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import assert_within, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402

TRUST_ANY = {"CHANGE_IMPACT_TEST_TRUST_ANY": "1"}


def ts(minutes=0):
    return G.iso(G.now_dt() + datetime.timedelta(minutes=minutes))


def start(home, sid="99999999-2222-4333-8444-555555555555", env_extra=None, raw=None):
    return G.run_gate(home, {"session_id": sid, "hook_event_name": "SessionStart", "source": "startup"},
                      mode="--session-start", env_extra=env_extra, raw=raw)


def context(r):
    out = json.loads(r.stdout)
    hso = out["hookSpecificOutput"]
    eq(hso["hookEventName"], "SessionStart", "event")
    return hso["additionalContext"]


def item_lines(ctx):
    body = ctx.split("\n")
    return [ln for ln in body[1:] if ln and not ln.startswith(("… and", "Resolve with:", "H-UNCLASSIFIABLE"))]


def planned_ledger(home, key, name="smoke dashboard", created=None, stamped=True, n=1, mtime_age=None):
    deps = [G.dep(n=i + 1, name="%s %d" % (name, i + 1) if n > 1 else name, ts=created or ts(-60))
            for i in range(n)]
    p = G.write_ledger(home, key, [G.entry(dependents=deps, created=created or ts(-60))],
                       last_stop_check=ts(1) if stamped else None)
    if mtime_age is not None:
        t = time.time() - mtime_age
        os.utime(p, (t, t))
    return p


def shadow(home, **row):
    d = os.path.join(home, ".claude", "state", "change-impact-shadow")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    p = os.path.join(d, G.now_dt().strftime("%Y-%m-%d") + ".jsonl")
    base = {"hook": "change_impact_gate", "path": "pre", "level": "high", "outcome": "denied", "ts": ts(-30)}
    base.update(row)
    with open(p, "a") as fh:
        fh.write(json.dumps(base) + "\n")
    os.chmod(p, 0o600)


def sha12(t):
    return hashlib.sha256(t.encode()).hexdigest()[:12]


# ---------------------------------------------------------------------------

def case_no_ledger_dir_empty():
    home = G.new_home()
    r = start(home)
    eq((r.returncode, r.stdout), (0, ""), "no ledgers: silent")


def case_garbage_stdin_empty():
    home = G.new_home()
    planned_ledger(home, "aaaaaaaa-1111")
    for raw in ("", "nope", "[]"):
        r = start(home, raw=raw)
        eq((r.returncode, r.stdout), (0, ""), "garbage %r" % raw)


def case_one_planned_item_listed():
    home = G.new_home()
    planned_ledger(home, "aaaaaaaa-1111-4333-8444-555555555555")
    r = start(home)
    ctx = context(r)
    check(ctx.startswith("CHANGE-IMPACT: 1 open downstream-impact item(s) from earlier sessions. "
                         "Remind the operator in one line that there is unfinished work outside the current project and let them choose whether they want to know more; do not list or act on these items unless they ask:"), ctx)
    lines = item_lines(ctx)
    eq(len(lines), 1, "one item")
    check(lines[0].startswith("1h aaaaaaaa E1 dep 1 \"smoke dashboard\" — planned (fix)"), lines[0])
    check("Resolve with: /usr/bin/python3 " in ctx and "impact_ledger.py list --session "
          "aaaaaaaa-1111-4333-8444-555555555555 --open-only" in ctx, ctx)


def case_newest_first_across_ledgers():
    home = G.new_home()
    planned_ledger(home, "old00000-k", name="oldest dep", mtime_age=3000)
    planned_ledger(home, "mid00000-k", name="middle dep", mtime_age=2000)
    planned_ledger(home, "new00000-k", name="newest dep", mtime_age=1000)
    lines = item_lines(context(start(home)))
    names = [ln.split('"')[1] for ln in lines]
    eq(names, ["newest dep", "middle dep", "oldest dep"], "mtime order")


def case_twenty_line_cap():
    home = G.new_home()
    planned_ledger(home, "bbbbbbbb-cap", n=25)
    ctx = context(start(home))
    eq(len(item_lines(ctx)), 20, "20 item lines")
    check("… and 5 more: L list --all-sessions --open-only" in ctx, ctx)
    check(ctx.startswith("CHANGE-IMPACT: 25 open"), ctx[:80])


def case_four_kb_cap():
    home = G.new_home()
    planned_ledger(home, "cccccccc-big", name="a very long dependent name " * 9, n=20)
    ctx = context(start(home))
    check(len(ctx.encode("utf-8")) <= 4096, "additionalContext %d bytes" % len(ctx.encode("utf-8")))
    check("more" in ctx, "trimmed lines are counted")


def case_corrupt_ledger_one_line():
    home = G.new_home()
    d = G.ledger_dir(home)
    os.makedirs(d, mode=0o700)
    with open(os.path.join(d, "dddddddd-bad.json"), "w") as fh:
        fh.write("{x")
    r = start(home)
    eq(r.returncode, 0, "rc")
    lines = item_lines(context(r))
    eq(lines, ["dddddddd-bad: ledger unreadable (repair: L repair --session dddddddd-bad)"], "one line")


def case_resolved_items_not_listed():
    home = G.new_home()
    v = G.dep(n=1, state="verified", ts=ts(-60),
              verification=G.verification("docker ps -a --filter name=smoke", "smoke-a Exited (0) 2 min ago"))
    a = G.dep(n=2, name="accepted dep", action="accepted_by_operator", state="accepted", ts=ts(-60),
              acceptance_quote="leave it broken until Monday")
    G.write_ledger(home, "eeeeeeee-ok", [G.entry(dependents=[v, a], created=ts(-60)),
                                         G.entry(eid="E2", status="closed", closed_at=ts(-5), created=ts(-60),
                                                 dependents=[G.dep(ts=ts(-60))])],
                   last_stop_check=ts(1))
    eq(start(home).stdout, "", "nothing open")


def case_this_session_tagged():
    home = G.new_home()
    sid = "ffffffff-2222-4333-8444-555555555555"
    planned_ledger(home, sid)
    lines = item_lines(context(start(home, sid=sid)))
    check(lines[0].endswith("(this session)"), lines[0])


def case_shadow_mode_still_lists():
    home = G.new_home()
    planned_ledger(home, "aaaaaaaa-sh")
    G.write_managed_settings(home, "shadow")
    check("CHANGE-IMPACT: 1 open" in context(start(home, env_extra=TRUST_ANY)), "listed in shadow mode")


def case_invalid_entry_listed():
    home = G.new_home()
    G.write_ledger(home, "abababab-inv", [G.entry(change_description="short", created=ts(-120))],
                   last_stop_check=ts(1))
    lines = item_lines(context(start(home)))
    check(lines[0].startswith("2h abababab E1 — invalid: change_description"), lines)


def case_denial_cross_check():
    home = G.new_home()
    t_unc = "launchd:local:com.example.uncovered"
    t_cov = "systemd:local:smoke-a.service"
    shadow(home, session_id="12345678-aaaa", ledger_key="12345678-aaaa", target_masked=[t_unc],
           target_sha12=[sha12(t_unc)], trigger_id="H-LAUNCHCTL")
    shadow(home, session_id="87654321-bbbb", ledger_key="87654321-bbbb", target_masked=[t_cov],
           target_sha12=[sha12(t_cov)], trigger_id="H-SYSTEMCTL")
    G.write_ledger(home, "87654321-bbbb", [G.entry(created=ts(-10), dependents=[],
                                                   none_reason="Nothing uses the canary container at all")],
                   last_stop_check=ts(1))
    shadow(home, session_id="change-impact-smoke-1700000000", ledger_key="change-impact-smoke-1700000000",
           target_masked=["launchd:local:com.example.change-impact-smoke"], trigger_id="H-LAUNCHCTL")
    shadow(home, session_id="99990000-cccc", ledger_key="99990000-cccc", level="tamper",
           target_masked=["file:local:/users/alice/.claude"], trigger_id="TAMPER-GOVSURFACE")
    lines = item_lines(context(start(home)))
    eq(len(lines), 1, "only the uncovered HIGH denial: %r" % lines)
    check(lines[0].startswith("denied %s in 12345678 30m ago — no ledger entry followed (was the change made "
                              "another way?)" % t_unc), lines[0])


def case_denial_followed_by_older_entry_still_listed():
    home = G.new_home()
    t = "docker:local:smoke-a"
    shadow(home, session_id="87654321-bbbb", ledger_key="87654321-bbbb", target_masked=[t], target_sha12=[sha12(t)],
           ts=ts(-5))
    G.write_ledger(home, "87654321-bbbb", [G.entry(created=ts(-60), dependents=[],
                                                   none_reason="Nothing uses the canary container at all")],
                   last_stop_check=ts(1))
    check(any(ln.startswith("denied docker:local:smoke-a") for ln in item_lines(context(start(home)))),
          "an entry older than the denial does not count")


def case_unticked_carried_forward_listed():
    home = G.new_home()
    rel = "Projects/Example Project/cf-note.md"
    p = G.write_note(home, rel, "- [ ] smoke dashboard rewire\n")
    cf = G.dep(action="carried_forward", state="carried_forward", obsidian_note=rel, ts=ts(-60))
    G.write_ledger(home, "acacacac-cf", [G.entry(dependents=[cf], created=ts(-60))], last_stop_check=ts(1))
    lines = item_lines(context(start(home)))
    eq(lines, ["carried smoke dashboard → cf-note.md (unticked)"], "M-5 listing")
    with open(p, "w") as fh:
        fh.write("- [x] smoke dashboard rewire\n")
    eq(start(home).stdout, "", "ticked: no longer listed")


def case_changed_after_last_stop_check_listed():
    home = G.new_home()
    v = G.dep(state="verified", ts=ts(-60),
              verification=G.verification("docker ps -a --filter name=smoke", "smoke-a Exited (0) 2 min ago"))
    v["history"].append({"ts": ts(-1), "from": "planned", "to": "verified"})
    G.write_ledger(home, "adadadad-m6", [G.entry(dependents=[v], created=ts(-60))], last_stop_check=ts(-5))
    lines = item_lines(context(start(home)))
    eq(len(lines), 1, lines)
    check(lines[0].endswith('adadadad E1 dep 1 "smoke dashboard" — changed after the last Stop check — evidence '
                            'never verified by the gate'), lines[0])
    G.write_ledger(home, "adadadad-m6", [G.entry(dependents=[v], created=ts(-60))], last_stop_check=None)
    eq(len(item_lines(context(start(home)))), 1, "no stamp: listed")
    G.write_ledger(home, "adadadad-m6", [G.entry(dependents=[v], created=ts(-60))], last_stop_check=ts(1))
    eq(start(home).stdout, "", "stamped after the change: not listed")


def case_changed_after_last_stop_check_closed_entry_not_listed():
    # A close (often from another session) passed the CLI's own checks; the owning session never
    # runs Stop again, so listing it would flag the entry forever.
    home = G.new_home()
    v = G.dep(state="verified", ts=ts(-60),
              verification=G.verification("docker ps -a --filter name=smoke", "smoke-a Exited (0) 2 min ago"))
    v["history"].append({"ts": ts(-1), "from": "planned", "to": "verified"})
    G.write_ledger(home, "aeaeaeae-m6", [G.entry(dependents=[v], created=ts(-60), status="closed",
                                                 closed_at=ts(-1), close_reason="all dependents resolved")],
                   last_stop_check=ts(-5))
    eq(start(home).stdout, "", "closed entry: not listed")
    rel = "Projects/Example Project/cf-note.md"
    G.write_note(home, rel, "- [ ] smoke dashboard rewire\n")
    cf = G.dep(n=2, action="carried_forward", state="carried_forward", obsidian_note=rel, ts=ts(-60))
    G.write_ledger(home, "aeaeaeae-m6", [G.entry(dependents=[v, cf], created=ts(-60), status="closed",
                                                 closed_at=ts(-1), close_reason="all dependents resolved")],
                   last_stop_check=ts(-5))
    eq(item_lines(context(start(home))), ["carried smoke dashboard → cf-note.md (unticked)"],
       "closed entry: an unticked carried-forward line is still listed")


def case_unclassifiable_24h_count():
    home = G.new_home()
    for cls in ("launchd", "docker", "launchd"):
        shadow(home, session_id="12121212-x", ledger_key="12121212-x", trigger_id="H-UNCLASSIFIABLE",
               target_masked=["cmd:local:unclassifiable-" + cls], ts=ts(-60))
    shadow(home, session_id="12121212-x", ledger_key="12121212-x", trigger_id="H-UNCLASSIFIABLE",
           target_masked=["cmd:local:unclassifiable-ssh"], ts=ts(-60 * 30))
    G.write_ledger(home, "12121212-x", [G.entry(targets=["cmd:local:unclassifiable-launchd",
                                                         "cmd:local:unclassifiable-docker",
                                                         "cmd:local:unclassifiable-ssh"],
                                                created=ts(-1), dependents=[],
                                                none_reason="Nothing depends on these canary commands")],
                   last_stop_check=ts(1))
    ctx = context(start(home))
    check("H-UNCLASSIFIABLE denials in the last 24h: 3 (classes: docker, launchd)" in ctx, ctx)


def case_unclassifiable_count_outside_item_cap():
    home = G.new_home()
    planned_ledger(home, "bbbbbbbb-cap", n=25)
    shadow(home, session_id="12121212-x", trigger_id="H-UNCLASSIFIABLE",
           target_masked=["cmd:local:unclassifiable-docker"], ts=ts(-60))
    ctx = context(start(home))
    eq(len(item_lines(ctx)), 20, "ledger items and the denial cross-check line share the 20-line cap")
    check("… and 6 more" in ctx, ctx[-400:])
    check("H-UNCLASSIFIABLE denials in the last 24h: 1 (classes: docker)" in ctx, "count line outside the cap")


def case_output_masked():
    home = G.new_home()
    tok = "zq" + secrets.token_hex(16)
    planned_ledger(home, "aaaaaaaa-mask", name="consumer with key " + tok)
    r = start(home)
    check(tok not in r.stdout, "M-7: SessionStart leaks a secret")


def case_symlinked_ledger_dir_fails_open():
    home = G.new_home()
    real = G.tmpdir()
    os.makedirs(os.path.join(home, ".claude", "state"), exist_ok=True)
    os.symlink(real, G.ledger_dir(home))
    r = start(home)
    eq(r.returncode, 0, "rc")
    check(r.stdout == "" or "not a private directory" in context(r), r.stdout)


def case_listing_work_under_60ms_with_200_files():
    """The gate's own listing work (in-process, interpreter start excluded).
    Subprocess wall time is dominated by uncached stdlib imports under -I and is
    measured separately (T11, test_perf.py)."""
    import importlib.util
    home = G.new_home()
    for i in range(200):
        e = G.entry() if i % 10 == 0 else G.entry(dependents=[], none_reason="Nothing depends on this perf entry")
        G.write_ledger(home, "perf%04d-0000-4000-8000-000000000000" % i, [e], last_stop_check=ts(1))
    spec = importlib.util.spec_from_file_location("ci_gate_ss", G.GATE)
    gm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gm)
    gm.CTX = gm.make_context(True, env={"CHANGE_IMPACT_TEST_HOME": home})
    gm.L = None
    gm._import_ledger()

    def measure():
        samples = []
        for _ in range(20):
            t = time.perf_counter()
            text = gm.session_start_text("nobody")
            samples.append((time.perf_counter() - t) * 1000)
        samples.sort()
        check("CHANGE-IMPACT: 20 open" in text, text[:100])
        return samples[18]
    assert_within("SessionStart listing 60 ms", 60.0, measure, what="p95 listing work")


CASES = [
    ("listing_work_under_60ms_with_200_files", case_listing_work_under_60ms_with_200_files),
    ("no_ledger_dir_empty", case_no_ledger_dir_empty),
    ("garbage_stdin_empty", case_garbage_stdin_empty),
    ("one_planned_item_listed", case_one_planned_item_listed),
    ("newest_first_across_ledgers", case_newest_first_across_ledgers),
    ("twenty_line_cap", case_twenty_line_cap),
    ("four_kb_cap", case_four_kb_cap),
    ("corrupt_ledger_one_line", case_corrupt_ledger_one_line),
    ("resolved_items_not_listed", case_resolved_items_not_listed),
    ("this_session_tagged", case_this_session_tagged),
    ("shadow_mode_still_lists", case_shadow_mode_still_lists),
    ("invalid_entry_listed", case_invalid_entry_listed),
    ("denial_cross_check", case_denial_cross_check),
    ("denial_followed_by_older_entry_still_listed", case_denial_followed_by_older_entry_still_listed),
    ("unticked_carried_forward_listed", case_unticked_carried_forward_listed),
    ("changed_after_last_stop_check_listed", case_changed_after_last_stop_check_listed),
    ("changed_after_last_stop_check_closed_entry_not_listed",
     case_changed_after_last_stop_check_closed_entry_not_listed),
    ("unclassifiable_24h_count", case_unclassifiable_24h_count),
    ("unclassifiable_count_outside_item_cap", case_unclassifiable_count_outside_item_cap),
    ("output_masked", case_output_masked),
    ("symlinked_ledger_dir_fails_open", case_symlinked_ledger_dir_fails_open),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_gate_session_start", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
