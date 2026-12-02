#!/usr/bin/env python3
"""W5-T4: the actual-change check through the real gate (spec §20.5-§20.7).
The gate runs as a subprocess in test mode with stub probes; a "change made
another way" is simulated by changing the stub state or a file between the
HIGH-class point and Stop, with no gated call in between.

Run: /usr/bin/python3 tests/test_gate_actual_change.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, PY, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402
import _probe_stub as S  # noqa: E402
from test_gate_stop import bash_run, block_reason, feedback, is_pass, outcomes, stop, write_tx  # noqa: E402

VAR = "CHANGE_IMPACT_TEST_PROBE_DIR"
JOB = "launchd:local:com.alice.job"
OWN = "CHANGE-IMPACT LEDGER OPEN"
SEARCH = "grep -rn com.alice.job ~/Library/LaunchAgents"
SUMMARY = "no plist, script or launchd job in LaunchAgents names com.alice.job"


def world():
    home = G.new_home()
    stub = S.make(G.tmpdir("ci-stub-"))
    return home, stub, {VAR: stub}


def record_path(home):
    return os.path.join(G.ledger_dir(home), "fingerprints", G.SID + ".json")


def record(home):
    with open(record_path(home)) as fh:
        return json.load(fh)


def high_point(home, env, cmd="launchctl bootout gui/501/com.alice.other"):
    r = G.run_gate(home, G.bash(cmd), "--pre", env_extra=env)
    check(r.returncode == 0 and "deny" in r.stdout, r.stdout + r.stderr)
    return r


def tx(home, extra=()):
    return write_tx(home, bash_run("t1", SEARCH, "no other plist names it") + list(extra))


def covering_entry(**over):
    e = G.entry(targets=("launchd:local:com.alice.*",), dependents=[],
                none_reason="nothing else loads or calls com.alice.job; it was a one-off test job",
                dependents_search={"commands": [SEARCH], "summary": SUMMARY})
    e.update(over)
    return e


def case_broad_call_takes_no_baseline():
    home, _stub, env = world()
    r = G.run_gate(home, G.bash("launchctl load ~/Library/LaunchAgents/com.x.plist"), "--pre", env_extra=env)
    eq(r.stdout.strip(), "", r.stderr)
    check(not os.path.lexists(record_path(home)), "BROAD is not a HIGH-class point")


def case_first_high_point_takes_the_baseline():
    home, _stub, env = world()
    high_point(home, env)
    rec = record(home)
    eq(rec["schema"], "change-impact-fingerprint/v1")
    eq(rec["baseline"].get(JOB), "loaded")
    check("launchd:local:com.alice.other" in rec["watched"], rec["watched"])
    eq(oct(os.lstat(record_path(home)).st_mode & 0o777), "0o600", "record mode")


def case_change_made_another_way_blocks_stop():
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])     # as if `L=launch; ${L}ctl bootout …` had run
    r = stop(home, tx(home), env_extra=env)
    reason = block_reason(r)
    check(OWN in reason and JOB in reason and "changed with no ledger entry: loaded → absent" in reason, reason)
    check("add --session %s --target %s --change" % (G.SID, JOB) in reason, reason)
    eq(record(home)["last_check"]["uncovered"], [JOB])


def case_covered_change_passes_and_is_acknowledged():
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])
    G.write_ledger(home, G.SID, [covering_entry()])
    r = stop(home, tx(home), env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)
    ack = record(home)["acknowledged"]
    eq(ack.get(JOB, {}).get("entry"), "E1")


def case_closed_covering_entry_passes():
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])
    G.write_ledger(home, G.SID, [covering_entry(status="closed", closed_at=G.iso(G.now_dt()),
                                                close_reason="done")])
    r = stop(home, tx(home), env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)


def case_abandoned_entry_does_not_cover():
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])
    G.write_ledger(home, G.SID, [covering_entry(status="abandoned", closed_at=G.iso(G.now_dt()),
                                                close_reason="never applied")])
    reason = block_reason(stop(home, tx(home), env_extra=env))
    check(JOB in reason and "changed with no ledger entry" in reason, reason)


def case_expired_entry_does_not_cover():
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])
    old = G.iso(G.now_dt() - __import__("datetime").timedelta(hours=25))
    G.write_ledger(home, G.SID, [covering_entry(created_at=old)])
    reason = block_reason(stop(home, tx(home), env_extra=env))
    check(JOB in reason, reason)


def case_reverted_change_passes():
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])
    block_reason(stop(home, tx(home), env_extra=env))
    S.set_launchd(stub, ["com.alice.job", "com.apple.Finder"])
    r = stop(home, tx(home), env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)


def case_no_change_with_record_only_passes():
    home, _stub, env = world()
    high_point(home, env)
    check(not os.path.lexists(os.path.join(G.ledger_dir(home), G.SID + ".json")), "no ledger, record only")
    r = stop(home, tx(home), env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)


def case_fast_path_never_reads_the_transcript():
    home, _stub, env = world()
    r = stop(home, "/nonexistent/never/opened.jsonl", env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)
    eq(outcomes(home), [], "no row: nothing was imported")


def case_shadow_mode_logs_and_passes():
    home, stub, env = world()
    G.write_managed_settings(home, "shadow")
    env["CHANGE_IMPACT_TEST_TRUST_ANY"] = "1"
    high_point_shadow = G.run_gate(home, G.bash("launchctl bootout gui/501/com.alice.other"), "--pre",
                                   env_extra=env)
    eq(high_point_shadow.stdout.strip(), "", "shadow pre allows")
    check(os.path.lexists(record_path(home)), "the baseline is taken in shadow mode too")
    S.set_launchd(stub, ["com.apple.Finder"])
    r = stop(home, tx(home), env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)
    check("would_block" in outcomes(home), outcomes(home))


def case_own_block_in_chain_passes():
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])
    reason = block_reason(stop(home, tx(home), env_extra=env))
    r = stop(home, tx(home, [feedback(reason)]), active=True, env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)


def case_watched_oneshot_container_removed_blocks():
    home, stub, env = world()
    S.set_docker(stub, [(5, "webapp-server-1", "no", "running")])
    high_point(home, env, "docker stop webapp-server-1")
    eq(record(home)["baseline"].get("docker:local:webapp-server-1"), "running:" + "05" * 6)
    S.set_docker(stub, [])
    reason = block_reason(stop(home, tx(home), env_extra=env))
    check("docker:local:webapp-server-1" in reason, reason)


def case_protected_file_written_by_a_script_blocks():
    home, _stub, env = world()
    high_point(home, env)
    ak = os.path.join(home, ".ssh", "authorized_keys")
    os.makedirs(os.path.dirname(ak), exist_ok=True)
    with open(ak, "w") as fh:          # as if `python3 tools/add_key.py` had written it
        fh.write("ssh-ed25519 AAAA intruder\n")
    reason = block_reason(stop(home, tx(home), env_extra=env))
    # the target is masked like every human-facing line (spec §16 M-7); a long temp path masks its head
    check(".ssh/authorized_keys — changed with no ledger entry: absent →" in reason, reason)


def case_unreadable_record_blocks_and_repair_clears_it():
    home, _stub, env = world()
    high_point(home, env)
    with open(record_path(home), "w") as fh:
        fh.write("{broken")
    reason = block_reason(stop(home, tx(home), env_extra=env))
    check("actual-change record unreadable" in reason and "repair --session" in reason, reason)
    r = G.run_cli(home, [PY, "-I", G.LEDGER_PY, "repair", "--session", G.SID], env_extra=env)
    check(r.returncode == 0 and "unreadable actual-change record" in r.stdout, r.stdout + r.stderr)
    r = stop(home, tx(home), env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)


def case_check_error_blocks_once_never_passes():
    home, _stub, env = world()
    high_point(home, env)
    rec = record(home)
    rec["baseline"]["cron:local:self"] = 5          # a record that loads but breaks the comparison
    with open(record_path(home), "w") as fh:
        json.dump(rec, fh)
    reason = block_reason(stop(home, tx(home), env_extra=env))
    check("actual-change check error" in reason and "end the turn again" in reason, reason)
    r = stop(home, tx(home, [feedback(reason)]), active=True, env_extra=env)
    check(is_pass(r), "once per chain: " + r.stdout)


def case_repair_never_touches_a_readable_record():
    home, _stub, env = world()
    high_point(home, env)
    before = open(record_path(home)).read()
    G.run_cli(home, [PY, "-I", G.LEDGER_PY, "repair", "--session", G.SID], env_extra=env)
    eq(open(record_path(home)).read(), before, "a readable record is never moved")


def case_cli_add_from_the_repair_line_then_stop_passes():
    """Rule P8: the printed repair, filled in, is a CLI sequence after which Stop passes."""
    home, stub, env = world()
    high_point(home, env)
    S.set_launchd(stub, ["com.apple.Finder"])
    block_reason(stop(home, tx(home), env_extra=env))
    r = G.run_cli(home, [PY, "-I", G.LEDGER_PY, "add", "--session", G.SID, "--target", JOB,
                         "--change", "booted out com.alice.job, a one-off test job", "--searched", SEARCH,
                         "--search-summary", SUMMARY,
                         "--none-reason", "nothing else loads or calls com.alice.job"], env_extra=env)
    check(r.returncode == 0, r.stdout + r.stderr)
    r = stop(home, tx(home), env_extra=env)
    check(is_pass(r), r.stdout + r.stderr)


def _session_start(home, env):
    payload = {"session_id": "99999999-2222-4333-8444-555555555555", "hook_event_name": "SessionStart",
               "transcript_path": "/nonexistent/x.jsonl", "cwd": "/w"}
    return G.run_gate(home, payload, "--session-start", env_extra=env)


def case_session_start_drops_a_denial_the_check_cleared():
    home, _stub, env = world()
    high_point(home, env, "launchctl bootout gui/501/com.alice.job")
    check(is_pass(stop(home, tx(home), env_extra=env)), "no change")
    out = _session_start(home, env).stdout
    check("com.alice.job" not in out, out)


def case_session_start_flags_a_denied_target_that_changed():
    home, stub, env = world()
    high_point(home, env, "launchctl bootout gui/501/com.alice.job")
    S.set_launchd(stub, ["com.apple.Finder"])
    block_reason(stop(home, tx(home), env_extra=env))
    out = _session_start(home, env).stdout
    check("CHANGED with no ledger entry" in out and "com.alice.job" in out, out)


def case_session_start_keeps_the_old_line_without_a_check():
    home, _stub, env = world()
    high_point(home, env, "launchctl bootout gui/501/com.alice.job")
    out = _session_start(home, env).stdout
    check("was the change made another way?" in out, out)


def case_hung_probes_never_hold_the_deny_past_the_budget():
    import time
    home, stub, env = world()
    for key in ("launchctl.list", "launchctl.print-disabled", "crontab.-l", "docker.ps",
                "socketfilterfw.--getglobalstate"):
        S.set_sleep(stub, key, 8)
    t0 = time.monotonic()
    high_point(home, env)
    took = time.monotonic() - t0
    check(took < 6.0, "the deny is written within the probe budget, far under the hook timeout: %.1fs" % took)


def case_session_start_keeps_the_line_when_the_source_was_never_read():
    home, stub, env = world()
    S.docker_down(stub)
    high_point(home, env, "docker stop webapp-server-1")
    check(is_pass(stop(home, tx(home), env_extra=env)), "docker unavailable at both points: nothing compared")
    out = _session_start(home, env).stdout
    check("was the change made another way?" in out, out)


def case_probe_failure_never_denies_more_than_the_call_itself():
    home, _stub, _env = world()
    r = G.run_gate(home, G.bash("launchctl bootout gui/501/com.alice.other"), "--pre",
                   env_extra={VAR: "/nonexistent-stub-dir"})
    check("deny" in r.stdout, r.stdout)
    rec = record(home)
    eq(rec["sources"].get("launchd"), "unavailable", "an unavailable source is recorded, not fatal")


CASES = [(n[5:], f) for n, f in sorted(globals().items()) if n.startswith("case_") and callable(f)]

if __name__ == "__main__":
    try:
        rc = run_cases("test_gate_actual_change", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
