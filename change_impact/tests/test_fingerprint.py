#!/usr/bin/env python3
"""W5-T3: the actual-change fingerprints (spec §20.4, §20.5): every class of target,
the change rules in each direction, acknowledged states, unavailable sources,
truncation, the record's modes and what it never holds. In process, test mode,
stub probes only (nothing real is run or read outside the temp home).

Run: /usr/bin/python3 tests/test_fingerprint.py
"""
from __future__ import annotations

import json
import os
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402
import _probe_stub as S  # noqa: E402

sys.path.insert(0, GOV_DIR)
import change_impact_fingerprint as F  # noqa: E402
import change_impact_probe as P  # noqa: E402
import impact_ledger as L  # noqa: E402

KEY = G.SID


def setup(cwd_rel=None):
    """(env, home, stub dir, record) with a baseline taken in a fresh test home."""
    home = G.new_home(with_shared=False)
    stub = S.make(G.tmpdir("ci-stub-"))
    os.environ[P.TEST_PROBE_VAR] = stub
    L.configure(home)
    env = F.Env(home, True)
    cwd = os.path.join(home, cwd_rel) if cwd_rel else None
    rec = F.take_baseline(env, KEY, cwd, G.iso(G.now_dt()))
    return env, home, stub, rec


def changed(env, rec):
    states, sources, _tr = F.snapshot(env, rec)
    return {t: (b, a) for t, b, a in F.changes(rec, states, sources)}


def write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


def ft(path):
    return F.file_target(path)


# ---------------------------------------------------------------------------
# files
# ---------------------------------------------------------------------------

def case_authorized_keys_created_modified_chmod_reverted():
    env, home, _s, rec = setup()
    ak = os.path.join(home, ".ssh", "authorized_keys")
    write(ak, "ssh-ed25519 AAAA one\n")
    ch = changed(env, rec)
    check(ft(ak) in ch and ch[ft(ak)][0] == "absent", ch)
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    eq(changed(env, rec), {}, "no change right after the baseline")
    write(ak, "ssh-ed25519 AAAA two\n")
    check(ft(ak) in changed(env, rec), "content change")
    write(ak, "ssh-ed25519 AAAA one\n")
    eq(changed(env, rec), {}, "reverted content is no change")
    os.chmod(ak, 0o644)
    check(ft(ak) in changed(env, rec), "a mode change is a change")


def case_settings_permissions_ignored_hooks_counted():
    env, home, _s, _r = setup()
    sp = os.path.join(home, ".claude", "settings.json")
    write(sp, json.dumps({"permissions": {"allow": []}, "hooks": {}}))
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    write(sp, json.dumps({"permissions": {"allow": ["Bash(ls:*)"]}, "hooks": {}}))
    eq(changed(env, rec), {}, "a permission rule Claude Code writes does not count")
    write(sp, json.dumps({"permissions": {"allow": []}, "hooks": {"Stop": []}}))
    check(ft(sp) in changed(env, rec), "a hooks change counts")
    write(sp, "{not json")
    check(ft(sp) in changed(env, rec), "an unparsable settings file is hashed raw")


def case_project_settings_json_is_not_the_claude_settings_rule():
    env, home, _s, _r = setup()
    sp = os.path.join(home, ".claude", "hooks", "settings.json")
    write(sp, json.dumps({"permissions": 1}))
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    write(sp, json.dumps({"permissions": 2}))
    check(ft(sp) in changed(env, rec), "only ~/.claude/settings*.json drops permissions")


def case_launch_agent_plist_added_and_removed():
    env, home, _s, rec = setup()
    pl = os.path.join(home, "Library", "LaunchAgents", "com.alice.x.plist")
    write(pl, "<plist/>")
    check(ft(pl) in changed(env, rec), "a new plist is a change from absent")
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    os.unlink(pl)
    eq(changed(env, rec)[ft(pl)][1], "absent", "a removed plist")
    txt = os.path.join(home, "Library", "LaunchAgents", "notes.txt")
    write(txt, "x")
    eq(changed(env, rec).get(ft(txt)), None, "only *.plist is fingerprinted there")


def case_hooks_nested_and_governance_pycache():
    env, home, _s, _r = setup()
    hk = os.path.join(home, ".claude", "hooks", "a", "b", "guard.sh")
    write(hk, "exit 0")
    gov = os.path.join(home, ".claude", "scripts", "governance")
    py = os.path.join(gov, "g.py")
    pyc = os.path.join(gov, "__pycache__", "g.cpython-39.pyc")
    write(py, "x = 1")
    write(pyc, "bytes")
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    write(pyc, "other bytes")
    eq(changed(env, rec), {}, "the gate's own bytecode is not a change")
    write(py, "x = 2")
    write(hk, "exit 1")
    ch = changed(env, rec)
    check(ft(py) in ch and ft(hk) in ch, ch)


def case_system_path_maps_under_the_test_home():
    env, home, _s, rec = setup()
    pf = os.path.join(home, "etc", "pf.conf")
    write(pf, "block all\n", 0o644)
    ch = changed(env, rec)
    check("file:local:/etc/pf.conf" in ch, ch)
    sd = os.path.join(home, "etc", "sudoers.d", "alice")
    write(sd, "alice ALL=(ALL) ALL\n", 0o440)
    check("file:local:/etc/sudoers.d/alice" in changed(env, rec), "a new sudoers.d file")


def case_env_in_project_root_and_cwd_excluding_examples():
    home = G.new_home(with_shared=False)
    proj = os.path.join(home, "Code", "app")
    os.makedirs(os.path.join(proj, ".git"))
    os.makedirs(os.path.join(proj, "svc"))
    stub = S.make(G.tmpdir("ci-stub-"))
    os.environ[P.TEST_PROBE_VAR] = stub
    L.configure(home)
    env = F.Env(home, True)
    write(os.path.join(proj, ".env"), "A=1\n")
    write(os.path.join(proj, ".env.example"), "A=\n")
    write(os.path.join(proj, "svc", ".env.local"), "B=1\n")
    rec = F.take_baseline(env, KEY, os.path.join(proj, "svc"), G.iso(G.now_dt()))
    eq(sorted(rec["dirs"]), sorted([proj, os.path.join(proj, "svc")]), "cwd and project root")
    write(os.path.join(proj, ".env"), "A=2\n")
    write(os.path.join(proj, ".env.example"), "A=x\n")
    write(os.path.join(proj, "svc", ".env.local"), "B=2\n")
    ch = changed(env, rec)
    eq(sorted(ch), sorted([ft(os.path.join(proj, ".env")), ft(os.path.join(proj, "svc", ".env.local"))]))


def case_project_root_never_above_home():
    env, home, _s, _r = setup()
    out = F.project_dirs(env, "/opt/x")
    eq(out, ["/opt/x"], "outside the home: the cwd only")
    eq(F.project_dirs(env, "relative/x"), [], "a relative cwd is ignored")


def case_watched_file_target_added_at_a_later_point():
    env, home, _s, rec = setup()
    # Lower-case on purpose: targets are lower-cased and read through the case-insensitive
    # default of APFS (§20.8), so an upper-case path reads "absent" on a case-sensitive CI volume.
    p = os.path.join(home, "code", "x", "deploy.key")
    write(p, "k1")
    check(F.add_point(env, rec, [ft(p), "systemd:srv4:nginx.service", "http:x:PATCH /a"], None), "added")
    eq(rec["watched"], [ft(p)], "only observable local targets are watched")
    write(p, "k2")
    check(ft(p) in changed(env, rec), "a watched file change")
    check(not F.add_point(env, rec, [ft(p)], None), "already watched: no change to the record")


def case_record_never_holds_contents():
    env, home, _s, _r = setup()
    secret = "sk-live-" + "9" * 30
    write(os.path.join(home, ".aws", "credentials"), "aws_secret_access_key = %s\n" % secret)
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    F.save(L, KEY, rec)
    with open(F.record_path(L.ledger_dir(), KEY)) as fh:
        text = fh.read()
    check(secret not in text and "aws_secret" not in text, "no file content in the record")


# ---------------------------------------------------------------------------
# program state (stub probes)
# ---------------------------------------------------------------------------

def case_launchd_unloaded_is_change_loaded_is_not():
    env, _h, stub, rec = setup()
    check("launchd:local:com.alice.job" in rec["baseline"], rec["baseline"])
    check("launchd:local:com.apple.finder" not in rec["baseline"], "com.apple.* skipped")
    S.set_launchd(stub, ["com.alice.job", "com.alice.new"])
    eq(changed(env, rec), {}, "loading a job is BROAD, not a change")
    S.set_launchd(stub, ["com.alice.new"])
    eq(changed(env, rec).get("launchd:local:com.alice.job"), ("loaded", "absent"))


def case_launchd_disabled_is_change_enabled_is_not():
    env, _h, stub, rec = setup()
    S.set_disabled(stub, {"com.alice.off": False})
    eq(changed(env, rec), {}, "enabling is not a change")
    S.set_disabled(stub, {"com.alice.off": True, "com.alice.job": True})
    ch = changed(env, rec)
    eq(sorted(ch), ["launchd:local:com.alice.job"], "disabling a loaded job")


def case_crontab_any_difference():
    env, _h, stub, rec = setup()
    S.set_crontab(stub, "0 4 * * * /Users/alice/bin/backup\n")
    check("cron:local:self" in changed(env, rec), "edited")
    S.set_crontab(stub, None)
    eq(changed(env, rec)["cron:local:self"][1], "absent", "removed (crontab -r)")
    S.set_crontab(stub, "0 3 * * * /Users/alice/bin/backup\n")
    eq(changed(env, rec), {}, "restored")


def case_crontab_absent_at_baseline_then_installed():
    home = G.new_home(with_shared=False)
    stub = S.make(G.tmpdir("ci-stub-"))
    S.set_crontab(stub, None)
    os.environ[P.TEST_PROBE_VAR] = stub
    L.configure(home)
    env = F.Env(home, True)
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    eq(rec["baseline"].get("cron:local:self"), "absent")
    S.set_crontab(stub, "* * * * * x\n")
    check("cron:local:self" in changed(env, rec), "installing a crontab")


def case_docker_persistent_stopped_oneshot_ignored():
    env, _h, stub, _r = setup()
    S.set_docker(stub, [(1, "web", "unless-stopped", "running"), (2, "test-run", "no", "running"),
                        (3, "db", "always", "exited")])
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    check("docker:local:test-run" not in rec["baseline"], "restart policy no is not fingerprinted")
    S.set_docker(stub, [(1, "web", "unless-stopped", "exited"), (3, "db", "always", "running"),
                        (4, "new", "always", "running")])
    eq(sorted(changed(env, rec)), ["docker:local:web"], "stopped persistent container only")
    S.set_docker(stub, [(9, "web", "unless-stopped", "running"), (3, "db", "always", "exited")])
    eq(sorted(changed(env, rec)), ["docker:local:web"], "recreated (new id)")
    S.set_docker(stub, [(3, "db", "always", "exited")])
    eq(changed(env, rec)["docker:local:web"][1], "absent", "removed")


def case_docker_watched_oneshot_removed_is_change():
    env, _h, stub, _r = setup()
    S.set_docker(stub, [(2, "smoke", "no", "running")])
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()), targets=["docker:local:smoke"])
    S.set_docker(stub, [])
    check("docker:local:smoke" in changed(env, rec), "a watched container is fingerprinted whatever its policy")


def case_docker_unavailable_after_baseline_is_one_change():
    env, _h, stub, _r = setup()
    S.set_docker(stub, [(1, "web", "unless-stopped", "running")])
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    S.docker_down(stub)
    eq(changed(env, rec), {"docker:local:unavailable": ("ok", "unavailable")})


def case_source_unavailable_at_baseline_is_not_compared():
    env, _h, stub, _r = setup()
    S.docker_down(stub)
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    eq(rec["sources"]["docker"], "unavailable")
    S.set_docker(stub, [(1, "web", "unless-stopped", "running")])
    eq(changed(env, rec), {}, "a source unavailable at the baseline is not compared")


def case_docker_inspect_one_container_gone_keeps_the_rest():
    env, _h, stub, _r = setup()
    S.set_docker(stub, [(1, "web", "unless-stopped", "running")])
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    S.docker_inspect_one_gone(stub)
    eq(changed(env, rec), {}, "a --rm container gone between ps and inspect is not 'docker unavailable'")
    S.set_docker(stub, [(1, "web", "unless-stopped", "exited")])
    S.docker_inspect_one_gone(stub)
    eq(sorted(changed(env, rec)), ["docker:local:web"], "the others are still compared")


def case_docker_other_inspect_error_is_unavailable():
    env, _h, stub, _r = setup()
    S.set_docker(stub, [(1, "web", "unless-stopped", "running")])
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    S._w(stub, "docker.inspect.err", "error during connect\n")
    S._w(stub, "docker.inspect.rc", "1")
    eq(changed(env, rec), {"docker:local:unavailable": ("ok", "unavailable")})


def case_shared_deadline_bounds_every_probe():
    import time
    env, home, stub, _r = setup()
    for key in ("launchctl.list", "crontab.-l", "docker.ps"):
        S.set_sleep(stub, key, 3)
    env = F.Env(home, True, deadline=time.monotonic() + 1.0)
    t0 = time.monotonic()
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    took = time.monotonic() - t0
    check(took < 2.5, "every probe shares one deadline: %.1fs" % took)
    eq(rec["sources"]["launchd"], "unavailable", "a probe past the deadline is unavailable")


def case_compared_lists_only_what_was_compared():
    env, home, stub, _r = setup()
    S.docker_down(stub)
    p = os.path.join(home, ".ssh", "authorized_keys")
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()), targets=["docker:local:web", ft(p)])
    S.set_docker(stub, [])
    states, sources, _t = F.snapshot(env, rec)
    eq(F.compared(rec, states, sources), [ft(p)], "a target whose source was never read is not compared")


def case_alf_one_probe_failing_is_unavailable_not_a_new_hash():
    env, _h, stub, rec = setup()
    S._w(stub, "socketfilterfw.--getblockall.rc", "1")
    eq(changed(env, rec), {"firewall:local:unavailable": ("ok", "unavailable")}, "no half-read hash")


def case_compared_excludes_targets_the_source_cannot_report():
    env, _h, stub, _r = setup()
    unseen = ["launchd:local:com.example.daemon", "cron:local:root", "docker:local:system-prune",
              "firewall:local:csf"]
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()), targets=unseen + ["launchd:local:com.alice.job"])
    states, sources, _t = F.snapshot(env, rec)
    eq(F.compared(rec, states, sources), ["launchd:local:com.alice.job"], "absent at both points is not compared")


def case_watched_skip_list_label_is_fingerprinted():
    env, _h, stub, _r = setup()
    rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()), targets=["launchd:local:com.apple.finder"])
    eq(rec["baseline"].get("launchd:local:com.apple.finder"), "loaded", "a watched com.apple.* label is read")
    S.set_launchd(stub, ["com.alice.job"])
    check("launchd:local:com.apple.finder" in changed(env, rec), "and its bootout is a change")


def case_target_added_while_its_source_was_down_is_never_compared():
    env, _h, stub, rec = setup()
    S.docker_down(stub)
    F.add_point(env, rec, ["docker:local:web"], None)
    eq(rec.get("unseen"), ["docker:local:web"])
    S.set_docker(stub, [(1, "web", "no", "running")])
    states, sources, _t = F.snapshot(env, rec)
    check("docker:local:web" not in F.compared(rec, states, sources), "unseen at its add point")


def case_alf_change():
    env, _h, stub, rec = setup()
    S.set_alf(stub, "Firewall is disabled. (State = 0)\n")
    check("firewall:local:alf" in changed(env, rec), "the application firewall state")


def case_test_mode_without_stub_dir_runs_nothing():
    os.environ.pop(P.TEST_PROBE_VAR, None)
    eq(P.run("launchd-list", "/nonexistent", True), None, "test mode never runs the real binary")
    eq(P._binary("/bin/launchctl", True), "", "")


def case_installed_mode_ignores_the_test_variable():
    os.environ[P.TEST_PROBE_VAR] = G.tmpdir("ci-stub-")
    eq(P._binary("/bin/launchctl", False), "/bin/launchctl", "installed mode")
    eq(P.argv_for("launchd-disabled", False), ["/bin/launchctl", "print-disabled", "gui/%d" % os.getuid()])


def case_probe_rejects_bad_ids():
    eq(P.argv_for("docker-inspect", False, ids=["abc; rm -rf /"]), None, "")
    eq(P.argv_for("docker-inspect", False, ids=[]), None, "")
    eq(P.argv_for("docker-inspect", False, ids=["%064x" % 1] * (P.MAX_IDS + 1)), None, "")
    eq(P.argv_for("nope", False), None, "")


# ---------------------------------------------------------------------------
# comparison details and the record
# ---------------------------------------------------------------------------

def case_acknowledged_state_replaces_baseline():
    env, _h, stub, rec = setup()
    S.set_crontab(stub, "new\n")
    (t, b, a), = F.changes(rec, *F.snapshot(env, rec)[:2])
    F.acknowledge(rec, t, a, "E1", G.iso(G.now_dt()))
    eq(changed(env, rec), {}, "acknowledged")
    S.set_crontab(stub, "newer\n")
    check("cron:local:self" in changed(env, rec), "a later different change is checked again")


def case_truncated_over_the_file_cap():
    env, home, _s, _r = setup()
    for i in range(5):
        write(os.path.join(home, ".claude", "hooks", "h%d.sh" % i), "x")
    old = F.MAX_FILES
    try:
        F.MAX_FILES = 3
        rec = F.take_baseline(env, KEY, None, G.iso(G.now_dt()))
    finally:
        F.MAX_FILES = old
    check(rec["truncated"], "truncated recorded")


def case_change_rules_table():
    rows = [("launchd:local:x", "loaded", "absent", True), ("launchd:local:x", "absent", "loaded", False),
            ("launchd:local:x", "loaded", "loaded,disabled", True), ("launchd:local:x", "absent,disabled", "absent", False),
            ("docker:local:x", "running:aaa", "stopped:aaa", True), ("docker:local:x", "stopped:aaa", "running:aaa", False),
            ("docker:local:x", "paused:aaa", "running:aaa", False), ("docker:local:x", "stopped:aaa", "absent", True),
            ("docker:local:x", "absent", "running:bbb", False), ("docker:local:x", "running:aaa", "running:bbb", True),
            ("file:local:/x", "absent", "f:1", True), ("cron:local:self", "c:1", "c:1", False)]
    for t, b, a, want in rows:
        eq(F.is_change(t, b, a), want, "%s %s -> %s" % (t, b, a))


def case_record_modes_and_corrupt_load():
    env, _h, _s, rec = setup()
    F.save(L, KEY, rec)
    p = F.record_path(L.ledger_dir(), KEY)
    eq(stat.S_IMODE(os.lstat(p).st_mode), 0o600, "record mode")
    eq(stat.S_IMODE(os.lstat(os.path.dirname(p)).st_mode), 0o700, "dir mode")
    got, err = F.load(L, KEY)
    check(err is None and got["baseline"] == rec["baseline"], err)
    with open(p, "w") as fh:
        fh.write("{broken")
    got, err = F.load(L, KEY)
    check(got is None and err, "corrupt record is an error, never an exception")
    os.unlink(p)
    os.symlink("/etc/hosts", p)
    got, err = F.load(L, KEY)
    check(got is None and err, "a symlinked record is refused")


def case_record_path_is_tamper_class():
    import change_impact_classifier as C
    C.set_home("/Users/alice")
    hits = C.classify("Write", {"file_path": "/Users/alice/.claude/state/impact-ledgers/fingerprints/k.json",
                                "content": "{}"}, "/Users/alice")
    eq(C.overall_level(hits), "tamper", "the record lives under the TAMPER path class")
    hits = C.classify("Bash", {"command": "rm ~/.claude/state/impact-ledgers/fingerprints/k.json"}, "/Users/alice")
    eq(C.overall_level(hits), "tamper", "Bash too")


CASES = [(n[5:], f) for n, f in sorted(globals().items()) if n.startswith("case_") and callable(f)]

if __name__ == "__main__":
    try:
        rc = run_cases("test_fingerprint", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
