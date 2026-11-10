#!/usr/bin/env python3
"""T9 (+R3-T6, R4-T2 part): change_impact_gate.py --pre (spec §6, §8, §9.1,
§16 H-3, H-8, M-7, §16b R4-NF, R4-H3, §18 R4-2).

Run: /usr/bin/python3 tests/test_gate_pre.py
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, PY, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402

LAUNCH = "launchctl bootout gui/501/com.example.change-impact-smoke"
LAUNCH_T = "launchd:local:com.example.change-impact-smoke"


def _no_allow_ask(stdout):
    check('"allow"' not in stdout and '"ask"' not in stdout, "stdout must never carry allow/ask: %r" % stdout)


def fill_cli_line(reason, filler=None):
    """Pull the standalone add line out of a deny reason and fill its <...> slots."""
    line = next(ln for ln in reason.splitlines() if ln.startswith("/usr/bin/python3 ") and " add --session " in ln)
    f = filler or {}
    repl = {
        "'<what you are changing and why>'": shlex.quote(f.get("change", "Stop the smoke containers for the canary")),
        "'<exact command or query you ran>'": shlex.quote(f.get("searched", "docker network inspect bridge")),
        "'<what you found>'": shlex.quote(f.get("summary", "Nothing on the bridge network references them at all")),
        "'<dependent> :: <impact> :: fix'": shlex.quote(f.get("dep", "smoke dashboard :: loses its feed :: fix")),
    }
    for k, v in repl.items():
        check(k in line, "deny CLI line lacks %s: %s" % (k, line))
        line = line.replace(k, v)
    check("<" not in line, "unfilled placeholder left: %s" % line)
    return line


# ---------------------------------------------------------------------------
# pass-through and deny shape
# ---------------------------------------------------------------------------

def case_read_tool_empty():
    home = G.new_home()
    r = G.run_gate(home, G.tool("Read", {"file_path": "/etc/hosts"}))
    eq((r.returncode, r.stdout, r.stderr), (0, "", ""), "Read passes silently")


def case_benign_bash_empty():
    home = G.new_home()
    for cmd in ("ls -la", "git status", "cat README.md"):
        r = G.run_gate(home, G.bash(cmd))
        eq((r.returncode, r.stdout), (0, ""), cmd)
    eq(G.shadow_rows(home), [], "non-trigger calls are not logged")


def case_garbage_stdin():
    home = G.new_home()
    for raw in ("", "not json", "[1,2]", '{"tool_name": 5}', "\x00\x01"):
        r = G.run_gate(home, None, raw=raw)
        eq((r.returncode, r.stdout), (0, ""), "garbage %r" % raw)


def case_high_deny_shape():
    home = G.new_home()
    r = G.run_gate(home, G.bash(LAUNCH))
    eq(r.returncode, 0, "exit 0")
    _no_allow_ask(r.stdout)
    check('"permissionDecision": "deny"' in r.stdout, "smoke-test string form")
    reason = G.deny_reason(r)
    for needle in ["CHANGE-IMPACT GATE — this call ", "and no open ledger entry covers it.",
                   "Trigger: H-LAUNCHCTL (", "Target:  " + LAUNCH_T, "Tool:    Bash", "Input:   launchctl bootout",
                   "Why: one changed key, port or config file", "Do this, in order:", "   Where to look for this kind of change:",
                   "   - what this job feeds", "   Always also: memory_recall on the target name.",
                   "Run this as its OWN Bash call", "--session %s" % G.SID, "--target " + LAUNCH_T,
                   "3. Retry the original call.", "--state verified --verify-cmd",
                   "If this denial is wrong, say so to the operator and quote trigger H-LAUNCHCTL."]:
        check(needle in reason, "deny reason lacks %r:\n%s" % (needle, reason))
    cli = "/usr/bin/python3 %s add --session %s" % (os.path.join(GOV_DIR, "impact_ledger.py"), G.SID)
    check(cli in reason, "CLI line names this gate's own ledger path")


def case_denied_row_and_modes():
    home = G.new_home()
    G.run_gate(home, G.bash(LAUNCH))
    rows = G.shadow_rows(home)
    eq(len(rows), 1, "one row")
    row = rows[0]
    for k, v in {"outcome": "denied", "level": "high", "trigger_id": "H-LAUNCHCTL", "tool": "Bash", "path": "pre",
                 "hook": "change_impact_gate", "mode": "live", "mode_source": "default", "would_block": True,
                 "session_id": G.SID, "ledger_key": G.SID}.items():
        eq(row.get(k), v, "row " + k)
    eq(row["target_masked"], [LAUNCH_T], "target_masked")
    import hashlib
    eq(row["target_sha12"], [hashlib.sha256(LAUNCH_T.encode()).hexdigest()[:12]], "target_sha12")
    check(row["detail_head"].startswith("launchctl bootout"), row["detail_head"])
    d = os.path.join(home, ".claude", "state", "change-impact-shadow")
    eq(G.fmode(d), 0o700, "shadow dir 0700")
    for n in os.listdir(d):
        eq(G.fmode(os.path.join(d, n)), 0o600, "shadow file 0600")


# ---------------------------------------------------------------------------
# deadlock impossibility (§6.3) and multi-target (§6.2)
# ---------------------------------------------------------------------------

def _deadlock(cmd, expect_args):
    home = G.new_home()
    r = G.run_gate(home, G.bash(cmd))
    reason = G.deny_reason(r)
    check(expect_args in reason, "target args %r not in:\n%s" % (expect_args, reason))
    line = fill_cli_line(reason)
    r2 = G.run_gate(home, G.bash(line))
    eq((r2.returncode, r2.stdout), (0, ""), "the CLI line itself passes the gate")
    r3 = G.run_cli(home, shlex.split(line))
    eq(r3.returncode, 0, "CLI line runs: %s %s" % (r3.stdout, r3.stderr))
    r4 = G.run_gate(home, G.bash(cmd))
    eq((r4.returncode, r4.stdout), (0, ""), "retry passes")
    lg = G.read_ledger(home, G.SID)
    apps = lg["entries"][0]["applications"]
    eq(len(apps), expect_args.count("--target "), "one application per covered target")
    eq(apps[0]["tool"], "Bash", "application tool")
    check(len(apps[0]["input_sha256"]) == 64, "input_sha256")
    outcomes = [x["outcome"] for x in G.shadow_rows(home)]
    eq(outcomes, ["denied", "allowed_covered"], "rows")
    return home


def case_deadlock_single_target():
    _deadlock(LAUNCH, "--target " + LAUNCH_T)


def case_deadlock_multi_target():
    home = _deadlock("systemctl stop smoke-a smoke-b", "--target systemd:local:smoke-a.service --target systemd:local:smoke-b.service")
    lg = G.read_ledger(home, G.SID)
    eq(lg["entries"][0]["targets"], ["systemd:local:smoke-a.service", "systemd:local:smoke-b.service"], "both targets recorded")


def case_partial_coverage_lists_only_uncovered():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry(targets=["systemd:local:smoke-a.service"])])
    reason = G.deny_reason(G.run_gate(home, G.bash("systemctl stop smoke-a smoke-b")))
    check("Target:  systemd:local:smoke-b.service" in reason and "Target:  systemd:local:smoke-a.service" not in reason, reason)
    check("--target systemd:local:smoke-b.service " in reason and "--target systemd:local:smoke-a.service" not in reason, reason)


# ---------------------------------------------------------------------------
# coverage negatives (§3.5, §10)
# ---------------------------------------------------------------------------

def _denied_with(entries, key=G.SID, payload=None):
    home = G.new_home()
    G.write_ledger(home, key, entries)
    r = G.run_gate(home, payload or G.bash("systemctl stop smoke-a"))
    G.deny_reason(r)


def case_other_session_does_not_cover():
    _denied_with([G.entry()], key="22222222-2222-4333-8444-555555555555")


def case_expired_entry_does_not_cover():
    _denied_with([G.entry(created=G.iso(G.now_dt() - __import__("datetime").timedelta(hours=25)))])


def case_closed_entry_does_not_cover():
    _denied_with([G.entry(status="closed", closed_at=G.iso(G.now_dt()))])


def case_invalid_entry_does_not_cover():
    _denied_with([G.entry(change_description="short")])


def case_covered_passes_and_never_allows():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry()])
    r = G.run_gate(home, G.bash("systemctl stop smoke-a"))
    eq((r.returncode, r.stdout), (0, ""), "covered: print nothing")
    _no_allow_ask(r.stdout)


def case_subagent_uses_parent_ledger():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry()])
    p = G.bash("systemctl stop smoke-a", sid="agent-session-x", agent_id="a61c6d484dab8caca",
               transcript_path="/Users/m/.claude/projects/-x/%s/subagents/agent-a61c6d484dab8caca.jsonl" % G.SID)
    r = G.run_gate(home, p)
    eq(r.stdout, "", "subagent covered by the parent's ledger")
    row = G.shadow_rows(home)[-1]
    eq((row["ledger_key"], row["agent_id"]), (G.SID, "a61c6d484dab8caca"), "row keys")


# ---------------------------------------------------------------------------
# modes (§8.1, H-3, L-3) — subprocess and in-process resolve_mode
# ---------------------------------------------------------------------------

TRUST_ANY = {"CHANGE_IMPACT_TEST_TRUST_ANY": "1"}


def case_shadow_via_managed_settings():
    home = G.new_home()
    G.write_managed_settings(home, "shadow")
    r = G.run_gate(home, G.bash(LAUNCH), env_extra=TRUST_ANY)
    eq(r.stdout, "", "shadow: no deny")
    row = G.shadow_rows(home)[-1]
    eq((row["outcome"], row["mode"], row["mode_source"], row["would_block"]),
       ("would_deny", "shadow", "settings", True), "would_deny row")


def case_shadow_via_sentinel():
    home = G.new_home()
    G.write_sentinel(home, "Shadow\n")
    r = G.run_gate(home, G.bash(LAUNCH), env_extra=TRUST_ANY)
    eq(r.stdout, "", "sentinel shadow")
    eq(G.shadow_rows(home)[-1]["mode_source"], "sentinel", "source")


def case_untrusted_settings_stay_live():
    home = G.new_home()
    G.write_managed_settings(home, "shadow")
    G.write_sentinel(home)
    r = G.run_gate(home, G.bash(LAUNCH))  # no TRUST_ANY: user-owned files are not trusted
    G.deny_reason(r)
    eq(G.shadow_rows(home)[-1]["mode"], "live", "live")


def case_settings_typo_is_live():
    home = G.new_home()
    G.write_managed_settings(home, "shdow")
    G.deny_reason(G.run_gate(home, G.bash(LAUNCH), env_extra=TRUST_ANY))


def case_process_env_mode_ignored():
    home = G.new_home()
    G.deny_reason(G.run_gate(home, G.bash(LAUNCH), env_extra={"CHANGE_IMPACT_GATE_MODE": "shadow"}))


def case_poisoned_home_ignored():
    home = G.new_home()
    evil = G.tmpdir("ci-evil-")
    os.makedirs(os.path.join(evil, ".claude"))
    with open(os.path.join(evil, ".claude", "settings.json"), "w") as fh:
        json.dump({"env": {"CHANGE_IMPACT_GATE_MODE": "shadow"}}, fh)
    G.write_managed_settings(evil, "shadow")
    r = G.run_gate(home, G.bash(LAUNCH), env_extra=dict(TRUST_ANY, HOME=evil))
    G.deny_reason(r)


_CANARY_MODULE = "import os\nopen(%r, 'w').write('pwned')\n"


def case_poisoned_pythonpath_ignored():
    home = G.new_home(with_shared=False)
    evil = G.tmpdir("ci-evilpp-")
    canary = os.path.join(evil, "CANARY")
    for mod in ("text_masking", "stop_chain", "impact_ledger", "change_impact_classifier", "json", "re"):
        with open(os.path.join(evil, mod + ".py"), "w") as fh:
            fh.write(_CANARY_MODULE % canary)
    r = G.run_gate(home, G.bash(LAUNCH), env_extra={"PYTHONPATH": evil})
    G.deny_reason(r)
    check(not os.path.exists(canary), "a PYTHONPATH module was imported")


def _gate_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_gate_under_test", G.GATE)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def case_resolve_mode_injected_paths():
    gm = _gate_module()
    d = G.tmpdir("ci-mode-")
    lib = os.path.join(d, "lib")
    os.makedirs(lib)
    os.chmod(lib, 0o755)
    sent = os.path.join(lib, "change-impact-gate.mode")
    sett = os.path.join(d, "managed-settings.json")
    me = os.getuid()
    eq(gm.resolve_mode(sett, sent, require_root=True), ("live", "default"), "nothing present")
    with open(sett, "w") as fh:
        json.dump({"env": {"CHANGE_IMPACT_GATE_MODE": " SHADOW "}}, fh)
    os.chmod(sett, 0o644)
    eq(gm.resolve_mode(sett, sent, require_root=True), ("live", "default"), "user-owned settings untrusted")
    eq(gm.resolve_mode(sett, sent, require_root=True, root_uid=me), ("shadow", "settings"), "root-owned (stub)")
    os.chmod(sett, 0o664)
    eq(gm.resolve_mode(sett, sent, require_root=True, root_uid=me), ("live", "default"), "group-writable settings")
    os.chmod(sett, 0o644)
    with open(sent, "w") as fh:
        fh.write("shadow\n")
    os.chmod(sent, 0o644)
    with open(sett, "w") as fh:
        json.dump({"env": {}}, fh)
    eq(gm.resolve_mode(sett, sent, require_root=True, root_uid=me), ("shadow", "sentinel"), "sentinel")
    os.chmod(lib, 0o775)
    eq(gm.resolve_mode(sett, sent, require_root=True, root_uid=me), ("live", "default"),
       "L-3: group-writable sentinel parent ignored")
    os.chmod(lib, 0o755)
    os.chmod(sent, 0o666)
    eq(gm.resolve_mode(sett, sent, require_root=True, root_uid=me), ("live", "default"), "world-writable sentinel")
    os.chmod(sent, 0o644)
    eq(gm.resolve_mode(sett, sent, require_root=True), ("live", "default"), "sentinel not root-owned")
    os.unlink(sent)
    os.symlink(sett, sent)
    eq(gm.resolve_mode(sett, sent, require_root=False), ("live", "default"), "symlinked sentinel refused")
    os.unlink(sent)
    os.unlink(sett)
    os.mkfifo(sett)
    t = time.time()
    eq(gm.resolve_mode(sett, sent, require_root=False), ("live", "default"), "FIFO settings")
    check(time.time() - t < 2, "FIFO must not hang")


def case_settings_owner_checked_on_the_file():
    """T13 (M-H3b): a trusted parent dir does not make the settings file trusted;
    the file's own st_uid must be root_uid (§16 H-3 Trust). The owner is stubbed
    through os.fstat, the injected-owner stub §16 H-3 names."""
    gm = _gate_module()
    d = G.tmpdir("ci-owner-")
    os.chmod(d, 0o755)
    sett = os.path.join(d, "managed-settings.json")
    sent = os.path.join(d, "change-impact-gate.mode")
    with open(sett, "w") as fh:
        json.dump({"env": {"CHANGE_IMPACT_GATE_MODE": "shadow"}}, fh)
    os.chmod(sett, 0o644)
    me = os.getuid()
    eq(gm.resolve_mode(sett, sent, require_root=True, root_uid=me), ("shadow", "settings"), "owner matches")
    real_fstat = os.fstat

    def other_owner(fd):
        st = real_fstat(fd)
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, me + 1, st.st_gid, st.st_size,
                               st.st_atime, st.st_mtime, st.st_ctime))
    os.fstat = other_owner
    try:
        got = gm.resolve_mode(sett, sent, require_root=True, root_uid=me)
    finally:
        os.fstat = real_fstat
    eq(got, ("live", "default"), "a settings file owned by another uid is untrusted")


def case_default_paths_use_managed_settings():
    gm = _gate_module()
    eq(gm.MANAGED_SETTINGS, "/Library/Application Support/ClaudeCode/managed-settings.json", "managed path")
    eq(gm.SENTINEL, "/usr/local/governance-lib/change-impact-gate.mode", "sentinel path")
    ctx = gm.make_context(test_mode=False, env={"HOME": "/tmp/evil", "CHANGE_IMPACT_TEST_HOME": "/tmp/evil"})
    eq(ctx.settings_path, gm.MANAGED_SETTINGS, "production settings path")
    eq(ctx.sentinel_path, gm.SENTINEL, "production sentinel path")
    check(ctx.require_root, "production requires root ownership")
    import pwd
    eq(ctx.home, pwd.getpwuid(os.getuid()).pw_dir, "home from pwd, never $HOME or TEST_HOME")
    th = G.tmpdir()
    ctx = gm.make_context(test_mode=True, env={"CHANGE_IMPACT_TEST_HOME": th, "CHANGE_IMPACT_TEST_TRUST_ANY": "1"})
    eq(ctx.home, th, "test home")
    eq(ctx.settings_path, os.path.join(th, G.MANAGED_REL), "re-rooted managed settings")
    eq(ctx.sentinel_path, os.path.join(th, G.SENTINEL_REL), "re-rooted sentinel")
    check(not ctx.require_root, "TRUST_ANY honoured in test mode")
    ctx = gm.make_context(test_mode=False, env={"CHANGE_IMPACT_TEST_TRUST_ANY": "1"})
    check(ctx.require_root, "TRUST_ANY ignored when installed")


def case_test_mode_rule_r4_2():
    gm = _gate_module()
    home = G.tmpdir("ci-tm-")
    gov = os.path.join(home, ".claude", "scripts", "governance")
    os.makedirs(gov)
    inst = os.path.join(gov, "change_impact_gate.py")
    open(inst, "w").close()
    eq(gm.compute_test_mode(inst, home), False, "installed")
    src = os.path.join(home, "src")
    os.makedirs(src)
    s = os.path.join(src, "change_impact_gate.py")
    open(s, "w").close()
    eq(gm.compute_test_mode(s, home), True, "source copy (R4-H3: whoever owns it)")
    home2 = G.tmpdir("ci-tm2-")
    os.makedirs(os.path.join(home2, ".claude", "scripts"))
    os.symlink(src, os.path.join(home2, ".claude", "scripts", "governance"))
    eq(gm.compute_test_mode(os.path.join(home2, ".claude", "scripts", "governance", "change_impact_gate.py"), home2),
       False, "R4-2: installed abspath through a symlink -> test mode stays off")
    link = os.path.join(src, "via_link.py")
    os.symlink(inst, link)
    eq(gm.compute_test_mode(link, home), False, "R4-2: realpath installed -> off")
    # T13 (M-R42): the installed file itself is a symlink to a source copy elsewhere:
    # abspath is installed, realpath is not -> test mode stays off
    home3 = G.tmpdir("ci-tm3-")
    gov3 = os.path.join(home3, ".claude", "scripts", "governance")
    os.makedirs(gov3)
    os.symlink(s, os.path.join(gov3, "change_impact_gate.py"))
    eq(gm.compute_test_mode(os.path.join(gov3, "change_impact_gate.py"), home3), False,
       "R4-2: installed abspath, realpath outside -> off")


def case_installed_copy_ignores_test_home():
    """End to end: a gate whose abspath is <pw home>/.claude/scripts/governance
    cannot be simulated without writing there, so stub pw home in-process."""
    gm = _gate_module()
    home = G.tmpdir("ci-inst-")
    gov = os.path.join(home, ".claude", "scripts", "governance")
    os.makedirs(gov)
    for n in ("change_impact_gate.py", "change_impact_classifier.py", "impact_ledger.py"):
        __import__("shutil").copy(os.path.join(GOV_DIR, n), os.path.join(gov, n))
    tm = gm.compute_test_mode(os.path.join(gov, "change_impact_gate.py"), home)
    eq(tm, False, "installed")
    other = G.tmpdir()
    ctx = gm.make_context(test_mode=tm, env={"CHANGE_IMPACT_TEST_HOME": other})
    check(ctx.home != other, "CHANGE_IMPACT_TEST_HOME ignored by an installed gate")


# ---------------------------------------------------------------------------
# corrupt ledger, fail-open, H-8 fail-closed
# ---------------------------------------------------------------------------

def case_corrupt_ledger_mentions_repair():
    home = G.new_home()
    d = G.ledger_dir(home)
    os.makedirs(d, mode=0o700)
    with open(os.path.join(d, G.SID + ".json"), "w") as fh:
        fh.write("{broken")
    reason = G.deny_reason(G.run_gate(home, G.bash("systemctl stop smoke-a")))
    check("Your ledger file is unreadable (corrupt: JSON error)" in reason, reason)
    check("impact_ledger.py repair --session %s" % G.SID in reason, reason)


_RAISE = ("def classify_with_status(tool_name, tool_input, cwd):\n"
          "    raise RuntimeError('classifier exploded')\n")


def case_classifier_raising_with_keyword_fails_closed():
    home = G.new_home()
    d = G.stage(classifier_patch=_RAISE)
    r = G.run_gate(home, G.bash(LAUNCH), gate=os.path.join(d, "change_impact_gate.py"))
    reason = G.deny_reason(r)
    check("H-UNCLASSIFIABLE" in reason and "cmd:local:unclassifiable-launchd" in reason, reason)


def case_classifier_raising_without_keyword_fails_open():
    home = G.new_home()
    d = G.stage(classifier_patch=_RAISE)
    r = G.run_gate(home, G.bash("ls -la /opt | head"), gate=os.path.join(d, "change_impact_gate.py"))
    eq((r.returncode, r.stdout), (0, ""), "allow")
    check(r.stderr.startswith("change_impact_gate: "), "stderr line: %r" % r.stderr)
    eq(G.shadow_rows(home)[-1]["outcome"], "internal_error", "internal_error row")


def case_classifier_missing_fails_open():
    home = G.new_home()
    d = G.stage(drop=("change_impact_classifier.py",))
    r = G.run_gate(home, G.bash(LAUNCH), gate=os.path.join(d, "change_impact_gate.py"))
    eq((r.returncode, r.stdout), (0, ""), "allow")
    check("change_impact_gate: " in r.stderr, r.stderr)
    eq(G.shadow_rows(home)[-1]["outcome"], "internal_error", "row")


def case_ledger_missing_fails_open():
    home = G.new_home()
    d = G.stage(drop=("impact_ledger.py",))
    r = G.run_gate(home, G.bash(LAUNCH), gate=os.path.join(d, "change_impact_gate.py"))
    eq((r.returncode, r.stdout), (0, ""), "allow")
    eq(G.shadow_rows(home)[-1]["outcome"], "internal_error", "row")


def case_fast_path_skips_classifier_import():
    home = G.new_home()
    d = G.stage(drop=("change_impact_classifier.py", "impact_ledger.py"))
    r = G.run_gate(home, G.tool("Read", {"file_path": "/etc/hosts"}), gate=os.path.join(d, "change_impact_gate.py"))
    eq((r.returncode, r.stdout, r.stderr), (0, "", ""), "O(1) return")
    eq(G.shadow_rows(home), [], "no import attempted, no row")


def case_unclassifiable_oversize_deny_and_cover():
    home = G.new_home()
    cmd = "launchctl list " + "x" * (300 * 1024)
    reason = G.deny_reason(G.run_gate(home, G.bash(cmd)))
    for needle in ["H-UNCLASSIFIABLE", "Target:  cmd:local:unclassifiable-launchd",
                   "--target cmd:local:unclassifiable-launchd",
                   "The operator can check the gate with: /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --status",
                   "sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow"]:
        check(needle in reason, "missing %r" % needle)
    line = fill_cli_line(reason)
    eq(G.run_cli(home, shlex.split(line)).returncode, 0, "add")
    cmd2 = "launchctl list " + "y" * (310 * 1024)
    eq(G.run_gate(home, G.bash(cmd2)).stdout, "", "R4-NF: a second oversize launchd command is covered too")


def case_parser_bound_without_keyword_denied():
    """2026-11-10 review: an encoded payload padded past the segment bound names no
    cleartext keyword; the gate logged internal_error and allowed it."""
    import base64
    home = G.new_home()
    blob = base64.b64encode(b"launchctl bootout gui/501/com.example.agent").decode()
    cmd = "echo %s | base64 -d | bash; " % blob + ":;" * 5001
    r = G.run_gate(home, G.bash(cmd))
    reason = G.deny_reason(r)
    for needle in ["H-UNCLASSIFIABLE", "Target:  cmd:local:unclassifiable-unparsed",
                   "or is a shell command past a parser bound"]:
        check(needle in reason, "missing %r" % needle)
    eq(G.shadow_rows(home)[-1]["outcome"], "denied", "row")


def case_unclassifiable_shadow_would_deny():
    home = G.new_home()
    G.write_managed_settings(home, "shadow")
    r = G.run_gate(home, G.bash("launchctl list " + "x" * (300 * 1024)), env_extra=TRUST_ANY)
    eq(r.stdout, "", "shadow")
    eq(G.shadow_rows(home)[-1]["outcome"], "would_deny", "row")


def case_big_readme_write_not_denied():
    home = G.new_home()
    body = ("launchctl bootout gui/501/x\n" * 80000)[: 2 * 1024 * 1024]
    r = G.run_gate(home, G.tool("Write", {"file_path": "/Users/alice/Code/x/README.md", "content": body}))
    eq(r.stdout, "", "R4-NF: non-script content never fails closed")
    eq(G.shadow_rows(home), [], "T13 (M-NF-c): never scanned, so not even an internal_error row")


# ---------------------------------------------------------------------------
# TAMPER, BROAD, other tools
# ---------------------------------------------------------------------------

def case_tamper_denied_even_when_covered():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry(targets=["file:local:/users/alice/.claude/settings.json"])])
    r = G.run_gate(home, G.bash("mv ~/.claude/settings.json /tmp/x"))
    reason = G.deny_reason(r)
    check(reason.startswith("CHANGE-IMPACT GATE — ") and "TAMPER-GOVSURFACE" in reason, reason)
    check("no ledger entry can cover" in reason, reason)
    eq(G.shadow_rows(home)[-1]["level"], "tamper", "row level")


def case_tamper_ledger_edit_message():
    home = G.new_home()
    p = "/Users/alice/.claude/state/impact-ledgers/%s.json" % G.SID
    reason = G.deny_reason(G.run_gate(home, G.tool("Edit", {"file_path": p, "old_string": "a", "new_string": "b"})))
    check(reason.startswith("CHANGE-IMPACT GATE — direct edits to the impact ledger or its shadow log are not "
                            "allowed. Use /usr/bin/python3 "), reason)
    check("impact_ledger.py (add/update/list/close/check/repair) as its own Bash call." in reason, reason)


def case_tamper_shadow_mode_logs_only():
    home = G.new_home()
    G.write_managed_settings(home, "shadow")
    r = G.run_gate(home, G.bash("mv ~/.claude ~/.claude.bak"), env_extra=TRUST_ANY)
    eq(r.stdout, "", "shadow never denies, TAMPER included")
    row = G.shadow_rows(home)[-1]
    eq((row["outcome"], row["level"]), ("would_deny", "tamper"), "row")


def case_broad_logged_only():
    home = G.new_home()
    r = G.run_gate(home, G.bash("docker compose up -d", cwd="/Users/alice/stacks/web"))
    eq(r.stdout, "", "BROAD never denies")
    row = G.shadow_rows(home)[-1]
    eq((row["outcome"], row["level"], row["trigger_id"]), ("broad_logged", "broad", "B-DOCKER"), "row")


def case_scheduling_tool_broad_row():
    home = G.new_home()
    r = G.run_gate(home, G.tool("CronCreate", {"cron": "*/5 * * * *", "prompt": "check"}))
    eq(r.stdout, "", "CronCreate never denied")
    row = G.shadow_rows(home)[-1]
    eq((row["outcome"], row["trigger_id"]), ("broad_logged", "B-SCHED-TOOL"), "row")
    check(row["detail_head"].startswith("CronCreate"), row["detail_head"])


def case_edit_dotenv_denied():
    home = G.new_home()
    reason = G.deny_reason(G.run_gate(home, G.tool("Edit", {"file_path": "/Users/alice/Code/x/.env",
                                                           "old_string": "A=1", "new_string": "A=2"})))
    check("Target:  file:local:/users/alice/code/x/.env" in reason, reason)
    check("Tool:    Edit" in reason and "Input:   /Users/alice/Code/x/.env" in reason, reason)
    check("every service/container/script that loads this file" in reason, "dotenv hint")


def case_mcp_high_denied_with_keys_head():
    home = G.new_home()
    reason = G.deny_reason(G.run_gate(home, G.tool("mcp__hostinger-mcp__VPS_stopVirtualMachineV1",
                                                   {"virtualMachineId": 123, "force": True})))
    check("Trigger: H-MCP-INFRA" in reason, reason)
    check("Input:   mcp__hostinger-mcp__VPS_stopVirtualMachineV1 force,virtualMachineId" in reason, reason)


def case_script_write_denied_with_inner_hint():
    home = G.new_home()
    reason = G.deny_reason(G.run_gate(home, G.tool("Write", {
        "file_path": "/private/tmp/claude-501/x/fix.sh",
        "content": "#!/bin/bash\nlaunchctl bootout gui/501/com.x\n"})))
    check("Trigger: S:H-LAUNCHCTL" in reason and "what this job feeds" in reason, reason)


def case_destructive_guard_line():
    home = G.new_home()
    reason = G.deny_reason(G.run_gate(home, G.bash("docker compose -p smoke down")))
    check("destructive_action_guard may separately require CONFIRMED_DESTRUCTIVE=1" in reason, reason)
    reason = G.deny_reason(G.run_gate(home, G.bash(LAUNCH)))
    check("destructive_action_guard" not in reason, "not for launchctl")


def case_hints_deduplicated():
    home = G.new_home()
    reason = G.deny_reason(G.run_gate(home, G.bash("systemctl stop a && docker compose -p local down")))
    eq(reason.count("containers on the same network"), 1, "one hint line per distinct family hint")


# ---------------------------------------------------------------------------
# application record lock timeout (§3.1) and M-7 masking
# ---------------------------------------------------------------------------

_HOLDER = ("import fcntl, os, sys, time\nfd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
           "fcntl.flock(fd, fcntl.LOCK_EX)\nprint('held', flush=True)\ntime.sleep(float(sys.argv[2]))\n")


def case_application_record_skipped_on_lock_timeout():
    home = G.new_home()
    G.write_ledger(home, G.SID, [G.entry()])
    p = subprocess.Popen([PY, "-c", _HOLDER, os.path.join(G.ledger_dir(home), G.SID + ".lock"), "4"],
                         stdout=subprocess.PIPE, text=True)
    try:
        eq(p.stdout.readline().strip(), "held", "holder")
        t = time.time()
        r = G.run_gate(home, G.bash("systemctl stop smoke-a"))
        dt = time.time() - t
        eq(r.stdout, "", "still allowed")
        check(dt < 3.0, "1 s gate lock timeout (took %.2fs)" % dt)
    finally:
        p.kill()
        p.wait()
    outcomes = [x["outcome"] for x in G.shadow_rows(home)]
    check("application_record_skipped" in outcomes and "allowed_covered" in outcomes, outcomes)
    eq(G.read_ledger(home, G.SID)["entries"][0]["applications"], [], "nothing recorded")


def case_deny_reason_and_rows_masked():
    home = G.new_home()
    tok = "zq" + secrets.token_hex(16)
    pw = "pw" + secrets.token_hex(4)
    cmd = ("curl -s -X DELETE -H 'Authorization: Bearer %s' https://bob:%s@api.example.com/v1/items/42 "
           "--data 'password=%s'" % (tok, pw, pw))
    r = G.run_gate(home, G.bash(cmd))
    reason = G.deny_reason(r)
    check(tok not in r.stdout and pw not in r.stdout, "deny output leaks a secret:\n%s" % reason)
    rows = json.dumps(G.shadow_rows(home))
    check(tok not in rows and pw not in rows, "shadow rows leak a secret")


CASES = [
    ("read_tool_empty", case_read_tool_empty),
    ("benign_bash_empty", case_benign_bash_empty),
    ("garbage_stdin", case_garbage_stdin),
    ("high_deny_shape", case_high_deny_shape),
    ("denied_row_and_modes", case_denied_row_and_modes),
    ("deadlock_single_target", case_deadlock_single_target),
    ("deadlock_multi_target", case_deadlock_multi_target),
    ("partial_coverage_lists_only_uncovered", case_partial_coverage_lists_only_uncovered),
    ("other_session_does_not_cover", case_other_session_does_not_cover),
    ("expired_entry_does_not_cover", case_expired_entry_does_not_cover),
    ("closed_entry_does_not_cover", case_closed_entry_does_not_cover),
    ("invalid_entry_does_not_cover", case_invalid_entry_does_not_cover),
    ("covered_passes_and_never_allows", case_covered_passes_and_never_allows),
    ("subagent_uses_parent_ledger", case_subagent_uses_parent_ledger),
    ("shadow_via_managed_settings", case_shadow_via_managed_settings),
    ("shadow_via_sentinel", case_shadow_via_sentinel),
    ("untrusted_settings_stay_live", case_untrusted_settings_stay_live),
    ("settings_typo_is_live", case_settings_typo_is_live),
    ("process_env_mode_ignored", case_process_env_mode_ignored),
    ("poisoned_home_ignored", case_poisoned_home_ignored),
    ("poisoned_pythonpath_ignored", case_poisoned_pythonpath_ignored),
    ("resolve_mode_injected_paths", case_resolve_mode_injected_paths),
    ("default_paths_use_managed_settings", case_default_paths_use_managed_settings),
    ("settings_owner_checked_on_the_file", case_settings_owner_checked_on_the_file),
    ("test_mode_rule_r4_2", case_test_mode_rule_r4_2),
    ("installed_copy_ignores_test_home", case_installed_copy_ignores_test_home),
    ("corrupt_ledger_mentions_repair", case_corrupt_ledger_mentions_repair),
    ("classifier_raising_with_keyword_fails_closed", case_classifier_raising_with_keyword_fails_closed),
    ("classifier_raising_without_keyword_fails_open", case_classifier_raising_without_keyword_fails_open),
    ("classifier_missing_fails_open", case_classifier_missing_fails_open),
    ("ledger_missing_fails_open", case_ledger_missing_fails_open),
    ("fast_path_skips_classifier_import", case_fast_path_skips_classifier_import),
    ("unclassifiable_oversize_deny_and_cover", case_unclassifiable_oversize_deny_and_cover),
    ("parser_bound_without_keyword_denied", case_parser_bound_without_keyword_denied),
    ("unclassifiable_shadow_would_deny", case_unclassifiable_shadow_would_deny),
    ("big_readme_write_not_denied", case_big_readme_write_not_denied),
    ("tamper_denied_even_when_covered", case_tamper_denied_even_when_covered),
    ("tamper_ledger_edit_message", case_tamper_ledger_edit_message),
    ("tamper_shadow_mode_logs_only", case_tamper_shadow_mode_logs_only),
    ("broad_logged_only", case_broad_logged_only),
    ("scheduling_tool_broad_row", case_scheduling_tool_broad_row),
    ("edit_dotenv_denied", case_edit_dotenv_denied),
    ("mcp_high_denied_with_keys_head", case_mcp_high_denied_with_keys_head),
    ("script_write_denied_with_inner_hint", case_script_write_denied_with_inner_hint),
    ("destructive_guard_line", case_destructive_guard_line),
    ("hints_deduplicated", case_hints_deduplicated),
    ("application_record_skipped_on_lock_timeout", case_application_record_skipped_on_lock_timeout),
    ("deny_reason_and_rows_masked", case_deny_reason_and_rows_masked),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_gate_pre", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
