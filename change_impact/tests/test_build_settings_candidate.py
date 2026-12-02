"""T14: build_settings_candidate.py and its shared VALIDATOR block (spec §1.1, §16 C-1, §16b R4-NC, §19.3-§19.7).

Every case works on temp copies. The live managed settings file is only ever copied
(read), never written.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import stat
import subprocess
import tempfile

from _harness import GOV_DIR, PY, SkipCase, check, eq, main
import _host as H

import build_settings_candidate as B

SCRIPT = os.path.join(GOV_DIR, "build_settings_candidate.py")
FIXTURE = H.fixture(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "managed-settings.sample.json"))
LIVE_MANAGED = "/Library/Application Support/ClaudeCode/managed-settings.json"
GATE = H.GOV + "/change_impact_gate.py"
# Revision 5.2 (spec §19.12): the installed V-7 launcher and the hook_env_wrap.py command form.
RUNNER = "/usr/local/governance-lib/verified_run.py"
LAUNCH = "/usr/bin/python3 -I " + RUNNER
PRE_MATCHER = "Bash|Edit|Write|MultiEdit|NotebookEdit|CronCreate|CronDelete|RemoteTrigger|ScheduleWakeup|mcp__.*"
TMPDIR = "/var/folders/xx/exampletmpdirhost00000000000gn/T/"
PATH_GOV = H.localize("/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin:/Users/alice/.local/bin")
# The root-owned ~/.claude/settings.json env block that hook_env_wrap bakes into every command.
BAKED = {"DISABLE_TELEMETRY": "1", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1", "ORCHESTRATOR_MODE": "live",
         "DEAD_END_GATE_CONTINUATION_MODE": "live", "MAX_MCP_OUTPUT_TOKENS": "25000",
         "CODEX_PATH": H.localize("/Users/alice/.local/bin/codex-wrapper")}
PASS_PROJECT = '${CLAUDE_PROJECT_DIR+"CLAUDE_PROJECT_DIR=$CLAUDE_PROJECT_DIR"}'
EXPECTED_PRE = H.localize(
    'case "$(/usr/bin/id -u)" in 501) ;; *) exit 0 ;; esac; exec /usr/bin/env -i HOME=/Users/alice '
    "USER=alice LOGNAME=alice SHELL=/bin/zsh LANG=en_US.UTF-8 "
    "TMPDIR=/var/folders/xx/exampletmpdirhost00000000000gn/T/ "
    "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin:/Users/alice/.local/bin "
    "DISABLE_TELEMETRY=1 CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1 ORCHESTRATOR_MODE=live "
    "DEAD_END_GATE_CONTINUATION_MODE=live MAX_MCP_OUTPUT_TOKENS=25000 "
    "CODEX_PATH=/Users/alice/.local/bin/codex-wrapper "
    '${CLAUDE_PROJECT_DIR+"CLAUDE_PROJECT_DIR=$CLAUDE_PROJECT_DIR"} '
    "/bin/sh -c '/usr/bin/python3 -I /usr/local/governance-lib/verified_run.py /usr/bin/python3 "
    "/Users/alice/.claude/scripts/governance/change_impact_gate.py --pre'"
)
HOOK_ENV_WRAP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                                 "scripts")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _fixture() -> dict:
    with open(FIXTURE, "rb") as fh:
        return B.load_json_text(fh.read().decode("utf-8"))


# Revision 5.3: the fixed env -i words the builder copies from the (hardened, first-workstation) fixture.
FIXED = B.host_env(_fixture())[0]


def _tmpdir() -> str:
    return tempfile.mkdtemp(prefix="ci-bsc-")


def _write_json(d: str, name: str, obj) -> str:
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        json.dump(obj, fh, indent=2)
    return p


def _run_cli(*args, timeout=30):
    return subprocess.run([PY, "-I", SCRIPT] + list(args), capture_output=True, timeout=timeout, cwd="/")


def _validator_block() -> str:
    with open(SCRIPT) as fh:
        text = fh.read()
    begin = "# BEGIN VALIDATOR\n"
    end = "# END VALIDATOR\n"
    check(text.count(begin) == 1 and text.count(end) == 1, "VALIDATOR markers missing or repeated")
    return text.split(begin, 1)[1].split(end, 1)[0]


def _revert_block() -> str:
    with open(SCRIPT) as fh:
        text = fh.read()
    begin = "# BEGIN REVERTFILTER\n"
    end = "# END REVERTFILTER\n"
    check(text.count(begin) == 1 and text.count(end) == 1, "REVERTFILTER markers missing or repeated (Gemini 4a-4)")
    return text.split(begin, 1)[1].split(end, 1)[0]


def _run_revert(settings_obj=None, raw=None, extra_args=()):
    d = _tmpdir()
    try:
        p = os.path.join(d, "settings.json")
        with open(p, "w") as fh:
            fh.write(raw if raw is not None else json.dumps(settings_obj, indent=2))
        r = subprocess.run([PY, "-I", "-c", _revert_block(), p] + list(extra_args), capture_output=True,
                           text=True, timeout=30, cwd="/")
        return r
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _run_validator(live, cand):
    d = _tmpdir()
    try:
        lp = _write_json(d, "live.json", live)
        cp = _write_json(d, "cand.json", cand)
        r = subprocess.run([PY, "-I", "-c", _validator_block(), lp, cp], capture_output=True, text=True,
                           timeout=30, cwd="/")
        return r.returncode, r.stdout
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _gate_hooks(cand: dict):
    out = []
    for ev, blocks in cand["hooks"].items():
        for i, b in enumerate(blocks):
            for h in b.get("hooks", []):
                if "change_impact_gate.py" in h.get("command", ""):
                    out.append((ev, i, b, h))
    return out


def _index_of(blocks, needle):
    for i, b in enumerate(blocks):
        if any(needle in h.get("command", "") for h in b.get("hooks", [])):
            return i
    return None


# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------


def case_three_entries_exact():
    cand = B.build(_fixture())
    hs = _gate_hooks(cand)
    eq(sorted(ev for ev, _, _, _ in hs), ["PreToolUse", "SessionStart", "Stop"], "events")
    for ev, _, b, h in hs:
        mode, matcher, timeout = {"PreToolUse": ("pre", PRE_MATCHER, 10), "Stop": ("stop", "", 30),
                                  "SessionStart": ("session-start", "", 10)}[ev]
        eq(b["matcher"], matcher, ev + " matcher")
        eq(h["timeout"], timeout, ev + " timeout")
        eq(h["type"], "command", ev + " type")
        # The PreToolUse gate fails closed; Stop/SessionStart must not (a blocking crashed
        # Stop gate would trap the session).
        eq(h.get("onFailure"), "block" if ev == "PreToolUse" else None, ev + " onFailure")
        eq(len(b["hooks"]), 1, ev + " block holds only the gate hook")
        eq(h["command"], EXPECTED_PRE[: -len("--pre'")] + "--" + mode + "'", ev + " command")


def case_pre_command_literal():
    # Pins the §19.3 / Revision 5.2 string independently of the module constants.
    eq(B.gate_command("pre", FIXED), EXPECTED_PRE, "pre command")


def case_command_parts():
    for mode in ("pre", "stop", "session-start"):
        c = B.gate_command(mode, FIXED)
        check(c.startswith(H.localize('case "$(/usr/bin/id -u)" in 501) ;; *) exit 0 ;; esac; exec /usr/bin/env -i ')),
              "uid guard and env -i lead the command")
        check(c.endswith(" /bin/sh -c '" + LAUNCH + " /usr/bin/python3 " + GATE + " --" + mode + "'"),
              "inner /bin/sh -c runs the gate through the verified_run.py launcher, mode last")
        eq(c.count("'"), 2, "exactly the two quotes around the /bin/sh -c script")


def _hook_env_wrap():
    import sys as _sys
    if HOOK_ENV_WRAP_DIR not in _sys.path:
        _sys.path.insert(0, HOOK_ENV_WRAP_DIR)
    import hook_env_wrap as W
    return W, W.Profile(H.UID, H.HOME, H.USER, TMPDIR, BAKED)


def case_commands_equal_hook_env_wrap_form():
    """Revision 5.2: each command is exactly hook_env_wrap.wrap() of the plain governance invocation,
    and harden-hook-env.sh's validator (validate_transform) accepts the three entries."""
    H.require_configured_account("commands_equal_hook_env_wrap_form")
    W, prof = _hook_env_wrap()
    old = {"hooks": {}}
    new = {"hooks": {}}
    for ev, (mode, _m, _t) in B.VAL_SPEC.items():
        plain = W.OLD_GUARD % H.UID + "/usr/bin/python3 " + GATE + " --" + mode
        eq(W.wrap(plain, prof), B.gate_command(mode, FIXED), "--%s equals hook_env_wrap.wrap()" % mode)
        eq(W.unwrap(B.gate_command(mode, FIXED), prof), plain, "--%s unwraps to the plain invocation" % mode)
        old["hooks"][ev] = [{"matcher": "", "hooks": [{"type": "command", "command": plain}]}]
        new["hooks"][ev] = [{"matcher": "", "hooks": [{"type": "command", "command": B.gate_command(mode, FIXED)}]}]
    new["env"] = dict(W.ENV_PINS)
    check(W.validate_transform(old, new, prof) is True, "validate_transform")
    eq(W.governance_targets(new, prof), [("/usr/bin/python3", GATE)], "launcher target")


def case_commands_match_live_profile():
    """Drift check: the env -i prefix equals the one baked into the live managed dead_end_gate command."""
    H.require_configured_account("commands_match_live_profile")
    if not os.path.isfile(LIVE_MANAGED):
        raise SkipCase("no live managed settings at %s (counted as a failure on uid 501)" % LIVE_MANAGED)
    with open(LIVE_MANAGED, "rb") as fh:
        live = B.load_json_text(fh.read().decode("utf-8"))
    cmds = [h.get("command", "") for v in live.get("hooks", {}).values() for b in v for h in b.get("hooks", [])]
    dead = [c for c in cmds if c.endswith("/dead_end_gate.py'")]
    eq(len(dead), 1, "one live dead_end_gate command in the hook_env_wrap form")
    eq(B.gate_command("stop", FIXED).split(" /bin/sh -c ")[0], dead[0].split(" /bin/sh -c ")[0],
       "env -i prefix differs from the live profile: regenerate VAL_ENV with hook_env_wrap (§19.12)")


def case_commands_forward_no_hook_env():
    """[Gemini 4a-1] V-7: hook env is repo-controlled. Only CLAUDE_PROJECT_DIR (hook_env_wrap ALWAYS_PASS,
    not read by the gate) is forwarded; nothing else from the hook env reaches the launcher."""
    for mode in ("pre", "stop", "session-start"):
        c = B.gate_command(mode, FIXED)
        for name in ("CLAUDE_CODE_ENTRYPOINT", "CHANGE_IMPACT_GATE_SKIP_HEADLESS"):
            check(name not in c, "--%s command forwards %s from the hook environment" % (mode, name))
        eq(c.count(PASS_PROJECT), 1, "--%s forwards CLAUDE_PROJECT_DIR exactly once" % mode)
        rest = c.split("esac;", 1)[1].replace(PASS_PROJECT, "")
        check("${" not in rest and "$(" not in rest,
              "--%s command expands another hook-env value after the uid guard" % mode)
    for _, _, _, h in _gate_hooks(B.build(_fixture())):
        for name in ("CLAUDE_CODE_ENTRYPOINT", "CHANGE_IMPACT_GATE_SKIP_HEADLESS"):
            check(name not in h["command"], "candidate command forwards %s" % name)


def case_validator_rejects_forwarding_command():
    live = _fixture()
    cand = B.build(live)
    for ev, _, b, h in _gate_hooks(cand):
        if ev == "Stop":
            h["command"] = h["command"].replace(
                "LANG=en_US.UTF-8 ", 'LANG=en_US.UTF-8 CHANGE_IMPACT_GATE_SKIP_HEADLESS="${CHANGE_IMPACT_GATE_SKIP_HEADLESS:-}" ')
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "a command forwarding SKIP_HEADLESS must fail validation (%s)" % out)


def case_insert_positions():
    cand = B.build(_fixture())
    for ev, anchor in (("PreToolUse", "destructive_action_guard.py"), ("Stop", "dead_end_gate.py"),
                       ("SessionStart", "session-warm-start.sh")):
        blocks = cand["hooks"][ev]
        a = _index_of(blocks, anchor)
        g = _index_of(blocks, "change_impact_gate.py")
        check(a is not None and g == a + 1, "%s: gate block must follow %s (anchor %s, gate %s)" % (ev, anchor, a, g))


def case_anchor_missing_appends_with_note():
    live = _fixture()
    live["hooks"]["Stop"] = [b for b in live["hooks"]["Stop"]
                             if not any("dead_end_gate.py" in h["command"] for h in b["hooks"])]
    notes = []
    cand = B.build(live, notes)
    eq(_index_of(cand["hooks"]["Stop"], "change_impact_gate.py"), len(cand["hooks"]["Stop"]) - 1, "appended")
    check(any("dead_end_gate.py" in n for n in notes), "note names the missing anchor: %r" % notes)
    d = _tmpdir()
    try:
        p = _write_json(d, "live.json", live)
        r = _run_cli("--in", p, "--out", "-")
        eq(r.returncode, 0, "rc")
        check(b"anchor dead_end_gate.py not found" in r.stderr, "stderr note: %r" % r.stderr)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_env_created_when_absent():
    live = _fixture()
    del live["env"]
    cand = B.build(live)
    eq(cand["env"], {"CHANGE_IMPACT_GATE_MODE": "live"}, "env")


def case_env_existing_keys_kept_and_shadow_overwritten():
    live = _fixture()
    live["env"] = {"OTHER": "1", "CHANGE_IMPACT_GATE_MODE": "shadow"}
    cand = B.build(live)
    eq(cand["env"], {"OTHER": "1", "CHANGE_IMPACT_GATE_MODE": "live"}, "env")


def case_only_gate_changes():
    live = _fixture()
    cand = B.build(live)
    eq(B.strip(cand), live, "candidate minus the gate equals the live settings")
    eq(B.validate(live, cand), [], "validator accepts")


def case_idempotent_bytes():
    once = B.render(B.build(_fixture()))
    twice = B.render(B.build(B.load_json_text(once.decode("utf-8"))))
    eq(twice, once, "build(build(x)) bytes")


def case_idempotent_cli():
    d = _tmpdir()
    try:
        r1 = _run_cli("--in", FIXTURE, "--out", os.path.join(d, "c1.json"))
        eq(r1.returncode, 0, "first build rc (%r)" % r1.stderr)
        r2 = _run_cli("--in", os.path.join(d, "c1.json"), "--out", os.path.join(d, "srv4.json"))
        eq(r2.returncode, 0, "second build rc (%r)" % r2.stderr)
        with open(os.path.join(d, "c1.json"), "rb") as a, open(os.path.join(d, "srv4.json"), "rb") as b:
            eq(b.read(), a.read(), "CLI idempotent")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_duplicate_canonical_entries_replaced():
    """Exact canonical entries (e.g. from a previous identical install) are replaced by one each."""
    live = _fixture()
    live["hooks"]["PreToolUse"].append(B.gate_block("PreToolUse", FIXED))
    live["hooks"]["PreToolUse"].append(B.gate_block("PreToolUse", FIXED))
    live["hooks"]["Stop"][0]["hooks"].append(B.gate_block("Stop", FIXED)["hooks"][0])
    cand = B.build(live)
    eq(len(_gate_hooks(cand)), 3, "exactly three gate hooks after replacing duplicates")
    eq(B.validate(live, cand), [], "validator accepts the rebuilt candidate")
    eq(len(cand["hooks"]["Stop"][0]["hooks"]), 1, "mixed block keeps its other hook only")


FOREIGN = "/usr/bin/grep -c change_impact_gate.py /tmp/audit.log"
STALE = "/usr/bin/python3 -I " + GATE + " --pre"


def _with_hook(live, event, command):
    live["hooks"].setdefault(event, []).append({"matcher": "", "hooks": [{"type": "command", "command": command}]})
    return live


def _manual_candidate(live):
    """The three canonical blocks added without going through build() (build refuses these inputs)."""
    cand = json.loads(json.dumps(live))
    for ev in ("PreToolUse", "Stop", "SessionStart"):
        cand["hooks"].setdefault(ev, []).append(B.gate_block(ev, FIXED))
    cand.setdefault("env", {})["CHANGE_IMPACT_GATE_MODE"] = "live"
    return cand


def case_validator_fails_loudly_on_foreign_gate_mention():
    """[Gemini 4a-3] a non-generated hook mentioning the gate must fail, never be stripped silently."""
    for cmd in (FOREIGN, STALE):
        live = _with_hook(_fixture(), "PostToolUse", cmd)
        rc, out = _run_validator(live, _manual_candidate(live))
        eq(rc, 1, "foreign mention %r must fail validation (%s)" % (cmd, out))
        check("non-canonical hook mentions change_impact_gate.py" in out, out)


def case_strip_removes_only_exact_generated_commands():
    live = _with_hook(_fixture(), "PostToolUse", FOREIGN)
    live = _with_hook(live, "PreToolUse", STALE)
    stripped = B.strip(_manual_candidate(live))
    cmds = [h["command"] for v in stripped["hooks"].values() for b in v for h in b["hooks"]]
    check(FOREIGN in cmds and STALE in cmds, "strip must keep hooks that are not exact generated commands")
    check(not any(c in (B.gate_command("pre", FIXED), B.gate_command("stop", FIXED), B.gate_command("session-start", FIXED))
                  for c in cmds), "strip removes the generated commands")


def case_build_refuses_foreign_or_stale_mention():
    for cmd in (FOREIGN, STALE):
        live = _with_hook(_fixture(), "Stop", cmd)
        try:
            B.build(live)
        except B.BuildError as exc:
            check("non-canonical hook mentions change_impact_gate.py" in str(exc), str(exc))
        else:
            raise AssertionError("build() accepted a non-canonical gate mention %r" % cmd)
        d = _tmpdir()
        try:
            r = _run_cli("--in", _write_json(d, "live.json", live), "--out", "-")
            eq(r.returncode, 1, "CLI rc")
            eq(r.stdout, b"", "nothing written")
            check(b"non-canonical hook mentions change_impact_gate.py" in r.stderr, r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)


def _relang(doc, gate_too=False):
    """What a harden re-run with a new LANG does: rewrite the allowlist of the non-gate commands."""
    d = json.loads(json.dumps(doc))
    for blocks in d["hooks"].values():
        for blk in blocks:
            for h in blk["hooks"]:
                c = h.get("command", "")
                if "LANG=en_US.UTF-8" in c and (gate_too or "change_impact_gate.py" not in c):
                    h["command"] = c.replace("LANG=en_US.UTF-8", "LANG=C")
    return d


def case_revert_after_allowlist_change():
    """[Adversarial F3] the emergency uninstall works after the host allowlist changed."""
    changed = _relang(B.build(_fixture()))
    r = _run_revert(changed)
    eq(r.returncode, 0, "rc (stderr %r)" % r.stderr)
    eq(json.loads(r.stdout), _relang(_fixture()), "the three gate entries removed, nothing else")


def case_rebuild_after_allowlist_change():
    """[Adversarial F3] a re-run of the installer after a harden re-run replaces the stale gate entries."""
    changed = _relang(B.build(_fixture()))
    cand = B.build(changed)
    eq(B.validate(changed, cand), [], "validator")
    gate = [h["command"] for _, _, _, h in _gate_hooks(cand)]
    eq(len(gate), 3, "exactly three gate hooks")
    check(all("LANG=C " in c for c in gate), "rebuilt with the new allowlist")


def case_validator_rejects_stale_structural_extra():
    live = _fixture()
    cand = B.build(live)
    old = B.gate_command("pre", FIXED.replace("LANG=en_US.UTF-8", "LANG=C"))
    cand["hooks"]["PreToolUse"].append({"matcher": "", "hooks": [{"type": "command", "command": old}]})
    errs = B.validate(live, cand)
    check(any("stale gate hook" in e for e in errs), errs)


def case_structural_identity_bounds():
    canon = B.gate_command("stop", FIXED)
    eq(B._gate_mode({"command": canon}), "stop", "canonical")
    eq(B._gate_mode({"command": B.gate_command("pre", FIXED.replace("LANG=en_US.UTF-8", "LANG=C") + " EXTRA_FLAG=1")}),
       "pre", "a changed plain allowlist")
    for bad in (canon.replace("LANG=en_US.UTF-8", "LANG=$(id)"), canon.replace("LANG=en_US.UTF-8", "LANG"),
                canon + " ; true", canon.replace("--stop", "--evil"), STALE, FOREIGN,
                canon.replace(RUNNER, "/tmp/verified_run.py")):
        eq(B._gate_mode({"command": bad}), None, "not structural: %r" % bad[-80:])


def case_structural_identity_refuses_loader_words():
    """[Adversarial N4, review of 3d59a5b] a gate-shaped hook with a loader or shell-startup word,
    a malformed name, a duplicate name or a missing fixed word is NOT the gate: strip() keeps it,
    foreign_mentions() reports it and the revert filter refuses."""
    bad_words = ("PYTHONPATH=/tmp/x", "PYTHONHOME=/tmp", "PYTHONSTARTUP=/tmp/s.py", "BASH_ENV=/tmp/e",
                 "ENV=/tmp/e", "DYLD_INSERT_LIBRARIES=/tmp/l.dylib", "DYLD_LIBRARY_PATH=/tmp",
                 "LD_PRELOAD=/tmp/l.so", "SHELLOPTS=xtrace", "PS4=x", "BASH_FUNC_x%%=y", "IFS=x",
                 "NODE_OPTIONS=--require=/tmp/x", "PERL5OPT=-x", "RUBYOPT=-x", "lower=1", "1BAD=1",
                 "HOME=/tmp")
    for w in bad_words:
        for mode in ("pre", "post", "stop"):
            cmd = B.gate_command(mode, FIXED + " " + w)
            eq(B._gate_mode({"command": cmd}), None, "%s must not identify as the gate" % w)
    missing = " ".join(x for x in FIXED.split(" ") if not x.startswith("PATH="))
    eq(B._gate_mode({"command": B.gate_command("pre", missing)}), None, "missing PATH")
    eq(B._gate_mode({"command": B.gate_command("pre", FIXED.replace("HOME=" + H.HOME, "HOME=/tmp"))}),
       None, "HOME must be " + H.HOME)
    live = B.build(_fixture())
    sneaky = B.gate_command("stop", FIXED + " BASH_ENV=/tmp/e")
    live["hooks"]["Stop"].append({"hooks": [{"type": "command", "command": sneaky}]})
    kept = [h["command"] for _, _, _, h in _all_hooks(B.strip(live))]
    check(sneaky in kept, "strip() leaves the non-gate hook in place")
    check(any("BASH_ENV" in c for _, c in B.foreign_mentions(live)), "reported as a foreign mention")
    r = _run_revert(live)
    check(r.returncode != 0 and "non-canonical" in r.stderr, "revert filter refuses: %r" % r.stderr)


def _all_hooks(d):
    for ev, blocks in d.get("hooks", {}).items():
        for i, b in enumerate(blocks):
            for h in b.get("hooks", []):
                yield ev, i, b, h


def case_host_env_refuses_loader_words():
    """[Adversarial N4] the candidate is never built from a host allowlist with a loader word."""
    for w in ("PYTHONPATH=/tmp/x", "BASH_ENV=/tmp/e", "DYLD_INSERT_LIBRARIES=/x"):
        live = _fixture()
        for v in live["hooks"].values():
            for b in v:
                for h in b["hooks"]:
                    h["command"] = h["command"].replace("LANG=en_US.UTF-8", "LANG=en_US.UTF-8 " + w, 1)
        fixed, err = B.host_env(live)
        check(fixed is None and "unsupported" in (err or ""), "%s must be refused: %r" % (w, err))


def case_input_never_modified():
    d = _tmpdir()
    try:
        p = os.path.join(d, "live.json")
        shutil.copyfile(FIXTURE, p)
        os.chmod(p, 0o444)
        with open(p, "rb") as fh:
            before = fh.read()
        st = os.stat(p)
        r = _run_cli("--in", p, "--out", os.path.join(d, "out.json"))
        eq(r.returncode, 0, "rc (%r)" % r.stderr)
        with open(p, "rb") as fh:
            eq(fh.read(), before, "input bytes unchanged")
        eq(os.stat(p).st_mtime_ns, st.st_mtime_ns, "input mtime unchanged")
        eq(stat.S_IMODE(os.stat(os.path.join(d, "out.json")).st_mode), 0o644 & ~_umask(), "output mode")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _umask() -> int:
    m = os.umask(0)
    os.umask(m)
    return m


# ---------------------------------------------------------------------------
# CLI refusals
# ---------------------------------------------------------------------------


def case_cli_stdout_is_valid_json():
    r = _run_cli("--in", FIXTURE, "--out", "-")
    eq(r.returncode, 0, "rc (%r)" % r.stderr)
    cand = json.loads(r.stdout.decode("utf-8"))
    eq(len(_gate_hooks(cand)), 3, "three gate hooks on stdout")


def case_cli_usage_exit_2():
    eq(_run_cli("--in", FIXTURE).returncode, 2, "missing --out")
    eq(_run_cli().returncode, 2, "no args")


def case_cli_refuses_symlink_input():
    d = _tmpdir()
    try:
        link = os.path.join(d, "live.json")
        os.symlink(FIXTURE, link)
        r = _run_cli("--in", link, "--out", "-")
        eq(r.returncode, 1, "rc")
        eq(r.stdout, b"", "nothing written")
        check(b"REFUSED" in r.stderr, "stderr: %r" % r.stderr)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_cli_refuses_fifo_input_quickly():
    d = _tmpdir()
    try:
        fifo = os.path.join(d, "live.json")
        os.mkfifo(fifo)
        r = _run_cli("--in", fifo, "--out", "-", timeout=5)
        eq(r.returncode, 1, "rc")
        check(b"not a regular file" in r.stderr, "stderr: %r" % r.stderr)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_cli_refuses_existing_output():
    d = _tmpdir()
    try:
        out = os.path.join(d, "out.json")
        with open(out, "w") as fh:
            fh.write("keep")
        r = _run_cli("--in", FIXTURE, "--out", out)
        eq(r.returncode, 1, "rc")
        with open(out) as fh:
            eq(fh.read(), "keep", "existing output untouched")
        target = os.path.join(d, "target")
        link = os.path.join(d, "link.json")
        os.symlink(target, link)
        eq(_run_cli("--in", FIXTURE, "--out", link).returncode, 1, "symlinked output refused")
        check(not os.path.exists(target), "symlink target not created")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_cli_refuses_bad_json():
    d = _tmpdir()
    try:
        for name, body in (("dup.json", '{"hooks": {}, "hooks": {}}'), ("arr.json", "[]"),
                           ("bad.json", "{not json"), ("hooksarr.json", '{"hooks": []}'),
                           ("envarr.json", '{"hooks": {}, "env": []}')):
            p = os.path.join(d, name)
            with open(p, "w") as fh:
                fh.write(body)
            r = _run_cli("--in", p, "--out", "-")
            eq(r.returncode, 1, name + " rc")
            eq(r.stdout, b"", name + " no output")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_cli_refuses_oversize():
    d = _tmpdir()
    try:
        p = os.path.join(d, "big.json")
        with open(p, "w") as fh:
            fh.write('{"x": "' + "a" * (4 * 1024 * 1024 + 10) + '"}')
        eq(_run_cli("--in", p, "--out", "-").returncode, 1, "oversize refused")
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# VALIDATOR (shared with the installer, §19.4)
# ---------------------------------------------------------------------------


def case_validator_block_imports_json_sys_only():
    tree = ast.parse(_validator_block())
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0])
    check(mods <= {"json", "sys"}, "validator imports %s" % sorted(mods))
    check("build_settings_candidate" not in _validator_block(), "validator never imports the builder")


def case_validator_block_embeddable():
    blk = _validator_block()
    check("'" not in blk, "no single quote in the VALIDATOR block")
    check(blk.startswith("import json\n"), "block starts at column 0 with its own imports")


def case_validator_accepts_real_candidate():
    live = _fixture()
    rc, out = _run_validator(live, B.build(live))
    eq((rc, out.strip()), (0, "VALIDATOR PASS"), "accept")


def case_validator_rejects_extra_edit():
    live = _fixture()
    cand = B.build(live)
    cand["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 99
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "rc")
    check("beyond the change-impact entries" in out, out)


def case_validator_rejects_extra_top_level_key():
    live = _fixture()
    cand = B.build(live)
    cand["disableAllHooks"] = True
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "rc")
    check("beyond the change-impact entries" in out, out)


def case_validator_rejects_missing_I():
    live = _fixture()
    cand = B.build(live)
    for ev, i, b, h in _gate_hooks(cand):
        if ev == "PreToolUse":
            h["command"] = h["command"].replace(" -I ", " ")
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "rc")
    check("lacks -I" in out, out)


def case_validator_rejects_two_pre():
    live = _fixture()
    cand = B.build(live)
    cand["hooks"]["PreToolUse"].append(B.gate_block("PreToolUse", FIXED))
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "rc")
    check("exactly one --pre" in out, out)


def case_validator_rejects_missing_stop():
    live = _fixture()
    cand = B.build(live)
    cand["hooks"]["Stop"] = [b for b in cand["hooks"]["Stop"]
                             if not any("change_impact_gate.py" in h["command"] for h in b["hooks"])]
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "rc")
    check("exactly one --stop" in out, out)


def case_validator_rejects_mode_shadow():
    live = _fixture()
    cand = B.build(live)
    cand["env"]["CHANGE_IMPACT_GATE_MODE"] = "shadow"
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "rc")
    check("must be live" in out, out)


def case_validator_rejects_noncanonical_commands():
    live = _fixture()
    bad_forms = [
        # F-2 guard form, hijackable by an exported `[` function (§19.2)
        lambda c: c.replace('case "$(/usr/bin/id -u)" in %d) ;; *) exit 0 ;; esac; ' % H.UID,
                            '[ "$(/usr/bin/id -u)" = "%d" ] || exit 0; ' % H.UID),
        lambda c: c.replace("exec /usr/bin/env -i ", "exec "),            # no env -i
        lambda c: c.replace(LAUNCH + " ", ""),                            # launcher bypassed
        lambda c: c.replace(RUNNER, "/usr/local/governance-lib/verified-run.sh"),  # superseded launcher
        lambda c: c.replace(" /usr/bin/python3 " + GATE, " /usr/bin/python3 -I " + GATE),  # launcher refuses -I
        lambda c: c.replace(str(H.UID), str(H.UID + 1)),                 # wrong uid
        lambda c: c + " ; true",                                          # trailing extra
        lambda c: c.replace(GATE, "/tmp/change_impact_gate.py"),          # wrong gate path
    ]
    for i, f in enumerate(bad_forms):
        cand = B.build(live)
        for ev, _, b, h in _gate_hooks(cand):
            if ev == "Stop":
                h["command"] = f(h["command"])
        rc, out = _run_validator(live, cand)
        eq(rc, 1, "bad form %d rc (%s)" % (i, out))
        check("--stop" in out, "bad form %d names the stop entry: %s" % (i, out))


def case_validator_rejects_wrong_matcher_timeout_extra_hook():
    live = _fixture()
    for mutate in (lambda b, h: b.__setitem__("matcher", "Bash"),
                   lambda b, h: h.__setitem__("timeout", 60),
                   lambda b, h: b["hooks"].append({"type": "command", "command": "/usr/bin/true"})):
        cand = B.build(live)
        for ev, _, b, h in _gate_hooks(cand):
            if ev == "PreToolUse":
                mutate(b, h)
        rc, out = _run_validator(live, cand)
        eq(rc, 1, "rc (%s)" % out)


def case_cli_pre_gate_fails_closed():
    """The installer's own build path on a scratch target settings file: the CLI writes a
    PreToolUse gate entry carrying "onFailure": "block" (a crashed, unstartable or timed-out
    gate otherwise lets the call through), and the installer's embedded VALIDATOR (the copy
    it runs as root) accepts it and rejects the same entry without it."""
    import _root_scripts as RS
    installer_validator = RS.extract_block(RS.require(RS.INSTALLER), "VALIDATOR", "installer")
    d = _tmpdir()
    try:
        target = os.path.join(d, "managed-settings.json")
        shutil.copy(FIXTURE, target)
        out = os.path.join(d, "candidate.json")
        r = _run_cli("--in", target, "--out", out)
        eq(r.returncode, 0, "build rc (%r)" % r.stderr)
        with open(out) as fh:
            cand = json.load(fh)
        got = {ev: h.get("onFailure") for ev, _, _, h in _gate_hooks(cand)}
        eq(got, {"PreToolUse": "block", "Stop": None, "SessionStart": None}, "onFailure per event")

        def run(c):
            cp = _write_json(d, "check.json", c)
            v = subprocess.run([PY, "-I", "-c", installer_validator, target, cp], capture_output=True,
                               text=True, timeout=30, cwd="/")
            return v.returncode, v.stdout
        eq(run(cand), (0, "VALIDATOR PASS\n"), "installer VALIDATOR accepts the fail-closed entry")
        for ev, _, _, h in _gate_hooks(cand):
            if ev == "PreToolUse":
                del h["onFailure"]
        rc, msg = run(cand)
        eq(rc, 1, "installer VALIDATOR rejects a PreToolUse gate without onFailure (%s)" % msg)
        check("--pre block differs" in msg, msg)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_validator_rejects_gate_under_other_event():
    live = _fixture()
    cand = B.build(live)
    cand["hooks"]["PostToolUse"].append(B.gate_block("Stop", FIXED))
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "rc")
    check("registered under PostToolUse" in out, out)


def case_validator_rejects_duplicate_keys():
    d = _tmpdir()
    try:
        live = _write_json(d, "live.json", _fixture())
        cand_text = json.dumps(B.build(_fixture()))
        cand_text = cand_text[:-1] + ', "hooks": {}}'
        cp = os.path.join(d, "cand.json")
        with open(cp, "w") as fh:
            fh.write(cand_text)
        r = subprocess.run([PY, "-I", "-c", _validator_block(), live, cp], capture_output=True, text=True,
                           timeout=30, cwd="/")
        eq(r.returncode, 1, "rc")
        check("duplicate JSON key" in r.stdout, r.stdout)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _empty_shapes():
    """[Gemini 4a-2] live shapes whose empty containers the strip used to treat asymmetrically."""
    a = _fixture()
    a["env"] = {}
    b = _fixture()
    b["hooks"]["SessionStart"] = []
    c = _fixture()
    c["hooks"]["Stop"] = []
    c["env"] = {}
    return [("empty env", a), ("empty SessionStart list", b), ("empty Stop list + empty env", c)]


def case_no_hardened_commands_refused():
    """Revision 5.3: with no hardened governance command to copy the env -i allowlist from, the
    builder and the validator refuse (an empty or pre-V-7 document never gets gate entries)."""
    for live in ({"hooks": {}, "env": {}}, {}):
        try:
            B.build(live)
            raise AssertionError("build accepted settings without hardened commands: %r" % live)
        except B.BuildError as exc:
            check("no hardened governance command" in str(exc), str(exc))
        check(B.validate(live, live) != [], "validator refuses too")
        eq(B.strip(live), live, "strip of such settings is the identity")


def case_validator_accepts_empty_env_and_event_lists():
    for name, live in _empty_shapes():
        cand = B.build(live)
        eq(B.validate(live, cand), [], name + ": in-process validate")
        rc, out = _run_validator(live, cand)
        eq((rc, out.strip()), (0, "VALIDATOR PASS"), name + ": embedded validator")


def case_cli_builds_empty_env_and_event_lists():
    d = _tmpdir()
    try:
        for i, (name, live) in enumerate(_empty_shapes()):
            p = _write_json(d, "live%d.json" % i, live)
            r = _run_cli("--in", p, "--out", "-")
            eq(r.returncode, 0, "%s: rc (%r)" % (name, r.stderr))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_validator_empty_normalisation_does_not_hide_edits():
    """Normalising empties must not let a real edit through."""
    live = _fixture()
    live["env"] = {}
    cand = B.build(live)
    cand["env"]["OTHER"] = "1"
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "an added env key is still an extra edit (%s)" % out)
    live = _fixture()
    live["hooks"]["SessionStart"] = []
    cand = B.build(live)
    cand["hooks"]["SessionStart"].append({"matcher": "", "hooks": [{"type": "command", "command": "/usr/bin/true"}]})
    rc, out = _run_validator(live, cand)
    eq(rc, 1, "an added hook in a previously empty list is still an extra edit (%s)" % out)


def case_validator_usage():
    r = subprocess.run([PY, "-I", "-c", _validator_block(), "/nonexistent"], capture_output=True, text=True,
                       timeout=30, cwd="/")
    eq(r.returncode, 1, "one arg")
    r = subprocess.run([PY, "-I", "-c", _validator_block(), "/nonexistent/a", "/nonexistent/b"],
                       capture_output=True, text=True, timeout=30, cwd="/")
    eq(r.returncode, 1, "missing files")
    check("cannot read" in r.stdout, r.stdout)


def case_validator_strip_roundtrip_is_revert_filter():
    live = _fixture()
    eq(B.strip(B.build(live)), live, "strip(build(x)) == x")
    eq(B.strip(live), live, "strip of gate-free settings is the identity")


# ---------------------------------------------------------------------------
# The command line itself (§19.2, §19.3), run under /bin/sh with a fake launcher
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# REVERTFILTER (shared with the ctl, §19.4 row §11.3; Gemini 4a-4)
# ---------------------------------------------------------------------------


def case_revertfilter_block_shape():
    blk = _revert_block()
    check(_validator_block() in blk, "REVERTFILTER must embed the VALIDATOR block verbatim (one strip implementation)")
    check("'" not in blk, "no single quote in the REVERTFILTER block (embedded in $PY -c '...')")
    tree = ast.parse(blk)
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0])
    check(mods <= {"json", "sys"}, "REVERTFILTER imports %s" % sorted(mods))


def case_revertfilter_roundtrip():
    live = _fixture()
    r = _run_revert(B.build(live))
    eq(r.returncode, 0, "rc (stderr %r)" % r.stderr)
    eq(json.loads(r.stdout), live, "revert output deep-equals the pre-install settings")
    check("change_impact_gate" not in r.stdout, "no gate reference left")
    check("CHANGE_IMPACT_GATE_MODE" not in r.stdout, "env key removed")


def case_revertfilter_roundtrip_empty_shapes():
    for name, live in _empty_shapes():
        r = _run_revert(B.build(live))
        eq(r.returncode, 0, "%s rc (%r)" % (name, r.stderr))
        eq(B.normalise(json.loads(r.stdout)), B.normalise(live), name + ": equal up to empty containers")


def case_revertfilter_identity_without_gate():
    live = _fixture()
    r = _run_revert(live)
    eq(r.returncode, 0, "rc")
    eq(json.loads(r.stdout), live, "gate-free settings pass through unchanged")


def case_revertfilter_refuses_foreign_mention():
    live = _with_hook(_fixture(), "Stop", FOREIGN)
    r = _run_revert(_manual_candidate(live))
    eq(r.returncode, 1, "rc")
    eq(r.stdout, "", "nothing on stdout when refusing")
    check("REVERTFILTER REFUSED" in r.stderr and "non-canonical hook mentions change_impact_gate.py" in r.stderr,
          r.stderr)


def case_revertfilter_usage_and_bad_input():
    eq(_run_revert(_fixture(), extra_args=("extra",)).returncode, 1, "two args")
    for raw in ("{bad", "[]", '{"hooks": {}, "hooks": {}}'):
        r = _run_revert(raw=raw)
        eq(r.returncode, 1, "bad input %r" % raw)
        eq(r.stdout, "", "no stdout for %r" % raw)
    r = subprocess.run([PY, "-I", "-c", _revert_block(), "/nonexistent/settings.json"], capture_output=True,
                       text=True, timeout=30, cwd="/")
    eq(r.returncode, 1, "missing file")


def case_validator_block_ignores_revert_role():
    """The extracted VALIDATOR still validates; only the REVERTFILTER wrapper switches role."""
    live = _fixture()
    rc, out = _run_validator(live, B.build(live))
    eq((rc, out.strip()), (0, "VALIDATOR PASS"), "validator role")


def _shell_env(tmp: str) -> dict:
    canary = os.path.join(tmp, "bash_env_ran")
    benv = os.path.join(tmp, "benv.sh")
    with open(benv, "w") as fh:
        fh.write("echo x > %s\nexit 0\n" % canary)
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp/evil-home",
        "BASH_ENV": benv,
        "ENV": benv,
        "BASH_FUNC_[%%": "() { return 1; }",
        "BASH_FUNC_exec%%": "() { exit 0; }",
        "BASH_FUNC_exit%%": "() { :; }",
        "PYTHONPATH": "/tmp/evil",
        "CLAUDE_CODE_ENTRYPOINT": "sdk-cli",
        "CHANGE_IMPACT_GATE_SKIP_HEADLESS": "1",
    }
    return env


def _fake_runner(tmp: str) -> str:
    p = os.path.join(tmp, "fake-runner.sh")
    log = os.path.join(tmp, "runner.log")
    with open(p, "w") as fh:
        fh.write("#!/bin/bash\n"
                 "{ printf 'ARG:%%s\\n' \"$@\"; /usr/bin/env | /usr/bin/sed 's/^/ENV:/'; "
                 "printf 'STDIN:'; /bin/cat; printf '\\n'; } > %s\n"
                 "exit 7\n" % log)
    os.chmod(p, 0o755)
    return p


def _as_uid(cmd: str, uid: int) -> str:
    """The generated command with its guard uid replaced, so the test runs identically on any account.

    The guard text is pinned literally by pre_command_literal; only the number is swapped here.
    """
    guard = 'case "$(/usr/bin/id -u)" in %d) ;;' % H.UID
    check(cmd.count(guard) == 1, "guard text not found exactly once")
    return cmd.replace(guard, 'case "$(/usr/bin/id -u)" in %d) ;;' % uid)


def case_command_runs_under_sh_with_clean_env():
    tmp = _tmpdir()
    try:
        runner = _fake_runner(tmp)
        cmd = _as_uid(B.gate_command("pre", FIXED).replace(LAUNCH, runner), os.getuid())
        env = _shell_env(tmp)
        env["CLAUDE_PROJECT_DIR"] = "/tmp/ci-project"
        r = subprocess.run(["/bin/sh", "-c", cmd], input=b'{"tool_name":"Bash"}', capture_output=True,
                           env=env, timeout=20, cwd="/")
        log = os.path.join(tmp, "runner.log")
        eq(r.returncode, 7, "exit status of the launcher propagates (stderr %r)" % r.stderr)
        with open(log) as fh:
            lines = fh.read().splitlines()
        args = [x[4:] for x in lines if x.startswith("ARG:")]
        eq(args, ["/usr/bin/python3", GATE, "--pre"], "launcher argv (verified_run.py <interp> <script> <args>)")
        envs = dict(x[4:].split("=", 1) for x in lines if x.startswith("ENV:") and "=" in x)
        for bad in ("BASH_ENV", "ENV", "PYTHONPATH", "BASH_FUNC_[%%", "BASH_FUNC_exec%%"):
            check(bad not in envs, "%s reached the launcher" % bad)
        eq(envs.get("HOME"), H.HOME, "HOME")
        eq(envs.get("PATH"), PATH_GOV, "PATH")
        eq(envs.get("CLAUDE_PROJECT_DIR"), "/tmp/ci-project", "CLAUDE_PROJECT_DIR is the one passthrough")
        for name in ("CLAUDE_CODE_ENTRYPOINT", "CHANGE_IMPACT_GATE_SKIP_HEADLESS"):
            check(name not in envs, "%s reached the launcher (4a-1: never forwarded)" % name)
        want = sorted(["HOME", "USER", "LOGNAME", "SHELL", "LANG", "TMPDIR", "PATH", "CLAUDE_PROJECT_DIR"] + list(BAKED))
        eq(sorted(k for k in envs if k not in ("PWD", "SHLVL", "_", "OLDPWD")), want,
           "launcher env is exactly the hook_env_wrap allowlist")
        check('STDIN:{"tool_name":"Bash"}' in lines, "hook payload reaches the launcher on stdin: %r" % lines)
        check(not os.path.exists(os.path.join(tmp, "bash_env_ran")), "BASH_ENV was sourced")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_command_other_uid_exits_before_launcher():
    """The case guard exits 0 for any other account, before the launcher starts, even under hijack attempts."""
    tmp = _tmpdir()
    try:
        runner = _fake_runner(tmp)
        cmd = _as_uid(B.gate_command("pre", FIXED).replace(LAUNCH, runner), os.getuid() + 1)
        r = subprocess.run(["/bin/sh", "-c", cmd], input=b"", capture_output=True, env=_shell_env(tmp),
                           timeout=20, cwd="/")
        eq(r.returncode, 0, "other uid exits 0")
        check(not os.path.exists(os.path.join(tmp, "runner.log")), "launcher started for another uid")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def case_control_old_guard_is_hijackable():
    """Negative control for §19.2: the F-2 `[ … ]` guard is skipped by an exported `[` function."""
    tmp = _tmpdir()
    try:
        runner = _fake_runner(tmp)
        old = '[ "$(/usr/bin/id -u)" = "%d" ] || exit 0; ' % os.getuid() + runner + " /usr/bin/python3 " + GATE
        clean = subprocess.run(["/bin/sh", "-c", old], input=b"", capture_output=True,
                               env={"PATH": "/usr/bin:/bin"}, timeout=20, cwd="/")
        check(os.path.exists(os.path.join(tmp, "runner.log")) and clean.returncode == 7,
              "control precondition: without the hijack the old guard does start the launcher")
        os.unlink(os.path.join(tmp, "runner.log"))
        r = subprocess.run(["/bin/sh", "-c", old], input=b"", capture_output=True, env=_shell_env(tmp),
                           timeout=20, cwd="/")
        eq(r.returncode, 0, "old guard exits 0")
        check(not os.path.exists(os.path.join(tmp, "runner.log")),
              "control: expected the hijacked old guard to skip the launcher")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# A temp copy of the real managed settings (read-only use of the live file)
# ---------------------------------------------------------------------------


def case_live_managed_copy_builds_and_validates():
    H.require_configured_account("live_managed_copy_builds_and_validates")
    if not os.path.isfile(LIVE_MANAGED):
        raise SkipCase("no live managed settings at %s (counted as a failure on uid 501)" % LIVE_MANAGED)
    tmp = _tmpdir()
    try:
        src = os.path.join(tmp, "live.json")
        shutil.copyfile(LIVE_MANAGED, src)
        out = os.path.join(tmp, "cand.json")
        r = _run_cli("--in", src, "--out", out)
        eq(r.returncode, 0, "build rc (%r)" % r.stderr)
        r2 = subprocess.run([PY, "-I", "-c", _validator_block(), src, out], capture_output=True, text=True,
                            timeout=30, cwd="/")
        eq((r2.returncode, r2.stdout.strip()), (0, "VALIDATOR PASS"), "validator on the live copy")
        with open(src, "rb") as a, open(LIVE_MANAGED, "rb") as b:
            eq(a.read(), b.read(), "copy unchanged by the build")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


WS2_FIXTURE = H.fixture(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures",
                                      "managed-settings.workstation-2.sample.json"))
WS2_TMPDIR = "/var/folders/yy/exampletmpdirws2x00000000000gn/T/"


def _ws2():
    with open(WS2_FIXTURE, "rb") as fh:
        return B.load_json_text(fh.read().decode("utf-8"))


def case_second_workstation_env_copied_from_host():
    """Revision 5.3: on the second-workstation copy the gate gets the second-workstation allowlist (its TMPDIR, no baked
    first-workstation settings env), equal to hook_env_wrap.wrap() with the second-workstation profile, and
    validate_transform accepts it. (Red on the baked-env builder: it emitted the first workstation's TMPDIR.)"""
    W, _ = _hook_env_wrap()
    live = _ws2()
    fixed, err = B.host_env(live)
    eq(err, None, "host_env")
    check("TMPDIR=" + WS2_TMPDIR in fixed and "/var/folders/sb/" not in fixed, fixed)
    for k in BAKED:
        check(k not in fixed, "first-workstation settings env %s must not reach the second workstation" % k)
    prof = W.Profile(H.UID, H.HOME, H.USER, WS2_TMPDIR, {})
    old, new = {"hooks": {}}, {"hooks": {}}
    for ev, (mode, _m, _t) in B.VAL_SPEC.items():
        plain = W.OLD_GUARD % H.UID + "/usr/bin/python3 " + GATE + " --" + mode
        eq(W.wrap(plain, prof), B.gate_command(mode, fixed), "second workstation --%s equals hook_env_wrap.wrap()" % mode)
        old["hooks"][ev] = [{"matcher": "", "hooks": [{"type": "command", "command": plain}]}]
        new["hooks"][ev] = [{"matcher": "", "hooks": [{"type": "command", "command": B.gate_command(mode, fixed)}]}]
    new["env"] = dict(W.ENV_PINS)
    check(W.validate_transform(old, new, prof) is True, "validate_transform (second-workstation profile)")
    cand = B.build(live)
    eq(B.validate(live, cand), [], "validator on the second-workstation candidate")
    rc, out = _run_validator(live, cand)
    eq((rc, out.strip()), (0, "VALIDATOR PASS"), "embedded validator on the second-workstation candidate")
    eq(B.strip(cand), live, "revert of the second-workstation candidate deep-equals the second-workstation settings")


def case_host_env_refusals():
    live = _fixture()
    cmds = [h for v in live["hooks"].values() for b in v for h in b["hooks"]
            if "verified_run.py /usr/bin/python3 " + H.GOV + "/" in h["command"]]
    check(len(cmds) >= 2, "fixture has several launcher commands")
    cmds[0]["command"] = cmds[0]["command"].replace("LANG=en_US.UTF-8", "LANG=C", 1)
    fixed, err = B.host_env(live)
    check(fixed is None and "disagree" in err, "two allowlist variants must be refused: %r" % err)
    live = _fixture()
    for v in live["hooks"].values():
        for b in v:
            for h in b["hooks"]:
                h["command"] = h["command"].replace("LANG=en_US.UTF-8", "LANG=\"$X\"", 1)
    fixed, err = B.host_env(live)
    check(fixed is None and "unsupported" in err, "a quoted or expanding word must be refused: %r" % err)


CASES = [
    ("revertfilter_block_shape", case_revertfilter_block_shape),
    ("revert_after_allowlist_change", case_revert_after_allowlist_change),
    ("rebuild_after_allowlist_change", case_rebuild_after_allowlist_change),
    ("validator_rejects_stale_structural_extra", case_validator_rejects_stale_structural_extra),
    ("structural_identity_bounds", case_structural_identity_bounds),
    ("structural_identity_refuses_loader_words", case_structural_identity_refuses_loader_words),
    ("host_env_refuses_loader_words", case_host_env_refuses_loader_words),
    ("revertfilter_roundtrip", case_revertfilter_roundtrip),
    ("revertfilter_roundtrip_empty_shapes", case_revertfilter_roundtrip_empty_shapes),
    ("revertfilter_identity_without_gate", case_revertfilter_identity_without_gate),
    ("revertfilter_refuses_foreign_mention", case_revertfilter_refuses_foreign_mention),
    ("revertfilter_usage_and_bad_input", case_revertfilter_usage_and_bad_input),
    ("validator_block_ignores_revert_role", case_validator_block_ignores_revert_role),
    ("three_entries_exact", case_three_entries_exact),
    ("pre_command_literal", case_pre_command_literal),
    ("no_hardened_commands_refused", case_no_hardened_commands_refused),
    ("second_workstation_env_copied_from_host", case_second_workstation_env_copied_from_host),
    ("host_env_refusals", case_host_env_refusals),
    ("commands_equal_hook_env_wrap_form", case_commands_equal_hook_env_wrap_form),
    ("commands_match_live_profile", case_commands_match_live_profile),
    ("command_parts", case_command_parts),
    ("commands_forward_no_hook_env", case_commands_forward_no_hook_env),
    ("validator_rejects_forwarding_command", case_validator_rejects_forwarding_command),
    ("insert_positions", case_insert_positions),
    ("anchor_missing_appends_with_note", case_anchor_missing_appends_with_note),
    ("env_created_when_absent", case_env_created_when_absent),
    ("env_existing_keys_kept_and_shadow_overwritten", case_env_existing_keys_kept_and_shadow_overwritten),
    ("only_gate_changes", case_only_gate_changes),
    ("idempotent_bytes", case_idempotent_bytes),
    ("idempotent_cli", case_idempotent_cli),
    ("duplicate_canonical_entries_replaced", case_duplicate_canonical_entries_replaced),
    ("validator_fails_loudly_on_foreign_gate_mention", case_validator_fails_loudly_on_foreign_gate_mention),
    ("strip_removes_only_exact_generated_commands", case_strip_removes_only_exact_generated_commands),
    ("build_refuses_foreign_or_stale_mention", case_build_refuses_foreign_or_stale_mention),
    ("input_never_modified", case_input_never_modified),
    ("cli_stdout_is_valid_json", case_cli_stdout_is_valid_json),
    ("cli_usage_exit_2", case_cli_usage_exit_2),
    ("cli_refuses_symlink_input", case_cli_refuses_symlink_input),
    ("cli_refuses_fifo_input_quickly", case_cli_refuses_fifo_input_quickly),
    ("cli_refuses_existing_output", case_cli_refuses_existing_output),
    ("cli_refuses_bad_json", case_cli_refuses_bad_json),
    ("cli_refuses_oversize", case_cli_refuses_oversize),
    ("validator_block_imports_json_sys_only", case_validator_block_imports_json_sys_only),
    ("validator_block_embeddable", case_validator_block_embeddable),
    ("validator_accepts_real_candidate", case_validator_accepts_real_candidate),
    ("validator_rejects_extra_edit", case_validator_rejects_extra_edit),
    ("validator_rejects_extra_top_level_key", case_validator_rejects_extra_top_level_key),
    ("validator_rejects_missing_I", case_validator_rejects_missing_I),
    ("validator_rejects_two_pre", case_validator_rejects_two_pre),
    ("validator_rejects_missing_stop", case_validator_rejects_missing_stop),
    ("validator_rejects_mode_shadow", case_validator_rejects_mode_shadow),
    ("validator_rejects_noncanonical_commands", case_validator_rejects_noncanonical_commands),
    ("validator_rejects_wrong_matcher_timeout_extra_hook", case_validator_rejects_wrong_matcher_timeout_extra_hook),
    ("validator_rejects_gate_under_other_event", case_validator_rejects_gate_under_other_event),
    ("cli_pre_gate_fails_closed", case_cli_pre_gate_fails_closed),
    ("validator_rejects_duplicate_keys", case_validator_rejects_duplicate_keys),
    ("validator_accepts_empty_env_and_event_lists", case_validator_accepts_empty_env_and_event_lists),
    ("cli_builds_empty_env_and_event_lists", case_cli_builds_empty_env_and_event_lists),
    ("validator_empty_normalisation_does_not_hide_edits", case_validator_empty_normalisation_does_not_hide_edits),
    ("validator_usage", case_validator_usage),
    ("validator_strip_roundtrip_is_revert_filter", case_validator_strip_roundtrip_is_revert_filter),
    ("command_runs_under_sh_with_clean_env", case_command_runs_under_sh_with_clean_env),
    ("command_other_uid_exits_before_launcher", case_command_other_uid_exits_before_launcher),
    ("control_old_guard_is_hijackable", case_control_old_guard_is_hijackable),
    ("live_managed_copy_builds_and_validates", case_live_managed_copy_builds_and_validates),
]

if __name__ == "__main__":
    main("test_build_settings_candidate", CASES)
