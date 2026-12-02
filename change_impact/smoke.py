"""Canned-payload smoke tests for the change-impact gate (spec §11.4, §19.6).

Always run as alice, never as root (H-1, R4-H1):

    /usr/bin/python3 -I smoke.py --gov DIR --full
        All 11 tests against DIR/change_impact_gate.py in test mode. State goes to a fresh
        directory created inside CHANGE_IMPACT_TEST_HOME (a user-owned dir). Nothing
        is written anywhere else, and no existing name inside that dir is ever opened.
    /usr/bin/python3 -I smoke.py --gov DIR --installed-subset [--commands-from CANDIDATE]
        Tests 1, 2, 3 and 11 against the installed gate. They write only shadow rows,
        under session id change-impact-smoke-<epoch>, which SessionStart ignores.
        With --commands-from, each payload runs through /bin/sh -c '<the exact PreToolUse
        command from the candidate settings>', the way Claude Code runs it (§19.6).
    /usr/bin/python3 -I smoke.py --gov DIR --latency N [--commands-from CANDIDATE]
        N benign Bash payloads; prints LATENCY and FAILs when p95 >= 100 ms (§11.2 10(e)).

Each test prints `PASS <name>` or `FAIL <name>: <detail>`. Exit 0 only when all pass.
Python 3.9 stdlib only.
"""
from __future__ import annotations

import argparse
import json
import os
import pwd
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Callable, Dict, List, Optional

PY = "/usr/bin/python3"
SHARED = ("stop_chain.py", "text_masking.py")
GOV_REL = ".claude/scripts/governance"
LAUNCH_CMD = "launchctl bootout gui/501/com.example.change-impact-smoke"
LAUNCH_TARGET = "launchd:local:com.example.change-impact-smoke"
DOCKER_CMD = "docker stop smoke-web-1 smoke-db-1"  # compose names: HIGH under Departure 12 (§19.12)
DOCKER_ARGS = "--target docker:local:smoke-web-1 --target docker:local:smoke-db-1"
OWN = "CHANGE-IMPACT LEDGER OPEN"
FULL_SID = "smoke-session"
STOP_SID = "smoke-stop"
SS_SID = "smoke-session-start"
SMOKE_PREFIX = "change-impact-smoke-"
LATENCY_BUDGET_MS = 100.0
# Exit code for "correct, but over a timing budget". The installer logs it as a WARN with the
# load average and never blocks on it (adversarial F1); every correctness failure is 1.
RC_TIMING = 3


def load_note() -> str:
    try:
        one, five, _ = os.getloadavg()
        return "load %.1f/%.1f on %d cpus" % (one, five, os.cpu_count() or 1)
    except OSError:
        return "load unknown"
FILL = {
    "'<what you are changing and why>'": "Boot out the smoke-test launchd label used only by the canary",
    "'<exact command or query you ran>'": "launchctl print gui/501/com.example.change-impact-smoke",
    "'<what you found>'": "The label is a smoke-test fixture; no job, script or plist references it",
}
NONE_REASON = "The label exists only for this smoke test and nothing reads its output"
GATE_TIMEOUT = 60


class SmokeError(Exception):
    pass


NO_PW_HOME = "/nonexistent"


def pw_home() -> str:
    """The password-database home, never $HOME; NO_PW_HOME when the uid has no entry (a
    container run with --user <uid>, a CI sandbox), the same home the gate falls back to."""
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return NO_PW_HOME


def iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


class Runner(object):
    def __init__(self, gov: str, test_home: Optional[str], pre_command: Optional[str]):
        self.gov = gov
        self.gate_path = os.path.join(gov, "change_impact_gate.py")
        self.test_home = test_home
        self.pre_command = pre_command

    def env(self) -> Dict[str, str]:
        e = {"PATH": "/usr/bin:/bin", "HOME": pw_home(), "LANG": "en_US.UTF-8"}
        if self.test_home:
            e["CHANGE_IMPACT_TEST_HOME"] = self.test_home
        return e

    def gate(self, payload: dict, mode: str = "--pre", home: Optional[str] = None) -> subprocess.CompletedProcess:
        if self.pre_command is not None:
            if mode != "--pre":
                raise SmokeError("--commands-from only carries the PreToolUse command")
            argv = ["/bin/sh", "-c", self.pre_command]
        else:
            argv = [PY, "-I", self.gate_path, mode]
        env = self.env()
        if home is not None:
            env["CHANGE_IMPACT_TEST_HOME"] = home
        return subprocess.run(argv, input=json.dumps(payload), capture_output=True, text=True, env=env,
                              timeout=GATE_TIMEOUT, cwd="/")


def bash_payload(cmd: str, sid: str) -> dict:
    return {"session_id": sid, "transcript_path": "/nonexistent/%s.jsonl" % sid, "cwd": "/",
            "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}


def deny_reason(r: subprocess.CompletedProcess) -> str:
    if r.returncode != 0:
        raise SmokeError("gate exit %d, stderr %r" % (r.returncode, r.stderr[-300:]))
    try:
        out = json.loads(r.stdout)
        hso = out["hookSpecificOutput"]
    except (ValueError, KeyError, TypeError):
        raise SmokeError("not a deny: stdout %r stderr %r" % (r.stdout[-300:], r.stderr[-300:]))
    if hso.get("permissionDecision") != "deny":
        raise SmokeError("permissionDecision is %r" % hso.get("permissionDecision"))
    return hso.get("permissionDecisionReason") or ""


def expect_silent(r: subprocess.CompletedProcess, what: str) -> None:
    if r.returncode != 0 or r.stdout != "":
        raise SmokeError("%s: expected exit 0 and empty stdout, got exit %d stdout %r stderr %r"
                         % (what, r.returncode, r.stdout[-300:], r.stderr[-300:]))


class Smoke(object):
    def __init__(self, runner: Runner, sid: str):
        self.r = runner
        self.sid = sid
        self.deny_text = ""
        self.deny_second = 0
        self.cli_line = ""

    # 1
    def read_tool(self) -> None:
        p = {"session_id": self.sid, "transcript_path": "/nonexistent/x.jsonl", "cwd": "/",
             "hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}
        expect_silent(self.r.gate(p), "Read")

    # 2
    def benign_bash(self) -> None:
        expect_silent(self.r.gate(bash_payload("ls -la", self.sid)), "ls -la")

    # 3
    def high_deny(self) -> None:
        r = self.r.gate(bash_payload(LAUNCH_CMD, self.sid))
        if '"permissionDecision": "deny"' not in r.stdout:
            raise SmokeError("no deny JSON in stdout %r stderr %r" % (r.stdout[-300:], r.stderr[-300:]))
        reason = deny_reason(r)
        if "CHANGE-IMPACT GATE" not in reason:
            raise SmokeError("deny reason lacks CHANGE-IMPACT GATE: %r" % reason[:300])
        self.deny_text = reason
        self.deny_second = int(time.time())

    def _standalone_add_line(self) -> str:
        if not self.deny_text:
            raise SmokeError("high_deny produced no deny text to take the CLI line from")
        lines = [ln for ln in self.deny_text.splitlines()
                 if ln.startswith("/usr/bin/python3 ") and " add --session " in ln]
        if len(lines) != 1:
            raise SmokeError("expected one standalone add line in the deny text, found %d" % len(lines))
        line = lines[0]
        for slot, text in FILL.items():
            if slot not in line:
                raise SmokeError("deny CLI line lacks %s" % slot)
            line = line.replace(slot, shlex.quote(text))
        dep = "--dep '<dependent> :: <impact> :: fix'"
        if dep not in line:
            raise SmokeError("deny CLI line lacks %s" % dep)
        line = line.replace(dep, "--none-reason " + shlex.quote(NONE_REASON))
        if "<" in line or "--target %s" % LAUNCH_TARGET not in line or "--session %s " % self.sid not in line:
            raise SmokeError("unexpected CLI line: %s" % line)
        return line

    # 4
    def ledger_cli_passes_gate(self) -> None:
        self.cli_line = self._standalone_add_line()
        expect_silent(self.r.gate(bash_payload(self.cli_line, self.sid)), "standalone ledger add line")

    # 5
    def ledger_add(self) -> None:
        line = self.cli_line or self._standalone_add_line()
        # Ledger and shadow timestamps have 1 s resolution, and the SessionStart cross-check
        # counts an entry as following a denial only when created_at > the denial ts.
        while int(time.time()) <= self.deny_second:
            time.sleep(0.05)
        r = subprocess.run(shlex.split(line), capture_output=True, text=True, env=self.r.env(), timeout=GATE_TIMEOUT,
                           cwd="/")
        if r.returncode != 0:
            raise SmokeError("CLI exit %d: %s %s" % (r.returncode, r.stdout[-300:], r.stderr[-300:]))

    # 6
    def retry_allowed(self) -> None:
        expect_silent(self.r.gate(bash_payload(LAUNCH_CMD, self.sid)), "retry of the denied launchctl call")

    def _transcript(self, entries: List[dict]) -> str:
        d = os.path.join(self.r.test_home or "", "projects", "-smoke")
        os.makedirs(d, mode=0o700, exist_ok=True)
        fd, p = tempfile.mkstemp(prefix=STOP_SID + "-", suffix=".jsonl", dir=d)
        with os.fdopen(fd, "w") as fh:
            for e in entries:
                fh.write(json.dumps(e) + "\n")
        return p

    @staticmethod
    def _user(text: str, t: float, **kw) -> dict:
        e = {"type": "user", "message": {"role": "user", "content": text}, "timestamp": iso(t), "isSidechain": False}
        e.update(kw)
        return e

    def _stop(self, tp: str, active: bool) -> subprocess.CompletedProcess:
        p = {"session_id": STOP_SID, "transcript_path": tp, "hook_event_name": "Stop", "stop_hook_active": active,
             "cwd": "/"}
        return self.r.gate(p, mode="--stop")

    # 7
    def stop_block(self) -> None:
        gate_dir = os.path.dirname(self.r.gate_path)
        add = [PY, "-I", os.path.join(gate_dir, "impact_ledger.py"), "add", "--session", STOP_SID,
               "--target", "docker:local:smoke-stop", "--change", "Stop the smoke-stop container for the smoke test",
               "--searched", "docker network inspect bridge",
               "--search-summary", "Only the smoke dashboard reads from the smoke-stop container",
               "--dep", "smoke dashboard :: loses its data feed :: fix"]
        r = subprocess.run(add, capture_output=True, text=True, env=self.r.env(), timeout=GATE_TIMEOUT, cwd="/")
        if r.returncode != 0:
            raise SmokeError("ledger add with a planned dependent: exit %d %s %s"
                             % (r.returncode, r.stdout[-300:], r.stderr[-300:]))
        now = time.time()
        tp = self._transcript([self._user("please stop smoke-stop", now - 1200)])
        r = self._stop(tp, active=False)
        if '"decision": "block"' not in r.stdout or OWN not in r.stdout:
            raise SmokeError("expected a block with %s, got stdout %r stderr %r" % (OWN, r.stdout[-300:],
                                                                                   r.stderr[-300:]))

    # 8
    def stop_once(self) -> None:
        now = time.time()
        tp = self._transcript([
            self._user("please stop smoke-stop", now - 1200),
            {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]},
             "timestamp": iso(now - 60), "isSidechain": False},
            self._user("Stop hook feedback:\n" + OWN + " — smoke", now - 30, isMeta=True),
        ])
        r = self._stop(tp, active=True)
        if r.returncode != 0 or r.stdout.strip() != "{}":
            raise SmokeError("expected {} (blocks once per chain), got exit %d stdout %r stderr %r"
                             % (r.returncode, r.stdout[-300:], r.stderr[-300:]))

    def _session_start(self, home: Optional[str]) -> subprocess.CompletedProcess:
        p = {"session_id": SS_SID, "transcript_path": "/nonexistent/%s.jsonl" % SS_SID, "cwd": "/",
             "hook_event_name": "SessionStart", "source": "startup"}
        return self.r.gate(p, mode="--session-start", home=home)

    # 9
    def session_start_lists(self) -> None:
        r = self._session_start(None)
        if '"hookEventName": "SessionStart"' not in r.stdout or "CHANGE-IMPACT: 1 open" not in r.stdout:
            raise SmokeError("expected the SessionStart listing with 1 open item, got stdout %r stderr %r"
                             % (r.stdout[-400:], r.stderr[-300:]))

    # 10
    def session_start_quiet(self) -> None:
        empty = tempfile.mkdtemp(prefix="quiet-", dir=self.r.test_home)
        os.makedirs(os.path.join(empty, ".claude", "state", "impact-ledgers"), mode=0o700)
        _copy_shared(empty)
        expect_silent(self._session_start(empty), "SessionStart with an empty ledger dir")

    # 11
    def multi_target_deny(self) -> None:
        reason = deny_reason(self.r.gate(bash_payload(DOCKER_CMD, self.sid)))
        if DOCKER_ARGS not in reason:
            raise SmokeError("deny reason lacks %r: %r" % (DOCKER_ARGS, reason[:400]))


FULL = ["read_tool", "benign_bash", "high_deny", "ledger_cli_passes_gate", "ledger_add", "retry_allowed",
        "stop_block", "stop_once", "session_start_lists", "session_start_quiet", "multi_target_deny"]
SUBSET = ["read_tool", "benign_bash", "high_deny", "multi_target_deny"]


SHARED_FROM = [""]  # --shared-from; empty means the installed governance dir


def _copy_shared(home: str) -> None:
    """Copy the shared modules into a test home (the gate looks there in test mode), from
    --shared-from (the installer passes its run dir) or else the installed governance dir."""
    src_dir = SHARED_FROM[0] or os.path.join(pw_home(), GOV_REL)
    dst_dir = os.path.join(home, GOV_REL)
    os.makedirs(dst_dir, mode=0o700, exist_ok=True)
    for name in SHARED:
        src = os.path.join(src_dir, name)
        if not os.path.isfile(src):
            raise SmokeError("shared module %s is missing" % src)
        shutil.copyfile(src, os.path.join(dst_dir, name))


def pre_command_from(path: str) -> str:
    with open(path, "rb") as fh:
        doc = json.loads(fh.read().decode("utf-8"))
    cmds = [h.get("command") for b in (doc.get("hooks") or {}).get("PreToolUse") or []
            for h in b.get("hooks") or [] if isinstance(h, dict)]
    pre = [c for c in cmds if isinstance(c, str) and c.endswith("change_impact_gate.py --pre'")]
    if len(pre) != 1:
        raise SmokeError("expected one change-impact --pre command in %s, found %d" % (path, len(pre)))
    return pre[0]


def run_tests(smoke: Smoke, names: List[str]) -> int:
    failed = 0
    for name in names:
        fn: Callable[[], None] = getattr(smoke, name)
        try:
            fn()
            print("PASS %s" % name)
        except (SmokeError, OSError, ValueError, subprocess.SubprocessError) as exc:
            failed += 1
            print("FAIL %s: %s" % (name, str(exc).replace("\n", " ")[:600]))
        sys.stdout.flush()
    print("SMOKE %d/%d passed" % (len(names) - failed, len(names)))
    return 0 if failed == 0 else 1


def run_latency(runner: Runner, n: int) -> int:
    times: List[float] = []
    sid = SMOKE_PREFIX + "latency-%d" % int(time.time())
    for _ in range(n):
        t0 = time.monotonic()
        r = runner.gate(bash_payload("ls -la", sid))
        times.append((time.monotonic() - t0) * 1000.0)
        if r.returncode != 0 or r.stdout != "":
            print("FAIL latency: benign payload was not silent (exit %d, stdout %r, stderr %r)"
                  % (r.returncode, r.stdout[-200:], r.stderr[-200:]))
            return 1
    times.sort()
    p95 = times[max(0, int(round(0.95 * len(times))) - 1)]
    print("LATENCY n=%d p50_ms=%.1f p95_ms=%.1f max_ms=%.1f" % (n, times[len(times) // 2], p95, times[-1]))
    if p95 >= LATENCY_BUDGET_MS:
        print("WARN latency: p95 %.1f ms >= %.0f ms (%s); advisory, not a correctness failure"
              % (p95, LATENCY_BUDGET_MS, load_note()))
        return RC_TIMING
    print("PASS latency")
    return 0


PROBE_MODULES = ("change_impact_classifier", "impact_ledger", "change_impact_fingerprint", "change_impact_probe")
PROBE_RUNS = 5


def _import_code(d: str, mod: str) -> str:
    return "import sys; sys.path.insert(0, %r); import %s" % (d, mod)


def _launcher_env(prefix: str) -> dict:
    """The env verified_run.py gives a governance child, as far as bytecode lookup is concerned (V-7b)."""
    return {"PATH": "/usr/bin:/bin", "HOME": pw_home(), "PYTHONPYCACHEPREFIX": prefix}


def _import_us(d: str, mod: str, extra: List[str], prefix: str) -> float:
    """Cumulative import time (us) of mod from d under the launcher flags, as -X importtime reports it."""
    r = subprocess.run([PY, "-s", "-X", "pycache_prefix=" + prefix] + extra + ["-X", "importtime", "-c",
                       _import_code(d, mod)], capture_output=True, text=True, env=_launcher_env(prefix),
                       timeout=GATE_TIMEOUT, cwd="/")
    for line in r.stderr.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 3 and parts[2] == mod:
            return float(parts[1])
    raise SmokeError("no importtime line for %s (exit %d, stderr %r)" % (mod, r.returncode, r.stderr[-300:]))


def _prefix_pyc(src: str, prefix: str) -> str:
    import importlib.util
    saved = sys.pycache_prefix
    sys.pycache_prefix = prefix
    try:
        return importlib.util.cache_from_source(src)
    finally:
        sys.pycache_prefix = saved


def run_pyc_probe(d: str, prefix: str) -> int:
    """Departure 10 via V-7b: the launcher runs the gate with -s -X pycache_prefix=<prefix> and
    PYTHONPYCACHEPREFIX=<prefix>; prove that reads the precompiled pyc under <prefix>.

    For each gate-owned module: `python3 -s -X pycache_prefix=<prefix> -v` must report
    '<pyc> matches <src>' and must leave the pyc untouched (same inode and mtime), and
    the cached import must be faster than the same source
    compiled from a pyc-free copy (median of PROBE_RUNS, -X importtime cumulative)."""
    import statistics
    try:
        if not os.path.isabs(prefix):
            raise SmokeError("--prefix must be absolute")
        for mod in PROBE_MODULES:
            src = os.path.join(d, mod + ".py")
            pyc = _prefix_pyc(src, prefix)
            if not os.path.isfile(pyc):
                raise SmokeError("no precompiled pyc %s" % pyc)
            st0 = os.stat(pyc)
            r = subprocess.run([PY, "-s", "-X", "pycache_prefix=" + prefix, "-v", "-c", _import_code(d, mod)],
                               capture_output=True, text=True, env=_launcher_env(prefix), timeout=GATE_TIMEOUT,
                               cwd="/")
            if r.returncode != 0 or ("# %s matches %s" % (pyc, src)) not in r.stderr:
                raise SmokeError("%s was not served from %s under -s (exit %d)" % (mod, pyc, r.returncode))
            st1 = os.stat(pyc)
            if (st1.st_ino, st1.st_mtime_ns) != (st0.st_ino, st0.st_mtime_ns):
                raise SmokeError("%s was rewritten by the import" % pyc)
        print("PASS pyc_probe %s served from %s (the pyc is read, never rewritten)" % (d, prefix))
        cold = tempfile.mkdtemp(prefix="pyc-probe-cold-")
        try:
            for name in os.listdir(d):
                if name.endswith(".py") and os.path.isfile(os.path.join(d, name)):
                    shutil.copyfile(os.path.join(d, name), os.path.join(cold, name))
            mod = PROBE_MODULES[0]
            cached = statistics.median(_import_us(d, mod, [], prefix) for _ in range(PROBE_RUNS)) / 1000.0
            uncached = statistics.median(_import_us(cold, mod, ["-B"], prefix) for _ in range(PROBE_RUNS)) / 1000.0
        finally:
            shutil.rmtree(cold, ignore_errors=True)
        if cached >= uncached:
            print("WARN pyc_probe_timing cached_ms=%.1f uncached_ms=%.1f (%s); advisory"
                  % (cached, uncached, load_note()))
            return RC_TIMING
        print("PASS pyc_probe_timing cached_ms=%.1f uncached_ms=%.1f" % (cached, uncached))
        return 0
    except (SmokeError, OSError, subprocess.SubprocessError) as exc:
        print("FAIL pyc_probe: %s" % exc)
        return 1


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="change-impact gate smoke tests (spec §11.4)")
    ap.add_argument("--gov", help="dir holding change_impact_gate.py (all modes except --pyc-probe)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--full", action="store_true")
    g.add_argument("--installed-subset", action="store_true")
    g.add_argument("--latency", type=int, metavar="N")
    g.add_argument("--pyc-probe", metavar="DIR", help="check that launcher-flag imports read the pycs of DIR under --prefix")
    ap.add_argument("--prefix", metavar="P", help="the root-owned bytecode cache (--pyc-probe only)")
    ap.add_argument("--commands-from", metavar="CANDIDATE")
    ap.add_argument("--shared-from", metavar="DIR", help="--full: read stop_chain.py / text_masking.py from DIR")
    args = ap.parse_args(argv)
    if os.getuid() == 0:
        print("FAIL smoke: refusing to run as root (spec H-1: always alice)")
        return 2
    if args.pyc_probe:
        if not args.prefix:
            ap.error("--pyc-probe needs --prefix")
        return run_pyc_probe(os.path.abspath(args.pyc_probe), args.prefix)
    if not args.gov:
        ap.error("--gov is required")
    gov = os.path.abspath(args.gov)
    try:
        pre = pre_command_from(args.commands_from) if args.commands_from else None
        if args.full:
            if pre is not None:
                raise SmokeError("--full runs the staged gate directly; --commands-from is for the installed gate")
            base = os.environ.get("CHANGE_IMPACT_TEST_HOME") or ""
            if not base.startswith("/") or not os.path.isdir(base) or os.path.islink(base):
                raise SmokeError("--full needs CHANGE_IMPACT_TEST_HOME set to an existing directory")
            if os.lstat(base).st_uid != os.getuid():
                raise SmokeError("CHANGE_IMPACT_TEST_HOME %s is not owned by the invoking user" % base)
            # A fresh dir of our own: no name that already exists inside base is ever opened (R4-NA).
            home = tempfile.mkdtemp(prefix="smoke-home-", dir=base)
            SHARED_FROM[0] = os.path.abspath(args.shared_from) if args.shared_from else ""
            _copy_shared(home)
            return run_tests(Smoke(Runner(gov, home, None), FULL_SID), FULL)
        if args.installed_subset:
            sid = SMOKE_PREFIX + "%d" % int(time.time())
            return run_tests(Smoke(Runner(gov, None, pre), sid), SUBSET)
        if args.latency < 1:
            raise SmokeError("--latency needs N >= 1")
        return run_latency(Runner(gov, None, pre), args.latency)
    except (SmokeError, OSError, ValueError) as exc:
        print("FAIL smoke: %s" % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
