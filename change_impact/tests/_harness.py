"""Shared test harness for the change-impact gate test suites.

House style (see ~/.claude/scripts/governance/tests): plain scripts, a FAILURES
list, exit 0/1. Every suite exposes ``CASES: List[Tuple[str, Callable]]`` so the
mutation-vacuity harness can run cases individually and build its
mutant x case kill matrix.

A case passes when its callable returns without raising. Any exception
(AssertionError or otherwise) is a failure.

Environment:
  GOV_DIR            directory holding the modules under test (default: the
                     change_impact source dir). Mutation runs point it at a
                     mutated temp copy.
  CI_CASE_FILTER     optional comma-separated case names; only these run.
  CI_CASE_SKIP       optional comma-separated case names to skip.
  CI_RESULTS_JSON    optional path; per-case results are written there as
                     JSON {"<suite>::<case>": true|false}.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import traceback
from typing import Callable, Dict, List, Tuple

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SOURCE_DIR = os.path.dirname(TESTS_DIR)
GOV_DIR = os.path.abspath(os.environ.get("GOV_DIR") or SOURCE_DIR)
PY = "/usr/bin/python3"

if GOV_DIR not in sys.path:
    sys.path.insert(0, GOV_DIR)

# The fixtures name the example account (home /Users/alice, the classifier's default
# estate). Pin the in-process classifier's home to it so a suite's verdicts do not depend
# on which account runs it. Gate subprocesses are unaffected: they take their home from
# CHANGE_IMPACT_TEST_HOME.
EXAMPLE_HOME = "/Users/alice"
try:
    import change_impact_classifier as _C  # noqa: E402

    _C.set_home(EXAMPLE_HOME)
except Exception:  # noqa: BLE001 - a suite that never imports the classifier still runs
    pass

Case = Tuple[str, Callable[[], None]]

# A skip is visible: printed as SKIP, counted in RESULT as skipped=N. On the host the tree is
# configured for (the account named by OWNER= in scripts/harden-hook-env.sh, set by
# scripts/set-host-constants.py) every precondition a case can skip on is expected to hold,
# so a skip there is recorded as a FAILURE (Gemini 4a-5: never a silent pass). Any other
# account (a contributor, CI, a checkout still configured for the example account) may skip
# the host-integration cases; the skip is printed and counted.
#
# Before 0.3.4 this was a bare uid 501, which is the first account on every Mac: a checkout
# on any other Mac could never pass, because the host-integration cases had to skip there.
def _configured_owner():
    try:
        with open(os.path.join(os.path.dirname(SOURCE_DIR), "scripts", "harden-hook-env.sh"),
                  encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None, None
    user = re.search(r"(?m)^OWNER=([a-z_][a-z0-9_.-]*)$", text)
    uid = re.search(r"(?m)^OWNER_UID=(\d+)$", text)
    return (user.group(1) if user else None), (int(uid.group(1)) if uid else None)


def _skip_forbidden_uid() -> int:
    import pwd
    user, uid = _configured_owner()
    try:
        me = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return -1
    return uid if (user is not None and uid is not None and me == user and os.getuid() == uid) else -1


SKIP_FORBIDDEN_UID = _skip_forbidden_uid()

# The home the gate and the ledger take for this uid: the password-database home, or
# "/nonexistent" when the uid has no entry (a container run with --user <uid>, a CI sandbox).
NO_PW_HOME = "/nonexistent"


def pw_home() -> str:
    import pwd
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return NO_PW_HOME


# Load-aware timing bounds (coordinator, review of a25efb8). On a quiet machine (1-min load at or
# below QUIET_LOAD, the QA definition of a clean timing run) a bound is asserted exactly as
# written. Above it the bound is scaled by load / QUIET_LOAD and one TIMING line per label logs
# the load, the factor and the bound used, so the run says what was and was not proven.
QUIET_LOAD = 2.0
# Review of 3d59a5b: the scale never exceeds 8x, so a very busy machine cannot hide a real
# regression behind an unbounded budget; the cap is logged on the TIMING line.
MAX_LOAD_SCALE = 8.0
_TIMING_LOGGED = set()

# Machine-speed calibration. The bounds are milliseconds on the machine the gate was written
# on, so a quiet but slower machine (a shared CI runner, a laptop in low-power mode) failed
# them with nothing wrong in the code. The yardstick is a fixed piece of regex and string work
# that runs none of the code under test; its best time over YARDSTICK_ROUNDS is compared with
# YARDSTICK_REF_MS. At or below the reference a bound is asserted as written. Above it the
# bound is scaled by measured / reference, times the load factor, under the same 8x cap, and
# the TIMING line names the yardstick time.
#
# YARDSTICK_REF_MS is the yardstick at the speed where the reference machine just meets the
# tightest bound (test_fuzz, 50 ms). It was derived, not read off a quiet run: on an Apple
# M4 Max in low-power mode under /usr/bin/python3 3.9.6 the yardstick took 2.6 ms while the
# slowest fuzz input took 100 to 107 ms, and 2.6 * 50 / 107 = 1.2.
#
# How to measure it (not done yet):
#   1. A quiet machine: mains power, low-power mode off, no builds, containers or other
#      sessions, and a 1-minute load (`uptime`) below 1 for some minutes.
#   2. Five times, a minute apart: cd change_impact/tests &&
#      /usr/bin/python3 -c "import _harness as H; print(H.yardstick_ms())"
#      The values should lie within 10 % of each other; if not, the machine is not quiet.
#      Y is the smallest.
#   3. In the same state and with the same Python, take the slowest input's time of
#      test_fuzz.py in five runs. F is the smallest of the five.
#   4. The reference is Y * 50 / F: the yardstick at the speed that just meets the 50 ms bound.
#      Write it here with the machine, the Python version, Y and F.
YARDSTICK_REF_MS = 1.2
YARDSTICK_ROUNDS = 7
_YARDSTICK_TEXT = "; ".join(
    "cmd%d --opt-%d=v%d -x /var/tmp/p%d/file%d.txt | grep -c 'a b' && echo \"n %d\"" % ((i,) * 6)
    for i in range(400))
_YARDSTICK_RE = re.compile(r"(?:^|[;&|])\s*([a-z_][\w.-]*)((?:\s+-{1,2}[\w-]+(?:=\S+)?)*)\s+(\S+)")
_SPEED = []


def yardstick_ms() -> float:
    """Best time, in ms, of the fixed yardstick workload over YARDSTICK_ROUNDS runs."""
    best = None
    for _ in range(YARDSTICK_ROUNDS):
        t0 = time.perf_counter()
        n = 0
        for m in _YARDSTICK_RE.finditer(_YARDSTICK_TEXT):
            n += len(m.group(1)) + len(m.group(3))
        n += len(re.sub(r"\s+", " ", _YARDSTICK_TEXT)) + len(re.findall(r"/[\w./-]+", _YARDSTICK_TEXT))
        dt = (time.perf_counter() - t0) * 1000.0
        best = dt if best is None else min(best, dt)
    return best


def speed_factor(yardstick: float = None) -> float:
    """measured yardstick / reference, never below 1.0; measured once per process.
    With YARDSTICK (ms, a reading taken by the caller) that reading is used instead and the
    per-process one is left alone."""
    if yardstick is None:
        if not _SPEED:
            _SPEED.append(yardstick_ms())
        yardstick = _SPEED[0]
    return max(yardstick / YARDSTICK_REF_MS, 1.0)


def _scale(yardstick: float = None):
    """(load, speed, raw factor, factor under the cap) as of now."""
    try:
        load = os.getloadavg()[0]
    except OSError:
        load = 0.0
    speed = speed_factor(yardstick)
    raw = max(load / QUIET_LOAD, 1.0) * speed
    return load, speed, raw, min(raw, MAX_LOAD_SCALE)


def load_scaled(bound: float, label: str, yardstick: float = None) -> float:
    load, speed, raw, factor = _scale(yardstick)
    if load <= QUIET_LOAD and speed <= 1.0:
        return bound
    scaled = bound * factor
    if label not in _TIMING_LOGGED:
        _TIMING_LOGGED.add(label)
        why = []
        if load > QUIET_LOAD:
            why.append("load %.1f > %.1f" % (load, QUIET_LOAD))
        if speed > 1.0:
            why.append("yardstick %.2f ms > %.2f ms" % (speed * YARDSTICK_REF_MS, YARDSTICK_REF_MS))
        cap = " (capped at x%d from x%.2f)" % (MAX_LOAD_SCALE, raw) if raw > MAX_LOAD_SCALE else ""
        print("TIMING %s: %s, bound %.1f scaled x%.2f to %.1f%s (asserted unscaled only when quiet%s)"
              % (label, ", ".join(why), bound, factor, scaled, cap,
                 " at reference speed" if speed > 1.0 else ""))
    return scaled


# Transient stalls. The scale above describes the machine over the last minute; it says
# nothing about one bad moment on a shared machine (a noisy neighbour, an IO or scheduler
# pause) that lands inside the timed section and pushes a single measurement, or a few of
# the samples behind a p95, over a bound the code meets. So a measurement over its bound is
# taken again, at most TIMING_ATTEMPTS times in total, and the case passes only if one of
# those measurements is within the bound: a real regression is over the bound on every
# attempt, a stall is not. Nothing is loosened: the bound, the yardstick reference and the
# 8x cap are the ones above. Every measurement that missed is printed as a TIMING-RETRY
# line, pass or fail, so a machine that needs retries stays visible in the log
# (run_all.sh prints TIMING lines; tests/test_script_suites.py reports them to pytest).
#
# A retry re-reads the load and re-measures the yardstick right after the measurement it
# judges (the first attempt uses the per-process yardstick, which costs nothing): a machine
# that has become slower since the first reading is scaled by what it is now, under the
# same cap. TIMING_RETRY_PAUSE_S separates the attempts so a retry does not run inside the
# stall that failed the attempt before it.
TIMING_ATTEMPTS = 3
TIMING_RETRY_PAUSE_S = 0.25


def assert_within(label: str, bound: float, measure_fn: Callable[[], float], attempts: int = TIMING_ATTEMPTS,
                  inclusive: bool = False, what: str = "") -> float:
    """Assert that measure_fn() (ms) is under BOUND (ms, as written; scaled by load_scaled).

    measure_fn takes one fresh measurement per call and returns it in ms. It is called at
    most ATTEMPTS times; the first measurement within the bound is returned. The bound is
    exclusive (measured < bound) unless INCLUSIVE. WHAT prefixes the failure message.
    Raises AssertionError naming every measurement when none was within the bound."""
    if not isinstance(attempts, int) or isinstance(attempts, bool) or attempts < 1:
        raise ValueError("attempts must be an integer >= 1, got %r" % (attempts,))
    missed = []
    for attempt in range(1, attempts + 1):
        if attempt > 1 and TIMING_RETRY_PAUSE_S > 0:
            time.sleep(TIMING_RETRY_PAUSE_S)
        measured = measure_fn()
        fresh = yardstick_ms() if attempt > 1 else None
        limit = load_scaled(bound, label, fresh)
        ok = measured <= limit if inclusive else measured < limit
        if ok:
            if missed:
                print("TIMING-RETRY %s: attempt %d/%d measured %.3f ms, within bound %.1f ms (written %.1f x%.2f): "
                      "passed after %d retr%s"
                      % (label, attempt, attempts, measured, limit, bound, limit / bound if bound else 0.0,
                         attempt - 1, "y" if attempt == 2 else "ies"))
            return measured
        load = _scale(fresh)[0]
        missed.append("%.3f" % measured)
        print("TIMING-RETRY %s: attempt %d/%d measured %.3f ms, over bound %.1f ms "
              "(written %.1f x%.2f; load %.1f, yardstick %.2f ms): %s"
              % (label, attempt, attempts, measured, limit, bound, limit / bound if bound else 0.0, load,
                 (fresh if fresh is not None else (_SPEED[0] if _SPEED else 0.0)),
                 "re-measuring" if attempt < attempts else "no attempt left, FAILED"))
    raise AssertionError("%s%s: %s ms on %d attempt%s, bound %.1f ms (written %.1f)"
                         % ((what + ": ") if what else "", label, " / ".join(missed), attempts,
                            "" if attempts == 1 else "s", limit, bound))


class SkipCase(Exception):
    """Raise from a case whose precondition does not hold on this machine."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def eq(actual, expected, msg: str = "") -> None:
    if actual != expected:
        raise AssertionError("%s expected %r, got %r" % ((msg + ":") if msg else "", expected, actual))


def _split_env(name: str) -> List[str]:
    raw = os.environ.get(name, "")
    return [x for x in (s.strip() for s in raw.split(",")) if x]


def run_cases(suite: str, cases: List[Case]) -> int:
    only = set(_split_env("CI_CASE_FILTER"))
    skip = set(_split_env("CI_CASE_SKIP"))
    seen = set()
    for name, _ in cases:
        if name in seen:
            print("FAIL %s::%s: duplicate case name" % (suite, name))
            return 1
        seen.add(name)
    failures: List[str] = []
    results: Dict[str, bool] = {}
    passed = 0
    skipped: List[str] = []
    t0 = time.time()
    for name, fn in cases:
        if only and name not in only:
            continue
        if name in skip:
            continue
        try:
            fn()
            passed += 1
            results["%s::%s" % (suite, name)] = True
        except SkipCase as exc:
            if os.getuid() == SKIP_FORBIDDEN_UID:
                results["%s::%s" % (suite, name)] = False
                failures.append("%s: skipped on uid %d, which is not allowed: %s" % (name, SKIP_FORBIDDEN_UID, exc))
            else:
                results["%s::%s" % (suite, name)] = True
                skipped.append("%s: %s" % (name, exc))
        except Exception as exc:  # noqa: BLE001 - every exception is a test failure
            results["%s::%s" % (suite, name)] = False
            detail = "%s: %s" % (type(exc).__name__, exc)
            failures.append("%s: %s" % (name, detail))
            if os.environ.get("CI_VERBOSE") == "1":
                traceback.print_exc()
    out = os.environ.get("CI_RESULTS_JSON")
    if out:
        with open(out, "w") as fh:
            json.dump(results, fh)
    for f in failures:
        print("FAIL %s::%s" % (suite, f[:2000]))
    for k in skipped:
        print("SKIP %s::%s" % (suite, k[:500]))
    print("RESULT %s passed=%d failed=%d skipped=%d (%.1fs)" % (suite, passed, len(failures), len(skipped),
                                                               time.time() - t0))
    return 1 if failures else 0


def main(suite: str, cases: List[Case]) -> None:
    sys.exit(run_cases(suite, cases))
