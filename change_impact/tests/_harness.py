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


# Load-aware timing bounds (coordinator, review of a25efb8). On a quiet machine (1-min load at or
# below QUIET_LOAD, the QA definition of a clean timing run) a bound is asserted exactly as
# written. Above it the bound is scaled by load / QUIET_LOAD and one TIMING line per label logs
# the load, the factor and the bound used, so the run says what was and was not proven.
QUIET_LOAD = 2.0
# Review of 3d59a5b: the scale never exceeds 8x, so a very busy machine cannot hide a real
# regression behind an unbounded budget; the cap is logged on the TIMING line.
MAX_LOAD_SCALE = 8.0
_TIMING_LOGGED = set()


def load_scaled(bound: float, label: str) -> float:
    try:
        load = os.getloadavg()[0]
    except OSError:
        load = 0.0
    if load <= QUIET_LOAD:
        return bound
    raw = load / QUIET_LOAD
    factor = min(raw, MAX_LOAD_SCALE)
    scaled = bound * factor
    if label not in _TIMING_LOGGED:
        _TIMING_LOGGED.add(label)
        cap = " (capped at x%d from x%.2f)" % (MAX_LOAD_SCALE, raw) if raw > MAX_LOAD_SCALE else ""
        print("TIMING %s: load %.1f > %.1f, bound %.1f scaled x%.2f to %.1f%s (asserted unscaled only when quiet)"
              % (label, load, QUIET_LOAD, bound, factor, scaled, cap))
    return scaled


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
