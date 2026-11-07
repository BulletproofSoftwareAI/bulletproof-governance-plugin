"""Load-aware timing bounds (coordinator, review of a25efb8).

The in-suite timing bounds (test_fuzz 50 ms, test_perf 50/60/80/125 ms and 2 ms, test_bypass_b3r2
40 ms, test_bypass_classes 50 ms, test_gate_session_start 60 ms) are asserted exactly as written on a quiet machine (1-min load <= QUIET_LOAD). Above it the
bound is scaled by load / QUIET_LOAD and a TIMING line logs the load, the factor and the bound,
so a busy machine does not fail a budget the code meets, and a quiet run still proves the bound.
"""
from __future__ import annotations

import io
import os
from contextlib import redirect_stdout

import _harness as H
from _harness import check, eq, main


def _with_load(load, fn):
    real = os.getloadavg
    os.getloadavg = lambda: (load, load, load)
    try:
        return fn()
    finally:
        os.getloadavg = real


def case_quiet_machine_asserts_the_written_bound():
    eq(H.QUIET_LOAD, 2.0, "QUIET_LOAD")
    for load in (0.0, 1.0, 2.0):
        eq(_with_load(load, lambda: H.load_scaled(50.0, "q%s" % load)), 50.0, "load %s" % load)


def case_busy_machine_scales_and_logs():
    buf = io.StringIO()
    with redirect_stdout(buf):
        got = _with_load(8.0, lambda: H.load_scaled(50.0, "busy-case"))
    eq(got, 200.0, "load 8 -> x4")
    check("TIMING busy-case: load 8.0 > 2.0, bound 50.0 scaled x4.00 to 200.0" in buf.getvalue(), buf.getvalue())


def case_scale_capped_at_8x_and_logged():
    """[Review of 3d59a5b] the load factor is capped at MAX_LOAD_SCALE (8x); the cap is logged."""
    eq(H.MAX_LOAD_SCALE, 8.0, "MAX_LOAD_SCALE")
    buf = io.StringIO()
    with redirect_stdout(buf):
        got = _with_load(40.0, lambda: H.load_scaled(50.0, "cap-case"))
    eq(got, 400.0, "load 40 -> x20 capped to x8")
    check("TIMING cap-case: load 40.0 > 2.0, bound 50.0 scaled x8.00 to 400.0 (capped at x8 from x20.00)"
          in buf.getvalue(), buf.getvalue())
    buf = io.StringIO()
    with redirect_stdout(buf):
        got = _with_load(16.0, lambda: H.load_scaled(50.0, "edge-case"))
    eq(got, 400.0, "load 16 -> exactly x8, no cap note")
    check("capped" not in buf.getvalue(), buf.getvalue())


def case_logged_once_per_label():
    buf = io.StringIO()
    with redirect_stdout(buf):
        _with_load(6.0, lambda: [H.load_scaled(40.0, "once-label") for _ in range(5)])
    eq(buf.getvalue().count("TIMING once-label"), 1, "one line per label")


def case_suites_use_the_helper():
    here = os.path.dirname(os.path.abspath(__file__))
    for name, want in (("test_fuzz.py", "load_scaled(BUDGET_S"), ("test_perf.py", "load_scaled("),
                       ("test_bypass_b3r2.py", "load_scaled(40"), ("test_bypass_classes.py", "load_scaled(50.0"),
                       ("test_gate_session_start.py", "load_scaled(60.0")):
        with open(os.path.join(here, name)) as fh:
            check(want in fh.read(), "%s uses load_scaled" % name)


CASES = [
    ("quiet_machine_asserts_the_written_bound", case_quiet_machine_asserts_the_written_bound),
    ("busy_machine_scales_and_logs", case_busy_machine_scales_and_logs),
    ("logged_once_per_label", case_logged_once_per_label),
    ("scale_capped_at_8x_and_logged", case_scale_capped_at_8x_and_logged),
    ("suites_use_the_helper", case_suites_use_the_helper),
]

if __name__ == "__main__":
    main("test_timing_load", CASES)
