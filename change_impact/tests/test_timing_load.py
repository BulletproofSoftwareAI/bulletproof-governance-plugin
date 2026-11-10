"""Load-aware timing bounds (coordinator, review of a25efb8).

The in-suite timing bounds (test_fuzz 50 ms, test_perf 50/60/80/125 ms and 2 ms, test_bypass_b3r2
40 ms, test_bypass_classes 50 ms, test_gate_session_start 60 ms) are asserted exactly as written on a quiet machine (1-min load <= QUIET_LOAD). Above it the
bound is scaled by load / QUIET_LOAD and a TIMING line logs the load, the factor and the bound,
so a busy machine does not fail a budget the code meets, and a quiet run still proves the bound.

Machine speed (CI portability): the bounds are milliseconds on the reference machine. A slower
machine scales them by its yardstick time / YARDSTICK_REF_MS (never below 1), multiplied with
the load factor under the same 8x cap, and the TIMING line names the yardstick time.
"""
from __future__ import annotations

import io
import os
from contextlib import redirect_stdout

import _harness as H
from _harness import check, eq, main


def _with_load(load, fn, yardstick=None):
    """Run fn at the given 1-min load on a machine whose yardstick takes YARDSTICK ms
    (default: the reference time, so only the load scales the bound)."""
    real, speed = os.getloadavg, list(H._SPEED)
    os.getloadavg = lambda: (load, load, load)
    H._SPEED[:] = [H.YARDSTICK_REF_MS if yardstick is None else yardstick]
    try:
        return fn()
    finally:
        os.getloadavg = real
        H._SPEED[:] = speed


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


def case_reference_speed_or_faster_asserts_the_written_bound():
    for ms in (H.YARDSTICK_REF_MS, H.YARDSTICK_REF_MS / 2):
        eq(_with_load(1.0, lambda: H.load_scaled(50.0, "fast%s" % ms), yardstick=ms), 50.0, "yardstick %s" % ms)
        eq(_with_load(8.0, lambda: H.load_scaled(50.0, "fastbusy%s" % ms), yardstick=ms), 200.0,
           "a fast machine earns no credit against the load factor")


def case_slow_machine_scales_and_logs():
    slow = 2 * H.YARDSTICK_REF_MS
    buf = io.StringIO()
    with redirect_stdout(buf):
        got = _with_load(1.0, lambda: H.load_scaled(50.0, "slow-case"), yardstick=slow)
    eq(got, 100.0, "yardstick 2x the reference -> x2")
    check("TIMING slow-case: yardstick %.2f ms > %.2f ms, bound 50.0 scaled x2.00 to 100.0 "
          "(asserted unscaled only when quiet at reference speed)" % (slow, H.YARDSTICK_REF_MS)
          in buf.getvalue(), buf.getvalue())


def case_slow_and_busy_multiply_under_the_same_cap():
    slow = 2 * H.YARDSTICK_REF_MS
    buf = io.StringIO()
    with redirect_stdout(buf):
        got = _with_load(6.0, lambda: H.load_scaled(50.0, "both-case"), yardstick=slow)
        capped = _with_load(12.0, lambda: H.load_scaled(50.0, "bothcap-case"), yardstick=slow)
    eq(got, 300.0, "load 6 (x3) on a 2x slower machine -> x6")
    check("TIMING both-case: load 6.0 > 2.0, yardstick %.2f ms > %.2f ms, bound 50.0 scaled x6.00 to 300.0"
          % (slow, H.YARDSTICK_REF_MS) in buf.getvalue(), buf.getvalue())
    eq(capped, 400.0, "x6 load on a 2x slower machine is capped at x8")
    check("bothcap-case" in buf.getvalue() and "(capped at x8 from x12.00)" in buf.getvalue(), buf.getvalue())
    eq(_with_load(1.0, lambda: H.load_scaled(50.0, "slowcap-case"), yardstick=100 * H.YARDSTICK_REF_MS), 400.0,
       "the cap holds for machine speed alone")


def case_yardstick_is_measured_once_and_is_the_best_round():
    real_counter, real_speed = H.time.perf_counter, list(H._SPEED)
    # Each round reads the clock twice; the rounds take 9, 5 and then 7 ms.
    ticks = iter([0.0, 0.009, 1.0, 1.005] + [x for i in range(2, H.YARDSTICK_ROUNDS) for x in (i, i + 0.007)])
    H.time.perf_counter = lambda: next(ticks)
    try:
        eq(round(H.yardstick_ms(), 6), 5.0, "best of the rounds")
    finally:
        H.time.perf_counter = real_counter
    calls = []
    real_yardstick = H.yardstick_ms
    H.yardstick_ms = lambda: calls.append(1) or 3 * H.YARDSTICK_REF_MS
    H._SPEED[:] = []
    try:
        eq([H.speed_factor(), H.speed_factor()], [3.0, 3.0], "measured / reference")
        eq(len(calls), 1, "one measurement per process")
        H._SPEED[:] = [H.YARDSTICK_REF_MS / 4]
        eq(H.speed_factor(), 1.0, "never below 1")
    finally:
        H.yardstick_ms = real_yardstick
        H._SPEED[:] = real_speed
    check(0.0 < H.yardstick_ms() < 1000.0, "the real yardstick runs")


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
    ("reference_speed_or_faster_asserts_the_written_bound", case_reference_speed_or_faster_asserts_the_written_bound),
    ("slow_machine_scales_and_logs", case_slow_machine_scales_and_logs),
    ("slow_and_busy_multiply_under_the_same_cap", case_slow_and_busy_multiply_under_the_same_cap),
    ("yardstick_is_measured_once_and_is_the_best_round", case_yardstick_is_measured_once_and_is_the_best_round),
    ("suites_use_the_helper", case_suites_use_the_helper),
]

if __name__ == "__main__":
    main("test_timing_load", CASES)
