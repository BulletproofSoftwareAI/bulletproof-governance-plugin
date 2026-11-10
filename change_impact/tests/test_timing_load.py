"""Load-aware timing bounds (coordinator, review of a25efb8).

The in-suite timing bounds (test_fuzz 50 ms, test_perf 50/60/80/125 ms and 2 ms, test_bypass_b3r2
40 ms, test_bypass_classes 50 ms, test_gate_session_start 60 ms) are asserted exactly as written on a quiet machine (1-min load <= QUIET_LOAD). Above it the
bound is scaled by load / QUIET_LOAD and a TIMING line logs the load, the factor and the bound,
so a busy machine does not fail a budget the code meets, and a quiet run still proves the bound.

Machine speed (CI portability): the bounds are milliseconds on the reference machine. A slower
machine scales them by its yardstick time / YARDSTICK_REF_MS (never below 1), multiplied with
the load factor under the same 8x cap, and the TIMING line names the yardstick time.

Transient stalls (a flaky p95 on a shared CI runner): every timing case asserts through
_harness.assert_within. A measurement over its bound is taken again, at most 3 times in total,
with the load and the yardstick re-read; the case passes only if one measurement is within
the bound and every miss is printed as a TIMING-RETRY line. A measurement that is always over
the bound fails after the last attempt, so no bound is loosened.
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
        with redirect_stdout(io.StringIO()):    # run_all.sh prints TIMING lines: keep this simulated one out
            got = _with_load(8.0, lambda: H.load_scaled(50.0, "fastbusy%s" % ms), yardstick=ms)
        eq(got, 200.0, "a fast machine earns no credit against the load factor")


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
    with redirect_stdout(io.StringIO()):
        got = _with_load(1.0, lambda: H.load_scaled(50.0, "slowcap-case"), yardstick=100 * H.YARDSTICK_REF_MS)
    eq(got, 400.0, "the cap holds for machine speed alone")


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
    """Every timing case asserts through assert_within (which scales with load_scaled), and
    none compares against load_scaled by itself, which would be a bound without the retry."""
    here = os.path.dirname(os.path.abspath(__file__))
    for name, want in (("test_fuzz.py", 'assert_within("fuzz 50 ms", BUDGET_S * 1000.0'),
                       ("test_perf.py", "assert_within(timing_label, budget"),
                       ("test_perf.py", 'assert_within("perf classify 2 ms", SPEC_CLASSIFY_MS'),
                       ("test_bypass_b3r2.py", 'assert_within("b3r2 normaliser 40 ms", 40.0'),
                       ("test_bypass_classes.py", 'assert_within("H-8 bound 50 ms", 50.0'),
                       ("test_gate_session_start.py", 'assert_within("SessionStart listing 60 ms", 60.0')):
        with open(os.path.join(here, name)) as fh:
            text = fh.read()
        check(want in text, "%s uses assert_within: %s" % (name, want))
        check("load_scaled(" not in text, "%s calls load_scaled directly" % name)
    with open(os.path.join(here, "run_all.sh")) as fh:
        check("'^(FAIL|SKIP|RESULT|TIMING|PERF)'" in fh.read(), "run_all.sh prints the TIMING and TIMING-RETRY lines")


def _retry_env(load=1.0, yardsticks=()):
    """Context for assert_within: a fixed load, the per-process yardstick at the reference,
    no pause, and yardstick_ms() (what a retry re-measures) answering from YARDSTICKS, the
    reference once they run out. Returns (enter, leave, calls)."""
    saved = {}
    calls = {"yardstick": 0, "sleep": []}
    readings = list(yardsticks)

    def fake_yardstick():
        calls["yardstick"] += 1
        return readings.pop(0) if readings else H.YARDSTICK_REF_MS

    def enter():
        saved.update(loadavg=os.getloadavg, speed=list(H._SPEED), yardstick=H.yardstick_ms,
                     pause=H.TIMING_RETRY_PAUSE_S, sleep=H.time.sleep)
        os.getloadavg = (lambda: (load(), 0, 0)) if callable(load) else (lambda: (load, load, load))
        H._SPEED[:] = [H.YARDSTICK_REF_MS]
        H.yardstick_ms = fake_yardstick
        H.time.sleep = lambda s: calls["sleep"].append(s)

    def leave():
        os.getloadavg = saved["loadavg"]
        H._SPEED[:] = saved["speed"]
        H.yardstick_ms = saved["yardstick"]
        H.TIMING_RETRY_PAUSE_S = saved["pause"]
        H.time.sleep = saved["sleep"]
    return enter, leave, calls


def _run_within(measurements, load=1.0, yardsticks=(), **kw):
    """assert_within over a measure function that returns MEASUREMENTS in turn.
    Returns (result or the AssertionError, stdout, number of measurements taken, calls)."""
    enter, leave, calls = _retry_env(load, yardsticks)
    seq = list(measurements)
    taken = []

    def measure():
        taken.append(seq.pop(0))
        return taken[-1]
    buf = io.StringIO()
    enter()
    try:
        with redirect_stdout(buf):
            try:
                got = H.assert_within(kw.pop("label", "retry-case"), kw.pop("bound", 50.0), measure, **kw)
            except AssertionError as exc:
                got = exc
    finally:
        leave()
    return got, buf.getvalue(), len(taken), calls


def case_within_bound_first_time_no_retry():
    got, out, n, calls = _run_within([49.9, 1.0, 1.0])
    eq(got, 49.9, "the measurement is returned")
    eq(n, 1, "measured once")
    eq(out, "", "nothing logged on a quiet machine at reference speed")
    eq((calls["yardstick"], calls["sleep"]), (0, []), "no yardstick re-measurement and no pause without a retry")


def case_slow_once_then_fast_passes_with_retry_logged():
    eq(H.TIMING_ATTEMPTS, 3, "TIMING_ATTEMPTS")
    got, out, n, calls = _run_within([105.7, 41.0, 1.0], label="stall-case", bound=60.0)
    eq(got, 41.0, "the re-measurement within the bound is returned")
    eq(n, 2, "measured twice, not a third time")
    lines = out.splitlines()
    eq(len(lines), 2, out)
    check(lines[0].startswith("TIMING-RETRY stall-case: attempt 1/3 measured 105.700 ms, over bound 60.0 ms "
                              "(written 60.0 x1.00; load 1.0, yardstick %.2f ms): re-measuring" % H.YARDSTICK_REF_MS),
          lines[0])
    eq(lines[1], "TIMING-RETRY stall-case: attempt 2/3 measured 41.000 ms, within bound 60.0 ms "
                 "(written 60.0 x1.00): passed after 1 retry", "the pass after a retry is logged")
    eq(calls["sleep"], [H.TIMING_RETRY_PAUSE_S], "one pause, before the retry")
    # slow twice, fast on the last attempt
    got, out, n, _ = _run_within([70.0, 80.0, 59.9], bound=60.0)
    eq((got, n), (59.9, 3), "third attempt passes")
    eq(out.count("TIMING-RETRY"), 3, out)
    check("attempt 3/3 measured 59.900 ms, within bound 60.0 ms (written 60.0 x1.00): passed after 2 retries" in out,
          out)


def case_always_slow_fails_after_the_configured_attempts():
    got, out, n, calls = _run_within([105.7, 99.0, 61.0, 1.0, 1.0], label="regress-case", bound=60.0, what="prefix p95")
    check(isinstance(got, AssertionError), "a measurement over the bound on every attempt fails: %r" % (got,))
    eq(n, 3, "exactly TIMING_ATTEMPTS measurements; the fast 4th is never taken")
    eq(str(got), "prefix p95: regress-case: 105.700 / 99.000 / 61.000 ms on 3 attempts, bound 60.0 ms (written 60.0)",
       "the failure names every measurement")
    eq(out.count("TIMING-RETRY regress-case"), 3, out)
    check("attempt 3/3 measured 61.000 ms, over bound 60.0 ms" in out and out.rstrip().endswith(
        "no attempt left, FAILED"), out)
    eq(len(calls["sleep"]), 2, "a pause before each of the two retries")
    # exactly at the bound: over for an exclusive bound, within for an inclusive one
    got, _, n, _ = _run_within([60.0, 60.0, 60.0], bound=60.0)
    check(isinstance(got, AssertionError) and n == 3, "measured == bound fails an exclusive bound")
    got, _, n, _ = _run_within([60.0], bound=60.0, inclusive=True)
    eq((got, n), (60.0, 1), "measured == bound passes an inclusive bound")


def case_attempts_are_bounded():
    for attempts in (1, 2, 5):
        got, out, n, _ = _run_within([99.0] * 10, attempts=attempts)
        check(isinstance(got, AssertionError), "attempts=%d fails" % attempts)
        eq(n, attempts, "attempts=%d takes exactly that many measurements" % attempts)
        eq(out.count("TIMING-RETRY"), attempts, out)
        check("on %d attempt%s," % (attempts, "" if attempts == 1 else "s") in str(got), str(got))
    for bad in (0, -1, 2.5, True, None, "3"):
        called = []
        try:
            H.assert_within("bad-attempts", 50.0, lambda: called.append(1) or 1.0, attempts=bad)
            raise RuntimeError("attempts=%r accepted" % (bad,))
        except ValueError:
            pass
        eq(called, [], "attempts=%r is refused before anything is measured" % (bad,))


def case_retry_rereads_load_and_yardstick():
    """The first attempt uses the per-process yardstick. A retry re-reads the load and
    re-measures the yardstick, and its bound is scaled by those, under the same cap."""
    loads = iter([1.0, 1.0, 6.0, 6.0, 60.0, 60.0])     # one read for the bound, one for the log line
    got, out, n, calls = _run_within([70.0, 250.0, 399.0], load=lambda: next(loads),
                                     yardsticks=[H.YARDSTICK_REF_MS, 2 * H.YARDSTICK_REF_MS], label="reread-case")
    eq((got, n), (399.0, 3), "third attempt is within the bound of the machine as it is then")
    eq(calls["yardstick"], 2, "the yardstick is re-measured once per retry, not on the first attempt")
    lines = out.splitlines()
    check("attempt 1/3 measured 70.000 ms, over bound 50.0 ms (written 50.0 x1.00; load 1.0" in lines[0], lines[0])
    check("attempt 2/3 measured 250.000 ms, over bound 150.0 ms (written 50.0 x3.00; load 6.0" in out, out)
    check("attempt 3/3 measured 399.000 ms, within bound 400.0 ms (written 50.0 x8.00)" in lines[-1],
          "load 60 on a 2x slower machine is x60, capped at x8: %s" % lines[-1])
    # 401 ms is over the capped bound whatever the load and the yardstick say
    loads = iter([100.0] * 6)
    got, _, n, _ = _run_within([401.0] * 3, load=lambda: next(loads), yardsticks=[50.0, 50.0])
    check(isinstance(got, AssertionError) and n == 3, "the 8x cap bounds every attempt")


def case_retry_leaves_the_process_yardstick_alone():
    enter, leave, _calls = _retry_env(1.0, [9 * H.YARDSTICK_REF_MS])
    enter()
    try:
        with redirect_stdout(io.StringIO()):
            H.assert_within("keep-case", 50.0, iter([70.0, 70.0]).__next__, attempts=2)
        eq(H._SPEED, [H.YARDSTICK_REF_MS], "a retry's reading does not replace the per-process yardstick")
        eq(H.load_scaled(50.0, "keep-after"), 50.0, "later cases are scaled by the per-process yardstick")
    finally:
        leave()


def case_real_measure_function_end_to_end():
    """No fakes: a measure function that sleeps past the bound once and then not at all
    passes on the second attempt; one that always sleeps past the 8x cap fails."""
    import time
    naps = [0.9, 0.0, 0.0]

    def stall_once():
        t = time.perf_counter()
        time.sleep(naps.pop(0))
        return (time.perf_counter() - t) * 1000
    buf = io.StringIO()
    with redirect_stdout(buf):
        got = H.assert_within("e2e-stall", 100.0, stall_once)      # 900 ms > 100 ms x8
    check(got < 100.0 and len(naps) == 1, "passed on the second measurement (%.1f ms, %d left)" % (got, len(naps)))
    check("TIMING-RETRY e2e-stall: attempt 1/3 measured 9" in buf.getvalue()
          and "passed after 1 retry" in buf.getvalue(), buf.getvalue())
    count = []

    def always_slow():
        t = time.perf_counter()
        time.sleep(0.09)
        count.append(1)
        return (time.perf_counter() - t) * 1000
    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            H.assert_within("e2e-slow", 10.0, always_slow)         # 90 ms > 10 ms x8
            raise RuntimeError("an always-slow measurement passed")
        except AssertionError as exc:
            check("on 3 attempts" in str(exc), str(exc))
    eq(len(count), 3, "three measurements, then the failure")
    eq(buf.getvalue().count("TIMING-RETRY e2e-slow"), 3, buf.getvalue())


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
    ("within_bound_first_time_no_retry", case_within_bound_first_time_no_retry),
    ("slow_once_then_fast_passes_with_retry_logged", case_slow_once_then_fast_passes_with_retry_logged),
    ("always_slow_fails_after_the_configured_attempts", case_always_slow_fails_after_the_configured_attempts),
    ("attempts_are_bounded", case_attempts_are_bounded),
    ("retry_rereads_load_and_yardstick", case_retry_rereads_load_and_yardstick),
    ("retry_leaves_the_process_yardstick_alone", case_retry_leaves_the_process_yardstick_alone),
    ("real_measure_function_end_to_end", case_real_measure_function_end_to_end),
]

if __name__ == "__main__":
    main("test_timing_load", CASES)
