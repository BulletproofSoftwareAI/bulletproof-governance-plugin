"""Gemini 4a-5: a skipped case is visible and counted, and on the configured host it is a failure,
never a silent pass."""
from __future__ import annotations

import os
import subprocess

from _harness import PY, check, eq, main

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))

SNIPPET = """
import sys
sys.path.insert(0, %r)
import _harness as H
H.SKIP_FORBIDDEN_UID = %s
def ok(): pass
def sk(): raise H.SkipCase("precondition missing")
sys.exit(H.run_cases("demo", [("ok", ok), ("sk", sk)]))
"""


def _run(forbidden_uid: int):
    return subprocess.run([PY, "-I", "-c", SNIPPET % (TESTS_DIR, forbidden_uid)], capture_output=True, text=True,
                          timeout=30, cwd="/")


def case_skip_is_visible_and_counted_for_other_accounts():
    r = _run(os.getuid() + 1)  # this account is not the forbidden one
    eq(r.returncode, 0, "a skip alone does not fail the suite here")
    check("SKIP demo::sk: precondition missing" in r.stdout, r.stdout)
    check("RESULT demo passed=1 failed=0 skipped=1" in r.stdout, r.stdout)


def case_skip_fails_on_the_forbidden_uid():
    r = _run(os.getuid())  # this account plays uid 501
    eq(r.returncode, 1, "a skip on the forbidden uid fails the suite")
    check("FAIL demo::sk: skipped on uid" in r.stdout, r.stdout)
    check("RESULT demo passed=1 failed=1 skipped=0" in r.stdout, r.stdout)


def case_runners_report_and_fail_skips():
    for name in ("run_all.sh", "run_t15.sh"):
        with open(os.path.join(TESTS_DIR, name)) as fh:
            text = fh.read()
        check("^(FAIL|SKIP|RESULT" in text, "%s prints SKIP lines" % name)   # run_all.sh adds TIMING|PERF
        check("skipped=$total_skip" in text, "%s reports the skip total" % name)
        check('[ "$(/usr/bin/id -un)" = "$CONFIGURED_OWNER" ]' in text,
              "%s fails skips on the configured host" % name)
        check("s/^OWNER=//p' ../../scripts/harden-hook-env.sh" in text,
              "%s reads the configured account from the host constants" % name)


def case_skip_forbidden_only_for_the_configured_account():
    import _harness as H
    user, uid = H._configured_owner()
    check(user is not None and uid is not None, "OWNER/OWNER_UID read from harden-hook-env.sh")
    import pwd
    try:
        me = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        me = None  # no password-database entry: never the configured account
    want = uid if (me == user and os.getuid() == uid) else -1
    eq(H.SKIP_FORBIDDEN_UID, want, "skips are forbidden only for %s (uid %d)" % (user, uid))


CASES = [
    ("skip_is_visible_and_counted_for_other_accounts", case_skip_is_visible_and_counted_for_other_accounts),
    ("skip_fails_on_the_forbidden_uid", case_skip_fails_on_the_forbidden_uid),
    ("runners_report_and_fail_skips", case_runners_report_and_fail_skips),
    ("skip_forbidden_only_for_the_configured_account", case_skip_forbidden_only_for_the_configured_account),
]

if __name__ == "__main__":
    main("test_harness_skip", CASES)
