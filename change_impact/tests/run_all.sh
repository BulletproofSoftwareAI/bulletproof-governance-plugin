#!/bin/bash
# Run every change-impact test suite under /usr/bin/python3 (3.9.6).
# Exits non-zero if any suite fails. The mutation-vacuity harness is slow and
# runs only with --mutation.
#
# Usage: /bin/bash tests/run_all.sh [--mutation]
set -u
cd "$(dirname "$0")" || exit 2
WITH_MUTATION=0
[ "${1:-}" = "--mutation" ] && WITH_MUTATION=1

rc=0
total_pass=0
total_fail=0
total_skip=0
for t in test_*.py; do
  [ -e "$t" ] || continue
  if [ "$t" = "test_mutation_vacuity.py" ] && [ "$WITH_MUTATION" -ne 1 ]; then
    continue
  fi
  out=$(/usr/bin/python3 "$t" 2>&1)
  st=$?
  # TIMING: the scale a timing bound was asserted at; TIMING-RETRY: a measurement that missed
  # its bound and was taken again (_harness.assert_within); PERF: the latencies test_perf
  # measured. They stay in the output so a run says what it proved, by what margin, and how
  # often it needed a retry.
  printf '%s\n' "$out" | /usr/bin/grep -E '^(FAIL|SKIP|RESULT|TIMING|PERF)' || printf '%s\n' "$out" | /usr/bin/tail -20
  p=$(printf '%s\n' "$out" | /usr/bin/sed -n 's/^RESULT .* passed=\([0-9]*\) failed=\([0-9]*\).*/\1/p' | /usr/bin/tail -1)
  f=$(printf '%s\n' "$out" | /usr/bin/sed -n 's/^RESULT .* passed=\([0-9]*\) failed=\([0-9]*\).*/\2/p' | /usr/bin/tail -1)
  total_pass=$((total_pass + ${p:-0}))
  total_fail=$((total_fail + ${f:-0}))
  k=$(printf '%s\n' "$out" | /usr/bin/sed -n 's/^RESULT .* skipped=\([0-9]*\).*/\1/p' | /usr/bin/tail -1)
  total_skip=$((total_skip + ${k:-0}))
  if [ "$st" -ne 0 ]; then
    rc=1
    [ -z "$f" ] && total_fail=$((total_fail + 1)) && echo "SUITE ERROR $t (exit $st)"
  fi
done
echo "TOTAL passed=$total_pass failed=$total_fail skipped=$total_skip"
# A skip on the host the tree is configured for (OWNER= in scripts/harden-hook-env.sh) fails
# the run (the harness already counts it as a failure there).
CONFIGURED_OWNER=$(/usr/bin/sed -n 's/^OWNER=//p' ../../scripts/harden-hook-env.sh 2>/dev/null)
if [ "$total_skip" -ne 0 ] && [ -n "$CONFIGURED_OWNER" ] && [ "$(/usr/bin/id -un)" = "$CONFIGURED_OWNER" ]; then
  echo "SKIPS ON THE CONFIGURED HOST ($CONFIGURED_OWNER) ARE NOT ALLOWED"
  rc=1
fi
exit $rc
