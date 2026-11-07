#!/bin/bash
# Run only the T15 root-script suites (R4-T4) under /usr/bin/python3, a quick subset of
# run_all.sh (which runs them too since the installer and ctl landed; QA H-1, review of
# a25efb8). Exits non-zero if any case fails.
#
# Usage: /bin/bash tests/run_t15.sh
set -u
cd "$(dirname "$0")" || exit 2

rc=0
total_pass=0
total_fail=0
total_skip=0
for t in test_root_scripts.py test_safeio.py test_objverify.py test_emergency_docs.py; do
  out=$(/usr/bin/python3 "$t" 2>&1)
  st=$?
  printf '%s\n' "$out" | /usr/bin/grep -E '^(FAIL|SKIP|RESULT)' || printf '%s\n' "$out" | /usr/bin/tail -20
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
echo "T15 TOTAL passed=$total_pass failed=$total_fail skipped=$total_skip"
# A skip on the host the tree is configured for (OWNER= in scripts/harden-hook-env.sh) fails
# the run (the harness already counts it as a failure there).
CONFIGURED_OWNER=$(/usr/bin/sed -n 's/^OWNER=//p' ../../scripts/harden-hook-env.sh 2>/dev/null)
if [ "$total_skip" -ne 0 ] && [ -n "$CONFIGURED_OWNER" ] && [ "$(/usr/bin/id -un)" = "$CONFIGURED_OWNER" ]; then
  echo "SKIPS ON THE CONFIGURED HOST ($CONFIGURED_OWNER) ARE NOT ALLOWED"
  rc=1
fi
exit $rc
