"""The second workstation installs the two shared modules the change-impact gate imports (V-7b, item 3).

The gate's Stop path imports stop_chain and its classifier imports text_masking. Both live in the
root-owned governance dir. The second workstation had only the core guards, so without them the gate's Stop
check fails open there. install-second-workstation-core-guards.sh installs them, sha256-pinned to the copies this
repo ships, on a fresh install and in --upgrade-v7b, before the bytecode cache is built.
"""
import hashlib
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
WS2 = os.path.join(os.path.dirname(HERE), "install-second-workstation-core-guards.sh")
SHARED = ("stop_chain.py", "text_masking.py")
REPO = os.path.dirname(os.path.dirname(HERE))
SHIPPED_DIRS = tuple(os.path.join(REPO, d) for d in ("guards", os.path.join("guards", "_vendor"), "scripts"))


def _text():
    with open(WS2, encoding="utf-8") as fh:
        return fh.read()


def _pins():
    m = re.search(r'(?ms)^PINS="(.*?)"$', _text())
    return dict(line.split() for line in m.group(1).splitlines() if line.strip())


def _fn(name):
    m = re.search(r"(?ms)^%s\(\) \{[^\n]*\n(.*?)^\}" % re.escape(name), _text())
    return m.group(1) if m else ""


class SharedModules(unittest.TestCase):
    def test_pinned(self):
        pins = _pins()
        for f in SHARED:
            self.assertRegex(pins.get(f, ""), r"^[0-9a-f]{64}$", f)

    def test_pins_match_the_shipped_files(self):
        # The installer stages files by name and refuses any whose sha256 is not its pin, so
        # the pins must be the bytes this repo ships (guards/, guards/_vendor/, scripts/), not
        # a private ~/.claude checkout (whose text_masking.py differs from the scrubbed copy).
        pins = _pins()
        self.assertEqual(len(pins), 10, sorted(pins))
        for f, want in sorted(pins.items()):
            found = [os.path.join(d, f) for d in SHIPPED_DIRS if os.path.isfile(os.path.join(d, f))]
            self.assertEqual(len(found), 1, "%s: shipped copies %s" % (f, found))
            with open(found[0], "rb") as fh:
                self.assertEqual(want, hashlib.sha256(fh.read()).hexdigest(), found[0])

    def test_shared_variable_lists_both(self):
        m = re.search(r'(?m)^SHARED="([^"]*)"$', _text())
        self.assertIsNotNone(m)
        self.assertEqual(sorted(m.group(1).split()), sorted(SHARED))

    def test_upgrade_installs_shared_before_the_cache(self):
        body = _fn("upgrade_v7b")
        i = body.find('for f in $SHARED; do safe_copy "$STAGE/$f" 0 "$GOV/$f" 644 0 0 0 || v7b_rollback')
        j = body.find('governance_pycache.py" build "$LIB/pycache"')
        self.assertGreaterEqual(i, 0, "upgrade_v7b does not install the shared modules")
        self.assertGreater(j, i, "the shared modules must be installed before the cache is built")

    def test_stage_v7b_pins_shared(self):
        body = _fn("stage_v7b")
        self.assertIn("verified_run.py hook_env_wrap.py governance_pycache.py $SHARED", body)

    def test_fresh_install_installs_shared(self):
        t = _text()
        self.assertIn('for f in $SHARED; do safe_copy "$STAGE/$f" 0 "$GOV/$f" 644 0 0 0; done', t)
        self.assertIn('[ "$n" = 10 ]', t)

    def test_revert_removes_shared(self):
        t = _text()
        rev = t[t.index('if [ "${1:-}" = "--revert" ]; then'):]
        rev = rev[:rev.index("\nfi\n")]
        self.assertIn('for f in $GUARDS $SHARED; do', rev)
        self.assertIn('safe_op unlink 0 "$GOV/$f"', rev, "what the install added is removed (by fd, CISO N1)")
        self.assertIn('safe_copy "$R/gov/$f" 0 "$GOV/$f" "$mode" 0 0 0', rev, "what existed comes back")

    def test_check_v7b_refuses_root(self):
        self.assertIn('case "$(/usr/bin/id -u)" in 0) echo "Refusing: --check-v7b runs without sudo."', _fn("check_v7b"))

    def test_status_lists_shared(self):
        self.assertIn("for f in $GUARDS $SHARED; do", _fn("status"))


if __name__ == "__main__":
    unittest.main()
