"""Review of a25efb8: harden-hook-env.sh and install-second-workstation-core-guards.sh root writes and V-7b upgrade.

CISO H2: root wrote into $GOV (and ~/.claude) with cp to a predictable `.tmp.$$` name plus
chown/chmod, all of which follow symlinks under the user-owned parent. Every root write
now goes through SAFE_COPY_PY (SAFEIO: O_NOFOLLOW walk from /, parent owner check, random
O_EXCL temp file, fchown/fchmod on the fd, rename, verify).
CISO L2 / adversarial F5: --upgrade-v7b builds and verifies the cache BEFORE the launcher swap,
post-verifies (pins, managed bytes, cache, a benign and a deny hook through the new launcher)
and rolls back on any failure.
Adversarial F7, F8, F11. Static checks plus functional runs of the driver as the invoking user.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
HARDEN = os.path.join(SCRIPTS, "harden-hook-env.sh")
WS2 = os.path.join(SCRIPTS, "install-second-workstation-core-guards.sh")
INSTALLER = os.path.join(SCRIPTS, "install-change-impact-gate.sh")


def _text(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def _var(text, name):
    m = re.search(r"(?ms)^%s='\n(.*?)\n'$" % re.escape(name), text)
    return m.group(1) if m else None


def _block(text, name):
    m = re.search(r"(?ms)^# BEGIN %s\n(.*?)^# END %s\n" % (name, name), text)
    return m.group(1) if m else None


def _fn(text, name):
    m = re.search(r"(?ms)^%s\(\) \{[^\n]*\n(.*?)^\}" % re.escape(name), text)
    return m.group(1) if m else ""


def _code(text):
    """The script without comment lines."""
    return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))


class SafeWrites(unittest.TestCase):
    def test_safeio_byte_identical_to_installer(self):
        want = _block(_text(INSTALLER), "SAFEIO")
        self.assertIsNotNone(want)
        for p in (HARDEN, WS2):
            self.assertEqual(_block(_text(p), "SAFEIO"), want, p)

    def test_safe_copy_identical_in_both(self):
        a, b = _var(_text(HARDEN), "SAFE_COPY_PY"), _var(_text(WS2), "SAFE_COPY_PY")
        self.assertIsNotNone(a)
        self.assertEqual(a, b)

    def test_no_raw_root_writes_left(self):
        for p in (HARDEN, WS2):
            code = _code(_text(p))
            self.assertNotIn(".tmp.$$", code, p)
            self.assertNotIn("install_file", code, p)
            self.assertNotIn("v7b_install", code, p)
            for m in re.finditer(r'/bin/cp ("[^"]+"|\S+) ("[^"]+"|\S+)', code):
                dst = m.group(2)
                self.assertTrue(dst.startswith(('"$STAGE', '"$T', '"$1', '"$2')),
                                "%s: cp into %s (use safe_copy)" % (os.path.basename(p), dst))
            for m in re.finditer(r"/usr/sbin/chown (?!-h)(?!-R)\S+ (.*)", code):
                self.assertNotIn("$GOV", m.group(1), "%s: chown on $GOV without -h" % p)
                self.assertNotIn("SETTINGS", m.group(1), "%s: chown on settings without -h" % p)

    def _copy(self, script, *args):
        t = _text(WS2)
        sh = "\n".join(['PY="/usr/bin/python3 -I"', "SAFEIO_PY='\n%s\n'" % _var(t, "SAFEIO_PY"),
                        "SAFE_COPY_PY='\n%s\n'" % _var(t, "SAFE_COPY_PY"),
                        '$PY -c "$SAFEIO_PY$SAFE_COPY_PY" ' + " ".join('"%s"' % a for a in args)]) + "\n"
        return subprocess.run(["/bin/bash", "-c", sh], capture_output=True, text=True, timeout=60, cwd="/")

    def test_safe_copy_driver(self):
        me, gid = str(os.getuid()), str(os.getgid())
        base = os.path.realpath(tempfile.mkdtemp(prefix="v7b-sc-"))
        try:
            src = os.path.join(base, "src.txt")
            with open(src, "w") as fh:
                fh.write("payload\n")
            os.chmod(src, 0o644)
            dst_dir = os.path.join(base, "dst")
            os.mkdir(dst_dir, 0o755)
            r = self._copy(None, src, me, os.path.join(dst_dir, "a"), "640", me, gid, me)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(oct(os.stat(os.path.join(dst_dir, "a")).st_mode & 0o777), "0o640")
            os.symlink(os.path.join(base, "victim"), os.path.join(dst_dir, "link"))
            r = self._copy(None, src, me, os.path.join(dst_dir, "link"), "644", me, gid, me)
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse(os.path.exists(os.path.join(base, "victim")), "never written through a symlink")
            r = self._copy(None, src, me, os.path.join(dst_dir, "b"), "644", me, gid, str(os.getuid() + 1))
            self.assertNotEqual(r.returncode, 0, "parent owner must match")
            self.assertIn("SAFE COPY REFUSED", r.stderr)
            os.symlink(dst_dir, os.path.join(base, "dirlink"))
            r = self._copy(None, src, me, os.path.join(base, "dirlink", "c"), "644", me, gid, me)
            self.assertNotEqual(r.returncode, 0, "a symlinked parent is refused")
        finally:
            shutil.rmtree(base, ignore_errors=True)


class UpgradeOrder(unittest.TestCase):
    def _check(self, path, extra_before_cache=()):
        body = _fn(_text(path), "upgrade_v7b")
        i_cache = body.find('governance_pycache.py" build "$LIB/pycache"')
        i_launcher = body.find('"$STAGE/verified_run.py" 0 "$LIB/verified_run.py"')
        i_managed = body.find('"$STAGE/managed-new.json" 0 "$MANAGED"')
        i_post = body.find("v7b_post_verify")
        self.assertTrue(0 <= i_cache < i_launcher < i_managed < i_post, (path, i_cache, i_launcher, i_managed, i_post))
        for snippet in extra_before_cache:
            self.assertTrue(0 <= body.find(snippet) < i_cache, (path, snippet))
        self.assertIn("v7b_rollback", body)
        rb = _fn(_text(path), "v7b_rollback")
        self.assertIn("managed-settings.json.pre-v7b.$ts", rb)
        self.assertIn("verified_run.py.pre-v7b.$ts", rb)
        pv = _fn(_text(path), "v7b_post_verify")
        for want in ("POST-VERIFY PASS", "permissionDecision", "/usr/bin/cmp -s", "governance_pycache.py\" verify"):
            self.assertIn(want, pv, (path, want))

    def test_harden(self):
        self._check(HARDEN)

    def test_second_workstation(self):
        self._check(WS2, ('"$STAGE/$f" 0 "$GOV/$f" 644 0 0 0',))
        rb = _fn(_text(WS2), "v7b_rollback")
        self.assertIn('"$BK/$f.pre-v7b.$ts"', rb, "second-workstation rollback restores or removes the shared modules")


class Operands(unittest.TestCase):
    def _run(self, path, *args):
        return subprocess.run(["/bin/sh", path] + list(args), capture_output=True, text=True, timeout=60,
                              env={"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")}, cwd="/")

    def test_extra_operands_refused(self):
        cases = [(HARDEN, ["--status", "x"]), (HARDEN, ["--revert", "x"]), (HARDEN, ["--check-v7b", SCRIPTS, "x"]),
                 (HARDEN, ["--upgrade-v7b", SCRIPTS, "x"]), (WS2, ["--status", "x"]), (WS2, ["--revert", "x"]),
                 (WS2, ["--check-v7b", "x"]), (WS2, ["--upgrade-v7b", "x"])]
        for path, args in cases:
            r = self._run(path, *args)
            self.assertEqual(r.returncode, 2, (os.path.basename(path), args, r.stderr[-200:]))
            self.assertIn("unexpected argument", r.stderr)


class SecondWorkstation(unittest.TestCase):
    def test_fresh_install_backs_up_and_revert_restores_shared(self):
        t = _text(WS2)
        self.assertIn("for f in $GUARDS $SHARED; do", t[t.index("# Backup"):])
        rev = t[t.index('if [ "${1:-}" = "--revert" ]; then'):]
        rev = rev[:rev.index("\nfi\n")]
        self.assertIn('if [ -f "$R/gov/$f" ]; then', rev)


class HardenRevertNotice(unittest.TestCase):
    def test_revert_says_what_it_removes(self):
        t = _text(HARDEN)
        rev = t[t.index('if [ "${1:-}" = "--revert" ]; then'):]
        self.assertIn("also removes the change-impact gate hooks and the V-7b PYTHONPYCACHEPREFIX pin", rev)


if __name__ == "__main__":
    unittest.main()
