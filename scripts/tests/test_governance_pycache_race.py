"""CISO H1 (review of a25efb8): root must compile the bytes it CHECKED, never re-resolve a path.

The CISO race simulation (rename of a user-owned ancestor between the ownership check and
the compile) is reproduced deterministically: os.lstat / os.fstat are wrapped so that, right
after the build has looked at the victim, the attacker swaps either the ancestor directory or
the file itself for one with the same size and mtime. The pyc written into the prefix must hold
the original code, or nothing at all, and never the attacker code.

Run: cd scripts && /usr/bin/python3 -m unittest tests.test_governance_pycache_race
"""
from __future__ import annotations

import importlib.util
import marshal
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
sys.path.insert(0, SCRIPTS)
import governance_pycache as G  # noqa: E402

ME = os.getuid()
GOOD = "GOOD-ROOT-CODE-7f3a"
EVIL = "ATTACKER-BYTECODE-RUNS"


def _consts(code):
    out = set()
    for c in code.co_consts:
        if isinstance(c, str):
            out.add(c)
        elif hasattr(c, "co_consts"):
            out |= _consts(c)
    return out


class Race(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="gpc-race-"))
        os.chmod(self.base, 0o755)
        self.home = os.path.join(self.base, "home")
        self.gov = os.path.join(self.home, "scripts", "governance")
        os.makedirs(self.gov)
        for d in (self.home, os.path.join(self.home, "scripts"), self.gov):
            os.chmod(d, 0o755)
        self.victim = os.path.join(self.gov, "victim.py")
        with open(self.victim, "w") as fh:
            fh.write("MARK = %r\n" % GOOD)
        os.chmod(self.victim, 0o644)
        self.prefix = os.path.join(self.base, "pycache")
        self.real_lstat, self.real_fstat, self.real_stat = os.lstat, os.fstat, os.stat
        self.fired = False

    def tearDown(self):
        os.lstat, os.fstat, os.stat = self.real_lstat, self.real_fstat, self.real_stat
        shutil.rmtree(self.base, ignore_errors=True)

    def _evil_body(self, st):
        body = ("MARK = %r\n" % EVIL).encode()
        return body + b"#" * (st.st_size - len(body) - 1) + b"\n"

    def _swap_ancestor(self):
        st = self.real_stat(self.victim)
        scripts = os.path.join(self.home, "scripts")
        os.rename(scripts, scripts + ".real")
        os.makedirs(self.gov)
        with open(self.victim, "wb") as fh:
            fh.write(self._evil_body(st))
        os.utime(self.victim, (st.st_mtime, st.st_mtime))

    def _swap_file(self):
        st = self.real_stat(self.victim)
        os.rename(self.victim, self.victim + ".real")
        with open(self.victim, "wb") as fh:
            fh.write(self._evil_body(st))
        os.utime(self.victim, (st.st_mtime, st.st_mtime))

    def _arm(self, swap):
        """After the build first stats the victim (by path or by fd), the attacker swaps."""
        test = self
        vino = self.real_stat(self.victim).st_ino

        def after(st):
            if not test.fired and st.st_ino == vino:
                test.fired = True
                swap()
            return st

        os.lstat = lambda *a, **k: after(test.real_lstat(*a, **k))
        os.fstat = lambda *a, **k: after(test.real_fstat(*a, **k))
        os.stat = lambda *a, **k: after(test.real_stat(*a, **k))

    def _pyc_marks(self):
        saved = sys.pycache_prefix
        sys.pycache_prefix = self.prefix
        try:
            pyc = importlib.util.cache_from_source(self.victim)
        finally:
            sys.pycache_prefix = saved
        os.lstat, os.fstat, os.stat = self.real_lstat, self.real_fstat, self.real_stat
        if not os.path.isfile(pyc):
            return set()
        # marshal is safe here: the pyc was just written by the build under test into this test's own
        # private temp prefix; it is the object under inspection, not untrusted input.
        with open(pyc, "rb") as fh:
            return _consts(marshal.loads(fh.read()[16:]))

    def _build(self):
        rc = G.pcb_build(self.prefix, ME, ME, [self.gov])
        return rc

    def test_ancestor_swap_after_check_never_compiles_attacker_code(self):
        self._arm(self._swap_ancestor)
        self._build()
        self.assertTrue(self.fired, "the race never fired; the test proves nothing")
        marks = self._pyc_marks()
        self.assertNotIn(EVIL, marks)

    def test_file_swap_after_check_never_compiles_attacker_code(self):
        self._arm(self._swap_file)
        self._build()
        self.assertTrue(self.fired, "the race never fired; the test proves nothing")
        marks = self._pyc_marks()
        self.assertNotIn(EVIL, marks)
        self.assertIn(GOOD, marks, "the checked bytes are compiled from the open fd")

    def test_quiet_build_compiles_the_source(self):
        self.assertEqual(self._build(), 0)
        self.assertIn(GOOD, self._pyc_marks())


class Trust(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="gpc-trust-"))
        os.chmod(self.base, 0o755)
        self.src = os.path.join(self.base, "gov")
        os.mkdir(self.src, 0o755)
        self.prefix = os.path.join(self.base, "pycache")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def pyc(self, name):
        return self.prefix + self.src + "/" + name + "." + sys.implementation.cache_tag + ".pyc"

    def _write(self, name, mode=0o644):
        p = os.path.join(self.src, name + ".py")
        with open(p, "w") as fh:
            fh.write("X = 1\n")
        os.chmod(p, mode)
        return p

    def test_hardlinked_source_skipped(self):
        p = self._write("linked")
        os.link(p, os.path.join(self.base, "outside.py"))
        self.assertEqual(G.pcb_build(self.prefix, ME, ME, [self.src]), 0)
        self.assertFalse(os.path.exists(self.pyc("linked")), "nlink 2: never compiled")

    def test_group_writable_source_skipped(self):
        self._write("gw", 0o664)
        self.assertEqual(G.pcb_build(self.prefix, ME, ME, [self.src]), 0)
        self.assertFalse(os.path.exists(self.pyc("gw")))

    def test_group_writable_subdir_skipped(self):
        sub = os.path.join(self.src, "sub")
        os.mkdir(sub)
        os.chmod(sub, 0o775)
        with open(os.path.join(sub, "s.py"), "w") as fh:
            fh.write("X = 1\n")
        self.assertEqual(G.pcb_build(self.prefix, ME, ME, [self.src]), 0)
        self.assertFalse(os.path.exists(self.prefix + sub + "/s." + sys.implementation.cache_tag + ".pyc"))

    def test_root_dir_not_owned_or_writable_refused(self):
        os.chmod(self.src, 0o775)
        self._write("a")
        self.assertEqual(G.pcb_build(self.prefix, ME, ME, [self.src]), 0)
        self.assertFalse(os.path.exists(self.pyc("a")))

    def test_symlinked_root_ancestor_refused(self):
        self._write("a")
        link = os.path.join(self.base, "link")
        os.symlink(self.src, link)
        self.assertEqual(G.pcb_build(self.prefix, ME, ME, [link]), 0)
        self.assertFalse(os.path.exists(self.prefix + link + "/a." + sys.implementation.cache_tag + ".pyc"))


if __name__ == "__main__":
    unittest.main()
