"""V-7b: governance_pycache.py (root-owned bytecode cache) and the PYTHONPYCACHEPREFIX managed pin.

Run: cd scripts/tests && /usr/bin/python3 -m unittest -v test_governance_pycache
Every case works in a temp dir as the invoking user (uids are injected).
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
sys.path.insert(0, SCRIPTS)
import governance_pycache as G  # noqa: E402
import hook_env_wrap as W  # noqa: E402
import verified_run as V  # noqa: E402

PY = "/usr/bin/python3"
ME = os.getuid()


def _py_fact(expr):
    """EXPR evaluated by PY, the interpreter the hooks and governance_pycache.py run under.

    The suite may run under another interpreter (pytest in a venv); the pyc names and the stdlib
    path it checks belong to PY, not to the interpreter running the tests."""
    return subprocess.run([PY, "-I", "-c", "import sys, sysconfig; print(%s)" % expr],
                          capture_output=True, text=True, check=True, cwd="/").stdout.strip()


TAG = _py_fact("sys.implementation.cache_tag")
PY_STDLIB = _py_fact('sysconfig.get_paths()["stdlib"]')


def run(*args):
    return subprocess.run([PY, "-I", os.path.join(SCRIPTS, "governance_pycache.py")] + list(args),
                          capture_output=True, text=True, cwd="/")


class Build(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="gpc-"))
        os.chmod(self.base, 0o755)
        self.src = os.path.join(self.base, "gov")
        os.makedirs(os.path.join(self.src, "_vendor"))
        for rel in ("a.py", "_vendor/b.py"):
            with open(os.path.join(self.src, rel), "w") as fh:
                fh.write("X = %r\n" % rel)
        self.prefix = os.path.join(self.base, "pycache")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def pyc_path(self, rel):
        d, f = os.path.split(os.path.join(self.src, rel))
        return self.prefix + d + "/" + f[:-3] + "." + TAG + ".pyc"

    def test_build_mirrors_sources_under_prefix(self):
        r = run("build", self.prefix, str(ME), str(ME), self.src)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("compiled=2", r.stdout)
        for rel in ("a.py", "_vendor/b.py"):
            p = self.pyc_path(rel)
            self.assertTrue(os.path.isfile(p), p)
            self.assertFalse(os.lstat(p).st_mode & 0o022)
        self.assertFalse(os.path.exists(os.path.join(self.src, "__pycache__")), "nothing written next to sources")
        r = run("build", self.prefix, str(ME), str(ME), self.src)
        self.assertIn("compiled=0 current=2", r.stdout)

    def test_sources_not_owned_by_src_uid_are_never_compiled(self):
        r = run("build", self.prefix, str(ME), str(ME + 1), self.src)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("compiled=0", r.stdout)
        # H1: the root dir itself is not owned by src_uid, so nothing under it is even opened.
        self.assertIn("PYCACHE ROOT SKIPPED: %s is owned by uid %d" % (self.src, ME), r.stdout)

    def test_symlinks_not_followed(self):
        other = os.path.join(self.base, "other")
        os.mkdir(other)
        with open(os.path.join(other, "c.py"), "w") as fh:
            fh.write("C = 1\n")
        os.symlink(other, os.path.join(self.src, "linkdir"))
        os.symlink(os.path.join(other, "c.py"), os.path.join(self.src, "linkfile.py"))
        r = run("build", self.prefix, str(ME), str(ME), self.src)
        self.assertIn("compiled=2", r.stdout)
        self.assertIn("skipped_not_owned=1", r.stdout)  # the symlinked file
        self.assertFalse(os.path.exists(self.prefix + other), "symlinked dir was walked")

    def test_prefix_refusals(self):
        os.chmod(self.base, 0o777)
        r = run("build", self.prefix, str(ME), str(ME), self.src)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REFUSED", r.stdout)
        os.chmod(self.base, 0o755)
        os.symlink(self.src, self.prefix)
        r = run("build", self.prefix, str(ME), str(ME), self.src)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REFUSED", r.stdout)  # realpath or lstat check, whichever trips first

    def test_planted_symlink_inside_prefix_removed_and_modes_fixed(self):
        run("build", self.prefix, str(ME), str(ME), self.src)
        evil = self.prefix + "/evil.pyc"
        os.symlink("/etc/hosts", evil)
        p = self.pyc_path("a.py")
        os.chmod(p, 0o666)
        r = run("build", self.prefix, str(ME), str(ME), self.src)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertFalse(os.path.lexists(evil))
        self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode) & 0o022, 0)

    def test_verify_pass_then_stale(self):
        run("build", self.prefix, str(ME), str(ME), self.src)
        files = [os.path.join(self.src, "a.py"), os.path.join(self.src, "_vendor/b.py")]
        r = run("verify", self.prefix, str(ME), *files)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.count("PASS pyc"), 2)
        st = os.stat(files[0])
        os.utime(files[0], (st.st_atime, st.st_mtime + 7))
        r = run("verify", self.prefix, str(ME), *files)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("FAIL pyc", r.stdout)

    def test_hook_interpreter_reads_the_prefix_pyc(self):
        run("build", self.prefix, str(ME), str(ME), self.src)
        os.chmod(self.prefix, 0o555)  # like root-owned: the hook cannot write here
        try:
            r = subprocess.run([PY, "-s", "-X", "pycache_prefix=" + self.prefix, "-v", "-c",
                                "import sys; sys.path.insert(0, %r); import a" % self.src],
                               capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "HOME": self.base},
                               cwd="/")
            self.assertIn("# %s matches %s" % (self.pyc_path("a.py"), os.path.join(self.src, "a.py")), r.stderr)
        finally:
            os.chmod(self.prefix, 0o755)

    def test_stdlib_root_resolves_from_the_interpreter(self):
        stdlib = sysconfig.get_paths()["stdlib"]
        self.assertEqual(G.pcb_roots("@stdlib"), [stdlib])
        self.assertEqual(G.pcb_roots("/x/y"), ["/x/y"])
        self.assertIn("test", G.PCB_SKIP_DIRS)
        base = os.path.realpath(tempfile.mkdtemp(prefix="gpc-std-"))
        try:
            os.chmod(base, 0o755)
            prefix = os.path.join(base, "pycache")
            r = run("build", prefix, str(ME), "0", "@stdlib")
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertRegex(r.stdout, r"compiled=[1-9][0-9]{2,} ")
            pyc = prefix + PY_STDLIB + "/os." + TAG + ".pyc"
            self.assertTrue(os.path.isfile(pyc), pyc)
            self.assertFalse(os.path.exists(prefix + PY_STDLIB + "/test"), "test dirs are skipped")
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_block_markers_and_no_single_quote(self):
        with open(os.path.join(SCRIPTS, "governance_pycache.py")) as fh:
            text = fh.read()
        block = text.split("\n# BEGIN PYCACHEBUILD\n", 1)[1].split("# END PYCACHEBUILD\n", 1)[0]
        self.assertNotIn("'", block)


class ManagedPin(unittest.TestCase):
    def test_pycache_prefix_pinned_to_root_dir(self):
        self.assertEqual(W.ENV_PINS["PYTHONPYCACHEPREFIX"], V.PYCACHE_PREFIX)
        empty = [k for k, v in W.ENV_PINS.items() if v != ""]
        self.assertEqual(empty, ["PYTHONPYCACHEPREFIX"], "only this pin carries a value")

    def test_transform_and_validate_accept_the_valued_pin(self):
        prof = W.Profile(501, "/Users/alice", "alice", "/var/folders/x/T/", {})
        doc = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": W.OLD_GUARD % 501 + "/usr/bin/true"}]}]}}
        new = W.transform_settings(doc, prof)
        self.assertEqual(new["env"]["PYTHONPYCACHEPREFIX"], V.PYCACHE_PREFIX)
        W.validate_transform(doc, new, prof)
        bad = dict(new, env=dict(new["env"], PYTHONPYCACHEPREFIX=""))
        with self.assertRaises(AssertionError):
            W.validate_transform(doc, bad, prof)


class PinUpgradeHardening(unittest.TestCase):
    """Adversarial F4, QA H-2/H-3 (review of a25efb8)."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="gpc-pinh-"))
        prof = W.Profile(501, "/Users/alice", "alice", "/var/folders/x/T/", {})
        old = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": W.OLD_GUARD % 501 + "/usr/bin/true"}]}]}}
        self.doc = W.transform_settings(old, prof)
        self.src = os.path.join(self.d, "in.json")
        self.out = os.path.join(self.d, "out.json")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def _run(self, *extra):
        return subprocess.run([PY, "-I", os.path.join(SCRIPTS, "hook_env_wrap.py"), "--pin-upgrade", self.src,
                               self.out] + list(extra), capture_output=True, text=True, cwd="/")

    def test_duplicate_keys_refused(self):
        import json
        text = json.dumps(self.doc)
        text = text[:-1] + ', "env": {"X_DUP": "1"}}'
        with open(self.src, "w") as fh:
            fh.write(text)
        r = self._run()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("duplicate key", r.stderr)
        self.assertFalse(os.path.exists(self.out), "no output on refusal")

    def test_invariant_is_not_an_assert(self):
        import inspect
        self.assertNotIn("assert ", inspect.getsource(W.pin_upgrade))

    def test_missing_input_is_a_refusal_not_a_traceback(self):
        r = self._run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("PIN UPGRADE REFUSED", r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_existing_output_refused_cleanly(self):
        import json
        with open(self.src, "w") as fh:
            json.dump(self.doc, fh)
        with open(self.out, "w") as fh:
            fh.write("keep")
        r = self._run()
        self.assertEqual(r.returncode, 1)
        self.assertIn("PIN UPGRADE REFUSED", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        with open(self.out) as fh:
            self.assertEqual(fh.read(), "keep")

    def test_failed_write_leaves_no_partial_file(self):
        import json
        with open(self.src, "w") as fh:
            json.dump(self.doc, fh)
        real = W.json.dump

        def boom(obj, fh, **kw):
            fh.write("{partial")
            raise OSError("disk full")
        W.json.dump = boom
        try:
            rc = W.main(["--pin-upgrade", self.src, self.out])
        finally:
            W.json.dump = real
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(self.out), "the partial output was removed")


class PinUpgrade(unittest.TestCase):
    """--pin-upgrade: the V-7b managed-env change for already-hardened hosts (primary and second workstation)."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="gpc-pin-")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def _doc(self):
        prof = W.Profile(501, "/Users/alice", "alice", "/var/folders/x/T/", {})
        old = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": W.OLD_GUARD % 501 + "/usr/bin/true"}]}]}}
        new = W.transform_settings(old, prof)
        new["env"]["PYTHONPYCACHEPREFIX"] = ""   # the pre-V-7b state: empty or absent
        return new

    def _cli(self, doc):
        import json
        src = os.path.join(self.d, "in.json")
        out = os.path.join(self.d, "out.json")
        with open(src, "w") as fh:
            json.dump(doc, fh)
        if os.path.exists(out):
            os.unlink(out)
        r = subprocess.run([PY, "-I", os.path.join(SCRIPTS, "hook_env_wrap.py"), "--pin-upgrade", src, out],
                           capture_output=True, text=True, cwd="/")
        got = None
        if os.path.exists(out):
            with open(out) as fh:
                got = json.load(fh)
        return r, got

    def test_adds_only_the_prefix_pin(self):
        doc = self._doc()
        r, got = self._cli(doc)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(got["env"]["PYTHONPYCACHEPREFIX"], V.PYCACHE_PREFIX)
        doc["env"]["PYTHONPYCACHEPREFIX"] = V.PYCACHE_PREFIX
        self.assertEqual(got, doc, "nothing else changes")
        del doc["env"]["PYTHONPYCACHEPREFIX"]
        r, got = self._cli(doc)
        self.assertEqual(got["env"]["PYTHONPYCACHEPREFIX"], V.PYCACHE_PREFIX, "absent key is added")

    def test_output_is_owner_only(self):
        """The staged file is read back by the installer, which sets the installed mode itself."""
        r, _ = self._cli(self._doc())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.d, "out.json")).st_mode), 0o600)

    def test_idempotent(self):
        doc = self._doc()
        doc["env"]["PYTHONPYCACHEPREFIX"] = V.PYCACHE_PREFIX
        r, got = self._cli(doc)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(got, doc)

    def test_refuses_unhardened_or_odd_documents(self):
        doc = self._doc()
        doc["hooks"]["Stop"][0]["hooks"][0]["command"] = W.OLD_GUARD % 501 + "/usr/bin/true"
        r, got = self._cli(doc)
        self.assertNotEqual(r.returncode, 0, "old-form commands: run the full harden pass instead")
        self.assertIsNone(got)
        doc = self._doc()
        doc["env"]["PYTHONPYCACHEPREFIX"] = "/tmp/elsewhere"
        r, got = self._cli(doc)
        self.assertNotEqual(r.returncode, 0, "an unexpected existing value is refused, not silently replaced")
        doc = self._doc()
        doc["env"]["BASH_ENV"] = "/tmp/x"
        r, got = self._cli(doc)
        self.assertNotEqual(r.returncode, 0, "missing or altered empty pins are refused")


if __name__ == "__main__":
    unittest.main()
