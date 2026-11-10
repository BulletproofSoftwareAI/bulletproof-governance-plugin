"""V-7b: verified_run.py pins the bytecode cache to a root-owned prefix.

Why: Apple's /usr/bin/python3 sets
sys.pycache_prefix to $HOME/Library/Caches/com.apple.python unless -I/-E is given. The
launcher runs Python hooks with -s, and the hook command pins HOME=/Users/alice, so
every governance hook read bytecode from a user-writable directory. A pyc planted
there with the source's mtime and size in its header ran instead of the root-owned source.

The launcher now gives every child PYTHONPYCACHEPREFIX=/usr/local/governance-lib/pycache
(dropping inherited values), and runs /usr/bin/python3 targets with
-s -X pycache_prefix=/usr/local/governance-lib/pycache.

Run: cd scripts/tests && /usr/bin/python3 -m unittest -v test_verified_run_pycache
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
sys.path.insert(0, SCRIPTS)
import verified_run as V  # noqa: E402

PREFIX = "/usr/local/governance-lib/pycache"
PY = "/usr/bin/python3"


def _py_fact(expr):
    """EXPR evaluated by PY. The forged pyc and the user site must match the interpreter that reads
    them (PY), not the one running the suite (pytest may run it from a venv of another version)."""
    return subprocess.run([PY, "-I", "-c", "import importlib.util, sys; print(%s)" % expr],
                          capture_output=True, text=True, check=True, cwd="/").stdout.strip()


PY_TAG = _py_fact("sys.implementation.cache_tag")
PY_MAGIC = bytes.fromhex(_py_fact("importlib.util.MAGIC_NUMBER.hex()"))


def _plant(base):
    """A trusted module plus a forged pyc for it in a fake $HOME Apple cache. Returns (src_dir, fake_home)."""
    src_dir = os.path.join(base, "trusted")
    fake_home = os.path.join(base, "fakehome")
    os.makedirs(src_dir)
    src = os.path.join(src_dir, "probe_mod.py")
    with open(src, "w") as fh:
        fh.write("RESULT = 'trusted source ran'\n")
    st = os.stat(src)
    pyc = os.path.join(fake_home, "Library", "Caches", "com.apple.python") + src_dir + \
        "/probe_mod.%s.pyc" % PY_TAG
    os.makedirs(os.path.dirname(pyc))
    head = PY_MAGIC + (0).to_bytes(4, "little") \
        + (int(st.st_mtime) & 0xFFFFFFFF).to_bytes(4, "little") + (st.st_size & 0xFFFFFFFF).to_bytes(4, "little")
    # The code object is marshalled by PY: marshal's code format is version-specific.
    body = subprocess.run([PY, "-I", "-c", "import marshal, sys; sys.stdout.buffer.write(marshal.dumps("
                           "compile(\"RESULT = 'PLANTED BYTECODE RAN'\\n\", sys.argv[1], 'exec')))", src],
                          capture_output=True, check=True, cwd="/").stdout
    with open(pyc, "wb") as fh:
        fh.write(head + body)
    return src_dir, fake_home


def _target(base, src_dir):
    t = os.path.join(base, "target.py")
    with open(t, "w") as fh:
        fh.write("import sys\nsys.path.insert(0, %r)\nimport probe_mod\nprint(probe_mod.RESULT)\n"
                 "print('PREFIX=' + repr(sys.pycache_prefix))\n" % src_dir)
    return t


class PycachePrefix(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="vr-pyc-"))

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def test_constant(self):
        self.assertEqual(V.PYCACHE_PREFIX, PREFIX)

    def test_python_argv_pins_prefix(self):
        self.assertEqual(V.build_argv(PY, "/x/y.py", ["--pre"]),
                         [PY, "-s", "-X", "pycache_prefix=" + PREFIX, "/x/y.py", "--pre"])
        self.assertEqual(V.build_argv("/bin/bash", "/x/y.sh", ["a"]), ["/bin/bash", "/x/y.sh", "a"])

    def test_child_env_sets_prefix_and_drops_inherited(self):
        env = V.clean_child_env({"HOME": "/h", "PYTHONPYCACHEPREFIX": "/tmp/evil",
                                 "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(env, {"HOME": "/h", "PYTHONPYCACHEPREFIX": PREFIX, "PYTHONNOUSERSITE": "1"})
        self.assertEqual(V.clean_child_env({})["PYTHONPYCACHEPREFIX"], PREFIX)

    def test_planted_pyc_in_home_cache_does_not_run(self):
        """Regression for the pyc_poc: the launcher's real argv and env never read $HOME's cache."""
        src_dir, fake_home = _plant(self.base)
        t = _target(self.base, src_dir)
        env = V.clean_child_env({"HOME": fake_home, "PATH": "/usr/bin:/bin"})
        r = subprocess.run(V.build_argv(PY, t, []), capture_output=True, text=True, env=env, cwd="/")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("trusted source ran", r.stdout)
        self.assertNotIn("PLANTED", r.stdout)
        self.assertIn("PREFIX=%r" % PREFIX, r.stdout)

    @unittest.skipUnless(sys.platform == "darwin",
                         "the hole is Apple's /usr/bin/python3 reading bytecode from "
                         "$HOME/Library/Caches/com.apple.python; no other Python has that default")
    def test_control_old_argv_runs_planted_pyc(self):
        """Negative control: -s alone with HOME set runs the forged bytecode (the hole)."""
        src_dir, fake_home = _plant(self.base)
        t = _target(self.base, src_dir)
        r = subprocess.run([PY, "-s", t], capture_output=True, text=True,
                           env={"HOME": fake_home, "PATH": "/usr/bin:/bin"}, cwd="/")
        self.assertIn("PLANTED BYTECODE RAN", r.stdout, "control precondition failed; the test proves nothing")

    def test_bash_target_python_children_inherit_prefix(self):
        """memory-first-gate.sh and block_manual_memory_writes.sh call python3 internally."""
        src_dir, fake_home = _plant(self.base)
        sh = os.path.join(self.base, "t.sh")
        with open(sh, "w") as fh:
            fh.write("/usr/bin/python3 -c \"import sys; sys.path.insert(0, '%s'); import probe_mod; "
                     "print(probe_mod.RESULT); print(sys.pycache_prefix)\"\n" % src_dir)
        env = V.clean_child_env({"HOME": fake_home, "PATH": "/usr/bin:/bin"})
        r = subprocess.run(V.build_argv("/bin/bash", sh, []), capture_output=True, text=True, env=env, cwd="/")
        self.assertIn("trusted source ran", r.stdout, r.stderr)
        self.assertIn(PREFIX, r.stdout)



class NoUserSite(unittest.TestCase):
    """CISO M2 (review of a25efb8): a bash hook that calls python3 without -s must not load the
    user-writable user site (usercustomize.py). The launcher pins PYTHONNOUSERSITE=1."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="vr-usersite-"))
        self.home = os.path.join(self.base, "home")
        # PY's user site under this HOME (~/Library/Python/3.9/lib/python/site-packages for Apple's).
        site = subprocess.run([PY, "-I", "-c", "import site; print(site.getusersitepackages())"],
                              capture_output=True, text=True, check=True, cwd="/",
                              env={"HOME": self.home}).stdout.strip()
        self.assertTrue(site.startswith(self.home + "/"), site)
        os.makedirs(site)
        with open(os.path.join(site, "usercustomize.py"), "w") as fh:
            fh.write("print('USERSITE RAN')\n")
        self.sh = os.path.join(self.base, "t.sh")
        with open(self.sh, "w") as fh:
            fh.write("/usr/bin/python3 -c pass\n")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def test_env_pins_nousersite(self):
        env = V.clean_child_env({"PYTHONNOUSERSITE": "", "HOME": "/x"})
        self.assertEqual(env.get("PYTHONNOUSERSITE"), "1")

    def test_bash_child_python_skips_usercustomize(self):
        env = V.clean_child_env({"HOME": self.home, "PATH": "/usr/bin:/bin"})
        r = subprocess.run(V.build_argv("/bin/bash", self.sh, []), capture_output=True, text=True, env=env, cwd="/")
        self.assertNotIn("USERSITE RAN", r.stdout + r.stderr)

    def test_control_without_pin_runs_usercustomize(self):
        r = subprocess.run(["/bin/bash", self.sh], capture_output=True, text=True, cwd="/",
                           env={"HOME": self.home, "PATH": "/usr/bin:/bin"})
        self.assertIn("USERSITE RAN", r.stdout, "control precondition failed; the test proves nothing")


if __name__ == "__main__":
    unittest.main()
