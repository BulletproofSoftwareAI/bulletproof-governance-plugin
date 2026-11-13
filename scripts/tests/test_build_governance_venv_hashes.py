"""scripts/build-governance-venv.sh installs only pinned, hash-checked packages.

The venv it builds is root-owned and runs both PreToolUse hooks on every tool call. It
used to be filled with `pip install --upgrade pip` and five bare package names, so
whatever the index served that day became root-owned hook code (triage row 29).

The script is never run as shipped here: a copy with its three host constants pointed
into a temporary directory runs against a stub interpreter that records every pip
command line and installs nothing. No sudo, no network, no /usr/local.
"""
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
SCRIPT = os.path.join(SCRIPTS, "build-governance-venv.sh")
REQS_NAME = "governance-venv-requirements.txt"
REQS = os.path.join(SCRIPTS, REQS_NAME)

# What the script's own VERIFY step imports, plus pip itself (the script upgrades it).
NEEDED = {"qdrant-client", "httpx", "pyyaml", "numpy", "urllib3", "pip"}

STUB_SYS_PY = """#!/bin/bash
# Stands in for /usr/bin/python3: `-m venv DIR` makes DIR/bin/python, a recorder.
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
    mkdir -p "$3/bin" "$3/lib"
    cp "%(recorder)s" "$3/bin/python"
    exit 0
fi
echo "stub system python: unexpected arguments: $*" >&2
exit 97
"""

STUB_VENV_PY = """#!/bin/bash
# Stands in for the venv interpreter: one line per call, arguments tab-separated.
( IFS=$'\\t'; printf '%%s\\n' "$*" ) >> "%(log)s"
exit 0
"""

STUB_LOGGED = """#!/bin/bash
echo "%(name)s $*" >> "%(log)s"
exit 0
"""


def _executable(path, text):
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _requirements(path):
    """{name: (version, [sha256, ...])} for every requirement in a pip requirements file."""
    with open(path) as fh:
        text = fh.read().replace("\\\n", " ")
    out = {}
    for line in text.splitlines():
        line = line.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9._-]+)==([^\s;]+)((?:\s+--hash=sha256:[0-9a-f]{64})*)$", line)
        if m is None:
            raise AssertionError("not a pinned, hashed requirement: %r" % line[:120])
        name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
        out[name] = (m.group(2), re.findall(r"--hash=sha256:([0-9a-f]{64})", m.group(3)))
    return out


class BuildVenvInstallsHashedPins(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.venv = os.path.join(self.tmp, "governance-venv")
        self.pip_log = os.path.join(self.tmp, "venv-python.log")
        self.other_log = os.path.join(self.tmp, "other.log")
        scripts = os.path.join(self.tmp, "checkout", "scripts")
        bin_dir = os.path.join(self.tmp, "bin")
        os.makedirs(scripts)
        os.makedirs(bin_dir)

        recorder = os.path.join(self.tmp, "recorder")
        _executable(recorder, STUB_VENV_PY % {"log": self.pip_log})
        sys_py = os.path.join(self.tmp, "system-python3")
        _executable(sys_py, STUB_SYS_PY % {"recorder": recorder})
        # chown to root:wheel cannot succeed in a test; sudo must never be reached.
        for name in ("chown", "sudo"):
            _executable(os.path.join(bin_dir, name),
                        STUB_LOGGED % {"name": name, "log": self.other_log})

        with open(SCRIPT) as fh:
            text = fh.read()
        # Point the host constants into the temporary directory. Each must be replaced
        # exactly once, or this test would run the build against the real paths.
        for var, value in (("HOME_DIR", os.path.join(self.tmp, "home")),
                           ("VENV", self.venv), ("SYS_PY", sys_py)):
            text, n = re.subn(r'(?m)^%s="[^"\n]*"$' % var, '%s="%s"' % (var, value), text)
            self.assertEqual(n, 1, "host constant %s not found exactly once" % var)
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotIn("/usr/local/governance-venv", code)
        self.script = os.path.join(scripts, "build-governance-venv.sh")
        with open(self.script, "w") as fh:
            fh.write(text)
        if os.path.exists(REQS):
            shutil.copy(REQS, os.path.join(scripts, REQS_NAME))
        self.reqs_copy = os.path.join(scripts, REQS_NAME)
        self.env = {"HOME": os.path.join(self.tmp, "home"), "LANG": "C",
                    "PATH": bin_dir + ":/usr/bin:/bin:/usr/sbin:/sbin"}

    def run_script(self):
        # Run by relative path from an unrelated working directory.
        r = subprocess.run(["/bin/bash", os.path.join("checkout", "scripts",
                                                      "build-governance-venv.sh")],
                           cwd=self.tmp, env=self.env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
        return r.returncode, r.stdout + r.stderr

    def pip_installs(self):
        if not os.path.exists(self.pip_log):
            return []
        with open(self.pip_log) as fh:
            calls = [ln.rstrip("\n").split("\t") for ln in fh]
        return [c[3:] for c in calls if c[:3] == ["-m", "pip", "install"]]

    def test_every_pip_install_requires_hashes(self):
        rc, out = self.run_script()
        # The skeleton has no hook wrappers, so the script stops at step 4, after the
        # installs and the ownership change: reaching that line means both ran.
        self.assertIn("missing wrapper:", out)
        self.assertEqual(rc, 1, out)
        installs = self.pip_installs()
        self.assertTrue(installs, "the script ran no pip install:\n" + out)
        for args in installs:
            self.assertIn("--require-hashes", args, "pip install without --require-hashes: %r" % args)
            # Nothing is named on the command line: every requirement comes from the file.
            rest = [a for a in args if a not in ("--quiet", "--require-hashes")]
            self.assertEqual(rest, ["-r", self.reqs_copy],
                             "pip install takes requirements from the command line: %r" % args)

    def test_requirements_file_is_pinned_hashed_and_complete(self):
        self.assertTrue(os.path.isfile(REQS), "no %s beside the script" % REQS_NAME)
        reqs = _requirements(REQS)
        for name, (version, hashes) in sorted(reqs.items()):
            self.assertTrue(hashes, "%s==%s carries no sha256" % (name, version))
        self.assertEqual(NEEDED - set(reqs), set(), "packages the venv needs are not pinned")
        # System Python links LibreSSL 2.8.3; the script holds urllib3 below 2 for it.
        self.assertEqual(reqs["urllib3"][0].split(".")[0], "1", reqs["urllib3"][0])

    def test_missing_requirements_file_stops_before_the_venv_is_built(self):
        if os.path.exists(self.reqs_copy):
            os.remove(self.reqs_copy)
        rc, out = self.run_script()
        self.assertNotEqual(rc, 0, out)
        self.assertIn(REQS_NAME, out)
        self.assertEqual(self.pip_installs(), [])
        self.assertFalse(os.path.exists(self.venv), "a venv was built with nothing to install")


if __name__ == "__main__":
    unittest.main()
