"""scripts/build-governance-venv.sh installs only pinned, hash-checked packages.

The venv it builds is root-owned and runs both PreToolUse hooks on every tool call. It
used to be filled with `pip install --upgrade pip` and five bare package names, so
whatever the index served that day became root-owned hook code (triage row 29).

The build is never run as shipped here: a copy with its three host constants pointed
into a temporary directory runs against a stub interpreter that records every pip
command line and installs nothing. No sudo, no network, no /usr/local. The copy skips the
base-interpreter ownership walk (a stub in a temporary directory can never pass it); that
walk is tested on the unmodified script through `--check-base`, which changes nothing and
needs no root.

The base interpreter picks the pinned package set: 3.9 (the default, /usr/bin/python3)
installs governance-venv-requirements.txt, 3.12 governance-venv-requirements-py312.txt,
and any other version is refused. A base that is not root-owned all the way down from /
is refused before it is executed, because a sitecustomize.py planted beside it would run
inside the gate.
"""
import os
import pwd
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
REQS312_NAME = "governance-venv-requirements-py312.txt"
REQS312 = os.path.join(SCRIPTS, REQS312_NAME)
VERSION_TO_REQS = {"3.9": REQS_NAME, "3.12": REQS312_NAME}

# What the script's own VERIFY step imports, plus pip itself (the script upgrades it).
NEEDED = {"qdrant-client", "httpx", "pyyaml", "numpy", "urllib3", "pip"}

STUB_SYS_PY = """#!/bin/bash
# Stands in for the base interpreter: `-I -c ...` (the version query) prints its
# major.minor; `-m venv DIR` makes DIR/bin/python, a recorder.
if [ "$1" = "-I" ] && [ "$2" = "-c" ]; then
    echo "%(version)s"
    exit 0
fi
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


def _python_version(python):
    """major.minor that PYTHON reports, or None if it cannot be run."""
    try:
        r = subprocess.run([python, "-I", "-c", 'import sys; print("%d.%d" % sys.version_info[:2])'],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=60)
    except OSError:
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _first_unsafe(path):
    """(node, reason) for the first node from / down to PATH that the script must refuse,
    or None. An independent restatement of the rule: owned by uid 0, not group- or
    other-writable, symlinks followed."""
    nodes, cur = ["/"], ""
    for part in path.strip("/").split("/"):
        if part:
            cur += "/" + part
            nodes.append(cur)
    for node in nodes:
        try:
            st = os.stat(node)
        except OSError:
            return node, "does not exist"
        if st.st_uid != 0:
            return node, "is not owned by root (uid 0)"
        if st.st_mode & 0o022:
            return node, "is group- or other-writable"
    return None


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

        self.recorder = os.path.join(self.tmp, "recorder")
        _executable(self.recorder, STUB_VENV_PY % {"log": self.pip_log})
        self.sys_py = sys_py = os.path.join(self.tmp, "system-python3")
        self.stub_version("3.9")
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
        # The stub lives in a user-owned temporary directory, so the ownership walk would
        # refuse it; skip that walk in this copy only (CheckBase tests it, unmodified).
        text, n = re.subn(r'(?m)^validate_base$',
                          'BASE_REAL="$BASE"  # test copy: ownership walk skipped', text)
        self.assertEqual(n, 1, "validate_base call not found exactly once")
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotIn("/usr/local/governance-venv", code)
        self.script = os.path.join(scripts, "build-governance-venv.sh")
        with open(self.script, "w") as fh:
            fh.write(text)
        for src, name in ((REQS, REQS_NAME), (REQS312, REQS312_NAME)):
            if os.path.exists(src):
                shutil.copy(src, os.path.join(scripts, name))
        self.reqs_copy = os.path.join(scripts, REQS_NAME)
        self.reqs312_copy = os.path.join(scripts, REQS312_NAME)
        self.env = {"HOME": os.path.join(self.tmp, "home"), "LANG": "C",
                    "PATH": bin_dir + ":/usr/bin:/bin:/usr/sbin:/sbin"}

    def stub_version(self, version):
        _executable(self.sys_py, STUB_SYS_PY % {"recorder": self.recorder, "version": version})

    def run_script(self, *args):
        # Run by relative path from an unrelated working directory.
        r = subprocess.run(["/bin/bash", os.path.join("checkout", "scripts",
                                                      "build-governance-venv.sh")] + list(args),
                           cwd=self.tmp, env=self.env, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
        return r.returncode, r.stdout + r.stderr

    def pip_installs(self):
        if not os.path.exists(self.pip_log):
            return []
        with open(self.pip_log) as fh:
            calls = [ln.rstrip("\n").split("\t") for ln in fh]
        return [c[3:] for c in calls if c[:3] == ["-m", "pip", "install"]]

    def assert_installs_only(self, reqs_file):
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
            self.assertEqual(rest, ["-r", reqs_file],
                             "pip install takes requirements from the command line: %r" % args)

    def test_every_pip_install_requires_hashes(self):
        self.assert_installs_only(self.reqs_copy)

    def test_python312_base_installs_the_py312_set(self):
        self.stub_version("3.12")
        self.assert_installs_only(self.reqs312_copy)

    def test_unsupported_base_version_stops_before_the_venv_is_built(self):
        self.stub_version("3.11")
        rc, out = self.run_script()
        self.assertEqual(rc, 1, out)
        self.assertIn("Python 3.11 has no pinned package set", out)
        self.assertEqual(self.pip_installs(), [])
        self.assertFalse(os.path.exists(self.venv), "a venv was built for an unsupported base")

    def assert_pinned_hashed_and_complete(self, path):
        self.assertTrue(os.path.isfile(path), "no %s beside the script" % os.path.basename(path))
        reqs = _requirements(path)
        for name, (version, hashes) in sorted(reqs.items()):
            self.assertTrue(hashes, "%s==%s carries no sha256" % (name, version))
        self.assertEqual(NEEDED - set(reqs), set(), "packages the venv needs are not pinned")
        return reqs

    def test_requirements_file_is_pinned_hashed_and_complete(self):
        reqs = self.assert_pinned_hashed_and_complete(REQS)
        # System Python links LibreSSL 2.8.3; the script holds urllib3 below 2 for it.
        self.assertEqual(reqs["urllib3"][0].split(".")[0], "1", reqs["urllib3"][0])

    def test_py312_requirements_file_is_pinned_hashed_and_complete(self):
        reqs = self.assert_pinned_hashed_and_complete(REQS312)
        # The reason for the 3.12 base: a qdrant-client newer than the 3.9 ceiling (1.16.x).
        major, minor = (int(x) for x in reqs["qdrant-client"][0].split(".")[:2])
        self.assertGreaterEqual((major, minor), (1, 17), reqs["qdrant-client"][0])
        with open(REQS312) as fh:
            header = fh.read().split("\n\n")[0]
        # The header carries the exact command the file was resolved with.
        self.assertIn("--python-version 3.12", header)
        self.assertIn("--generate-hashes", header)

    def test_missing_requirements_file_stops_before_the_venv_is_built(self):
        for version, reqs_copy in (("3.9", self.reqs_copy), ("3.12", self.reqs312_copy)):
            with self.subTest(version=version):
                self.stub_version(version)
                saved = reqs_copy + ".saved"
                os.rename(reqs_copy, saved)
                try:
                    rc, out = self.run_script()
                finally:
                    os.rename(saved, reqs_copy)
                self.assertNotEqual(rc, 0, out)
                self.assertIn(os.path.basename(reqs_copy), out)
                self.assertEqual(self.pip_installs(), [])
                self.assertFalse(os.path.exists(self.venv), "a venv was built with nothing to install")


class CheckBase(unittest.TestCase):
    """`--check-base PATH` on the unmodified script: the ownership walk and the version
    selection only. It never needs root and must change nothing."""

    def check_base(self, path):
        r = subprocess.run(["/bin/bash", SCRIPT, "--check-base", path],
                           env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"},
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=120)
        return r.returncode, r.stdout + r.stderr

    def stub_python(self, directory):
        """An interpreter that would be accepted as 3.12 if it were ever run; it leaves a
        marker when it runs, so a refusal can be shown to happen BEFORE execution."""
        marker = os.path.join(directory, "ran")
        python = os.path.join(directory, "python3.12")
        _executable(python, '#!/bin/sh\ntouch "%s"\necho 3.12\n' % marker)
        return python, marker

    def test_python_in_a_user_owned_temp_dir_is_refused(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        if os.geteuid() == 0:
            # As root the directory would be root-owned; make it what the test means.
            os.chown(tmp, 65534, 65534)
        python, marker = self.stub_python(tmp)
        expected = _first_unsafe(python)
        self.assertIsNotNone(expected, "the test fixture is root-owned all the way down")
        rc, out = self.check_base(python)
        self.assertEqual(rc, 1, out)
        self.assertIn("refusing base interpreter '%s': %s %s" % ((python,) + expected), out)
        self.assertFalse(os.path.exists(marker), "the refused interpreter was executed")
        self.assertNotIn("OK:", out)

    def test_base_under_a_non_root_owned_directory_is_refused(self):
        # A path under the account's home: its first unsafe node is a directory owned by
        # the account, so this is the ownership refusal (not the writable one).
        try:
            home = pwd.getpwuid(os.getuid()).pw_dir
        except KeyError:
            home = os.path.expanduser("~")
        path = os.path.join(os.path.realpath(home), "no-such-dir-%d" % os.getpid(), "python3.12")
        expected = _first_unsafe(path)
        if expected is None or expected[1] != "is not owned by root (uid 0)":
            self.skipTest("no non-root-owned directory above %s (first unsafe: %r)" % (path, expected))
        rc, out = self.check_base(path)
        self.assertEqual(rc, 1, out)
        self.assertIn("refusing base interpreter '%s': %s %s" % ((path,) + expected), out)

    def test_base_under_a_world_writable_directory_is_refused(self):
        # /tmp is root-owned and world-writable (sticky) on macOS and Linux alike, so this
        # is the writable refusal (not the ownership one). Nothing is created under it.
        path = "/tmp/no-such-dir-%d/python3.12" % os.getpid()
        expected = _first_unsafe(path)
        if expected is None or expected[1] != "is group- or other-writable":
            self.skipTest("/tmp is not a root-owned, world-writable directory here (%r)" % (expected,))
        rc, out = self.check_base(path)
        self.assertEqual(rc, 1, out)
        self.assertIn("refusing base interpreter '%s': %s %s" % ((path,) + expected), out)

    def test_relative_path_is_refused(self):
        rc, out = self.check_base("usr/bin/python3")
        self.assertEqual(rc, 1, out)
        self.assertIn("not an absolute path", out)

    def test_dot_dot_component_is_refused(self):
        rc, out = self.check_base("/usr/bin/../bin/python3")
        self.assertEqual(rc, 1, out)
        self.assertIn(". or .. component", out)

    def test_system_python_is_accepted_and_selects_its_package_set(self):
        system = "/usr/bin/python3"
        if not os.path.exists(system):
            self.skipTest("no %s on this host" % system)
        version = _python_version(system)
        if version not in VERSION_TO_REQS:
            self.skipTest("%s is %s, not a supported base (3.9 on macOS)" % (system, version))
        if _first_unsafe(os.path.realpath(system)) or _first_unsafe(system):
            self.skipTest("%s is not root-owned all the way down on this host" % system)
        rc, out = self.check_base(system)
        self.assertEqual(rc, 0, out)
        self.assertIn("version:      %s\n" % version, out)
        self.assertIn("requirements: %s\n" % os.path.join(SCRIPTS, VERSION_TO_REQS[version]), out)
        self.assertIn("OK: root-owned base interpreter accepted (nothing changed)", out)


if __name__ == "__main__":
    unittest.main()
