"""harden-hook-env.sh --check-v7b / --upgrade-v7b [SRCDIR]: the V-7b files may come from a
directory other than the default checkout (a reviewed worktree), and only pinned bytes pass.

The directory is not trusted: every file is copied into a private stage first and refused
unless its sha256 equals the pin.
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


def _text():
    with open(HARDEN, encoding="utf-8") as fh:
        return fh.read()


def _run(*args, script=HARDEN):
    return subprocess.run(["/bin/sh", script] + list(args), capture_output=True, text=True, timeout=120,
                          env={"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")}, cwd="/")


# --check-v7b stages under the macOS path /private/var/tmp (the installer supports macOS only,
# docs/HARDENED-MODE.md). Elsewhere the pin check is reached through a copy of the script that
# differs only in that directory.
CHECK_STAGE = "/private/var/tmp/v7b-check.XXXXXX"


def _harden_for_this_platform(d):
    var_tmp = os.path.realpath("/var/tmp")
    if var_tmp == "/private/var/tmp":
        return HARDEN
    text = _text()
    assert text.count(CHECK_STAGE) == 1, "one --check-v7b staging template"
    out = os.path.join(d, "harden-hook-env.sh")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(text.replace(CHECK_STAGE, var_tmp + "/v7b-check.XXXXXX"))
    return out


class SourceDir(unittest.TestCase):
    def test_stage_reads_the_chosen_source(self):
        m = re.search(r"(?ms)^stage_v7b\(\) \{\n(.*?)^\}", _text())
        self.assertIsNotNone(m)
        self.assertIn('src="$V7B_SRC/$f"', m.group(1))

    def test_source_option_parsed_for_both_modes(self):
        t = _text()
        self.assertIn('--check-v7b) set_v7b_src "${2:-}"; check_v7b; exit 0 ;;', t)
        self.assertIn('if [ "${1:-}" = "--upgrade-v7b" ]; then', t)
        self.assertRegex(t, r'(?m)^    set_v7b_src "\$\{2:-\}"$')

    def test_check_v7b_refuses_root(self):
        m = re.search(r"(?ms)^check_v7b\(\) \{\n(.*?)^\}", _text())
        self.assertIn('case "$(/usr/bin/id -u)" in 0) echo "Refusing: --check-v7b runs without sudo."', m.group(1))

    def test_relative_source_refused(self):
        r = _run("--check-v7b", "scripts")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("must be an absolute directory", r.stderr)

    def test_missing_source_refused(self):
        r = _run("--check-v7b", "/nonexistent-v7b-src")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("must be an absolute directory", r.stderr)

    def test_tampered_file_refused_by_pin(self):
        d = os.path.realpath(tempfile.mkdtemp(prefix="v7b-src-"))
        try:
            for f in ("verified_run.py", "hook_env_wrap.py", "governance_pycache.py"):
                shutil.copyfile(os.path.join(SCRIPTS, f), os.path.join(d, f))
            with open(os.path.join(d, "verified_run.py"), "a") as fh:
                fh.write("\n# tampered\n")
            r = _run("--check-v7b", d, script=_harden_for_this_platform(d))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("Refusing: verified_run.py sha256", r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_symlinked_source_refused(self):
        d = os.path.realpath(tempfile.mkdtemp(prefix="v7b-src-"))
        try:
            link = os.path.join(d, "link")
            os.symlink(SCRIPTS, link)
            r = _run("--check-v7b", link)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("must be an absolute directory", r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
