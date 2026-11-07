"""Host constants + repin produce pins the change-impact installer accepts.

A user who runs scripts/set-host-constants.py for their own account must end with a tree
whose installer pins match the files it installs. Three rewritten files are pinned inside
install-change-impact-gate.sh, so a rewrite without a repin makes the installer refuse.

The check that runs here is the installer's OWN code: its pin constants and its two
verification blocks (the launcher pin and the manifest pin loop) are cut out of the
rewritten installer and executed with bash, with no root, no sudo and no host state:

- manifest: staged from the git objects of the commit, as the root install does;
- launcher: the bytes harden-hook-env.sh installs as /usr/local/governance-lib/verified_run.py
  (scripts/verified_run.py of the same commit, which its own pin must also accept).

The negative controls show the check is not vacuous: without the repin, without the
commit, or with another launcher installed, it refuses.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
INSTALLER = "scripts/install-change-impact-gate.sh"
HARDEN = "scripts/harden-hook-env.sh"
WS2 = "scripts/install-second-workstation-core-guards.sh"
USER, HOME, UID = "bob", "/Users/bob", 502
GIT_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}


def _git(tree, *args, **kw):
    return subprocess.run(["git", "-C", tree, "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"]
                          + list(args), env=GIT_ENV, check=True, capture_output=True, **kw)


def _clone_tracked(dst):
    """Copy the tracked files of this checkout (working-tree bytes) into a fresh repo and commit."""
    files = subprocess.run(["git", "-C", REPO, "ls-files", "-z"], capture_output=True, check=True).stdout
    for rel in files.decode("utf-8").split("\0"):
        if not rel:
            continue
        src = os.path.join(REPO, rel)
        if not os.path.isfile(src) or os.path.islink(src):
            continue
        out = os.path.join(dst, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        shutil.copy2(src, out)
    _git(dst, "init", "-q")
    _git(dst, "add", "--", ".")
    _git(dst, "commit", "-q", "-m", "example account")


def _set_constants(tree, *extra):
    return subprocess.run([sys.executable, "-I", os.path.join(tree, "scripts", "set-host-constants.py"),
                           "--user", USER, "--home", HOME, "--uid", str(UID)] + list(extra),
                          capture_output=True, text=True, timeout=60)


def _installer_check_script(text):
    """The installer's pin constants and its launcher + manifest verification blocks, verbatim."""
    consts = re.findall(r"(?m)^(?:LAUNCHER_SHA256|BSC|SMK|MANIFEST|SHARED_SHA256_\w+)=.*$", text)
    block = re.search(r'(?ms)^MANIFEST_SHA256="\n.*?^"$', text)
    launcher = re.search(r'(?ms)^got=\$\(/usr/bin/shasum -a 256 "\$RUNNER".*?^fi$', text)
    manifest = re.search(r'(?ms)^for REL in \$MANIFEST; do\n  want=.*?^echo "PASS manifest sha256 pins"$', text)
    assert consts and block and launcher and manifest, "installer layout changed: update this test"
    return "\n".join(["set -euo pipefail", 'refuse() { echo "REFUSED: $*" >&2; exit 1; }', "MODE=install"]
                     + consts + [block.group(0), launcher.group(0), manifest.group(0)]) + "\n"


def _stage_and_verify(tree, launcher_bytes=None):
    """Stage the manifest from HEAD's objects and the launcher, then run the installer's checks."""
    text = open(os.path.join(tree, INSTALLER), encoding="utf-8").read()
    manifest = re.search(r'(?m)^MANIFEST="([^"]+)"$', text).group(1)
    names = {"BSC": "build_settings_candidate", "SMK": "smoke"}
    with tempfile.TemporaryDirectory() as run:
        for rel in manifest.split():
            rel = re.sub(r"\$(BSC|SMK)", lambda m: names[m.group(1)], rel)
            blob = _git(tree, "show", "HEAD:" + rel).stdout
            with open(os.path.join(run, os.path.basename(rel)), "wb") as fh:
                fh.write(blob)
        runner = os.path.join(run, "installed-verified_run.py")
        with open(runner, "wb") as fh:
            fh.write(launcher_bytes if launcher_bytes is not None
                     else _git(tree, "show", "HEAD:scripts/verified_run.py").stdout)
        script = _installer_check_script(text)
        return subprocess.run(["/bin/bash", "-c", script], env={"PATH": "/usr/bin:/bin", "R": run, "RUNNER": runner},
                              capture_output=True, text=True, timeout=60)


def _pin_for(text, name):
    m = re.search(r"(?m)^(?:PINS=\")?\S*\b%s ([0-9a-f]{64})" % re.escape(name), text)
    return m and m.group(1)


@unittest.skipUnless(os.path.exists("/usr/bin/shasum") and shutil.which("git"),
                     "needs /usr/bin/shasum (the installer's hash tool) and git")
class HostConstantsRepin(unittest.TestCase):
    def setUp(self):
        self.tree = tempfile.mkdtemp(prefix="hostconst-")
        self.addCleanup(shutil.rmtree, self.tree, True)
        _clone_tracked(self.tree)

    def _commit(self):
        _git(self.tree, "commit", "-q", "-a", "-m", "host constants for %s" % USER)

    def test_constants_then_repin_pass_the_installer_checks(self):
        r = _set_constants(self.tree)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # The constants really are bob's, everywhere the installers name the account.
        inst = open(os.path.join(self.tree, INSTALLER), encoding="utf-8").read()
        self.assertRegex(inst, r"(?m)^OWNER_UID=%d$" % UID)
        self.assertRegex(inst, r"(?m)^GOV=%s/\.claude/scripts/governance$" % HOME)
        self.assertNotRegex(inst, r"\balice\b")
        rc = subprocess.run([sys.executable, "-I", os.path.join(self.tree, "scripts", "repin-installers.py"),
                             "--check"], capture_output=True, text=True)
        self.assertEqual(rc.returncode, 0, rc.stdout)
        self._commit()
        v = _stage_and_verify(self.tree)
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertIn("PASS launcher", v.stdout)
        self.assertIn("PASS manifest sha256 pins", v.stdout)

    def test_launcher_pins_agree_across_installers(self):
        """What harden-hook-env.sh / the second workstation installer put at $LIB/verified_run.py is what this installer accepts."""
        self.assertEqual(_set_constants(self.tree).returncode, 0)
        read = lambda rel: open(os.path.join(self.tree, rel), encoding="utf-8").read()
        want = re.search(r"(?m)^LAUNCHER_SHA256=([0-9a-f]{64})$", read(INSTALLER)).group(1)
        self.assertEqual(_pin_for(read(HARDEN), "verified_run.py"), want)
        self.assertEqual(_pin_for(read(WS2), "verified_run.py"), want)

    # ---- negative controls: the same check must refuse ----

    def test_without_repin_the_installer_refuses(self):
        r = _set_constants(self.tree, "--no-repin")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self._commit()
        v = _stage_and_verify(self.tree)
        self.assertNotEqual(v.returncode, 0, v.stdout)
        self.assertIn("MANIFEST PIN MISMATCH", v.stderr)

    def test_uncommitted_constants_are_refused(self):
        """The root install verifies the commit's objects: pins for a working tree that was not committed fail."""
        self.assertEqual(_set_constants(self.tree).returncode, 0)
        v = _stage_and_verify(self.tree)
        self.assertNotEqual(v.returncode, 0, v.stdout)
        self.assertIn("MANIFEST PIN MISMATCH", v.stderr)

    def test_another_installed_launcher_is_refused(self):
        self.assertEqual(_set_constants(self.tree).returncode, 0)
        self._commit()
        other = _git(self.tree, "show", "HEAD:scripts/verified_run.py").stdout + b"# not the reviewed launcher\n"
        v = _stage_and_verify(self.tree, launcher_bytes=other)
        self.assertNotEqual(v.returncode, 0, v.stdout)
        self.assertIn("does not match LAUNCHER_SHA256", v.stderr)
        self.assertIn("harden-hook-env.sh --upgrade-v7b", v.stderr)


class CommittedPinsAreCurrent(unittest.TestCase):
    """The installer pins in this tree describe this tree, so a stale pin fails the suite.

    The root installers refuse a file whose sha256 differs from their pin, so a change to a
    pinned file (or to GATE_PATCHED_SHA's vendored gate) without `repin-installers.py` would
    ship installers that refuse the release's own files.
    """

    def test_repin_check_is_ok(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(REPO, "scripts", "repin-installers.py"), "--check"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, "stale installer pins; run python3 scripts/repin-installers.py "
                         "and review the diff:\n" + r.stdout + r.stderr)
        self.assertIn("repin-installers: OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
