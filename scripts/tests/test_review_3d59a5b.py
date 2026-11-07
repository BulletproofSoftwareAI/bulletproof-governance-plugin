"""Review of 3d59a5b: fd-based removes and directory ownership (CISO N1), V-7b upgrade signal
traps (CISO N4).

CISO N1: rm -f / chown / chmod on $GOV paths resolved the user-owned ~/.claude ancestors by
path, so an ancestor swapped for a symlink after the PATHCHECK redirected a root operation.
Every such operation now goes through SAFEOP_PY (SAFEIO: parent opened from / with O_NOFOLLOW
at every component, parent owner checked on the fd, then unlinkat / fchown / fchmod by fd).
The SAFEIO and SAFEOP blocks are byte-identical in the four root scripts.
CISO N4: --upgrade-v7b rolls back on INT/TERM/HUP from the first change until the post-verify
passed, and the rollback itself ignores further signals.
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
CTL = os.path.join(SCRIPTS, "change-impact-ctl.sh")
ALL = (INSTALLER, CTL, HARDEN, WS2)


def _text(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def _block(text, name):
    m = re.search(r"(?ms)^# BEGIN %s\n(.*?)^# END %s\n" % (name, name), text)
    return m.group(1) if m else None


def _var(text, name):
    m = re.search(r"(?ms)^%s='\n(.*?)\n'$" % re.escape(name), text)
    return m.group(1) if m else None


def _fn(text, name):
    m = re.search(r"(?ms)^%s\(\) \{[^\n]*\n(.*?)^\}" % re.escape(name), text)
    return m.group(1) if m else ""


def _code(text):
    return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("#"))


class Static(unittest.TestCase):
    def test_blocks_byte_identical(self):
        for name in ("SAFEIO", "SAFEOP"):
            want = _block(_text(INSTALLER), name)
            self.assertIsNotNone(want, name)
            for p in ALL[1:]:
                self.assertEqual(_block(_text(p), name), want, "%s in %s" % (name, os.path.basename(p)))

    def test_no_path_based_root_ops_on_gov(self):
        for p in ALL:
            for n, line in enumerate(_code(_text(p)).split("\n"), 1):
                # $LIB/pycache$GOV/... lies wholly under the root-owned $LIB, not under ~/.claude.
                if (re.search(r"/bin/(rm|chmod|mkdir)\b|/usr/sbin/chown\b", line)
                        and "$GOV" in line.replace("$LIB/pycache$GOV", "")):
                    self.fail("%s:%d path-based root op on $GOV: %s" % (os.path.basename(p), n, line.strip()))


class SecondWorkstationRevertGuard(unittest.TestCase):
    def test_second_workstation_revert_refuses_while_gate_installed(self):
        """CISO S1 (review of 1a48a56): the second-workstation installer's --revert hands $GOV back to alice; while the
        change-impact gate is registered that would expose its root-owned files. It refuses
        first, before any change, and says how to revert the gate."""
        t = _text(WS2)
        rev = t[t.index('if [ "${1:-}" = "--revert" ]; then'):]
        rev = rev[:rev.index("\nfi\n")]
        guard = rev.find("change_impact_gate.py")
        first_change = min(i for i in (rev.find("/bin/rm"), rev.find("safe_copy"), rev.find("safe_op")) if i >= 0)
        self.assertTrue(0 <= guard < first_change, (guard, first_change))
        self.assertIn("change-impact-ctl.sh --revert", rev[:first_change])


class SafeOp(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="safeop-"))
        self.me, self.gid = os.getuid(), os.getgid()

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def _op(self, *args):
        t = _text(INSTALLER)
        sh = "\n".join(['PY="/usr/bin/python3 -I"', "SAFEIO_PY='\n%s\n'" % _var(t, "SAFEIO_PY"),
                        "SAFEOP_PY='\n%s\n'" % _var(t, "SAFEOP_PY"),
                        '$PY -c "$SAFEIO_PY$SAFEOP_PY" ' + " ".join('"%s"' % a for a in args)]) + "\n"
        return subprocess.run(["/bin/bash", "-c", sh], capture_output=True, text=True, timeout=60, cwd="/")

    def _mk(self, *parts, data="x\n"):
        p = os.path.join(self.base, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(data)
        return p

    def test_unlink(self):
        a = self._mk("gov", "a.py")
        r = self._op("unlink", self.me, a, os.path.join(self.base, "gov", "absent.py"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(a))

    def test_unlink_refuses_symlinked_ancestor(self):
        victim = self._mk("victim", "a.py")
        os.symlink(os.path.join(self.base, "victim"), os.path.join(self.base, "link"))
        r = self._op("unlink", self.me, os.path.join(self.base, "link", "a.py"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SAFE OP REFUSED", r.stderr)
        self.assertTrue(os.path.exists(victim), "never removed through a symlinked ancestor")

    def test_unlink_refuses_wrong_parent_owner_and_directories(self):
        a = self._mk("gov", "a.py")
        r = self._op("unlink", self.me + 1, a)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(a))
        os.mkdir(os.path.join(self.base, "gov", "sub"))
        r = self._op("unlink", self.me, os.path.join(self.base, "gov", "sub"))
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isdir(os.path.join(self.base, "gov", "sub")))

    def test_unlink_removes_a_symlink_not_its_target(self):
        target = self._mk("t", "keep.py")
        os.makedirs(os.path.join(self.base, "gov"))
        os.symlink(target, os.path.join(self.base, "gov", "l.py"))
        r = self._op("unlink", self.me, os.path.join(self.base, "gov", "l.py"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.lexists(os.path.join(self.base, "gov", "l.py")))
        self.assertTrue(os.path.exists(target))

    def test_sweep_removes_only_install_temp_files(self):
        tmp = self._mk("gov", ".ci-install.0123456789abcdef")
        keep = self._mk("gov", "keep.py")
        r = self._op("sweep", self.me, os.path.join(self.base, "gov"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(tmp))
        self.assertTrue(os.path.exists(keep))

    def test_setdir_creates_and_sets_mode(self):
        d = os.path.join(self.base, "gov")
        r = self._op("setdir", d, self.me, self.gid, "750", self.me)
        self.assertNotEqual(r.returncode, 0, "without create an absent dir is refused")
        r = self._op("setdir", d, self.me, self.gid, "750", self.me, "create")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o750)
        r = self._op("setdir", d, self.me, self.gid, "755", self.me)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o755)

    def test_setdir_refuses_symlink_last_component(self):
        os.mkdir(os.path.join(self.base, "victim"), 0o700)
        os.symlink(os.path.join(self.base, "victim"), os.path.join(self.base, "gov"))
        r = self._op("setdir", os.path.join(self.base, "gov"), self.me, self.gid, "755", self.me)
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(os.stat(os.path.join(self.base, "victim")).st_mode & 0o777, 0o700)

    def test_chownfiles_only_safe_listed_files(self):
        """CISO R1 (review of 3a9459f): only the listed names, each a regular file with one link
        and the expected owner; a hardlink, symlink, directory or foreign-owned file is skipped
        and reported, never chowned; nothing is walked recursively."""
        others = [g for g in os.getgroups() if g != self.gid]
        if not others:
            self.skipTest("the invoking user has only one group")
        alt = others[0]
        gov = os.path.join(self.base, "gov")
        ok = self._mk("gov", "ok.py")
        outside = self._mk("outside", "root-file.py")
        os.link(outside, os.path.join(gov, "hard.py"))
        os.symlink(outside, os.path.join(gov, "link.py"))
        os.mkdir(os.path.join(gov, "sub"))
        inner = self._mk("gov", "sub", "inner.py")
        r = self._op("chownfiles", gov, self.me, self.me, alt, self.me,
                     "ok.py", "hard.py", "link.py", "sub", "absent.py")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.stat(ok).st_gid, alt)
        self.assertNotEqual(os.stat(outside).st_gid, alt, "a hardlinked file is never chowned")
        self.assertNotEqual(os.lstat(os.path.join(gov, "link.py")).st_gid, alt)
        self.assertNotEqual(os.stat(inner).st_gid, alt, "no recursion")
        for name in ("hard.py", "link.py", "sub"):
            self.assertIn("CHOWN SKIPPED %s" % name, r.stdout, r.stdout)
        r = self._op("chownfiles", gov, self.me, self.me, alt, self.me + 1, "ok.py")
        self.assertIn("CHOWN SKIPPED ok.py", r.stdout, "unexpected owner is skipped")
        r = self._op("chownfiles", gov, self.me + 1, self.me, alt, self.me, "ok.py")
        self.assertNotEqual(r.returncode, 0, "the directory owner is checked")

    def test_no_recursive_chown_left(self):
        for p in ALL:
            self.assertNotIn("chowntree", _text(p), p)
            self.assertNotIn("_chown_walk", _text(p), p)
        rev = _text(WS2)
        rev = rev[rev.index('if [ "${1:-}" = "--revert" ]; then'):]
        rev = rev[:rev.index("\nfi\n")]
        self.assertIn('safe_op chownfiles "$GOV" 0 "$OWNER_UID" 20 0 $GUARDS $SHARED', rev)
        self.assertIn('safe_op setdir "$GOV" "$OWNER_UID" 20 755 "$OWNER_UID"', rev)


class UpgradeSignals(unittest.TestCase):
    def _check(self, path):
        body = _fn(_text(path), "upgrade_v7b")
        i_trap = body.find("trap 'v7b_rollback interrupted' INT TERM HUP")
        i_last_backup = body.rfind("cannot back up")
        i_first_change = min(i for i in (body.find("governance_pycache.py\" build \"$LIB/pycache\""),
                                         body.find('"$STAGE/$f" 0 "$GOV/$f"')) if i >= 0)
        i_post = body.find("v7b_post_verify")
        i_clear = body.find("trap - INT TERM HUP", i_post)
        self.assertTrue(0 <= i_last_backup < i_trap < i_first_change, (path, i_last_backup, i_trap, i_first_change))
        self.assertTrue(0 <= i_post < i_clear, (path, i_post, i_clear))
        rb = _fn(_text(path), "v7b_rollback")
        self.assertTrue(rb.lstrip().startswith("trap '' INT TERM HUP"), "%s: the rollback ignores signals" % path)

    def test_harden(self):
        self._check(HARDEN)

    def test_second_workstation(self):
        self._check(WS2)

    def test_rollback_survives_a_second_signal(self):
        """Run the second workstation rollback trap shape with stubs: a second TERM during the rollback is ignored."""
        rb = _fn(_text(WS2), "v7b_rollback")
        base = os.path.realpath(tempfile.mkdtemp(prefix="v7b-sig-"))
        try:
            mark = os.path.join(base, "done")
            sh = "\n".join([
                "safe_copy() { kill -TERM $$; kill -INT $$; kill -HUP $$; return 0; }",
                "safe_op() { return 0; }",
                'SHARED=""; BK=/x; ts=1; LIB=/x; MANAGED=/x; GOV=/x',
                "v7b_rollback() {\n%s}" % rb,
                "trap 'v7b_rollback interrupted' INT TERM HUP",
                "trap 'echo exited >> %s' EXIT" % mark,
                "kill -TERM $$",
                "sleep 1",
            ]) + "\n"
            r = subprocess.run(["/bin/bash", "-c", sh], capture_output=True, text=True, timeout=60, cwd="/")
            self.assertEqual(r.returncode, 1, (r.returncode, r.stderr))
            self.assertIn("ROLLED BACK", r.stderr)
        finally:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
