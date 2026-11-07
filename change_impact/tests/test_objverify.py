"""T15 / R4-T4: the OBJVERIFY block (spec §16b R4-ND, §18 R4-3, §19.5 item 3).

A fixture git repo is built in a temp dir with /usr/bin/git. Its raw objects are dumped
into an object dir the same way the installer does (`cat-file <type> <sha>` into
`obj.<sha>`, the commit into `obj.commit`). The OBJVERIFY block extracted from the
installer then runs as
`/usr/bin/python3 -I -c '<block>' <objdir> <commit> <path> <outfile>`.
"""
from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import tempfile

from _harness import PY, check, eq, main
import _root_scripts as RS

GIT = "/usr/bin/git"
GATE_BYTES = b"from __future__ import annotations\nprint('gate fixture')\n"
CTL_BYTES = b"#!/bin/bash\necho ctl fixture\n"


def _block() -> str:
    return RS.extract_block(RS.require(RS.INSTALLER), "OBJVERIFY", "installer")


def _git_env(home: str) -> dict:
    return {
        "PATH": "/usr/bin:/bin", "HOME": home, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "2026-10-04T00:00:00Z", "GIT_COMMITTER_DATE": "2026-10-04T00:00:00Z",
    }


def _git(repo: str, env: dict, *args, binary=False) -> str:
    r = subprocess.run([GIT, "-C", repo] + list(args), capture_output=True, env=env, timeout=30)
    if r.returncode != 0:
        raise AssertionError("fixture git %s failed: %r" % (args, r.stderr[-300:]))
    return r.stdout if binary else r.stdout.decode().strip()


class Fixture:
    """A temp repo with a regular file, an executable, a symlink and a gitlink on manifest-like paths."""

    def __init__(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="ci-objverify-"))
        self.repo = os.path.join(self.root, "repo")
        self.env = _git_env(self.root)
        os.makedirs(os.path.join(self.repo, "change_impact"))
        os.makedirs(os.path.join(self.repo, "scripts"))
        _git(self.repo, self.env, "init", "-q")
        with open(os.path.join(self.repo, "change_impact", "change_impact_gate.py"), "wb") as fh:
            fh.write(GATE_BYTES)
        ctl = os.path.join(self.repo, "scripts", "change-impact-ctl.sh")
        with open(ctl, "wb") as fh:
            fh.write(CTL_BYTES)
        os.chmod(ctl, 0o755)
        os.symlink("change_impact_gate.py", os.path.join(self.repo, "change_impact", "smoke.py"))
        _git(self.repo, self.env, "add", "change_impact/change_impact_gate.py", "change_impact/smoke.py",
             "scripts/change-impact-ctl.sh")
        _git(self.repo, self.env, "update-index", "--add", "--cacheinfo",
             "160000,1111111111111111111111111111111111111111,change_impact/impact_ledger.py")
        _git(self.repo, self.env, "commit", "-q", "-m", "fixture")
        self.commit = _git(self.repo, self.env, "rev-parse", "HEAD")
        self.objdir = os.path.join(self.root, "objs")
        os.mkdir(self.objdir)
        self.dump_all()

    def dump_all(self):
        with open(os.path.join(self.objdir, "obj.commit"), "wb") as fh:
            fh.write(_git(self.repo, self.env, "cat-file", "commit", self.commit, binary=True))
        listing = _git(self.repo, self.env, "rev-list", "--objects", "--all")
        for line in listing.splitlines():
            sha = line.split()[0]
            typ = _git(self.repo, self.env, "cat-file", "-t", sha)
            if typ in ("tree", "blob"):
                with open(os.path.join(self.objdir, "obj." + sha), "wb") as fh:
                    fh.write(_git(self.repo, self.env, "cat-file", typ, sha, binary=True))

    def sha(self, spec: str) -> str:
        return _git(self.repo, self.env, "rev-parse", spec)

    def obj(self, sha: str) -> str:
        return os.path.join(self.objdir, "obj." + sha)

    def run(self, path: str, commit: str = None, out: str = None):
        out = out or os.path.join(self.root, "out.bin")
        r = subprocess.run([PY, "-I", "-c", _block(), self.objdir, commit or self.commit, path, out],
                           capture_output=True, text=True, timeout=30, cwd="/")
        return r, out

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


def _with_fixture(fn):
    _block()  # red with "installer/ctl not implemented" before any fixture work
    fx = Fixture()
    try:
        fn(fx)
    finally:
        fx.close()


def _refused(r, out, what):
    eq(r.returncode, 1, "%s: rc (stdout %r stderr %r)" % (what, r.stdout[-200:], r.stderr[-300:]))
    check("OBJVERIFY REFUSED" in r.stdout, "%s: REFUSED line: %r" % (what, r.stdout[-200:]))
    check(not os.path.exists(out), "%s: no output file written" % what)


# ---------------------------------------------------------------------------


def case_pass_regular_file():
    def t(fx):
        r, out = fx.run("change_impact/change_impact_gate.py")
        eq(r.returncode, 0, "rc (%r %r)" % (r.stdout, r.stderr[-300:]))
        blob = fx.sha("HEAD:change_impact/change_impact_gate.py")
        check(("OBJVERIFY PASS change_impact/change_impact_gate.py %s 100644" % blob) in r.stdout, r.stdout)
        with open(out, "rb") as fh:
            eq(fh.read(), GATE_BYTES, "verified bytes written")
    _with_fixture(t)


def case_pass_executable():
    def t(fx):
        r, out = fx.run("scripts/change-impact-ctl.sh")
        eq(r.returncode, 0, "rc (%r)" % r.stdout)
        check(re.search(r"OBJVERIFY PASS scripts/change-impact-ctl.sh [0-9a-f]{40} 100755", r.stdout), r.stdout)
        with open(out, "rb") as fh:
            eq(fh.read(), CTL_BYTES, "verified bytes written")
    _with_fixture(t)


def case_need_reports_missing_object():
    def t(fx):
        tree = fx.sha("HEAD^{tree}")
        os.unlink(fx.obj(tree))
        r, out = fx.run("change_impact/change_impact_gate.py")
        eq(r.returncode, 3, "rc (%r)" % r.stdout)
        check(("NEED %s tree" % tree) in r.stdout, r.stdout)
        check(not os.path.exists(out), "no output while objects are missing")
        blob = fx.sha("HEAD:change_impact/change_impact_gate.py")
        fx.dump_all()
        os.unlink(fx.obj(blob))
        r, out = fx.run("change_impact/change_impact_gate.py")
        eq(r.returncode, 3, "rc for the missing blob")
        check(("NEED %s blob" % blob) in r.stdout, r.stdout)
    _with_fixture(t)


def case_tampered_blob_refused():
    def t(fx):
        p = fx.obj(fx.sha("HEAD:change_impact/change_impact_gate.py"))
        with open(p, "rb") as fh:
            b = bytearray(fh.read())
        b[-2] ^= 0x01
        with open(p, "wb") as fh:
            fh.write(bytes(b))
        r, out = fx.run("change_impact/change_impact_gate.py")
        _refused(r, out, "M-ND-c tampered blob byte")
    _with_fixture(t)


def case_tampered_tree_entry_refused():
    def t(fx):
        p = fx.obj(fx.sha("HEAD:change_impact"))
        with open(p, "rb") as fh:
            b = bytearray(fh.read())
        b[-1] ^= 0x01  # last byte of the last entry's 20-byte sha
        with open(p, "wb") as fh:
            fh.write(bytes(b))
        r, out = fx.run("change_impact/change_impact_gate.py")
        _refused(r, out, "M-ND-b tampered tree entry")
    _with_fixture(t)


def case_tampered_commit_refused():
    def t(fx):
        p = os.path.join(fx.objdir, "obj.commit")
        with open(p, "rb") as fh:
            body = fh.read()
        with open(p, "wb") as fh:
            fh.write(body.replace(b"fixture\n", b"fixturE\n"))
        r, out = fx.run("change_impact/change_impact_gate.py")
        _refused(r, out, "M-ND-a tampered commit body")
    _with_fixture(t)


def case_commit_hash_mismatch_refused():
    def t(fx):
        other = ("0" if fx.commit[0] != "0" else "1") + fx.commit[1:]
        r, out = fx.run("change_impact/change_impact_gate.py", commit=other)
        _refused(r, out, "M-ND-a commit hash mismatch")
    _with_fixture(t)


def case_commit_arg_malformed_refused():
    def t(fx):
        for bad in ("HEAD", fx.commit[:39], fx.commit.upper(), fx.commit + "0"):
            r, out = fx.run("change_impact/change_impact_gate.py", commit=bad)
            _refused(r, out, "malformed commit %r" % bad)
    _with_fixture(t)


def case_path_component_missing_refused():
    def t(fx):
        for path in ("change_impact/nope.py", "nodir/change_impact_gate.py", "change_impact/change_impact_gate.py/x"):
            r, out = fx.run(path)
            _refused(r, out, "missing or non-tree component in %s" % path)
    _with_fixture(t)


def case_symlink_entry_refused():
    def t(fx):
        r, out = fx.run("change_impact/smoke.py")
        _refused(r, out, "R4-3 symlink (120000) entry")
    _with_fixture(t)


def case_gitlink_entry_refused():
    def t(fx):
        r, out = fx.run("change_impact/impact_ledger.py")
        _refused(r, out, "R4-3 gitlink (160000) entry")
    _with_fixture(t)


def case_final_tree_refused():
    def t(fx):
        r, out = fx.run("change_impact")
        _refused(r, out, "final entry is a tree")
    _with_fixture(t)


def case_existing_outfile_not_overwritten():
    def t(fx):
        out = os.path.join(fx.root, "exists.bin")
        with open(out, "wb") as fh:
            fh.write(b"KEEP")
        r, _ = fx.run("change_impact/change_impact_gate.py", out=out)
        check(r.returncode != 0, "an existing output file must not be overwritten")
        with open(out, "rb") as fh:
            eq(fh.read(), b"KEEP", "existing output untouched")
    _with_fixture(t)


def case_block_imports_hashlib_sys_only():
    mods = set()
    for node in ast.walk(ast.parse(_block())):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0])
    check(mods <= {"hashlib", "sys"}, "OBJVERIFY imports %s (allowed: hashlib, sys)" % sorted(mods))
    check("'" not in _block(), "OBJVERIFY contains a single quote (it is embedded in $PY -c '...')")


CASES = [
    ("pass_regular_file", case_pass_regular_file),
    ("pass_executable", case_pass_executable),
    ("need_reports_missing_object", case_need_reports_missing_object),
    ("tampered_blob_refused", case_tampered_blob_refused),
    ("tampered_tree_entry_refused", case_tampered_tree_entry_refused),
    ("tampered_commit_refused", case_tampered_commit_refused),
    ("commit_hash_mismatch_refused", case_commit_hash_mismatch_refused),
    ("commit_arg_malformed_refused", case_commit_arg_malformed_refused),
    ("path_component_missing_refused", case_path_component_missing_refused),
    ("symlink_entry_refused", case_symlink_entry_refused),
    ("gitlink_entry_refused", case_gitlink_entry_refused),
    ("final_tree_refused", case_final_tree_refused),
    ("existing_outfile_not_overwritten", case_existing_outfile_not_overwritten),
    ("block_imports_hashlib_sys_only", case_block_imports_hashlib_sys_only),
]

if __name__ == "__main__":
    main("test_objverify", CASES)
