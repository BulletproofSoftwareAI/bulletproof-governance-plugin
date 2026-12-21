#!/usr/bin/env python3
"""Refresh guards/_vendor/bulletproof_core from a bulletproof-core checkout.

Three of the guards the plugin arms on install (self_kill_guard, secret_output_guard,
credential_write_guard) decide through bulletproof-core's policies of the same names,
vendored: the guards run on Claude Code's own python3 with nothing installed, so the
plugin ships the core modules they need next to them instead of depending on pip. This
copies exactly those modules (FILES) and the core's LICENSE into guards/_vendor/, and
writes guards/_vendor/VENDORED.json with the source commit and each file's sha256.
tests/test_vendored_core.py fails if a vendored file differs from that record, and
guards/plugin_guard.py checks every file against it before running any (and runs the
guard's own file instead when one does not match).

    python3 scripts/update_vendored_core.py --core <bulletproof-core checkout>

The checkout must be the top of a clean git work tree, and the files are read from its
HEAD commit (git objects, not the work tree), so the recorded commit is exactly what was
copied. The new copy and record are written first, then swapped in by rename. Nothing outside
guards/_vendor/bulletproof_core and guards/_vendor/VENDORED.json is touched, and neither
guards/_vendor nor those two may be symlinks (guards/_vendor/stop_chain.py is vendored from
validation-gate, separately).
"""
import argparse
import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(REPO, "guards", "_vendor")
RECORD = os.path.join(VENDOR, "VENDORED.json")
SOURCE = "https://github.com/BulletproofSoftwareAI/bulletproof-core"
# What the Claude Code hook entry and the three policies import, and nothing else.
FILES = (
    "bulletproof_core/__init__.py",
    "bulletproof_core/events.py",
    "bulletproof_core/verdict.py",
    "bulletproof_core/policies/__init__.py",
    "bulletproof_core/policies/base.py",
    "bulletproof_core/policies/credential_write_guard.py",
    "bulletproof_core/policies/secret_output_guard.py",
    "bulletproof_core/policies/self_kill_guard.py",
    "bulletproof_core/adapters/__init__.py",
    "bulletproof_core/adapters/claude_code.py",
    "bulletproof_core/adapters/claude_code_hook.py",
    "bulletproof_core/adapters/claude_code_transcript.py",
)
LICENSE_NAME = "bulletproof_core/LICENSE"


GIT = ["git", "--no-replace-objects"]   # provenance: the commit's own objects only


def _git_env():
    """The environment without variables that point git somewhere other than --core."""
    return {k: v for k, v in os.environ.items()
            if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                         "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR")}


def git(core, *args):
    return subprocess.run(GIT + ["-C", core] + list(args), capture_output=True, text=True,
                          check=True, env=_git_env()).stdout.strip()


def remove_tree(path):
    """Remove the old copy, refusing when anything under it is another file system (a
    mount carried along by the rename): that is left in place and reported."""
    dev = os.lstat(path).st_dev
    for current, dirs, files in os.walk(path):
        for name in dirs + files:
            if os.lstat(os.path.join(current, name)).st_dev != dev:
                print("note: %s holds another file system; left in place" % path,
                      file=sys.stderr)
                return
    shutil.rmtree(path)


def refuse(msg):
    print("refusing: %s" % msg, file=sys.stderr)
    return 1


def blob(core, commit, path):
    """The bytes of ``path`` at ``commit`` (not the work tree), which must be a regular
    file there; None when it is not."""
    entry = git(core, "ls-tree", commit, "--", path).split()
    if len(entry) != 4 or entry[0] not in ("100644", "100755") or entry[1] != "blob":
        return None
    return subprocess.run(GIT + ["-C", core, "cat-file", "blob", entry[2]],
                          capture_output=True, check=True, env=_git_env()).stdout


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--core", required=True, help="a bulletproof-core checkout")
    args = ap.parse_args(argv)
    try:
        return vendor(args)
    except (OSError, subprocess.CalledProcessError) as exc:
        return refuse("%s (%s)" % (type(exc).__name__, getattr(exc, "stderr", "") or exc))


def vendor(args):
    core = os.path.realpath(args.core)
    if os.path.realpath(git(core, "rev-parse", "--show-toplevel")) != core:
        return refuse("%s is not the top of a git work tree" % core)
    if git(core, "status", "--porcelain", "--untracked-files=all"):
        return refuse("%s has uncommitted changes" % core)
    commit = git(core, "rev-parse", "HEAD")
    contents = {}
    for rel in FILES + (LICENSE_NAME,):
        data = blob(core, commit, "LICENSE" if rel == LICENSE_NAME else "src/" + rel)
        if data is None:
            return refuse("%s is not a regular file at %s" % (rel, commit))
        contents[rel] = data
    # guards/_vendor must be this repository's own directory: no symlink on the way.
    if os.path.realpath(VENDOR) != os.path.join(os.path.realpath(REPO), "guards", "_vendor") \
            or os.path.islink(VENDOR) or not os.path.isdir(VENDOR):
        return refuse("%s is not this repository's own directory" % VENDOR)
    target = os.path.join(VENDOR, "bulletproof_core")
    for path in (target, RECORD):
        if os.path.islink(path):
            return refuse("%s is a symlink" % path)
    if os.path.lexists(target) and not os.path.isdir(target):
        return refuse("%s is not a directory" % target)
    if os.path.lexists(RECORD) and not os.path.isfile(RECORD):
        return refuse("%s is not a regular file" % RECORD)

    record = {"source": SOURCE, "commit": commit,
              "files": {rel: hashlib.sha256(data).hexdigest() for rel, data in contents.items()}}
    # One refresh at a time: the package and the record are replaced as a pair.
    # (a lock on the directory itself, so no lock file is left behind)
    lock = os.open(VENDOR, os.O_RDONLY)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return refuse("another refresh of %s is running" % VENDOR)
        return install(contents, record, target, commit)
    finally:
        os.close(lock)


def install(contents, record, target, commit):
    stage = tempfile.mkdtemp(prefix=".bulletproof_core.", dir=VENDOR)
    tmp_record = None
    try:
        for rel, data in sorted(contents.items()):
            dst = os.path.join(stage, os.path.relpath(rel, "bulletproof_core"))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as fh:
                fh.write(data)
            os.chmod(dst, 0o644)
        for current, dirs, _ in os.walk(stage):
            os.chmod(current, 0o755)   # mkdtemp made the stage 0700; others read the core
        fd, tmp_record = tempfile.mkstemp(prefix=".VENDORED.", suffix=".json", dir=VENDOR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp_record, 0o644)
        # Everything is written; only renames remain, so the package and its pins change
        # together.
        old = None
        if os.path.lexists(target):
            old = tempfile.mkdtemp(prefix=".bulletproof_core.old.", dir=VENDOR)
            os.rename(target, os.path.join(old, "bulletproof_core"))
        installed = False
        try:
            os.rename(stage, target)
            installed = True
            os.replace(tmp_record, RECORD)
            tmp_record = None
        except OSError:
            # Put everything back as it was: the old package beside its own record.
            if installed:
                os.rename(target, stage)
            if old is not None:
                os.rename(os.path.join(old, "bulletproof_core"), target)
                os.rmdir(old)
            raise
        stage = None
        if old is not None:
            remove_tree(old)   # a file the core dropped must not linger
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
        if tmp_record is not None and os.path.exists(tmp_record):
            os.unlink(tmp_record)
    print("vendored %d files from %s at %s" % (len(record["files"]), SOURCE, commit))
    return 0


if __name__ == "__main__":
    sys.exit(main())
