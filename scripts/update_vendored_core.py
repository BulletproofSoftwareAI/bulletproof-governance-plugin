#!/usr/bin/env python3
"""Refresh guards/_vendor/bulletproof_core from a bulletproof-core checkout.

The guards and hooks ported to bulletproof-core decide through its policies, vendored:
the four guards armed on install (destructive_action_guard, secret_output_guard,
credential_write_guard, self_kill_guard), the opt-in session_collision_guard and
install_gate_guard, the approval gate (hooks/approval_gate_hook.py, with the outbound
surface it classifies with) and the policy engine step of hooks/pre_tool_check.py. They
run on Claude Code's own python3 with nothing installed, so the plugin ships the core
modules they need next to them instead of depending on pip. This copies exactly those
modules (FILES) and the core's LICENSE into guards/_vendor/, and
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
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(REPO, "guards", "_vendor")
RECORD = os.path.join(VENDOR, "VENDORED.json")
SOURCE = "https://github.com/BulletproofSoftwareAI/bulletproof-core"
# What the Claude Code hook entry and the ported policies import, and nothing else
# (measured: the bulletproof_core modules a hook call for each policy loads).
FILES = (
    "bulletproof_core/__init__.py",
    "bulletproof_core/events.py",
    "bulletproof_core/person.py",
    "bulletproof_core/verdict.py",
    "bulletproof_core/policies/__init__.py",
    "bulletproof_core/policies/base.py",
    "bulletproof_core/policies/credential_write_guard.py",
    "bulletproof_core/policies/secret_output_guard.py",
    "bulletproof_core/policies/self_kill_guard.py",
    "bulletproof_core/policies/destructive_action_guard.py",
    "bulletproof_core/policies/session_collision_guard.py",
    "bulletproof_core/policies/install_gate_guard.py",
    "bulletproof_core/policies/install_gate_host.py",
    "bulletproof_core/policies/approval_gate.py",
    "bulletproof_core/policies/approval_gate_lib.py",
    "bulletproof_core/policies/outbound_surface.py",
    "bulletproof_core/policies/policy_engine.py",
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


def _mount_points():
    """Mount points the kernel lists (Linux /proc/self/mountinfo, which includes bind
    mounts of the same file system); [] where the platform keeps no such list, None on
    Linux when it cannot be read (then nothing is removed)."""
    try:
        with open("/proc/self/mountinfo", "rb") as fh:
            raw = fh.read()
    except OSError:
        return None if sys.platform.startswith("linux") else []
    points = []
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) > 4:   # field 5; spaces, tabs, newlines and \\ are octal-escaped
            points.append(re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]),
                                 fields[4]).decode("utf-8", "surrogateescape"))
    return points


def remove_tree(path):
    """Remove the old copy unless anything under it is a mount (another file system, or a
    bind mount the kernel lists): that is left in place and reported, never descended."""
    real = os.path.realpath(path)
    points = _mount_points()
    if points is None:
        print("note: mount points unreadable; %s left in place, remove it by hand" % path,
              file=sys.stderr)
        return
    inside = [p for p in points if p == real or p.startswith(real + os.sep)]
    try:
        dev = os.lstat(path).st_dev
        for current, dirs, files in os.walk(path):
            if inside:
                break
            for name in dirs + files:
                full = os.path.join(current, name)
                if os.lstat(full).st_dev != dev or (name in dirs and os.path.ismount(full)):
                    inside = [full]
                    break
    except OSError as exc:
        print("note: could not inspect %s (%s); left in place" % (path, exc), file=sys.stderr)
        return
    if inside:
        print("note: %s holds a mount (%s); left in place, remove it by hand"
              % (path, inside[0]), file=sys.stderr)
        return
    try:
        shutil.rmtree(path)
    except OSError as exc:   # the new copy and its record are already in place
        print("note: could not remove %s (%s)" % (path, exc), file=sys.stderr)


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
    # Created with the default mode under the umask (as git would check the files out), not
    # mkdtemp's 0700, so other users of a shared install can read the core.
    stage = os.path.join(VENDOR, ".bulletproof_core.%s" % os.urandom(8).hex())
    os.mkdir(stage)
    tmp_record = None
    try:
        for rel, data in sorted(contents.items()):
            dst = os.path.join(stage, os.path.relpath(rel, "bulletproof_core"))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as fh:
                fh.write(data)
        tmp_record = os.path.join(VENDOR, ".VENDORED.%s.json" % os.urandom(8).hex())
        with open(tmp_record, "x", encoding="utf-8") as fh:   # new file, mode from the umask
            json.dump(record, fh, indent=2, sort_keys=True)
            fh.write("\n")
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
