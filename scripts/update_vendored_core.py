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

The checkout must be the top of a clean git work tree (no uncommitted changes, before and
after the copy), so the recorded commit is exactly what was copied. The new copy is staged
next to the old one and swapped in only when complete. Nothing outside
guards/_vendor/bulletproof_core and guards/_vendor/VENDORED.json is touched, and neither
guards/_vendor nor those two may be symlinks (guards/_vendor/stop_chain.py is vendored from
validation-gate, separately).
"""
import argparse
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


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def git(core, *args):
    return subprocess.run(["git", "-C", core] + list(args), capture_output=True, text=True,
                          check=True).stdout.strip()


def refuse(msg):
    print("refusing: %s" % msg, file=sys.stderr)
    return 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--core", required=True, help="a bulletproof-core checkout")
    args = ap.parse_args(argv)
    core = os.path.realpath(args.core)
    if os.path.realpath(git(core, "rev-parse", "--show-toplevel")) != core:
        return refuse("%s is not the top of a git work tree" % core)
    if git(core, "status", "--porcelain"):
        return refuse("%s has uncommitted changes" % core)
    commit = git(core, "rev-parse", "HEAD")
    sources = {rel: os.path.join(core, "LICENSE") if rel == LICENSE_NAME
               else os.path.join(core, "src", rel) for rel in FILES + (LICENSE_NAME,)}
    missing = [src for src in sources.values() if not os.path.isfile(src)]
    if missing:
        return refuse("missing in the checkout: %s" % ", ".join(missing))
    target = os.path.join(VENDOR, "bulletproof_core")
    if os.path.islink(VENDOR) or not os.path.isdir(VENDOR):
        return refuse("%s is not a plain directory" % VENDOR)
    for path in (target, RECORD):
        if os.path.islink(path):
            return refuse("%s is a symlink" % path)
    if os.path.lexists(target) and not os.path.isdir(target):
        return refuse("%s is not a directory" % target)

    stage = tempfile.mkdtemp(prefix=".bulletproof_core.", dir=VENDOR)
    try:
        record = {"source": SOURCE, "commit": commit, "files": {}}
        for rel, src in sorted(sources.items()):
            dst = os.path.join(stage, os.path.relpath(rel, "bulletproof_core"))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            record["files"][rel] = sha256(dst)
        if git(core, "status", "--porcelain") or git(core, "rev-parse", "HEAD") != commit:
            return refuse("%s changed while it was copied" % core)
        old = None
        if os.path.lexists(target):
            old = tempfile.mkdtemp(prefix=".bulletproof_core.old.", dir=VENDOR)
            os.rename(target, os.path.join(old, "bulletproof_core"))
        os.rename(stage, target)
        stage = None
        if old is not None:
            shutil.rmtree(old)   # a file the core dropped must not linger
        fd, tmp = tempfile.mkstemp(prefix=".VENDORED.", suffix=".json", dir=VENDOR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, RECORD)
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
    print("vendored %d files from %s at %s" % (len(record["files"]), SOURCE, commit))
    return 0


if __name__ == "__main__":
    sys.exit(main())
