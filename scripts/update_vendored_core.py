#!/usr/bin/env python3
"""Refresh guards/_vendor/bulletproof_core from a bulletproof-core checkout.

Three of the guards the plugin arms on install (self_kill_guard, secret_output_guard,
credential_write_guard) decide through bulletproof-core's policies of the same names,
vendored: the guards run on Claude Code's own python3 with nothing installed, so the
plugin ships the core modules they need next to them instead of depending on pip. This
copies exactly those modules (FILES) and the core's LICENSE into guards/_vendor/, and
writes guards/_vendor/VENDORED.json with the source commit and each file's sha256.
tests/test_vendored_core.py fails if a vendored file differs from that record, and
guards/plugin_guard.py runs a guard's own file instead when the record does not match.

    python3 scripts/update_vendored_core.py --core <bulletproof-core checkout>

The checkout must be clean (no uncommitted changes), so the recorded commit is exactly
what was copied. Nothing outside guards/_vendor/bulletproof_core and
guards/_vendor/VENDORED.json is touched (guards/_vendor/stop_chain.py is vendored from
validation-gate, separately).
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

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


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--core", required=True, help="a bulletproof-core checkout")
    args = ap.parse_args(argv)
    core = os.path.abspath(args.core)
    if git(core, "status", "--porcelain"):
        print("refusing: %s has uncommitted changes" % core, file=sys.stderr)
        return 1
    commit = git(core, "rev-parse", "HEAD")
    target = os.path.join(VENDOR, "bulletproof_core")
    if os.path.lexists(target):
        if os.path.islink(target) or not os.path.isdir(target):
            print("refusing: %s is not a plain directory" % target, file=sys.stderr)
            return 1
        shutil.rmtree(target)   # a file the core dropped must not linger
    record = {"source": SOURCE, "commit": commit, "files": {}}
    for rel in FILES + (LICENSE_NAME,):
        src = os.path.join(core, "LICENSE") if rel == LICENSE_NAME else os.path.join(core, "src", rel)
        dst = os.path.join(VENDOR, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(src, dst)
        record["files"][rel] = sha256(dst)
    with open(RECORD, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("vendored %d files from %s at %s" % (len(record["files"]), SOURCE, commit))
    return 0


if __name__ == "__main__":
    sys.exit(main())
