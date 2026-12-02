#!/usr/bin/env python3
"""Set the HOST CONSTANTS of the hardened-mode scripts for one governed account.

The root-run installers and the change-impact validator name the governed account
literally (its name, home and uid): they run under `env -i` and as root, where neither
$HOME nor $USER can be trusted, and several blocks must stay byte-identical across files
so the root side can verify them. This repo ships them for the EXAMPLE account
`alice` (home /Users/alice, uid 501). Before using hardened mode on your machine:

    python3 scripts/set-host-constants.py --user bob            # home/uid from the passwd db
    python3 scripts/set-host-constants.py --user bob --home /Users/bob --uid 502 --repo ~/src/governance-plugin
    git diff                                                    # REVIEW before any sudo run
    git commit -m "host constants for bob" -- <the files listed>

It rewrites ONLY the files in HOST_CONSTANT_FILES, and only the example values
(/Users/alice, the word `alice`, uid 501 in the uid guards, and the default plugin
checkout path). Run it on a clean checkout; running it twice with different users is
not supported (start again from git). See docs/HARDENED-MODE.md.

--codex-path PATH also sets CODEX_PATH_ALLOWED in scripts/disable_all_hooks_tripwire.py:
a project env may then set CODEX_PATH only to PATH. Without it the tripwire does not treat
CODEX_PATH as a governance knob. The tripwire also reads the account's own
<home>/.claude/settings{,.local}.json (it walks up from the project), so a PATH that differs
from a CODEX_PATH set there is refused here rather than denying every tool call later.

--enforcing-plugin ID (repeatable) adds install ids (`<plugin>@<marketplace>`) to the ones the
tripwire watches (EXTRA_ENFORCING_PLUGINS), for an enforcing plugin installed under another
marketplace name. The shipped ids stay watched.

Three of the rewritten files (change_impact/build_settings_candidate.py,
change_impact/smoke.py, scripts/change-impact-ctl.sh) are pinned by sha256 inside
scripts/install-change-impact-gate.sh, so a rewrite without a repin leaves that installer
refusing them (MANIFEST PIN MISMATCH). This script therefore re-pins in the same run
(scripts/repin-installers.py); --no-repin skips that and leaves the tree inconsistent.

Two things the pins cannot do for you:
- The root install stages the manifest from the git objects of the COMMIT you pass it, not
  from the working tree. Commit the rewritten files and pins, then install that commit.
- install-change-impact-gate.sh also checks the launcher ALREADY INSTALLED on the host
  (/usr/local/governance-lib/verified_run.py) against LAUNCHER_SHA256. That pin is
  sha256(scripts/verified_run.py) of this tree, which host constants do not change; a host
  still running another launcher must install this one first (harden-hook-env.sh
  --upgrade-v7b, or install-second-workstation-core-guards.sh --upgrade-v7b on a second workstation).
"""
import argparse
import importlib.util
import json
import os
import pwd
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE_USER, EXAMPLE_HOME, EXAMPLE_UID = "alice", "/Users/alice", 501
EXAMPLE_REPO = EXAMPLE_HOME + "/Code/plugins/governance-plugin"
HOST_CONSTANT_FILES = (
    "scripts/add-tripwire-to-managed.sh",
    "scripts/build-governance-venv.sh",
    "scripts/change-impact-ctl.sh",
    "scripts/harden-governance-ownership.sh",
    "scripts/harden-hook-env.sh",
    "scripts/harden-managed-hook-paths.sh",
    "scripts/install-change-impact-gate.sh",
    "scripts/install-second-workstation-core-guards.sh",
    "scripts/move-hooks-to-managed.sh",
    "scripts/pin-governance-interpreters.sh",
    "scripts/pin-sessionend-python.sh",
    "change_impact/build_settings_candidate.py",
    "change_impact/smoke.py",
)


def rewrite(text, user, home, uid, repo):
    """Return TEXT with the example account's constants replaced by the given ones.

    The single definition of the substitution: the test suites apply it to fixtures written
    for the example account, so they expect exactly what this script writes."""
    n = text.replace(EXAMPLE_REPO, repo)
    n = n.replace(EXAMPLE_HOME, home)
    n = re.sub(r"\b%s\b" % EXAMPLE_USER, user, n)
    n = re.sub(r"\bOWNER_UID=%d\b" % EXAMPLE_UID, "OWNER_UID=%d" % uid, n)
    n = n.replace("(uid %d)" % EXAMPLE_UID, "(uid %d)" % uid)
    n = n.replace('in %d) ;; *) exit 0 ;; esac' % EXAMPLE_UID, 'in %d) ;; *) exit 0 ;; esac' % uid)
    return n


CODEX_PATH_FILE = "scripts/disable_all_hooks_tripwire.py"
_CODEX_PATH_LINE = re.compile(r'(?m)^CODEX_PATH_ALLOWED = "[^"\n]*"$')


def valid_codex_path(path):
    """True for an absolute path that can sit inside a Python string literal unescaped."""
    return path.startswith("/") and not any(c in path for c in "\"'$`\\ \n\r\t")


def set_codex_path(text, path):
    """Return TEXT (the tripwire) with CODEX_PATH_ALLOWED set to PATH ("" = no restriction)."""
    if path and not valid_codex_path(path):
        raise ValueError("refusing CODEX_PATH %r" % path)
    new, count = _CODEX_PATH_LINE.subn(lambda _m: 'CODEX_PATH_ALLOWED = "%s"' % path, text)
    if count != 1:
        raise ValueError("%s: expected one CODEX_PATH_ALLOWED line, found %d" % (CODEX_PATH_FILE, count))
    return new


def settings_codex_paths(home):
    """[(file, value)] for each CODEX_PATH the account's user settings set in their env block.
    The tripwire checks these files too: it walks from the project up to /, past <home>."""
    out = []
    for name in ("settings.json", "settings.local.json"):
        p = os.path.join(home, ".claude", name)
        try:
            with open(p, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        env = data.get("env") if isinstance(data, dict) else None
        if isinstance(env, dict):
            out.extend((p, v) for k, v in env.items() if str(k).upper() == "CODEX_PATH")
    return out


_PLUGIN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9_.-]*")
_EXTRA_PLUGINS_LINE = re.compile(r"(?m)^EXTRA_ENFORCING_PLUGINS = \([^\n]*\)$")


def set_enforcing_plugins(text, ids):
    """Return TEXT (the tripwire) with EXTRA_ENFORCING_PLUGINS set to IDS (() = none)."""
    for i in ids:
        if not _PLUGIN_ID.fullmatch(i):
            raise ValueError("refusing plugin id %r" % i)
    body = ", ".join('"%s"' % i for i in ids) + ("," if len(ids) == 1 else "")
    new, count = _EXTRA_PLUGINS_LINE.subn(lambda _m: "EXTRA_ENFORCING_PLUGINS = (%s)" % body, text)
    if count != 1:
        raise ValueError("%s: expected one EXTRA_ENFORCING_PLUGINS line, found %d" % (CODEX_PATH_FILE, count))
    return new


def repin():
    """Run scripts/repin-installers.py on this tree; return its exit status."""
    spec = importlib.util.spec_from_file_location(
        "repin_installers", os.path.join(ROOT, "scripts", "repin-installers.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.main([])


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--user", required=True, help="the governed account name")
    ap.add_argument("--home", help="its home (default: from the password database)")
    ap.add_argument("--uid", type=int, help="its uid (default: from the password database)")
    ap.add_argument("--repo", help="default plugin checkout path used by the installers")
    ap.add_argument("--codex-path",
                    help="the only CODEX_PATH a project env may set (tripwire); default: no restriction")
    ap.add_argument("--enforcing-plugin", action="append", metavar="ID",
                    help="another install id (plugin@marketplace) the tripwire watches; repeatable")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-repin", action="store_true",
                    help="do not re-pin the installers afterwards (leaves the pins stale)")
    a = ap.parse_args(argv)
    if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", a.user) or a.user == "root":
        ap.error("refusing account name %r" % a.user)
    try:
        pw = pwd.getpwnam(a.user)
    except KeyError:
        pw = None
    home = a.home or (pw.pw_dir if pw else None)
    uid = a.uid if a.uid is not None else (pw.pw_uid if pw else None)
    if not home or uid is None:
        ap.error("%s is not in the password database here; pass --home and --uid" % a.user)
    if not home.startswith("/") or any(c in home for c in "\"'$`\\ \n"):
        ap.error("refusing home %r" % home)
    repo = a.repo or os.path.join(home, "Code", "plugins", "governance-plugin")
    if a.codex_path is not None and not valid_codex_path(a.codex_path):
        ap.error("refusing --codex-path %r (an absolute path without quotes, spaces or $)" % a.codex_path)
    if a.codex_path:
        want = a.codex_path.strip().lower()
        for p, v in settings_codex_paths(home):
            if not isinstance(v, str) or v.strip().lower() != want:
                ap.error("refusing --codex-path: %s sets CODEX_PATH to another value, and the "
                         "tripwire reads that file from every project below %s, so it would refuse "
                         "every tool call. Pass that value, or change the setting first." % (p, home))
    for i in a.enforcing_plugin or ():
        if not _PLUGIN_ID.fullmatch(i):
            ap.error("refusing --enforcing-plugin %r (expected plugin@marketplace)" % i)

    total = 0
    edits = [(rel, lambda s: rewrite(s, a.user, home, uid, repo)) for rel in HOST_CONSTANT_FILES]
    if a.codex_path is not None:
        edits.append((CODEX_PATH_FILE, lambda s: set_codex_path(s, a.codex_path)))
    if a.enforcing_plugin:
        edits.append((CODEX_PATH_FILE, lambda s: set_enforcing_plugins(s, a.enforcing_plugin)))
    for rel, edit in edits:
        p = os.path.join(ROOT, rel)
        s = open(p, encoding="utf-8").read()
        n = edit(s)
        if n != s:
            changed = sum(1 for x, y in zip(s.splitlines(), n.splitlines()) if x != y)
            total += changed
            print("%-48s %d line(s)" % (rel, changed))
            if not a.dry_run:
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(n)
    print("set-host-constants: %d line(s) %s for %s (home %s, uid %d)."
          % (total, "would change" if a.dry_run else "changed", a.user, home, uid))
    if a.dry_run:
        return 0
    if a.no_repin:
        print("set-host-constants: --no-repin: the installer pins are now STALE; run scripts/repin-installers.py")
        return 0
    rc = repin()
    if rc:
        return rc
    print("set-host-constants: next: review `git diff`, commit these files, and install THAT commit "
          "(the root installer verifies the committed objects). install-change-impact-gate.sh also needs "
          "this tree's launcher installed first (harden-hook-env.sh --upgrade-v7b).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
