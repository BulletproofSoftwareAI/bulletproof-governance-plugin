#!/usr/bin/python3 -I
"""Root-owned launcher for governance hooks referenced from managed settings.

Supersedes verified-run.sh (2026-10-04). Same protection, safer runtime:

Why the launcher exists: ~/.claude/scripts/governance is root-owned but its
PARENT ~/.claude/scripts is owned by alice, so a session could rename the
real directory aside and plant a look-alike whose guards just `exit 0`. This
launcher refuses (exit 2, which BLOCKS a PreToolUse/Stop hook) unless the
script and every directory from it up to the governance root are root-owned,
not symlinks, and not group- or world-writable. A non-root user cannot create
root-owned files, so a planted replacement always fails.

Why Python -I and not /bin/bash: a #!/bin/bash launcher sources $BASH_ENV and
imports BASH_FUNC_* functions from the environment, and a project
`.claude/settings.json` `env` block reaches every hook process (verified live
2026-10-04). Managed commands now call this inside `env -i`, and `-I` makes the
launcher immune to PYTHON* variables and the user site even if it is ever
invoked from a dirty environment.

Python targets are exec'd with `-s` (no user site; ~/Library/Python/3.9 is
user-writable). PYTHONPATH is kept only when it is exactly the root-owned
/usr/local/governance-lib (estate_constraint_gate needs yaml from there).

V-7b (2026-10-05): Apple's /usr/bin/python3 sets sys.pycache_prefix to
$HOME/Library/Caches/com.apple.python unless -I/-E is given, and the hook command
pins HOME=/Users/alice, so `-s` hooks read bytecode from a user-writable
directory: a planted pyc carrying the source's mtime and size ran instead of the
root-owned source. Every child now gets PYTHONPYCACHEPREFIX=PYCACHE_PREFIX
(inherited PYTHONPYCACHEPREFIX/PYTHONDONTWRITEBYTECODE dropped first; bash targets
that call python3 inherit it), and Python targets run with
`-s -X pycache_prefix=PYCACHE_PREFIX`. The dir is root-owned and precompiled by
root (governance_pycache.py); a stale pyc there only costs latency.

Usage (inside the managed command's clean environment):
  /usr/bin/python3 -I /usr/local/governance-lib/verified_run.py /usr/bin/python3 <gov-script> [args]
  /usr/bin/python3 -I /usr/local/governance-lib/verified_run.py /bin/bash <gov-script> [args]
Python 3.9 stdlib only.
"""
import os
import pwd
import stat
import sys

# The governed account's governance dir, from the password database (root-controlled), never
# from $HOME: the hook process environment is untrusted. The uid guard in every managed
# command ensures only the governed account reaches this launcher.


def _pw_home():
    """The password-database home, or None when this uid has no entry (a container run with
    --user <uid>, a CI sandbox). $HOME is never the substitute: main() refuses instead."""
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return None


_PW_HOME = _pw_home()
GOVROOT = os.path.join(_PW_HOME, ".claude", "scripts", "governance") if _PW_HOME else None
ALLOWED_INTERPRETERS = ("/usr/bin/python3", "/bin/bash")
LIB_PYTHONPATH = "/usr/local/governance-lib"
PYCACHE_PREFIX = "/usr/local/governance-lib/pycache"
# [emit.py] files a gate loads from GOVROOT/_vendor; each must pass the
# same root-owned chain check as the gate itself, or the hook is refused.
_COMPLETION_VENDOR = ("_vendor/harness/emit.py", "_vendor/harness/gates.py", "_vendor/notify_shim.py")
VENDOR_REQUIRED = {
    "completion_claim_gate.py": _COMPLETION_VENDOR,
    "subagent_completion_gate.py": _COMPLETION_VENDOR,  # imports completion_claim_gate
}
_IDENT = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_DROP_EXACT = frozenset({"BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "DEVELOPER_DIR",
                         "PROMPT_COMMAND", "BASH_XTRACEFD", "NODE_OPTIONS", "PERL5OPT",
                         "PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE"})
_DROP_PREFIXES = ("PYTHON", "BASH_FUNC_", "DYLD_", "LD_")


def check_chain(path, root):
    """None when path and every directory up to root are root-owned, real, not g/o-writable."""
    if os.path.normpath(path) != path or "//" in path:
        return "%s is not a normalised path" % path
    if not (path == root or path.startswith(root.rstrip("/") + "/")):
        return "%s is outside %s" % (path, root)
    p = path
    while True:
        try:
            st = os.lstat(p)
        except OSError:
            return "%s is missing" % p
        if stat.S_ISLNK(st.st_mode):
            return "%s is a symlink" % p
        if st.st_uid != 0:
            return "%s is not root-owned (uid %d)" % (p, st.st_uid)
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return "%s is group- or world-writable (mode %o)" % (p, stat.S_IMODE(st.st_mode))
        if p == root:
            return None
        parent = os.path.dirname(p)
        if parent == p:
            return "walked past / without reaching %s" % root
        p = parent


def build_argv(interp, script, args):
    if interp == "/usr/bin/python3":
        return [interp, "-s", "-X", "pycache_prefix=" + PYCACHE_PREFIX, script] + list(args)
    return [interp, script] + list(args)


def clean_child_env(env):
    out = {}
    for k, v in env.items():
        if not k or k[0].isdigit() or any(c not in _IDENT for c in k):
            continue
        if k == "PYTHONPATH":
            if v == LIB_PYTHONPATH:
                out[k] = v
            continue
        if k in _DROP_EXACT or k.startswith(_DROP_PREFIXES):
            continue
        out[k] = v
    out["PYTHONPYCACHEPREFIX"] = PYCACHE_PREFIX
    # CISO M2: a bash target that calls python3 without -s must not load the user site
    # (~/Library/Python/*/site-packages, usercustomize.py), which alice can write.
    out["PYTHONNOUSERSITE"] = "1"
    return out


def die(msg):
    sys.stderr.write("GOVERNANCE TAMPER CHECK FAILED: %s. Refusing to run the hook; ask the operator "
                     "to inspect %s (sudo ls -la).\n" % (msg, GOVROOT or "the governance root"))
    sys.exit(2)


def main(argv):
    if GOVROOT is None:
        die("uid %d has no password-database entry, so its governance root is unknown" % os.getuid())
    if len(argv) < 2:
        die("usage: verified_run.py <interpreter> <script> [args]")
    interp, script, args = argv[0], argv[1], argv[2:]
    if interp not in ALLOWED_INTERPRETERS:
        die("interpreter %s is not allowed" % interp)
    err = check_chain(script, GOVROOT)
    if err:
        die(err)
    for dep in VENDOR_REQUIRED.get(os.path.basename(script), ()):
        err = check_chain(GOVROOT + "/" + dep, GOVROOT)
        if err:
            die("vendored dependency: " + err)
    try:
        os.execve(interp, build_argv(interp, script, args), clean_child_env(dict(os.environ)))
    except OSError as exc:
        die("cannot exec %s: %s" % (interp, exc))


if __name__ == "__main__":
    main(sys.argv[1:])
