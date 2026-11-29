"""The governed account the hardened-mode scripts are configured for (their HOST CONSTANTS).

The root installers and the builder name the governed account literally: the repo ships
them for the example account, and scripts/set-host-constants.py rewrites them for a real
one. Tests must expect whatever the tree is configured for, so they read the account from
the same constants the scripts carry and never spell it themselves:

  USER, HOME, UID, REPO_DEFAULT   the configured account (from scripts/harden-hook-env.sh,
                                  cross-checked against install-change-impact-gate.sh)
  GOV                             HOME/.claude/scripts/governance
  localize(text)                  text written for the example account -> this account,
                                  using set-host-constants.rewrite() itself
  fixture(path)                   a fixture file, localized (a temp copy only when needed)

Fixtures and synthetic scripts stay written for the example account; localize() maps them.
"""
from __future__ import annotations

import atexit
import importlib.util
import os
import re
import shutil
import tempfile

_TESTS = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(_TESTS))
_SCRIPTS = os.path.join(REPO_ROOT, "scripts")


def _load_set_host_constants():
    spec = importlib.util.spec_from_file_location("set_host_constants",
                                                  os.path.join(_SCRIPTS, "set-host-constants.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _one(pattern: str, rel: str) -> str:
    with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as fh:
        m = re.search(pattern, fh.read())
    if not m:
        raise RuntimeError("host constants: %r not found in %s" % (pattern, rel))
    return m.group(1)


_SHC = _load_set_host_constants()
EXAMPLE_USER, EXAMPLE_HOME, EXAMPLE_UID = _SHC.EXAMPLE_USER, _SHC.EXAMPLE_HOME, _SHC.EXAMPLE_UID

USER = _one(r"(?m)^OWNER=([a-z_][a-z0-9_.-]*)$", "scripts/harden-hook-env.sh")
HOME = _one(r"(?m)^U=(/\S+)$", "scripts/harden-hook-env.sh")
UID = int(_one(r"(?m)^OWNER_UID=(\d+)$", "scripts/harden-hook-env.sh"))
REPO_DEFAULT = _one(r"(?m)^REPO=(/\S+)$", "scripts/install-change-impact-gate.sh")
GOV = HOME + "/.claude/scripts/governance"

# A half-configured tree (one installer rewritten, another not) is a setup error, not a test result.
for _rel in ("scripts/install-change-impact-gate.sh",):
    if int(_one(r"(?m)^OWNER_UID=(\d+)$", _rel)) != UID or _one(r"(?m)^GOV=(/\S+)$", _rel) != GOV:
        raise RuntimeError("host constants disagree between scripts/harden-hook-env.sh and %s; "
                           "re-run scripts/set-host-constants.py on a clean checkout" % _rel)

IS_EXAMPLE = (USER, HOME, UID) == (EXAMPLE_USER, EXAMPLE_HOME, EXAMPLE_UID)


def localize(text: str) -> str:
    """TEXT written for the example account, as set-host-constants.py would write it for this one."""
    if IS_EXAMPLE:
        return text
    return _SHC.rewrite(text, USER, HOME, UID, REPO_DEFAULT)


_TMP = None


def fixture(path: str) -> str:
    """PATH itself when the tree is configured for the example account, else a localized temp copy."""
    global _TMP
    if IS_EXAMPLE:
        return path
    if _TMP is None:
        _TMP = tempfile.mkdtemp(prefix="host-fixtures-")
        atexit.register(shutil.rmtree, _TMP, True)
    out = os.path.join(_TMP, os.path.basename(path))
    if not os.path.exists(out):
        with open(path, encoding="utf-8") as fh:
            text = localize(fh.read())
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text)
    return out


def require_host_layer(what: str) -> None:
    """Skip a host-integration case when the hardened host layer is not installed for the
    configured account (GOV missing). On the configured host itself a skip is a failure
    (_harness.SKIP_FORBIDDEN_UID), so this never hides a broken install there."""
    if not os.path.isdir(GOV):
        from _harness import SkipCase
        raise SkipCase("%s needs the hardened host layer for %s (%s is not installed)"
                       % (what, USER, GOV))


def require_configured_account(what: str) -> None:
    """Skip a case that compares against this machine's live configuration unless the
    running account is the one the HOST CONSTANTS name. Elsewhere the live files belong to
    a different account, so a mismatch says nothing about the code. On the configured host
    a skip is a failure (_harness.SKIP_FORBIDDEN_UID)."""
    import pwd
    try:
        me = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        me = "uid %d (no password-database entry)" % os.getuid()
    if me != USER:
        from _harness import SkipCase
        raise SkipCase("%s compares against the configured account's live files (%s); running as %s"
                       % (what, USER, me))
