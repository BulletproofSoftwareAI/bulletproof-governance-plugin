"""Shared helpers for the T15 root-script suites (R4-T4; spec §11, §16 C-2, §16b, §18, §19).

The installer and the control script are written after these tests (R4-T5). Until they
exist, every case that needs one fails with an AssertionError that starts with
"installer/ctl not implemented", never with an import or collection error.

Environment:
  CI_SCRIPTS_DIR   directory holding install-change-impact-gate.sh and change-impact-ctl.sh
                   (default: <repo>/scripts). Mutation runs point it at mutated temp copies.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Tuple

from _harness import SOURCE_DIR
import _host as H

REPO_ROOT = os.path.dirname(SOURCE_DIR)
SCRIPTS_DIR = os.path.abspath(os.environ.get("CI_SCRIPTS_DIR") or os.path.join(REPO_ROOT, "scripts"))
INSTALLER = os.path.join(SCRIPTS_DIR, "install-change-impact-gate.sh")
CTL = os.path.join(SCRIPTS_DIR, "change-impact-ctl.sh")
BUILDER = os.path.join(SOURCE_DIR, "build_settings_candidate.py")
SPEC = os.path.join(SOURCE_DIR, "docs", "spec.md")
FIXTURE_MANAGED = H.fixture(os.path.join(SOURCE_DIR, "tests", "fixtures", "managed-settings.sample.json"))

MANAGED = "/Library/Application Support/ClaudeCode/managed-settings.json"
LIB = "/usr/local/governance-lib"
CTL_INSTALLED = LIB + "/change-impact-ctl.sh"
SENTINEL = LIB + "/change-impact-gate.mode"

# R4-H1: the exact unprivileged prefix, for the account the tree is configured for (_host).
ASUSER = "/usr/bin/sudo -u %s /usr/bin/env -i HOME=%s PATH=/usr/bin:/bin" % (H.USER, H.HOME)

# §11.0 C-2 mandatory header, line by line.
HEADER = [
    "#!/bin/bash",
    "set -euo pipefail",
    "cd /",
    "export PATH=/usr/bin:/bin:/usr/sbin:/sbin",
    "export HOME=/var/root",
    "for v in $(/usr/bin/env | /usr/bin/sed -n 's/^\\(PYTHON[A-Z_]*\\)=.*/\\1/p'); do unset \"$v\"; done",
    "unset BASH_ENV ENV CDPATH GIT_DIR GIT_WORK_TREE GIT_CONFIG GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM",
    "umask 022",
    'PY="/usr/bin/python3 -I"',
]


def not_implemented(path: str) -> AssertionError:
    rel = os.path.relpath(path, REPO_ROOT) if path.startswith(REPO_ROOT) else path
    return AssertionError("installer/ctl not implemented: %s is missing (T15 / R4-T5 writes it)" % rel)


def require(path: str) -> str:
    """Return the file's text, or raise the meaningful red failure."""
    if not os.path.isfile(path):
        raise not_implemented(path)
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def extract_block(text: str, name: str, where: str) -> str:
    """Return the lines strictly between `# BEGIN <name>` and `# END <name>` (column 0)."""
    begin = "# BEGIN %s\n" % name
    end = "# END %s\n" % name
    nb = len(re.findall(r"(?m)^# BEGIN %s$" % re.escape(name), text))
    ne = len(re.findall(r"(?m)^# END %s$" % re.escape(name), text))
    if nb != 1 or ne != 1:
        raise AssertionError("%s: expected exactly one '# BEGIN %s' / '# END %s' pair at column 0, found %d/%d"
                             % (where, name, name, nb, ne))
    body = text.split("\n" + begin, 1)[1] if not text.startswith(begin) else text[len(begin):]
    return body.split(end, 1)[0]


# ---------------------------------------------------------------------------
# A small bash scanner: enough structure for the static rules, not a full parser.
# ---------------------------------------------------------------------------


def shell_view(text: str, blank_dq: bool = False) -> Tuple[str, List[Tuple[int, str]]]:
    """Return (view, unquoted_vars).

    view: the script with comments removed, line continuations joined (newline kept as a
    space), and the CONTENT of single-quoted strings replaced by spaces (newlines kept),
    so embedded Python never looks like shell. Double-quoted text is kept, unless
    blank_dq is set: then it is replaced by "_" except for `$(...)` command
    substitutions inside it, which stay visible.
    unquoted_vars: (line_no, name) for every $NAME / ${NAME...} outside double quotes.
    """
    out = []
    unq: List[Tuple[int, str]] = []
    i, n, line = 0, len(text), 1
    state = "n"
    depth = 0  # $( nesting inside double quotes
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
        if state == "n":
            if c == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    out.append("  ")
                    line += 1
                else:
                    out.append(text[i:i + 2])
                i += 2
                continue
            if c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
                j = text.find("\n", i)
                j = n if j < 0 else j
                out.append(" " * (j - i))
                i = j
                continue
            if c == "'":
                state = "s"
                out.append("'")
                i += 1
                continue
            if c == '"':
                state = "d"
                depth = 0
                out.append('"')
                i += 1
                continue
            if c == "$":
                m = re.match(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", text[i:])
                if m:
                    unq.append((line, m.group(1)))
            out.append(c)
            i += 1
            continue
        if state == "s":
            if c == "'":
                state = "n"
                out.append("'")
            else:
                out.append("\n" if c == "\n" else " ")
            i += 1
            continue
        # double quotes
        if c == "\\" and i + 1 < n:
            out.append(text[i:i + 2] if (not blank_dq or depth) else "__")
            i += 2
            continue
        if c == "$" and text[i:i + 2] == "$(":
            depth += 1
            out.append("$(")
            i += 2
            continue
        if depth and c == ")":
            depth -= 1
            out.append(")")
            i += 1
            continue
        if c == '"' and not depth:
            state = "n"
            out.append('"')
            i += 1
            continue
        if blank_dq and not depth and c != "\n":
            out.append("_")
        else:
            out.append(c)
        i += 1
    return "".join(out), unq


_SEP = re.compile(r"\|\||&&|;;|[;|&`]|\$\(|\(|\)|(?:^|(?<=\s))[{}](?=\s|$)"
                  r"|\bthen\b|\bdo\b|\belse\b|\belif\b|\bif\b|\bwhile\b|\buntil\b")


def segments(view: str) -> List[Tuple[int, str]]:
    """Split the shell view into simple-command segments: (line_no, text)."""
    segs: List[Tuple[int, str]] = []
    for ln, raw in enumerate(view.split("\n"), 1):
        for part in _SEP.split(raw):
            p = part.strip()
            if p:
                segs.append((ln, p))
    return segs


def strip_assignments(seg: str) -> str:
    """Drop leading NAME=value words (value may be quoted)."""
    s = seg
    while True:
        m = re.match(r'[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?=("[^"]*"|\'[^\']*\'|\S*)\s*', s)
        if not m or m.end() == 0:
            return s
        s = s[m.end():]


def first_word(seg: str) -> str:
    s = strip_assignments(re.sub(r"^!\s+", "", seg))
    if not s:
        return ""
    m = re.match(r'"[^"]*"|\S+', s)
    return m.group(0) if m else ""


def defined_functions(view: str) -> List[str]:
    names = re.findall(r"(?m)^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)", view)
    names += re.findall(r"(?m)^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)", view)
    return sorted(set(names))


BUILTINS = {
    "[", "[[", "]]", "test", "echo", "printf", "local", "export", "unset", "set", "cd", "umask", "trap",
    "exit", "return", "read", "shift", "for", "in", "case", "esac", "fi", "done", "true", "false", ":",
    "declare", "readonly", "exec", "wait", "break", "continue", "let", "shopt", "getopts", "printf",
}


def manifest_paths() -> List[str]:
    return [
        "change_impact/change_impact_gate.py",
        "change_impact/impact_ledger.py",
        "change_impact/change_impact_classifier.py",
        "change_impact/change_impact_fingerprint.py",
        "change_impact/change_impact_probe.py",
        "change_impact/build_settings_candidate.py",
        "change_impact/smoke.py",
        "scripts/change-impact-ctl.sh",
    ]


def blocks_by_name(text: str) -> Dict[str, int]:
    return {m: len(re.findall(r"(?m)^# BEGIN %s$" % m, text)) for m in ("SAFEIO", "OBJVERIFY", "VALIDATOR",
                                                                        "REVERTFILTER")}
