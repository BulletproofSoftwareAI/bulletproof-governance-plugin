#!/usr/bin/env python3
"""Suppression guard (W2-7): refuse a diff that quietens a check instead of passing it.

    suppression_guard.py --base REF [--head REF] [--repo DIR] [--exceptions FILE]
    suppression_guard.py --diff FILE|- [--repo DIR] [--exceptions FILE]

A deterministic check over a unified diff. It refuses three kinds of change unless an
exception record names the file, the line and the reason:

  1. an ADDED suppression marker in code: noqa (also the flake8/ruff file-level forms),
     type: ignore, nosec, eslint-disable, @ts-ignore, @ts-nocheck, @ts-expect-error,
     pylint disable/skip-file, pyright: ignore, mypy: ignore-errors, nosemgrep,
     gitleaks:allow, pragma: allowlist secret, NOSONAR, nolint, rubocop:disable,
     shellcheck disable, hadolint ignore, pragma: no cover;
  2. a NEWLY SKIPPED or focused test: pytest.mark.skip/skipif/xfail (as a decorator, a
     module-level pytestmark or a pytest.param mark), pytest.skip(/xfail(/importorskip(,
     unittest.skip, skipTest(, raise SkipTest, it/test/describe .skip( and .only(,
     xit(/xtest(/xdescribe(, Go t.Skip(, JUnit @Disabled/@Ignore, Rust #[ignore];
  3. LOOSENED lint, test, scan or CI configuration. In a config file (pyproject.toml,
     setup.cfg, tox.ini, .flake8, ruff/mypy/pylint/eslint/tsconfig/jest/vitest/golangci/
     rubocop/pre-commit/coverage/codecov/sonar config, Makefile, CI workflows and
     composite actions): an added line that ignores, excludes, disables or
     skips something, sets continue-on-error/allow_failure, `|| true`, `|| exit 0`,
     `set +e`, `if: false`, `--exit-zero`, `--no-verify`, or turns strictness off; an
     entry added inside an existing ignore/exclude/disable list (seen through the diff's
     context lines: list items, lines indented under the key, or every line under a table
     whose name holds a loosening word); any entry added to a scanner ignore file (.gitleaksignore,
     .semgrepignore, .trivyignore, .eslintignore, .prettierignore); a removed numeric
     threshold (coverage fail-under, --max-warnings) that does not come back at least as
     strict, and a removed strictness, select or warnings-as-errors setting whose key does
     not come back;
     a removed CI line (a workflow, .gitlab-ci.yml, Jenkinsfile, Makefile, tox or nox file)
     that ran or used a test, lint or scan tool (the CHECK_COMMAND list) no added line of
     that file runs again; a deleted config file (one finding); a workflow renamed out of
     .github/workflows; and a document renamed into a checked file.

A line removed and added again counts as unchanged only occurrence for occurrence: in
the same hunk for markers and skips, in the same file for config lines. Documentation
files (.md, .rst, .txt, .adoc) are not checked for markers or skips. The exception record
itself is not checked for markers (its "line" fields quote them); in --base mode with the
default record, every entry a change adds to it is printed, so a reviewer sees it.

EXCEPTION RECORD. `.bulletproof/suppression-exceptions.json`:

    {"exceptions": [
      {"path": "src/app.py", "line": "import plugin  # noqa: F401",
       "reason": "re-exported for the plugin loader; removing it breaks entry points"}
    ]}

An entry allows every finding in file `path` whose line, without surrounding white space,
is exactly `line` (file-level findings use "(file deleted)", "(file renamed to NEW)" under
the old path, or "(file renamed from OLD)" under the new path for a document renamed into
code). `reason` must be at least 8 characters. It is read from the side being checked:
the --head commit with --head, the working tree otherwise, or --exceptions FILE (which
must exist; it is then the record whose quoted lines are exempt from the marker checks). A malformed record is an error, never an empty list. A change can add its
own exception record, so protect `.bulletproof/` with CODEOWNERS: the record is how a
person, not the change's author, accepts a suppression.

TWO PARTS. `classify` holds the rules above. `additions` refuses more and never less: what
`classify` refuses stays refused. It adds:
  - a threshold or strictness setting that does not come back for itself: each removed one needs
    an added one of its own, in the same file and table, at least as strict, and a further added
    threshold weaker than the removed ones is refused;
  - a rule taken out of `select` or `extend-select` that is no longer selected for that tool in
    that file: by its own code, a shorter one of the same letters (`E` for `E501`; `S` does not
    cover `SIM`), `PL` for pylint's four, or `ALL`. The lines are read twice, plainly and with
    more knowledge of TOML and INI, and what either reading refuses is refused: so a list laid
    out in an unusual way may be refused although no rule is lost;
  - an entry added to an ignore list nested under another key (codecov's `coverage:` `ignore:`);
  - a CI line that names a check tool (the CHECK_COMMAND list) and is removed or changed in any
    way: it must come back word for word, once for each time it was there. Not compared:
    indentation, a comment, the version in an unquoted `uses: action@version`, plain install
    lines (`pip install ruff`), and in a YAML file the values of `needs`, `key`, `restore-keys`,
    `name` and `id`, which normally run nothing.

REFUSED ALTHOUGH HARMLESS. Some honest edits are refused too, and need an exception record for
the line: a CI line that names a check tool and changes for a good reason (a new option, a
matrix entry, a path, an install line with a variable or a second command), a check moved to
another file or into a script, a tool replaced by another one, a cache key or step id that loses
a tool's name, two jobs that trade their thresholds, a one-line JSON config that is only
reformatted, a removed `extend-select` whose rules `select` still covers, a removed rule that the
tool still selects in a part of the file the diff does not show, a comment that names such a
setting and is removed or moved from behind a table header or a value, a threshold moved to
another table or written in another TOML spelling (`report.fail_under`), a selected rule that
the tool has renamed, one moved so far inside its list that the diff does not show the list's
key beside its new place, a rewritten `select` expression, a routine exclusion (the rules match
words such as `exclude` and `skip`), a step added to a job whose name holds such a word, and a config file moved to another folder.

LIMITS. Check lines are compared as text, one by one. NOT noticed: a check line that stays word
for word but no longer runs, because of the lines around it or its new place (`exit 0` above it,
a new `if:`, a job that never runs), a check that runs through a name (a YAML anchor, a matrix
entry called `name`), arguments that change on a line of their own which names no tool, a check
run by a tool the list does not know, and what a script or a Makefile target called by CI does.
The same goes for an exemption (`continue-on-error: true`) moved from one job to another when
the hunk shows `jobs:`, and for a threshold that comes back only in a printed text or a step
name. A weaker threshold added next to one that stays is not noticed, nor is a strict mode that
is a value (`typeCheckingMode = "strict"`) moved to another table, nor a `strict:` whose value
is an expression and that is dropped from one of two jobs. A table is known only when the hunk
shows its header, and a list only when it shows the list's key: a rule taken out far below
`select` is not seen, nor are rules on unchanged lines that end up under another key. A selected
rule that moves to another tool's list is not noticed either when the list's key is dotted
(`lint.select`), when the other tool's quoted name starts with the first one's name and a dot,
when a CI job writes the config file itself, or when an INI header has other text than a comment
after its `]`. With --diff, a binary change to a file without a known code extension is not
noticed. Changes inside a submodule are read only when git is set to show them
(`diff.submodule=diff`). A warnings
filter that comes back weaker (filterwarnings error to default) is not judged, unless the new
line itself matches an added-line rule. package.json is not checked (its dependency names
collide with the config words). Aliased imports (`from pytest import skip`) are not followed.
Markers are matched as text, so one inside a string or docstring of a code file counts. An entry
added deep inside a long multi-line list is seen only when the list's key is within the diff's
context (five lines in git mode), and not below a `;` comment or a comma in the first column.
A config line with thousands of blanks after a `[` takes minutes to read.

Output: one line per finding (at most 120 characters of the line, control characters escaped), a
ready exception entry for each refused line (with the whole line, however long, since it must
match), then a verdict line that starts REFUSED or PASSED; a check that could not run also
prints a REFUSED line, so read the exit code to tell a refusal from an error. Exit codes: 0
passed, 1 refused, 2 could not check (bad arguments, which print usage only, git failure, an
unreadable or truncated diff, an unreadable file, a malformed exception record, any internal
error). It fails CLOSED.

Standard library only; Python 3.9+.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
import re
import subprocess
import sys
from pathlib import PurePosixPath
from typing import Iterable, NamedTuple, Optional

EXCEPTIONS_FILE = ".bulletproof/suppression-exceptions.json"
MIN_REASON = 8
PLACEHOLDER = "<say here why this is harmless>"  # stands in the entry the guard prints; no reason
SHOW = 120
MAX_FILE = 64 * 1024 * 1024
CONTEXT = 5

DOC_SUFFIXES = {".md", ".markdown", ".rst", ".txt", ".adoc"}

SUPPRESSION_MARKERS = [
    ("noqa", re.compile(r"#\s*(?:(?:flake8|ruff)\s*:\s*)?noqa\b", re.I)),
    ("type: ignore", re.compile(r"#\s*type:\s*ignore\b")),
    ("nosec", re.compile(r"(?:#|//)\s*#?nosec\b")),
    ("eslint-disable", re.compile(r"(?://|/\*|<!--|\{/\*|^)\s*\*?\s*eslint-disable\b")),
    ("@ts-ignore", re.compile(r"@ts-ignore\b")),
    ("@ts-nocheck", re.compile(r"@ts-nocheck\b")),
    ("@ts-expect-error", re.compile(r"@ts-expect-error\b")),
    ("pylint: disable", re.compile(r"#\s*pylint:\s*(?:disable|skip-file)\b")),
    ("pyright: ignore", re.compile(r"#\s*pyright:\s*ignore\b")),
    ("mypy: ignore-errors", re.compile(r"#\s*mypy:\s*ignore[-_]errors\b")),
    ("nosemgrep", re.compile(r"(?:#|//|/\*)\s*nosemgrep\b")),
    ("gitleaks:allow", re.compile(r"gitleaks:allow\b")),
    ("pragma: allowlist secret", re.compile(r"pragma:\s*allowlist\s+secret\b")),
    ("NOSONAR", re.compile(r"(?:#|//|/\*)\s*NOSONAR\b")),
    ("nolint", re.compile(r"(?://|/\*)\s*nolint(?:nextline|begin)?\b", re.I)),
    ("rubocop:disable", re.compile(r"#\s*rubocop:\s*(?:disable|todo)\b")),
    ("shellcheck disable", re.compile(r"#\s*shellcheck\s+disable\b")),
    ("hadolint ignore", re.compile(r"#\s*hadolint\s+ignore\b")),
    ("pragma: no cover", re.compile(r"#\s*pragma:\s*no\s*cover\b")),
]

SKIP_MARKERS = [
    ("pytest.mark.skip", re.compile(r"\b(?:pytest\s*\.\s*)?mark\s*\.\s*(?:skip|skipif|xfail)\b")),
    ("pytest.skip()", re.compile(r"\bpytest\s*\.\s*(?:skip|xfail|importorskip)\s*\(")),
    ("unittest.skip", re.compile(r"\bunittest\.(?:skip(?:If|Unless)?|expectedFailure)\b|@expectedFailure\b")),
    ("skipTest()", re.compile(r"\.skipTest\s*\(")),
    ("raise SkipTest", re.compile(r"\braise\s+(?:unittest\.)?SkipTest\b")),
    ("it/test/describe.skip()", re.compile(r"\b(?:it|test|describe|context|suite)\s*\.\s*(?:concurrent\s*\.\s*)?(?:skip|only|skipIf|runIf|todo)\b")),
    ("xit/xtest/xdescribe()", re.compile(r"\bx(?:it|test|describe)\s*\(|^\s*f(?:it|describe)\s*\(|\btest\.fixme\b")),
    ("t.Skip()", re.compile(r"\b[tb]\.Skip(?:f|Now)?\s*\(")),
    ("@Disabled", re.compile(r"@Disabled\b")),
    ("@Ignore", re.compile(r"@Ignore\b")),
    ("#[ignore]", re.compile(r"#\[\s*ignore\b")),
]

CONFIG_NAMES = {
    "pyproject.toml", "setup.cfg", "tox.ini", "pytest.ini", ".flake8", ".pylintrc", "pylintrc",
    "mypy.ini", ".mypy.ini", "ruff.toml", ".ruff.toml", ".coveragerc", ".eslintrc", "tsconfig.json",
    ".golangci.yml", ".golangci.yaml", ".rubocop.yml", ".pre-commit-config.yaml", ".gitlab-ci.yml",
    ".gitleaks.toml", ".bandit", "Jenkinsfile", "azure-pipelines.yml", ".travis.yml",
    "Makefile", "codecov.yml", ".codecov.yml", "codecov.yaml", ".codecov.yaml", ".rubocop_todo.yml",
    ".golangci.toml", ".golangci.json", "sonar-project.properties", "noxfile.py",
}
CONFIG_PATTERNS = [
    re.compile(r"\.eslintrc\.(?:json|js|cjs|mjs|yml|yaml)$"),
    re.compile(r"eslint\.config\.(?:js|cjs|mjs|ts)$"),
    re.compile(r"tsconfig\.[\w.-]+\.json$"),
    re.compile(r"(?:jest|vitest)\.config\.(?:js|cjs|mjs|ts|json)$"),
]
IGNORE_FILES = {".gitleaksignore", ".semgrepignore", ".trivyignore", ".eslintignore", ".prettierignore"}

LOOSEN_WORDS = re.compile(r"ignore|exclude|omit|disable|skip|allowlist|whitelist|baseline", re.I)
LOOSEN_ADDED = [
    ("adds an ignore", re.compile(r"(?<!warn_unused_)ignore", re.I)),
    ("adds an exclusion", re.compile(r"\b(?:extend-exclude|exclude|omit)\b", re.I)),
    ("disables a rule", re.compile(r"disable|[\"']off[\"']", re.I)),
    ("skips a check", re.compile(r"\bskip|SKIP=", re.I)),
    ("continue-on-error: true", re.compile(r"continue-on-error[\"']?\s*:\s*[\"']?true\b", re.I)),
    ("allow_failure: true", re.compile(r"allow_failure[\"']?\s*:\s*[\"']?true\b", re.I)),
    ("|| true", re.compile(r"\|\|\s*(?:(?:true|:|exit\s+0)\s*(?:$|[;)&|#\"'])|echo\b)")),
    ("set +e", re.compile(r"\bset\s+\+e\b")),
    ("if: false", re.compile(r"^\s*-?\s*[\"']?if[\"']?\s*:\s*[\"']?(?:false|\$\{\{\s*false\s*\}\})[\"']?\s*(?:#.*)?$", re.I)),
    ("--exit-zero", re.compile(r"--exit-?zero\b", re.I)),
    ("--no-verify", re.compile(r"--no-verify\b")),
    ("fail_ci_if_error: false", re.compile(r"fail_ci_if_error[\"']?\s*:\s*[\"']?false\b", re.I)),
    ("exit-code: 0", re.compile(r"\bexit-code[\"']?\s*:\s*[\"']?0\b|--exit-code[=\s]+[\"']?0\b", re.I)),
    ("deselects tests", re.compile(r"--deselect\b|\s-[km]\s+[\"']?not\b")),
    ("turns strictness off", re.compile(
        r"[\"']?(?:strict\w*|noImplicit\w*|noUnused\w*|disallow_\w+|warn_\w+|check_untyped_defs)[\"']?\s*[:=]\s*"
        r"(?:false|no|off|0)\b", re.I)),
    ("skips library checks", re.compile(r"[\"']?skipLibCheck[\"']?\s*[:=]\s*true\b", re.I)),
]
# Words that look like a loosening but are not one; removed from a line before it is matched.
BENIGN = re.compile(r"--disable-pip-version-check|exclude-newer\b", re.I)
# `ignore_missing_imports = false`, `"skipLibCheck": false`: turning an ignore OFF enables checking.
# A strictness key that merely contains one of those words (warn_unused_ignores) is not an ignore.
ENABLING = re.compile(r"""^\s*["']?(?!warn_|disallow_|strict|noImplicit|noUnused|check_)[\w.-]*"""
                      r"""(?:ignore|skip|disable|exclude)[\w.-]*["']?\s*[:=]\s*["']?false["']?\s*,?\s*$""", re.I)
ESLINT_OFF = re.compile(r"""[:=]\s*["']?(?:off|0)["']?\s*,?\s*$""", re.I)
CI_NAMES = {".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", ".travis.yml", "Makefile", "tox.ini", "noxfile.py"}
ROOT_SCOPED = {"Makefile", "noxfile.py", ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "Jenkinsfile", ".pre-commit-config.yaml",
               "pyproject.toml", "setup.cfg", "tox.ini", "pytest.ini", ".flake8", "mypy.ini", ".coveragerc",
               "ruff.toml", ".ruff.toml", ".eslintrc", "tsconfig.json"}
FLAG_RULES = {"continue-on-error: true", "allow_failure: true", "|| true", "set +e", "if: false", "--exit-zero",
              "--no-verify", "fail_ci_if_error: false", "exit-code: 0", "deselects tests"}
# A removed setting that made a check stricter, its key, and which way is looser for a number.
TIGHTEN_REMOVED = [
    ("removes a coverage threshold", re.compile(r"(fail_under|--cov-fail-under|fail-under)", re.I), "lower"),
    ("removes a warnings limit", re.compile(r"(--max-warnings)", re.I), "higher"),
    ("removes a strictness setting", re.compile(r"(\bstrict\w*|disallow_\w+|warn_unused_ignores|check_untyped_defs|noImplicit\w*)",
                                                re.I), None),
    ("removes selected rules", re.compile(r"^\s*((?:extend-)?select)\b", re.I), None),
    ("removes a warnings-as-errors setting", re.compile(r"(filterwarnings|-W\s*error|-Werror)", re.I), None),
]
CHECK_COMMAND = re.compile(
    r"\b(pytest|unittest|tox|nox|ruff|flake8|pylint|mypy|pyright|eslint|tsc|jest|vitest|mocha|"
    r"go\s+test|go\s+vet|golangci-lint|cargo\s+(?:test|clippy)|rubocop|rspec|bandit|semgrep|gitleaks|trivy|"
    r"codeql|npm\s+(?:run\s+)?(?:test|lint)|yarn\s+(?:test|lint)|pnpm\s+(?:test|lint)|make\s+(?:test|lint|check)|"
    r"pre-commit|pip-audit|npm\s+audit|snyk|checkov|hadolint|shellcheck|black|prettier|mvn\s+(?:test|verify)|"
    r"gradle\w*\s+(?:test|check)|dotnet\s+test)\b",
    re.I)
KEY_LINE = re.compile(r"""^\s*-?\s*["']?([\w.@/*-]+)["']?\s*[:=]""")


class Line(NamedTuple):
    path: str        # the file this line belongs to (the old path for a removed line)
    number: int      # its line number on its own side
    text: str
    kind: str        # "+", "-" or " " (context)
    section: int     # which file section of the diff
    hunk: int        # which hunk (unique across the diff)


class Section(NamedTuple):
    old_path: Optional[str]
    new_path: Optional[str]
    renamed: bool
    deleted: bool


class Finding(NamedTuple):
    path: str
    number: int
    kind: str
    what: str
    text: str


class GuardError(Exception):
    """The check could not run. Exit 2."""


# ---------- diff parsing ----------

def _c_unquote(text: str) -> str:
    """A path as git writes it: C-quoted when it has to be ("a\\tb", octal escapes for raw bytes)."""
    if not (len(text) >= 2 and text[0] == '"' and text[-1] == '"'):
        return text
    body, out, i = text[1:-1], bytearray(), 0
    simple = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out += ch.encode("utf-8", "surrogateescape")
            i += 1
            continue
        nxt = body[i + 1:i + 2]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif re.fullmatch(r"[0-7]{3}", body[i + 1:i + 4]):
            out.append(int(body[i + 1:i + 4], 8) & 0xFF)
            i += 4
        else:
            raise GuardError(f"cannot read the quoted path {text!r}")
    return out.decode("utf-8", "surrogateescape")


def _side_path(raw: str, prefix: str) -> Optional[str]:
    raw = raw.rstrip("\r")
    if raw.startswith('"'):
        m = re.match(r'"(?:[^"\\]|\\.)*"', raw)
        raw = m.group(0) if m else raw
    else:
        raw = raw.split("\t", 1)[0]
    raw = _c_unquote(raw)
    if raw == "/dev/null":
        return None
    return raw[len(prefix):] if raw.startswith(prefix) else raw


CODE_SUFFIXES = {".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rb", ".java", ".kt", ".rs",
                 ".sh", ".bash", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".php", ".swift", ".scala", ".toml",
                 ".yml", ".yaml", ".json", ".cfg", ".ini", ".vue", ".svelte", ".html", ".htm", ".erb",
                 ".m", ".mm", ".dart", ".lua", ".pl", ".r", ".ex", ".exs", ".clj", ".groovy", ".gradle", ".properties"}
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


METADATA = ("new file mode", "deleted file mode", "old mode", "new mode", "rename from", "rename to", "copy from", "copy to")
METADATA_PAIRS = (("new file mode", "index"), ("deleted file mode", "index"), ("old mode", "new mode"),
                  ("rename from", "rename to"), ("copy from", "copy to"), ("changed content", "index"))
PARSED_COPIES: list[str] = []  # whole-file copies the last parse_diff saw, whose lines the diff does not show


def parse_diff(text: str) -> tuple[list[Section], list[Line]]:
    """The file sections and the added, removed and context lines of a unified diff.

    Lines are split on LF only (a form feed or U+2028 inside a source line is part of that line,
    as git counts it). A hunk is read for exactly the number of lines its header announces; a
    hunk that ends early, or input that holds text but no diff, is an error.
    """
    sections: list[Section] = []
    lines: list[Line] = []
    copies: list[str] = []
    cur = {"old": None, "new": None, "renamed": False, "deleted": False, "rename_from": None, "rename_to": None,
           "plus_seen": False, "minus_header": False, "hunks": 0, "meta": False, "copied_to": None,
           "new_blob": False, "similarity": False, "seen": set()}
    open_section = False
    old_no = new_no = old_left = new_left = 0
    hunk_id = -1
    recognised = False

    def close() -> None:
        nonlocal open_section
        if open_section and cur["minus_header"] and not cur["plus_seen"]:
            raise GuardError(f"the diff is truncated: {_safe(cur['old'] or '/dev/null')} has a --- header and no "
                             f"+++ header")
        if open_section and not cur["minus_header"] and cur["new_blob"]:
            raise GuardError(f"the diff is truncated: {_safe(cur['rename_to'] or '?')} names content it does not show")
        if open_section and not cur["minus_header"] and cur["similarity"] and not (cur["renamed"] or cur["copied_to"]):
            raise GuardError("the diff is truncated: a similarity line with no rename or copy after it")
        half = next((one for one, other in METADATA_PAIRS if one in cur["seen"] and other not in cur["seen"]), None)
        if open_section and not cur["minus_header"] and half:
            raise GuardError(f"the diff is truncated: a `{half}` line without the line git writes after it")
        if open_section and not cur["minus_header"] and not cur["meta"]:
            raise GuardError("the diff is truncated: a `diff --git` line with nothing after it")
        if open_section and cur["plus_seen"] and cur["hunks"] == 0:
            raise GuardError(f"the diff is truncated: {_safe(cur['new'] or cur['old'] or '?')} has file headers and "
                             f"no hunk")
        if open_section and cur["copied_to"] and not _is_doc(cur["copied_to"]):
            copies.append(cur["copied_to"])
        if open_section:
            old = cur["old"] if cur["old"] is not None or not cur["rename_from"] else cur["rename_from"]
            new = cur["new"] if cur["new"] is not None or not cur["rename_to"] else cur["rename_to"]
            deleted = cur["deleted"] or (cur["plus_seen"] and cur["new"] is None and old is not None)
            sections.append(Section(old, new, cur["renamed"], deleted))
        open_section = False

    def start() -> None:
        nonlocal open_section
        close()
        cur.update(old=None, new=None, renamed=False, deleted=False, rename_from=None, rename_to=None,
                   plus_seen=False, minus_header=False, hunks=0, meta=False, copied_to=None, new_blob=False,
                   similarity=False, seen=set())
        open_section = True

    raw_lines = text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    for raw in raw_lines:
        if raw.endswith("\r"):
            raw = raw[:-1]
        if old_left > 0 or new_left > 0:
            if raw == "\\ No newline at end of file":
                continue
            tag, body = raw[:1], raw[1:]
            sec = len(sections)
            if tag == "+" and new_left > 0:
                lines.append(Line(cur["new"] or "", new_no, body, "+", sec, hunk_id))
                new_no, new_left = new_no + 1, new_left - 1
                continue
            if tag == "-" and old_left > 0:
                lines.append(Line(cur["old"] or cur["new"] or "", old_no, body, "-", sec, hunk_id))
                old_no, old_left = old_no + 1, old_left - 1
                continue
            if tag in (" ", "") and old_left > 0 and new_left > 0:
                lines.append(Line(cur["new"] or cur["old"] or "", new_no, body, " ", sec, hunk_id))
                old_no, new_no, old_left, new_left = old_no + 1, new_no + 1, old_left - 1, new_left - 1
                continue
            raise GuardError(f"the diff is truncated or malformed: a hunk of {cur['new'] or cur['old']} ends early")
        if raw.startswith(("diff --cc ", "diff --combined ", "@@@")):
            raise GuardError("the diff is a combined (merge) diff, which this guard cannot read; check each parent")
        if raw.startswith("Binary files ") or raw.startswith("GIT binary patch"):
            cur["new_blob"] = False  # the binary notice is the content git shows for it
            cur["seen"].add("index")
            m = re.match(r"Binary files (.+) and (.+) differ$", raw)
            target = cur["new"] or cur["old"] or (_side_path(m.group(2), "b/") or _side_path(m.group(1), "a/")
                                                  if m else None) or ""
            if not target or _is_config(target) or PurePosixPath(target).suffix.lower() in CODE_SUFFIXES \
                    or PurePosixPath(target).name in IGNORE_FILES:
                raise GuardError(f"the diff shows {target} as binary; make it with `git diff --text`")
            cur["meta"] = True
            continue
        if open_section and raw.startswith(("old mode ", "new mode ", "deleted file mode ", "new file mode ",
                                            "similarity index ", "dissimilarity index ", "rename from ",
                                            "rename to ", "copy from ", "copy to ")):
            cur["meta"] = True
            cur["seen"].update(k for k in METADATA if raw.startswith(k + " "))
            if raw.startswith(("similarity index ", "dissimilarity index ")) and not raw.endswith(" 100%"):
                cur["seen"].add("changed content")  # its index line and hunk follow
            cur["similarity"] = cur["similarity"] or raw.startswith(("similarity index ", "dissimilarity index "))
        idx = re.match(r"index ([0-9a-f]+)\.\.([0-9a-f]+)", raw) if open_section else None
        if idx:
            cur["seen"].add("index")
        if idx and idx.group(1) != idx.group(2):
            empty = ("e69de29", "473a0f4c")  # the empty blob (SHA-1, SHA-256): nothing to show
            a, b = idx.group(1), idx.group(2)
            if not ((set(a) == {"0"} and b.startswith(empty)) or (set(b) == {"0"} and a.startswith(empty))):
                cur["new_blob"] = True  # the content changed: its hunk (or a binary notice) must follow
        if raw.startswith("diff --git ") or (raw.startswith("--- ") and not open_section):
            recognised = True
            start()
            if raw.startswith("--- "):
                cur["old"] = _side_path(raw[4:], "a/")
                cur["minus_header"] = True
            else:  # a section with no ---/+++ lines (an empty file deleted or added) is named by this line
                rest = raw[len("diff --git "):]
                half = (len(rest) - 1) // 2
                qm = re.match(r'("(?:[^"\\]|\\.)*") ("(?:[^"\\]|\\.)*")$', rest)
                if qm:  # git quotes a path with special characters on both sides
                    cur["rename_from"], cur["rename_to"] = _side_path(qm.group(1), "a/"), _side_path(qm.group(2), "b/")
                elif rest.startswith("a/") and rest[half:half + 3] == " b/" and rest[2:half] == rest[half + 3:]:
                    cur["rename_from"] = cur["rename_to"] = rest[2:half]  # the same path on both sides, spaces too
                else:
                    gm = re.match(r"diff --git a/(\S+) b/(\S+)$", raw)
                    if gm:
                        cur["rename_from"], cur["rename_to"] = gm.group(1), gm.group(2)
        elif raw.startswith("--- "):
            recognised = True
            if cur["plus_seen"]:
                start()  # a plain `diff -u` concatenation: a new file without a `diff --git` line
            cur["old"] = _side_path(raw[4:], "a/")
            cur["minus_header"] = True
        elif raw.startswith("+++ "):
            if not cur["minus_header"] or cur["plus_seen"]:
                raise GuardError(f"the diff is malformed: a +++ line that is not a file header ({_safe(raw[:40])!r}); "
                                 f"a hunk holds more lines than its header announces")
            cur["new"] = _side_path(raw[4:], "b/")
            cur["plus_seen"] = True
        elif raw.startswith("rename from "):
            cur["renamed"], cur["rename_from"] = True, _c_unquote(raw[len("rename from "):])
        elif raw.startswith("rename to "):
            cur["renamed"], cur["rename_to"] = True, _c_unquote(raw[len("rename to "):])
            cur["new"] = cur["new"] or cur["rename_to"]
            cur["old"] = cur["old"] or cur["rename_from"]
        elif raw.startswith("copy to "):
            cur["copied_to"] = _c_unquote(raw[len("copy to "):])
            cur["new"] = cur["new"] or cur["copied_to"]
        elif raw.startswith("deleted file mode"):
            cur["deleted"] = True
        elif raw.startswith(("+", "-", " ")) and not raw.startswith(("+++ ", "--- ")):
            raise GuardError(f"the diff is malformed: a line outside any hunk ({raw[:40]!r}); a hunk holds more "
                             f"lines than its header announces")
        else:
            m = _HUNK.match(raw)
            if m:
                if not cur["plus_seen"]:
                    raise GuardError("the diff is malformed: a hunk with no ---/+++ file headers")
                cur["hunks"] += 1
                recognised = True
                hunk_id += 1
                old_no, new_no = int(m.group(1)), int(m.group(3))
                old_left = 1 if m.group(2) is None else int(m.group(2))
                new_left = 1 if m.group(4) is None else int(m.group(4))
    if old_left > 0 or new_left > 0:
        raise GuardError("the diff is truncated: its last hunk ends early")
    close()
    PARSED_COPIES[:] = copies
    if text.strip() and not recognised:
        raise GuardError("the input holds text but no unified diff")
    return sections, lines


# ---------- classification ----------

def _is_doc(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in DOC_SUFFIXES


def _is_workflow(path: Optional[str]) -> bool:
    if not path:
        return False
    p = PurePosixPath(path)
    in_workflows = len(p.parts) == 3 and p.parts[0] == ".github" and p.parts[1] == "workflows"
    in_circle = len(p.parts) == 2 and p.parts[0] == ".circleci"
    action = p.name in ("action.yml", "action.yaml")
    return (in_workflows or in_circle or action) and p.suffix.lower() in (".yml", ".yaml")


def _gh_workflow(path: Optional[str]) -> bool:
    p = PurePosixPath(path or "")
    return len(p.parts) == 3 and p.parts[:2] == (".github", "workflows") and p.suffix.lower() in (".yml", ".yaml")


def _is_config(path: Optional[str]) -> bool:
    if not path:
        return False
    name = PurePosixPath(path).name
    return name in CONFIG_NAMES or any(p.search(name) for p in CONFIG_PATTERNS) or _is_workflow(path)


def _is_ci(path: Optional[str]) -> bool:
    return bool(path) and (_is_workflow(path) or PurePosixPath(path).name in CI_NAMES)


def _comment_free(text: str) -> str:
    """A config line without a trailing `#` comment, so a comment that mentions `ignore` is not a loosening."""
    quote = ""
    for i, ch in enumerate(text):
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1].isspace()):
            return text[:i]
    return text


_INSTALL_SEGMENT = re.compile(r"\s*(?:-\s*)?(?:sudo\s+)?(?:(?:python3?\s+-m\s+)?pip3?\s+install|"
                              r"uv\s+pip\s+install|npm\s+(?:install|ci|i)|pnpm\s+(?:install|add)|"
                              r"yarn\s+(?:install|add)|apt(?:-get)?\s+install|brew\s+install|gem\s+install|"
                              r"go\s+install)(?=\s|$)[^&|;`$()]*")


_RUN_KEY = re.compile(r"\s*(?:-\s*)?run:\s")
_QUOTED = re.compile(r"""'[^'$`]*'|"[^"$`]*\"""")


def _install_only(text: str, path: str) -> bool:
    """True when every shell segment of a CI line is a package install (`pip install pytest`), so removing it
    removes no check. A line that also runs anything else (`pip install x && echo ok`, `npm i; true`) is not.
    `run:` is a key in a YAML file only: in a Makefile it is a target, and the words after it name other targets.
    A quoted argument separates no commands (`'pytest; python_version < "3.12"'`), unless the line has a backslash,
    which could escape the quote."""
    if path.lower().endswith((".yml", ".yaml")):
        text = _RUN_KEY.sub("", text, count=1) if _RUN_KEY.match(text) else text
    if "\\" not in text:
        text = _QUOTED.sub("_", text)
    segments = [seg for seg in re.split(r"&&|\|\||;|\||\n", text) if seg.strip()]
    return bool(segments) and all(_INSTALL_SEGMENT.fullmatch(seg) for seg in segments)


def _numbers(text: str, key: str) -> list[Optional[float]]:
    """The number given to each `key` on this line, in order (`fail_under = 85`, `--max-warnings 0 ... --max-warnings
    10`); None for an occurrence with no number."""
    out: list[Optional[float]] = []
    for m in re.finditer(re.escape(key), text, re.I):
        n = re.match(r"""["']?\s*[:=\s]\s*["']?(-?\d+(?:\.\d+)?)(?![\d_.eExXoObB])""", text[m.end():])
        out.append(float(n.group(1)) if n else None)  # `9_0`, `1e2`, `0x5A` are not read, so prove nothing
    return out


def _number(text: str, key: str) -> Optional[float]:
    nums = _numbers(text, key)
    return nums[0] if nums else None


def _pairs_cancel(lines: list[Line], scope) -> set[int]:
    """Indexes of + and - lines that cancel occurrence for occurrence (same text, same scope)."""
    plus: dict[tuple, list[int]] = {}
    minus: dict[tuple, list[int]] = {}
    for i, ln in enumerate(lines):
        if ln.kind == " " or not ln.text.strip():
            continue
        key = (scope(ln), ln.text.strip())
        (plus if ln.kind == "+" else minus).setdefault(key, []).append(i)
    out: set[int] = set()
    for key, adds in plus.items():
        rems = minus.get(key, [])
        n = min(len(adds), len(rems))
        out.update(adds[:n])
        out.update(rems[:n])
    return out


_HEADER = re.compile(r"^\s*\[+\s*([^\]]+?)\s*\]+\s*$")


def _governing_keys(lines: list[Line]) -> list[Optional[str]]:
    """For each line of a config file, the key or table it is an entry of, as far as the hunk shows it.

    A table header (`[tool.ruff.lint.per-file-ignores]`) governs every line under it when its name holds a
    loosening word; otherwise a key governs the lines indented under it (`per-file-ignores =` then
    `    src/b.py: E501`) and the items of the list it opens (`ignore = [` ... `]`).
    """
    out: list[Optional[str]] = []
    state: dict[tuple[int, str], Optional[tuple[str, int, bool]]] = {}
    for ln in lines:
        sides = ("-", "+") if ln.kind == " " else (("-",) if ln.kind == "-" else ("+",))
        cur = state.get((ln.hunk, sides[-1]))
        if not _is_config(ln.path):
            out.append(None)
            continue
        text, stripped = ln.text, ln.text.strip()
        indent = len(text) - len(text.lstrip())
        new = cur
        hm = _HEADER.match(text)
        km = KEY_LINE.match(text)
        if hm and not km:
            new = (hm.group(1), -1, True)
            name = hm.group(1)
        elif km:
            # an entry of the loosening table, of the key it is indented under, or a YAML list item written at
            # the key's own indent (`exclude:` then `- os: ubuntu-latest`)
            if cur and ((cur[2] and LOOSEN_WORDS.search(cur[0])) or (not cur[2] and indent > cur[1])
                        or (not cur[2] and stripped.startswith("- ") and indent >= cur[1])):
                name = cur[0]  # an entry of the loosening table, or of the key it is indented under
            else:
                new = (km.group(1), indent, False)
                name = km.group(1)
        elif stripped.startswith(("]", "}")) and cur and not cur[2] and indent <= cur[1]:
            name, new = cur[0], None
        elif stripped and indent == 0 and not stripped.startswith(("-", "\"", "'", "#")) and cur and not cur[2]:
            name, new = None, None
        else:
            name = cur[0] if cur else None
        for side in sides:
            state[(ln.hunk, side)] = new
        out.append(name)
    return out


def classify(sections: list[Section], lines: Iterable[Line], exceptions_path: str) -> list[Finding]:
    lines = list(lines)
    findings: list[Finding] = []
    same_hunk = _pairs_cancel(lines, lambda ln: ln.hunk)
    gov_at = _governing_keys(lines)
    # a config line cancels only within its file AND under the same list key: an entry moved from `select`
    # to `ignore` is an addition to `ignore`
    keyed = [ln._replace(section=(ln.section, gov_at[i])) for i, ln in enumerate(lines)]
    same_file = _pairs_cancel(keyed, lambda ln: ln.section)

    deleted_sections = {n for n, s in enumerate(sections) if s.deleted}
    for s in sections:
        if s.renamed and s.old_path and s.new_path and _is_doc(s.old_path) and not _is_doc(s.new_path):
            findings.append(Finding(s.new_path, 0, "suppression", "renames a document (not checked for markers) "
                                    "into a checked file", f"(file renamed from {s.old_path})"))
        if s.deleted and _is_config(s.old_path):
            findings.append(Finding(s.old_path, 0, "loosened config", "deletes a check config file",
                                    "(file deleted)"))
        elif s.renamed and s.old_path and PurePosixPath(s.old_path).name in ROOT_SCOPED and \
                PurePosixPath(s.old_path).parent != PurePosixPath(s.new_path or "").parent:
            findings.append(Finding(s.old_path, 0, "loosened config", "moves a check config file where it no "
                                    "longer applies", f"(file renamed to {s.new_path})"))
        elif s.renamed and s.new_path and (_is_config(s.new_path) or PurePosixPath(s.new_path).name in IGNORE_FILES) \
                and not _is_config(s.old_path):
            findings.append(Finding(s.new_path, 0, "loosened config", "renames a file into a check config file "
                                    "(its lines are not shown)", f"(file renamed from {s.old_path})"))
        elif s.renamed and _is_config(s.old_path) and (
                not _is_config(s.new_path) or _gh_workflow(s.old_path) != _gh_workflow(s.new_path)
                or _is_workflow(s.old_path) and not _is_workflow(s.new_path)
                or (PurePosixPath(s.old_path).name != PurePosixPath(s.new_path or "").name
                    and not _gh_workflow(s.old_path))
                or PurePosixPath(s.old_path).parent != PurePosixPath(s.new_path or "").parent):  # mypy.ini -> pytest.ini: the tool no longer finds it
            findings.append(Finding(s.old_path, 0, "loosened config", "moves a check config file where it no "
                                    "longer applies", f"(file renamed to {s.new_path})"))

    # what an added line of each file adds back: check-command tools and threshold settings
    readded_tools: dict[int, set[str]] = {}
    readded_settings: dict[tuple[int, str], list[str]] = {}
    for ln in lines:
        if ln.kind != "+":
            continue
        body = _comment_free(ln.text)
        for m in CHECK_COMMAND.finditer(body):
            readded_tools.setdefault(ln.section, set()).add(re.sub(r"\s+", " ", m.group(1).lower()))
        for _, rx, _ in TIGHTEN_REMOVED:
            m = rx.search(body)
            if m:
                readded_settings.setdefault((ln.section, m.group(1).lower()), []).append(body)

    for i, ln in enumerate(lines):
        stripped = ln.text.strip()
        path = ln.path
        name = PurePosixPath(path).name
        config = _is_config(path)
        if ln.kind == " " or not stripped:
            continue
        if path == exceptions_path:
            continue
        if ln.kind == "+":
            if name in IGNORE_FILES and not stripped.startswith("#") and i not in same_file:
                findings.append(Finding(path, ln.number, "loosened config", "adds an entry to a scanner ignore file",
                                        stripped))
                continue
            if not _is_doc(path) and i not in same_hunk:
                for label, rx in SUPPRESSION_MARKERS:
                    if rx.search(ln.text):
                        findings.append(Finding(path, ln.number, "suppression", f"adds '{label}'", stripped))
                        break
                for label, rx in SKIP_MARKERS:
                    if rx.search(ln.text):
                        findings.append(Finding(path, ln.number, "skipped test", f"skips a test ({label})", stripped))
                        break
            if config and i not in same_file and not stripped.startswith("#"):
                body = ln.text if "||" in ln.text or _is_workflow(path) and "#" in ln.text else _comment_free(ln.text)
                body = BENIGN.sub("", body)
                # word rules read the line without its comment; flag rules (|| true, --exit-zero, set +e...) read
                # all of it, so a quoted '#' cannot hide them
                hit = None if ENABLING.search(body) else next((label for label, rx in LOOSEN_ADDED
                                                                if rx.search(body)), None)
                if hit is None:
                    raw_body = BENIGN.sub("", ln.text)
                    hit = next((label for label, rx in LOOSEN_ADDED if label in FLAG_RULES and rx.search(raw_body)),
                               None)
                if hit is None and "eslint" in name.lower() and ESLINT_OFF.search(body):
                    hit = "disables a rule"
                key = gov_at[i]
                own = KEY_LINE.match(ln.text)
                if hit is None and key and LOOSEN_WORDS.search(key) and not stripped.startswith(("#", "]", "}")) \
                        and not _HEADER.match(ln.text) and not ENABLING.search(body) and \
                        not (own and own.group(1) == key):
                    hit = f"adds an entry to `{key}`"
                if hit:
                    findings.append(Finding(path, ln.number, "loosened config", hit, stripped))
        else:
            if not config or i in same_file or ln.section in deleted_sections:
                continue  # a deleted file is one finding ("(file deleted)"), not one per line
            body = _comment_free(ln.text)
            hit = None
            for label, rx, looser in TIGHTEN_REMOVED:
                for m in rx.finditer(body):  # every setting on the line: one restored threshold hides no other
                    setting = m.group(1).lower()
                    if looser is None and re.search(re.escape(m.group(1)) + r"""["']?\s*[:=]\s*["']?(?:false|0)\b""",
                                                    body, re.I):
                        continue  # the removed line had the check off; removing it is not a loosening
                    back = readded_settings.get((ln.section, setting), [])
                    if back and looser:
                        def norm(v):  # --max-warnings -1 means no limit
                            return float("inf") if looser == "higher" and v is not None and v < 0 else v
                        olds = [norm(v) for v in _numbers(body, setting)]

                        def as_strict(line: str) -> bool:  # every occurrence, position by position
                            news = [norm(v) for v in _numbers(line, setting)]
                            return len(news) == len(olds) and all(
                                o is not None and n is not None and (n >= o if looser == "lower" else n <= o)
                                for o, n in zip(olds, news))
                        if olds and all(as_strict(b) for b in back):
                            continue  # the same thresholds came back at least as strict
                    elif back:
                        continue  # the setting came back; an added line that turns it off is caught on its own
                    hit = label
                    break
                if hit:
                    break
            whole = ln.text
            if hit is None and _is_ci(path) and not stripped.startswith("#") and not re.match(r"\s*-?\s*name:", whole) and not _install_only(whole, path):
                tools = {re.sub(r"\s+", " ", m.group(1).lower()) for m in CHECK_COMMAND.finditer(whole)}
                if tools - readded_tools.get(ln.section, set()):
                    hit = "removes a check command from CI"
            if hit:
                findings.append(Finding(path, ln.number, "loosened config", hit, stripped))
    return findings


# ---------- added checks: they only add refusals, `classify` above is never overruled ----------

SELECT_RULE = next(rx for label, rx, _ in TIGHTEN_REMOVED if label == "removes selected rules")
_SELECT_KEYS = ("select", "extend-select")


def _without_comment(text: str) -> str:
    """The line up to its first `#` or `;` outside quotes: more than `_comment_free` takes off, since TOML needs no
    blank before a comment and INI files have `;` comments."""
    quote = ""
    for i, ch in enumerate(text):
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch in "#;":
            return text[:i]
    return text


def _header(text: str, careful: bool) -> Optional[str]:
    """The name in a table header (`[tool.ruff.lint]`), without quotes; None for any other line."""
    line = (_without_comment(text) if careful else _comment_free(text)).strip()
    if not (line.startswith("[") and line.endswith("]")) or line.strip("[ \t")[:1] in ("'", '"', "]", ""):
        return None
    return re.sub(r"\s*\.\s*", ".", line.strip("[] \t").replace('"', "").replace("'", "")) or None


_TABLE_FILES = {".flake8", ".coveragerc", ".pylintrc", "pylintrc", ".bandit"}


def _table_name(header: str, body: list[str]) -> str:
    """The header; for one of several `[[tool.mypy.overrides]]` blocks also the modules it is for, if the hunk shows them."""
    if not body[0].lstrip().startswith("[["):
        return header
    m = re.search(r"^[ \t]*module[ \t]*=[ \t]*(\[[^\]]*|.*)", "\n".join(map(_comment_free, body)), re.M)
    return " ".join([header, *sorted(re.findall(r"""["']([^"']+)["']""", m.group(1)))]) if m else header


def _tables(lines: list[Line], careful: bool) -> list[Optional[str]]:
    """For each line of a TOML or INI file the table it is in, None where the hunk does not show the table's header."""
    out: list[Optional[int]] = []
    tables: list[tuple[str, list[str]]] = []
    state: dict[tuple[int, str], int] = {}
    for ln in lines:
        name = PurePosixPath(ln.path)
        if name.suffix.lower() not in (".toml", ".cfg", ".ini") and name.name not in _TABLE_FILES:
            out.append(None)
            continue
        sides = "-+" if ln.kind == " " else ln.kind
        header = _header(ln.text, careful)
        for side in sides:
            if header:
                state[(ln.hunk, side)] = len(tables)
                tables.append((header, []))
            if (ln.hunk, side) in state:
                tables[state[(ln.hunk, side)]][1].append(ln.text)
        out.append(state.get((ln.hunk, sides[-1])))
    names = [_table_name(*t) for t in tables]
    return [None if i is None else names[i] for i in out]


def _select_place(path: str, table: Optional[str]) -> Optional[str]:
    """Where a `select` applies: the tool of its table, since rules may move between the tables of one tool
    (`tool.ruff` and `tool.ruff.lint`). None: the hunk does not show the table."""
    if PurePosixPath(path).name in ("ruff.toml", ".ruff.toml"):
        return "ruff" if table in (None, "lint") else table
    return ".".join(table.split(".")[:2]) if table else None


# ruff's families are told apart by their letters: S does not cover SIM. Pylint's four are one family.
_PARENT_CODES = {"PLC": "PL", "PLE": "PL", "PLR": "PL", "PLW": "PL"}


def _covers(kept: str, code: str) -> bool:
    letters = re.match(r"[A-Z]*", code).group(0)
    return kept in ("ALL", code) or code.startswith(kept) and (kept[-1:].isdigit() or letters in (kept, "")
                                                       or _PARENT_CODES.get(letters) == kept)


def _codes(text: str, careful: bool) -> set[str]:
    """The rule codes a `select` line or an entry of its list names."""
    body = _without_comment(text) if careful else _comment_free(text)
    body = re.sub(r"""^\s*["']?(?:extend-)?select["']?\s*[:=]""", "", body, flags=re.I)
    codes = {c.upper() for c in re.split(r"""[\s,\[\]"']+""", body) if re.fullmatch(r"[A-Za-z]+\d*|[A-Za-z\d]+(?:-[A-Za-z\d]+)+", c)}
    return codes or ({body.strip()} if body.strip(" \t[]," if careful else " \t[]") else set())  # `select = CODES`: comes back as it was


def _lost_codes(lines: list[Line], gov_at: list[Optional[str]], table_at: list[Optional[str]], careful: bool
                ) -> dict[int, set[str]]:
    """For each removed line the selected rules that no line of the same file and tool still selects."""
    def selects(i: int) -> bool:
        return bool(_is_config(lines[i].path) and (SELECT_RULE.match(lines[i].text) or
                                                   (gov_at[i] or "").lower() in _SELECT_KEYS))
    kept: dict[int, set[tuple[Optional[str], str]]] = {}
    for i, ln in enumerate(lines):
        if ln.kind != "-" and selects(i):
            kept.setdefault(ln.section, set()).update((_select_place(ln.path, table_at[i]), c) for c in _codes(ln.text, careful))
    out = {}
    for i, ln in enumerate(lines):
        if ln.kind == "-" and selects(i):
            place = _select_place(ln.path, table_at[i])
            have = {c for where, c in kept.get(ln.section, ()) if where == place or None in (where, place)}
            out[i] = {c for c in _codes(ln.text, careful) if not any(_covers(k, c) for k in have)}
    return out


def _nested_keys(lines: list[Line], careful: bool) -> list[Optional[str]]:
    """As `_governing_keys`, but a key nested under an ordinary one governs its own entries.

    A table header (`[tool.ruff.lint.per-file-ignores]`) governs every line under it when its name holds a
    loosening word; otherwise a key governs the lines indented under it (`per-file-ignores =` then
    `    src/b.py: E501`) and the items of the list it opens (`ignore = [` ... `]`). A comma or a `;` comment at
    the line's start ends the list only when not `careful`.
    """
    inside = ("-", "\"", "'", "#", ",", ";") if careful else ("-", "\"", "'", "#")
    out: list[Optional[str]] = []
    state: dict[tuple[int, str], Optional[tuple[str, int, bool]]] = {}
    for ln in lines:
        sides = ("-", "+") if ln.kind == " " else (("-",) if ln.kind == "-" else ("+",))
        cur = state.get((ln.hunk, sides[-1]))
        if not _is_config(ln.path):
            out.append(None)
            continue
        text, stripped = ln.text, ln.text.strip()
        indent = len(text) - len(text.lstrip())
        new = cur
        header = _header(text, careful)
        km = KEY_LINE.match(text)
        if header and not km:
            new = (header, -1, True)
            name = header
        elif km:
            # an entry of the loosening table, of the key it is indented under, or a YAML list item written at
            # the key's own indent (`exclude:` then `- os: ubuntu-latest`)
            if cur and ((cur[2] and LOOSEN_WORDS.search(cur[0])) or (not cur[2] and indent > cur[1])
                        or (not cur[2] and stripped.startswith("- ") and indent >= cur[1])):
                name = cur[0]  # an entry of the loosening table, or of the key it is indented under
                if not cur[2] and indent > cur[1] and not LOOSEN_WORDS.search(cur[0]):
                    new = (km.group(1), indent, False)  # a key nested under an ordinary one governs what follows it
            else:
                new = (km.group(1), indent, False)
                name = km.group(1)
        elif stripped.startswith("- ") and cur and not cur[2] and indent < cur[1]:
            name, new = None, None  # back in a list further out
        elif stripped.startswith(("]", "}")) and cur and not cur[2] and indent <= cur[1]:
            name, new = cur[0], None
        elif stripped and indent == 0 and not stripped.startswith(inside) and cur and not cur[2]:
            name, new = None, None
        else:
            name = cur[0] if cur else None
        for side in sides:
            state[(ln.hunk, side)] = new
        out.append(name)
    return out


def _settings(text: str) -> list[tuple["re.Pattern[str]", str, Optional[float]]]:
    """Every threshold and strictness setting on a line: (its rule, its key, its number if the rule compares numbers)."""
    body, out = _comment_free(text), []
    for label, rx, looser in TIGHTEN_REMOVED:
        numbers: dict[str, list[Optional[float]]] = {}
        for m in rx.finditer(body) if rx is not SELECT_RULE else ():
            key = re.sub(r"\s+", " ", m.group(1).lower())
            after = re.match(r"""["']?\s*([:=]?)\s*["']?(false|off|no|none|null|0)?\b""", body[m.end(1):m.end(1) + 80], re.I)
            if looser is None and after and after.group(1) and after.group(2):
                continue  # the check is off on this line: removing it loosens nothing, adding it restores nothing
            if looser is None and body[:m.start(1)][-2:] == "--" and re.match(r"\s+false\b", body[m.end(1):], re.I):
                continue  # `tsc --strict false`
            if label.endswith("strictness setting") and not (after and after.group(1)) and body[:m.start(1)][-2:] != "--":
                continue  # the word, not the setting: `note = "strict"`
            value = None
            if looser:
                if key not in numbers:  # once for all occurrences of the key on the line
                    numbers[key] = _numbers(body[m.start():], m.group(1))
                value = numbers[key].pop(0)
                if value is not None:  # as a strictness: higher is stricter; --max-warnings -1 means no limit
                    value = value if looser == "lower" else float("-inf") if value < 0 else -value
            out.append((rx, key, value))
    return out


def _weaker_settings(lines: list[Line], unchanged: set[int], table_at: list[Optional[str]]
                     ) -> dict[int, str]:
    """The removed lines whose threshold or strictness setting does not come back, and why. Each removed setting needs
    an added one of its own, in the same file and table and at least as strict; an added one weaker than every removed
    one is a loosening too."""
    label_of = {rx: label for label, rx, _ in TIGHTEN_REMOVED}
    compared = {rx for _, rx, looser in TIGHTEN_REMOVED if looser}
    gone: dict[tuple, list[tuple[Optional[float], int]]] = {}
    settings: dict[tuple, list[Optional[float]]] = {}
    out: dict[int, str] = {}
    for i, ln in enumerate(lines):
        if ln.kind == " " or i in unchanged or not _is_config(ln.path):
            continue
        for rx, key, value in _settings(ln.text):
            where = (ln.section, table_at[i], key, rx)
            if ln.kind == "-":
                gone.setdefault(where, []).append((value, i))
            else:
                settings.setdefault(where, []).append(value)
    for (section, table, key, rx), removed in gone.items():
        back = settings.get((section, table, key, rx), [])
        if rx not in compared:
            for _, i in removed[len(back):]:
                out[i] = label_of[rx]
            continue
        left = sorted(b for b in back if b is not None)
        removed.sort(key=lambda r: float("inf") if r[0] is None else r[0], reverse=True)
        for value, i in removed:  # the strictest first, each takes the weakest one that is strict enough
            fit = next((b for b in left if value is not None and b >= value), None)
            if fit is None:
                out[i] = label_of[rx]
            else:
                left.remove(fit)
        value, i = removed[-1]
        if len(back) > len(removed) and (None in back or value is None or min(left, default=value) < value):
            out[i] = label_of[rx]
    return out


# YAML keys whose values normally run nothing: a job's dependencies, cache keys, names and ids. Only the first set
# also speaks for lines without a key of their own: `run:` under `- name:` is no part of the name.
_LISTS_NOTHING_RUNS = {"needs", "restore-keys"}
_RUNS_NOTHING = _LISTS_NOTHING_RUNS | {"key", "name", "id"}
_YAML_KEY = re.compile(r"""^\s*(?:-\s+)?["']?([\w-]+)["']?\s*:(?:\s|$)""")


def _check_line(ln: Line) -> str:
    """A CI line as the check rule compares it: no comment, single blanks, `uses: x@REF` without REF. In YAML also no
    list dash; in a Makefile the dash stays, since there it means that a failure is ignored."""
    line = " ".join(_comment_free(ln.text).split())
    if ln.path.lower().endswith((".yml", ".yaml")):
        line = re.sub(r"^- ", "", line)
    return re.sub(r"^(uses: [\w./-]+)@\S+$", r"\1", line)


def _changed_checks(lines: list[Line], unchanged: set[int], key_at: list[Optional[str]]) -> set[int]:
    """The removed CI lines that name a check tool and do not come back word for word, counted one for one. The words
    are compared, not understood: what the shell would do with a line is not read."""
    def counts(i: int, kind: str) -> bool:
        ln = lines[i]
        if ln.kind != kind or i in unchanged or not _is_ci(ln.path):
            return False
        if not ln.path.lower().endswith((".yml", ".yaml")):
            return True
        own = _YAML_KEY.match(ln.text)
        return own.group(1) not in _RUNS_NOTHING if own else key_at[i] not in _LISTS_NOTHING_RUNS
    added = Counter((ln.section, _check_line(ln)) for i, ln in enumerate(lines) if counts(i, "+"))
    out = set()
    for i, ln in enumerate(lines):
        if counts(i, "-") and CHECK_COMMAND.search(_comment_free(ln.text)) and not _install_only(ln.text, ln.path):
            line = (ln.section, _check_line(ln))
            if added[line] > 0:
                added[line] -= 1
            else:
                out.add(i)
    return out


def additions(sections: list[Section], lines: list[Line], exceptions_path: str) -> list[Finding]:
    """What either reading of the lines refuses. The careful one knows more of TOML and INI (comments, headers, the
    tool a list item belongs to) and so sees more rules and settings lost, but it could also wrongly see one kept: it
    never overrules the plain one. Entries added to an ignore list are left to the plain one. Change only the careful reading, then the guard cannot start to pass what it refused."""
    found = {**_additions(sections, lines, exceptions_path, True), **_additions(sections, lines, exceptions_path, False)}
    return [found[i] for i in sorted(found)]


def _additions(sections: list[Section], lines: list[Line], exceptions_path: str, careful: bool) -> dict[int, Finding]:
    """Loosenings `classify` does not see: a threshold or strictness setting that does not come back for itself in
    its own table, a rule taken out of `select`, an entry of an ignore list nested under another key, a changed
    CI line that names a check tool."""
    key_at, table_at = _nested_keys(lines, careful), _tables(lines, careful)

    def table_counts(i: int, text: str) -> bool:
        """For a strictness setting, and for an item of a multi-line `select`, which names no setting itself."""
        return any(rx.search(text) for _, rx, _ in TIGHTEN_REMOVED) or (
            careful and (key_at[i] or "").lower() in _SELECT_KEYS and text.strip()[:1] not in ("#", ";"))
    keyed = [ln._replace(section=(ln.section, key_at[i], table_at[i] if table_counts(i, ln.text) else None))
             for i, ln in enumerate(lines)]
    unchanged = _pairs_cancel(keyed, lambda ln: ln.section)
    weaker = _weaker_settings(lines, unchanged, table_at)
    lost = _lost_codes(lines, key_at, table_at, careful)
    changed = _changed_checks(lines, unchanged, key_at)
    out: dict[int, Finding] = {}
    for i, ln in enumerate(lines):
        stripped = ln.text.strip()
        if ln.kind == " " or not stripped or i in unchanged or ln.path == exceptions_path or not _is_config(ln.path):
            continue
        if careful and not _without_comment(stripped):
            continue  # a comment selects and sets nothing
        hit = None
        if ln.kind == "-":
            if not sections[ln.section].deleted:  # a deleted file is one finding of `classify`
                hit = weaker.get(i) or ("removes selected rules" if lost.get(i) else None) or (
                    "changes a line that runs or names a check tool" if i in changed else None)
        elif not careful and key_at[i] and LOOSEN_WORDS.search(key_at[i]) and not stripped.startswith(("#", "]", "}")):
            own = KEY_LINE.match(ln.text)
            if not _header(ln.text, False) and not ENABLING.search(BENIGN.sub("", _comment_free(ln.text))) \
                    and not (own and own.group(1) == key_at[i]):
                hit = f"adds an entry to `{key_at[i]}`"
        if hit:
            out[i] = Finding(ln.path, ln.number, "loosened config", hit, stripped)
    return out


def judge(sections: list[Section], lines: Iterable[Line], exceptions_path: str) -> list[Finding]:
    """Every finding of `classify`, and those of `additions` on lines it did not report."""
    lines = list(lines)
    findings = classify(sections, lines, exceptions_path)
    known = {(f.path, f.number, f.text) for f in findings}
    return findings + [f for f in additions(sections, lines, exceptions_path) if (f.path, f.number, f.text) not in known]


# ---------- exception records ----------

def parse_exceptions(raw: str, where: str) -> list[dict[str, str]]:
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise GuardError(f"cannot read the exception record {where}: {exc}") from None
    entries = data.get("exceptions") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise GuardError(f"{where}: expected an object with an \"exceptions\" list")
    out = []
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            raise GuardError(f"{where}: exception {n} is not an object")
        p, line, reason = e.get("path"), e.get("line"), e.get("reason")
        if not (isinstance(p, str) and p.strip()):
            raise GuardError(f"{where}: exception {n} names no file (\"path\")")
        if not (isinstance(line, str) and line.strip()):
            raise GuardError(f"{where}: exception {n} names no line (\"line\", the line's text)")
        if not (isinstance(reason, str) and len(reason.strip()) >= MIN_REASON):
            raise GuardError(f"{where}: exception {n} gives no reason (\"reason\", at least {MIN_REASON} characters)")
        if PLACEHOLDER in reason:
            raise GuardError(f"{where}: exception {n} still has the placeholder instead of a reason")
        path = p
        while path.startswith("./"):
            path = path[2:]
        out.append({"path": path, "line": line.strip(), "reason": reason.strip()})
    return out


def split_allowed(findings: list[Finding], exceptions: list[dict[str, str]]) -> tuple[list[Finding], list[Finding]]:
    keys = {(e["path"], e["line"]) for e in exceptions}
    refused = [f for f in findings if (f.path, f.text) not in keys]
    allowed = [f for f in findings if (f.path, f.text) in keys]
    return refused, allowed


# ---------- input ----------

def _check_ref(ref: str) -> str:
    if not ref or ref.startswith("-"):
        raise GuardError(f"{ref!r} is not a git ref")
    return ref


def _git(repo: str, *args: str, ok_missing: bool = False) -> Optional[str]:
    cmd = ["git", "-C", repo, "-c", "core.quotePath=false", "-c", "diff.noprefix=false",
           "-c", "diff.mnemonicPrefix=false", *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GuardError(f"git {' '.join(args[:2])} could not run: {exc}") from None
    if proc.returncode != 0:
        if ok_missing:
            return None
        err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GuardError(f"git {' '.join(args[:2])} failed: {err[-1] if err else 'exit ' + str(proc.returncode)}")
    return proc.stdout.decode("utf-8", "surrogateescape")


def diff_from_git(repo: str, base: str, head: Optional[str]) -> str:
    # --text: a file .gitattributes marks binary (or -diff) is still shown line by line, so a change cannot hide
    # its own markers by declaring the file binary.
    common = ["diff", "--text", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
              f"-U{CONTEXT}", "-M"]
    if head:
        return _git(repo, *common, f"{_check_ref(base)}...{_check_ref(head)}", "--") or ""
    text = _git(repo, *common, _check_ref(base), "--") or ""
    # The working tree against base misses files git does not track yet; they are added in full.
    listed = _git(repo, "ls-files", "--others", "--exclude-standard", "-z") or ""
    for rel in [p for p in listed.split("\0") if p]:
        full = os.path.join(repo, rel)
        try:
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            if os.path.getsize(full) > MAX_FILE:
                raise GuardError(f"{rel} is over {MAX_FILE // 1024 // 1024} MiB, so it cannot be checked")
            with open(full, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise GuardError(f"cannot read the untracked file {rel}: {exc}") from None
        body = raw.decode("utf-8", "surrogateescape").split("\n")
        if body and body[-1] == "":
            body.pop()
        quoted = '"' + rel.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t").replace("\n", "\\n") + '"'
        text += f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n--- /dev/null\n+++ {quoted[0]}b/{quoted[1:]}\n"
        text += f"@@ -0,0 +1,{len(body)} @@\n" + "".join(f"+{b}\n" for b in body)
    return text


def _record_at(repo: str, ref: Optional[str]) -> Optional[str]:
    if ref is None:
        if os.path.islink(os.path.join(repo, EXCEPTIONS_FILE)) or os.path.islink(os.path.join(repo, ".bulletproof")):
            raise GuardError(f"{EXCEPTIONS_FILE} is a symbolic link; the record must be a regular file")
        try:
            with open(os.path.join(repo, EXCEPTIONS_FILE), encoding="utf-8") as fh:
                return fh.read()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise GuardError(f"cannot read {EXCEPTIONS_FILE}: {exc}") from None
    listed = _git(repo, "ls-tree", _check_ref(ref), "--", EXCEPTIONS_FILE)
    if not (listed or "").strip():
        return None  # the ref has no record (a bad ref already failed above)
    if not listed.startswith("100"):
        raise GuardError(f"{ref}:{EXCEPTIONS_FILE} is not a regular file")
    return _git(repo, "show", f"{ref}:{EXCEPTIONS_FILE}")


def _safe(text: str) -> str:
    """Untrusted text for one log line: control characters (a newline that could forge a verdict line, ESC) escaped."""
    return "".join(c if c.isprintable() or c == " " else repr(c)[1:-1] for c in text)


def run(args: argparse.Namespace) -> int:
    if args.head and not args.base:
        raise GuardError("--head needs --base")
    if args.base:  # every path git prints and every record path is relative to the repository's top
        args.repo = (_git(args.repo, "rev-parse", "--show-toplevel") or "").strip() or args.repo
    base_record = None
    if args.diff is not None:
        try:
            raw = sys.stdin.buffer.read() if args.diff == "-" else open(args.diff, "rb").read()
        except OSError as exc:
            raise GuardError(f"cannot read the diff {args.diff}: {exc}") from None
        text = raw.decode("utf-8", "surrogateescape")
        if not text.strip():
            raise GuardError("the diff is empty: nothing was checked (a failed `git diff` in a pipe looks like this)")
    else:
        text = diff_from_git(args.repo, args.base, args.head)
        since = (_git(args.repo, "merge-base", _check_ref(args.base), _check_ref(args.head)) or "").strip() \
            if args.head else args.base
        base_record = _record_at(args.repo, since or args.base)
    if args.exceptions:
        try:
            with open(args.exceptions, encoding="utf-8") as fh:
                record = fh.read()
        except OSError as exc:
            raise GuardError(f"cannot read the exception record {args.exceptions}: {exc}") from None
        where = args.exceptions
    else:
        record = _record_at(args.repo, args.head) if args.base else _record_at(args.repo, None)
        where = f"{args.head + ':' if args.head else ''}{EXCEPTIONS_FILE}"
    exceptions = parse_exceptions(record, where) if record is not None else []
    try:  # the base record only decides which entries to print as new; a broken one makes them all new
        old = parse_exceptions(base_record, f"{args.base}:{EXCEPTIONS_FILE}") if base_record is not None else []
    except GuardError:
        old = []
    if args.base and not args.exceptions:  # entry for entry: a second record for the same line is new too
        left = Counter((o["path"], o["line"], o["reason"]) for o in old)
        new_entries = []
        for e in exceptions:
            k = (e["path"], e["line"], e["reason"])
            if left[k] > 0:
                left[k] -= 1
            else:
                new_entries.append(e)
    else:
        new_entries = []

    sections, lines = parse_diff(text)
    record_path = EXCEPTIONS_FILE
    if args.exceptions:
        try:
            record_path = os.path.relpath(os.path.abspath(args.exceptions), os.path.abspath(args.repo or "."))
        except ValueError:
            record_path = EXCEPTIONS_FILE
    findings = judge(sections, lines, PurePosixPath(record_path).as_posix())
    findings += [Finding(c, 0, "suppression", "copies a file whose lines the diff does not show (git diff -C)",
                         "(file copied)") for c in PARSED_COPIES]
    refused, allowed = split_allowed(findings, exceptions)
    files = len({ln.path for ln in lines if ln.kind != " "} | {s.old_path or s.new_path for s in sections})
    for f in refused:
        shown = f.text if len(f.text) <= SHOW else f.text[:SHOW - 3] + "..."
        print(f"  {_safe(f.path)}:{f.number}: {f.kind}: {f.what}: {_safe(shown)}")
    for f in allowed:
        print(f"  {_safe(f.path)}:{f.number}: {f.kind}: {f.what}: allowed by exception record")
    for e in new_entries:
        print(f"  NEW exception record entry in this change: {_safe(e['path'])}: {_safe(e['line'][:80])} (reason: "
              f"{_safe(e['reason'][:80])})")
    if refused:
        print(f"  If a change is harmless, add its entry to the list in {EXCEPTIONS_FILE} and write the reason "
              '(a new file is {"exceptions": [ENTRY, ENTRY]}):')
        entries = [json.dumps({"path": path, "line": line, "reason": PLACEHOLDER})
                   for path, line in dict.fromkeys((f.path, f.text) for f in refused)]
        print("    " + ",\n    ".join(entries))
        print(f"REFUSED W2-7 suppression guard: {len(refused)} finding(s) in {files} changed file(s). To allow one, "
              f"add an exception record naming the file, the line and the reason to {EXCEPTIONS_FILE}")
        return 1
    note = f" ({len(allowed)} allowed by exception record)" if allowed else ""
    print(f"PASSED W2-7 suppression guard: {files} changed file(s), no added suppression, skipped test or loosened "
          f"check config{note}")
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Refuse added suppressions, newly skipped tests and loosened check "
                                             "config unless an exception record names the line and the reason.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--base", help="git ref to compare with (the working tree, or --head, is the change)")
    src.add_argument("--diff", help="a unified diff file to check, or - for stdin")
    ap.add_argument("--head", help="with --base: compare base...head (merge base, as a pull request shows it)")
    ap.add_argument("--repo", default=".", help="the repository (default: here)")
    ap.add_argument("--exceptions", help=f"exception record (default: {EXCEPTIONS_FILE} on the checked side)")
    args = ap.parse_args(argv)
    try:
        return run(args)
    except GuardError as exc:
        message = str(exc)
    except Exception as exc:  # any surprise is "could not check", never a pass and never "refused"
        message = f"internal error: {type(exc).__name__}: {exc}"
    print(f"ERROR W2-7 suppression guard: {_safe(message)}", file=sys.stderr)
    print("REFUSED W2-7 suppression guard: the check could not run, so the change is not passed")
    return 2


if __name__ == "__main__":
    sys.exit(main())
