#!/usr/bin/env python3
"""Suppression guard (W2-7): refuse a diff that quietens a check instead of passing it.

    suppression_guard.py --base REF [--head REF] [--repo DIR] [--exceptions FILE]
    suppression_guard.py --diff FILE|- [--repo DIR] [--exceptions FILE]

A deterministic check over a unified diff. It refuses three kinds of change unless an
exception record names the file, the line and the reason:

  1. an ADDED suppression marker in code: `# noqa`, `# type: ignore`, `# nosec`,
     `eslint-disable`, `@ts-ignore`, `@ts-nocheck`, `@ts-expect-error`, `pylint: disable`,
     `nosemgrep`, `gitleaks:allow`, `NOSONAR`, `//nolint`, `rubocop:disable`,
     `pragma: no cover`;
  2. a NEWLY SKIPPED test: `@pytest.mark.skip`/`skipif`/`xfail`, `pytest.skip(`,
     `unittest.skip`, `self.skipTest(`, `raise SkipTest`, `it.skip(`/`describe.skip(`/
     `test.skip(`, `xit(`/`xdescribe(`/`xtest(`, Go `t.Skip(`, JUnit `@Disabled`/`@Ignore`,
     Rust `#[ignore]`;
  3. LOOSENED lint, test, scan or CI configuration: in a config file (pyproject.toml,
     setup.cfg, tox.ini, .flake8, ruff/mypy/pylint/eslint/tsconfig/jest/vitest/golangci/
     rubocop/pre-commit config, coverage config, CI workflows), an added line that ignores,
     excludes, disables or skips something, sets `continue-on-error: true`,
     `allow_failure: true`, `|| true`, `--exit-zero`, `--no-verify` or turns strictness off;
     any added line in a scanner ignore file (.gitleaksignore, .semgrepignore,
     .trivyignore, .eslintignore); a removed line that held a threshold or strictness
     setting (`fail_under`, `--cov-fail-under`, `strict`, `select`, `filterwarnings`,
     `--max-warnings`, `disallow_*`, `warn_unused_ignores`); and, in a CI workflow, a
     removed `run:` line that ran a test, lint or scan command. A removed line whose text
     comes back as an added line of the same file is a move, not a loosening.

Documentation files (.md, .rst, .txt, .adoc) are not checked for markers or skips: prose
that names a marker is not a suppression.

EXCEPTION RECORD. `.bulletproof/suppression-exceptions.json` in the repository (or
`--exceptions FILE`):

    {"exceptions": [
      {"path": "src/app.py", "line": "import plugin  # noqa: F401",
       "reason": "re-exported for the plugin loader; removing it breaks entry points"}
    ]}

An entry allows the finding whose file is `path` and whose line, with surrounding white
space removed, is exactly `line`. `reason` must say why in at least 8 characters. Matching
the line's text rather than its number keeps a record valid when lines above it move. A
malformed record is an error, never an empty list.

Output: one line per finding, then a verdict line that starts `REFUSED` or `PASSED`. A
finding prints at most 120 characters of the line.

Exit codes: 0 passed, 1 refused, 2 could not check (bad arguments, git failure, a
malformed exception record). It fails CLOSED: a check that cannot run is not a pass.

Standard library only; Python 3.9+.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import PurePosixPath
from typing import Iterable, NamedTuple

EXCEPTIONS_FILE = ".bulletproof/suppression-exceptions.json"
MIN_REASON = 8
SHOW = 120

DOC_SUFFIXES = {".md", ".markdown", ".rst", ".txt", ".adoc"}

SUPPRESSION_MARKERS = [
    ("noqa", re.compile(r"#\s*noqa\b", re.IGNORECASE)),
    ("type: ignore", re.compile(r"#\s*type:\s*ignore\b")),
    ("nosec", re.compile(r"(?:#|//)\s*#?nosec\b")),
    ("eslint-disable", re.compile(r"(?://|/\*)\s*eslint-disable\b")),
    ("@ts-ignore", re.compile(r"@ts-ignore\b")),
    ("@ts-nocheck", re.compile(r"@ts-nocheck\b")),
    ("@ts-expect-error", re.compile(r"@ts-expect-error\b")),
    ("pylint: disable", re.compile(r"#\s*pylint:\s*disable\b")),
    ("nosemgrep", re.compile(r"(?:#|//|/\*)\s*nosemgrep\b")),
    ("gitleaks:allow", re.compile(r"gitleaks:allow\b")),
    ("NOSONAR", re.compile(r"(?:#|//|/\*)\s*NOSONAR\b")),
    ("nolint", re.compile(r"//\s*nolint\b")),
    ("rubocop:disable", re.compile(r"#\s*rubocop:disable\b")),
    ("pragma: no cover", re.compile(r"#\s*pragma:\s*no\s*cover\b")),
]

SKIP_MARKERS = [
    ("@pytest.mark.skip", re.compile(r"@pytest\.mark\.(?:skip|skipif|xfail)\b")),
    ("pytest.skip()", re.compile(r"\bpytest\.(?:skip|xfail)\s*\(")),
    ("unittest.skip", re.compile(r"@?\bunittest\.skip(?:If|Unless)?\b")),
    ("skipTest()", re.compile(r"\.skipTest\s*\(")),
    ("raise SkipTest", re.compile(r"\braise\s+(?:unittest\.)?SkipTest\b")),
    ("it/test/describe.skip()", re.compile(r"\b(?:it|test|describe|context|suite)\.skip\s*\(")),
    ("xit/xtest/xdescribe()", re.compile(r"\bx(?:it|test|describe)\s*\(")),
    ("t.Skip()", re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")),
    ("@Disabled", re.compile(r"@Disabled\b")),
    ("@Ignore", re.compile(r"@Ignore\b")),
    ("#[ignore]", re.compile(r"#\[ignore\b")),
]

CONFIG_NAMES = {
    "pyproject.toml", "setup.cfg", "tox.ini", "pytest.ini", ".flake8", ".pylintrc", "pylintrc",
    "mypy.ini", ".mypy.ini", "ruff.toml", ".ruff.toml", ".coveragerc", ".eslintrc", "tsconfig.json",
    ".golangci.yml", ".golangci.yaml", ".rubocop.yml", ".pre-commit-config.yaml", ".gitlab-ci.yml",
    ".gitleaks.toml", ".bandit", "Jenkinsfile", "azure-pipelines.yml", ".travis.yml",
}
CONFIG_PATTERNS = [
    re.compile(r"\.eslintrc\.(?:json|js|cjs|mjs|yml|yaml)$"),
    re.compile(r"eslint\.config\.(?:js|cjs|mjs|ts)$"),
    re.compile(r"tsconfig\.[\w.-]+\.json$"),
    re.compile(r"(?:jest|vitest)\.config\.(?:js|cjs|mjs|ts|json)$"),
]
IGNORE_FILES = {".gitleaksignore", ".semgrepignore", ".trivyignore", ".eslintignore", ".prettierignore"}

LOOSEN_ADDED = [
    ("adds an ignore", re.compile(r"\b(?:extend-ignore|per-file-ignores|ignore(?:_errors|-errors)?)\b", re.I)),
    ("adds an exclusion", re.compile(r"\b(?:extend-exclude|exclude|omit)\b", re.I)),
    ("disables a rule", re.compile(r"\bdisable(?:d)?\b|[\"']off[\"']", re.I)),
    ("skips a check", re.compile(r"\bskip(?:s|ped)?\b|SKIP=", re.I)),
    ("continue-on-error: true", re.compile(r"continue-on-error:\s*true\b", re.I)),
    ("allow_failure: true", re.compile(r"allow_failure:\s*true\b", re.I)),
    ("|| true", re.compile(r"\|\|\s*(?:true|:)\s*(?:$|[;)&|#])")),
    ("--exit-zero", re.compile(r"--exit-?zero\b", re.I)),
    ("--no-verify", re.compile(r"--no-verify\b")),
    ("turns strictness off", re.compile(r"[\"']?(?:strict|noImplicitAny|strictNullChecks)[\"']?\s*[:=]\s*false\b",
                                        re.I)),
]
TIGHTEN_REMOVED = [
    ("removes a coverage threshold", re.compile(r"fail_under|--cov-fail-under|fail-under", re.I)),
    ("removes a strictness setting", re.compile(r"\bstrict\b|disallow_|warn_unused_ignores|--max-warnings", re.I)),
    ("removes selected rules", re.compile(r"^\s*(?:extend-)?select\b", re.I)),
    ("removes a warnings-as-errors setting", re.compile(r"filterwarnings|-W\s*error|-Werror", re.I)),
]
CHECK_COMMAND = re.compile(
    r"\b(?:pytest|unittest|tox|nox|ruff|flake8|pylint|mypy|pyright|eslint|tsc|jest|vitest|mocha|"
    r"go\s+test|go\s+vet|golangci-lint|cargo\s+(?:test|clippy)|rubocop|rspec|bandit|semgrep|gitleaks|trivy|"
    r"codeql|npm\s+(?:run\s+)?(?:test|lint)|yarn\s+(?:test|lint)|pnpm\s+(?:test|lint)|make\s+(?:test|lint|check))\b",
    re.I)


class Line(NamedTuple):
    path: str
    number: int  # line number on the side the line belongs to
    text: str
    added: bool


class Finding(NamedTuple):
    path: str
    number: int
    kind: str
    what: str
    text: str


class GuardError(Exception):
    """The check could not run. Exit 2."""


# ---------- diff parsing ----------

def _unquote(path: str) -> str:
    path = path.strip()
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        path = path[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode(
            "utf-8", "replace")
    return path


def _side_path(raw: str, prefix: str) -> str | None:
    raw = raw.split("\t", 1)[0]
    raw = _unquote(raw)
    if raw == "/dev/null":
        return None
    return raw[len(prefix):] if raw.startswith(prefix) else raw


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_diff(text: str) -> list[Line]:
    """The added and removed lines of a unified diff, each with its file and line number.

    A hunk is read for exactly the number of lines its header announces, so a removed line that
    itself starts with `--` (an SQL comment, say) is content, never a file header.
    """
    lines: list[Line] = []
    old_path = new_path = None
    old_no = new_no = old_left = new_left = 0
    for raw in text.splitlines():
        if old_left > 0 or new_left > 0:
            if raw.startswith("\\"):
                continue  # "\ No newline at end of file"
            tag, body = raw[:1], raw[1:]
            if tag == "+" and new_left > 0:
                if new_path is not None:
                    lines.append(Line(new_path, new_no, body, True))
                new_no += 1
                new_left -= 1
                continue
            if tag == "-" and old_left > 0:
                if old_path is not None:
                    lines.append(Line(new_path or old_path, old_no, body, False))
                old_no += 1
                old_left -= 1
                continue
            if tag in (" ", "") and old_left > 0 and new_left > 0:
                old_no, new_no, old_left, new_left = old_no + 1, new_no + 1, old_left - 1, new_left - 1
                continue
            old_left = new_left = 0  # a malformed hunk: stop reading it and look for the next header
        if raw.startswith("diff --git "):
            old_path = new_path = None
        elif raw.startswith("--- "):
            old_path = _side_path(raw[4:], "a/")
        elif raw.startswith("+++ "):
            new_path = _side_path(raw[4:], "b/")
        else:
            m = _HUNK.match(raw)
            if m:
                old_no, new_no = int(m.group(1)), int(m.group(3))
                old_left = 1 if m.group(2) is None else int(m.group(2))
                new_left = 1 if m.group(4) is None else int(m.group(4))
    return lines


# ---------- classification ----------

def _is_doc(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in DOC_SUFFIXES


def _is_workflow(path: str) -> bool:
    p = PurePosixPath(path)
    return len(p.parts) >= 3 and p.parts[-3] == ".github" and p.parts[-2] == "workflows" and \
        p.suffix.lower() in (".yml", ".yaml")


def _is_config(path: str) -> bool:
    name = PurePosixPath(path).name
    return name in CONFIG_NAMES or any(p.search(name) for p in CONFIG_PATTERNS) or _is_workflow(path)


def _comment_free(text: str) -> str:
    """A config line without a trailing `#` comment, so a comment that mentions `ignore` is not a loosening."""
    return re.sub(r"(^|\s)#.*$", "", text)


def classify(lines: Iterable[Line]) -> list[Finding]:
    lines = list(lines)
    added_text: dict[str, set[str]] = {}
    removed_text: dict[str, set[str]] = {}
    for ln in lines:
        (added_text if ln.added else removed_text).setdefault(ln.path, set()).add(ln.text.strip())
    findings: list[Finding] = []
    for ln in lines:
        text = ln.text
        stripped = text.strip()
        if not stripped:
            continue
        name = PurePosixPath(ln.path).name
        if ln.added:
            # A line that only moved (same text removed elsewhere in the file) was already there.
            if stripped in removed_text.get(ln.path, ()):
                continue
            if name in IGNORE_FILES and not stripped.startswith("#"):
                findings.append(Finding(ln.path, ln.number, "loosened config", "adds an entry to a scanner ignore "
                                        "file", stripped))
                continue
            if not _is_doc(ln.path):
                for label, rx in SUPPRESSION_MARKERS:
                    if rx.search(text):
                        findings.append(Finding(ln.path, ln.number, "suppression", f"adds '{label}'", stripped))
                        break
                for label, rx in SKIP_MARKERS:
                    if rx.search(text):
                        findings.append(Finding(ln.path, ln.number, "skipped test", f"skips a test ({label})",
                                                stripped))
                        break
            if _is_config(ln.path):
                body = text if _is_workflow(ln.path) and "||" in text else _comment_free(text)
                for label, rx in LOOSEN_ADDED:
                    if rx.search(body):
                        findings.append(Finding(ln.path, ln.number, "loosened config", label, stripped))
                        break
        else:
            if stripped in added_text.get(ln.path, ()):
                continue
            if not _is_config(ln.path):
                continue
            body = _comment_free(text)
            hit = next((label for label, rx in TIGHTEN_REMOVED if rx.search(body)), None)
            if hit is None and _is_workflow(ln.path) and CHECK_COMMAND.search(body) and \
                    not re.match(r"\s*-?\s*(?:name|uses):", body):
                hit = "removes a check command from CI"
            if hit:
                findings.append(Finding(ln.path, ln.number, "loosened config", hit, stripped))
    return findings


# ---------- exception records ----------

def load_exceptions(path: str) -> list[dict[str, str]]:
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise GuardError(f"cannot read the exception record {path}: {exc}") from None
    entries = data.get("exceptions") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise GuardError(f"{path}: expected an object with an \"exceptions\" list")
    out = []
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict):
            raise GuardError(f"{path}: exception {n} is not an object")
        p, line, reason = e.get("path"), e.get("line"), e.get("reason")
        if not (isinstance(p, str) and p.strip()):
            raise GuardError(f"{path}: exception {n} names no file (\"path\")")
        if not (isinstance(line, str) and line.strip()):
            raise GuardError(f"{path}: exception {n} names no line (\"line\", the line's text)")
        if not (isinstance(reason, str) and len(reason.strip()) >= MIN_REASON):
            raise GuardError(f"{path}: exception {n} gives no reason (\"reason\", at least {MIN_REASON} characters)")
        out.append({"path": p.strip(), "line": line.strip(), "reason": reason.strip()})
    return out


def split_allowed(findings: list[Finding], exceptions: list[dict[str, str]]) -> tuple[list[Finding], list[Finding]]:
    keys = {(e["path"], e["line"]) for e in exceptions}
    refused = [f for f in findings if (f.path, f.text) not in keys]
    allowed = [f for f in findings if (f.path, f.text) in keys]
    return refused, allowed


# ---------- input ----------

def _git(repo: str, *args: str) -> str:
    try:
        proc = subprocess.run(["git", "-C", repo, "-c", "core.quotePath=false", *args], capture_output=True,
                              timeout=300)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GuardError(f"git {' '.join(args[:2])} could not run: {exc}") from None
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GuardError(f"git {' '.join(args[:2])} failed: {err[-1] if err else 'exit ' + str(proc.returncode)}")
    return proc.stdout.decode("utf-8", "replace")


def diff_from_git(repo: str, base: str, head: str | None) -> str:
    common = ["diff", "--no-color", "--no-ext-diff", "-U0", "-M"]
    if head:
        return _git(repo, *common, f"{base}...{head}", "--")
    text = _git(repo, *common, base, "--")
    # The working tree against base misses files git does not track yet; they are added in full.
    untracked = [p for p in _git(repo, "ls-files", "--others", "--exclude-standard", "-z").split("\0") if p]
    for rel in untracked:
        full = os.path.join(repo, rel)
        try:
            with open(full, "rb") as fh:
                raw = fh.read(8 * 1024 * 1024)
        except OSError:
            continue
        if b"\0" in raw[:8192]:
            continue  # binary
        body = raw.decode("utf-8", "replace").splitlines()
        text += f"diff --git a/{rel} b/{rel}\n--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1,{len(body)} @@\n"
        text += "".join(f"+{b}\n" for b in body)
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Refuse added suppressions, newly skipped tests and loosened check "
                                             "config unless an exception record names the line and the reason.")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--base", help="git ref to compare with (the working tree, or --head, is the change)")
    src.add_argument("--diff", help="a unified diff file to check, or - for stdin")
    ap.add_argument("--head", help="with --base: compare base...head (merge base, as a pull request shows it)")
    ap.add_argument("--repo", default=".", help="the repository (default: here)")
    ap.add_argument("--exceptions", help=f"exception record (default: <repo>/{EXCEPTIONS_FILE})")
    args = ap.parse_args(argv)
    try:
        if args.head and not args.base:
            raise GuardError("--head needs --base")
        if args.diff is not None:
            try:
                text = sys.stdin.read() if args.diff == "-" else open(args.diff, encoding="utf-8",
                                                                      errors="replace").read()
            except OSError as exc:
                raise GuardError(f"cannot read the diff {args.diff}: {exc}") from None
        else:
            text = diff_from_git(args.repo, args.base, args.head)
        exceptions = load_exceptions(args.exceptions or os.path.join(args.repo, EXCEPTIONS_FILE))
    except GuardError as exc:
        print(f"ERROR W2-7 suppression guard: {exc}", file=sys.stderr)
        print("REFUSED W2-7 suppression guard: the check could not run, so the change is not passed")
        return 2
    lines = parse_diff(text)
    findings = classify(lines)
    refused, allowed = split_allowed(findings, exceptions)
    files = len({ln.path for ln in lines})
    for f in refused:
        shown = f.text if len(f.text) <= SHOW else f.text[:SHOW - 3] + "..."
        print(f"  {f.path}:{f.number}: {f.kind}: {f.what}: {shown}")
    for f in allowed:
        print(f"  {f.path}:{f.number}: {f.kind}: {f.what}: allowed by exception record")
    if refused:
        print(f"REFUSED W2-7 suppression guard: {len(refused)} finding(s) in {files} changed file(s). To allow one, "
              f"add an exception record naming the file, the line and the reason to {EXCEPTIONS_FILE}")
        return 1
    note = f" ({len(allowed)} allowed by exception record)" if allowed else ""
    print(f"PASSED W2-7 suppression guard: {files} changed file(s), no added suppression, skipped test or loosened "
          f"check config{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
