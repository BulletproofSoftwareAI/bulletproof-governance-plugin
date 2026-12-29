#!/usr/bin/env python3
"""Tests for suppression_guard.py (W2-7): a diff that adds a suppression marker, skips a
test or loosens check config is refused unless an exception record names the line and
the reason.

Runs the real guard as a subprocess, on diffs given as files and on throwaway git
repositories. Each refusal case has a passing twin (the negative control): the same
change with an exception record, a moved line, prose in a doc file, a comment.

Run: python3 guards/tests/test_suppression_guard.py
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

GUARD = Path(os.environ.get("GUARD") or Path(__file__).resolve().parent.parent / "suppression_guard.py")
FAILURES = []
CHANGED = "changes a line that runs or names a check tool"
COUNT = [0]


def run(args, cwd=None, stdin=None):
    proc = subprocess.run([sys.executable, str(GUARD), *args], cwd=cwd, input=stdin, capture_output=True,
                          text=True, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr


def check(name, cond, detail=""):
    COUNT[0] += 1
    if cond:
        print(f"PASS  {name}")
    else:
        print(f"FAIL  {name}  {detail}")
        FAILURES.append(name)


def diff_of(path, removed=(), added=(), start=1):
    out = [f"diff --git a/{path} b/{path}", f"--- a/{path}", f"+++ b/{path}",
           f"@@ -{start},{len(removed)} +{start},{len(added)} @@"]
    out += [f"-{r}" for r in removed] + [f"+{a}" for a in added]
    return "\n".join(out) + "\n"


def guard_on(diff_text, exceptions=None):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "change.diff").write_text(diff_text)
        args = ["--diff", str(Path(tmp, "change.diff")), "--repo", tmp]
        if exceptions is not None:
            Path(tmp, ".bulletproof").mkdir()
            Path(tmp, ".bulletproof", "suppression-exceptions.json").write_text(json.dumps(exceptions))
        return run(args)


def refused(name, diff_text, needle, exceptions=None):
    rc, out, err = guard_on(diff_text, exceptions)
    check(name, rc == 1 and "REFUSED W2-7" in out and needle in out, f"rc={rc} out={out!r} err={err!r}")


def passed(name, diff_text, exceptions=None, needle="PASSED W2-7"):
    rc, out, err = guard_on(diff_text, exceptions)
    check(name, rc == 0 and needle in out, f"rc={rc} out={out!r} err={err!r}")


def only_the_line_rule(name, diff_text):
    """A harmless edit of a CI line that names a check tool: the line rule reports it, no other rule does."""
    rc, out, _ = guard_on(diff_text)
    found = [x for x in out.splitlines() if ": loosened config: " in x]
    check(name, rc == 1 and found and all(CHANGED in x for x in found), out)


NOQA_LINE = "import os  # noqa: F401"
SKIP_LINE = "@pytest.mark.skip(reason=\"flaky\")"


def test_plan_done_check():
    # The plan's W2-7 check: a fixture diff that adds `# noqa` or skips a test is refused;
    # the same diff with an exception record passes.
    d = diff_of("src/app.py", added=[NOQA_LINE]) + diff_of("tests/test_app.py", added=[SKIP_LINE], start=10)
    refused("noqa + skipped test refused", d, "adds 'noqa'")
    rc, out, _ = guard_on(d)
    check("both findings listed with file and line", "src/app.py:1: suppression" in out
          and "tests/test_app.py:10: skipped test" in out, out)
    exc = {"exceptions": [
        {"path": "src/app.py", "line": NOQA_LINE, "reason": "re-exported for the plugin loader"},
        {"path": "tests/test_app.py", "line": SKIP_LINE, "reason": "upstream bug #12, re-enable in 1.3"}]}
    passed("same diff with exception records passes", d, exc, "2 allowed by exception record")
    one = {"exceptions": [exc["exceptions"][0]]}
    refused("one record does not cover the other line", d, "skips a test", one)
    wrong_path = {"exceptions": [dict(exc["exceptions"][0], path="src/other.py"), exc["exceptions"][1]]}
    refused("a record for another file does not allow the line", d, "adds 'noqa'", wrong_path)


def test_markers():
    cases = [
        ("type: ignore", "x = f()  # type: ignore[arg-type]", "src/a.py"),
        ("nosec", "subprocess.call(cmd, shell=True)  # nosec B602", "src/a.py"),
        ("eslint-disable", "// eslint-disable-next-line no-eval", "web/a.js"),
        ("@ts-ignore", "// @ts-ignore", "web/a.ts"),
        ("@ts-expect-error", "// @ts-expect-error", "web/a.ts"),
        ("pylint: disable", "def f():  # pylint: disable=too-many-branches", "src/a.py"),
        ("nosemgrep", "eval(x)  # nosemgrep", "src/a.py"),
        ("gitleaks:allow", "TOKEN = load()  # gitleaks:allow", "src/a.py"),
        ("NOSONAR", "foo(); // NOSONAR", "src/A.java"),
        ("nolint", "x := y //nolint:errcheck", "pkg/a.go"),
        ("pragma: no cover", "if debug:  # pragma: no cover", "src/a.py"),
        ("noqa", "# flake8: noqa", "src/a.py"),
        ("noqa", "# ruff: noqa: E501", "src/a.py"),
        ("pylint: disable", "# pylint: skip-file", "src/a.py"),
        ("pyright: ignore", "x = y  # pyright: ignore[reportGeneralTypeIssues]", "src/a.py"),
        ("mypy: ignore-errors", "# mypy: ignore-errors", "src/a.py"),
        ("shellcheck disable", "# shellcheck disable=SC2086", "bin/run.sh"),
        ("pragma: allowlist secret", "KEY = load()  # pragma: allowlist secret", "src/a.py"),
    ]
    for label, line, path in cases:
        refused(f"marker {label}", diff_of(path, added=[line]), f"adds '{label}'")


def test_skips():
    cases = [
        ("pytest.skip()", "    pytest.skip(\"later\")", "tests/test_a.py"),
        ("pytest.mark.skip", "@pytest.mark.skipif(sys.platform == 'win32', reason='x')", "tests/test_a.py"),
        ("pytest.mark.skip", "@pytest.mark.xfail", "tests/test_a.py"),
        ("pytest.mark.skip", "pytestmark = pytest.mark.skip(reason=\"pending\")", "tests/test_a.py"),
        ("pytest.mark.skip", "    pytest.param(3, marks=pytest.mark.skip),", "tests/test_a.py"),
        ("pytest.skip()", "np = pytest.importorskip(\"numpy\")", "tests/test_a.py"),
        ("it/test/describe.skip()", "it.only('logs in', () => {", "web/a.test.js"),
        ("unittest.skip", "@unittest.skip(\"broken\")", "tests/test_a.py"),
        ("skipTest()", "        self.skipTest(\"later\")", "tests/test_a.py"),
        ("it/test/describe.skip()", "it.skip('logs in', () => {", "web/a.test.js"),
        ("xit/xtest/xdescribe()", "xit('logs in', () => {", "web/a.test.js"),
        ("t.Skip()", "\tt.Skip(\"flaky\")", "pkg/a_test.go"),
        ("@Disabled", "    @Disabled", "src/test/ATest.java"),
        ("#[ignore]", "#[ignore]", "src/lib.rs"),
    ]
    for label, line, path in cases:
        refused(f"skip {line.strip()[:30]}", diff_of(path, added=[line]), f"skips a test ({label})")


def test_config():
    refused("ruff ignore added", diff_of("pyproject.toml", added=['ignore = ["E501"]']), "adds an ignore")
    refused("flake8 per-file-ignores", diff_of(".flake8", added=["per-file-ignores = src/x.py:E722"]),
            "adds an ignore")
    refused("pytest addopts skip", diff_of("pytest.ini", added=["addopts = -k 'not slow' --deselect tests/x.py "
                                                                "-p no:cacheprovider --skip-slow"]), "skips a check")
    refused("eslint rule off", diff_of(".eslintrc.json", added=['"no-eval": "off",']), "disables a rule")
    refused("tsconfig strict false", diff_of("tsconfig.json", added=['"strict": false,']), "strictness off")
    refused("workflow continue-on-error", diff_of(".github/workflows/ci.yml", added=["        continue-on-error: "
                                                                                     "true"]),
            "continue-on-error: true")
    refused("workflow || true", diff_of(".github/workflows/ci.yml", added=["      - run: pytest || true"]), "|| true")
    refused("removed coverage threshold", diff_of("pyproject.toml", removed=["fail_under = 85"]),
            "removes a coverage threshold")
    refused("removed mypy strict", diff_of("mypy.ini", removed=["strict = True"]), "removes a strictness setting")
    refused("removed CI test step", diff_of(".github/workflows/ci.yml", removed=["      - run: python -m pytest -q"]),
            "removes a check command from CI")
    refused("gitleaks ignore entry", diff_of(".gitleaksignore", added=["abc123:src/config.py:generic-api-key:4"]),
            "scanner ignore file")
    # negative controls
    passed("raised threshold in config is fine", diff_of("pyproject.toml", added=["fail_under = 90"]))
    passed("comment mentioning ignore in config is fine",
           diff_of("pyproject.toml", added=["# we never ignore E501 here", 'line-length = 100']))
    passed("renamed CI step (same command back) is fine",
           diff_of(".github/workflows/ci.yml", removed=["      - name: Tests", "        run: pytest -q"],
                   added=["      - name: Unit tests", "        run: pytest -q"]))
    passed("non-config file with the word skip is fine", diff_of("src/a.py", added=["skip = compute_skip(n)"]))


def test_negative_controls():
    passed("clean code change passes", diff_of("src/app.py", removed=["return a+b"], added=["return a + b"]))
    passed("prose in a doc file naming a marker passes",
           diff_of("docs/STYLE.md", added=["Never add `# noqa` or `@pytest.mark.skip` without a record."]))
    passed("a line with an old marker re-added in the same hunk passes",
           diff_of("src/app.py", removed=[NOQA_LINE], added=["import sys", NOQA_LINE]))
    passed("the word noqa outside a comment passes", diff_of("src/app.py", added=['NOQA_HELP = "see docs"']))
    passed("removing a suppression passes", diff_of("src/app.py", removed=[NOQA_LINE], added=["import os"]))
    passed("removing a skip passes", diff_of("tests/test_app.py", removed=[SKIP_LINE]))
    # A removed SQL comment line ("-- note") reads "--- note" in the diff: content, not a header.
    d = diff_of("db/schema.sql", removed=["-- note", "-- another"], added=["-- kept"]) + \
        diff_of("src/app.py", added=[NOQA_LINE])
    refused("a removed '--' line does not end the hunk or rename the file", d, "src/app.py:1: suppression")


def test_review_round_1():
    # A skip moved to another test (another hunk) is a newly skipped test.
    d = diff_of("tests/test_a.py", removed=[SKIP_LINE], start=3) + \
        "@@ -20,0 +20,1 @@\n+" + SKIP_LINE + "\n"
    refused("a skip moved to another hunk is refused", d, "tests/test_a.py:20: skipped test")
    # Occurrence counting: one removed, two added -> one finding.
    d = diff_of("tests/test_a.py", removed=[SKIP_LINE], added=[SKIP_LINE, SKIP_LINE])
    refused("one removed and two added skips leave one finding", d, "1 finding(s)")
    # A form feed or U+2028 inside a line is part of that line, as git counts it.
    for sep, label in (("\x0c", "form feed"), ("\u2028", "U+2028"), ("\r", "lone CR")):
        d = diff_of("src/app.py", added=["x = compute()" + sep + "# noqa: E501"])
        refused(f"a {label} inside a line does not hide its marker", d, "adds 'noqa'")
    # Truncated or non-diff input fails closed.
    for name, text in [("truncated hunk", "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -0,0 +1,2 @@\n+a\n"),
                       ("text that is not a diff", "hello, this is not a diff\n")]:
        rc, out, err = guard_on(text)
        check(f"{name} fails closed with exit 2", rc == 2 and "REFUSED" in out, f"rc={rc} out={out!r}")
    # Raising a threshold and tightening a CI command are fine; lowering is not.
    passed("raising fail_under passes", diff_of("pyproject.toml", removed=["fail_under = 85"],
                                                 added=["fail_under = 90"]))
    refused("lowering fail_under is refused", diff_of("pyproject.toml", removed=["fail_under = 85"],
                                                       added=["fail_under = 60"]), "coverage threshold")
    refused("raising --max-warnings is refused", diff_of(".github/workflows/ci.yml",
                                                          removed=["      - run: npx eslint . --max-warnings 0"],
                                                          added=["      - run: npx eslint . --max-warnings 50"]),
            "warnings limit")
    only_the_line_rule("an option added to a CI test command: only the line rule", diff_of(".github/workflows/ci.yml", removed=["      - run: pytest"],
                                                        added=["      - run: pytest -q"]))
    # Entries inside an existing ignore list, seen through context lines.
    d = ("diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n"
         "@@ -10,2 +10,3 @@\n [tool.ruff.lint]\n ignore = [\n+    \"F401\",\n")
    refused("an entry added inside an ignore list is refused", d, "adds an entry to `ignore`")
    d = ("diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n"
         "@@ -10,2 +10,3 @@\n [tool.ruff.lint]\n select = [\n+    \"B\",\n")
    passed("an entry added to a select list passes", d)
    refused("ignore_missing_imports is refused", diff_of("mypy.ini", added=["ignore_missing_imports = True"]),
            "adds an ignore")
    refused("skipLibCheck true is refused", diff_of("tsconfig.json", added=['"skipLibCheck": true,']), "")
    refused("|| exit 0 is refused", diff_of(".github/workflows/ci.yml", added=["      - run: ruff check . || exit 0"]),
            "|| true")
    refused("if: false on a CI step is refused", diff_of(".github/workflows/ci.yml", added=["        if: false"]),
            "if: false")
    # Renames and deletions of check config.
    d = ("diff --git a/.github/workflows/ci.yml b/docs/ci.yml.off\nsimilarity index 100%\n"
         "rename from .github/workflows/ci.yml\nrename to docs/ci.yml.off\n")
    refused("a workflow renamed out of .github/workflows is refused", d, "no longer applies")
    d = ("diff --git a/.flake8 b/.flake8\ndeleted file mode 100644\n--- a/.flake8\n+++ /dev/null\n"
         "@@ -1,1 +0,0 @@\n-[flake8]\n")
    refused("a deleted config file is refused", d, "deletes a check config file")
    passed("a deleted config file with an exception record passes", d,
           {"exceptions": [{"path": ".flake8", "line": "(file deleted)", "reason": "moved to ruff in pyproject"}]})
    # A quoted path with a non-ASCII letter and a tab round-trips, so a record can name it.
    d = ('diff --git "a/src/caf\u00e9\\tx.py" "b/src/caf\u00e9\\tx.py"\n--- "a/src/caf\u00e9\\tx.py"\n'
         '+++ "b/src/caf\u00e9\\tx.py"\n@@ -0,0 +1,1 @@\n+' + NOQA_LINE + "\n")
    rc, out, _ = guard_on(d)
    check("a quoted non-ASCII path with a tab is named correctly (tab escaped in the log)",
          rc == 1 and "src/caf\u00e9\\tx.py:1" in out, out)


def test_review_round_1_agy():
    refused("multi-line eslint-disable block", diff_of("web/a.js", added=["/*", " eslint-disable no-eval", "*/"]),
            "adds 'eslint-disable'")
    refused("rubocop: disable with a space", diff_of("lib/a.rb", added=["x = 1 # rubocop: disable Style/X"]),
            "rubocop:disable")
    refused("rubocop:todo", diff_of("lib/a.rb", added=["x = 1 # rubocop:todo Style/X"]), "rubocop:disable")
    refused("it.skip.each", diff_of("web/a.test.js", added=["it.skip.each([1, 2])('n=%i', (n) => {"]),
            "skips a test")
    refused("Go benchmark b.Skip", diff_of("pkg/a_test.go", added=["\tb.Skip(\"slow\")"]), "skips a test")
    refused("Rust #[ ignore ]", diff_of("src/lib.rs", added=["#[ ignore ]"]), "skips a test")
    refused("@ pytest.mark.skip with a space", diff_of("tests/test_a.py", added=["@ pytest.mark.skip"]),
            "skips a test")
    refused("eslint rule set to 0", diff_of(".eslintrc.json", added=['"no-eval": 0,']), "disables a rule")
    refused("eslint rule off unquoted", diff_of(".eslintrc.yml", added=["  no-eval: off"]), "disables a rule")
    refused("mypy disallow_* = False", diff_of("mypy.ini", added=["disallow_untyped_defs = False"]), "strictness")
    refused("removed CodeQL action", diff_of(".github/workflows/codeql.yml",
                                             removed=["      - uses: github/codeql-action/analyze@v3"]),
            "removes a check command from CI")
    refused("removed gitlab test command", diff_of(".gitlab-ci.yml", removed=["    - pytest -q"]),
            "removes a check command from CI")
    refused("a quoted ' #' does not hide --exit-zero",
            diff_of(".github/workflows/ci.yml", added=['      - run: echo " #" && ruff check --exit-zero']),
            "--exit-zero")
    passed("adding rules to select passes", diff_of("pyproject.toml", removed=['select = ["E", "F"]'],
                                                     added=['select = ["E", "F", "B", "S"]']))
    only_the_line_rule("pytest -q --strict-markers: only the line rule", diff_of(".github/workflows/ci.yml", removed=["      - run: pytest -q"],
                                                         added=["      - run: pytest -q --strict-markers"]))
    passed("pip --disable-pip-version-check passes",
           diff_of(".github/workflows/ci.yml", added=["      - run: pip install --disable-pip-version-check -r r.txt"]))


def test_review_round_2():
    refused("quoted continue-on-error is refused", diff_of(".github/workflows/ci.yml",
                                                            added=['        continue-on-error: "true"']),
            "continue-on-error")
    d = ("diff --git a/.github/workflows/ci.yml b/pkg/.github/workflows/ci.yml\nsimilarity index 100%\n"
         "rename from .github/workflows/ci.yml\nrename to pkg/.github/workflows/ci.yml\n")
    refused("a workflow moved into a nested .github/workflows is refused", d, "no longer applies")
    for name, text in [("combined diff", "diff --cc a.py\n@@@ -1,1 -1,1 +1,2 @@@\n  x\n++y  # noqa\n"),
                       ("binary code file", "diff --git a/src/a.py b/src/a.py\nBinary files a/src/a.py and "
                                            "b/src/a.py differ\n")]:
        rc, out, err = guard_on(text)
        check(f"{name} fails closed with exit 2", rc == 2 and "REFUSED" in out, f"rc={rc} out={out!r} err={err!r}")
    passed("a binary image passes", "diff --git a/img/a.png b/img/a.png\nBinary files a/img/a.png and "
                                    "b/img/a.png differ\n")
    d = "--- a/.flake8\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-[flake8]\n"
    refused("plain diff -u deletion of a config file is refused", d, "deletes a check config file")
    with tempfile.TemporaryDirectory() as repo:
        git(repo, "init", "-q", "-b", "main")
        Path(repo, "src").mkdir()
        Path(repo, "src", "app.py").write_text("x = 1\n")
        Path(repo, ".bulletproof").mkdir()
        Path(repo, ".bulletproof", "suppression-exceptions.json").write_text("{broken")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "base")
        git(repo, "checkout", "-q", "-b", "feature")
        Path(repo, ".gitattributes").write_text("*.py -diff\n")
        Path(repo, "src", "app.py").write_text("x = 1  # noqa: E501\n")
        Path(repo, ".bulletproof", "suppression-exceptions.json").write_text('{"exceptions": []}')
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "plant")
        rc, out, err = run(["--base", "main", "--head", "feature", "--repo", repo])
        check("git: .gitattributes -diff does not hide a marker", rc == 1 and "src/app.py:1: suppression" in out,
              f"rc={rc} out={out!r} err={err!r}")
        check("git: a malformed base record does not stop the check", "ERROR" not in err, err)
        Path(repo, "src", "sub").mkdir()
        rc, out, err = run(["--base", "main", "--head", "feature", "--repo", str(Path(repo, "src", "sub"))])
        check("git: --repo in a subdirectory uses the top level", rc == 1 and "src/app.py:1" in out, out + err)


def test_review_round_2_codex():
    for name, text in [("extra + line after a hunk", diff_of("src/a.py", added=["x = 1"]) + "+y = 2  # noqa\n"),
                       ("--- header with no +++ header", "diff --git a/pyproject.toml b/pyproject.toml\n"
                                                          "--- a/pyproject.toml\n")]:
        rc, out, err = guard_on(text)
        check(f"{name} fails closed with exit 2", rc == 2 and "REFUSED" in out, f"rc={rc} out={out!r} err={err!r}")
    refused("a lowered --cov-fail-under next to another number is refused",
            diff_of(".github/workflows/ci.yml", removed=["      - run: pytest --cov-fail-under=90 --maxfail=1"],
                    added=["      - run: pytest --cov-fail-under=50 --maxfail=1"]), "coverage threshold")
    only_the_line_rule("a raised --cov-fail-under: only the line rule",
           diff_of(".github/workflows/ci.yml", removed=["      - run: pytest --cov-fail-under=80 --maxfail=1"],
                   added=["      - run: pytest --cov-fail-under=90 --maxfail=1"]))
    d = ("diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n"
         "@@ -1,6 +1,6 @@\n select = [\n-    \"F401\",\n     \"E\",\n ]\n ignore = [\n+    \"F401\",\n ]\n")
    refused("an entry moved from select to ignore is refused", d, "adds an entry to `ignore`")
    passed("ignore_missing_imports = False passes", diff_of("mypy.ini", added=["ignore_missing_imports = False"]))
    passed("skipLibCheck false passes", diff_of("tsconfig.json", added=['"skipLibCheck": false,']))


def test_review_round_3():
    d = ("diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n"
         "@@ -1,2 +1,3 @@\n [tool.ruff.lint.per-file-ignores]\n \"a.py\" = [\"F401\"]\n+\"tests/*\" = [\"S101\"]\n")
    refused("an entry under a per-file-ignores table is refused", d, "adds an entry to `tool.ruff.lint.per-file-ignores`")
    d = ("diff --git a/.flake8 b/.flake8\n--- a/.flake8\n+++ b/.flake8\n"
         "@@ -1,3 +1,4 @@\n [flake8]\n per-file-ignores =\n     src/a.py: E501\n+    src/b.py: E501\n")
    refused("an indented per-file-ignores continuation is refused", d, "adds an entry to `per-file-ignores`")
    d = ("diff --git a/.coveragerc b/.coveragerc\n--- a/.coveragerc\n+++ b/.coveragerc\n"
         "@@ -1,3 +1,4 @@\n [report]\n exclude_lines =\n     pragma: no cover\n+    if TYPE_CHECKING:\n")
    refused("a coverage exclude_lines continuation is refused", d, "adds an entry to `exclude_lines`")
    d = ("diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n"
         "@@ -1,3 +1,4 @@\n [tool.ruff.lint]\n select = [\"E\"]\n line-length = 100\n+target-version = \"py312\"\n")
    passed("a new key under an ordinary table passes", d)
    d = ("diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\ndeleted file mode 100644\n"
         "--- a/.github/workflows/ci.yml\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-jobs:\n-  - run: pytest\n-  - run: ruff check .\n")
    rc, out, _ = guard_on(d)
    check("a deleted workflow is one finding", rc == 1 and "1 finding(s)" in out, out)
    passed("a deleted workflow with one exception record passes", d, {"exceptions": [
        {"path": ".github/workflows/ci.yml", "line": "(file deleted)", "reason": "replaced by ci2.yml in this PR"}]})
    d = ("diff --git a/notes.txt b/src/app.py\nsimilarity index 100%\nrename from notes.txt\nrename to src/app.py\n")
    refused("a document renamed into code is refused", d, "renames a document")
    refused("removed pre-commit step is refused", diff_of(".github/workflows/ci.yml",
                                                          removed=["      - run: pre-commit run --all-files"]),
            "removes a check command")
    refused("fail_ci_if_error: false is refused", diff_of(".github/workflows/ci.yml",
                                                          added=["          fail_ci_if_error: false"]), "fail_ci_if_error")
    refused("pytest --deselect in CI is refused", diff_of(".github/workflows/ci.yml",
                                                          added=["      - run: pytest --deselect tests/test_a.py::t"]),
            "deselects tests")


def test_review_round_3_codex():
    bad = [
        ("an overfull hunk with a +++ content line", diff_of("web/a.js", added=["let n = 0;"]) +
         "+++n; // eslint-disable-line\n"),
        ("headers with no hunk", "--- a/foo.py\n+++ b/foo.py\n"),
        ("a hunk with no file headers", "@@ -0,0 +1 @@\n+fail_under = 0\n"),
        ("a stray backslash line", "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,2 @@\n+x\n"
                                   "\\garbage\n+y\n"),
    ]
    for name, text in bad:
        rc, out, err = guard_on(text)
        check(f"{name} fails closed with exit 2", rc == 2 and "REFUSED" in out, f"rc={rc} out={out!r} err={err!r}")
    d = ('diff --git "a/pkg\\tname/pyproject.toml" "b/pkg\\tname/pyproject.toml"\n'
         '--- "a/pkg\\tname/pyproject.toml"\t2026-12-20 10:00:00\n+++ "b/pkg\\tname/pyproject.toml"\t2026-12-20 10:00:01\n'
         "@@ -1,1 +1,1 @@\n-fail_under = 90\n+fail_under = 40\n")
    refused("a quoted path with a timestamp keeps its identity", d, "coverage threshold")
    d = ("diff --git a/.github/workflows/ci.yml b/.circleci/old.yml\nsimilarity index 100%\n"
         "rename from .github/workflows/ci.yml\nrename to .circleci/old.yml\n")
    refused("a workflow renamed to .circleci is refused", d, "no longer applies")
    refused("two thresholds on one line: the weakened one is caught",
            diff_of(".github/workflows/ci.yml", removed=["      - run: pytest --cov-fail-under=80 && npx eslint . "
                                                         "--max-warnings 0"],
                    added=["      - run: pytest --cov-fail-under=80 && npx eslint . --max-warnings 50"]),
            "warnings limit")
    d = ("diff --git a/pyproject.toml b/pyproject.toml\n--- a/pyproject.toml\n+++ b/pyproject.toml\n"
         "@@ -1,1 +1,2 @@\n ignore = [\n+    \"F401\", \"F841\",\n")
    refused("two entries on one line inside an ignore list are refused", d, "adds an entry to `ignore`")
    refused("if: false with a trailing comment is refused", diff_of(".github/workflows/ci.yml",
                                                                    added=["        if: false # temporary"]), "if: false")
    refused("a quoted '#' in a Makefile does not hide --exit-zero",
            diff_of("Makefile", added=["\t@echo ' # lint' && ruff check --exit-zero ."]), "--exit-zero")
    refused("@pytest.mark .skip with a space is refused", diff_of("tests/test_a.py", added=["@pytest.mark .skip"]),
            "skips a test")
    passed("removing a strictness setting that was off passes",
           diff_of("mypy.ini", removed=["disallow_untyped_defs = False"]))


def test_review_round_4():
    refused("warn_unused_ignores True -> False is refused",
            diff_of("mypy.ini", removed=["warn_unused_ignores = True"], added=["warn_unused_ignores = False"]),
            "strictness")
    passed("warn_unused_ignores False -> True passes",
           diff_of("mypy.ini", removed=["warn_unused_ignores = False"], added=["warn_unused_ignores = True"]))
    refused("check_untyped_defs = False is refused", diff_of("mypy.ini", added=["check_untyped_defs = False"]),
            "strictness")
    refused("@unittest.expectedFailure is refused", diff_of("tests/test_a.py", added=["@unittest.expectedFailure"]),
            "skips a test")
    refused("Jasmine fit( focuses a test", diff_of("web/a.spec.js", added=["fit('logs in', () => {"]), "skips a test")
    passed("a comment line in a workflow is not a loosening",
           diff_of(".github/workflows/ci.yml", added=["      # we skip nothing here, see docs"]))


def test_review_round_4_codex():
    d = "diff --git a/pytest.ini b/pytest.ini\ndeleted file mode 100644\nindex e69de29..0000000\n"
    refused("deleting an empty pytest.ini is refused", d, "deletes a check config file")
    refused("--max-warnings 0 -> -1 (unlimited) is refused",
            diff_of(".github/workflows/ci.yml", removed=["      - run: npx eslint . --max-warnings 0"],
                    added=["      - run: npx eslint . --max-warnings -1"]), "warnings limit")
    only_the_line_rule("--max-warnings -1 -> 0: only the line rule",
           diff_of(".github/workflows/ci.yml", removed=["      - run: npx eslint . --max-warnings -1"],
                   added=["      - run: npx eslint . --max-warnings 0"]))
    d = "diff --git a/.gitlab-ci.yml b/archive/.gitlab-ci.yml\nsimilarity index 100%\nrename from .gitlab-ci.yml\n" \
        "rename to archive/.gitlab-ci.yml\n"
    refused("moving the root .gitlab-ci.yml into a folder is refused", d, "no longer applies")


def test_review_round_5():
    passed("model.fit( is not a focused test", diff_of("ml/train.py", added=["    model.fit(X, y)"]))
    passed("fitAddon.fit() is not a focused test", diff_of("web/term.ts", added=["fitAddon.fit();"]))
    refused("vitest it.skipIf( is refused", diff_of("web/a.test.ts", added=["it.skipIf(isCI)('works', () => {"]),
            "skips a test")
    refused("a Vue eslint-disable comment is refused",
            diff_of("web/A.vue", added=["<!-- eslint-disable-next-line vue/no-v-html -->"]), "eslint-disable")
    refused("pytest -m 'not slow' in CI is refused",
            diff_of(".github/workflows/ci.yml", added=["      - run: pytest -m \"not slow\""]), "deselects tests")
    d = "diff --git a/cfg dir/pytest.ini b/cfg dir/pytest.ini\ndeleted file mode 100644\nindex e69de29..0000000\n"
    refused("an empty config file with a space in its path, deleted, is refused", d, "deletes a check config file")
    rc, out, err = guard_on("")
    check("an empty --diff fails closed with exit 2", rc == 2 and "REFUSED" in out and "empty" in err,
          f"rc={rc} out={out!r} err={err!r}")


def test_review_round_5_codex():
    d = ("diff --git a/Makefile b/archive/Makefile\nsimilarity index 100%\nrename from Makefile\n"
         "rename to archive/Makefile\n")
    refused("moving the root Makefile is refused", d, "no longer applies")
    d = ("diff --git a/tools/patterns.sh b/.semgrepignore\nsimilarity index 100%\nrename from tools/patterns.sh\n"
         "rename to .semgrepignore\n")
    refused("renaming a file into .semgrepignore is refused", d, "renames a file into a check config file")
    d = 'diff --git "a/pkg\\twith/pytest.ini" "b/pkg\\twith/pytest.ini"\ndeleted file mode 100644\nindex e69de29..0000000\n'
    refused("an empty config file with a quoted path, deleted, is refused", d, "deletes a check config file")
    for name, text in [("a new file truncated after --- /dev/null", "diff --git a/x.py b/x.py\nnew file mode 100644\n"
                        "--- /dev/null\n"), ("a lone diff --git line", "diff --git a/x.py b/x.py\n"),
                       ("a misspelled no-newline annotation", "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
                        "@@ -0,0 +1,2 @@\n+x\n\\ No newline here\n+y\n")]:
        rc, out, err = guard_on(text)
        check(f"{name} fails closed with exit 2", rc == 2 and "REFUSED" in out, f"rc={rc} out={out!r} err={err!r}")
    refused("the second of two same-named thresholds weakened is refused",
            diff_of(".github/workflows/ci.yml", removed=["      - run: npx eslint a --max-warnings 0 && npx eslint b "
                                                         "--max-warnings 0"],
                    added=["      - run: npx eslint a --max-warnings 0 && npx eslint b --max-warnings 10"]),
            "warnings limit")
    passed("control: both thresholds kept passes",
           diff_of(".github/workflows/ci.yml", removed=["      - run: npx eslint a --max-warnings 0 && npx eslint b "
                                                        "--max-warnings 0"],
                   added=["      - run: npx eslint a --max-warnings 0 && npx eslint b --max-warnings 0  # both"]))
    refused("removing check_untyped_defs = True is refused", diff_of("mypy.ini", removed=["check_untyped_defs = True"]),
            "strictness")
    refused("pytest .skip( with a space is refused", diff_of("tests/test_a.py", added=["    pytest .skip('later')"]),
            "skips a test")


def test_review_round_6_codex():
    rc, out, err = guard_on("diff --git a/a.py b/a.py\nindex 1111111..2222222 100644\n")
    check("a diff truncated after its index line fails closed", rc == 2, f"rc={rc} {out!r} {err!r}")
    d = "diff --git a/tests/a.py b/tests/b.py\nsimilarity index 100%\ncopy from tests/a.py\ncopy to tests/b.py\n"
    refused("a whole-file copy into a checked file is refused", d, "copies a file")
    passed("a pip install line replaced is not a removed check",
           diff_of(".github/workflows/ci.yml", removed=["      - run: python -m pip install pytest"],
                   added=["      - run: python -m pip install -r requirements-test.txt"]))


def test_install_exemption_is_anchored():
    passed("an install-only line replaced is not a removed check",
           diff_of(".github/workflows/ci.yml", removed=["      - run: pip install pytest && npm i"],
                   added=["      - run: pip install -r requirements-test.txt"]))
    refused("pip install x && pytest replaced by an install and echo is refused",
            diff_of(".github/workflows/ci.yml", removed=["      - run: pip install x && pytest -q"],
                    added=["      - run: pip install x && echo ok"]), "removes a check command")
    refused("npm i; npm test replaced by npm i; true is refused",
            diff_of(".github/workflows/ci.yml", removed=["      - run: npm i; npm test"],
                    added=["      - run: npm i; true"]), "removes a check command")
    refused("an install line that also ran ruff, removed, is refused",
            diff_of(".github/workflows/ci.yml", removed=["      - run: pip install ruff && ruff check ."]),
            "removes a check command")


def test_run_is_a_key_only_in_yaml():
    ci = ".github/workflows/ci.yml"
    refused("Makefile: a target named run loses its test prerequisite",
            diff_of("Makefile", removed=["run: pip install pytest"], added=["run: pip install"]),
            "removes a check command")
    refused("Makefile: the same behind another command on the line",
            diff_of("Makefile", removed=["pip install x; run: pip install pytest"], added=["pip install x; run: pip install"]),
            "removes a check command")
    passed("Makefile: an install recipe removed is no removed check",
           diff_of("Makefile", removed=["\tpip install pytest"]))
    passed("workflow: an install step removed is no removed check",
           diff_of(ci, removed=["      - run: pip install pytest"]))
    refused("workflow (cmd): apostrophes in file names hide no check",
            diff_of(ci, removed=["      - run: pip install -r team's/requirements.txt && pytest team's/tests"],
                    added=["      - run: pip install -r team's/requirements.txt"]),
            "removes a check command")
    refused("workflow: a quote opened on the line before hides no check",
            diff_of(ci, removed=['          pip install -r requirements.txt" && pytest -m "unit"'],
                    added=['          pip install -r requirements.txt"']),
            "removes a check command")


def test_review_round_7():
    d = ("diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n"
         "+++ b/.github/workflows/ci.yml\n@@ -1,3 +1,5 @@\n     exclude:\n     - os: windows-latest\n"
         "       python: \"3.12\"\n+    - os: ubuntu-latest\n+      python: \"3.9\"\n")
    refused("a matrix exclude item at the key's indent is refused", d, "adds an entry to `exclude`")
    d = ("diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n"
         "+++ b/.github/workflows/ci.yml\n@@ -1,3 +1,4 @@\n     steps:\n     - uses: actions/checkout@v4\n"
         "     - run: pytest\n+    - run: ruff check .\n")
    passed("control: a step added at the steps key's indent passes", d)
    refused("pytest || echo is refused", diff_of(".github/workflows/ci.yml",
                                                 added=["      - run: pytest || echo tests failed"]), "|| true")
    refused("trivy --exit-code 0 is refused", diff_of(".github/workflows/ci.yml",
                                                      added=["      - run: trivy fs --exit-code 0 ."]), "exit-code: 0")


def test_review_round_8():
    refused("// NOLINT is refused", diff_of("src/a.cc", added=["int x = f();  // NOLINT"]), "nolint")
    refused("// NOLINTNEXTLINE(...) is refused", diff_of("src/a.cc", added=["// NOLINTNEXTLINE(readability-foo)"]),
            "nolint")
    refused("test .skip( with a space is refused", diff_of("web/a.test.js", added=["test .skip('works', fn)"]),
            "skips a test")
    refused("check_untyped_defs = no is refused",
            diff_of("mypy.ini", removed=["check_untyped_defs = True"], added=["check_untyped_defs = no"]), "strictness")
    refused("a codecov.yaml loosening is refused", diff_of("codecov.yaml", added=["  ignore:", "    - src/legacy"]),
            "ignore")
    refused("removing yarn install:pytest is a removed check",
            diff_of(".github/workflows/ci.yml", removed=["      - run: yarn install:pytest && pytest"]),
            "removes a check command")
    refused("a quoted '#' does not hide a removed pytest",
            diff_of(".github/workflows/ci.yml", removed=["      - run: pip install '.[test]' && echo ' # tests' && pytest"]),
            "removes a check command")
    refused("fail_under = 9_0 -> 9 is refused",
            diff_of("pyproject.toml", removed=["fail_under = 9_0"], added=["fail_under = 9"]), "coverage threshold")
    d = "diff --git a/mypy.ini b/pytest.ini\nsimilarity index 100%\nrename from mypy.ini\nrename to pytest.ini\n"
    refused("mypy.ini renamed to pytest.ini is refused", d, "no longer applies")
    d = ("diff --git a/src/a.py b/src/b.py\nsimilarity index 90%\ncopy from src/a.py\ncopy to src/b.py\n"
         "--- a/src/a.py\n+++ b/src/b.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n")
    refused("a copy with an edited hunk is refused (its other lines are not shown)", d, "copies a file")
    for name, text in [("a new file whose content is missing",
                        "diff --git a/new.py b/new.py\nnew file mode 100644\nindex 0000000..1234567\n"),
                       ("a similarity line alone", "diff --git a/a.py b/b.py\nsimilarity index 85%\n")]:
        rc, out, err = guard_on(text)
        check(f"{name} fails closed with exit 2", rc == 2, f"rc={rc} {out!r} {err!r}")
    passed("a new binary file in plain git diff output passes",
           "diff --git a/img/logo.png b/img/logo.png\nnew file mode 100644\nindex 0000000..3f2a9c1\n"
           "Binary files /dev/null and b/img/logo.png differ\n")
    passed("control: an empty new file passes",
           "diff --git a/empty.py b/empty.py\nnew file mode 100644\nindex 0000000..e69de29\n")
    rc, out, err = guard_on("diff --git a/A.vue b/A.vue\nindex 1..2 100644\nBinary files a/A.vue and b/A.vue differ\n")
    check("a binary .vue entry fails closed", rc == 2, f"rc={rc} {out!r}")


def test_review_round_9_codex():
    refused("removing yarn i --grep pytest is a removed check",
            diff_of(".github/workflows/ci.yml", removed=["      - run: yarn i --grep pytest"]), "removes a check command")
    passed("removing npm ci alone is not a removed check",
           diff_of(".github/workflows/ci.yml", removed=["      - run: npm ci"]))
    d = ("diff --git a/src/a.py b/src/b.py\nsimilarity index 80%\nrename from src/a.py\nrename to src/b.py\n"
         "index 1234567..89abcde 100644\n")
    rc, out, err = guard_on(d)
    check("a renamed and edited file with its hunk cut off is exit 2", rc == 2, f"rc={rc} {out!r}")
    refused("a quoted continue-on-error key is refused",
            diff_of(".github/workflows/ci.yml", added=['        "continue-on-error": true']), "continue-on-error")
    refused("a quoted if: false is refused", diff_of(".github/workflows/ci.yml", added=['      - "if": false']),
            "if: false")
    d = ("diff --git a/.github/actions/lint/action.yml b/archive/lint/action.yml\nsimilarity index 100%\n"
         "rename from .github/actions/lint/action.yml\nrename to archive/lint/action.yml\n")
    refused("a composite action moved out of .github/actions is refused", d, "no longer applies")
    d = "diff --git a/.pylintrc b/archive/.pylintrc\nsimilarity index 100%\nrename from .pylintrc\nrename to archive/.pylintrc\n"
    refused("a root .pylintrc moved into archive/ is refused", d, "no longer applies")
    refused("# mypy: ignore_errors is refused", diff_of("src/a.py", added=["# mypy: ignore_errors"]), "mypy")
    refused("a quoted '#' does not hide a lowered --cov-fail-under",
            diff_of("Makefile", removed=["\techo ' # coverage' && pytest --cov-fail-under=90"],
                    added=["\techo ' # coverage' && pytest --cov-fail-under=10"]), "threshold")
    passed("removing a CI comment that names pytest is not a removed check",
           diff_of(".github/workflows/ci.yml", removed=["      # pytest runs in the next job"]))


def test_review_round_10_codex():
    rc, out, err = guard_on("diff --git a/.semgrepignore b/.semgrepignore\nindex 1234567..89abcde 100644\n"
                            "Binary files a/.semgrepignore and b/.semgrepignore differ\n")
    check("a binary notice for an ignore file is exit 2", rc == 2, f"rc={rc} {out!r}")
    refused("test.concurrent.only( is refused", diff_of("web/a.test.ts", added=["test.concurrent.only('x', fn)"]),
            "skips a test")


def test_exception_record_errors():
    d = diff_of("src/app.py", added=[NOQA_LINE])
    for name, exc in [("no reason", {"exceptions": [{"path": "src/app.py", "line": NOQA_LINE}]}),
                      ("short reason", {"exceptions": [{"path": "src/app.py", "line": NOQA_LINE, "reason": "ok"}]}),
                      ("no line", {"exceptions": [{"path": "src/app.py", "reason": "a long enough reason"}]}),
                      ("not a list", {"exceptions": {"path": "src/app.py"}}),
                      ("not an object", ["src/app.py"])]:
        rc, out, err = guard_on(d, exc)
        check(f"malformed record ({name}) fails closed with exit 2", rc == 2 and "REFUSED" in out and
              "exception" in err, f"rc={rc} out={out!r} err={err!r}")
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "d.diff").write_text(d)
        Path(tmp, "x.json").write_text("{not json")
        rc, out, err = run(["--diff", str(Path(tmp, "d.diff")), "--exceptions", str(Path(tmp, "x.json"))])
        check("unreadable record fails closed", rc == 2, f"rc={rc} err={err!r}")
    rc, out, err = run(["--diff", "/nonexistent/x.diff"])
    check("missing diff fails closed", rc == 2 and "REFUSED" in out, f"rc={rc}")


def git(repo, *args):
    subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   check=True, capture_output=True)


def test_git_modes():
    with tempfile.TemporaryDirectory() as repo:
        git(repo, "init", "-q", "-b", "main")
        Path(repo, "src").mkdir()
        Path(repo, "src", "app.py").write_text("def add(a, b):\n    return a + b\n")
        Path(repo, "tests").mkdir()
        Path(repo, "tests", "test_app.py").write_text(textwrap.dedent("""\
            from src.app import add


            def test_add():
                assert add(1, 2) == 3
            """))
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "base")
        rc, out, _ = run(["--base", "HEAD", "--repo", repo])
        check("git: untouched tree passes", rc == 0 and "PASSED" in out, out)
        Path(repo, "tests", "test_app.py").write_text(textwrap.dedent("""\
            import pytest

            from src.app import add


            @pytest.mark.skip(reason="flaky")
            def test_add():
                assert add(1, 2) == 3
            """))
        Path(repo, "src", "new.py").write_text("import os  # noqa: F401\n")  # untracked file
        rc, out, _ = run(["--base", "HEAD", "--repo", repo])
        check("git: working-tree skip refused", rc == 1 and "tests/test_app.py:6: skipped test" in out, out)
        check("git: untracked file's marker refused", "src/new.py:1: suppression" in out, out)
        git(repo, "checkout", "-q", "-b", "feature")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "plant")
        rc, out, _ = run(["--base", "main", "--head", "feature", "--repo", repo])
        check("git: base...head refused", rc == 1 and "REFUSED" in out and "src/new.py:1" in out, out)
        Path(repo, ".bulletproof").mkdir()
        Path(repo, ".bulletproof", "suppression-exceptions.json").write_text(json.dumps({"exceptions": [
            {"path": "src/new.py", "line": "import os  # noqa: F401", "reason": "fixture: kept for the demo"},
            {"path": "tests/test_app.py", "line": "@pytest.mark.skip(reason=\"flaky\")",
             "reason": "fixture: tracked in issue 7"}]}))
        rc, out, _ = run(["--base", "main", "--head", "feature", "--repo", repo])
        check("git: an uncommitted record does not allow a commit it is not in", rc == 1 and "REFUSED" in out, out)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "record")
        rc, out, _ = run(["--base", "main", "--head", "feature", "--repo", repo])
        check("git: base...head with the record in the change passes", rc == 0 and "2 allowed" in out, out)
        check("git: the record's own lines are not findings", ".bulletproof/" not in out.split("NEW")[0], out)
        check("git: entries the change adds are printed", out.count("NEW exception record entry") == 2, out)
        rc, out, err = run(["--base", "main", "--head", "feature", "--repo", repo, "--exceptions",
                            str(Path(repo, "missing.json"))])
        check("git: an explicit --exceptions that is missing fails closed", rc == 2, f"rc={rc} err={err!r}")
        rc, out, err = run(["--base", "no-such-ref", "--repo", repo])
        check("git: bad ref fails closed", rc == 2 and "REFUSED" in out, f"rc={rc} err={err!r}")


CI = ".github/workflows/ci.yml"


def shown(path, body):
    """A one-hunk diff from its body lines (" ", "+" or "-" first), so context can be given."""
    old = sum(1 for b in body if b[0] in " -")
    new = sum(1 for b in body if b[0] in " +")
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1,{old} +1,{new} @@\n" + \
        "".join(b + "\n" for b in body)


def test_each_threshold_comes_back_for_itself():
    cov = "removes a coverage threshold"
    two = ["      - run: pytest a --cov-fail-under=90", "      - run: pytest b --cov-fail-under=90"]
    refused("two jobs have a threshold and one loses it",
            diff_of(CI, two, ["      - run: pytest a -q --cov-fail-under=90", "      - run: pytest b -q"]), cov)
    only_the_line_rule("control: both thresholds come back: only the line rule",
           diff_of(CI, two, ["      - run: pytest a -q --cov-fail-under=90",
                             "      - run: pytest b -q --cov-fail-under=95"]))
    refused("a weaker threshold behind another key on its line is seen",
            diff_of("Makefile", ["\tpytest a --cov-fail-under=90", "\tpytest b --cov-fail-under=90"],
                    ["\tpytest a --cov-fail-under=90 -q", "\tcat fail_under; pytest b --cov-fail-under=10"]), cov)
    refused("a further, weaker threshold next to the restored one is refused",
            diff_of("Makefile", ["\tpytest --cov-fail-under=90"],
                    ["\tpytest -q --cov-fail-under=90", "\tpytest c --cov-fail-under=10"]), cov)
    refused("harmless, but refused as before: two different thresholds in another order",
            diff_of("Makefile", ["\tpytest a --cov-fail-under=90", "\tpytest b --cov-fail-under=70"],
                    ["\tpytest b -q --cov-fail-under=70", "\tpytest a -q --cov-fail-under=90"]), cov)
    refused("harmless, but refused as before: a one-line tsconfig that is only reformatted",
            diff_of("tsconfig.json", ['{"strict": true, "noImplicitAny": true}'],
                    ['{ "strict": true, "noImplicitAny": true }']), "removes a strictness setting")
    refused("a threshold moved to a table where it has no effect is refused",
            shown("pyproject.toml", [" [tool.coverage.report]", "-fail_under = 90", " [tool.other]",
                                     "+fail_under = 90"]), cov)
    refused("a threshold with another value in another table is refused",
            shown("pyproject.toml", [" [tool.coverage.report]", "-fail_under = 90", " [tool.other]",
                                     "+fail_under = 95"]), cov)
    passed("control: a threshold moved inside its table passes",
           shown("pyproject.toml", [" [tool.coverage.report]", "-fail_under = 90", " show_missing = true",
                                    "+fail_under = 90"]))
    refused("a strictness setting moved to another table is refused",
            shown("pyproject.toml", [" [tool.mypy]", "-strict = true", " [tool.other]", "+strict = true"]),
            "removes a strictness setting")


def test_selected_rules_stay_selected():
    lost = "removes selected rules"
    for name, path, old, new in [
            ("one family dropped", "ruff.toml", 'select = ["E", "F"]', 'select = ["E"]'),
            ("ALL narrowed", "ruff.toml", 'select = ["ALL"]', 'select = ["E"]'),
            ("a family narrowed to one rule", "ruff.toml", 'select = ["E"]', 'select = ["E501"]'),
            ("flake8 style", ".flake8", "select = E,F,W", "select = E,F"),
            ("extend-select", "ruff.toml", 'extend-select = ["B", "S"]', 'extend-select = ["B"]')]:
        refused(f"select: {name} is refused", diff_of(path, [old], [new]), lost)
    refused("select: an item taken out of a multi-line list is refused",
            shown("ruff.toml", [" select = [", '     "E",', '-    "F",', " ]"]), lost)
    for name, old, new in [("reordered", ['select = ["E", "F"]'], ['select = ["F", "E"]']),
                           ("widened to ALL", ['select = ["E", "F"]'], ['select = ["ALL"]']),
                           ("a rule widened to its family", ['select = ["E501"]'], ['select = ["E"]']),
                           ("split over lines", ['select = ["E", "F"]'], ["select = [", '    "E",', '    "F",', "]"]),
                           ("joined from lines", ["select = [", '    "E",', '    "F",', "]"], ['select = ["E", "F"]'])]:
        passed(f"select: {name} passes", diff_of("ruff.toml", old, new))
    item, end = '     "E",', " ]"
    refused("select: an item moved to the multi-line list of another tool is refused",
            shown("pyproject.toml", [" [tool.ruff.lint]", " select = [", item, '-    "F",', end,
                                     " [tool.other]", " select = [", item, '+    "F",', end]), lost)
    refused("select: an extend-select item moved to another tool is refused",
            shown("pyproject.toml", [" [tool.other]", " extend-select = [", item, '+    "F",', end,
                                     " [tool.ruff.lint]", " extend-select = [", item, '-    "F",', end]), lost)
    passed("select: an item moved between the lists of one tool passes",
           shown("pyproject.toml", [" [tool.ruff]", " select = [", item, '-    "F",', end,
                                    " [tool.ruff.lint]", " extend-select = [", item, '+    "F",', end]))
    passed("select: an item moved inside its list passes",
           shown("pyproject.toml", [" [tool.ruff.lint]", " select = [", '-    "F",', item, '+    "F",', end]))
    for note in ("; keep sorted", "# keep sorted"):
        passed(f"select: a comment `{note}` moved from one tool's list to another's passes",
               shown("setup.cfg", [" [flake8]", " select =", "     B,", f"-    {note}", "     C",
                                   " [other]", " select =", "     E,", f"+    {note}", "     F"]))
    passed("select: moved from [tool.ruff] to [tool.ruff.lint] passes",
           shown("pyproject.toml", [" [tool.ruff]", '-select = ["E"]', "+[tool.ruff.lint]", '+select = ["E"]']))


def test_nested_ignore_lists_are_seen():
    d = [" coverage:", "   ignore:", "     - src/a", "+    - src/b"]
    refused("an entry in codecov's nested ignore list is refused", shown("codecov.yml", d), "adds an entry to `ignore`")
    refused("an entry in a workflow's nested paths-ignore is refused",
            shown(CI, [" on:", "   push:", "     paths-ignore:", "       - docs/**", "+      - src/**"]),
            "adds an entry to `paths-ignore`")
    passed("control: an entry in a nested list of another kind passes",
           shown("codecov.yml", [" coverage:", "   ignore:", "     - src/a", "   notify:", "     - x", "+    - y"]))
    passed("control: a list item back at the outer level passes",
           shown(CI, [" jobs:", "   steps:", "     - run: make", "       disable_x:", "         a: b", "+    - run: make b"]))


def test_a_diff_cut_off_in_its_metadata_is_an_error():
    head = "diff --git a/x.py b/y.py\n"
    same = "diff --git a/x.py b/x.py\n"
    for name, text in [("new file mode", same + "new file mode 100644\n"),
                       ("deleted file mode", same + "deleted file mode 100644\n"),
                       ("old mode", same + "old mode 100644\n"),
                       ("rename from", head + "similarity index 100%\nrename from x.py\n"),
                       ("copy from", head + "similarity index 100%\ncopy from x.py\n"),
                       ("rename to, content changed", head + "similarity index 90%\nrename from x.py\nrename to y.py\n")]:
        rc, out, err = guard_on(text)
        check(f"a diff cut off after `{name}` fails closed", rc == 2 and "truncated" in err, f"rc={rc} err={err!r}")
    passed("control: a pure rename passes", head + "similarity index 100%\nrename from x.py\nrename to y.py\n")
    passed("control: a mode change passes", same + "old mode 100644\nnew mode 100755\n")
    passed("control: an empty new file passes", same + "new file mode 100644\nindex 0000000..e69de29\n")


def _change(path, old, new):
    """A diff that replaces the lines `old` of a file by `new`."""
    a, b = old.split("\n"), new.split("\n")
    return (f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,{len(a)} +1,{len(b)} @@\n" + "".join(f"-{x}\n" for x in a) + "".join(f"+{x}\n" for x in b))


CI = ".github/workflows/ci.yml"


def _hunk(path, *lines):
    """A diff of one hunk from its lines, each with its sign (" ", "-", "+")."""
    old, new = sum(x[0] != "+" for x in lines), sum(x[0] != "-" for x in lines)
    return (f"diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -1,{old} +1,{new} @@\n" + "".join(x + "\n" for x in lines))


def test_a_changed_check_line_is_refused():
    run = "      - run: "
    for name, path, old, new in [
            ("only printed", CI, run + "pytest", run + "echo pytest"),
            ("only installed", CI, run + "pytest", run + "pip install pytest"),
            ("only named by a step", CI, run + "pytest", "      - name: pytest"),
            ("only named by a folded step name", CI, run + "pytest", "      - name: >-\n          pytest"),
            ("narrowed to one folder", CI, run + "pytest", run + "pytest tests/unit"),
            ("dropped from one of two jobs", CI, run + "pytest a\n" + run + "pytest b", run + "pytest a"),
            ("run once instead of twice", CI, run + "pytest\n" + run + "pytest", run + "pytest\n" + run + "make"),
            ("under a step name", CI, "      - name: Test\n        run: pytest", "      - name: Test\n        run: echo pytest"),
            ("under a step id", CI, "      - id: t\n        run: pytest", "      - id: t\n        run: pip install pytest"),
            ("an action under a step name", CI, "      - name: Lint\n        uses: x/ruff-action@v1",
             "      - name: Lint\n        uses: y/ruff-action@v1"),
            ("in a block under a step name", CI, "      - name: Test\n        run: |\n          pytest",
             "      - name: Test\n        run: |\n          echo pytest"),
            ("a shell variable called name", CI, "        run: |\n          name=x pytest", "        run: |\n          echo pytest"),
            ("in the value of a shell variable called name", CI, "        run: |\n          name=$(\n            pytest)",
             "        run: |\n          name=$(\n            echo pytest)"),
            ("once instead of twice, with a comment", CI, run + "pytest\n" + run + "pytest", run + "pytest  # once"),
            ("another case", CI, run + "pytest -k A", run + "pytest -k a"),
            ("an action with more behind it", CI, "      - uses: x/ruff-action@v1", "      - uses: x/ruff-action@v1 y"),
            ("only a dependency", CI, "    steps:\n      - pytest", "    needs:\n      - pytest"),
            ("another action", CI, "      - uses: x/ruff-action@v1", "      - uses: y/ruff-action@v1"),
            ("a Makefile target that is called needs", "Makefile", "needs: pytest", "needs: echo pytest")]:
        refused(f"a check line: {name}", _change(path, old, new), CHANGED)
    other = ".github/workflows/other.yml"
    refused("a check line: moved to another file", _change(CI, run + "pytest a", run + "echo pytest")
            + _change(other, run + "make", run + "pytest a"), CHANGED)
    refused("a check line under an unchanged step name", _hunk(CI, "       - name: Test", "-        run: pytest",
                                                              "+        run: echo pytest"), CHANGED)


def test_a_check_line_that_stays_what_it_was_passes():
    run = "      - run: "
    for name, path, old, new in [
            ("other indentation", CI, run + "pytest -q", "    - run: pytest -q"),
            ("a comment added", CI, run + "pytest", run + "pytest  # all of them"),
            ("another version of the same action", CI, "      - uses: x/ruff-action@v1", "      - uses: x/ruff-action@v2  # v2"),
            ("two checks in another order", CI, run + "pytest\n" + run + "ruff check", run + "ruff check\n" + run + "pytest"),
            ("a further check", CI, run + "pytest", run + "pytest\n" + run + "ruff check"),
            ("a dependency list that grows", CI, "    needs: [pytest]", "    needs: [pytest, build]"),
            ("a dependency list on lines of its own", CI, "    needs:\n      - pytest\n      - ruff", "    needs:\n      - pytest-all\n      - ruff-all"),
            ("a cache key", CI, "          key: pytest-v1", "          key: pytest-v2"),
            ("a restore key", CI, "          restore-keys: pytest-v1", "          restore-keys: pytest-v2"),
            ("a step name", CI, "      - name: run pytest", "      - name: run pytest again"),
            ("a step that gets a name", CI, run + "pytest", "      - name: Tests\n        run: pytest"),
            ("a step that gets an id", CI, run + "pytest", "      - id: tests\n        run: pytest"),
            ("a step id", CI, "        id: pytest-a", "        id: pytest-b"),
            ("an install line", CI, run + "pip install pytest==8", run + "pip install pytest==9")]:
        passed(f"no check line changes: {name}", _change(path, old, new))


def test_a_dash_is_a_list_mark_only_in_yaml():
    refused("a Makefile check whose failure is now ignored", _change("Makefile", "\tpytest", "\t- pytest"), CHANGED)
    refused("the same without the blank", _change("Makefile", "\tpytest", "\t-pytest"), CHANGED)
    passed("control: a Makefile check that stays", _change("Makefile", "\t- pytest", "\t-  pytest"))
    for path in (CI, ".gitlab-ci.yml", ".github/workflows/ci.YAML"):
        passed(f"control: a list dash in {path}", _change(path, "      - run: pytest", "      - id: t\n        run: pytest"))


def test_mypy_overrides_are_told_apart_by_their_modules():
    def block(module, *settings):
        return "\n".join(["[[tool.mypy.overrides]]", f"module = {module}", *settings])
    strict, py = "disallow_untyped_defs = true", "pyproject.toml"
    refused("a strict setting moves to the block of another module",
            _change(py, block('"app.core"', strict) + "\n" + block('"app.old"'),
                    block('"app.core"') + "\n" + block('"app.old"', strict)), "strict")
    refused("the same under unchanged headers", _hunk(
        py, " [[tool.mypy.overrides]]", ' module = "app.core"', f"-{strict}", " ", " [[tool.mypy.overrides]]",
        ' module = "app.old"', f"+{strict}"), "strict")
    refused("the same with the module below the setting", _hunk(
        py, " [[tool.mypy.overrides]]", f"-{strict}", ' module = "app.core"', " [[tool.mypy.overrides]]",
        f"+{strict}", ' module = "app.old"'), "strict")
    passed("control: two whole blocks in another order",
           _change(py, block('"app.core"', strict) + "\n" + block('"app.old"'),
                   block('"app.old"') + "\n" + block('"app.core"', strict)))
    passed("control: the module list of a block is only written another way",
           _change(py, block('["a", "b"]', strict), block("[\n    'b',  # old\n    'a',\n]", strict)))


def test_the_message_holds_a_ready_exception_entry():
    line = '      - run: pytest -k "a or b"'
    diff = _change(CI, line, "      - run: make")
    rc, out, _ = guard_on(diff)
    ready = [x.strip().rstrip(",") for x in out.splitlines() if x.strip().startswith('{"path"')]
    check("one entry for the refused line", rc == 1 and len(ready) == 1, out)
    entry = json.loads(ready[0])
    check("the entry names file and line", entry["path"] == CI and entry["line"] == line.strip(), out)
    for name, reason, code in [("the placeholder", entry["reason"], 2), ("the placeholder in other words around it",
                               "ok: " + entry["reason"], 2), ("an empty reason", "", 2), ("blanks", " " * 20, 2),
                               ("a reason", "the job moved to the nightly workflow", 0)]:
        rc, out, _ = guard_on(diff, {"exceptions": [{**entry, "reason": reason}]})
        check(f"the entry with {name} gives exit {code}", rc == code, out)
    out = guard_on(_change(CI, line, "      - run: make") + _change("Makefile", "\tpytest", "\tmake"))[1]
    block = out[out.index('    {"path"'):out.index("REFUSED W2-7")]
    check("the entries can be pasted into a list as they are", len(json.loads(f"[{block}]")) == 2, out)
    odd = "      - run: pytest -k " + "x" * 200 + " \u00e9\u2028\x07"
    out = guard_on(_change(CI, odd, "      - run: make"))[1]
    entry = next(x for x in out.split("\n") if x.startswith('    {"path"'))
    check("a long or odd line is printed whole and in ASCII", entry.isascii() and entry.isprintable()
          and json.loads(entry)["line"] == odd.strip(), out)
    twice = guard_on(_change(CI, line + "\n" + line, "      - run: make"))[1]
    check("the same line twice needs one entry", twice.count('{"path"') == 1, twice)


def test_lines_are_read_in_their_place():
    rc, out, _ = guard_on(_hunk("pyproject.toml", " [tool.coverage.report]", "-[tool.other]", "-fail_under = 90", "+fail_under = 90"))
    check("a removed table header does not govern the added lines", rc == 1, out)
    rc, out, _ = guard_on(_change("ruff.toml", 'select = ["F"]', '[other]\nselect = ["F"]'))
    check("select: moved out of ruff's tables is refused", rc == 1, out)
    rc, out, _ = guard_on(_hunk("ruff.toml", ' select = ["E"]', '-extend-select = ["E501"]'))
    check("select: a removed extend-select is refused as before, though `select` covers it", rc == 1, out)
    rc, out, _ = guard_on(_hunk(CI, " - first:", "     ignore:", "       - a", "+- b"))
    check("an entry further out is none of the nested ignore list", rc == 0, out)


def test_settings_come_back_as_settings():
    for name, path, old, new in [
            ("turned off", CI, "      - run: tsc --strict", "      - run: tsc --strict false"),
            ("under a header with blanks", "pyproject.toml", "[tool.coverage.report]\nfail_under = 90",
             "[tool.coverage.report]\n[  tool.other ]\nfail_under = 90"),
            ("as a word", "pyproject.toml", "[tool.mypy]\nstrict = true", '[tool.mypy]\nnote = "strict"'),
            ("as null", "tsconfig.json", '    "strict": true', '    "strict": null'),
            ("under an indented header", "pyproject.toml", "[tool.coverage.report]\nfail_under = 90",
             "[tool.coverage.report]\n  [tool.other]\nfail_under = 90"),
            ("under a header with a comma", "mypy.ini", "[mypy]\ndisallow_untyped_defs = True",
             "[mypy]\n[mypy-foo.*,bar.*]\ndisallow_untyped_defs = True"),
            ("under a header with a slash", "pyproject.toml", "[tool.coverage.report]\nfail_under = 90",
             '[tool.coverage.report]\n[tool."a/b"]\nfail_under = 90'),
            ("in another table of .coveragerc", ".coveragerc", "[report]\nfail_under = 90", "[report]\n[run]\nfail_under = 90")]:
        rc, out, _ = guard_on(_change(path, old, new))
        check(f"a setting that comes back only {name} is refused", rc == 1, out)
    rc, out, _ = guard_on(_change("pyproject.toml", "[tool.coverage.report]\nfail_under = 90",
                                  '[tool."coverage".report]\nfail_under = 90'))
    check("quotes in a table name change nothing", rc == 0, out)
    only_the_line_rule("--strict on a command line comes back: only the line rule",
                       _change(CI, "      - run: mypy --strict src", "      - run: mypy --strict src tests"))
    rc, out, _ = guard_on(_change(CI, "      - run: mypy --strict src", "      - run: mypy src"))
    check("--strict dropped from a command line is refused", rc == 1, out)


def test_select_families():
    for old, new, code in [('["E", "unused-import"]', '["E"]', 1), ('["unused-import"]', '["unused-import", "E"]', 0)]:
        rc, out, _ = guard_on(_change("ruff.toml", f"select = {old}", f"select = {new}"))
        check(f"select: {old} to {new} is {'refused' if code else 'passed'}", rc == code, out)
    for gone, kept in [("SIM", "S"), ("ERA", "E"), ("BLE", "B"), ("FBT", "F"), ("ANN", "A"), ("DTZ", "D"), ("ISC", "I"), ("NPY", "N")]:
        rc, out, _ = guard_on(_change("ruff.toml", f'select = ["{gone}", "{kept}"]', f'select = ["{kept}"]'))
        check(f"select: {gone} dropped while {kept} stays is refused", rc == 1, out)
    rc, out, _ = guard_on(_change("ruff.toml", 'select = [\n  "S",\n  "SIM",\n]', 'select = [\n  "S",\n]'))
    check("select: SIM taken out of a multi-line list that keeps S is refused", rc == 1, out)
    for name, path, old, new in [
            ("PLE under PL", "ruff.toml", 'select = ["PLE", "PLR"]', 'select = ["PL"]'),
            ("E501 under E5", "ruff.toml", 'select = ["E501"]', 'select = ["E5"]'),
            ("moved under [lint]", "ruff.toml", 'select = ["E", "F"]', '[lint]\nselect = ["E", "F"]'),
            ("moved to [tool.ruff.lint], old table not shown", "pyproject.toml", 'select = ["E", "F"]',
             '[tool.ruff.lint]\nselect = ["E", "F"]')]:
        rc, out, _ = guard_on(_change(path, old, new))
        check(f"select: {name} passes", rc == 0, out)
    for name, path, old, new in [
            ("only another tool selects it", "pyproject.toml", '[tool.ruff]\nselect = ["E", "F"]',
             '[tool.ruff]\nselect = ["E"]\n[tool.other]\nselect = ["F"]'),
            ("only a comment names it", "ruff.toml", 'select = ["E", "F"]', 'select = ["E"]  # F')]:
        rc, out, _ = guard_on(_change(path, old, new))
        check(f"select: {name} is refused", rc == 1, out)



def test_a_preset_an_exemption_and_a_list_keep_their_place():
    for name, path, old, new in [
            ("pyright's strict mode", "pyproject.toml", 'typeCheckingMode = "strict"', 'typeCheckingMode = "basic"'),
            ("an eslint preset", "eslint.config.js", "  ...tseslint.configs.strict,", "  ...tseslint.configs.recommended,"),
            ("an extended tsconfig", "tsconfig.json", '  "extends": "@tsconfig/strictest/tsconfig.json",',
             '  "extends": "@tsconfig/node20/tsconfig.json",'),
            ("an eslint rule with options", ".eslintrc.json", '    "strict": ["error", "global"],', '    "x": 1,')]:
        refused(f"{name} replaced by a weaker one", diff_of(path, [old], [new]), "removes a strictness setting")
    refused("an exemption moved to another job",
            shown(".gitlab-ci.yml", [" docs:", "   stage: a", "-  allow_failure: true", " test:", "   stage: b",
                                     "+  allow_failure: true"]), "allow_failure: true")
    refused("`|| true` moved to another job",
            shown(".gitlab-ci.yml", [" docs:", "   script:", "-    - pytest || true", " test:", "   script:",
                                     "+    - pytest || true"]), "|| true")
    refused("a `select` list renamed to another key",
            shown("ruff.toml", ["-select = [", "+fixable = [", '     "E",', '     "F",', " ]"]), "removes selected rules")


def test_a_rule_counts_as_kept_only_when_that_is_certain():
    """Shapes from a review: a rule leaves the real selection, and a comment, a comma or a `#` hides it."""
    lost = "removes selected rules"
    ruff, other = [" [tool.ruff.lint]", " select = ["], [" select = [", '     "W",']
    expression = '    select = [r.partition("#")[0] for r in ("F401", "F841")]'
    refused("select: a rule taken out of an expression with a quoted `#` is refused",
            shown("noxfile.py", [" def lint(session):", "-" + expression, "+" + expression.replace('"F401", ', ""),
                                 '     session.run("ruff", "check", "--select", ",".join(select), ".")']), lost)
    refused("select: a rule taken out after a comma at the line's start is refused",
            shown("pyproject.toml", ruff + ['     "E"', " ,", '-    "F401",', " ]"]), lost)
    passed("select: a moved rule still covered after a comma at the line's start passes",
           shown("pyproject.toml", ruff + ['-    "F401",', '     "E"', " ,", '     "F",', " ]", " [tool.other]"]
                 + other + ['+    "F401",', " ]"]))
    for path, header in [("pyproject.toml", "[tool.other]# settings"), ("pyproject.toml", "[tool.other]#"),
                         ("pyproject.toml", '[tool."a#b"] # settings')]:
        refused(f"select: a rule moved below the header `{header}` is refused",
                shown(path, ruff + ['     "E",', '-    "F401",', " ]", " " + header] + other + ['+    "F401",', " ]"]), lost)
    for header in ("[other]", "[other]; settings", "[other] ; settings"):
        for note in ("    ; F401", "    # F401", "; F401"):
            refused(f"select: a rule moved to `{header}` is refused although a comment `{note}` names it",
                    shown("setup.cfg", [" [flake8]", " select =", "     E,", " " + note, "-    F401,", " " + header,
                                        " select =", "     W,", "+    F401,"]), lost)
    refused("select: a rule named only in a comment right after a comma is refused",
            shown("pyproject.toml", ruff + ['     "E",# not F401', '-    "F401",', " ]"]), lost)
    passed("select: a changed comment that names a rule passes",
           shown("setup.cfg", [" [flake8]", " select =", "     E,", "-    ; F401", "+    ; F401,"]))
    for path in ("setup.cfg", "tox.ini", ".flake8"):
        for line in ("; Project convention", "# Project convention", "", "    # Project convention"):
            passed(f"a line `{line}` between two settings of {path} passes",
                   shown(path, [" [flake8]", " extend-ignore = E203", "+" + line, " max-line-length = 88"]))
    passed("a comment that names a setting, moved to a table whose header has a comment, passes",
           shown("setup.cfg", [" [mypy]", "-; strict = true", " a = 1", " [other]; settings", "+; strict = true", " b = 1"]))
    passed("a comma moved to a line of its own in an ignore list passes",
           shown("ruff.toml", [" ignore = [", '     "E203"', "+,", " ]"]))
    refused("a strictness setting moved to a table whose header has a comment right after it is refused",
            shown("pyproject.toml", [" [tool.mypy]", "-strict = true", " pretty = true", " [tool.other]# settings",
                                     "+strict = true"]), "removes a strictness setting")
    refused("an ignore entry below an indented comment is refused",
            shown("setup.cfg", [" [flake8]", " extend-ignore =", "     E203,", "     ; Project convention", "+    W503,"]),
            "adds an entry to `extend-ignore`")
    refused("a strictness setting behind a multi-line string that holds a `#`, moved to another table, is refused",
            shown("pyproject.toml", [" [tool]# tools", '-mypy = { cache_dir = """hello', '-foo#bar""", strict = true }',
                                     " [other]# other", ' note = "unchanged"', '+mypy = { cache_dir = """hello',
                                     '+foo#bar""", strict = true }']), "removes a strictness setting")
    refused("a coverage threshold behind a `;` in a value, moved to another table, is refused",
            shown("setup.cfg", [" [tool:pytest] ; tests", "-addopts =", "-    [unit;group].py --cov --cov-fail-under=90",
                                " [other] ; metadata", " note = unchanged", "+addopts =",
                                "+    [unit;group].py --cov --cov-fail-under=90"]), "threshold")
    # only the plain reading refuses this one, so it fails when that reading is taken out of `additions`
    refused("select: a comment that changes its words is refused, as before the careful reading",
            shown("setup.cfg", [" [flake8]", " select =", "     E,", "-    ; legacy", "+    ; modern", "     F,"]), lost)
    for name, kept, line in [("a covered rule with a comment right after its comma", '     "F",', '"F401",# unused imports'),
                             ("a comma on its own line", '     "F"', ",")]:
        passed(f"select: {name} moved to another tool's list passes",
               shown("pyproject.toml", ruff + [kept, f"-    {line}", " ]", " [tool.other]", " select = [",
                                               kept.replace("F", "E"), f"+    {line}", " ]"]))
    refused("select: a rule with a comment right after its comma, moved to another tool, is refused",
            shown("pyproject.toml", ruff + ['     "E",', '-    "F401",# unused', " ]", " [tool.other]"] + other
                  + ['+    "F401",# unused', " ]"]), lost)


def test_nothing_refused_before_the_added_checks_passes_now():
    """suppression_verdicts.json holds what the guard refused before `additions` existed. The guard may refuse more,
    never less: each finding must still be there, with its line number, reason and text."""
    spec = importlib.util.spec_from_file_location("suppression_guard_under_test", GUARD)
    guard = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = guard
    spec.loader.exec_module(guard)
    frozen = json.loads((Path(__file__).resolve().parent / "suppression_verdicts.json").read_text())["cases"]
    findings = 0
    for case in frozen:
        sections, lines = guard.parse_diff(shown(case["path"], case["lines"]))
        now = {(f.number, f.what, f.text) for f in guard.judge(sections, lines, guard.EXCEPTIONS_FILE)}
        gone = [f for f in case["refused"] if tuple(f) not in now]
        findings += len(case["refused"])
        if gone:
            check(f"still refused in {case['path']}: {gone[0]}", False, str(case["lines"]))
    check("the frozen verdicts are there", len(frozen) >= 544 and findings >= 805, f"{len(frozen)} {findings}")


if __name__ == "__main__":
    for fn in [test_plan_done_check, test_markers, test_skips, test_config, test_negative_controls,
               test_exception_record_errors, test_git_modes, test_review_round_1, test_review_round_1_agy,
               test_review_round_2, test_review_round_2_codex,
               test_review_round_3, test_review_round_3_codex,
               test_review_round_4, test_review_round_4_codex,
               test_review_round_5, test_review_round_5_codex,
               test_review_round_6_codex, test_install_exemption_is_anchored,
               test_run_is_a_key_only_in_yaml,
               test_review_round_7, test_review_round_8, test_review_round_9_codex,
               test_review_round_10_codex,
               test_each_threshold_comes_back_for_itself, test_selected_rules_stay_selected,
               test_nested_ignore_lists_are_seen, test_a_diff_cut_off_in_its_metadata_is_an_error, test_a_changed_check_line_is_refused,
               test_a_check_line_that_stays_what_it_was_passes, test_a_dash_is_a_list_mark_only_in_yaml, test_mypy_overrides_are_told_apart_by_their_modules, test_the_message_holds_a_ready_exception_entry,
                test_lines_are_read_in_their_place, test_settings_come_back_as_settings,
               test_select_families, test_a_preset_an_exemption_and_a_list_keep_their_place,
               test_a_rule_counts_as_kept_only_when_that_is_certain,
               test_nothing_refused_before_the_added_checks_passes_now]:
        fn()
    print(f"\n{COUNT[0] - len(FAILURES)}/{COUNT[0]} passed")
    sys.exit(1 if FAILURES else 0)
