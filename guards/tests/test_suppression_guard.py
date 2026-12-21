#!/usr/bin/env python3
"""Tests for suppression_guard.py (W2-7): a diff that adds a suppression marker, skips a
test or loosens check config is refused unless an exception record names the line and
the reason.

Runs the real guard as a subprocess, on diffs given as files and on throwaway git
repositories. Each refusal case has a passing twin (the negative control): the same
change with an exception record, a moved line, prose in a doc file, a comment.

Run: python3 guards/tests/test_suppression_guard.py
"""

import json
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

GUARD = Path(os.environ.get("GUARD") or Path(__file__).resolve().parent.parent / "suppression_guard.py")
FAILURES = []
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
    ]
    for label, line, path in cases:
        refused(f"marker {label}", diff_of(path, added=[line]), f"adds '{label}'")


def test_skips():
    cases = [
        ("pytest.skip()", "    pytest.skip(\"later\")", "tests/test_a.py"),
        ("@pytest.mark.skip", "@pytest.mark.skipif(sys.platform == 'win32', reason='x')", "tests/test_a.py"),
        ("@pytest.mark.skip", "@pytest.mark.xfail", "tests/test_a.py"),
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
    passed("a moved line with an old marker passes",
           diff_of("src/app.py", removed=[NOQA_LINE], added=["import sys", NOQA_LINE]))
    passed("the word noqa outside a comment passes", diff_of("src/app.py", added=['NOQA_HELP = "see docs"']))
    passed("removing a suppression passes", diff_of("src/app.py", removed=[NOQA_LINE], added=["import os"]))
    passed("removing a skip passes", diff_of("tests/test_app.py", removed=[SKIP_LINE]))
    passed("empty diff passes", "")
    # A removed SQL comment line ("-- note") reads "--- note" in the diff: content, not a header.
    d = diff_of("db/schema.sql", removed=["-- note", "-- another"], added=["-- kept"]) + \
        diff_of("src/app.py", added=[NOQA_LINE])
    refused("a removed '--' line does not end the hunk or rename the file", d, "src/app.py:1: suppression")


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
        check("git: base...head with exception records passes", rc == 0 and "2 allowed" in out, out)
        rc, out, err = run(["--base", "no-such-ref", "--repo", repo])
        check("git: bad ref fails closed", rc == 2 and "REFUSED" in out, f"rc={rc} err={err!r}")


if __name__ == "__main__":
    for fn in [test_plan_done_check, test_markers, test_skips, test_config, test_negative_controls,
               test_exception_record_errors, test_git_modes]:
        fn()
    print(f"\n{COUNT[0] - len(FAILURES)}/{COUNT[0]} passed")
    sys.exit(1 if FAILURES else 0)
