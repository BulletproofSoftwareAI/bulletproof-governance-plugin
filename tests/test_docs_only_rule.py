#!/usr/bin/env python3
"""The CI docs-only fast path skips the gated jobs only for files under docs/ and media/.

Agents, commands, skills, hooks, prompts and lib/*.md are what a plugin ships, and tests read README.md
and CHANGELOG.md, so a pull request that changes any of them must run every job. The test runs the
`changes` job's own script, taken from the workflow file, with a stand-in for `gh` that applies the
script's own jq filter to GitHub's answer. Needs bash and jq.

Run: python3 tests/test_docs_only_rule.py   (pytest and unittest collect it too)
"""

import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
DOCS = ["docs/guide.md", "docs/a/b.png", "docs/with space.md", "media/logo.svg"]
PRODUCT = ["agents/x.md", "commands/y.md", "skills/z/SKILL.md", "skills/z/references/r.md", "hooks/h.md",
           "prompts/p.md", "templates/t.md", "lib/core.md", "lib/stream/s.md", "contracts/c.md", "catalog/c.json",
           "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "CLAUDE.md", "LICENSE", ".gitignore",
           "plugin/skills/z/SKILL.md", "agents/README.md", "skills/z/docs/d.md", "Docs/x.md", "docs.md", "docs",
           "tests/fixtures/f.md", "scripts/a.py", ".github/workflows/ci.yml", "x\ndocs/run.py", 'q"docs/x.md']
# Tests that read files under docs/. No test finds a new one: add it here and to the job that always starts.
DOCS_READERS = ["test-memory-mcp-manifest.py", "test_memory_mcp_contract.py", "test-command-refs.py",
                "test-unattended-ask-points.py", "test-efficiency-guard.py"]
FAKE_GH = """#!/bin/sh
# gh api repos/o/r/pulls/7/files --paginate --jq FILTER
[ "$1 $2" = "api repos/o/r/pulls/7/files" ] || { echo "unexpected: $*" >&2; exit 9; }
shift 2; pages=first
while [ $# -gt 0 ]; do
  case "$1" in --paginate) pages=all;; --jq) filter=$2; shift;; *) echo "unexpected: $1" >&2; exit 9;; esac
  shift
done
if [ "$pages" = all ]; then set -- "$HERE"/page*.json; else set -- "$HERE/page1.json"; fi
for p in "$@"; do jq -r "$filter" "$p" || exit 9; done
exit "$GH_EXIT"
"""


def workflow():
    """The one workflow file that has the rule."""
    found = [p for p in sorted(WORKFLOWS.glob("*.yml")) if re.search(r"^\s*- id: f$", p.read_text("utf-8"), re.M)]
    assert len(found) == 1, f"expected one docs-only rule in {WORKFLOWS}, found {len(found)}"
    return found[0].read_text(encoding="utf-8")


def rule_script():
    """The `run: |` block of the step with `id: f`."""
    lines = workflow().splitlines()
    at = next(n for n, line in enumerate(lines) if re.fullmatch(r"\s*- id: f", line))
    start = next(n for n in range(at, len(lines)) if re.fullmatch(r"\s*run: \|", lines[n]))
    indent = len(lines[start]) - len(lines[start].lstrip())
    body = []
    for text in lines[start + 1:]:
        if text.strip() and len(text) - len(text.lstrip()) <= indent:
            break
        body.append(text)
    return textwrap.dedent("\n".join(body)) + "\n"


def jobs():
    """{job id: its text} of the workflow."""
    text = workflow().split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z0-9_-]+):[ \t]*$", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def skipped_for_docs(all_jobs):
    """The jobs GitHub skips for documentation alone: by their own `if:`, or because a job they need was skipped and
    they have no `if:` of their own that says to run all the same."""
    skipped = {n for n, t in all_jobs.items() if re.search(r"(?m)^    if: .*needs\.changes\.outputs\.code != 'false'", t)}
    while True:
        more = set()
        for name, text in all_jobs.items():
            needs = re.search(r"(?m)^    needs:((?: .*)?(?:\n      - .*)*)$", text)
            needed = set(re.findall(r"[\w-]+", re.sub(r"(?m)#.*$|(?<=\n)      - ", " ", needs.group(1)))) if needs else set()
            if name not in skipped and needed & skipped and not re.search(r"(?m)^    if: .*(cancelled|always)\(\)", text):
                more.add(name)
        if not more:
            return skipped
        skipped |= more


def code_output(files, event="pull_request", gh_exit=0, changed=None):
    """What the job writes to GITHUB_OUTPUT for a pull request that changes `files` (a rename: (new, old))."""
    entries = [{"filename": f} if isinstance(f, str) else {"filename": f[0], "previous_filename": f[1]} for f in files]
    with tempfile.TemporaryDirectory() as tmp:
        gh = Path(tmp, "gh")
        gh.write_text(FAKE_GH)
        gh.chmod(0o700)
        for n in range(0, max(len(entries), 1), 100):
            Path(tmp, f"page{n // 100 + 1}.json").write_text(json.dumps(entries[n:n + 100]))
        out = Path(tmp, "out")
        out.write_text("")
        env = {"PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}", "GITHUB_OUTPUT": str(out), "EVENT": event,
               "PR": "7", "REPO": "o/r", "CHANGED": str(len(entries) if changed is None else changed),
               "HERE": tmp, "GH_EXIT": str(gh_exit)}
        proc = subprocess.run(["bash", "-c", rule_script()], env=env, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0 and "unexpected" not in proc.stderr, proc.stderr
        return out.read_text().strip()


class DocsOnlyRule(unittest.TestCase):
    def test_documentation_alone_skips_the_gated_jobs(self):
        for f in DOCS:
            with self.subTest(file=f):
                self.assertEqual(code_output([f]), "code=false")
        self.assertEqual(code_output(DOCS), "code=false")
        self.assertEqual(code_output([("docs/new.md", "docs/old.md")]), "code=false")
        self.assertEqual(code_output([f"docs/{n}.md" for n in range(101)]), "code=false")  # two pages

    def test_any_other_file_runs_the_gated_jobs(self):
        for f in PRODUCT:
            with self.subTest(file=f):
                self.assertEqual(code_output([f]), "code=true")

    def test_one_product_file_among_docs_runs_them(self):
        self.assertEqual(code_output(DOCS + ["agents/x.md"]), "code=true")
        self.assertEqual(code_output([("docs/x.md", "agents/x.md")]), "code=true")  # moved out of agents/
        self.assertEqual(code_output([f"docs/{n}.md" for n in range(100)] + ["agents/x.md"]), "code=true")  # page 2

    def test_anything_uncertain_runs_them(self):
        self.assertEqual(code_output([]), "code=true")
        self.assertEqual(code_output(["docs/x.md"], gh_exit=1), "code=true")
        self.assertEqual(code_output(["docs/x.md"], event="push"), "code=true")
        self.assertEqual(code_output(["docs/x.md"], changed=2), "code=true")  # GitHub cut the list
        self.assertEqual(code_output(["docs/x.md"], changed=""), "code=true")
        self.assertEqual(code_output(['docs/a\nF "docs/b'], changed=2), "code=true")  # a name that looks like a line

    def test_the_jobs_are_wired_to_the_rule(self):
        all_jobs = jobs()
        self.assertIn("      code: ${{ steps.f.outputs.code }}\n", all_jobs["changes"])
        for name in ("PR: ${{ github.event.pull_request.number }}", "EVENT: ${{ github.event_name }}",
                     "CHANGED: ${{ github.event.pull_request.changed_files }}"):
            self.assertIn(name, all_jobs["changes"])
        gated = {n: t for n, t in all_jobs.items() if re.search(r"^    needs: changes$", t, re.M)}
        self.assertTrue(gated)
        always = [n for n, t in gated.items() if re.search(r"(?m)^    if: \$\{\{ !cancelled\(\) \}\}(?:  #.*)?$", t)]
        self.assertEqual(len(always), 1, "one required job starts for documentation too")
        for name in set(gated) - set(always):
            with self.subTest(job=name):  # it also runs when the `changes` job itself failed
                self.assertRegex(gated[name], r"(?m)^    if: \$\{\{ !cancelled\(\) && needs\.changes\.outputs\.code != 'false'"
                                 r"( && \(github\.event\.pull_request\.head\.repo\.fork != true\))? \}\}$")
        steps = re.split(r"(?m)^(?=      - )", gated[always[0]])[1:]
        skipped = [s for s in steps if re.search(r"(?m)^        if: ", s)]
        self.assertTrue(skipped)
        for step in skipped:
            with self.subTest(step=step.splitlines()[0]):
                self.assertRegex(step, r"(?m)^        if: (needs\.changes\.outputs\.code != 'false'$|.*steps\.test\.outcome != 'skipped')")
        for test in [Path(__file__).name] + DOCS_READERS:
            if (Path(__file__).parent / test).is_file():
                with self.subTest(test=test):  # it runs in a job or step that documentation alone does not skip
                    runs = [s for n, t in all_jobs.items() if n not in skipped_for_docs(all_jobs)
                            for s in re.split(r"(?m)^(?=      - )", t)[1:] if f"tests/{test}" in s]
                    self.assertTrue([s for s in runs if s not in skipped], f"nothing always runs tests/{test}")


if __name__ == "__main__":
    unittest.main()
