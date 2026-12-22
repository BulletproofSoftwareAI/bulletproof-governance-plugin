#!/usr/bin/env python3
"""The CI docs-only fast path skips the gated jobs for documentation only.

Agents, commands, skills, hooks, prompts, templates and lib/*.md are Markdown, but they are what the
plugins ship, so a pull request that changes only them must run every job. The test runs the `changes`
job's own script, taken from the workflow file, with a stand-in for `gh`.

Run: python3 tests/test_docs_only_rule.py   (pytest and unittest collect it too)
"""

import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
DOCS = ["README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "docs/guide.md", "docs/a/b.png",
        "media/logo.svg", ".gitignore", "LICENSE"]
PRODUCT = ["agents/x.md", "commands/y.md", "skills/z/SKILL.md", "skills/z/references/r.md", "hooks/h.md",
           "prompts/p.md", "templates/t.md", "lib/core.md", "lib/stream/s.md", "contracts/c.md", "CLAUDE.md",
           "plugin/skills/z/SKILL.md", "agents/README.md", "skills/z/docs/d.md", "README.md.py", "xREADME.md",
           "tests/fixtures/f.md", "scripts/a.py", ".github/workflows/ci.yml"]


def rule_script():
    """The `run: |` block of the step with `id: f`, from the one workflow that has the rule."""
    found = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if not re.fullmatch(r"\s*- id: f", line):
                continue
            start = next(n for n in range(i, len(lines)) if re.fullmatch(r"\s*run: \|", lines[n]))
            indent = len(lines[start]) - len(lines[start].lstrip())
            body = []
            for text in lines[start + 1:]:
                if text.strip() and len(text) - len(text.lstrip()) <= indent:
                    break
                body.append(text)
            found.append(textwrap.dedent("\n".join(body)) + "\n")
    assert len(found) == 1, f"expected one docs-only rule in {WORKFLOWS}, found {len(found)}"
    return found[0]


def code_output(files, event="pull_request", gh_exit=0):
    """What the job writes to GITHUB_OUTPUT for a pull request that changes `files`."""
    with tempfile.TemporaryDirectory() as tmp:
        gh = Path(tmp, "gh")
        gh.write_text(f'#!/bin/sh\ncat "{tmp}/files"\nexit {gh_exit}\n')
        gh.chmod(0o700)
        Path(tmp, "files").write_text("".join(f + "\n" for f in files))
        out = Path(tmp, "out")
        out.write_text("")
        env = {"PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}", "GITHUB_OUTPUT": str(out), "EVENT": event,
               "PR": "1", "REPO": "o/r"}
        proc = subprocess.run(["bash", "-c", rule_script()], env=env, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        return out.read_text().strip()


class DocsOnlyRule(unittest.TestCase):
    def test_documentation_alone_skips_the_gated_jobs(self):
        for f in DOCS:
            with self.subTest(file=f):
                self.assertEqual(code_output([f]), "code=false")
        self.assertEqual(code_output(DOCS), "code=false")

    def test_product_files_run_the_gated_jobs(self):
        for f in PRODUCT:
            with self.subTest(file=f):
                self.assertEqual(code_output([f]), "code=true")

    def test_one_product_file_among_docs_runs_them(self):
        self.assertEqual(code_output(DOCS + ["agents/x.md"]), "code=true")
        self.assertEqual(code_output(["docs/x.md", "agents/x.md"]), "code=true")  # a rename lists both paths

    def test_anything_uncertain_runs_them(self):
        self.assertEqual(code_output([]), "code=true")
        self.assertEqual(code_output(["README.md"], gh_exit=1), "code=true")
        self.assertEqual(code_output(["README.md"], event="push"), "code=true")


if __name__ == "__main__":
    unittest.main()
