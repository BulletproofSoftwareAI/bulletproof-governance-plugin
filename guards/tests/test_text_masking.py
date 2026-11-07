#!/usr/bin/env python3
"""Tests for text_masking.py -- the shared masking used by governance gates.

The law under test: DESCRIBING a thing is not DOING it.

Run: python3 ~/.claude/scripts/governance/tests/test_text_masking.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from text_masking import strip_markdown_noncontent, mask_shell_quotes  # noqa: E402

FAILURES = []


def check(name, got, predicate, desc):
    if predicate(got):
        print(f"  ok    {name}")
    else:
        FAILURES.append(f"{name}: {desc} -- got {got!r}")
        print(f"  FAIL  {name}: {desc}")
        print(f"        got: {got!r}")


def absent(*needles):
    return lambda s: all(n not in s for n in needles)


def present(*needles):
    return lambda s: all(n in s for n in needles)


def main():
    print("Testing text_masking.py\n")
    print("-- strip_markdown_noncontent (prose scanners) --")

    check("fenced block removed",
          strip_markdown_noncontent("before\n```\nTODO: x\n```\nafter"),
          absent("TODO"), "fenced content must go")

    check("inline code removed",
          strip_markdown_noncontent("the `still not done` flag"),
          absent("still not done"), "inline span must go")

    check("table row removed",
          strip_markdown_noncontent("text\n| TLS | not yet done |\nmore"),
          absent("not yet done"), "table row must go")

    check("blockquote removed",
          strip_markdown_noncontent("text\n> still outstanding\nmore"),
          absent("still outstanding"), "blockquote must go")

    check("double-quoted span removed",
          strip_markdown_noncontent('it said "not yet verified" and was stale'),
          absent("not yet verified"), "quoted span must go")

    check("curly-quoted span removed",
          strip_markdown_noncontent("it said “still pending” yesterday"),
          absent("still pending"), "curly span must go")

    check("unquoted claim survives",
          strip_markdown_noncontent('deleted the note that said "x". The vhost is still not deployed.'),
          present("still not deployed"), "real claims must survive")

    check("apostrophes do not eat the sentence",
          strip_markdown_noncontent("the operator's build isn't done and the vhost is still not deployed"),
          present("still not deployed"), "single quotes off by default")

    check("single quotes stripped only when asked",
          strip_markdown_noncontent("it said 'still pending' once", strip_single=True),
          absent("still pending"), "opt-in single-quote stripping")

    check("unbalanced quote cannot blind the gate",
          strip_markdown_noncontent('a " ' + ("x" * 500) + "\nthe vhost is still not deployed"),
          present("still not deployed"), "400-char bound must hold")

    check("empty input safe",
          strip_markdown_noncontent(""), lambda s: s == "", "empty in, empty out")

    check("None-ish input safe",
          strip_markdown_noncontent(None), lambda s: s == "", "None must not raise")

    print("\n-- mask_shell_quotes (command scanners) --")

    check("single-quoted arg masked",
          mask_shell_quotes("grep -n 'git add -A && git commit' file"),
          absent("git add -A"), "search string is not a command")

    check("double-quoted arg masked",
          mask_shell_quotes('rg "git add --all" ~/.claude'),
          absent("git add --all"), "quoted arg is not a command")

    check("commit message prose masked",
          mask_shell_quotes('git commit -m "remove stale delete logic"'),
          absent("delete logic"), "prose must not be scanned")

    check("real command outside quotes survives",
          mask_shell_quotes("git add . && echo 'done'"),
          present("git add ."), "unquoted command must survive")

    check("placeholder occupies the token slot",
          mask_shell_quotes("echo 'srv2'"),
          present("'Q'"), "replace, do not delete")

    check("empty command safe",
          mask_shell_quotes(""), lambda s: s == "", "empty in, empty out")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S):")
        for f in FAILURES:
            print(f"  - {f}")
        sys.exit(1)
    print("All cases passed.")


if __name__ == "__main__":
    main()
