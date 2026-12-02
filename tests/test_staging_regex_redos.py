"""destructive_action_guard: INDISCRIMINATE_STAGING without exponential backtracking.

The leading-flag group used to be `-[a-zA-Z]*[uUv][a-zA-Z]*`. Under IGNORECASE a group such
as `-uu` matches it two ways (either u can be the [uUv]), so `git add -uu -uu ... x`, which
fails at the end, made the engine try 2**n splits. The group is now
`-[a-tw-zA-TW-Z]*[uUv][a-zA-Z]*`: the first u/v in the run is the only possible [uUv].

This guard decides what gets asked about, so the fix must not change WHAT it matches. These
cases prove that against the pattern as it was (REFERENCE): the classes accept the same
characters (checked for every code point), and both patterns give the same result on every
command string in the guard's existing test suites and on a seeded random corpus.
"""
import ast
import importlib.util
import json
import random
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "guards" / "destructive_action_guard.py"
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"}

OLD_GROUP = r"-[a-zA-Z]*[uUv][a-zA-Z]*"
NEW_GROUP = r"-[a-tw-zA-TW-Z]*[uUv][a-zA-Z]*"
# The pattern before the fix, verbatim. REFERENCE is compiled from the guard's current
# pattern with the one group swapped back, and test_only_the_flag_group_changed checks the
# result equals this text, so that group is provably the only difference.
REFERENCE_TEXT = (
    r"\bgit\s+add\b(?:\s+(?:-[a-zA-Z]*[uUv][a-zA-Z]*|--(?:verbose|dry-run|intent-to-add|patch)))*"
    r"\s+(?:\.|\*|:/|-[a-zA-Z]*A[a-zA-Z]*|--all)(?:\s|$|;|\||&)"
)

# The guard's own suites: every string constant in them that mentions git is a command it
# was tested on.
CORPUS_FILES = [
    ROOT / "tests" / "test_destructive_git_forms.py",
    ROOT / "tests" / "test_review_2026_11_10.py",
    ROOT / "tests" / "test_hook_env_hardening.py",
    ROOT / "guards" / "tests" / "test_destructive_action_guard.py",
    ROOT / "guards" / "tests" / "test_text_masking.py",
    ROOT / "guards" / "tests" / "test_estate_constraint_gate.py",
]

HANDWRITTEN = [
    "git add .", "git add -A", "git add --all", "git add *", "git add :/", "git add -Av",
    "git add -vA", "git add -u .", "git add -U -A", "git add -v --all", "git add -uv -A",
    "git add --verbose .", "git add --dry-run -A", "git add --intent-to-add *",
    "git add --patch :/", "git add -n .", "git add -xu .", "git add -ux .", "git add -wv .",
    "git add -abcVdef .", "git add src/app.py", "git add -u src/app.py", "git add -v",
    "GIT ADD -A", "git add -A; ls", "git add .|cat", "git add .&& echo", "git add -A\n",
    "git add -uu -uu -uu -A", "git add -uu -uu -uu x", "git add -A -u", "git add .x",
    "git add -\u017fu .", "git add -\u212au .", "git add -u\u017f -A", "git addx .",
    "agit add .", "git  add\t-u\t.", "echo git add -A", "git add -", "git add -- .",
]


def _load():
    spec = importlib.util.spec_from_file_location("dag_staging_redos", GUARD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = _load()
NEW = G.INDISCRIMINATE_STAGING
REFERENCE = re.compile(NEW.pattern.replace(NEW_GROUP, OLD_GROUP), NEW.flags)


def _result(rx, text):
    m = rx.search(text)
    return m.span() if m else None


def _suite_strings():
    out = []
    for path in CORPUS_FILES:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and "git" in node.value.lower():
                out.append(node.value)
    return out


def test_only_the_flag_group_changed():
    assert NEW.flags & re.IGNORECASE
    assert NEW.pattern.count(NEW_GROUP) == 1 and REFERENCE_TEXT.count(OLD_GROUP) == 1
    assert REFERENCE.pattern == REFERENCE_TEXT


def test_classes_accept_the_same_characters():
    """[a-tw-zA-TW-Z] is exactly [a-zA-Z] minus [uUv] under IGNORECASE, for every code point
    (Unicode case folding included, e.g. U+017F and U+212A). So `(L-V)* V L*` and `L* V L*`
    are the same set of strings: a letter run holding at least one u/v."""
    letter = re.compile(r"[a-zA-Z]", re.IGNORECASE)
    uv = re.compile(r"[uUv]", re.IGNORECASE)
    first = re.compile(r"[a-tw-zA-TW-Z]", re.IGNORECASE)
    mismatched = []
    for cp in range(sys.maxunicode + 1):
        c = chr(cp)
        is_letter, is_uv = bool(letter.fullmatch(c)), bool(uv.fullmatch(c))
        if is_uv and not is_letter:
            mismatched.append(cp)
        if bool(first.fullmatch(c)) != (is_letter and not is_uv):
            mismatched.append(cp)
    assert mismatched == []


def test_same_results_on_the_existing_test_corpus():
    strings = _suite_strings() + HANDWRITTEN
    assert len(strings) > 100, len(strings)  # the corpus was found
    checked = 0
    for s in strings:
        # The two inputs the guard actually searches (destructive_action_guard.py main).
        for text in (s, G._mask_quotes(s), "\n".join(G._git_invocations(s, reread=False))):
            assert _result(NEW, text) == _result(REFERENCE, text), text
            checked += 1
    hits = sum(1 for s in HANDWRITTEN if NEW.search(s))
    assert 0 < hits < len(HANDWRITTEN)  # the corpus has both outcomes
    assert checked >= 3 * len(strings)


def test_same_results_on_a_random_corpus():
    """Seeded: `git add`, then whitespace-separated words shaped like what the pattern reads
    (short-flag runs over letters that do and do not fold to u/v/A, long options, pathspecs,
    the wildcard forms), then a random terminator."""
    rng = random.Random(20261202)
    letters = "uUvVaAxXkKsSzZt\u017f\u212a\u0130\u0131"
    words = ["--verbose", "--dry-run", "--intent-to-add", "--patch", "--all", "--al", "--",
             ".", "*", ":/", "src/a.py", "-", "x"]
    spaces = [" ", "  ", "\t", "\n"]
    ends = ["", " ", ";", "|", "&", "x", ".", "\n"]

    def word():
        if rng.random() < 0.7:
            return "-" + "".join(rng.choice(letters) for _ in range(rng.randint(0, 5)))
        return rng.choice(words)

    outcomes = set()
    for _ in range(20000):
        s = rng.choice(["git add", "GIT Add", "git  add"]) + "".join(
            rng.choice(spaces) + word() for _ in range(rng.randint(0, 6))) + rng.choice(ends)
        r = _result(NEW, s)
        assert r == _result(REFERENCE, s), repr(s)
        outcomes.add(r is None)
    assert outcomes == {True, False}  # both outcomes were exercised


def test_adversarial_input_finishes_fast():
    """2**n for the old group; linear now. n=5000 groups would never finish before."""
    for tok in (" -uu", " -uvUV", " -vvvvvv", " -uA"):
        s = "git add" + tok * 5000 + " x"
        t0 = time.perf_counter()
        NEW.search(s)
        assert time.perf_counter() - t0 < 1.0, tok
    t0 = time.perf_counter()
    assert NEW.search("git add" + " -uu" * 5000 + " -A")  # still fires after the run
    assert time.perf_counter() - t0 < 1.0


def test_guard_answers_an_adversarial_command():
    """End to end, as Claude Code runs it: 40 `-uu` groups (2**40 splits before the fix)."""
    cmd = "git add" + " -uu" * 40 + " x"
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})
    t0 = time.perf_counter()
    p = subprocess.run([sys.executable, str(GUARD)], input=payload, capture_output=True,
                       text=True, timeout=30, env=ENV)
    assert p.returncode == 0, p.stderr
    assert p.stdout.strip() == ""  # an explicit pathspec: allowed, as before
    assert time.perf_counter() - t0 < 10
