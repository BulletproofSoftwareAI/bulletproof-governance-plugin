#!/usr/bin/env python3
"""Shared text masking for governance gates.

WHY THIS MODULE EXISTS
    The same false positive appears in every text-scanning guard that matches
    before masking. Four examples, in four separate guards:

      1. dead_end_gate.py            would fire on a QUOTED open-work phrase
                                     ("the note said 'not yet verified'")
      2. open_ended_question_gate.py would fire on a "?" inside a markdown TABLE CELL
      3. destructive_action_guard.py would fire on a force-push string inside a
                                     JSON TEST PAYLOAD
      4. INDISCRIMINATE_STAGING      would fire on `grep -n 'git add -A ...' file`
                                     -- the pattern is the SEARCH STRING

    One law underlies all four:

        DESCRIBING a thing is not DOING it.

    Every text-scanning gate must therefore remove the regions where a pattern
    can appear without being a claim or a command, BEFORE matching.

TWO FUNCTIONS, TWO DIFFERENT JOBS -- DO NOT MIX THEM
    strip_markdown_noncontent()  for PROSE scanners (Stop hooks reading the
                                 assistant's message)
    mask_shell_quotes()          for COMMAND scanners (PreToolUse hooks reading
                                 a shell command string)

*** WHERE YOU MUST NOT USE EITHER ***
    CONTENT scanners -- credential_write_guard.py above all -- must NOT mask
    quotes. In file content the quoted span IS the payload:

        API_KEY = "the-actual-secret"

    Masking quotes there would delete exactly what the gate exists to find. That
    guard deliberately does no masking, and that is not an oversight. If you are
    tempted to "make it consistent", re-read this paragraph.
"""

import re

# Fenced code blocks, inline code spans, markdown quoting constructs.
_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")

# Quoted spans, straight and curly. Length-bounded so a single unbalanced quote
# cannot swallow the rest of the text and blind the gate entirely.
_DQUOTE_RE = re.compile(r'"[^"\n]{0,400}"')
_CURLY_RE = re.compile(r"“[^”\n]{0,400}”")
_SQUOTE_RE = re.compile(r"'[^'\n]{0,400}'")

# For shell commands: any quoted span, replaced (not deleted) so that word
# segmentation and head classification still see a token in that position.
_SHELL_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"")


def strip_markdown_noncontent(text, strip_quotes=True, strip_single=False):
    """Remove regions of an assistant message that cannot carry a claim.

    Strips, in order: fenced code blocks, inline code spans, markdown table rows
    (any line starting with '|'), blockquote lines (starting with '>'), and --
    unless disabled -- double-quoted and curly-quoted spans.

    `strip_single` is OFF by default: apostrophes in ordinary English ("don't",
    "the operator's") would otherwise start a span and eat the rest of the sentence.
    Enable it only for text known to be free of prose apostrophes.

    Returns text with those regions removed. Line structure is preserved for the
    remaining lines so line-oriented checks still work.
    """
    if not text:
        return ""
    text = _FENCE_RE.sub("", text)
    text = _INLINE_CODE_RE.sub("", text)
    if strip_quotes:
        text = _DQUOTE_RE.sub("", text)
        text = _CURLY_RE.sub("", text)
    if strip_single:
        text = _SQUOTE_RE.sub("", text)
    lines = [
        ln for ln in text.splitlines()
        if not ln.lstrip().startswith("|") and not ln.lstrip().startswith(">")
    ]
    return "\n".join(lines)


def mask_shell_quotes(cmd, placeholder="'Q'"):
    """Replace quoted spans in a shell command with a placeholder token.

    Used so that metacharacters and dangerous-looking patterns INSIDE strings do
    not fool segmentation or pattern matching:

        grep -n 'git add -A && git commit' file   -> not a staging command
        git commit -m "remove stale delete logic" -> not a delete

    Replaces rather than deletes, so the argument still occupies a token
    position for anything doing word-level analysis.

    CAVEAT, and it is a real one: `sh -c "git add ."` is masked too, so a scanner
    relying on this cannot see commands nested inside a quoted -c argument. That
    is an acceptable trade for REVIEW-DISCIPLINE checks. It is NOT acceptable for
    a security boundary -- those should match against the original text and
    tolerate the false positives.
    """
    if not cmd:
        return ""
    return _SHELL_QUOTED_RE.sub(placeholder, cmd)
