#!/usr/bin/env python3
"""PreToolUse hook: deny memory writes whose content carries leaked tool-call markup.

Register on the memory store tool (matcher: the store tool names below).

WHY. A malformed memory-store call can let the closing tool-call XML fall INSIDE the
`content` string, so the stored body ends in markup instead of prose:

    ...real content...</content>
    <parameter name="type">fact

The write SUCCEEDS, so nothing surfaces at store time. The damage shows only later,
when the record is recalled with markup as its tail, and the metadata that leaked
(tags, source, verification_test) never reached the payload at all, so recall cannot
see it. It accumulates silently.

WHY THIS IS NOT A SUBSTRING TEST. A memory that legitimately *discusses* this
corruption quotes `</content>` and `<parameter` in its prose. A substring test flags
those forever, and a substring-based repair truncates them. So this guard requires
structural evidence, not mere presence:

  1. QUOTING   mentions inside `backticks`, ```fences``` or "quotes" are masked out
               before searching. Leaked markup is never quoted.
  2. ADJACENCY a real leak butts directly against the next piece of tool-call
               structure, or ends the record. Prose mentions have words in between.
  3. PROSE     a tail that reduces to markup and field values with no sentences is
               markup, whatever precedes it.

Known gap, deliberate: a tail of assistant chatter after `</content>` reads as prose
and is not caught. Missing one beats rejecting legitimate text.

The quoting mask here replaces quoted spans with NULs of equal length instead of
using text_masking.py, whose functions delete spans: the guard reports the offset at
which the real body ends, so offsets must survive masking.

Configuration: `memory-guards.json` beside this script, or MEMORY_GUARDS_CONFIG=<path>
(see examples/memory-guards.example.json). Key read here:
    store_tools   exact tool names to inspect. Default: memory_store under both of
                  bulletproof-memory's registration names,
                  mcp__bulletproof-memory__memory_store and mcp__claude-memory__memory_store.
MEMORY_MARKUP_GUARD_LOG=<path> moves the denial log (default
~/.claude/state/memory-markup-guard.log).

FAILS OPEN on any internal error: a broken guard must never block memory writes.
Output contract (PreToolUse): a deny decision, or no output (the normal permission
flow is left untouched).
"""

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

CONFIG_VAR = "MEMORY_GUARDS_CONFIG"
DEFAULT_STORE_TOOLS = (
    "mcp__bulletproof-memory__memory_store",
    "mcp__claude-memory__memory_store",
)

MARKERS = ("</content>", "<parameter name=", "</invoke>", "<invoke name=",
           "</parameter>")

# Field names are bulletproof-memory's memory_store parameters. A bare closing tag
# (`</parameter>`, no name= attribute) must appear in MARKERS, in the closing-tag
# alternation of FIELD_TAG and in the adjacency tuple in detect(), or every branch
# falls through and detect() returns False for it.
FIELD_TAG = re.compile(
    r'<(?:parameter\s+name=")?'
    r'(?:type|project|tags|sector|source|content|invoke|'
    r'last_verified_date|verification_test|temporal_class|sensitivity|'
    r'provenance_status|decay_halflife_days|deadline_date|unverified|'
    r'can_use_as_instruction)'
    r'"?\s*>|</(?:content|invoke|parameter|type|project|tags|sector|source)>',
    re.I)

_FENCE = re.compile(r"```.*?```", re.S)
_TICK = re.compile(r"`[^`\n]{0,400}`")
_DQ_MARKER = re.compile(
    r'"[^"\n]{0,200}?(?:</content>|<parameter name=|</invoke>)[^"\n]{0,200}?"')
_PROSE = re.compile(r"[A-Za-z]{3,}\s+[A-Za-z]{3,}\s+[A-Za-z]{3,}")


def store_tools():
    path = os.environ.get(CONFIG_VAR) or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "memory-guards.json")
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return set(DEFAULT_STORE_TOOLS)
    names = cfg.get("store_tools") if isinstance(cfg, dict) else None
    if isinstance(names, list):
        chosen = {n.strip() for n in names if isinstance(n, str) and n.strip()}
        if chosen:
            return chosen
    return set(DEFAULT_STORE_TOOLS)


def log_file():
    return Path(os.environ.get("MEMORY_MARKUP_GUARD_LOG")
                or Path.home() / ".claude" / "state" / "memory-markup-guard.log")


def _mask_quoted(content):
    def blank(m):
        return "\x00" * (m.end() - m.start())
    masked = _FENCE.sub(blank, content)
    masked = _TICK.sub(blank, masked)
    masked = _DQ_MARKER.sub(blank, masked)
    return masked


def _prose_after(masked_tail):
    t = re.sub(r"<[^>\n]{0,160}>", " ", masked_tail)
    t = re.sub(r"\[[^\]]{0,600}\]", " ", t)
    t = re.sub(r'"[^"\n]{0,200}"', " ", t)
    t = re.sub(r"\b\d{4}-\d{2}-\d{2}[T0-9:.Z+-]*\b", " ", t)
    t = t.replace("\x00", " ")
    return len(_PROSE.findall(t))


def detect(content):
    """(is_corrupt, cut_index, reason)."""
    if not content:
        return False, -1, ""
    masked = _mask_quoted(content)

    hits = []
    for m in MARKERS:
        start = 0
        while True:
            i = masked.find(m, start)
            if i < 0:
                break
            hits.append((i, m))
            start = i + 1
    if not hits:
        return False, -1, ""

    hits.sort()
    for i, marker in hits:
        after = masked[i + len(marker):]
        rest = after.lstrip("\x00 \t\r\n>\"")
        adjacent = (not rest) or bool(FIELD_TAG.match(rest))

        tail = masked[i:]
        n_tags = len(FIELD_TAG.findall(tail[:800]))
        prose = _prose_after(tail)

        if prose == 0 and n_tags >= 1:
            return True, i, f"{marker} followed by a prose-free markup tail"
        if not adjacent:
            continue
        if marker in ("</content>", "</invoke>", "<invoke name=", "</parameter>"):
            return True, i, f"{marker} butted directly against tool-call structure"
        if n_tags >= 1:
            return True, i, f"{marker} followed by {n_tags} field tag(s)"

    return False, -1, ""


def log(msg):
    try:
        path = log_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with path.open("a") as f:
            f.write(f"[{ts}] {msg}\n")
    except Exception:
        pass


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason}}))
    sys.exit(0)


def main():
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            sys.exit(0)
        data = json.loads(raw)
        if not isinstance(data, dict):
            sys.exit(0)

        if (data.get("tool_name") or "") not in store_tools():
            sys.exit(0)

        tool_input = data.get("tool_input") or {}
        content = tool_input.get("content") if isinstance(tool_input, dict) else None
        if not isinstance(content, str):
            sys.exit(0)

        corrupt, cut, why = detect(content)
        if not corrupt:
            sys.exit(0)

        clean = content[:cut].rstrip()
        leaked = content[cut:]
        log(f"DENIED: {why} | cut={cut} | leaked={leaked[:200]!r}")

        deny(
            "BLOCKED: this memory write has tool-call markup inside its "
            "`content` field.\n\n"
            f"Detected: {why}\n"
            f"Content is {len(content)} chars; the real body appears to end at "
            f"char {cut}.\n\n"
            f"Leaked tail (would be stored verbatim):\n  {leaked[:300]!r}\n\n"
            "The write would succeed and nothing would surface until the record is "
            "recalled with markup as its tail, and any metadata in that tail (tags, "
            "source, verification_test) never reaches the payload, so recall cannot "
            "see it.\n\n"
            "FIX: re-issue the call with `content` ending at the real text, and pass "
            "type/project/tags/sector/source/verification_test as their own "
            "parameters rather than inside the content string. Content should end "
            "here:\n"
            f"  ...{clean[-160:]!r}\n\n"
            "If you are deliberately writing a memory ABOUT this corruption, quote the "
            "markers in `backticks` or a ```fenced block```; quoted mentions are not "
            "blocked."
        )
    except SystemExit:
        raise
    except Exception as exc:  # fail open, loudly
        print(f"memory_markup_guard: {exc}", file=sys.stderr)
        sys.exit(0)


if __name__ == "__main__":
    main()
