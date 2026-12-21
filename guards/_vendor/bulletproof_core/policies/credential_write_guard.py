"""``credential_write_guard``: refuse a write that would put credential material into a
file or a memory.

Ported from bulletproof-governance-plugin ``guards/credential_write_guard.py`` at
``governance--v0.5.0`` (4806b26). The credential shapes, the placeholder,
indirection, shell-fragment and path tests, the entropy test and the denial text are
that guard's, unchanged; tests/golden/claude_code/credential_write_guard replays the
guard's recorded decisions through this policy (``tools/replay.py``).

On a ``pre_tool`` event for a ``file_write`` or ``file_edit`` tool, or a
``memory_store`` tool under any MCP registration name, the text the call would write
(``content``, ``new_string``, ``new_source``, each ``edits[].new_string``, and the
text-editor tool shape's ``file_text`` and ``new_str``) is
checked for credential material: a structural shape (an AWS key id, a private key
block with a real body, a bot, Anthropic-, OpenAI-, Slack-, GitHub-, Google- or
Stripe-style key) or a secret-named assignment of a literal that looks like live
key material. Any finding is a ``deny`` naming the pattern and the line, never the
value. Everything else is allowed.

Why value shape, not file path: a real key in ``.env.example`` or a fixture is
still a real key on disk; what earns an allow is the value looking like a
placeholder or an indirection (``$VAR``, ``os.environ``, ``<...>``).

The guard deliberately does not mask quoted spans before matching, unlike its
siblings: in file content the quoted span is the payload
(``API_KEY = "the-actual-secret"``). Descriptive text is handled by the
placeholder, indirection and entropy tests instead.

Claude Code's keys are joined first, in the guard's order, and the text-editor keys
after them, so the guard's own text is always a prefix of the scanned text and no
match the guard made is split, and the guard's own text is scanned first: when it
finds anything, that is the report, so a write the guard denied is reported exactly as
the guard reported it. Every scan is linear in the written text (line numbers come
from binary searches, n log n): the
private-key body check judges each line once, line numbers come from one
index of the newlines, the bare-assignment shape and the ``${VAR:?...}`` indirection
are matched without the backtracking restart that made them quadratic, with the same
results (``tests/test_credential_write_guard.py`` pins agreement with the regexes).
"""

from __future__ import annotations

import re

TYPE_CHECKING = False
if TYPE_CHECKING:   # typing only for type checkers: the policy is imported on every hook call
    from typing import Any, Iterator, List, Optional, Tuple

from ..events import EventKind, ToolCategory
from ..verdict import ALLOW, Decision, Verdict
from .base import LazyPattern

__all__ = ["POLICY", "CredentialWriteGuard", "extract_written_text", "findings", "looks_secret"]

# Start-up: every public pattern, and every private one each write runs, is compiled at
# import. A private pattern only some writes reach (a candidate value, a BEGIN marker)
# is a LazyPattern, compiled by the first write that needs it, and bisect and math are
# imported where they are used, so an ordinary write pays for none of them.

# Claude Code's Write, Edit, MultiEdit and NotebookEdit, and another framework's file
# tools when their payload uses one of the keys extract_written_text() reads; a tool
# with other key names is not checked until its adapter maps them.
WRITE_CATEGORIES = frozenset({ToolCategory.FILE_WRITE, ToolCategory.FILE_EDIT})

# A memory write is the same exposure as a file write: an agent or an automated
# session analyser can write a credential straight into a memory. A memory is
# arguably WORSE than
# a file -- it is embedded, mirrored to the Postgres COLD tier and Memgraph, and
# recalled into future sessions automatically. memory_store's payload key is
# `content`, which extract_written_text() already reads, so this is wiring.
# Both registration names of the memory server: `claude-memory` (older installs) and
# `bulletproof-memory` (the name the bulletproof-memory docs use). Claude Code names an
# MCP tool after the registration, so the same server arrives under either prefix.
MEMORY_TOOLS = {"mcp__claude-memory__memory_store", "mcp__bulletproof-memory__memory_store"}


def is_memory_store(tool):
    """A memory_store tool under any MCP registration name (a plugin-bundled server is
    mcp__plugin_<plugin>_<server>__memory_store, a renamed one anything else)."""
    return tool in MEMORY_TOOLS or (tool.startswith("mcp__") and tool.endswith("__memory_store"))

# Structural credential shapes. Each entry: (name, regex, group holding the
# candidate value). High-confidence formats only -- anything fuzzy belongs in
# ASSIGNMENT_PATS below where the entropy test can adjudicate it.
STRUCTURAL_PATS = [
    ("aws-access-key-id", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), 1),
    ("private-key-block", re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)"), 1),
    ("telegram-bot-token", re.compile(r"\b(\d{8,10}:[A-Za-z0-9_-]{30,})\b"), 1),
    ("anthropic-style-key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"), 1),
    ("openai-style-key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9]{20,})\b"), 1),
    ("slack-token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), 1),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,})\b"), 1),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), 1),
    # AI Studio also issues AQ.-prefixed keys; the AIza shape misses them.
    ("google-api-key", re.compile(r"\b(AQ\.[0-9A-Za-z_-]{40,})"), 1),
    ("stripe-key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"), 1),
]

# Secret-NAMED assignments. The regex only establishes "something secret-sounding
# is being assigned a literal"; whether it is really a secret is decided by
# looks_secret() so that `password = "changeme"` passes and a 64-char hex does not.
# Deliberately NOT here: a bare long-hex detector. A 40-char hex run is a git
# SHA and a 64-char hex run is a sha256 checksum -- both appear constantly in
# ordinary repositories (SBOM digests, commit refs), so matching hex on shape alone would
# be a false-positive disaster. Credential-ness is established by the NAME the
# value is bound to, then adjudicated by looks_secret().
SECRET_NAME = (
    r"(?:pass(?:wd|word|phrase)|secret|api[_-]?key|apikey|tok(?:en)?|auth|"
    r"credential|private[_-]?key|access[_-]?key|client[_-]?secret|"
    r"session[_-]?key|bearer|pwd)"
)
ASSIGNMENT_PATS = [
    ("assigned-secret-literal", re.compile(
        SECRET_NAME + r"[\"']?\s*[:=]\s*[\"']([^\"'\n]{8,})[\"']",
        re.IGNORECASE), 1),
    ("assigned-secret-bare", re.compile(
        SECRET_NAME + r"\s*=\s*([A-Za-z0-9+/=_-]{20,})\s*$",
        re.IGNORECASE | re.MULTILINE), 1),
    # Mid-sentence assignment. The two patterns above assume config-file shape:
    # quoted, or alone at end of line. A secret written into PROSE -- "set
    # OWM_API_KEY=<32 hex> in the env before running" -- matches neither, and
    # prose is exactly the shape memory_store payloads take. looks_secret()
    # still adjudicates the value.
    ("assigned-secret-inline", re.compile(
        SECRET_NAME + r"[\"\']?\s*[:=]\s*([A-Za-z0-9+/=_-]{20,})(?![A-Za-z0-9+/=_-])",
        re.IGNORECASE), 1),
]

# A value that is obviously not a live credential.
PLACEHOLDER_RE = re.compile(
    r"(?i)(example|placeholder|your[_-]?|my[_-]?|changeme|change[_-]?me|"
    r"redacted|dummy|sample|xxxx|\.\.\.|todo|fixme|insert[_-]?|"
    r"^test$|^testing$|^fake|^none$|^null$|^true$|^false$|^abc|^foo|^bar|"
    r"^\*+$|^<.*>$|^\{\{.*\}\}$|^\$\{?[A-Z_]+\}?$)"
)

# Indirection rather than a literal: not a secret, it is a reference to one.
# SHELL PARAMETER EXPANSION. The trailing alternative below accepts a plain
# ${VAR} and the colon-question and colon-plus forms. Rejecting those would DENY
# a patch replacing a genuinely hardcoded database credential with a
# ${VAR:?...} expansion as assigned-secret-literal -- the gate blocking the
# exact remediation it exists to encourage.
#
# The colon-dash and colon-equals forms are DELIBERATELY still adjudicated: their
# suffix is a FALLBACK VALUE and can hardcode a live credential just as surely as
# a bare literal. Only suffixes that cannot carry a secret are waved through.
#
# NOTE FOR FUTURE EDITORS: do not paste a full quoted NAME=expansion assignment
# into this comment. ASSIGNMENT_PATS matches it and INDIRECTION_RE is not
# consulted for comment text, so the guard will refuse to save its own docs.
INDIRECTION_RE = re.compile(
    r"(?i)(os\.environ|os\.getenv|getenv|process\.env|ENV\[|System\.getenv|"
    r"secrets\.|vault|infisical|"
    r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::[?+][^}]*)?\}$|"
    r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$)"
)

# INDIRECTION_RE.search(v), in linear time. Its two `$`-anchored alternatives are
# searched on their own: the ${VAR:?...} one restarts at every `${` and runs to the end
# of a value that does not end in `}` (quadratic), but its match holds exactly one `}`,
# the last character before the end, so it can only start after the `}` before that.
_INDIRECTION_WORDS = LazyPattern(
    r"(?i)(os\.environ|os\.getenv|getenv|process\.env|ENV\[|System\.getenv|"
    r"secrets\.|vault|infisical)")
_INDIRECTION_EXPANSION = LazyPattern(r"(?i)\$\{[A-Za-z_][A-Za-z0-9_]*(?::[?+][^}]*)?\}$")
_INDIRECTION_PLAIN = LazyPattern(r"(?i)\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$")


def _indirection(v: str) -> bool:
    if _INDIRECTION_WORDS.search(v) or _INDIRECTION_PLAIN.search(v):
        return True
    end = len(v) - 1 if v.endswith("}\n") else len(v)   # `$` matches before a final newline
    if end < 1 or v[end - 1] != "}":
        return False
    return bool(_INDIRECTION_EXPANSION.search(v, v.rfind("}", 0, end - 1) + 1))


# Shell syntax, not credential material.
#
# WHY (false positive): ASSIGNMENT_PATS looks for SECRET_NAME, then
# an `=`, then an opening quote. A shell line that GREPS an env file for a key
# BY NAME puts a quote directly after that `=` -- it is the CLOSING quote of the
# search pattern, and the value between them is empty. The regex can read it as
# an OPENING quote instead and run on to the next quote further along the command,
# capturing a run of shell text as the supposed value. Command lines are
# mixed-class and high-entropy, so looks_secret() would accept it and the write
# would be denied. Such a script holds no credential at all; it names one and reads it
# from the vault-rendered file, which is precisely the behaviour this gate is
# meant to encourage.
#
# Judged at the VALUE level, consistent with the rest of this gate: a real
# credential does not contain a pipe, a redirect, a command substitution or a
# statement separator. Kept deliberately narrow -- a space alone is NOT
# disqualifying, because a passphrase may legitimately contain one.
SHELL_FRAGMENT_RE = re.compile(
    r"(\s\|\s|\|\||&&|;\s|\$\(|`|\d?>>?[&\s/]|\s>\s|\s<\s|\s2>)"
)

# Filesystem paths. Deliberately narrow: an absolute/relative path prefix, or a
# well-known system directory mid-string. Base64 legitimately contains "/", so a
# bare slash is NOT enough to disqualify a value.
PATH_LIKE_RE = re.compile(
    r"^(?:/|\./|\.\./|~/)|"
    r"/(?:bin|sbin|etc|usr|var|opt|home|Users|tmp|root|srv|mnt|dev|proc)/"
)


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    import math   # here, not at the top: only a candidate value gets here

    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_secret(value: str) -> bool:
    """Does this literal actually look like live credential material?"""
    # NB: compare against the RAW value, not a stripped copy -- leading
    # whitespace is itself a signal (see SHELL_FRAGMENT_RE) and .strip() erases it.
    if value[:1].isspace():
        # A credential is never bound with a leading space. This is the shape a
        # mis-anchored quote produces when it swallows the gap between two shell
        # tokens.
        return False
    v = value.strip()
    if len(v) < 8:
        return False
    if PLACEHOLDER_RE.search(v) or _indirection(v):
        return False
    if SHELL_FRAGMENT_RE.search(v):
        return False
    if PATH_LIKE_RE.search(v):
        # A filesystem path is not credential material, and paths are what
        # actually sit to the right of a secret-ish name in prose: sudoers
        # entries ("NOPASSWD: /usr/local/bin/x"), grep targets
        # ("^REDIS_PASSWORD= /root/secrets"), and output filenames. This is
        # the common false-positive shape in memory prose.
        return False
    # Long hex / base64-ish runs are the classic key shape.
    if re.fullmatch(r"[0-9a-f]{32,}", v, re.IGNORECASE):
        return True
    if len(v) >= 20 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", v):
        return shannon(v) >= 3.2
    # Mixed-class medium-length strings with real entropy.
    classes = sum([
        bool(re.search(r"[a-z]", v)),
        bool(re.search(r"[A-Z]", v)),
        bool(re.search(r"\d", v)),
        bool(re.search(r"[^A-Za-z0-9]", v)),
    ])
    return len(v) >= 12 and classes >= 3 and shannon(v) >= 3.5


def has_key_body(after_header: str, min_b64: int = 120) -> bool:
    """Does a real key body follow a BEGIN marker, or is it just the banner?

    A live PEM/OpenSSH key carries hundreds of base64 characters. Documentation,
    truncated examples and test fixtures carry a line or two. Counts base64 chars
    on the lines between the header and the END marker (or the first 20 lines).
    """
    return _key_body_at(after_header, 0, min_b64)


# What str.splitlines() splits on.
_LINE_BREAK = LazyPattern("\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


_B64_LINE = LazyPattern(r"[A-Za-z0-9+/=]+")
_NOT_B64 = LazyPattern(r"[^A-Za-z0-9+/=]")
_NON_SPACE = LazyPattern(r"\S")


def _key_body_at(text: str, pos: int, min_b64: int = 120) -> bool:
    """has_key_body(text[pos:]) without copying the rest of the text."""
    return _KeyBodies(text, min_b64)(pos)


class _KeyBodies:
    """has_key_body(text[pos:]) for many positions in one text, in linear time overall.

    has_key_body reads the first 20 lines after a BEGIN marker. Each line after the
    first is judged once and cached; the first line (from ``pos`` to its end, which
    another BEGIN marker on the same line shares) is judged from per-line facts: where
    its stripped text ends, its last ``:`` and its last non-base64 character there.
    Line breaks are the ones str.splitlines() uses, whitespace the one str.strip() uses.
    """

    def __init__(self, text: str, min_b64: int = 120) -> None:
        self._text = text
        self._min = min_b64
        starts, ends = [0], []
        for m in _LINE_BREAK.finditer(text):
            ends.append(m.start())
            starts.append(m.end())
        ends.append(len(text))
        self._starts, self._ends = starts, ends
        self._full = {}     # line index -> None for an END line, else its base64 count
        self._facts = {}    # line index -> (stripped end, last ":", last non-base64)

    def _judge(self, s: str) -> Any:
        if s.startswith("-----END"):
            return None
        if not s or s.startswith("-----") or ":" in s:
            return 0  # blank, another banner, or an OpenSSH "Comment:" header
        return len(s) if _B64_LINE.fullmatch(s) else 0

    def _first(self, i: int, pos: int) -> Any:
        """_judge(text[pos:end of line i].strip()) without copying the line."""
        text, ls, le = self._text, self._starts[i], self._ends[i]
        facts = self._facts.get(i)
        if facts is None:
            line = text[ls:le]
            ce = ls + len(line.rstrip())
            bad = _NOT_B64.search(line[:ce - ls][::-1])
            facts = (ce, text.rfind(":", ls, ce), ce - 1 - bad.start() if bad else ls - 1)
            self._facts[i] = facts
        ce, colon, bad = facts
        f = _NON_SPACE.search(text, pos, ce)
        if f is None:
            return 0
        f = f.start()
        if text.startswith("-----END", f, ce):
            return None
        if text.startswith("-----", f, ce) or colon >= f:
            return 0
        return ce - f if bad < f else 0

    def __call__(self, pos: int) -> bool:
        import bisect   # here, not at the top: only a BEGIN marker gets here

        i = bisect.bisect_right(self._starts, pos) - 1
        body = 0
        for k in range(i, min(i + 20, len(self._starts))):
            if k == i:
                got = self._first(i, pos)
            else:
                got = self._full.get(k, -1)
                if got == -1:
                    got = self._judge(self._text[self._starts[k]:self._ends[k]].strip())
                    self._full[k] = got
            if got is None:
                break
            body += got
            if body >= self._min:
                return True
        return body >= self._min


def extract_written_text(tool_name: str, tool_input: dict) -> str:
    """Everything this call would put ON DISK. Never the file path."""
    return "\n".join(written_parts(tool_input))


def field_bounds(parts: list) -> list:
    """``[(start, end)]`` of each part inside ``"\\n".join(parts)``."""
    bounds, pos = [], 0
    for p in parts:
        bounds.append((pos, pos + len(p)))
        pos += len(p) + 1
    return bounds


def guard_parts(tool_input: dict) -> list:
    """The fields the guard read (Claude Code's keys), in its order."""
    parts = []
    for key in ("content", "new_string", "new_source"):
        val = tool_input.get(key)
        if isinstance(val, str):
            parts.append(val)
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        for e in edits:
            if isinstance(e, dict) and isinstance(e.get("new_string"), str):
                parts.append(e["new_string"])
    return parts


def written_parts(tool_input: dict) -> list:
    """Each field this call would write, in the order extract_written_text() joins them."""
    # Claude Code's keys first, in the guard's order (so the guard's text is a prefix of
    # ours and no match it made is split), then the text-editor tool shape (file_text,
    # new_str) that other frameworks' file tools use. Never old_str: that is what is
    # being replaced.
    parts = guard_parts(tool_input)
    for key in ("file_text", "new_str"):
        val = tool_input.get(key)
        if isinstance(val, str):
            parts.append(val)
    return parts


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


class _Lines:
    """line_of() for many positions in one text: one pass to index the newlines."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._nl = None

    def __call__(self, idx: int) -> int:
        import bisect   # here, not at the top: only a finding gets here

        if self._nl is None:
            self._nl = [i for i, ch in enumerate(self._text) if ch == "\n"]
        return bisect.bisect_left(self._nl, idx) + 1


# assigned-secret-bare without the quadratic restart: SECRET_NAME, `=`, then a run of the
# value class that must end its line (`\s*$`). The value class takes the name and `=`
# too, so the plain regex restarts at every name inside one long run and rescans it to
# the end. Here each run's end is found once.
_BARE_NAME_EQ = re.compile(SECRET_NAME + r"\s*=\s*", re.IGNORECASE)
_BARE_VALUE = re.compile(r"[A-Za-z0-9+/=_-]+", re.IGNORECASE)
_SPACE = re.compile(r"\s*")


def _bare_matches(text: str, start: int, end: int) -> Iterator[Tuple[int, str]]:
    """``(match start, value)`` for each match ASSIGNMENT_PATS' assigned-secret-bare
    finditer(text, start, end) gives, in order."""
    run = (-1, -1)          # the last value-class run: [run[0], run[1])
    tails = {}              # run end -> end of `\s*$` there, or -1 when `$` cannot match
    pos = start
    while pos <= end:
        m = _BARE_NAME_EQ.search(text, pos, end)
        if m is None:
            return
        v = m.end()
        if not (run[0] <= v < run[1]):
            r = _BARE_VALUE.match(text, v, end)
            run = (v, r.end()) if r else (v, v)
        stop = run[1]
        if stop - v < 20:
            pos = m.start() + 1
            continue
        if stop not in tails:
            ws = _SPACE.match(text, stop, end).end()
            if ws == end:
                tails[stop] = end
            else:
                tails[stop] = text.rfind("\n", stop, ws)   # -1: no line end to stop at
        tail = tails[stop]
        if tail < 0:
            pos = m.start() + 1
            continue
        yield m.start(), text[v:stop]
        pos = tail if tail > m.start() else m.start() + 1


def findings(text: str, fields: Optional[list] = None) -> list:
    """``[(pattern name, line number)]`` for every credential in ``text``, deduplicated, in order.

    ``text`` is scanned whole, as the guard scanned it. With ``fields`` (``[(start, end)]``
    of each written field in ``text``, see field_bounds()) and no finding in the whole
    text, each field is also scanned on its own: fields are joined with a newline, which
    ``\\s*`` crosses, so a match that ran from one field into the next could swallow the
    start of a real secret and hide it. (``evaluate`` scans the guard's own text first;
    when that finds anything, it is the report, exactly as the guard made it.)
    """
    line = _Lines(text)
    found = _scan(text, [(0, len(text))], line)
    if not found and fields and len(fields) > 1:
        found = _scan(text, fields, line)
    # Dedupe, keep order.
    seen = set()
    uniq = []
    for f in found:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq


def _scan(text: str, spans: list, line: Any = None) -> list:
    """Findings whose match lies inside one of ``spans``. Line numbers count in ``text``."""
    found = []
    if line is None:
        line = _Lines(text)
    key_body: Any = None   # built on the first BEGIN marker only

    def matches(pat):
        for start, end in spans:
            yield from pat.finditer(text, start, end)

    for name, pat, grp in STRUCTURAL_PATS:
        for m in matches(pat):
            value = m.group(grp)
            if name == "private-key-block":
                # A BEGIN marker alone is not a key -- it is how you WRITE ABOUT
                # a key, in docs and in this gate's own test fixtures (a
                # header-only fixture is the typical false positive). Judge the
                # body, not the banner.
                if key_body is None:
                    key_body = _KeyBodies(text)
                if not key_body(m.end()):
                    continue
            elif not looks_secret(value):
                continue
            found.append((name, line(m.start())))

    for name, pat, grp in ASSIGNMENT_PATS:
        if name == "assigned-secret-bare":
            hits = ((at, value) for s_, e_ in spans for at, value in _bare_matches(text, s_, e_))
        else:
            hits = ((m.start(), m.group(grp)) for m in matches(pat))
        for at, value in hits:
            if looks_secret(value):
                found.append((name, line(at)))
    return found


def denial_reason(tool: str, tool_input: dict, uniq: list, path_key: bool = True) -> str:
    """The guard's block text: the target and each finding's pattern and line, never a value."""
    into_memory = is_memory_store(tool)
    if into_memory:
        path = (f"memory_store (project={tool_input.get('project') or 'auto-detected'}, "
                f"type={tool_input.get('type') or 'fact'})")
    else:
        path = str(tool_input.get("file_path") or tool_input.get("notebook_path")
                   or (tool_input.get("path") if path_key else None) or "?")
    listed = "\n".join(f"  - {n}  (line {ln} of the new content)" for n, ln in uniq[:8])
    more = f"\n  ... and {len(uniq)-8} more" if len(uniq) > 8 else ""

    return (
        "BLOCKED: this write would put credential material into "
        + ("the memory system.\n\n" if into_memory else "a file.\n\n") +
        f"Target: {path}\n"
        f"Detected (value deliberately NOT shown -- printing it would leak it "
        f"into the transcript, which is the harm being prevented):\n{listed}{more}\n\n"
        "No hardcoded secrets. secret_output_guard.py only inspects Bash OUTPUT, "
        "so this guard is what checks file content.\n\n"
        + ("A memory is not a safer place for a secret than a file: it is "
           "embedded into Qdrant, mirrored to the Postgres COLD tier and the "
           "Memgraph graph, and recalled into future sessions automatically. "
           "Store the NAME and where it lives, never the value.\n\n"
           if into_memory else "") +
        "Do this instead:\n"
        "  1. Put the secret in the Infisical vault (use the `infisical-vault` "
        "skill; vault.example.com), then reference it from the file by NAME.\n"
        "  2. In code, read it via os.environ / process.env -- never a literal.\n"
        "  3. If this genuinely is a placeholder or fixture, make it LOOK like "
        "one (EXAMPLE, changeme, <your-key-here>, ${VAR}) and the gate will pass "
        "it.\n\n"
        "If you believe this is a false positive, say so to the operator with the pattern "
        "name above and let them decide -- do not reword the value to slip past."
    )


class CredentialWriteGuard:
    """The policy; see the module docstring."""

    name = "credential_write_guard"
    kinds = frozenset({EventKind.PRE_TOOL})

    def evaluate(self, event: Any, ctx: Any) -> Verdict:
        tool_ref = event.tool
        if event.kind not in self.kinds or tool_ref is None:
            return ALLOW
        tool = tool_ref.name or ""
        if tool_ref.category not in WRITE_CATEGORIES and not is_memory_store(tool):
            return ALLOW
        tool_input = tool_ref.input
        if not isinstance(tool_input, dict):
            return ALLOW
        parts = written_parts(tool_input)
        text = "\n".join(parts)
        if not text.strip():
            return ALLOW
        # The guard's own text first: when it finds anything, that is the report, exactly
        # as the guard made it. Only otherwise do the text-editor keys and the per-field
        # scan (each only ever adds a denial) have their say.
        uniq = findings("\n".join(guard_parts(tool_input)))
        if not uniq:
            uniq = findings(text, field_bounds(parts))
        if not uniq:
            return ALLOW
        path_key = getattr(event, "framework", "") != "claude_code"
        return Verdict(Decision.DENY, reason=denial_reason(tool, tool_input, uniq, path_key),
                       policy=self.name)


POLICY = CredentialWriteGuard()
