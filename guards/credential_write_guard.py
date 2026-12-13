#!/usr/bin/env python3
"""PreToolUse(Write|Edit|MultiEdit|NotebookEdit) -- block credentials being
written INTO FILES.

WHY THIS EXISTS
    Without this guard the rule "No hardcoded secrets" has no mechanical backing
    on the write path:

      * secret_output_guard.py early-exits on `tool_name != "Bash"` and only ever
        inspects command OUTPUT.
      * privacy_output_guard.py guards outbound SENDS.
      * redact-secrets.py is a filter you have to remember to pipe through.

    So a credential PRINTED by a command is redacted, while a credential WRITTEN
    into a file would never be looked at. This closes that path.

NEAR-SILENT BY CONSTRUCTION
    Ordinary Write/Edit content is almost never credential-shaped, so the gate
    should fire rarely. Measure it in shadow mode on your own transcripts before
    enabling it.

DESIGN NOTE -- WHY VALUE SHAPE, NOT FILE PATH
    There is no path allowlist. A real key in `.env.example`, in a test fixture or
    in a scratchpad is still a real key sitting on disk. What earns an allow is the
    VALUE looking like a placeholder or an indirection ($VAR, os.environ, <...>),
    never where it happens to live.

DESIGN NOTE -- QUOTED/DESCRIPTIVE TEXT
    The false-positive class text_masking.py describes for the sibling guards:
    a gate must not fire on text that merely DESCRIBES a credential. Prose and
    markdown that only names a pattern is not a credential; only an actual
    high-entropy literal is.

    *** THIS GUARD DELIBERATELY DOES NOT USE text_masking.py ***
    Its siblings mask quoted spans before matching. This one MUST NOT, because in
    file content the quoted span IS the payload:

        API_KEY = "the-actual-secret"

    Masking quotes here would delete exactly what this gate exists to find, and
    would do it silently. Descriptive-text false positives are instead handled by
    PLACEHOLDER_RE, INDIRECTION_RE and the looks_secret() entropy test, which
    judge the VALUE rather than deleting its container. If a future consistency
    pass tries to route this file through the shared masker, that is a
    regression, not a cleanup.

NEVER PRINTS THE SECRET. The block reason carries the pattern name and the line
number only -- emitting the value would leak it into the transcript, which is the
exact harm being prevented.

Fails OPEN on any error: a guard that breaks Write is worse than one that misses.
Output contract: a block is hookSpecificOutput with hookEventName ALWAYS present --
without it the harness silently discards the response (see secret_output_guard.py). A
pass prints nothing, so it never approves anything on the user's behalf.
"""

import json
import math
import re
import sys

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}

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
GUARDED_TOOLS = WRITE_TOOLS | MEMORY_TOOLS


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


def allow():
    # No output: the call goes on through Claude Code's normal permission flow. A
    # permissionDecision of "allow" here would SKIP the permission prompt for every
    # Write/Edit this guard passes, so arming the guard would silently auto-approve
    # file writes (the guard is armed on install since this change).
    sys.exit(0)


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason}}))
    sys.exit(0)


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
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
    if PLACEHOLDER_RE.search(v) or INDIRECTION_RE.search(v):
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
    body_chars = 0
    for line in after_header.splitlines()[:20]:
        s = line.strip()
        if s.startswith("-----END"):
            break
        if not s or s.startswith("-----") or ":" in s:
            continue  # blank, another banner, or an OpenSSH "Comment:" header
        if re.fullmatch(r"[A-Za-z0-9+/=]+", s):
            body_chars += len(s)
            if body_chars >= min_b64:
                return True
    return body_chars >= min_b64


def extract_written_text(tool_name: str, tool_input: dict) -> str:
    """Everything this call would put ON DISK. Never the file path."""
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
    return "\n".join(parts)


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def main():
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        allow()

    tool = data.get("tool_name") or ""
    if tool not in GUARDED_TOOLS and not is_memory_store(tool):
        allow()

    tool_input = data.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        allow()

    try:
        text = extract_written_text(tool, tool_input)
    except Exception:
        allow()
    if not text.strip():
        allow()

    findings = []  # (pattern_name, line_no)

    for name, pat, grp in STRUCTURAL_PATS:
        for m in pat.finditer(text):
            value = m.group(grp)
            if name == "private-key-block":
                # A BEGIN marker alone is not a key -- it is how you WRITE ABOUT
                # a key, in docs and in this gate's own test fixtures (a
                # header-only fixture is the typical false positive). Judge the
                # body, not the banner.
                if not has_key_body(text[m.end():]):
                    continue
            elif not looks_secret(value):
                continue
            findings.append((name, line_of(text, m.start())))

    for name, pat, grp in ASSIGNMENT_PATS:
        for m in pat.finditer(text):
            if looks_secret(m.group(grp)):
                findings.append((name, line_of(text, m.start())))

    if not findings:
        allow()

    # Dedupe, keep order, cap the report.
    seen = set()
    uniq = []
    for f in findings:
        if f not in seen:
            seen.add(f)
            uniq.append(f)

    into_memory = is_memory_store(tool)
    if into_memory:
        path = (f"memory_store (project={tool_input.get('project') or 'auto-detected'}, "
                f"type={tool_input.get('type') or 'fact'})")
    else:
        path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "?")
    listed = "\n".join(f"  - {n}  (line {ln} of the new content)" for n, ln in uniq[:8])
    more = f"\n  ... and {len(uniq)-8} more" if len(uniq) > 8 else ""

    deny(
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


if __name__ == "__main__":
    main()
