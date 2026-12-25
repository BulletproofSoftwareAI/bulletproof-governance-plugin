r"""``secret_output_guard``: pipe the output of a secret-touching shell command through a
redactor.

Ported from bulletproof-governance-plugin ``guards/secret_output_guard.py`` at
``governance--v0.5.0`` (4806b26). The risk, safe-shape and emitter patterns, the wrapper
and every message are that guard's; tests/golden/claude_code/secret_output_guard replays
the guard's recorded decisions through this policy (``tools/replay.py``). One line of
the guard is left out: three operator-specific ``.env`` file names, each matched with
anything after it. In its place ``ENV_FILE_NAME`` wraps a name that runs on past
``.env``, which ``\.env\b`` misses: one that begins with ``.env`` (``.envrc``), and one
with an ending of ``ENV_FILE_ENDINGS``, a number or a pattern (``app.env_old``,
``app.env_*``). That holds for the left-out names too. Other names are left alone, as
the guard did: names in code (``os.environ``, ``self.env_name``), and also an env file
with another ending, or with a listed one that is quoted or in brackets
(``app.env_'old'``, ``app.env_[0-9]*``). A name in code that looks like a file
(``self.env_test``, ``from .env_utils import``) is still wrapped. Where the decision for
a left-out name is a deny (a background job or ``nohup``, which cannot be wrapped), the
``Matched risk pattern`` line quotes this pattern, or a later one of the list the
command also matches, instead of the guard's (tests/golden/KNOWN_DIFFS.md). A relative
``ctx.redactor_path`` is refused as missing (fail closed): the wrapper would resolve it
against the shell's working directory, which the session controls.

On a ``pre_tool`` event for a ``shell`` tool whose ``command`` can print secret
material (an env file, key material, a ``*_TOKEN``-style name, tracing, an
environment dump, a ``/secrets`` mount ...) and can emit content:

- ``modify``: the command runs as ``{ eval '<command>'\n} 2>&1 | <python> -I
  <redactor> ; (exit <its code>)``, with a notice. No permission decision is set,
  so the call still goes through the framework's normal permission flow.
- ``deny`` when it cannot be wrapped (a background job, ``nohup``) or its output
  cannot be redacted: no redactor at ``ctx.redactor_path``, or ``ctx.python_path``
  is not absolute (fail closed).

A command already reduced to a hash, length or count, or already piped through the
redactor, is allowed. The policy raises, as the guard failed open, only for a
``command`` that is not text. It guards against accidents, not a determined agent:
a command can still copy a secret somewhere this policy does not recognise, and not every
way to print the environment is recognised.
"""

from __future__ import annotations

import os
import re

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from ..events import EventKind, ToolCategory
from ..verdict import ALLOW, Decision, Verdict
from .base import LazyPattern

__all__ = ["POLICY", "SecretOutputGuard", "all_emitting_segments_safe", "wrap"]

# Start-up: every public pattern and list is compiled at import. A private pattern only
# some commands reach (the segment split, a long piece's head and tail) is a LazyPattern,
# compiled by the first command that needs it, and shlex is imported only by a command
# that is rewritten or refused.

# Transparent redaction: the command, its stdout and stderr through the redactor, and the
# command's own exit code kept. Every piece is chosen for the shells Claude Code's Bash tool
# runs in (bash, bash as sh, zsh); governance-plugin tests/test_secret_wrapper_shells.py and
# tests/test_secret_output_guard.py here run it under each:
#   - the command is ONE single-quoted word (shlex.quote), run by eval inside the group. Its
#     text is never part of the template's shell code, so a line of its own that is just "}"
#     cannot close the group and run what follows outside the pipe (0.3.4-0.3.9 spliced the
#     text in: "true\n} ; cat <file> ; {\ntrue" printed the file unredacted). A "}" that
#     does not belong to the command is a syntax error inside eval (exit 1 in bash 3.2 and
#     zsh, 2 in bash 5), and that error goes through the redactor too. eval runs in the
#     group's own shell, bash or zsh alike;
#   - the redactor runs as "<this interpreter> -I <redactor>", both quoted: -I ignores
#     PYTHONPATH and the other PYTHON* variables and the user's site-packages, so the
#     session cannot shadow a module the redactor imports (it imports only the stdlib);
#   - "}" follows a newline. A line that starts with ";" is a syntax error in bash
#     ("{ cmd\n; }" was 0.3.4-0.3.8's shape: every rewritten command failed to run);
#   - bash keeps the pipeline's codes in PIPESTATUS, zsh in pipestatus; each shell leaves
#     the other's unset, so the first one set is the command's code. zsh's is read as [-2]
#     (second from the end), which is the command's code whether or not KSH_ARRAYS makes
#     arrays 0-based; bash never expands it, as its PIPESTATUS[0] is always set.
# Supported: bash and zsh, the shells Claude Code's Bash tool runs (its detection takes SHELL
# only when it is one of them, else looks for zsh, then bash). A POSIX sh (dash, busybox ash)
# is NOT: it runs the command and the redactor, then fails at the exit with "Bad
# substitution" (exit 2), after the redacted output; nothing leaks (SECURITY.md).
# It guards against accidents, not a determined session. Since 0.3.10 a command can no
# longer close the group or swap the redactor's interpreter, but it can still copy a secret
# to a file this guard does not recognise and print that file in a later command.
# The code is handed back with `(exit N)`, not `exit N`: a subshell sets $? and the shell
# goes on, so whatever Claude Code itself runs after the command (it appends its own
# working-directory bookkeeping) still runs.
WRAP_TEMPLATE = ('{ eval %s\n} 2>&1 | %s -I %s ; '
                 '(exit "${PIPESTATUS[0]:-${pipestatus[-2]}}")')


def wrap(cmd, python, redactor):
    """The command as it runs: output through the redactor, the exit code kept."""
    import shlex   # here, not at the top: only a command that is rewritten gets here

    return WRAP_TEMPLATE % (shlex.quote(cmd), shlex.quote(python), shlex.quote(redactor))

# A secrets mount: the folder /secrets itself or anything under it, at the start of a path
# word (after a space, a quote, "=", ":", "<", ">", "(", "{" or ","), in any case. Not
# .../secrets/ deeper in another path (/work/secrets/x) and not /secretsdir (0.3.11). A
# command that names it is wrapped whatever program reads it (tac, dd, cp ... /dev/stdout):
# the EMITTERS list below is not consulted for it.
SECRETS_MOUNT = re.compile(r"(?i)(?:^|[\s'\"=:<>({,@-])/secrets(?=/|[\s'\";|&)<>},]|$)")

class _PerChunk:
    """A ``HEAD[^|;]*TAIL`` pattern with a fixed-word HEAD, searched without the quadratic
    scan.

    The plain regex restarts at every HEAD (every ``grep`` word) and runs to the next
    ``|`` or ``;`` each time, so a command padded with HEAD words takes time quadratic
    in its length (a hook that outlasts its timeout lets the call through). Neither
    HEAD nor TAIL can hold ``|`` or ``;``, so each piece between them is searched on its
    own: a short piece with the plain regex (at most ``EXACT_LIMIT`` characters, so the
    cost stays linear), a long one by finding its first HEAD and searching TAIL after
    it, which gives the same answer (a later HEAD only sees less of the piece).
    ``pattern`` is the plain regex's text, as the deny message quotes it; ``search``
    returns True or False.
    """

    _SPLIT = re.compile(r"[|;]")
    EXACT_LIMIT = 256

    def __init__(self, head: str, tail: str) -> None:
        self.pattern = head + r"[^|;]*" + tail
        self._full = re.compile(self.pattern)
        self._head = LazyPattern(head)   # only a piece over EXACT_LIMIT needs these
        self._tail = LazyPattern(tail)

    def search(self, text: str) -> bool:
        for piece in self._SPLIT.split(text):
            if len(piece) <= self.EXACT_LIMIT:
                if self._full.search(piece):
                    return True
                continue
            m = self._head.search(piece)
            if m and self._tail.search(piece, m.end()):
                return True
        return False


_WORD_CHAR = re.compile(r"\w")
_TOKEN = re.compile(r"\S+")
_BAR_OR_SEMI = re.compile(r"[|;]")
_CONFIG_WORD = re.compile(r"\bconfig\b")


class _ComposeConfig:
    r"""``\bdocker(?:\s+-\S+)*\s+compose\b[^|;]*\bconfig\b``, in one pass over the words.

    Its HEAD is not one fixed word and an option word (``-\S+``) can hold a ``|`` or
    ``;`` (``docker --config='a|b' compose config``), so it is not split into pieces.
    The regex needs ``docker`` to end a word with no word character before it, then
    only words of two or more characters starting with ``-``, then a word starting with
    ``compose`` and a word boundary; from there, ``config`` as a word before the next
    ``|`` or ``;``. Each ``compose`` word walks back over its own run of ``-`` words,
    and each window up to a ``|`` or ``;`` is searched once.
    """

    pattern = r"\bdocker(?:\s+-\S+)*\s+compose\b[^|;]*\bconfig\b"

    def search(self, text: str) -> bool:
        toks = [(m.start(), m.group()) for m in _TOKEN.finditer(text)]
        searched_to = -1
        for i, (pos, tok) in enumerate(toks):
            if not tok.startswith("compose") or (len(tok) > 7 and _WORD_CHAR.match(tok[7])):
                continue
            k = i - 1
            head = False
            while k >= 0 and toks[k][1].startswith("-") and len(toks[k][1]) >= 2:
                if _ends_in_docker(toks[k][1]):   # a "-" word can end in docker itself
                    head = True
                    break
                k -= 1
            if not head and not (k >= 0 and _ends_in_docker(toks[k][1])):
                continue
            head_end = pos + 7
            if head_end <= searched_to:
                continue                      # inside the window already searched
            bar = _BAR_OR_SEMI.search(text, head_end)
            window_end = bar.start() if bar else len(text)
            searched_to = window_end
            if _CONFIG_WORD.search(text, head_end, window_end):
                return True
        return False


def _ends_in_docker(word: str) -> bool:
    return word.endswith("docker") and (len(word) == 6 or not _WORD_CHAR.match(word[-7]))


# A file name that runs on past ".env", which `\.env\b` misses. A name in code does too
# (self.env_name, msg.envelope), so with something before the dot only a file's usual endings count.
ENV_FILE_ENDINGS = ("rc", "old", "bak", "backup", "copy", "orig", "save", "prod", "production", "dev", "development",
                    "local", "stage", "staging", "test", "secret", "secrets", "live")


class _EnvFileName:
    """A regex under a name a refusal can quote: ``.pattern`` is that name."""
    pattern = "a file name after .env (ENV_FILE_NAME)"

    def __init__(self, regex: str) -> None:
        self.search = re.compile(regex).search


ENV_FILE_NAME = _EnvFileName(
    r"(?<![\w)\]}*?!.\\])\.env(?!iron)\w"   # begins with .env: .envrc, conf/.env_x
    r"|\.env_(?=[$*?{`])"                  # an ending the shell fills in: app.env_*
    r"|\.env(?:_?(?:(?i:%s)|\d))+(?!_?[A-Za-z])" % "|".join(ENV_FILE_ENDINGS))   # app.env_old_2

# Commands whose output has a real chance of containing a secret.
RISKY = [
    re.compile(r"\bbash\s+-[a-z]*x|\bsh\s+-[a-z]*x|\bset\s+-[a-z]*x\b"),   # execution tracing
    re.compile(r"\.env\b|\.env\.|/\.env|env\.local"),                       # env files
    re.compile(r"mcp\.json|\.credentials|credentials\.json"),               # config with keys
    re.compile(r"\bid_(rsa|ed25519|ecdsa)\b|\.pem\b|\.key\b"),              # key material
    SECRETS_MOUNT,                                                          # /secrets
    re.compile(r"\bdocker\s+inspect\b"),                                    # container env
    re.compile(r"\b(printenv|env)\s*$|\benv\s*\|"),                         # environment dumps
    re.compile(r"\bcrontab\s+-l\b"),                                        # cron often holds tokens
    # Any *_KEY / *_TOKEN / *_SECRET / *_PASSWORD style identifier. Generalised on the
    # SUFFIX so new variable names are covered without an allowlist (a fixed list
    # matches ANTHROPIC_API_KEY only if "API_KEY" happens to be in it).
    re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:KEY|TOKEN|SECRET|PASSWORD|PASS|CREDENTIAL|CREDENTIALS)\b"),
    re.compile(r"QDRANT|BOT_TOKEN|API_KEY|SECRET|PASSWORD|TOKEN"),          # explicit references
    re.compile(r"\[0-9a-f\]\\?\{\d+"),                                      # grepping for hex keys
    # `docker compose config` interpolates the whole .env into stdout — grepping it for
    # one key with a context flag drags unrelated secrets along.
    _ComposeConfig(),
    _PerChunk(r"\bgrep\b", r"\s-[ABC]\s*\d"),                                # context flags leak neighbours
    # Not in the guard, in place of its operator-specific file names. Last, so a command that
    # also matches one of the guard's patterns is reported under that pattern, as the guard did.
    ENV_FILE_NAME,
]

# Output is already provably safe: reduced to a hash/length/count/name, or already
# piped through the redactor. No need to wrap these.
SAFE_SHAPES = [
    re.compile(r"redact-secrets\.py"),
    re.compile(r"\bsha256sum\b|\bshasum\b|\bmd5sum\b|\bcksum\b"),
    _PerChunk(r"\bgrep\b", r"\s-[a-zA-Z]*[cl]\b"),
    re.compile(r"\bwc\b\s+-[lcw]"),
    re.compile(r"grep\s+-o[E]?\s+[\"']\^\[[A-Za-z_\-]+\]\+"),
    re.compile(r"\$\{#[A-Za-z_][A-Za-z0-9_]*\}"),
    _PerChunk(r"\bopenssl\s+x509\b", r"-noout\b"),
    re.compile(r"\bbash\s+-n\b|\bast\.parse\b"),
]

# Anything that can put file or environment CONTENT on stdout. A command that mentions
# secret material but contains none of these cannot leak it — `cp x.env x.bak`,
# `chmod 600 x.env`, `ls -l x.env` — so it is left alone rather than wrapped.
#
# NOTE: must NOT be a bare `\benv\b` — that matches the "env" inside ".env" and made
# every .env filename look like an environment dump.
EMITTERS = [
    re.compile(r"\b(cat|head|tail|less|more|strings|xxd|od|base64|tee|nl|rev)\b"),
    re.compile(r"\b(sed|awk|perl|ruby|node)\b"),
    re.compile(r"\bgrep\b|\begrep\b|\bfgrep\b|\brg\b|\bag\b"),
    re.compile(r"\b(cut|tr|sort|uniq|paste|join|column|fold|expand)\b"),
    re.compile(r"\b(printenv|declare)\b"),
    re.compile(r"(?:^|[;|&(]\s*)(?:env|export|set)(?:\s|$)"),
    re.compile(r"\benv\s*\|"),
    re.compile(r"\b(echo|printf)\b"),
    _PerChunk(r"\bpython3?\b", r"\s-c\b"),
    re.compile(r"\bjq\b|\byq\b"),
    _PerChunk(r"\bdocker\b", r"\b(inspect|exec|logs)\b"),
    _ComposeConfig(),
    re.compile(r"\bjournalctl\b|\bdmesg\b"),
    re.compile(r"\bsource\b|(^|\s)\.\s+/"),
    re.compile(r"\bdiff\b|\bcmp\b"),
    re.compile(r"\bvi\b|\bvim\b|\bnano\b|\bemacs\b"),
    re.compile(r"\bcurl\b|\bwget\b|\bhttpie\b"),
    re.compile(r"\bbash\s+-[a-z]*x|\bsh\s+-[a-z]*x|\bset\s+-[a-z]*x\b"),
]

# Wrapping these in `{ ...; } | redactor` would break them, so they cannot be made
# safe transparently. They get denied with instructions instead.
# A heredoc is NOT here any more: since 0.3.10 the command runs through `eval` of one
# quoted word, and eval reads a heredoc body and its terminator like any other text, so a
# heredoc is wrapped and redacted like any other command (governance-plugin tests/test_secret_wrapper_shells.py
# runs one under bash, zsh and sh). Denying it blocked ordinary work: a `python3 - <<'PY'`
# script or a `cat > notes.md <<'EOF'` whose text merely mentions ".env" or a *_TOKEN name.
UNSAFE_TO_WRAP = [
    re.compile(r"&\s*$"),              # background
    re.compile(r"\bnohup\b"),
]

DENY_TEMPLATE = """BLOCKED: this command can print secret material, and its shape cannot be
wrapped safely (background job or nohup).

Matched risk pattern: {pattern}

Re-run it in one of these forms:

  1. Without the background construct, so it can be auto-redacted; or
  2. Piped through the redactor yourself:

       {{ <your command> ; }} 2>&1 | {python} -I {redactor}

  3. Emitting only a hash, length, or count — never the value:

       v=$(...); printf %s "$v" | sha256sum | cut -c1-16
       echo "len=${{#v}}"
       grep -c PATTERN file      grep -l PATTERN file

NEVER use grep -A/-B/-C near secret material: context lines pull in adjacent secrets.
"""


# `;`, `&&`, `||`, `&` and newlines separate independent commands; a pipe does not (the
# last stage decides what a pipeline prints, so `cat .env | wc -l` is one segment).
_SEGMENT_SPLIT = LazyPattern(r"\|\||&&|[;\n]|(?<![&|>])&(?![&>])")
_TRAILING_COMMENT = LazyPattern(r"(?:^|\s)#.*$")


def all_emitting_segments_safe(cmd: str) -> bool:
    """True when the command has a safe shape and EVERY segment that can print content
    has one too.

    This used to be `any(SAFE_SHAPES match anywhere in the command)`, so one harmless
    segment exempted the rest: `cat .env; cat .env | wc -l` and
    `cat ~/.ssh/id_ed25519 # shasum` both ran unredacted (2026-11-10 review). The split is
    not quote-aware. Splitting too often only produces more segments to judge, and a
    segment judged unsafe is wrapped in the redactor, which is transparent."""
    if SECRETS_MOUNT.search(cmd) or not any(p.search(cmd) for p in SAFE_SHAPES):
        return False
    for seg in _SEGMENT_SPLIT.split(cmd):
        if not seg.strip() or not (SECRETS_MOUNT.search(seg)
                                   or any(p.search(seg) for p in EMITTERS)):
            continue
        # A safe shape named only in a trailing comment proves nothing about the output.
        code = _TRAILING_COMMENT.sub("", seg)
        if not any(p.search(code) for p in SAFE_SHAPES):
            return False
    return True


def unredactable_reason(cause: str) -> str:
    return ("BLOCKED: this command can print secret material, and its output cannot be "
            f"redacted: {cause}. Run it in a form that prints only a hash, a length or a "
            "count, or fix the governance install (secret_output_guard.py and "
            "redact-secrets.py side by side, run by an absolute python path).")


NOTICE = "Output piped through the secret redactor (command touches secret material)."


class SecretOutputGuard:
    """The policy; see the module docstring."""

    name = "secret_output_guard"
    kinds = frozenset({EventKind.PRE_TOOL})

    def evaluate(self, event: Any, ctx: Any) -> Verdict:
        tool = event.tool
        if event.kind not in self.kinds or tool is None or tool.category != ToolCategory.SHELL:
            return ALLOW
        tool_input = tool.input or {}
        cmd = tool_input.get("command", "")
        if not cmd:
            return ALLOW

        # Already safe, or already redacted.
        if all_emitting_segments_safe(cmd):
            return ALLOW

        hit = next((p for p in RISKY if p.search(cmd)), None)
        if hit is None:
            return ALLOW

        # Mentions secret material but has no way to emit content: harmless.
        if not SECRETS_MOUNT.search(cmd) and not any(p.search(cmd) for p in EMITTERS):
            return ALLOW

        redactor = ctx.redactor_path if isinstance(ctx.redactor_path, str) else ""
        python = ctx.python_path if isinstance(ctx.python_path, str) and os.path.isabs(ctx.python_path) else ""

        # Fail closed: a risky command never runs unredacted because the redactor is
        # missing or there is no absolute interpreter path to run it with.
        # A relative path counts as missing: the wrapper would resolve it against the
        # shell's working directory when it runs, which the session controls.
        if not (os.path.isabs(redactor) and os.path.exists(redactor)):
            return self._deny(unredactable_reason(f"the redactor is missing at {redactor}"))

        # Cannot be wrapped safely (background, nohup): deny with instructions. This needs
        # no interpreter, so it is decided before the interpreter check.
        if any(p.search(cmd) for p in UNSAFE_TO_WRAP):
            import shlex   # here, not at the top: only a refused command gets here

            return self._deny(DENY_TEMPLATE.format(
                pattern=hit.pattern[:90],
                python=shlex.quote(python) if python else "python3",
                redactor=shlex.quote(redactor)))

        if not python:
            return self._deny(unredactable_reason(
                "this guard's interpreter path (sys.executable) is not absolute, "
                "so the redactor cannot be run by its absolute path"))

        return Verdict(Decision.MODIFY, updated_input={**tool_input, "command": wrap(cmd, python, redactor)},
                       notice=NOTICE, policy=self.name)

    def _deny(self, reason: str) -> Verdict:
        return Verdict(Decision.DENY, reason=reason, policy=self.name)


POLICY = SecretOutputGuard()
