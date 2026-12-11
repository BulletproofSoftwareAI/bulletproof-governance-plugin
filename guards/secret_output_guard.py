#!/usr/bin/env python3
"""PreToolUse(Bash) — transparently redact the output of secret-touching commands.

WHY THIS EXISTS
    Ordinary commands put secrets in the transcript: `bash -x` on a script that
    sources .env traces every value, and `grep '[0-9a-f]\\{64\\}'` over a config
    prints a key. Neither is reckless in isolation; both are invisible until the
    output appears. Judgement is not a control, so this is enforced by the harness.

A SILENT FAILURE MODE — READ BEFORE EDITING
    If the `hookSpecificOutput` object omits `"hookEventName": "PreToolUse"`, the
    harness silently discards the entire response — no error, no warning, hook still
    invoked, `updatedInput` simply never applied — and the guard does NOTHING. The
    harness does honour `updatedInput` for Bash when the field is present: with
    hookEventName set, a fake token in a file comes back as `<redacted:bot-token>`.

    RULES THAT FOLLOW FROM THIS:
      1. `hookEventName` is REQUIRED in hookSpecificOutput. Never omit it.
      2. Unit-testing a hook by piping JSON into it proves NOTHING about whether the
         harness honours the response. Always validate end-to-end: write a fake
         `<digits>:<30+ chars>` token to a file, cat it, and confirm the output you
         get back is redacted.

Fails OPEN on its own errors: an exception allows the command through untouched, because
a guard that breaks Bash is worse than the leak it prevents. Fails CLOSED (since 0.3.11) when
a risky command could only run unredacted: the redactor missing, or no absolute interpreter
path to run it with. That command is denied with the cause.
"""
import json
import os
import re
import shlex
import sys

# The redactor ships beside this guard (bundled guards/ dir, or the installed governance dir).
REDACTOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "redact-secrets.py")
# The interpreter that runs this guard, by its absolute path, runs the redactor too: never a
# "python3" looked up on the session's PATH, which the session can put its own program on.
PYTHON = sys.executable if os.path.isabs(sys.executable or "") else ""

# Transparent redaction: the command, its stdout and stderr through the redactor, and the
# command's own exit code kept. Every piece is chosen for the shells Claude Code's Bash tool
# runs in (bash, bash as sh, zsh); tests/test_secret_wrapper_shells.py runs it under each:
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


def wrap(cmd):
    """The command as it runs: output through the redactor, the exit code kept."""
    return WRAP_TEMPLATE % (shlex.quote(cmd), shlex.quote(PYTHON), shlex.quote(REDACTOR))

# A secrets mount: the folder /secrets itself or anything under it, at the start of a path
# word (after a space, a quote, "=", ":", "<", ">", "(", "{" or ","), in any case. Not
# .../secrets/ deeper in another path (/work/secrets/x) and not /secretsdir (0.3.11). A
# command that names it is wrapped whatever program reads it (tac, dd, cp ... /dev/stdout):
# the EMITTERS list below is not consulted for it.
SECRETS_MOUNT = re.compile(r"(?i)(?:^|[\s'\"=:<>({,@-])/secrets(?=/|[\s'\";|&)<>},]|$)")

# Commands whose output has a real chance of containing a secret.
RISKY = [
    re.compile(r"\bbash\s+-[a-z]*x|\bsh\s+-[a-z]*x|\bset\s+-[a-z]*x\b"),   # execution tracing
    re.compile(r"\.env\b|\.env\.|/\.env|env\.local"),                       # env files
    re.compile(r"mcp\.json|\.credentials|credentials\.json"),               # config with keys
    re.compile(r"qdrant-srv4\.env|telegram-notify\.env|conductor-notify\.env"),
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
    re.compile(r"\bdocker(?:\s+-\S+)*\s+compose\b[^|;]*\bconfig\b"),
    re.compile(r"\bgrep\b[^|;]*\s-[ABC]\s*\d"),                             # context flags leak neighbours
]

# Output is already provably safe: reduced to a hash/length/count/name, or already
# piped through the redactor. No need to wrap these.
SAFE_SHAPES = [
    re.compile(r"redact-secrets\.py"),
    re.compile(r"\bsha256sum\b|\bshasum\b|\bmd5sum\b|\bcksum\b"),
    re.compile(r"\bgrep\b[^|;]*\s-[a-zA-Z]*[cl]\b"),
    re.compile(r"\bwc\b\s+-[lcw]"),
    re.compile(r"grep\s+-o[E]?\s+[\"']\^\[[A-Za-z_\-]+\]\+"),
    re.compile(r"\$\{#[A-Za-z_][A-Za-z0-9_]*\}"),
    re.compile(r"\bopenssl\s+x509\b[^|;]*-noout\b"),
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
    re.compile(r"\bpython3?\b[^|;]*\s-c\b"),
    re.compile(r"\bjq\b|\byq\b"),
    re.compile(r"\bdocker\b[^|;]*\b(inspect|exec|logs)\b"),
    re.compile(r"\bdocker(?:\s+-\S+)*\s+compose\b[^|;]*\bconfig\b"),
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
# heredoc is wrapped and redacted like any other command (tests/test_secret_wrapper_shells.py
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
_SEGMENT_SPLIT = re.compile(r"\|\||&&|[;\n]|(?<![&|>])&(?![&>])")
_TRAILING_COMMENT = re.compile(r"(?:^|\s)#.*$")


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


def _deny_unredactable(cause) -> None:
    emit({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": (
            "BLOCKED: this command can print secret material, and its output cannot be "
            f"redacted: {cause}. Run it in a form that prints only a hash, a length or a "
            "count, or fix the governance install (secret_output_guard.py and "
            "redact-secrets.py side by side, run by an absolute python path)."),
    }})


def emit(obj) -> None:
    print(json.dumps(obj))
    sys.exit(0)


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        sys.exit(0)

    # Monitor runs a shell command too; with a matcher that names Monitor the hook gets the
    # Monitor call itself, and its updatedInput is applied (a Bash matcher's is not).
    if payload.get("tool_name") not in ("Bash", "Monitor"):
        sys.exit(0)

    tool_input = payload.get("tool_input") or {}
    cmd = tool_input.get("command", "")
    if not cmd:
        sys.exit(0)

    # Already safe, or already redacted -> stay silent.
    if all_emitting_segments_safe(cmd):
        sys.exit(0)

    hit = next((p for p in RISKY if p.search(cmd)), None)
    if hit is None:
        sys.exit(0)

    # Mentions secret material but has no way to emit content -> harmless.
    if not SECRETS_MOUNT.search(cmd) and not any(p.search(cmd) for p in EMITTERS):
        sys.exit(0)

    # Fails closed from 0.3.11: a risky command is never run unredacted because the redactor
    # is missing or there is no absolute interpreter path to run it with.
    if not os.path.exists(REDACTOR):
        _deny_unredactable(f"the redactor is missing at {REDACTOR}")

    # Cannot be wrapped safely (background, nohup) -> block with instructions. This needs no interpreter of ours,
    # so it is decided before the PYTHON check below (0.3.9 denied these the same way).
    if any(p.search(cmd) for p in UNSAFE_TO_WRAP):
        emit({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": DENY_TEMPLATE.format(
                pattern=hit.pattern[:90],
                python=shlex.quote(PYTHON) if PYTHON else "python3",
                redactor=shlex.quote(REDACTOR)),
        }})

    if not PYTHON:
        _deny_unredactable("this guard's interpreter path (sys.executable) is not absolute, "
                           "so the redactor cannot be run by its absolute path")

    wrapped = wrap(cmd)
    # No permissionDecision: the call goes through Claude Code's normal permission flow
    # (2.1.345 still applies updatedInput without one; the permission rules appear to see
    # the command as Claude wrote it, which the rewrite only pipes through the redactor,
    # not the wrapped form). "allow" here skipped
    # the permission prompt for every command this guard rewrote (`cat .env | curl ...`
    # ran unasked), so arming the guard widened what ran without a prompt.
    emit({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",   # REQUIRED — see module docstring.
            "updatedInput": {**tool_input, "command": wrapped},
        },
        "systemMessage": "Output piped through the secret redactor (command touches secret material).",
    })


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(0)  # fail open, always
