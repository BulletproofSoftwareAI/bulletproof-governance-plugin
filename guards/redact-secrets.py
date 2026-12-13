#!/usr/bin/env python3
"""Redact secrets from a command's output stream.

Reads stdin, writes stdin-with-secrets-masked to stdout. Invoked by
secret_output_guard.py, which transparently pipes secret-touching Bash commands
through it.

Two layers, because each catches what the other cannot:
  1. LITERALS  — exact values harvested from registered secret files. Zero false
                 positives, catches anything regardless of shape.
  2. SHAPES    — regexes for token formats. Catches secrets from files we never
                 registered (a bash -x trace, or a grep over a shell script).

Never writes the raw stream (since 0.3.11): on an error it masks again without the mount
pieces, and if that fails too it prints a one-line notice in place of the output. The
output is written as UTF-8 whatever the locale, one line at a time as it arrives (a
private-key block is held until its END line), so long-running commands stream.
"""
import glob
import itertools
import os
import re
import stat
import sys

HOME = os.path.expanduser("~")
try:  # the account's real home too: $HOME alone could be pointed away from the secret files
    import pwd
    _PW_HOME = pwd.getpwuid(os.getuid()).pw_dir
except Exception:  # noqa: BLE001
    _PW_HOME = HOME

# Files whose values are secret regardless of shape. GLOBS, not fixed paths, so
# the same script works on every machine without editing — a machine-specific list
# is how one host of a fleet once stayed unprotected.
SECRET_GLOBS = [
    f"{HOME}/.claude/state/*.env",
    f"{HOME}/.claude/*.env",
    f"{HOME}/.claude/.mcp.json",
    f"{HOME}/.claude/mcp.json",
    f"{HOME}/.claude/settings.local.json",
    f"{HOME}/.mcp.json",
    ".env",
    ".env.local",
]
if _PW_HOME and os.path.realpath(_PW_HOME) != os.path.realpath(HOME):
    SECRET_GLOBS += [g.replace(HOME, _PW_HOME, 1) for g in SECRET_GLOBS if g.startswith(HOME + "/")]
# Site-specific additions (e.g. a service account's env file, a compose stack's .env):
# one glob per line in redact-globs.txt BESIDE this script (root-owned when installed,
# so a session cannot edit it), '#' comments allowed, a leading ~ means $HOME. See
# guards/examples/redact-globs.example.txt.
try:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "redact-globs.txt"),
              encoding="utf-8") as _fh:
        for _line in _fh:
            _line = _line.split("#", 1)[0].strip()
            if _line:
                SECRET_GLOBS.append(os.path.expanduser(_line))
except OSError:
    pass

# label -> pattern. Order matters; longer/more specific first.
SHAPES = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?"
                               r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----", re.S)),
    ("bot-token",   re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}")),
    ("jwt",         re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("aws-key",     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("gh-token",    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("gh-token",    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}")),
    # Vendor-prefixed keys: a key outside every registered .env file (a notes
    # file, say) is caught only by its shape.
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("sk-key",      re.compile(r"\bsk-[a-z]{2,10}-[A-Za-z0-9_-]{20,}")),  # sk-proj-, sk-svcacct-, sk-gamma-, ...
    ("sk-key",      re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),               # OpenAI legacy
    ("sk-key",      re.compile(r"\bsk_[a-f0-9]{40,}\b")),                  # ElevenLabs
    ("google-key",  re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")),
    ("google-key",  re.compile(r"\bAQ\.[0-9A-Za-z_-]{40,}")),  # AI Studio AQ.-format keys
    ("google-oauth-secret", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}")),
    ("stripe-key",  re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}")),
    ("api-key",     re.compile(r"\b[0-9a-f]{64}\b")),          # qdrant keys, generic 64-hex
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
]

# 40-hex is a git SHA, not a secret — never mask those.
GIT_SHA = re.compile(r"\b[0-9a-f]{40}\b")

MIN_LITERAL = 12  # below this, masking creates noise rather than safety
# A line of a MULTI-line mount value (recovery codes, one per line) down to this length is
# a literal of its own: output is masked line by line, so the whole value never matches.
MIN_LINE_LITERAL = 8


def harvest_literals():
    """Exact secret values from whichever registered files exist on THIS machine."""
    vals = set()
    kv = re.compile(r'["\']?([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CREDENTIAL)[A-Za-z0-9_]*)["\']?\s*[:=]\s*["\']?([^"\'\s,}]+)')
    for pattern in SECRET_GLOBS:
        for path in glob.glob(pattern):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    for m in kv.finditer(fh.read()):
                        v = m.group(2).strip()
                        if len(v) >= MIN_LITERAL and not v.startswith("$"):
                            vals.add(v)
            except Exception:
                continue
    vals.update(_secret_dir_literals())
    return sorted(vals, key=len, reverse=True)


# Folders whose every file holds a secret value as it is, one per file or one per line, not
# as KEY=value: a container's secrets mount (/secrets/<service>/<name>, 0.3.11). Each line of
# each regular file is a literal, and so is the whole file (a multi-line key). Any run of
# WINDOW characters or more of those values in the output is masked too, so a partial read
# (head -c 40 of a 64-character token) is covered. Bounded: no link inside the mount is
# followed (each file is opened O_NOFOLLOW | O_NONBLOCK and must be a regular file), at most
# SECRET_DIR_MAX_ENTRIES entries are looked at, SECRET_DIR_MAX_DEPTH levels deep, at most
# SECRET_DIR_MAX_FILES files are read, SECRET_DIR_MAX_BYTES of each, and the pieces come
# from the first SECRET_DIR_MAX_WINDOW_CHARS characters of values. The number of literals
# is not capped: a cap could drop a value no piece covers (review 0.3.12 r1, MEDIUM 1).
SECRET_DIRS = ["/secrets"]
SECRET_DIR_MAX_FILES = 256
SECRET_DIR_MAX_BYTES = 65536
SECRET_DIR_MAX_ENTRIES = 4096
SECRET_DIR_MAX_DEPTH = 16
SECRET_DIR_MAX_WINDOW_CHARS = 1 << 20
MAX_WINDOWS = 200000  # pieces, from values without whitespace only
WINDOW = 12  # MIN_LITERAL: the shortest piece of a mount value that is masked

_MOUNT = None  # (literals, windows), read once per run


def _read_regular(path):
    """Up to SECRET_DIR_MAX_BYTES of PATH, decoded as main() decodes the output; None if it
    is not a regular file reached without a link."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, SECRET_DIR_MAX_BYTES).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _mount():
    global _MOUNT
    if _MOUNT is not None:
        return _MOUNT
    vals, windows = set(), set()
    files = entries = chars = 0
    try:
        stack = [(root, 0) for root in reversed(SECRET_DIRS)]
        while stack and files < SECRET_DIR_MAX_FILES and entries < SECRET_DIR_MAX_ENTRIES:
            path, depth = stack.pop()
            try:
                with os.scandir(path) as it:
                    items = sorted(itertools.islice(it, SECRET_DIR_MAX_ENTRIES - entries),
                                   key=lambda e: e.name)
            except OSError:
                continue
            for item in items:
                entries += 1
                if entries > SECRET_DIR_MAX_ENTRIES or files >= SECRET_DIR_MAX_FILES:
                    break
                try:
                    if item.is_symlink():
                        continue
                    if item.is_dir(follow_symlinks=False):
                        if depth + 1 < SECRET_DIR_MAX_DEPTH:
                            stack.append((item.path, depth + 1))
                        continue
                    if not item.is_file(follow_symlinks=False):
                        continue   # a device, FIFO or socket: never opened
                    text = _read_regular(item.path)
                except OSError:
                    continue
                if text is None:
                    continue
                files += 1
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                for v in [text.strip()] + lines:
                    if len(v) < (MIN_LINE_LITERAL if len(lines) > 1 else MIN_LITERAL):
                        continue
                    vals.add(v)
                    if (chars < SECRET_DIR_MAX_WINDOW_CHARS and len(windows) < MAX_WINDOWS
                            and not any(c.isspace() for c in v)):
                        chars += len(v)
                        windows.update(v[i:i + WINDOW] for i in range(len(v) - WINDOW + 1))
    except Exception:  # noqa: BLE001 - what was read so far still masks
        pass
    _MOUNT = (vals, windows)
    return _MOUNT


def _secret_dir_literals():
    return _mount()[0]


def _mask_pieces(text, windows):
    """Every run of the text covered by a WINDOW-long piece of a mount value."""
    if not windows or len(text) < WINDOW:
        return text
    covered = bytearray(len(text))
    hit = False
    for i in range(len(text) - WINDOW + 1):
        if text[i:i + WINDOW] in windows:
            covered[i:i + WINDOW] = b"\x01" * WINDOW
            hit = True
    if not hit:
        return text
    out, i, n = [], 0, len(text)
    while i < n:
        j = covered.find(1, i)
        if j < 0:
            out.append(text[i:])
            break
        out.append(text[i:j])
        k = covered.find(0, j)
        k = n if k < 0 else k
        out.append("<redacted:secret>")
        i = k
    return "".join(out)


def redact(text, literals, pieces=True):
    for v in literals:
        if v in text:
            text = text.replace(v, "<redacted:secret>")
    for label, pat in SHAPES:
        def sub(m):
            s = m.group(0)
            if label == "api-key" and GIT_SHA.fullmatch(s):
                return s
            return f"<redacted:{label}>"
        text = pat.sub(sub, text)
    # Last: a piece masked first could cut the start off another secret, which its shape
    # or literal would then miss (review 0.3.11 r2, HIGH 1).
    return _mask_pieces(text, _mount()[1]) if pieces else text


WITHHELD = "redact-secrets: output withheld (redactor error)\n"


# A private key spans lines, and its shape is only recognisable whole: lines from a BEGIN
# marker to its END marker are held and masked as one block (at most PEM_MAX_LINES lines,
# so a BEGIN with no END cannot hold the output back indefinitely). A block that ends with
# no END marker (`head -3 id_ed25519`, a cut-off stream) is still key material: everything
# from the BEGIN marker on is replaced, and key-body lines that follow a block cut off at
# PEM_MAX_LINES stay replaced until a line that is not key body.
PEM_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_BODY = re.compile(r"^\s*(?:[A-Za-z0-9+/=]+|[A-Za-z-]+:.*)?\s*$")
PEM_MAX_LINES = 400
KEY_PLACEHOLDER = "<redacted:private-key>\n"


def _masked(text, literals):
    try:
        return redact(text, literals)
    except Exception:
        # A redactor error never lets the raw output through (0.3.11): first without the
        # mount pieces, then not at all.
        try:
            return redact(text, literals, pieces=False)
        except Exception:
            return WITHHELD


def main():
    """Mask the stream LINE BY LINE, flushing each one, so a long-running command (a dev
    server, a `tail -f`, a Monitor watch) shows its output as it comes instead of only when
    it exits. Every secret shape is single-line except a private key, which is held whole.
    """
    try:
        literals = harvest_literals()
    except Exception:  # noqa: BLE001 - the shapes still mask
        literals = []
    out = sys.stdout.buffer

    def write(text):
        # UTF-8 bytes, not the locale's encoding: under ISO-8859-1 a character it lacks made
        # the write raise, and the whole output was withheld (review 0.3.11 r3, LOW 5).
        out.write(text.encode("utf-8", errors="replace"))
        out.flush()

    def emit(text):
        write(_masked(text, literals))

    # A multi-line mount value with a line too short to be a literal of its own (four
    # 4-character codes) only matches whole: such a host gets the whole output masked at
    # once, as before streaming, instead of line by line.
    if any("\n" in v and any(0 < len(ln.strip()) < MIN_LINE_LITERAL for ln in v.splitlines())
           for v in literals):
        emit(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
        return

    state = {"block": None, "lines": 0, "cut": False}

    def feed(text):
        """One line, or what is left of it after a key block's END marker (two keys can
        share a line when a file has no final newline: `cat a.pem b.pem`)."""
        while text:
            if state["cut"]:
                m = PEM_END.search(text)
                if m:
                    state["cut"] = False
                    text = text[m.end():]
                    continue
                if PEM_BODY.match(text) and not PEM_BEGIN.search(text):
                    return
                state["cut"] = False
            if state["block"] is not None:
                m = PEM_END.search(text)
                if m:
                    emit(state["block"] + text[:m.end()])
                    state["block"] = None
                    text = text[m.end():]
                    continue
                state["block"] += text
                state["lines"] += 1
                if state["lines"] >= PEM_MAX_LINES:
                    write(KEY_PLACEHOLDER)
                    state["block"], state["cut"] = None, True
                return
            m = PEM_BEGIN.search(text)
            if not m:
                emit(text)
                return
            if m.start():
                emit(text[:m.start()])
            state["block"], state["lines"] = "", 0
            text = text[m.start():]
            # The BEGIN marker itself is not an END marker, so the next pass looks for
            # this block's END on the same line first.

    while True:
        raw = sys.stdin.buffer.readline()
        if not raw:
            break
        feed(raw.decode("utf-8", errors="replace"))
    if state["block"] is not None:
        # No END marker: everything from BEGIN on is key material.
        write(KEY_PLACEHOLDER)

if __name__ == "__main__":
    main()
