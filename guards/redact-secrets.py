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

Fails OPEN: any error here passes the stream through unmodified rather than
destroying a command's output.
"""
import glob
import os
import re
import sys

HOME = os.path.expanduser("~")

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
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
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


def harvest_literals():
    """Exact secret values from whichever registered files exist on THIS machine."""
    vals = set()
    kv = re.compile(r'["\']?([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASS|PASSWORD|CREDENTIAL)[A-Za-z0-9_]*)["\']?\s*[:=]\s*["\']?([^"\'\s,}]+)')
    for pattern in SECRET_GLOBS:
        for path in glob.glob(pattern):
            try:
                with open(path, "r", errors="ignore") as fh:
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
# each regular file is a literal, and so is the whole file (a multi-line key). Bounded: links
# are not followed, at most SECRET_DIR_MAX_FILES files, each read up to SECRET_DIR_MAX_BYTES.
SECRET_DIRS = ["/secrets"]
SECRET_DIR_MAX_FILES = 256
SECRET_DIR_MAX_BYTES = 65536


def _secret_dir_literals():
    vals = set()
    seen = 0
    for root in SECRET_DIRS:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            for name in sorted(filenames):
                if seen >= SECRET_DIR_MAX_FILES:
                    return vals
                path = os.path.join(dirpath, name)
                try:
                    if os.path.islink(path) or not os.path.isfile(path):
                        continue
                    seen += 1
                    with open(path, "r", errors="ignore") as fh:
                        text = fh.read(SECRET_DIR_MAX_BYTES)
                except Exception:
                    continue
                for v in [text.strip()] + [ln.strip() for ln in text.splitlines()]:
                    if len(v) >= MIN_LITERAL:
                        vals.add(v)
    return vals


def redact(text, literals):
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
    return text


def main():
    data = sys.stdin.buffer.read()
    try:
        text = data.decode("utf-8", errors="replace")
        sys.stdout.write(redact(text, harvest_literals()))
    except Exception:
        # Never lose a command's output to a redactor bug.
        sys.stdout.buffer.write(data)
    sys.stdout.flush()


if __name__ == "__main__":
    main()
