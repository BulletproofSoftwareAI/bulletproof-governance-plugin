#!/usr/bin/python3 -I
"""Root-owned, data-only replacement for notify-telegram.sh, used by the
vendored completion_claim_gate.py ([emit.py], 2026-10-05).

Why: the gate ran ~/.claude/scripts/notify-telegram.sh (user-writable)
synchronously BEFORE printing its block, and that script `source`s
~/.claude/conductor-notify.env as shell code. Either file could run
`kill $PPID` and defeat a FAIL block. This shim parses the config as
KEY=VALUE DATA (never evaluated), keeps the same payload, dedup/throttle,
retry and log format, and runs nothing user-writable.
Usage: notify_shim.py <level> <message> [detail]. Always exits 0.
"""
import hashlib
import json
import os
import re
import sys
import time
import urllib.request

KEYS = ("CONDUCTOR_NOTIFY_URL", "CONDUCTOR_NOTIFY_DISABLED", "CONDUCTOR_NOTIFY_THROTTLE_SECS",
        "CONDUCTOR_NOTIFY_TIMEOUT", "CONDUCTOR_NOTIFY_ATTEMPTS", "CONDUCTOR_NOTIFY_SOURCE",
        "CONDUCTOR_NOTIFY_BYPASS_THROTTLE")

# A URL whose authority holds user:password@ is never used: urllib/httpx hand the userinfo
# to a proxy named by http_proxy / https_proxy, and some such URLs raise with the password
# in the exception text. A URL is read twice, and it is refused when either reading finds
# userinfo:
# - The raw reading splits the URL as urllib and httpx do: after leading C0/space, the
#   scheme and its slashes, the authority runs to the first '/', '?' or '#'. Its userinfo
#   runs to the LAST delimiter in it: '@', or a percent-encoded '@' (%40, and the UTF-8 of
#   U+FF20 / U+FE6B, any case). An '@' in a path, query or fragment is not userinfo.
#   When what is left is not host[:port] (a password holding '/', '?' or '#' cut it
#   short, or it holds a control character or space, which urllib drops before it splits)
#   and a delimiter follows, the userinfo runs on to the last delimiter before the next
#   '/', '?' or '#' (fail closed).
# - The NFKC reading does the same on the NFKC form of the URL, where a compatibility
#   character can become '@', '/', '?', '#' or ':'.
# A raw authority that holds any non-ASCII character is refused outright (write an IDN
# host in punycode, xn--...): urllib raises with such a netloc in its message, and httpx
# reads it unlike its NFKC form. A refused URL that holds a non-ASCII character is shown
# as its scheme part only, since the two readings can cut it in different places. A
# double-encoded %2540 is not a delimiter: no parser decodes it in the authority.
_USERINFO_AT_RE = re.compile(r"@|%40|%EF%BC%A0|%EF%B9%AB", re.IGNORECASE)
_URL_PREFIX_RE = re.compile(r"[\x00-\x20]*(?:[A-Za-z][A-Za-z0-9+.\-]*:(?=[/\\]))?[/\\]*")
_AUTHORITY_END_RE = re.compile(r"[/?#]")
_HOST_PORT_RE = re.compile(r"(?:\[[^\]\x00-\x20\x7f]*\]|[^:@\[\]\x00-\x20\x7f]*)(?::[0-9]*)?")


def _authority_end(body, start):
    m = _AUTHORITY_END_RE.search(body, start)
    return m.start() if m else len(body)


def _split_reading(text):
    """(prefix, userinfo, rest) of one reading of a URL; userinfo is "" when its authority
    holds none. prefix is leading C0/space, a scheme only when a '/' or '\\' follows its
    ':' (so "u:pw@host" is all authority), and the slashes."""
    prefix = _URL_PREFIX_RE.match(text).group()
    body = text[len(prefix):]
    last, cut, end = None, 0, _authority_end(body, 0)
    while True:
        for last in _USERINFO_AT_RE.finditer(body, cut, end):
            pass
        cut = last.end() if last else 0
        end = _authority_end(body, cut)
        if _HOST_PORT_RE.fullmatch(body, cut, end):
            break
        nxt = _USERINFO_AT_RE.search(body, end)
        if nxt is None:
            break
        cut, end = nxt.start(), _authority_end(body, nxt.end())
    if last is None:
        return prefix, "", body
    return prefix, body[:last.start()], body[last.end():]


def _split_userinfo(url):
    """(prefix, userinfo, rest) of url for the refusal and for messages (see the comment
    above): userinfo is "" only when neither reading finds userinfo and the raw authority
    is ASCII. A URL that is all ASCII reads the same both ways."""
    import unicodedata
    raw = str(url)
    prefix, userinfo, rest = _split_reading(raw)
    if raw.isascii():
        return prefix, userinfo, rest
    body = raw[len(prefix):]
    if (userinfo or not body[:_authority_end(body, 0)].isascii()
            or _split_reading(unicodedata.normalize("NFKC", raw))[1]):
        return prefix, body, "<withheld: a refused URL that holds a non-ASCII character>"
    return prefix, "", body


def _redact_url(url):
    prefix, _userinfo, rest = _split_userinfo(url)
    return prefix + rest


def parse_config(text):
    """KEY=VALUE lines only; quotes stripped; nothing is expanded or executed."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        k, sep, v = line.partition("=")
        if not sep or k not in KEYS:
            continue
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k] = v
    return out


def main(argv):
    home = os.path.expanduser("~")
    level = argv[0] if argv else "info"
    message = argv[1] if len(argv) > 1 else ""
    detail = argv[2] if len(argv) > 2 else ""
    if not message:
        return 0
    log_file = os.path.join(home, ".claude", "conductor-notify.log")

    def log(s):
        try:
            with open(log_file, "a") as fh:
                fh.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), s))
        except OSError:
            pass

    cfg_path = os.path.join(home, ".claude", "conductor-notify.env")
    try:
        with open(cfg_path) as fh:
            cfg = parse_config(fh.read())
    except OSError:
        log("CONFIG_MISSING [%s] %s -> %s (vendored shim)" % (level, message, cfg_path))
        return 0
    url = cfg.get("CONDUCTOR_NOTIFY_URL", "")
    if not url.startswith(("https://", "http://")):
        log("NOT_CONFIGURED [%s] %s -> CONDUCTOR_NOTIFY_URL unset or not http(s)" % (level, message))
        return 0
    if _split_userinfo(url)[1]:
        log("REFUSED [%s] %s -> CONDUCTOR_NOTIFY_URL %s holds a user:password@ part (or a non-ASCII character in its authority); nothing was sent"
            % (level, message, _redact_url(url)))
        return 0
    if cfg.get("CONDUCTOR_NOTIFY_DISABLED", "0") == "1":
        log("DISABLED [%s] %s" % (level, message))
        return 0
    cache = os.path.join(home, ".claude", ".notify-cache")
    os.makedirs(cache, mode=0o700, exist_ok=True)
    dedup = os.path.join(cache, hashlib.sha1(("%s|%s" % (level, message)).encode()).hexdigest())
    bypass = level == "critical" or cfg.get("CONDUCTOR_NOTIFY_BYPASS_THROTTLE", "0") == "1"
    try:
        throttle = int(cfg.get("CONDUCTOR_NOTIFY_THROTTLE_SECS", "300"))
        timeout = float(cfg.get("CONDUCTOR_NOTIFY_TIMEOUT", "10"))
        attempts = int(cfg.get("CONDUCTOR_NOTIFY_ATTEMPTS", "2"))
    except ValueError:
        throttle, timeout, attempts = 300, 10.0, 2
    if not bypass and os.path.exists(dedup) and time.time() - os.path.getmtime(dedup) < throttle:
        log("THROTTLED [%s] %s" % (level, message))
        return 0
    payload = json.dumps({"level": level, "source": cfg.get("CONDUCTOR_NOTIFY_SOURCE", "claude-code"),
                          "message": message, "detail": detail, "cwd": os.getcwd()}).encode()
    code, body, mid = "000", "", None
    for i in range(max(1, attempts)):
        try:
            req = urllib.request.Request(url, data=payload, method="POST",
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                code, body = str(r.status), r.read(65536).decode("utf-8", "replace")
            d = json.loads(body)
            if d.get("ok") is True and isinstance(d.get("telegram_message_id"), int):
                mid = d["telegram_message_id"]
        except Exception as exc:  # transport or JSON failure: retry, then log
            body = body or type(exc).__name__
        if mid is not None:
            break
        if i + 1 < attempts:
            log("RETRY [%s] %s -> attempt %d/%d unproven: %s %s" % (level, message, i + 1, attempts, code, body))
            time.sleep(1.5)
    if mid is not None:
        open(dedup, "a").close()
        os.utime(dedup, None)
        log("SENT [%s] %s -> %s %s" % (level, message, code, body))
    else:
        log("FAIL [%s] %s -> %s %s" % (level, message, code, body))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
