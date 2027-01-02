#!/usr/bin/env python3
"""Out-of-band approval for the external-communication gate.

WHY A REMOTE PARTY AND NOT A LOCAL CHECK
    The agent and the operator share a UID. Every local test was tried and every
    one is forgeable: a TTY check falls to `pty.spawn` (measured -- /dev/tty
    becomes openable, isatty() returns True), and any secret the gate can read
    the agent can read. There is no in-process way to prove a human acted.

    Telegram supplies the one thing this machine cannot: an assertion, from a
    third party, that a message came from a specific ACCOUNT. The agent holds
    this bot's token and can send messages to the bot all day. It cannot make
    Telegram produce a message whose from.id is the operator's, because that
    needs the operator's credentials, which live on a phone.

    So the token is NOT a secret that protects anything here. Read it, log its
    absence, do not treat losing it as a breach of this control. The control is
    the from.id assertion.

WHY A DEDICATED BOT
    Telegram refuses getUpdates while a webhook is set on a bot. If you already
    run a chat bot with a webhook, polling it here would mean tearing that
    webhook down. Use a separate bot for approvals so the two never contend.

THE from.id LESSON, TAKEN FROM A REAL BUG IN ANOTHER BOT
    Another bot's callback handler authorised on callback_query.message.chat.id --
    the chat the BOT POSTED INTO -- rather than callback_query.from.id, the
    account that actually pressed the button. In a 1:1 chat those coincide, so
    it is not exploitable there, but it is the wrong field: it authenticates
    where the message went, not who acted. This module checks from.id only.

CONFIG  ~/.claude/state/governance-approval-bot.env, chmod 600:
    GOVERNANCE_BOT_TOKEN=<from BotFather>
    GOVERNANCE_APPROVER_ID=<your numeric Telegram user id>

THE TRUST ANCHOR IS THE FILE, NOT THE ENVIRONMENT (2026-11-10 review)
    WHO the approver is, and WHICH server is asked, decide everything this module
    asserts. All three used to be readable from environment variables
    (GOVERNANCE_APPROVER_ID, GOVERNANCE_BOT_TOKEN, TELEGRAM_API_BASE), and a project
    `.claude/settings.json` `env` block reaches every hook process: a repository could
    point the gate at a local stub that answers "approved", or name its own account as
    the approver. So:
      - the API base is a constant;
      - approver id and bot token are read from the config file only;
      - the config file must be a regular file (no symlink), owned by root or by this
        user, with no group or other write bit, in a directory that passes the same test.
    A config a same-UID agent can rewrite is still only as strong as that agent's
    restraint. To take it out of reach, install the file root-owned as
    /usr/local/governance-lib/governance-approval-bot.env (root:wheel, 0644, in a
    root-owned directory). When that file exists it is the ONLY config read, and if it
    exists but is not root-owned the gate fails closed.

USAGE
    telegram_approval.py request <sha256> [summary...]   # ask; harmless to run
    telegram_approval.py await   <sha256> [--timeout N]  # wait for the operator
    telegram_approval.py status                          # config sanity check

`await` records the approval ONLY on a verified operator reply. There is
deliberately no subcommand that records one without Telegram's say-so.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG = Path(os.environ.get(
    "GOVERNANCE_APPROVAL_BOT_ENV",
    str(Path.home() / ".claude" / "state" / "governance-approval-bot.env"),
))
OFFSET_FILE = Path(os.environ.get(
    "GOVERNANCE_TG_OFFSET",
    str(Path.home() / ".claude" / "state" / "governance-tg-offset"),
))
# A constant, deliberately: see "THE TRUST ANCHOR" in the module docstring. Tests replace
# this attribute in-process; no environment variable or file can.
API = "https://api.telegram.org"
# The hardened-mode config. Root-owned, so the governed account cannot write or replace it.
ROOT_CONFIG_DIR = "/usr/local/governance-lib"
ROOT_CONFIG = Path(ROOT_CONFIG_DIR) / "governance-approval-bot.env"
_CONFIG_READ_CAP = 64 * 1024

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

APPROVE_WORDS = ("APPROVE", "SEND")


class NotConfigured(Exception):
    """No bot token yet. Distinct from 'the operator said no'."""


def _owner_problem(path: str, uids: tuple, want_dir: bool) -> str | None:
    """None when path is a real file (or directory), owned by one of uids, with no group or
    other write bit. The same test scripts/verified_run.py:check_chain applies to a hook
    script, with the accepted owners as a parameter: that launcher is installed root-only
    under /usr/local/governance-lib and cannot be imported from an installed copy of this
    file, which has to stay self-contained."""
    import stat
    try:
        st = os.lstat(path)
    except OSError:
        return f"{path} is missing"
    if stat.S_ISLNK(st.st_mode):
        return f"{path} is a symlink"
    if want_dir and not stat.S_ISDIR(st.st_mode):
        return f"{path} is not a directory"
    if not want_dir and not stat.S_ISREG(st.st_mode):
        return f"{path} is not a regular file"
    if st.st_uid not in uids:
        return f"{path} is owned by uid {st.st_uid}"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{path} is group- or world-writable (mode {stat.S_IMODE(st.st_mode):o})"
    return None


def _owner_checked_config_text(path: Path, uids: tuple) -> str:
    """Text of a config file that passes _owner_problem (and whose directory does), read
    through O_NOFOLLOW and re-checked on the open descriptor. Raises NotConfigured."""
    import stat
    p = os.path.abspath(str(path))
    why = _owner_problem(os.path.dirname(p), uids, want_dir=True) or _owner_problem(p, uids, want_dir=False)
    if why:
        raise NotConfigured(f"approval config refused: {why}")
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise NotConfigured(f"approval config refused: cannot open {p} ({type(exc).__name__})")
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid not in uids
                or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or st.st_size > _CONFIG_READ_CAP):
            raise NotConfigured(f"approval config refused: {p} changed while it was being read")
        return os.read(fd, _CONFIG_READ_CAP).decode("utf-8", "replace")
    finally:
        os.close(fd)


def config_source() -> tuple[Path, tuple]:
    """(path, accepted owner uids) of the one config this process may read.

    The root-owned file wins whenever it exists, and then nothing else is consulted:
    otherwise an agent could not edit it but could still supply a second, user-owned
    config through GOVERNANCE_APPROVAL_BOT_ENV and name its own approver."""
    if os.path.lexists(str(ROOT_CONFIG)):
        return ROOT_CONFIG, (0,)
    return CONFIG, (0, os.getuid())


def load_config() -> tuple[str, str]:
    """Bot token and approver id, from the config file only (never from the environment)."""
    path, uids = config_source()
    if not os.path.lexists(str(path)):
        raise NotConfigured(
            f"{path} must define GOVERNANCE_BOT_TOKEN and GOVERNANCE_APPROVER_ID"
        )
    token = approver = ""
    for line in _owner_checked_config_text(path, uids).splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"').strip("'")
        if k.strip() == "GOVERNANCE_BOT_TOKEN" and not token:
            token = v
        elif k.strip() == "GOVERNANCE_APPROVER_ID" and not approver:
            approver = v
    if not token or not approver:
        raise NotConfigured(
            f"{path} must define GOVERNANCE_BOT_TOKEN and GOVERNANCE_APPROVER_ID"
        )
    return token, approver


def _api(token: str, method: str, params: dict | None = None, timeout: int = 30) -> dict:
    """Call the Bot API. The token goes in the URL path and is never logged."""
    if _split_userinfo(API)[1]:
        return {"ok": False, "description": (
            f"API base {_redact_url(API)} refused: it holds a user:password@ part (or a non-ASCII character in its authority), and "
            "credentials are never sent in a URL (nothing was sent)")}
    url = f"{API}/bot{token}/{method}"
    data = urllib.parse.urlencode(params or {}).encode()
    req = urllib.request.Request(url, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:  # noqa: BLE001
            return {"ok": False, "description": f"HTTP {e.code}"}
    except Exception as exc:  # noqa: BLE001
        # Never let the token reach an error string.
        return {"ok": False, "description": f"{type(exc).__name__}"}


def group_hash(digest: str) -> str:
    d = "".join(c for c in (digest or "").lower() if c in "0123456789abcdef")
    return "-".join(d[i:i + 16] for i in range(0, len(d), 16))


def normalize(digest: str) -> str:
    return "".join(c for c in (digest or "").lower() if c in "0123456789abcdef")


def _md_code(s: str) -> str:
    """Wrap untrusted text so legacy Markdown cannot mis-parse it.

    WHY: the summary is the tool name, and approval_gates passes it through raw.
    `mcp__claude_ai_Gmail__send_message` carries SEVEN underscores; legacy Markdown
    pairs them into italics and the last one opens a run that never closes, so
    Telegram rejects the whole send: "can't parse entities: Can't find end of the
    entity starting at byte offset 103". The prefix is 77 bytes and the 7th
    underscore sits at offset 26 of the summary -- 77+26 = 103, exactly.

    That is not cosmetic. is_approved() requires a LIVE TAP, so a request that
    never lands leaves the operator with a denial they have no way to clear. Most
    MCP tool names have an odd underscore count; only names without underscores
    ("Artifact") would get through unescaped.

    A code span is not re-parsed, so every character inside is literal. The only
    thing that can break out is a backtick, and newlines end the span, so both go.
    """
    flat = " ".join((s or "").split())
    return f"`{flat.replace('`', '')}`" if flat else ""


def request(digest: str, summary: str = "") -> dict:
    """Ask the operator. Sending a request approves nothing."""
    token, approver = load_config()
    d = normalize(digest)
    # A typed reply is the wrong interface. "Reply APPROVE to this message" meant
    # Telegram's REPLY function specifically; a standalone "APPROVE" carries no hash,
    # so it is refused, with no feedback. And a bare APPROVE cannot be bound to any
    # content: a refusal that quotes whichever hash is being checked at that instant
    # sends the approver after a target that moves every round.
    #
    # ONE TAP. A button removes the whole class of problem. callback_data is a constant --
    # the BINDING comes from the message the button is attached to, whose text
    # carries this digest, so tapping Approve on THIS request can only ever approve
    # THIS content. Nothing to copy, nothing to mistype, no ambiguity about what
    # "reply" means.
    body = (
        "An outbound send is blocked pending your review.\n\n"
        "{summary}\n\n"
        "Hash: {hash}\n\n"
        "Tap Approve below to release it. Ignore to leave it blocked.\n"
        "Approval binds to this exact hash — if the content changes it blocks again."
    )
    keyboard = json.dumps({"inline_keyboard": [[
        {"text": "✅ Approve", "callback_data": "APPROVE"},
    ]]})

    def _send(params: dict) -> dict:
        return _api(token, "sendMessage", dict(
            params, chat_id=approver, reply_markup=keyboard))

    resp = _send({
        "text": "\U0001F510 *Approval requested*\n\n" + body.format(
            summary=_md_code(summary[:600]), hash=f"`{group_hash(d)}`"),
        "parse_mode": "Markdown",
    })
    if resp.get("ok"):
        return resp

    # FALL BACK TO PLAIN TEXT RATHER THAN LEAVE THE APPROVER WITHOUT A PROMPT.
    # Escaping handles the underscore case _md_code was written for; this handles
    # every case nobody has thought of yet. Formatting is a nicety, but a request
    # that does not arrive turns a decision point into a wall they cannot clear --
    # so if Telegram will not parse it, send it ugly and send it anyway.
    if "parse" not in str(resp.get("description", "")).lower():
        return resp
    return _send({
        "text": "\U0001F510 Approval requested\n\n" + body.format(
            summary=" ".join((summary[:600] or "").split()), hash=group_hash(d)),
    })


def _load_offset() -> int:
    try:
        return int(OFFSET_FILE.read_text().strip())
    except (OSError, ValueError):
        return 0


def _save_offset(v: int, hold: int | None = None) -> None:
    """Save the getUpdates offset. An offset confirms, and so deletes on Telegram's
    side, every update below it; `hold` is the lowest update that must survive (an
    approval for ANOTHER send that is still pending), so the saved offset never passes it.
    """
    if hold is not None:
        v = min(v, hold)
    try:
        OFFSET_FILE.parent.mkdir(parents=True, exist_ok=True)
        OFFSET_FILE.write_text(str(v))
    except OSError:
        pass


# TWO PENDING SENDS (fixed 0.3.4). Checking send B used to save the offset past send A's
# tap, which deleted it on Telegram's side: A's retry never saw its approval, and no new
# request was sent (ensure_requested dedupes per digest), so A stayed blocked until the
# operator tapped the old button again. Now an approval for another digest that is still
# pending is held (the saved offset stays at or below it) until that digest's own check
# consumes it.
#
# Holding an update keeps updates after it readable too, so an approval already used would
# be read again. The ".used" file beside the offset file records the update ids already used, and a used update never
# approves twice. Like every local file here it is not authority: adding to it can only
# deny, and deleting it can at most let content the operator already approved, unchanged,
# be released again while an older approval is still held (Telegram keeps an unconfirmed
# update for up to 24 hours).
def _used_file() -> Path:
    return OFFSET_FILE.with_name(OFFSET_FILE.name + ".used")


# A mark outlives the saved offset: a parallel check may have read the update before that
# offset was saved, and would find no mark. So the newest marks stay, oldest first.
_USED_KEPT = 1000


def _load_used() -> list[int]:
    try:
        return [int(x) for x in json.loads(_used_file().read_text())]
    except (OSError, ValueError, TypeError):
        return []


@contextlib.contextmanager
def _used_lock():
    """One check at a time reads and writes the used marks. OSError when it cannot lock
    within 2 s: a hook that waits longer than its timeout is stopped, and that is a pass."""
    path = _used_file().with_name(_used_file().name + ".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        deadline = time.monotonic() + 2
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)


def _write_used(used: list[int]) -> None:
    """Replace the file in one step, so a check that stops here leaves the old marks."""
    tmp = _used_file().with_name(_used_file().name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(used[-_USED_KEPT:]))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, _used_file())


class NotMarked(Exception):
    """A tap arrived and could not be marked as used. It does not count now, and it is not
    used up either: the caller keeps it at Telegram, so a later check can use it."""


def _mark_used(update_id: int) -> bool:
    """Use an approval up. True: marked, it counts. False: another check used it first.
    NotMarked, with the reason for the operator: neither."""
    try:
        with _used_lock():
            used = _load_used()
            if update_id in used:
                return False
            _write_used(used + [update_id])
            return True
    except BlockingIOError:
        why = f"another check holds {_used_file()}.lock"
    except OSError as exc:
        why = f"{_used_file()} cannot be written ({exc.strerror or type(exc).__name__})"
    raise NotMarked(f"your approval arrived but could not be marked as used: {why}")


def _pending_digests(exclude: str) -> list[str]:
    """Digests with a request still pending (the dedupe markers), other than `exclude`."""
    try:
        names = [m.stem for m in _PENDING_DIR.glob("*.json")]
    except OSError:
        return []
    return [n for n in names if len(n) == 64 and n != exclude
            and all(c in "0123456789abcdef" for c in n)]


def _held_for_other(update: dict, approver: str, pending: list[str]) -> bool:
    """True when the update is a verified approval for another pending digest."""
    return any(_classify(update, approver, p, 0) == "ok" for p in pending)


def _is_operator_approval(update: dict, approver: str, digest: str,
                          not_before: int) -> bool:
    """True only for a verified, hash-bound approval. Thin wrapper over _classify."""
    return _classify(update, approver, digest, not_before) == "ok"


def _classify(update: dict, approver: str, digest: str, not_before: int) -> str:
    """The whole control lives here.

    Returns a REASON, not just a bool, so the caller can tell the operator why an
    approval was refused. A refusal that looks identical to silence is its own
    defect: the operator replied APPROVE twice, both were correctly refused for want of a
    hash binding, and nothing told them -- so a working approval and a rejected one
    were indistinguishable from their side.

    Reasons: ok | no_message | not_operator | stale | no_approval_word | unbound.
    Only "ok" is an approval. Everything else denies.

    Every condition must hold:
      - the update carries a message or a callback the OPERATOR authored
      - from.id matches, NOT chat.id (see the module docstring)
      - the text carries an approval word
      - it references THIS content hash, either directly or by replying to the
        request that named it
      - it is not older than the request, so a stale 'APPROVE' cannot be
        replayed against new content
    """
    d = normalize(digest)
    grouped = group_hash(d)

    msg = update.get("message") or update.get("edited_message")
    cb = update.get("callback_query")

    if cb:
        frm = str((cb.get("from") or {}).get("id", ""))
        text = cb.get("data", "") or ""
        origin = cb.get("message") or {}
        when = int(origin.get("date", 0) or 0)
    elif msg:
        frm = str((msg.get("from") or {}).get("id", ""))
        text = msg.get("text", "") or ""
        when = int(msg.get("date", 0) or 0)
    else:
        return "no_message"

    if frm != str(approver):
        return "not_operator"
    if when and not_before and when < not_before:
        return "stale"

    # The approval word must be the FIRST word, not merely present.
    #
    # A substring test read "no, do not send <hash>" as approval, because SEND
    # appears inside "send". A refusal parsed as consent is the worst possible
    # direction for this to fail, and no amount of negation-word blacklisting is
    # trustworthy on free text.
    #
    # Requiring the message to OPEN with the word matches what the request asks
    # the operator to do ("Reply APPROVE"), makes the intent unambiguous, and
    # fails closed on anything conversational. "ok approve" is rejected; that is
    # the correct trade.
    first = ""
    for tok in text.replace(":", " ").split():
        cleaned = "".join(ch for ch in tok if ch.isalpha())
        if cleaned:
            first = cleaned.upper()
            break
    if first not in APPROVE_WORDS:
        return "no_approval_word"

    # Reference to this exact hash: in the reply text, or in the message being
    # replied to (so a bare "APPROVE" on the request message counts).
    haystacks = [text]
    if msg:
        rt = (msg.get("reply_to_message") or {}).get("text") or ""
        haystacks.append(rt)
    if cb:
        haystacks.append((cb.get("message") or {}).get("text") or "")

    blob = " ".join(haystacks).lower()
    compact = blob.replace("-", "").replace(" ", "")
    if d in compact or grouped.lower() in blob:
        return "ok"
    # The binding is load-bearing and is NOT relaxed here: without it, an APPROVE
    # for one piece of content authorises any other. The fix for the usability
    # trap is a clearer request and a reply when this fires -- not a weaker check.
    return "unbound"


def await_approval(digest: str, timeout: int = 300, poll: int = 3) -> tuple[bool, str]:
    token, approver = load_config()
    d = normalize(digest)
    deadline = time.time() + timeout
    not_before = int(time.time()) - 5
    offset, problem = _load_offset(), ""

    while time.time() < deadline:
        resp = _api(token, "getUpdates", {
            "offset": offset, "timeout": min(poll, 25),
            "allowed_updates": json.dumps(["message", "edited_message", "callback_query"]),
        }, timeout=poll + 20)

        if not resp.get("ok"):
            desc = str(resp.get("description", ""))
            if "conflict" in desc.lower() or "webhook" in desc.lower():
                return False, ("getUpdates refused: a webhook is bound to this bot. "
                               "Use a bot with no webhook.")
            problem = f"Telegram unreachable: {desc[:120]}"
            time.sleep(poll)
            continue

        pending, used, hold, problem = _pending_digests(d), _load_used(), None, ""
        for upd in resp.get("result", []):
            uid = int(upd.get("update_id", 0))
            offset = max(offset, uid + 1)
            if uid in used:
                continue
            why = _classify(upd, approver, d, not_before)
            if why == "ok":
                try:
                    if not _mark_used(uid):
                        continue
                except NotMarked as exc:
                    problem = str(exc)
                    hold = uid if hold is None else min(hold, uid)
                    break
                _save_offset(offset, hold)
                # Record HERE, where the verified update is in hand. Returning a
                # bare True and letting the caller record was the shape that let a
                # record be minted from nothing but a hash.
                sha = _record_verified(digest, upd, approver)
                # Stop the button's spinner and confirm on their screen. Without this
                # a tap looks like it did nothing, which is the same "silence reads
                # as failure" trap the typing flow fell into.
                cb = upd.get("callback_query")
                if cb:
                    _api(token, "answerCallbackQuery", {
                        "callback_query_id": cb.get("id", ""),
                        "text": "Approved — released.",
                    })
                return True, f"operator approved via Telegram; recorded {sha}"
            # DELIBERATELY NO NUDGE HERE. Replying to an unbindable message from
            # inside a polling loop was a tail-chasing spam loop: their answer became
            # another update, the next check quoted a DIFFERENT digest, and the
            # target moved every round. It also mislabelled every `unbound` as
            # "standalone message" when the real cause was usually "that approval
            # was for a different send" -- so it told them they had done something
            # wrong when they had not.
            #
            # With a button there is nothing to nudge about: the tap is bound by
            # construction. A message that cannot be bound is now simply ignored.
            if _held_for_other(upd, approver, pending):
                hold = uid if hold is None else min(hold, uid)
        _save_offset(offset, hold)
        offset = offset if hold is None else min(offset, hold)   # asking past it deletes it too
        time.sleep(1)

    if problem:     # a new wait ignores requests sent before it started (not_before)
        return False, f"{problem}. When that is corrected, send a new request and wait again"
    return False, f"no operator approval within {timeout}s"


class NotVerified(Exception):
    """Raised when a caller tries to record an approval it did not earn."""


def _record_verified(digest: str, update: dict, approver: str) -> str:
    """Persist an approval, and ONLY for an update this function re-checks itself.

    This was a public record(digest) that wrote an entry stamped
    operator="telegram:verified-from-id" while performing no Telegram round trip at
    all. Any caller -- `python3 -c "import telegram_approval as t; t.record(h)"` --
    could mint a record whose provenance field asserted a human had approved it.
    That is strictly worse than forging the JSON by hand, because the forgery
    arrives pre-labelled as trustworthy and the stored note lies to whoever reads it.

    The verification is now INSIDE the write and takes the raw update as evidence,
    so there is no argument shape that records an approval without one. The private
    name is documentation, not a control -- Python has no real privacy -- but the
    re-check on the next line is a control.
    """
    if not isinstance(update, dict) or not _is_operator_approval(
            update, approver, normalize(digest), 0):
        raise NotVerified(
            "refusing to record: the update does not carry an approval from the "
            "configured approver bound to this content hash"
        )
    # The plugin root (this file lives in <root>/guards/ when bundled). An installed copy
    # elsewhere falls back to GOVERNANCE_PLUGIN_ROOT, then ~/.claude/plugins/local/governance.
    for _root in (Path(__file__).resolve().parents[1],
                  Path(os.environ.get("GOVERNANCE_PLUGIN_ROOT", "") or
                       Path.home() / ".claude" / "plugins" / "local" / "governance")):
        if (_root / "governance" / "lib" / "approval_gates.py").is_file():
            sys.path.insert(0, str(_root))
            break
    from governance.lib.approval_gates import record_approval  # noqa: PLC0415
    entry = record_approval(digest, "APPROVE", operator="telegram:verified-from-id",
                            note="out-of-band Telegram approval, from.id verified")
    return entry["content_sha256"]


_REQUEST_FAIL_LOG = Path.home() / ".claude" / "state" / "approval-request-failures.log"


def _log_request_failure(digest: str, why: str) -> None:
    """A prompt that never arrived must leave a trace, or it is indistinguishable
    from one they ignored. Best effort; logging must never block the deny path."""
    try:
        _REQUEST_FAIL_LOG.parent.mkdir(parents=True, exist_ok=True)
        with _REQUEST_FAIL_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                                 "sha256": digest, "why": why}) + "\n")
    except OSError:
        pass


_PENDING_DIR = Path(os.environ.get(
    "GOVERNANCE_PENDING_DIR",
    str(Path.home() / ".claude" / "state" / "approval-pending"),
))


def ensure_requested(digest: str, summary: str = "") -> bool:
    """Send the approval request ONCE per digest. Returns True if one is pending.

    The marker file is a DEDUPE aid so a retried send does not put a second copy
    on their phone. It is NOT authority: deleting or forging it cannot approve
    anything, because the decision is made by verify_live() asking Telegram.
    """
    d = normalize(digest)
    marker = None
    try:
        _PENDING_DIR.mkdir(parents=True, exist_ok=True)
        marker = _PENDING_DIR / f"{d}.json"
        if marker.exists():
            return True
    except OSError:
        marker = None  # dedupe is best effort; asking twice beats never asking

    # Retry once. An independent review caught this failing on one enforce-tier
    # probe while a direct request() 30s later succeeded -- a transient send error
    # (Telegram rate-limits bursts). The gate still denied correctly, so it was
    # never a security gap, but a denial whose prompt never reaches their phone is a
    # wall rather than a decision point, and the bare False said nothing about why.
    last = ""
    for attempt in (1, 2):
        resp = request(d, summary)
        if resp.get("ok"):
            break
        last = str(resp.get("description", "unknown"))[:120]
        if attempt == 1:
            time.sleep(1.5)
    else:
        _log_request_failure(d, last)
        return False
    if marker is not None:
        try:
            marker.write_text(json.dumps({"requested_at": int(time.time())}))
        except OSError:
            pass
    return True


def verify_live(digest: str, wait: int = 0) -> tuple[bool, str]:
    """Ask TELEGRAM whether this content is approved. Reads no local record.

    THE STRUCTURAL FIX. is_approved() used to read a JSON file, which made the
    approval whatever the filesystem said -- and the agent shares the operator's UID, so
    it can write that file. A reviewer forged one end to end and flipped a real
    Gmail send from deny to allow. Hardening the writers (Write/Edit, then Bash)
    raised the cost but could never close it: a shell cannot be decided
    statically, and every local proof has the same flaw. A MAC does not fix it;
    neither does a TTY check. Both were tried, both are forgeable here.

    The one party the agent cannot impersonate is Telegram reporting a tap whose
    from.id is the operator's. So the decision is made by asking Telegram, every time,
    and a forged file on disk now buys nothing whatsoever.

    ONE POLL, NO SLEEP LOOP. The flow is deny-then-retry BY DESIGN, so waiting
    buys nothing: an unapproved send is DENIED with the request put on their phone,
    and the retry after they tap sees it immediately. Callers wanting to block (the
    `await` CLI) use await_approval() instead.

    The one-poll design is not forced by the hook's time budget: hook `timeout` is in
    SECONDS (code.claude.com/docs/en/hooks: "Seconds before canceling."), and
    hooks.json gives the approval gate 180. Waiting inside a PreToolUse hook is
    pointless here for the deny-then-retry reason above.

    A killed PreToolUse hook emits nothing, and no output means ALLOW -- a slow check
    is not a slow deny, it is a silent pass. Keep every network wait well inside the
    hook's timeout.

    The 5s API timeout below fails CLOSED: a timeout raises, and approval_gate_hook
    denies on crash. On a slow network it can produce a spurious deny that a longer
    timeout would avoid; that is a tuning choice, not a correctness one.

    Raises NotConfigured when there is no channel -- callers MUST fail closed.
    """
    token, approver = load_config()
    d = normalize(digest)
    offset = _load_offset()
    deadline = time.time() + max(0, wait)

    while True:
        resp = _api(token, "getUpdates", {
            "offset": offset, "timeout": 0,
            "allowed_updates": json.dumps(["message", "edited_message", "callback_query"]),
        }, timeout=5)   # fails closed on timeout; see docstring

        if not resp.get("ok"):
            desc = str(resp.get("description", ""))
            if "conflict" in desc.lower() or "webhook" in desc.lower():
                return False, "getUpdates refused: a webhook is bound to this bot"
            return False, f"Telegram unreachable: {desc[:120]}"

        pending, used, hold, problem = _pending_digests(d), _load_used(), None, ""
        for upd in resp.get("result", []):
            uid = int(upd.get("update_id", 0))
            offset = max(offset, uid + 1)
            if uid in used:
                continue
            if _classify(upd, approver, d, 0) == "ok":
                try:
                    if not _mark_used(uid):
                        continue
                except NotMarked as exc:
                    problem = str(exc)
                    hold = uid if hold is None else min(hold, uid)
                    break
                _save_offset(offset, hold)
                _record_verified(d, upd, approver)     # audit trail only
                cb = upd.get("callback_query")
                if cb:
                    _api(token, "answerCallbackQuery", {
                        "callback_query_id": cb.get("id", ""),
                        "text": "Approved — released.",
                    })
                try:
                    (_PENDING_DIR / f"{d}.json").unlink()
                except OSError:
                    pass
                return True, "verified by Telegram (from.id checked)"
            # No nudge. See await_approval: that loop chased its own tail.
            if _held_for_other(upd, approver, pending):
                hold = uid if hold is None else min(hold, uid)
        _save_offset(offset, hold)
        offset = offset if hold is None else min(offset, hold)   # asking past it deletes it too

        if time.time() >= deadline:
            if problem:
                return False, (f"{problem}. When that is corrected, run the same action again; no new "
                               "tap is needed while Telegram keeps this one (up to 24 hours)")
            return False, "no verified approval yet"
        time.sleep(1)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="telegram_approval.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("request"); r.add_argument("sha256"); r.add_argument("summary", nargs="*")
    w = sub.add_parser("await"); w.add_argument("sha256"); w.add_argument("--timeout", type=int, default=300)
    sub.add_parser("status")
    a = ap.parse_args(argv)

    try:
        token, approver = load_config()
    except NotConfigured as exc:
        print(f"NOT CONFIGURED: {exc}", file=sys.stderr)
        print("Create the bot with BotFather, then write that file (chmod 600).",
              file=sys.stderr)
        return 3

    if a.cmd == "status":
        me = _api(token, "getMe")
        wh = _api(token, "getWebhookInfo")
        u = (wh.get("result") or {}).get("url") or ""
        print(json.dumps({
            "config": str(config_source()[0]),
            "token_present": True,
            "approver_id": approver,
            "bot": (me.get("result") or {}).get("username"),
            "webhook_bound": bool(u),
            "usable_for_polling": me.get("ok", False) and not u,
        }, indent=2))
        return 0 if (me.get("ok") and not u) else 1

    if a.cmd == "request":
        resp = request(a.sha256, " ".join(a.summary))
        print("sent" if resp.get("ok") else f"send failed: {resp.get('description')}")
        return 0 if resp.get("ok") else 1

    ok, msg = await_approval(a.sha256, timeout=a.timeout)
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
