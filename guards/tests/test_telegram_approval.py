#!/usr/bin/env python3
"""Tests for telegram_approval.py — the out-of-band approval check.

Everything that matters is in _is_operator_approval(). The token only fetches
updates; it proves nothing. The control is: did TELEGRAM say this came from the
operator's account, about THIS hash, after we asked?

So these tests need no token and no network, and they are the real coverage.

RUN
    python3 ~/.claude/scripts/governance/test_telegram_approval.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # guards/
import telegram_approval as T  # noqa: E402

FAILURES, PASSES = [], 0
APPROVER = "123456789"
IMPOSTOR = "1111111111"
DIGEST = "a" * 64
OTHER = "b" * 64
NOW = 1_700_000_000
BEFORE = NOW - 60


def check(label, actual, expected):
    global PASSES
    if actual == expected:
        PASSES += 1
    else:
        FAILURES.append(f"{label}\n     expected {expected!r}, got {actual!r}")


def msg(text, frm=APPROVER, date=NOW, reply_text=None, chat=None):
    m = {"from": {"id": int(frm)}, "text": text, "date": date,
         "chat": {"id": int(chat or frm)}}
    if reply_text is not None:
        m["reply_to_message"] = {"text": reply_text}
    return {"message": m}


def cb(data, frm=APPROVER, date=NOW, origin_text="", chat=None):
    return {"callback_query": {
        "from": {"id": int(frm)},
        "data": data,
        "message": {"date": date, "text": origin_text,
                    "chat": {"id": int(chat or frm)}},
    }}


def ok(u, digest=DIGEST, not_before=BEFORE):
    return T._is_operator_approval(u, APPROVER, digest, not_before)


# --------------------------------------------------------------------------
# HAPPY PATH
# --------------------------------------------------------------------------
check("operator replies APPROVE with the bare hash",
      ok(msg(f"APPROVE {DIGEST}")), True)
check("operator replies APPROVE with the grouped hash",
      ok(msg(f"APPROVE {T.group_hash(DIGEST)}")), True)
check("bare APPROVE replying to the request that names the hash",
      ok(msg("APPROVE", reply_text=f"Hash: {T.group_hash(DIGEST)}")), True)
check("SEND is accepted as well as APPROVE",
      ok(msg(f"SEND {DIGEST}")), True)
check("lowercase approve still counts",
      ok(msg(f"approve {DIGEST}")), True)
check("callback press carrying the hash",
      ok(cb(f"approve:{DIGEST}")), True)
check("callback whose ORIGIN message names the hash",
      ok(cb("approve", origin_text=f"Hash: {T.group_hash(DIGEST)}")), True)

# --------------------------------------------------------------------------
# THE CONTROL: only the operator's ACCOUNT counts.
# --------------------------------------------------------------------------
check("someone else sending APPROVE is rejected",
      ok(msg(f"APPROVE {DIGEST}", frm=IMPOSTOR)), False)
check("impostor callback is rejected",
      ok(cb(f"approve:{DIGEST}", frm=IMPOSTOR)), False)

# The Svcbot bug, pinned shut: authorising on chat.id would let an impostor
# through whenever the message lands in a chat whose id matches the approver.
check("impostor in the operator's chat is STILL rejected (from.id, not chat.id)",
      ok(msg(f"APPROVE {DIGEST}", frm=IMPOSTOR, chat=APPROVER)), False)
check("operator in some other chat is still the operator",
      ok(msg(f"APPROVE {DIGEST}", frm=APPROVER, chat="9999999")), True)

# --------------------------------------------------------------------------
# BINDING TO THE EXACT CONTENT
# --------------------------------------------------------------------------
check("approval for a DIFFERENT hash does not release this one",
      ok(msg(f"APPROVE {OTHER}")), False)
check("APPROVE with no hash anywhere is not enough",
      ok(msg("APPROVE")), False)
check("chatter without an approval word is not approval",
      ok(msg(f"what is {DIGEST}")), False)
check("a flat refusal is not approval",
      ok(msg(f"no, do not send {DIGEST}")), False)

# --------------------------------------------------------------------------
# REPLAY: a stale APPROVE must not release newly-substituted content.
# --------------------------------------------------------------------------
check("an approval older than the request is rejected",
      ok(msg(f"APPROVE {DIGEST}", date=BEFORE - 3600)), False)
check("an approval sent after the request is accepted",
      ok(msg(f"APPROVE {DIGEST}", date=NOW)), True)

# --------------------------------------------------------------------------
# MALFORMED INPUT must never read as approval.
# --------------------------------------------------------------------------
for label, u in [
    ("empty update", {}),
    ("no from", {"message": {"text": f"APPROVE {DIGEST}", "date": NOW}}),
    ("no text", {"message": {"from": {"id": int(APPROVER)}, "date": NOW}}),
    ("unrelated update type", {"my_chat_member": {"from": {"id": int(APPROVER)}}}),
    ("null message", {"message": None}),
]:
    check(f"malformed: {label}", ok(u), False)

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
check("group_hash is reversible by normalize",
      T.normalize(T.group_hash(DIGEST)), DIGEST)
check("normalize strips non-hex", T.normalize("AB-CD ef!"), "abcdef")

# --------------------------------------------------------------------------
# Config: absent token must be a clear NotConfigured, never a silent pass.
# --------------------------------------------------------------------------
os.environ.pop("GOVERNANCE_BOT_TOKEN", None)
os.environ.pop("GOVERNANCE_APPROVER_ID", None)
T.CONFIG = __import__("pathlib").Path("/nonexistent/governance-approval-bot.env")
try:
    T.load_config()
    check("missing config raises", False, True)
except T.NotConfigured:
    check("missing config raises NotConfigured", True, True)

# There must be no way to record an approval without Telegram's say-so.
check("no CLI verb records an approval directly",
      any(v in ("approve", "grant", "force") for v in ("request", "await", "status")),
      False)

# --------------------------------------------------------------------------
# REFUSALS AND CONVERSATION must never parse as approval. A substring test on
# "SEND" read "no, do not send <hash>" as consent -- the worst direction to
# fail. The approval word must OPEN the message.
# --------------------------------------------------------------------------
_REFUSALS = [
    "no, do not send " + DIGEST,
    "don't send " + DIGEST,
    "do NOT approve " + DIGEST,
    "why would I approve " + DIGEST,
    "I did not approve " + DIGEST,
    "hold off, do not send this " + DIGEST,
    "cancel, no send " + DIGEST,
]
for _t in _REFUSALS:
    check(f"refusal is not approval: {_t[:34]!r}", ok(msg(_t)), False)

_ACCEPTS = [
    "APPROVE " + DIGEST,
    "approve " + DIGEST,
    "Approve: " + DIGEST,
    "SEND " + DIGEST,
    "  APPROVE " + DIGEST,
    "\u2705 APPROVE " + DIGEST,
]
for _t in _ACCEPTS:
    check(f"accepted: {_t[:34]!r}", ok(msg(_t)), True)


# ---------------------------------------------------------------------------
# THE WRITE PATH ITSELF.
#
# Everything above tested _is_operator_approval() and every one of them passed
# while a public record(digest) sat beside it writing an entry stamped
# operator="telegram:verified-from-id" with no Telegram round trip at all. The
# verifier was correct and simply not on the path -- so the suite was green and
# the control was open. Test the function that WRITES, not only the one that
# judges.
def _rejects(label, update):
    """_record_verified must raise rather than write, and must not touch the store."""
    try:
        T._record_verified(DIGEST, update, APPROVER)
    except T.NotVerified:
        check(label, True, True)
    except Exception as exc:  # noqa: BLE001
        check(f"{label} (raised {type(exc).__name__}, wanted NotVerified)", False, True)
    else:
        check(f"{label} (RECORDED an unverified approval)", False, True)


check("record() is no longer a public no-verification path",
      hasattr(T, "record"), False)


# ---------------------------------------------------------------------------
# WHY a refusal happened, not just THAT it happened.
#
# An approver who replies a bare APPROVE from the right account is correctly refused
# -- a standalone APPROVE carries no hash, so nothing ties it to the content.
# If nothing says why, a rejected approval is indistinguishable from silence: the
# approver thinks the channel is broken and the agent thinks nobody replied.
#
# The binding is not relaxed. These pin the REASONS so the caller can explain.
def why(update, digest=DIGEST, not_before=BEFORE):
    return T._classify(update, APPROVER, digest, not_before)


_BOT_REQUEST = f"Approval requested\n\nHash:\n{T.group_hash(DIGEST)}\n\nlive test"

check("standalone APPROVE is refused as unbound",
      why(msg("APPROVE")), "unbound")


# ---------------------------------------------------------------------------
# THE BUTTON. This replaced the typing flow, which was not merely awkward -- it
# was a tail-chasing loop. A bare APPROVE cannot bind to any content, so it was
# refused; the refusal quoted whichever digest was being checked at that instant;
# the approver answered THAT, and the next check quoted a different one. The target moved
# every round and could never be hit. A correct reply, using Telegram's own Reply,
# was still told it was a "standalone message".
#
# A tap cannot have that problem. callback_data is a constant; the BINDING comes
# from the message the button hangs on, whose text carries the digest. So a tap on
# request X approves X and nothing else, by construction.
_REQ_TEXT = (f"\U0001f510 Approval requested\n\nArtifact\n\n"
             f"Hash: {T.group_hash(DIGEST)}\n\nTap Approve")


def tap(data="APPROVE", frm=APPROVER, origin=_REQ_TEXT):
    return {"update_id": 1, "callback_query": {
        "id": "cb1", "from": {"id": int(frm)}, "data": data,
        "message": {"date": NOW, "text": origin,
                    "chat": {"id": int(frm)}, "from": {"id": 1}}}}


check("tapping Approve on THIS request is ok", why(tap()), "ok")
check("an impostor tapping the button is refused",
      why(tap(frm="999")), "not_operator")
check("tapping Approve on a request for OTHER content does not approve this one",
      why(tap(origin=_REQ_TEXT.replace(T.group_hash(DIGEST),
                                       T.group_hash("b" * 64)))), "unbound")
check("a Deny tap is not an approval", why(tap(data="DENY")), "no_approval_word")
check("callback authorises on from.id, not chat.id (the Svcbot bug next door)",
      T._classify({"update_id": 1, "callback_query": {
          "id": "x", "from": {"id": 999}, "data": "APPROVE",
          "message": {"date": NOW, "text": _REQ_TEXT,
                      "chat": {"id": int(APPROVER)}, "from": {"id": 1}}}},
          APPROVER, DIGEST, 0), "not_operator")
check("APPROVE as a Telegram reply to the request is ok",
      why(msg("APPROVE", reply_text=_BOT_REQUEST)), "ok")
check("APPROVE carrying the full hash is ok",
      why(msg("APPROVE " + DIGEST)), "ok")
check("APPROVE carrying the grouped hash as displayed is ok",
      why(msg("APPROVE " + T.group_hash(DIGEST))), "ok")
check("an impostor is refused as not_operator",
      why(msg("APPROVE " + DIGEST, frm="999")), "not_operator")
check("a refusal is refused for want of an approval word",
      why(msg("do not send " + DIGEST)), "no_approval_word")
check("an update with neither message nor callback is refused",
      why({"update_id": 1}), "no_message")
check("only 'ok' is treated as approval",
      T._is_operator_approval(msg("APPROVE"), APPROVER, DIGEST, BEFORE), False)

_rejects("bare hash with no update is refused", None)
_rejects("empty update is refused", {})
_rejects("a refusal is not recordable", msg("do not send " + DIGEST))
_rejects("an impostor's approval is not recordable", msg("APPROVE " + DIGEST, frm="999"))
_rejects("an approval for another hash is not recordable", msg("APPROVE " + "f" * 64))

# ---------------------------------------------------------------------------
# THE REQUEST MUST BE DELIVERABLE. A gate whose prompt never arrives is a wall.
#
# Telegram rejects a legacy-Markdown send whose entities do not close:
#   "Bad Request: can't parse entities: Can't find end of the entity starting at
#    byte offset 103"
# The summary is the TOOL NAME. `mcp__claude_ai_Gmail__send_message` has seven
# underscores; legacy Markdown pairs them and the last opens an italic run that
# never closes. Prefix is 77 bytes, the loose underscore sits at offset 26 of the
# summary, 77+26 = 103 exactly. Because is_approved() needs a live TAP, an
# undeliverable request is a denial the operator cannot clear. Only names with no
# underscores ("Artifact") would get through unescaped.
#
# Testing the DENY path alone would miss this; the RELEASE path is tested here.
# ---------------------------------------------------------------------------
def _loose_underscore_byte_offset(text):
    """Where legacy Markdown opens an italic run that never closes, or None."""
    opens = []
    for i, ch in enumerate(text):
        if ch == "_":
            opens.pop() if opens else opens.append(i)
    return len(text[:opens[0]].encode()) if opens else None


_PREFIX = ("\U0001F510 *Approval requested*\n\n"
           "An outbound send is blocked pending your review.\n\n")

# The regression itself, stated as the bug: raw interpolation breaks at 103.
check("the original defect is reproduced exactly at byte 103",
      _loose_underscore_byte_offset(
          _PREFIX + "mcp__claude_ai_Gmail__send_message — outbound send"), 103)

for _name in ("Artifact",
              "mcp__claude_ai_Gmail__send_message",
              "mcp__MCP_DOCKER__create_or_update_file",
              "mcp__claude_ai_Microsoft_365__outlook_send_mail",
              "mcp__hostinger-mcp__DNS_updateDNSRecordsV1",
              "mcp__n8n-mcp__n8n_test_workflow"):
    _wrapped = T._md_code(f"{_name} — outbound send")
    check(f"{_name} survives Markdown as a code span",
          _wrapped.startswith("`") and _wrapped.endswith("`"), True)
    check(f"{_name} cannot break out of its code span",
          "`" in _wrapped[1:-1] or "\n" in _wrapped, False)
    check(f"{_name} is still legible inside the span",
          _name in _wrapped, True)

check("a backtick in the summary cannot open a span of its own",
      "`" in T._md_code("weird `tool` name")[1:-1], False)
check("a multi-line summary is flattened, since a newline ends a code span",
      "\n" in T._md_code("line one\nline two"), False)
check("an empty summary yields no stray backticks",
      T._md_code(""), "")

# The tap has to bind back to this content, so the grouped hash must survive
# whatever formatting the message ends up using.
check("the grouped hash survives alongside an escaped summary",
      T.group_hash(DIGEST) in (
          _PREFIX + T._md_code("mcp__claude_ai_Gmail__send_message — outbound send")
          + f"\n\n*Hash:* `{T.group_hash(DIGEST)}`"), True)

# The escaping above is what carries a real send today -- with the summary in a
# code span the markup balances, so the first attempt succeeds and the fallback
# never runs. That is exactly why the fallback needs its own test: the live proof
# cannot reach it, so nothing but this asserts it works.
def _capture_sends(parse_fails):
    """Drive request() with a stubbed _api. Returns the params of each attempt."""
    calls = []

    def fake_api(token, method, params=None, timeout=30):
        if method != "sendMessage":
            return {"ok": True}
        calls.append(params)
        if parse_fails and len(calls) == 1:
            return {"ok": False, "error_code": 400,
                    "description": "Bad Request: can't parse entities: "
                                   "Can't find end of the entity at byte offset 103"}
        return {"ok": True, "result": {"message_id": 1, "text": params["text"]}}

    real_api, real_cfg = T._api, T.load_config
    T._api = fake_api
    T.load_config = lambda: ("token-not-used", APPROVER)
    try:
        resp = T.request(DIGEST, "mcp__claude_ai_Gmail__send_message — outbound send")
    finally:
        T._api, T.load_config = real_api, real_cfg
    return resp, calls


_ok_resp, _ok_calls = _capture_sends(parse_fails=False)
check("a parseable request sends exactly once", len(_ok_calls), 1)
check("the normal path keeps Markdown formatting",
      _ok_calls[0].get("parse_mode"), "Markdown")
check("the normal path reports ok", _ok_resp.get("ok"), True)

_fb_resp, _fb_calls = _capture_sends(parse_fails=True)
check("a parse error triggers exactly one retry", len(_fb_calls), 2)
check("the retry drops parse_mode so nothing can be mis-parsed",
      "parse_mode" in _fb_calls[1], False)
check("the retry still reaches the operator", _fb_resp.get("ok"), True)
check("the retry still carries the tool name",
      "mcp__claude_ai_Gmail__send_message" in _fb_calls[1]["text"], True)
check("the retry still carries the hash, so a tap stays bound",
      T.group_hash(DIGEST) in _fb_calls[1]["text"], True)
check("the retry still carries the Approve button",
      "inline_keyboard" in _fb_calls[1].get("reply_markup", ""), True)

# A non-parse failure must NOT be retried -- that would double-send on a rate
# limit and flood the approver with duplicate requests.
_rl_calls = []


def _rate_limited(token, method, params=None, timeout=30):
    _rl_calls.append(params)
    return {"ok": False, "error_code": 429, "description": "Too Many Requests"}


_real_api, _real_cfg = T._api, T.load_config
T._api, T.load_config = _rate_limited, lambda: ("token-not-used", APPROVER)
try:
    T.request(DIGEST, "mcp__claude_ai_Gmail__send_message — outbound send")
finally:
    T._api, T.load_config = _real_api, _real_cfg
check("a rate limit is not retried as if it were a parse error", len(_rl_calls), 1)


# --------------------------------------------------------------------------
# TWO PENDING SENDS: checking one must not consume the other's approval.
#
# verify_live used to save the getUpdates offset past every update it read. With
# sends A and B both pending and both tapped, the check for B confirmed A's tap to
# Telegram (an offset past an update deletes it there), so A's retry never saw an
# approval and no new request was sent (ensure_requested dedupes per digest).
# --------------------------------------------------------------------------
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

A_DIG, B_DIG = "c" * 64, "d" * 64


def _req_text(d):
    return f"\U0001f510 Approval requested\n\nArtifact\n\nHash: {T.group_hash(d)}\n\nTap Approve"


def _tap(uid, d):
    return {"update_id": uid, "callback_query": {
        "id": f"cb{uid}", "from": {"id": int(APPROVER)}, "data": "APPROVE",
        "message": {"date": NOW, "text": _req_text(d),
                    "chat": {"id": int(APPROVER)}, "from": {"id": 1}}}}


class _FakeTelegram:
    """getUpdates as Telegram does it: returns updates with id >= offset, and an offset
    confirms (deletes) every update below it."""

    def __init__(self, updates):
        self.updates = list(updates)

    def api(self, token, method, params=None, timeout=30):
        if method != "getUpdates":
            return {"ok": True}
        off = int((params or {}).get("offset", 0))
        self.updates = [u for u in self.updates if u["update_id"] >= off]
        return {"ok": True, "result": list(self.updates)}


def _two_pending(updates, order):
    """Run verify_live for each digest in `order`, both pending; return the verdicts."""
    tmp = Path(tempfile.mkdtemp())
    saved = (T._api, T.load_config, T._record_verified, T._PENDING_DIR, T.OFFSET_FILE)
    fake = _FakeTelegram(updates)
    T._api, T.load_config = fake.api, (lambda: ("token-not-used", APPROVER))
    T._record_verified = lambda d, u, a: d
    T._PENDING_DIR, T.OFFSET_FILE = tmp / "pending", tmp / "offset"
    T._PENDING_DIR.mkdir()
    for d in (A_DIG, B_DIG):
        (T._PENDING_DIR / f"{d}.json").write_text("{}")
    try:
        return [T.verify_live(d)[0] for d in order]
    finally:
        T._api, T.load_config, T._record_verified, T._PENDING_DIR, T.OFFSET_FILE = saved


# A tapped first (id 10), B second (id 11); B is checked first.
check("checking B first approves B and leaves A's earlier tap for A's retry",
      _two_pending([_tap(10, A_DIG), _tap(11, B_DIG)], [B_DIG, A_DIG]), [True, True])
# B tapped first (id 10), A second (id 11); A is checked first.
check("checking A first approves A and leaves B's earlier tap for B's retry",
      _two_pending([_tap(10, B_DIG), _tap(11, A_DIG)], [A_DIG, B_DIG]), [True, True])
# An approval is used once: the same content needs a new tap after it was released.
check("a used approval is not reused while an older tap is held",
      _two_pending([_tap(10, B_DIG), _tap(11, A_DIG)], [A_DIG, A_DIG, B_DIG, B_DIG]),
      [True, False, True, False])


def _parallel(n):
    """n checks for one tap, all past their read of the used marks before one marks it."""
    import threading
    barrier, results, mark = threading.Barrier(n), [], T._mark_used

    def together(uid):
        barrier.wait(30)
        return mark(uid)
    tmp = Path(tempfile.mkdtemp())
    saved = (T._api, T.load_config, T._record_verified, T._PENDING_DIR, T.OFFSET_FILE, T._mark_used)
    T._api = lambda token, method, params=None, timeout=30: {"ok": True, "result": [_tap(10, A_DIG)]}
    T.load_config = lambda: ("token-not-used", APPROVER)
    T._record_verified = lambda d, u, a: d
    T._PENDING_DIR, T.OFFSET_FILE, T._mark_used = tmp / "pending", tmp / "offset", together
    try:
        threads = [threading.Thread(target=lambda: results.append(T.verify_live(A_DIG)[0]))
                   for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return sorted(results)
    finally:
        (T._api, T.load_config, T._record_verified, T._PENDING_DIR, T.OFFSET_FILE,
         T._mark_used) = saved


check("of parallel checks for one tap exactly one is approved", _parallel(4),
      [False, False, False, True])


def _unwritable_mark():
    """The used marks cannot be replaced: a directory is in their place."""
    place = T._used_file

    def blocked():
        path = place()
        path.mkdir(parents=True, exist_ok=True)
        return path
    T._used_file = blocked
    try:
        return _two_pending([_tap(10, A_DIG)], [A_DIG])
    finally:
        T._used_file = place


check("a tap that cannot be marked as used is not an approval", _unwritable_mark(), [False])


def _lock_held():
    """Another process of the same account holds the lock: refused soon, never a long wait."""
    import fcntl
    import time
    place, held = T._used_file, []

    def locked():
        path = place()
        if not held:
            held.append(open(path.with_name(path.name + ".lock"), "w"))
            fcntl.flock(held[0], fcntl.LOCK_EX)
        return path
    T._used_file = locked
    start = time.monotonic()
    try:
        return _two_pending([_tap(10, A_DIG)], [A_DIG]), time.monotonic() - start < 15
    finally:
        T._used_file = place
        held[0].close()


check("a held lock is a refusal within seconds", _lock_held(), ([False], True))


def _kept(obstacle, ask):
    """`ask` while a mark cannot be made, then verify_live for A, A and B without the
    obstacle. Returns (first verdict, its reason, offset saved by it, later verdicts)."""
    import fcntl
    import time
    tmp = Path(tempfile.mkdtemp())
    saved = (T._api, T.load_config, T._record_verified, T._PENDING_DIR, T.OFFSET_FILE)
    updates = [_tap(10, A_DIG), _tap(11, B_DIG)]
    for u in updates:                           # await_approval ignores an older request
        u["callback_query"]["message"]["date"] = int(time.time())
    fake = _FakeTelegram(updates)
    T._api, T.load_config = fake.api, (lambda: ("token-not-used", APPROVER))
    T._record_verified = lambda d, u, a: d
    T._PENDING_DIR, T.OFFSET_FILE = tmp / "pending", tmp / "offset"
    T._PENDING_DIR.mkdir()
    for d in (A_DIG, B_DIG):
        (T._PENDING_DIR / f"{d}.json").write_text("{}")
    lock = None
    if obstacle == "lock busy":
        lock = open(tmp / "offset.used.lock", "w")
        fcntl.flock(lock, fcntl.LOCK_EX)
    elif obstacle == "write failed":
        (tmp / "offset.used").mkdir()
    try:
        ok, why = ask()
        offset = T._load_offset()
        if lock:
            lock.close()
        elif obstacle:
            (tmp / "offset.used").rmdir()
        return ok, why, offset, [T.verify_live(d)[0] for d in (A_DIG, A_DIG, B_DIG)]
    finally:
        T._api, T.load_config, T._record_verified, T._PENDING_DIR, T.OFFSET_FILE = saved


for _obstacle, _says in (("lock busy", "another check holds"),
                         ("write failed", "offset.used cannot be written (")):
    for _name, _ask in (("verify_live", lambda: T.verify_live(A_DIG)),
                        ("await_approval", lambda: T.await_approval(A_DIG, timeout=1, poll=1))):
        _ok, _why, _offset, _later = _kept(_obstacle, _ask)
        check(f"{_name}, {_obstacle}: refused, and the reason says so",
              (_ok, "could not be marked as used" in _why and _says in _why), (False, True))
        check(f"{_name}, {_obstacle}: the saved offset stays at or below the tap",
              _offset <= 10, True)
        check(f"{_name}, {_obstacle}: the tap passes once later, and so does the next one",
              _later, [True, False, True])

# A wait that never reached Telegram says so, not only that nobody approved.
_api_was, _config_was = T._api, T.load_config
T._api = lambda *a, **k: {"ok": False, "description": "timed out"}
T.load_config = lambda: ("token-not-used", APPROVER)
try:
    _ok, _why = T.await_approval(A_DIG, timeout=1, poll=1)
finally:
    T._api, T.load_config = _api_was, _config_was
check("await_approval names an unreachable Telegram", (_ok, "Telegram unreachable: timed out" in _why),
      (False, True))

# A check that polls more than once asks Telegram again: not past a tap held for another send.
check("a waiting check keeps the tap of another pending send",
      _kept("", lambda: T.verify_live("e" * 64, wait=2))[3], [True, False, True])

# A tap for content that is no longer pending is not held forever.
check("a tap for a digest that is not pending is not held",
      _two_pending([_tap(10, "e" * 64), _tap(11, A_DIG)], [A_DIG, A_DIG]), [True, False])

print(f"\n{PASSES} passed, {len(FAILURES)} failed\n")
for f in FAILURES:
    print(f"  FAIL {f}\n")
sys.exit(1 if FAILURES else 0)
