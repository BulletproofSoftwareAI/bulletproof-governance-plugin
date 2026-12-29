"""``session_collision_guard``: catch a session writing a file that another session has
changed since it was read.

Ported from bulletproof-governance-plugin ``guards/session_collision_guard.py`` at
governance 0.6.0 (``bd47bdf``).
The two detections, the state files and their formats, the pruning, the trimming and
every message are that guard's, unchanged; tests/golden/claude_code/session_collision_guard
replays the guard's recorded outputs and state through this policy
(``tools/session_collision_golden.py``).

WHY. Several agent sessions often run on one machine and edit the same files with no
locking. A session reads a file, another session rewrites it, and the first session's
edit then silently reverts the other's work; or two sessions converge on one file.

WHAT IT DETECTS, on a ``pre_tool`` event for a ``file_write`` or ``file_edit`` tool:

  1. STALE READ. This session read or wrote the file (a ``post_tool`` event for a
     ``file_read``, ``file_write`` or ``file_edit`` tool recorded its mtime and size), the
     file has changed since, and this session is now writing it. Without the write tools
     the session's own second edit of a file it had read would count as somebody else's.
  2. CONCURRENT WRITER. A different session wrote this exact path within the
     collision window.

Every write is recorded, so other sessions can see it. A write with a finding is
recorded in a shadow log. When enforcing, it is a ``deny``; otherwise (the default) it
is allowed and only logged, so the fire rate can be measured before arming it.

FAILS OPEN, DELIBERATELY. This is a correctness aid, not a security control: an error
that stops the check (no state directory, a state file that cannot be read, a malformed
record) allows the call silently, as the guard does. Once a finding is made, a failure
to record the write or the shadow row does not drop it: when enforcing, the call is
still denied, as the guard does.

LIMITS, the same in the guard.

  - A change is seen by the file's size and modification time only. One that leaves both
    as they were is not seen.
  - A finished write is recorded as the file is when the ``post_tool`` event is handled. A
    change somebody else made after this session's pre-write check and before that moment
    counts as seen, also when an edit kept it.
  - A record older than six hours is dropped when the session records another read or
    write. A later change of that file can go unnoticed.
  - Two events of one session handled at the same time can lose one of the two records.
    Session ids that differ only in characters outside ``A-Za-z0-9_-``, or after the first
    64, share one record. In both cases a stale read can go unnoticed.
  - A file reached by two spellings of its path (a link) has two records, so a session that
    writes it by both can be told its own write was somebody else's.
  - The refusal says "you read this file" also when this session only wrote it.
  - A session that writes the guard's own state files can be refused its next write there.
  - A host that sends no ``post_tool`` events (the LangGraph and OpenAI Agents adapters send
    none) gets the concurrent-writer check only.

CONFIGURATION, from ``ctx.env`` (the hook's environment on Claude Code, so the
guard's environment variables keep their meaning):

    SESSION_COLLISION_ENFORCE=1      deny instead of shadow-logging
    SESSION_COLLISION_STATE=<dir>    state directory
    SESSION_COLLISION_WINDOW_S=<n>   concurrent-writer window in seconds (default 900)

TRUST. These variables are the guard's own configuration and keep its meaning, so a
project whose settings can set the hook's environment can choose the state directory
(the policy creates it and writes its logs there) and turn enforcement on. That is the
guard's behaviour, kept for parity, and acceptable for a correctness aid that is not
armed by default; it must not be copied into a security control (``PolicyContext``).

Without ``SESSION_COLLISION_STATE`` the state lives in ``<ctx.state_dir>/session-collision``.
On Claude Code the hook passes ``<home>/.claude/state``, which gives the guard's default,
``~/.claude/state/session-collision``. A host that passes no state directory and no
``SESSION_COLLISION_STATE`` gets no state, and the policy allows everything.

The time comes from ``ctx.clock`` (``time.time`` by default) and the file system is read
and written directly, as the guard does. The governance guard's ``--report`` command
(the measured fire rate) reads the same files and stays in governance.

REGISTRATION. Both halves are needed, and the hook is told which event it runs on
(the guard read ``hook_event_name`` from the payload instead)::

    PostToolUse  matcher "Read|Write|Edit|MultiEdit|NotebookEdit" -> claude_code_hook.py session_collision_guard --hook-event PostToolUse
    PreToolUse   matcher "Write|Edit|MultiEdit|NotebookEdit"      -> claude_code_hook.py session_collision_guard

On Claude Code the file target is ``tool_input.file_path``, else ``notebook_path``; the
``file_read`` category is Claude Code's ``Read`` and the write categories are exactly the
guard's Write, Edit, MultiEdit and NotebookEdit.

Differences from the guard, none reachable with Claude Code's payloads (which always
carry a string session id) on its registered events with an ordinary state directory:

- Session ids: the Claude Code adapter carries an integer id as its decimal string and
  an absent, null, empty or other non-string id as ``""``, recorded here as null. The
  guard kept the payload's value as it was: ``7`` and ``"7"`` were two sessions (here
  one, so a concurrent-writer finding between them is not made), ``0`` was "unknown"
  (here ``"0"``), and ``""`` was recorded as ``""`` (so ``""`` and absent were two
  sessions; here one).
- A state file that is a symbolic link is not written through (``O_NOFOLLOW``, where
  the platform has it): that write fails, which the guard's own error handling already
  covers. Stricter. A state directory that is itself a link is followed, as the guard
  follows it.
- The state directory is created only when the policy runs: on its two registered
  events, not on another hook event or a payload the hook cannot parse (the guard
  created it first thing on every run).

Two effects of the host process rather than of the logic, the same for any port:

- A writes-log row nested within a few levels of the interpreter's recursion limit
  (about 1000 deep on CPython 3.9 to 3.11) parses or raises RecursionError depending on
  how deep the caller's stack already is. The hook calls the scan a few frames deeper
  than the guard's script did (and the guard's own answer depends on how it is
  launched), so at that one depth the policy can fail open where the guard read on.
  Only a hand-made row is nested at all. Likewise a thread with a very small native
  stack, or an interpreter built with a C recursion limit of a few hundred levels, can
  fail on a nested row that parses elsewhere; the policy parses only a subset of the
  rows the guard parsed (see ``_nesting_is_safe``), never more deeply, so there it can
  read on where the guard failed open.
- The writes log is read in one go, then scanned. A row another session appends while
  the scan runs is seen only if it lands before that read; the guard read line by line,
  so its window was as long as its scan. Every outcome either can give, the other gives
  for some timing of that append.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time

from ..events import EventKind, ToolCategory
from ..verdict import ALLOW, Decision, Verdict

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, List, Optional, Tuple

__all__ = ["POLICY", "SessionCollisionGuard", "Settings", "settings"]

STATE_SUBDIR = "session-collision"
READ_TTL_S = 6 * 3600             # forget our own reads after 6h
MAX_WRITES_KEPT = 4000
DEFAULT_WINDOW_S = 900
READ_CATEGORIES = frozenset({ToolCategory.FILE_READ})
WRITE_CATEGORIES = frozenset({ToolCategory.FILE_WRITE, ToolCategory.FILE_EDIT})


class Settings:
    """Where the state lives and how the policy acts, read once per call."""

    __slots__ = ("state", "shadow_log", "writes_log", "enforce", "window_s", "clock")

    def __init__(self, state: str, enforce: bool, window_s: int, clock: Any) -> None:
        self.state = state
        self.shadow_log = os.path.join(state, "shadow.jsonl")
        self.writes_log = os.path.join(state, "writes.jsonl")
        self.enforce = enforce
        self.window_s = window_s
        self.clock = clock


def _window_s(raw: Any) -> int:
    try:
        v = int(raw)
        return v if v > 0 else DEFAULT_WINDOW_S
    except (ValueError, TypeError):
        return DEFAULT_WINDOW_S


def settings(ctx: Any) -> Optional[Settings]:
    """The settings ``ctx`` gives, or None when it gives no state directory."""
    env = getattr(ctx, "env", None) or {}
    state = env.get("SESSION_COLLISION_STATE")
    if not state:
        base = getattr(ctx, "state_dir", "") or ""
        if not base:
            return None
        state = os.path.join(base, STATE_SUBDIR)
    clock = getattr(ctx, "clock", None) or time.time
    return Settings(state, env.get("SESSION_COLLISION_ENFORCE", "") == "1",
                    _window_s(env.get("SESSION_COLLISION_WINDOW_S", str(DEFAULT_WINDOW_S))), clock)


def _target(tool_input: Any) -> Optional[str]:
    """The file a tool reads or writes. NotebookEdit names it notebook_path."""
    if not isinstance(tool_input, dict):
        return None
    path = tool_input.get("file_path") or tool_input.get("notebook_path")
    return str(path) if path else None


def _stat(path: str) -> Optional[Dict[str, Any]]:
    try:
        st = os.stat(path)
        return {"mtime": st.st_mtime, "size": st.st_size}
    except OSError:
        return None


def _reads_file(s: Settings, session_id: Any) -> str:
    # The session id comes from the payload: keep it to a safe file-name alphabet.
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", str(session_id or "unknown"))[:64]
    return os.path.join(s.state, "reads-%s.json" % safe)


def _read_text(path: str) -> str:
    with open(path) as fh:
        return fh.read()


# State files are written without following a symlink at their own name: the state
# directory can come from the environment, and a planted link there must not turn a
# log write into a write to some other file. (The governance guard follows links.)
# A new file gives no rights to the group or to others.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _open_nofollow(path: str, flags: int, mode: str) -> Any:
    fd = os.open(path, flags | _NOFOLLOW, 0o600)
    try:
        return os.fdopen(fd, mode)
    except BaseException:
        os.close(fd)
        raise


def _write_text(path: str, text: str) -> None:
    with _open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, "w") as fh:
        fh.write(text)


def _load_reads(s: Settings, session_id: Any) -> dict:
    try:
        data = json.loads(_read_text(_reads_file(s, session_id)))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_reads(s: Settings, session_id: Any, data: dict) -> None:
    now = s.clock()
    pruned = {k: v for k, v in data.items() if now - v.get("at", 0) < READ_TTL_S}
    target = _reads_file(s, session_id)
    tmp = target[: -len(".json")] + ".tmp"
    _write_text(tmp, json.dumps(pruned))
    os.replace(tmp, target)


def _append(path: str, row: dict) -> None:
    # O_APPEND with a single small write is atomic enough for concurrent sessions;
    # this is a log, not a ledger.
    with _open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, "a") as fh:
        fh.write(json.dumps(row) + "\n")


# COST. The writes log holds up to MAX_WRITES_KEPT rows, and every write reads it twice
# (the scan, then the trim) and, at the cap, rewrites it. The guard ran json.loads on
# every row and split the whole log into lines for the trim: 4-5 ms per write at the cap.
# The two functions below give the same answers and write the same bytes with less work:
# the scan parses only the rows that can change its answer (so its cost follows how many
# rows name the file being written, not the log's size), and the trim counts and cuts
# lines with str methods. tests/test_session_collision_guard.py checks both against a
# verbatim copy of the guard's code on generated logs; the golden replay checks the whole
# policy against the guard itself.

# What str.splitlines() breaks a line at, besides "\n". A text-mode read has already
# turned "\r" and "\r\n" into "\n", so "\r" is not in the text.
_OTHER_LINE_BREAKS = ("\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
# A line shorter than this, or with fewer "[" and "{" than this, nests less deeply than
# that, so json.loads recurses fewer levels on it; _nesting_is_safe says whether that is
# short of RecursionError here.
_DEEP = 512
# Room left for what json.loads adds besides the nesting itself: its own frames, the
# error it builds on a malformed line, and C-level calls on the caller's stack that count
# against the limit without a Python frame. A few of each in practice.
_MARGIN = 128


def _nesting_is_safe() -> bool:
    """Whether a line nested fewer than _DEEP levels cannot make json.loads raise
    RecursionError in the scan, so the shortcut may skip it.

    Only json's C scanner is considered: the pure-Python one spends several frames per
    level, so without it the shortcut is off. With it, CPython 3.9 to 3.11 count each
    level against the recursion limit, on top of the frames already on the stack (with
    the default limit of 1000, json.loads at module level fails at 994 levels): the
    shortcut needs _DEEP + _MARGIN of headroom there, counted from the frames above this
    one. CPython 3.12 and later count levels against a separate C limit or the native
    stack, which sys.setrecursionlimit does not move (measured here: about 10000 levels on
    3.12.14 and 3.13.11, over 100000 on 3.14.7), so there this check can only turn the
    shortcut off; debug and WebAssembly builds, whose C limits are low, never take it, and
    a platform or thread with less room than _DEEP levels is a host effect (see the module
    docstring). Nothing is parsed to find out, so no deep parse can exhaust a small thread
    stack; this costs a walk up the frames. When the answer is no, the scan parses every
    line, as the guard did."""
    c_scanner = getattr(json.scanner, "c_make_scanner", None)
    if (c_scanner is None or not isinstance(getattr(json._default_decoder, "scan_once", None), c_scanner)
            or hasattr(sys, "gettotalrefcount") or sys.platform in ("wasi", "emscripten")):
        return False
    try:
        frame = sys._getframe(1)
    except Exception:  # noqa: BLE001 - no _getframe, or an audit hook refused it
        return False
    depth = 0
    while frame is not None:
        depth += 1
        frame = frame.f_back
    return sys.getrecursionlimit() - depth >= _DEEP + _MARGIN


class _LogText:
    """The writes log as the scan read it, so the trim can reuse what the scan counted."""

    __slots__ = ("text", "newlines", "plain")

    def __init__(self, text: str, newlines: int) -> None:
        self.text = text
        self.newlines = newlines
        self.plain = not _other_breaks(text)


def _other_breaks(text: str) -> bool:
    return any(ch in text for ch in _OTHER_LINE_BREAKS)


def _lines_that_can_matter(text: str, lines: List[str], path_str: str) -> List[str]:
    """The lines of ``text`` that can change the scan's answer, in file order.

    The guard ran json.loads on every line. A line only changes the answer when it is a
    JSON object whose "path" is ``path_str``, or when json.loads raises something other
    than ValueError. A line with no backslash has no escapes, so a string in it is the
    text between its quotes: if its "path" is ``path_str``, the line contains
    ``"<path_str>"`` as written. And only a deeply nested line can raise RecursionError.
    So every other line is a line json.loads either rejects with ValueError or reads as
    something the scan skips, exactly as when the guard parsed it. Kept: lines with
    ``"<path_str>"``, lines with a backslash, and long lines with many brackets.

    The lines are found with str.find over the whole text. When they are many (a log
    mostly about this one file), each line is tested instead, which costs less.
    """
    quoted = '"' + path_str + '"'
    most = len(lines) // 16
    picked = {}  # type: Dict[int, str]
    for needle in (quoted, "\\"):
        at = text.find(needle)
        while at != -1:
            if len(picked) > most:
                return [line for line in lines if quoted in line or "\\" in line or _deep(line)]
            start = text.rfind("\n", 0, at) + 1
            end = text.find("\n", at)
            if end == -1:
                end = len(text)
            picked[start] = text[start:end]
            at = text.find(needle, end)
    if lines and max(map(len, lines)) >= _DEEP:
        start = 0
        for line in lines:
            if _deep(line):
                picked[start] = line
            start += len(line) + 1
    return [picked[start] for start in sorted(picked)]


def _deep(line: str) -> bool:
    return len(line) >= _DEEP and line.count("[") + line.count("{") >= _DEEP


def _recent_other_writer(s: Settings, path_str: str,
                         session_id: Any) -> Tuple[Optional[dict], Optional[_LogText]]:
    """The latest write of this path by a DIFFERENT session inside the window, or None;
    and the log as read, or None when it was not read."""
    if not os.path.exists(s.writes_log):
        return None, None
    cutoff = s.clock() - s.window_s
    try:
        # Read as the guard iterated it: text mode, so its lines end at "\n" only.
        text = _read_text(s.writes_log)
    except OSError:
        return None, None
    lines = text.split("\n")
    hit = None
    for line in (_lines_that_can_matter(text, lines, path_str) if _nesting_is_safe() else lines):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or row.get("path") != path_str:
            continue
        if row.get("session") == session_id:
            continue
        if row.get("at", 0) >= cutoff:
            hit = row
    return hit, _LogText(text, len(lines) - 1)


def _trim_writes(s: Settings, before: Optional[_LogText] = None) -> None:
    """Keep the last MAX_WRITES_KEPT lines, as ``"\\n".join(text.splitlines()[-MAX:]) + "\\n"``.

    ``before`` is the log as the scan read it; the log is read again here (other sessions
    append too), and when it still starts with that text only the rest is counted.
    """
    try:
        if not os.path.exists(s.writes_log):
            return
        text = _read_text(s.writes_log)
        if before is not None and text.startswith(before.text):
            tail = text[len(before.text):]
            plain = before.plain and not _other_breaks(tail)
            newlines = before.newlines + tail.count("\n")
        else:
            plain = not _other_breaks(text)
            newlines = text.count("\n")
        if not plain:
            lines = text.splitlines()
            if len(lines) > MAX_WRITES_KEPT:
                _write_text(s.writes_log, "\n".join(lines[-MAX_WRITES_KEPT:]) + "\n")
            return
        # With "\n" the only break, splitlines() gives the "\n"-separated pieces, less a
        # last empty one when the text ends with "\n".
        count = newlines + (1 if text and not text.endswith("\n") else 0)
        if count > MAX_WRITES_KEPT:
            drop = count - MAX_WRITES_KEPT
            kept = text.split("\n", drop)[drop]
            _write_text(s.writes_log, kept if kept.endswith("\n") else kept + "\n")
    except OSError:
        pass


def handle_post(s: Settings, path: Optional[str], session_id: Any) -> None:
    """Record the file as this session last saw or wrote it, so a later write can tell
    whether it moved."""
    if not path:
        return
    st = _stat(path)
    if not st:
        return
    reads = _load_reads(s, session_id)
    reads[path] = dict({"at": s.clock()}, **st)
    _save_reads(s, session_id, reads)


def handle_pre_write(s: Settings, path: Optional[str], session_id: Any,
                     tool_name: Any) -> Optional[List[str]]:
    if not path:
        return None
    findings = []

    # 1. did the file move under us since WE read it?
    seen = _load_reads(s, session_id).get(path)
    now_st = _stat(path)
    if isinstance(seen, dict) and now_st:
        if (abs(now_st["mtime"] - seen.get("mtime", 0)) > 0.001
                or now_st["size"] != seen.get("size")):
            age = int(s.clock() - seen.get("at", 0))
            findings.append(
                f"STALE READ: you read this file {age}s ago and it has CHANGED since "
                f"(size {seen.get('size')} -> {now_st['size']}). Another session, a "
                f"background job or a shell command wrote it. Re-read before writing, or your "
                f"edit silently reverts their work.")

    # 2. is another session working the same path right now?
    other, logged = _recent_other_writer(s, path, session_id)
    if other:
        ago = int(s.clock() - other.get("at", 0))
        findings.append(
            f"CONCURRENT WRITER: session {str(other.get('session'))[:8]} wrote this path "
            f"{ago}s ago. Coordinate with that session before overwriting.")

    # Record our own intent regardless, so other sessions can see us.
    try:
        _append(s.writes_log, {"at": s.clock(), "session": session_id, "path": path,
                               "tool": tool_name})
        _trim_writes(s, logged)
    except OSError:
        pass

    if not findings:
        return None

    row = {"at": s.clock(), "session": session_id, "path": path,
           "tool": tool_name, "findings": findings,
           "mode": "enforce" if s.enforce else "shadow"}
    try:
        _append(s.shadow_log, row)
    except OSError:
        pass
    return findings


def denial_reason(findings: List[str]) -> str:
    return ("SESSION COLLISION GUARD\n\n" + "\n\n".join(findings)
            + "\n\nRe-read the file, reconcile, then write again.")


class SessionCollisionGuard:
    """The policy; see the module docstring."""

    name = "session_collision_guard"
    kinds = frozenset({EventKind.PRE_TOOL, EventKind.POST_TOOL})

    def evaluate(self, event: Any, ctx: Any) -> Verdict:
        if event.kind not in self.kinds:
            return ALLOW
        try:
            s = settings(ctx)
            if s is None:
                return ALLOW
            os.makedirs(s.state, exist_ok=True)
            tool = event.tool
            if tool is None:
                return ALLOW
            session_id = event.session_id or None
            if event.kind == EventKind.POST_TOOL and (
                    tool.category in READ_CATEGORIES or tool.category in WRITE_CATEGORIES):
                handle_post(s, _target(tool.input), session_id)
                return ALLOW
            if event.kind == EventKind.PRE_TOOL and tool.category in WRITE_CATEGORIES:
                findings = handle_pre_write(s, _target(tool.input), session_id, tool.name)
                if findings and s.enforce:
                    return Verdict(Decision.DENY, reason=denial_reason(findings), policy=self.name)
        except Exception:
            return ALLOW  # fail open, deliberately: see the module docstring
        return ALLOW


POLICY = SessionCollisionGuard()
