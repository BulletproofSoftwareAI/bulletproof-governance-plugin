#!/usr/bin/env python3
"""Catch a session writing a file that another session has changed since it was read.

WHY. Several Claude Code sessions often run on one machine and edit the same repos,
plugins and state files with no locking. The failures this produces are quiet: a
session reads a file, another session rewrites it, and the first session's edit then
silently reverts the other's work; or two sessions converge on one file at once.

WHAT IT DETECTS. Not a time heuristic, the thing itself:

  1. STALE READ. This session Read a file, the file has changed since (its mtime or
     size differs from what it was at our Read or our own last write), and this session
     is now writing it.
     "It demonstrably changed underneath you" fires on a 5-second-old read as readily
     as on an hour-old one.
  2. CONCURRENT WRITER. A different session wrote this exact path within the
     collision window (default 15 minutes). Even without a stale read, two sessions
     converging on one file is worth surfacing before the second one lands.

SHADOW BY DEFAULT. It logs what it WOULD have blocked and stays silent. Arm it after
reading the measured fire rate:
    python3 session_collision_guard.py --report
    SESSION_COLLISION_ENFORCE=1     # in the hook environment, once the rate justifies it

FAILS OPEN, DELIBERATELY. This is a correctness aid, not a security control. The
failure it prevents is losing someone's work; blocking every write because the guard
broke would be strictly worse. Every path is wrapped; any error exits 0 silently.

Registration (both halves are needed: the PostToolUse half is what lets the
PreToolUse half say anything):
    PostToolUse  matcher "Read|Write|Edit|MultiEdit|NotebookEdit" -> this script
    PreToolUse   matcher "Write|Edit|MultiEdit|NotebookEdit"      -> this script
Without the write tools in the first matcher, the session's own second edit of a file
counts as somebody else's.

Configuration (environment):
    SESSION_COLLISION_ENFORCE=1      deny instead of shadow-logging
    SESSION_COLLISION_STATE=<dir>    state directory (default ~/.claude/state/session-collision)
    SESSION_COLLISION_WINDOW_S=<n>   concurrent-writer window in seconds (default 900)

Output contract (PreToolUse): a deny decision when enforcing and a collision is found;
otherwise no output (the normal permission flow is left untouched).

BULLETPROOF-CORE. Run as a hook, this file hands the call to the vendored bulletproof-core
policy of the same name (guards/_vendor, loaded pinned by guards/plugin_guard.py), which
makes the same detections and writes the same state files. Two things this guard gained
after the core copied it stay here until the core has them: main() records the session's
own write (PostToolUse of a write tool; the core records reads only), and the STALE READ
sentence is worded as below. main() is also the fallback: it runs, as before, when the core
cannot be loaded (with a note on stderr), for --report, and for any input that is not a
PreToolUse or PostToolUse payload.
"""
import json
import os
import re
import sys
import time
from pathlib import Path

STATE = Path(os.environ.get("SESSION_COLLISION_STATE")
             or Path.home() / ".claude" / "state" / "session-collision")
SHADOW_LOG = STATE / "shadow.jsonl"
WRITES_LOG = STATE / "writes.jsonl"
READ_TTL_S = 6 * 3600             # forget our own reads after 6h
MAX_WRITES_KEPT = 4000
WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")

ENFORCE = os.environ.get("SESSION_COLLISION_ENFORCE", "") == "1"


def _window_s():
    try:
        v = int(os.environ.get("SESSION_COLLISION_WINDOW_S", "900"))
        return v if v > 0 else 900
    except ValueError:
        return 900


COLLISION_WINDOW_S = _window_s()


def _target(tool_input):
    """The file a tool reads or writes. NotebookEdit names it notebook_path."""
    if not isinstance(tool_input, dict):
        return None
    path = tool_input.get("file_path") or tool_input.get("notebook_path")
    return str(path) if path else None


def _stat(path):
    try:
        st = os.stat(path)
        return {"mtime": st.st_mtime, "size": st.st_size}
    except OSError:
        return None


def _reads_file(session_id):
    # session_id comes from the payload: keep it to a safe file-name alphabet.
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", str(session_id or "unknown"))[:64]
    return STATE / f"reads-{safe}.json"


def _load_reads(session_id):
    try:
        data = json.loads(_reads_file(session_id).read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _owner_only(path, flags):
    return os.open(path, flags, 0o600)


def _save_reads(session_id, data):
    now = time.time()
    pruned = {k: v for k, v in data.items() if now - v.get("at", 0) < READ_TTL_S}
    target = _reads_file(session_id)
    tmp = target.with_suffix(".tmp")
    with open(tmp, "w", opener=_owner_only) as fh:
        fh.write(json.dumps(pruned))
    tmp.replace(target)


def _append(path, row):
    # O_APPEND with a single small write is atomic enough for concurrent sessions;
    # this is a log, not a ledger.
    with open(path, "a", opener=_owner_only) as fh:
        fh.write(json.dumps(row) + "\n")


def _recent_other_writer(path_str, session_id):
    """The latest write of this path by a DIFFERENT session inside the window, or None."""
    if not WRITES_LOG.exists():
        return None
    cutoff = time.time() - COLLISION_WINDOW_S
    hit = None
    try:
        with open(WRITES_LOG) as fh:
            for line in fh:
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
    except OSError:
        return None
    return hit


def _trim_writes():
    try:
        if not WRITES_LOG.exists():
            return
        lines = WRITES_LOG.read_text().splitlines()
        if len(lines) > MAX_WRITES_KEPT:
            WRITES_LOG.write_text("\n".join(lines[-MAX_WRITES_KEPT:]) + "\n")
    except OSError:
        pass


def handle_post(payload):
    """Record the file as this session last saw or wrote it, so a later write can tell whether it moved."""
    path = _target(payload.get("tool_input"))
    if not path:
        return
    st = _stat(path)
    if not st:
        return
    sid = payload.get("session_id")
    reads = _load_reads(sid)
    reads[path] = {"at": time.time(), **st}
    _save_reads(sid, reads)


def handle_pre_write(payload):
    path = _target(payload.get("tool_input"))
    if not path:
        return None
    sid = payload.get("session_id")
    findings = []

    # 1. did the file move under us since WE read it?
    seen = _load_reads(sid).get(path)
    now_st = _stat(path)
    if isinstance(seen, dict) and now_st:
        if (abs(now_st["mtime"] - seen.get("mtime", 0)) > 0.001
                or now_st["size"] != seen.get("size")):
            age = int(time.time() - seen.get("at", 0))
            findings.append(
                f"STALE READ: you read this file {age}s ago and it has CHANGED since "
                f"(size {seen.get('size')} -> {now_st['size']}). Another session, a background "
                f"job or a shell command wrote it. Re-read before writing, or your edit silently "
                f"reverts their work.")

    # 2. is another session working the same path right now?
    other = _recent_other_writer(path, sid)
    if other:
        ago = int(time.time() - other.get("at", 0))
        findings.append(
            f"CONCURRENT WRITER: session {str(other.get('session'))[:8]} wrote this path "
            f"{ago}s ago. Coordinate with that session before overwriting.")

    # Record our own intent regardless, so other sessions can see us.
    try:
        _append(WRITES_LOG, {"at": time.time(), "session": sid, "path": path,
                             "tool": payload.get("tool_name")})
        _trim_writes()
    except OSError:
        pass

    if not findings:
        return None

    row = {"at": time.time(), "session": sid, "path": path,
           "tool": payload.get("tool_name"), "findings": findings,
           "mode": "enforce" if ENFORCE else "shadow"}
    try:
        _append(SHADOW_LOG, row)
    except OSError:
        pass
    return findings


def report():
    """Fire rate, so arming is a decision made on evidence."""
    if not SHADOW_LOG.exists():
        print("no shadow observations yet")
        return 0
    rows = []
    for line in SHADOW_LOG.read_text().splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("findings"), list):
            rows.append(row)
    if not rows:
        print("no shadow observations yet")
        return 0
    writes = 0
    if WRITES_LOG.exists():
        with open(WRITES_LOG) as fh:
            writes = sum(1 for _ in fh)
    stale = sum(1 for r in rows if any("STALE READ" in f for f in r["findings"]))
    conc = sum(1 for r in rows if any("CONCURRENT" in f for f in r["findings"]))
    span = max(r.get("at", 0) for r in rows) - min(r.get("at", 0) for r in rows)
    print(f"observations : {len(rows)}  over {span/3600:.1f}h")
    print(f"writes seen  : {writes}")
    if writes:
        print(f"FIRE RATE    : {100.0*len(rows)/writes:.2f}% of writes")
    print(f"  stale read      : {stale}")
    print(f"  concurrent write: {conc}")
    print("\nmost recent:")
    home = str(Path.home())
    for r in rows[-5:]:
        print(f"  {time.strftime('%m-%d %H:%M', time.localtime(r.get('at', 0)))} "
              f"{str(r.get('path', '')).replace(home, '~')}")
        for f in r["findings"]:
            print(f"      {f[:110]}")
    return 0


def main():
    if "--report" in sys.argv:
        return report()
    try:
        STATE.mkdir(parents=True, exist_ok=True)
        payload = json.loads(sys.stdin.read() or "{}")
        if not isinstance(payload, dict):
            return 0
    except Exception:
        return 0

    event = payload.get("hook_event_name") or ""
    tool = payload.get("tool_name") or ""

    try:
        if event == "PostToolUse" and (tool == "Read" or tool in WRITE_TOOLS):
            handle_post(payload)
            return 0
        if event == "PreToolUse" and tool in WRITE_TOOLS:
            findings = handle_pre_write(payload)
            if findings and ENFORCE:
                reason = ("SESSION COLLISION GUARD\n\n" + "\n\n".join(findings)
                          + "\n\nRe-read the file, reconcile, then write again.")
                print(json.dumps({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason}}))
    except Exception:
        return 0  # fail open, deliberately: see the module docstring
    return 0


def _plugin_guard():
    """guards/plugin_guard.py from this file's own directory (never from sys.path)."""
    import importlib.util  # noqa: PLC0415
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "plugin_guard.py")
    spec = importlib.util.spec_from_file_location("_governance_plugin_guard", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stdin_from(raw):
    """A text stdin that gives ``raw`` back, as the one it was read from would have."""
    import io  # noqa: PLC0415
    enc = getattr(sys.stdin, "encoding", None) or "utf-8"
    return io.TextIOWrapper(io.BytesIO(raw), encoding=enc,
                            errors=getattr(sys.stdin, "errors", None) or "strict")


# The core's wording of the STALE READ sentence, and this guard's.
_CORE_SAYS = "Another session or a background job wrote it."
_GUARD_SAYS = "Another session, a background job or a shell command wrote it."


def _word_as_here(policy):
    """Make the loaded core policy log and answer in this guard's words."""
    append, reason = policy._append, policy.denial_reason

    def reworded(findings):
        return [f.replace(_CORE_SAYS, _GUARD_SAYS) for f in findings]

    policy._append = lambda path, row: append(
        path, dict(row, findings=reworded(row["findings"])) if "findings" in row else row)
    policy.denial_reason = lambda findings: reason(reworded(findings))


def decide_with_core():
    """Run the vendored bulletproof-core policy on this hook call: its exit code, or None
    when main() is to run instead (stdin is then put back as it was). The core hook takes
    the event from its argument, this guard from the payload, so the payload's
    hook_event_name is passed on; the session's own finished write and any other input are
    left to main()."""
    try:
        raw = sys.stdin.buffer.read()
    except Exception:  # noqa: BLE001 - main() reads (and fails open) as before
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
        event = payload.get("hook_event_name") if isinstance(payload, dict) else None
        if event == "PostToolUse" and payload.get("tool_name") in WRITE_TOOLS:
            event = None   # the core does not record it
    except Exception:  # noqa: BLE001
        event = None
    if event not in ("PreToolUse", "PostToolUse"):
        sys.stdin = _stdin_from(raw)
        return None
    try:
        hook = _plugin_guard().load_core_hook("session_collision_guard")
        _word_as_here(sys.modules["bulletproof_core.policies.session_collision_guard"])
    except BaseException as exc:  # noqa: BLE001 - a missing, broken or foreign core
        try:
            sys.stderr.write("governance session_collision_guard: the vendored bulletproof-core "
                             "could not be loaded (%s); running this file's own check\n"
                             % type(exc).__name__)
        except Exception:  # noqa: BLE001
            pass
        sys.stdin = _stdin_from(raw)
        return None
    sys.stdin = _stdin_from(raw)
    try:
        return hook.main(["session_collision_guard", "--hook-event", event])
    except BaseException as exc:  # noqa: BLE001 - the core's entry answers for its policies' faults
        try:
            sys.stderr.write("governance session_collision_guard: the vendored bulletproof-core "
                             "did not decide (%s); running this file's own check\n"
                             % type(exc).__name__)
        except Exception:  # noqa: BLE001
            pass
        sys.stdin = _stdin_from(raw)
        return None


if __name__ == "__main__":
    code = None if "--report" in sys.argv else decide_with_core()
    sys.exit(main() if code is None else code)
