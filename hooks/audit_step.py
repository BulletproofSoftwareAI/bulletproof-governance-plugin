#!/usr/bin/env python3
"""Governance audit-step hook: one hash-chained audit row per step of a session.

Registered (through hooks/audit_step_run.sh) on UserPromptSubmit, PreToolUse,
PostToolUse, PostToolUseFailure, PermissionDenied, Stop, SubagentStop and StopFailure.
Each call appends one row to the governance audit trail (governance/lib/audit_bus.py,
chained by governance/lib/audit_chain.py) keyed by session_id, build_id and, for tool
steps, tool_use_id:

    UserPromptSubmit             -> prompt
    PreToolUse                   -> tool_call
    PostToolUse                  -> tool_result (outcome info)
    PostToolUseFailure           -> tool_result (outcome error)
    PermissionDenied             -> refusal     (the harness refused the call)
    Stop / SubagentStop          -> stop        (then a checkpoint of the chain)
    StopFailure                  -> stop        (outcome error)

The governance PreToolUse hooks add the decision, refusal and gate_verdict rows for the
same tool_use_id (hooks/pre_tool_check.py, hooks/approval_gate_hook.py).

Free text (the prompt, the tool input, the tool output, the final message) never enters
the chain. It is redacted with the built-in secret patterns, clipped to
GOVERNANCE_AUDIT_PAYLOAD_MAX bytes (default 16384), stored in audit_payloads and
referenced by its SHA-256; the row's detail records the SHA-256 and length of the full
original. GOVERNANCE_AUDIT_CONTENT=hash stores no text at all, only those hashes and
lengths (ignored with a root-owned policy dir, where the agent could set it).

This hook observes only: it always prints {} and exits 0, so it can never block a tool
call. A failure to record is never silent: it goes to stderr and to
<data>/logs/audit-step.log, and the audit bus buffers the event for replay.
Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

_OWN_ROOT = str(Path(__file__).resolve().parent.parent)
PLUGIN_ROOT = Path(_OWN_ROOT if os.environ.get("GOVERNANCE_POLICY_DIR") is not None
                   else os.environ.get("CLAUDE_PLUGIN_ROOT", _OWN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT))

DEFAULT_PAYLOAD_MAX = 16384
CHECKPOINT_EVERY = timedelta(hours=1)
REDACTED = "[REDACTED]"

# hook_event_name -> (event type, outcome, payload field)
EVENTS = {
    "UserPromptSubmit": ("prompt", "info", "prompt"),
    "PreToolUse": ("tool_call", "info", "tool_input"),
    "PostToolUse": ("tool_result", "info", "tool_response"),
    "PostToolUseFailure": ("tool_result", "error", "error"),
    "PermissionDenied": ("refusal", "deny", "tool_input"),
    "Stop": ("stop", "info", "last_assistant_message"),
    "SubagentStop": ("stop", "info", "last_assistant_message"),
    "StopFailure": ("stop", "error", "last_assistant_message"),
}


def _content_mode() -> str:
    if os.environ.get("GOVERNANCE_POLICY_DIR") is not None:
        return "redacted"
    mode = os.environ.get("GOVERNANCE_AUDIT_CONTENT", "redacted").strip().lower()
    return mode if mode in ("redacted", "hash") else "redacted"


def _payload_max() -> int:
    try:
        v = int(os.environ.get("GOVERNANCE_AUDIT_PAYLOAD_MAX", DEFAULT_PAYLOAD_MAX))
    except ValueError:
        v = DEFAULT_PAYLOAD_MAX
    return max(256, min(v, 1 << 20))


def redact(text: str) -> str:
    """Replace every match of the built-in restricted (secret) patterns."""
    from governance.lib.memory_governor import BUILTIN_RESTRICTED_PATTERNS
    for pattern in BUILTIN_RESTRICTED_PATTERNS:
        text = re.sub(pattern, REDACTED, text, flags=re.IGNORECASE)
    return text


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def content_fields(value):
    """(payload to store or None, detail fields describing the full original)."""
    text = _as_text(value)
    raw = text.encode("utf-8", "replace")
    detail = {"content_sha256": hashlib.sha256(raw).hexdigest(), "content_bytes": len(raw)}
    if not text or _content_mode() == "hash":
        detail["truncated"] = False
        return None, detail
    clean = redact(text)
    data = clean.encode("utf-8", "replace")
    limit = _payload_max()
    detail["truncated"] = len(data) > limit
    if detail["truncated"]:
        clean = data[:limit].decode("utf-8", "ignore") + " [... clipped]"
    return clean, detail


def _log_failure(message: str) -> None:
    line = "%s audit_step: %s\n" % (datetime.now(timezone.utc).isoformat(), message)
    try:
        sys.stderr.write("governance: " + line)
    except Exception:
        pass
    try:
        from governance.lib import paths
        d = paths.log_dir()
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "audit-step.log", "a", encoding="utf-8") as fh:
            fh.write(line)
    except Exception:
        pass


def record(payload: dict) -> bool:
    """Append the row for one hook payload. True when a row was emitted."""
    hook = payload.get("hook_event_name")
    if hook not in EVENTS:
        return False
    event_type, outcome, field = EVENTS[hook]

    from governance.lib.audit_bus import EventType
    from governance.lib.paths import hook_agent_id
    from governance.lib.singletons import get_audit_bus, session_id_for

    session_id = session_id_for(payload) or "unknown"
    agent = payload.get("agent_type") if isinstance(payload.get("agent_type"), str) else None
    manifest = {
        "agent_id": agent or hook_agent_id(),
        "audit_session_id": session_id,
        "cwd": payload.get("cwd") if isinstance(payload.get("cwd"), str) else None,
    }
    text, detail = content_fields(payload.get(field))
    detail["hook_event"] = hook
    for key in ("prompt_id", "duration_ms", "is_interrupt", "stop_hook_active", "reason",
                "error", "error_details", "permission_mode"):
        value = payload.get(key)
        if value is None or key == field:
            continue
        if isinstance(value, str):
            value = redact(value)[:1024]
        elif not isinstance(value, (bool, int)):
            continue
        detail[key] = value
    if hook == "PostToolUse":
        resp = payload.get("tool_response")
        detail["is_error"] = bool(isinstance(resp, dict) and resp.get("is_error"))
    elif hook == "PostToolUseFailure":
        detail["is_error"] = True

    bus = get_audit_bus()
    bus.emit(
        EventType(event_type), manifest, outcome=outcome,
        tool_name=payload.get("tool_name") if isinstance(payload.get("tool_name"), str) else None,
        tool_use_id=payload.get("tool_use_id"),
        detail=detail, payload=text,
    )
    if hook in ("Stop", "SubagentStop", "StopFailure") or _checkpoint_due(bus):
        _checkpoint(bus)
    return True


def _checkpoint_due(bus) -> bool:
    from governance.lib import audit_chain
    try:
        conn = bus._get_connection()
        try:
            last = audit_chain.last_checkpoint_time(conn)
        finally:
            conn.close()
    except Exception:
        return False
    if last is None:
        return True
    try:
        then = datetime.strptime(last, audit_chain.TS_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return True
    return datetime.now(timezone.utc) - then >= CHECKPOINT_EVERY


def _checkpoint(bus) -> None:
    from governance.lib import audit_chain
    try:
        conn = bus._get_connection()
        try:
            audit_chain.write_checkpoint(conn)
        finally:
            conn.close()
    except Exception as exc:
        _log_failure("checkpoint not written (%s: %s)" % (type(exc).__name__, exc))


def main() -> None:
    try:
        raw = sys.stdin.read()
        if raw.strip():
            payload = json.loads(raw)
            if isinstance(payload, dict):
                record(payload)
    except Exception as exc:  # noqa: BLE001 - observe-only hook: report, never block
        _log_failure("step not recorded (%s: %s)" % (type(exc).__name__, exc))
    print(json.dumps({}))


if __name__ == "__main__":
    main()
