#!/usr/bin/env python3
"""Governance audit-step hook: one hash-chained audit row per step of a session.

Registered in hooks/hooks.json (through hooks/audit_step_run.sh) on UserPromptSubmit, PreToolUse,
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
referenced by its SHA-256; the row's detail records the length of the full original and
the SHA-256 of its redacted text. GOVERNANCE_AUDIT_CONTENT=hash stores no text at all, only those hashes and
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
REDACT_MARGIN = 4096  # characters past the clip point redacted too, so no secret is cut in half
CLIP_MARK = " [... clipped]"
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


# Secret shapes redacted from stored content on top of the built-in restricted patterns
# (governance/lib/memory_governor.py), which classify memory writes and only match a
# keyword standing alone. Audit content is shell commands, env dumps, file bodies, JSON
# tool input and URLs, so a key name is matched inside a longer name (GITHUB_TOKEN,
# DB_PASSWORD) and with quotes around it, and known token formats are matched on their own.
#
# Structured tool input is redacted leaf by leaf on the decoded values (redact_value), never
# on its JSON text, where every quote inside a command or file body would arrive escaped.
#
# Every pattern runs in linear time: names start only at a name boundary (the lookbehind)
# and the name characters around a keyword are bounded, and no pattern nests quantifiers
# over overlapping classes.
_NAME = r"[A-Za-z0-9_.\-]"
_KEYWORDS = (r"(?:passw(?:or)?d|passphrase|secret|token(?![a-z])|api[_\-]?key|apikey|"
             r"private[_\-]?key|access[_\-]?key|credential|cookie)")
# Names that only describe a secret (token_count, cookie_jar, secret_name) are not secrets.
_BENIGN = (r"(?![_\-.]?(?:counts?|types?|len|length|limits?|max|min|budget|usage|names?|"
           r"paths?|files?|urls?|uri|endpoints?|expir[a-z]*|ttl|jar|store|kind|format|"
           r"headers?|fields?|env|var|ids?|index|size)(?![A-Za-z0-9]))")
_SECRET_KEY = (r"(?<![A-Za-z0-9_.\-])" + _NAME + r"{0,40}" + _KEYWORDS + _BENIGN + _NAME
               + r"{0,40}(?![A-Za-z0-9_.\-])")
# Environment-style names ending in _KEY, _PASS, ... (case-sensitive: OPENAI_KEY=, not key=).
_ENV_KEY = r"(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]{0,60}_(?:KEY|PASS|PWD|AUTH|PAT|DSN)(?![A-Za-z0-9_])"
_ANY_KEY = r"(?:(?i:" + _SECRET_KEY + r")|" + _ENV_KEY + r")"
# A dict key whose whole value is a secret: the names above, an environment-style name,
# or a header/field that holds a credential on its own.
_SECRET_NAME = re.compile(r"\A(?:(?i:" + _NAME + r"{0,40}" + _KEYWORDS + _BENIGN + _NAME
                          + r"{0,40})|[A-Z][A-Z0-9_]{0,60}_(?:KEY|PASS|PWD|AUTH|PAT|DSN)|"
                          r"(?i:(?:proxy-)?authorization|pass|passwd|pwd|auth))\Z")
# Values that are plainly not secrets, so "secret: true" or "token == None" stay readable.
_PLAIN_VALUE = r"(?!(?:true|false|null|none|nil|yes|no|on|off|\{\}|\[\])(?![A-Za-z0-9_]))"
_AUDIT_SECRET_PATTERNS = [
    # PEM private key blocks, whole; and one whose end was clipped away, to the end.
    (re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?-----END [A-Z0-9 ]{0,40}"
                r"PRIVATE KEY-----", re.S), REDACTED),
    (re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*", re.S), REDACTED),
    # Credentials in a URL: scheme://user:password@host or scheme://token@host (a plain
    # user such as ssh://git@host is kept).
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,30}://)(?:[^/\s@:\"'<>]{1,256}:[^/\s@\"'<>]{1,512}"
                r"|[A-Za-z0-9_\-]{20,256})@"), r"\1" + REDACTED + "@"),
    # Webhook URLs whose path is the credential.
    (re.compile(r"(?i)(\bhttps?://hooks\.slack\.com/(?:services|workflows|triggers)/)"
                r"[A-Za-z0-9/_\-]+"), r"\1" + REDACTED),
    (re.compile(r"(?i)(\bhttps?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/"
                r"[0-9]{1,30}/)[A-Za-z0-9_\-]+"), r"\1" + REDACTED),
    # .netrc entries.
    (re.compile(r"(\b(?:machine\s+\S{1,256}|default)(?:\s+(?:login|account)\s+\S{1,256}){0,3}"
                r"\s+password\s+)\S+"), r"\1" + REDACTED),
    # Authorization headers, whatever the scheme; a bare bearer token of real length.
    (re.compile(r"(?i)\b((?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?"
                r"(?:(?:bearer|basic|token|digest|apikey)\s+)?)[^\s\"',;]+"), r"\1" + REDACTED),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9\-._~+/]{16,}=*"), r"\1" + REDACTED),
    # Command-line flags: --password X, --client-secret=X, --token X, curl -u user:password,
    # and -p (attached or not) for the tools where it is the password.
    (re.compile(r"(?i)((?<![A-Za-z0-9_\-])--?(?:[a-z0-9]{1,20}-){0,2}(?:password|passwd|pass|"
                r"token|secret|api-?key|access-?key|auth-?token)(?:=|\s+)[\"']?)(?!-)"
                r"[^\s\"';&|]+"), r"\1" + REDACTED),
    (re.compile(r"(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|sshpass)\b"
                r"[^\n;|&]{0,300}?\s-p\s?)(?![\s-])[^\s;|&'\"]+"), r"\1" + REDACTED),
    (re.compile(r"(\b(?:docker|podman|nerdctl|buildah|helm(?:\s+registry)?)\s+login\b"
                r"[^\n;|&]{0,300}?\s-p(?:=|\s+))(?!-)[^\s;|&'\"]+"), r"\1" + REDACTED),
    (re.compile(r"((?<![A-Za-z0-9_\-])(?:-u|--user)(?:=|\s+)[\"']?[^\s:\"']{1,256}:)"
                r"[^\s\"']+"), r"\1" + REDACTED),
    # Token formats with a fixed prefix.
    (re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9_\-]{16,}"), REDACTED),
    (re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), REDACTED),
    (re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"), REDACTED),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"), REDACTED),
    (re.compile(r"\b(?:npm|hf|pypi)_[A-Za-z0-9_\-]{20,}"), REDACTED),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"), REDACTED),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), REDACTED),
    # key = "quoted value" / "key": "value" (the value up to its closing quote).
    (re.compile("(" + _ANY_KEY + r"[\"']?\s*(?:=(?!=)|:)\s*)([\"'])((?:\\.|(?!\2)[^\\])*)\2"),
     r"\1\2" + REDACTED + r"\2"),
    # key=value / key: value, unquoted (to the next space, quote or separator).
    (re.compile("(" + _ANY_KEY + r"[\"']?\s*(?:=(?!=)|:)\s*)(?![\"'\s\\=])" + _PLAIN_VALUE
                + r"[^\s\"',;&}\]]+"), r"\1" + REDACTED),
]


def redact(text: str) -> str:
    """Replace secrets in one string: the audit patterns above, then the built-in
    restricted patterns."""
    from governance.lib.memory_governor import BUILTIN_RESTRICTED_PATTERNS
    for rx, repl in _AUDIT_SECRET_PATTERNS:
        text = rx.sub(repl, text)
    for pattern in BUILTIN_RESTRICTED_PATTERNS:
        text = re.sub(pattern, REDACTED, text, flags=re.IGNORECASE)
    return text


def redact_value(value, budget: int):
    """Redact a decoded tool input or output (str, dict, list, scalar): each string on its
    own, the value of a secret-named key whole. At most ``budget`` characters of string
    content are kept (in the sorted-key order the JSON is written in); the rest becomes
    a clip marker, so the work is bounded however large the value is."""
    left = [max(0, budget)]

    def walk(v):
        if isinstance(v, str):
            if left[0] <= 0:
                return CLIP_MARK if v else v
            part = v[:left[0]]
            left[0] -= len(part)
            return redact(part) + (CLIP_MARK if len(part) < len(v) else "")
        if isinstance(v, dict):
            out = {}
            for k in sorted(v, key=str):
                val = v[k]
                if isinstance(k, str) and _SECRET_NAME.match(k) and \
                        isinstance(val, (str, int, float)) and not isinstance(val, bool) \
                        and val != "":
                    out[k] = REDACTED
                else:
                    out[k] = walk(val)
            return out
        if isinstance(v, (list, tuple)):
            return [walk(x) for x in v]
        return v

    return walk(value)


def content_fields(value):
    """(payload to store or None, detail fields).

    detail: content_bytes (length of the full original as JSON or text), truncated, and
    content_sha256, the SHA-256 of the redacted, clipped text (what is stored; in hash
    mode, what would have been). Never a hash of the original: on the append-only chain it
    could not be erased and would let a guessed secret be confirmed.

    Only the first limit + REDACT_MARGIN characters of content are redacted and kept, so a
    large tool output costs bounded time; a secret cut at that edge is still caught by the
    clipped key-block rule or lies past what is stored.
    """
    if value is None or value == "":
        return None, {"content_sha256": hashlib.sha256(b"").hexdigest(), "content_bytes": 0,
                      "truncated": False}
    limit = _payload_max()
    original = value if isinstance(value, str) else \
        json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    raw_len = len(original.encode("utf-8", "replace"))
    clean = redact_value(value, limit + REDACT_MARGIN)
    if isinstance(clean, str):
        text = clean
    else:
        # Once more over the JSON text with the audit patterns (not the built-in ones,
        # whose \S+ could eat a closing quote): this catches a credential whose name and
        # value sit in different places, such as {"Authorization": "Basic ..."}.
        text = json.dumps(clean, sort_keys=True, ensure_ascii=False, default=str)
        for rx, repl in _AUDIT_SECRET_PATTERNS:
            text = rx.sub(repl, text)
    data = text.encode("utf-8", "replace")
    truncated = raw_len > limit or len(data) > limit or CLIP_MARK in text
    if len(data) > limit:
        text = data[:limit].decode("utf-8", "ignore") + CLIP_MARK
    elif not isinstance(clean, str) and truncated and not text.endswith(CLIP_MARK):
        text = text + CLIP_MARK
    detail = {"content_sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
              "content_bytes": raw_len, "truncated": truncated}
    if _content_mode() == "hash":
        return None, detail
    return text, detail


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
            size = len(value.encode("utf-8", "replace"))
            value = redact(value[:4096])[:1024]
            if key in ("reason", "error", "error_details") and _content_mode() == "hash":
                detail[key + "_bytes"] = size
                detail[key + "_sha256"] = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
                continue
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


# Seconds the hook may spend recording before it answers anyway (the hook timeout is 10).
STEP_BUDGET_S = 6.0


def main() -> None:
    """Record the step in a bounded worker thread, then always answer {}: a busy or broken
    audit store can never hold the hook past its timeout or make it print nothing."""
    import threading

    def work() -> None:
        try:
            raw = sys.stdin.read()
            if raw.strip():
                payload = json.loads(raw)
                if isinstance(payload, dict):
                    record(payload)
        except Exception as exc:  # noqa: BLE001 - observe-only hook: report, never block
            _log_failure("step not recorded (%s: %s)" % (type(exc).__name__, exc))

    worker = threading.Thread(target=work, daemon=True, name="audit-step")
    worker.start()
    worker.join(STEP_BUDGET_S)
    if worker.is_alive():
        _log_failure("step not recorded within %.0fs (audit store busy)" % STEP_BUDGET_S)
    sys.stdout.write(json.dumps({}) + "\n")
    sys.stdout.flush()
    if worker.is_alive():
        os._exit(0)  # do not wait for the stuck write (or the bus's exit-time flush)


if __name__ == "__main__":
    main()
