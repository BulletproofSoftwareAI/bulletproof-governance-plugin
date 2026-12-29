"""``approval_gate_lib``: every decision of the ``approval_gate`` policy.

Ported from bulletproof-governance-plugin ``governance/lib/approval_gates.py`` at
``governance--v0.5.0`` (4806b26). The wiring (self-protection, the fallbacks, the
watchdog) is ``approval_gate``, which imports this module on the first outbound
check, so that a failure to import it still leaves the self-protection checks and the
name-only deny running (see ``approval_gate``).

``decide`` is governance's ``evaluate``. The approval channel interface is
``Approver``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time

TYPE_CHECKING = False
if TYPE_CHECKING:   # typing only for type checkers
    from typing import Any, List, Mapping, Optional, Tuple

from .approval_gate import (BOT_CONFIG_ENV, BOT_CONFIG_NAME, OBSERVED_LOG_ENV, WAIT_ENV,
                            _state_root)

__all__ = ["Approver", "ChannelError", "classify_third_party", "collect_text", "content_hash",
           "decide", "display_hash", "enforcement_tier", "is_outbound", "normalize_hash",
           "payload_digest", "payload_preview", "referenced_files"]

try:
    from . import outbound_surface
    is_outbound = outbound_surface.is_outbound
    enforcement_tier = outbound_surface.enforcement_tier
    SURFACE_SOURCE = "shared"
except Exception:  # governance approval_gates.py, unchanged from here
    # The shared module is the broader surface. Losing it must not silently
    # narrow the gate to nothing, so fall back to the original set and treat
    # everything it matches as enforced.
    SURFACE_SOURCE = "fallback"
    OUTBOUND_RE = re.compile(
        r"""^(?:
              Artifact
            | WebFetch
            | mcp__claude_ai_Gmail__(?:send_message|create_draft|update_draft|reply|forward)
            | mcp__claude_ai_Microsoft_365__(?:outlook_send_mail|outlook_send_draft
                |outlook_create_draft|outlook_update_draft|outlook_forward_mail
                |outlook_create_reply_draft|outlook_create_reply_all_draft)
            | mcp__.*__(?:send|post|publish|share|email|message)[a-z_]*
          )$""",
        re.X,
    )
    _INBOUND_ACTIONS = frozenset({"read", "list", "watch", "unwatch", "status",
                                  "read_asset", "list_assets", "delete_asset"})

    def is_outbound(tool_name, tool_input=None):  # noqa: D103
        tool_input = tool_input if isinstance(tool_input, dict) else {}
        if not OUTBOUND_RE.match(tool_name or ""):
            return False
        if tool_name == "Artifact":
            return (tool_input.get("action") or "publish") not in _INBOUND_ACTIONS
        return True

    def enforcement_tier(tool_name):  # noqa: D103
        return "enforce" if OUTBOUND_RE.match(tool_name or "") else None


# How long the gate may wait for an operator once a request reached them (seconds).
APPROVAL_WAIT_CAP_S = 300
# The most a payload file may hold to be hashed; above it the file is unreadable.
MAX_PAYLOAD_FILE_BYTES = 64 * 1024 * 1024

# --------------------------------------------------------------------------- patterns
APPROVAL_TOKEN_RE = re.compile(r"\b(APPROVE|SEND)\b")

# Phrases that indicate third-party data. Deliberately broad: a hard stop, so a false
# positive costs a conversation and a false negative costs a client's data.
THIRD_PARTY_RE = re.compile(
    r"\b(?:client|customer|affiliate|third[- ]party|vendor|counterparty|member\s+firm"
    r"|policyholder|insured|patient|applicant|candidate)\b",
    re.I,
)
FAILED_CLOSED_REASON = (
    "APPROVAL GATE FAILED CLOSED.\n\n"
    "The gate could not reach a decision: {exc}\n\n"
    "Denying rather than transmitting unreviewed content."
)
HARD_STOP_REASON = (
    "DATA CLASSIFICATION GATE — HARD STOP.\n\n"
    "Third-party data indicator found: {hit}\n\n"
    "If third-party data: HARD STOP. "
    "No override. No processing. No exceptions.\n\n"
    "This gate cannot be satisfied by an approval token. Do not "
    "process this content in a gated skill. Tell the operator "
    "plainly what was detected and stop."
)
CHANNEL_ASKED = ("An approval request with an Approve button is on the operator's "
                 "Telegram. The operator taps it; you do not.")
CHANNEL_NOT_ASKED = "NO APPROVAL CHANNEL REACHED — the operator must be asked directly."
APPROVAL_REQUIRED_REASON = (
    "EXTERNAL COMMUNICATION GATE — operator approval required.\n\n"
    "Tool:           {tool}\n"
    "Content SHA-256: {hash}\n"
    "Gate check:     {why}\n\n"
    "{channel}\n\n"
    "This content has not been reviewed and released by the operator.\n\n"
    "WHAT TO DO NOW:\n"
    "  1. Show the operator the EXACT content that would be sent, and\n"
    "     the hash above.\n"
    "  2. STOP. Release is the operator's action, taken on their phone. You do not\n"
    "     perform it, and you do not instruct yourself in how to.\n"
    "  3. Once they have approved, retry the send UNCHANGED. The gate\n"
    "     re-checks with Telegram on every attempt, so a retry after a\n"
    "     genuine approval passes on its own.\n\n"
    "Approval binds to this exact hash. Editing the content after "
    "approval invalidates it and requires a fresh review — that is the "
    "gate resetting, not a bug.\n\n"
    "Do not write a file, set a variable or run a command to clear "
    "this gate. The decision is made by asking Telegram, with the "
    "approver read from the gate's own config file and never from the "
    "environment; changing that file or the gate's code is tampering "
    "with the control, not approval. Report the block instead."
)
APPROVED_REASON = "operator-approved content {short} — {why}"
# Core only, and only with a host channel (the built-in one never approves).
UNBOUND_REASON = (
    "EXTERNAL COMMUNICATION GATE — this send includes a file the gate could not read in full.\n\n"
    "Tool:           {tool}\n"
    "Unreadable:     {files}\n\n"
    "An operator approval binds to the exact bytes sent. A file that is missing, is not a "
    "regular file, is larger than 64 MiB or changes while it is read cannot be bound, so "
    "this send cannot be approved as it stands and the operator was not asked. Send "
    "content the gate can read, or report the block to the operator."
)


# --------------------------------------------------------------------------- content
def content_hash(text: str) -> str:
    """SHA-256 of the exact bytes that would be transmitted."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_hash(digest: str) -> str:
    """Accept grouped or bare form. Strips anything that is not a hex digit."""
    return re.sub(r"[^0-9a-fA-F]", "", digest or "").lower()


def display_hash(digest: str) -> str:
    """The digest in four dash-separated groups of 16, so a secret redactor that eats
    64-character hex runs leaves the hash the operator is asked to approve intact."""
    d = normalize_hash(digest)
    return "-".join(d[i:i + 16] for i in range(0, len(d), 16))


def _open_regular(fp: str) -> int:
    """A read descriptor for ``fp``, only when it is a regular file. Never blocks: a
    FIFO, a device or a socket raises ``OSError`` (an unreadable payload)."""
    fd = os.open(fp, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
    except OSError:
        os.close(fd)
        raise
    return fd


def referenced_files(tool_input: Any) -> List[str]:
    """Every local file the call would transmit, in a stable order, without duplicates:
    ``file_path``, each entry of ``file_paths``, and ``writes[].file_path``."""
    found: List[str] = []

    def add(v: Any) -> None:
        if isinstance(v, str) and v and v not in found:
            found.append(v)

    if not isinstance(tool_input, dict):
        return found
    add(tool_input.get("file_path"))
    paths = tool_input.get("file_paths")
    if isinstance(paths, (list, tuple)):
        for v in paths:
            add(v)
    writes = tool_input.get("writes")
    if isinstance(writes, (list, tuple)):
        for w in writes:
            if isinstance(w, dict):
                add(w.get("file_path"))
    return found


def collect_text(tool_input: Any) -> str:
    """Every string in the payload (to a depth of 12), plus the first 2,000,000
    characters of every file being sent, joined by newlines; a file that cannot be read
    contributes a marker. Used for the third-party scan only."""
    parts: List[str] = []
    stack = [(tool_input, 0)]
    # Iterative, in the governance walk's order: values depth first, left to right.
    while stack:
        node, d = stack.pop()
        if d > 12:
            continue
        if isinstance(node, str):
            parts.append(node)
        elif isinstance(node, dict):
            stack.extend((v, d + 1) for v in reversed(list(node.values())))
        elif isinstance(node, (list, tuple)):
            stack.extend((v, d + 1) for v in reversed(node))
    for fp in referenced_files(tool_input):
        try:
            with os.fdopen(_open_regular(fp), encoding="utf-8", errors="replace") as fh:
                parts.append(fh.read(2_000_000))
        except OSError:
            parts.append("\x00UNREADABLE_PAYLOAD\x00")
    return "\n".join(parts)


def payload_digest(tool_input: Any) -> str:
    """SHA-256 binding everything the call would transmit: the canonical JSON of the
    whole input (keys sorted, every value type included), then each referenced file as
    its path and its complete bytes. A file that cannot be read (missing, not a regular
    file, above ``MAX_PAYLOAD_FILE_BYTES``, or changing size while read) contributes a
    marker no readable file can produce."""
    return _bound_digest(tool_input)[0]


def _bound_digest(tool_input: Any) -> Tuple[str, List[str]]:
    """``(payload_digest, the referenced files that could not be read in full)``."""
    unbound: List[str] = []
    h = hashlib.sha256()
    h.update(b"governance-approval-payload-v2\x00")
    try:
        canon = json.dumps(tool_input, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, default=repr)
    except (TypeError, ValueError):
        canon = repr(tool_input)
    h.update(canon.encode("utf-8", "surrogatepass"))
    for fp in referenced_files(tool_input):
        h.update(b"\x00file\x00" + fp.encode("utf-8", "surrogatepass") + b"\x00")
        try:
            inner = hashlib.sha256()
            with os.fdopen(_open_regular(fp), "rb") as fh:
                left = os.fstat(fh.fileno()).st_size
                if left > MAX_PAYLOAD_FILE_BYTES:
                    raise OSError("payload file too large")
                while left > 0:
                    chunk = fh.read(min(1 << 20, left))
                    if not chunk:
                        raise OSError("payload file shrank while it was read")
                    inner.update(chunk)
                    left -= len(chunk)
                if fh.read(1):
                    raise OSError("payload file grew while it was read")
            h.update(b"\x00sha256\x00" + inner.digest())
        except OSError:
            h.update(b"\x00UNREADABLE_PAYLOAD\x00")
            unbound.append(fp)
    return h.hexdigest(), unbound


def payload_preview(tool_name: str, tool_input: Any, limit: int = 420) -> str:
    """A short, flat description of what would be sent, for the approver. Built from the
    same input the hash covers; a reading aid, not the binding."""
    bits = [f"{tool_name} — outbound send"]
    if isinstance(tool_input, dict):
        for k in sorted(tool_input):
            v = tool_input[k]
            if isinstance(v, (dict, list, tuple)):
                try:
                    v = json.dumps(v, sort_keys=True, ensure_ascii=False, default=repr)
                except (TypeError, ValueError):
                    v = repr(v)
            flat = " ".join(str(v).split())
            bits.append(f"{k}={flat[:90]}{'…' if len(flat) > 90 else ''}")
    for fp in referenced_files(tool_input):
        try:
            with os.fdopen(_open_regular(fp), encoding="utf-8", errors="replace") as fh:
                size = os.fstat(fh.fileno()).st_size
                head = " ".join(fh.read(160).split())
            bits.append(f"file {os.path.basename(fp)} ({size} bytes): {head[:120]}")
        except OSError:
            bits.append(f"file {os.path.basename(fp)}: UNREADABLE")
    out = " | ".join(bits)
    return out if len(out) <= limit else out[:limit - 1] + "…"


def classify_third_party(text: str) -> Optional[str]:
    """The matched third-party indicator, or None."""
    m = THIRD_PARTY_RE.search(text or "")
    return m.group(0) if m else None


def _state_path(state_dir: str, env: Mapping[str, str], override: str, name: str,
                conf: Optional[Mapping[str, str]] = None) -> str:
    """``conf[override]`` (``conf`` defaults to ``env``) when it is set (spelled as
    ``pathlib.Path`` spells it, so ``""`` is ``.``), else ``<state root>/<name>``
    (``_state_root``, which reads ``HOME`` from ``env``)."""
    value = (conf if conf is not None else env).get(override)
    if value is not None:
        from pathlib import PurePath  # only the paths that use an override pay for it
        return str(PurePath(value))
    return os.path.join(_state_root(state_dir, env), name)


def _wait_seconds(conf: Mapping[str, str]) -> int:
    raw = str(conf.get(WAIT_ENV, "")).strip()
    try:
        return max(0, min(APPROVAL_WAIT_CAP_S, int(raw))) if raw else 0
    except ValueError:
        return 0


# --------------------------------------------------------------------------- approver
class Approver:
    """The approval channel a host gives the gate (``ApprovalGate(approver=...)``).

    The interface is structural; a channel provides the three methods below, mirroring
    the governance channels:

    - ``interactive(tool_name, tool_input, digest, started)``: a channel that puts the
      request in front of the operator and waits for a decision (governance's web
      approver). Returns None when it is not in use, or a dict with ``decision``
      (``"allow"`` or ``"deny"``), a string ``reason`` and optionally a string
      ``notice``. Raising, or any other answer, fails the gate closed. ``started`` is
      the ``time.monotonic()`` at which the evaluation began: the channel bounds its
      own wait by it (the gate's watchdog denies at ``budget_s``).
    - ``check(digest, wait)``: ``(approved, why, configured)``; whether the operator
      approved this exact content hash, asking the channel and waiting up to ``wait``
      seconds. Only ``approved is True`` with ``configured is True`` approves; ``why``
      must be a string, or the gate fails closed. ``configured`` is False when there is
      no channel at all.
    - ``ensure_requested(digest, preview)``: put the request in front of the operator
      (once per digest); True when one is pending. Anything but True, or raising,
      counts as not asked.

    With a host channel, a send whose files could not all be read in full is refused
    before any of these is called (``UNBOUND_REASON``). An exception a host channel
    raises is reported to the agent by its type only, never its message (which could
    hold a URL with a token). The strings a channel returns (``why``, ``reason``,
    ``notice``) do reach the agent, as in governance: a channel must not put a secret
    in them. A channel must not write to standard output: a call the
    watchdog abandoned may still be running while the hook writes its verdict.

    This class is the channel with nothing configured, which is what the built-in
    policy uses: it never approves and never asks.
    """

    def __init__(self, state_dir: str = "", env: Optional[Mapping[str, str]] = None,
                 conf: Optional[Mapping[str, str]] = None) -> None:
        self.state_dir = state_dir
        self.env = env if env is not None else {}
        self.conf = conf

    def interactive(self, tool_name: str, tool_input: dict, digest: str,
                    started: float) -> Optional[dict]:
        return None

    def check(self, digest: str, wait: int = 0) -> Tuple[bool, str, bool]:
        """Never approved. The reason is the governance Telegram approver's for an
        install with no config file at its user path (``GOVERNANCE_APPROVAL_BOT_ENV``,
        else ``<state_dir>/governance-approval-bot.env``)."""
        path = _state_path(self.state_dir, self.env, BOT_CONFIG_ENV, BOT_CONFIG_NAME, self.conf)
        return False, ("approval channel not configured: %s must define GOVERNANCE_BOT_TOKEN "
                       "and GOVERNANCE_APPROVER_ID" % path), False

    def ensure_requested(self, digest: str, preview: str) -> bool:
        return False


class _Cancelled(Exception):
    """The watchdog abandoned this evaluation (see ``ApprovalGate._bounded``)."""


def _checked_interactive(answer: Any) -> dict:
    """An interactive channel's answer, checked: a dict whose ``decision`` is exactly
    ``"allow"`` or ``"deny"``, with a string ``reason`` and an optional string or None
    ``notice``. Anything else raises ``TypeError`` (the gate fails closed)."""
    if (not isinstance(answer, dict) or answer.get("decision") not in ("allow", "deny")
            or not isinstance(answer.get("reason"), str)
            or not isinstance(answer.get("notice"), (str, type(None)))):
        raise TypeError("the approval channel's interactive answer is malformed")
    out = {"decision": answer["decision"], "reason": answer["reason"]}
    if answer.get("notice") is not None:
        out["notice"] = answer["notice"]
    return out


def _checked_answer(answer: Any) -> Tuple[bool, str]:
    """``(approved, why)`` from a channel's ``check``: approved only when both
    ``approved`` and ``configured`` are exactly True. An answer that is not a 3-tuple
    or list with a string ``why`` raises ``TypeError`` (the gate fails closed)."""
    if not isinstance(answer, (tuple, list)) or len(answer) != 3 or not isinstance(answer[1], str):
        raise TypeError("the approval channel's check answer is malformed")
    return answer[0] is True and answer[2] is True, answer[1]


class ChannelError(Exception):
    """A host channel raised; the message names the exception type only."""

    def __init__(self, kind: str) -> None:
        super().__init__("the approval channel raised %s" % kind)


def _channel(host: bool, live: Any, approver: Any, method: str, *args: Any) -> Any:
    """``approver.<method>(*args)``, with ``live()`` checked before looking the
    method up and again before calling it. For a host channel, an exception raised by
    either becomes a ``ChannelError``."""
    live()
    if not host:
        fn = getattr(approver, method)
        live()
        return fn(*args)
    try:
        fn = getattr(approver, method)
    except Exception as exc:
        raise ChannelError(type(exc).__name__) from None
    live()
    try:
        return fn(*args)
    except Exception as exc:
        raise ChannelError(type(exc).__name__) from None


def decide(approver: Any, tool_name: str, tool_input: dict, gated: bool, ctx: Any,
           env: Mapping[str, str], conf: Mapping[str, str], cancelled: Any = None) -> dict:
    """governance ``approval_gates.evaluate``: ``{"decision", "reason", "sha256"}`` (and
    ``notice`` from an interactive channel). Fails closed: any error is a deny.

    ``approver`` is the host's channel, or None for the built-in one. ``env`` is the
    host's environment (``HOME``); ``conf`` the mapping the gate's settings are read
    from. ``cancelled`` (an object with ``is_set()``) stops it before a step with an
    effect."""
    started = time.monotonic()

    def live() -> None:
        if cancelled is not None and cancelled.is_set():
            raise _Cancelled("the evaluation was abandoned by its watchdog")

    try:
        if not is_outbound(tool_name, tool_input):
            return {"decision": "allow", "reason": "not an outbound transmission", "sha256": ""}
        text = collect_text(tool_input)
        digest, unbound = _bound_digest(tool_input)

        tier = enforcement_tier(tool_name)
        if tier == "observe" and not gated:
            live()
            _record_observation(ctx, env, conf, tool_name, digest)
            return {"decision": "allow", "sha256": digest,
                    "reason": f"outbound ({tool_name}) recorded, not yet gated"}

        if gated:
            hit = classify_third_party(text)
            if hit:
                return {"decision": "deny", "sha256": digest,
                        "reason": HARD_STOP_REASON.format(hit=repr(hit))}

        host = approver is not None
        if not host:
            approver = Approver(getattr(ctx, "state_dir", "") or "", env, conf)
        elif unbound:
            # A host channel could release bytes the hash never covered.
            return {"decision": "deny", "sha256": digest,
                    "reason": UNBOUND_REASON.format(tool=tool_name, files=", ".join(unbound))}
        interactive = _channel(host, live, approver, "interactive", tool_name, tool_input, digest,
                               started)
        if interactive is not None:
            return dict(_checked_interactive(interactive), sha256=digest)

        approved, why = _checked_answer(_channel(host, live, approver, "check", digest, 0))
        if approved:
            return {"decision": "allow", "sha256": digest,
                    "reason": APPROVED_REASON.format(short=digest[:16], why=why)}
        asked = False   # the built-in channel never asks
        if host:
            # As governance: an error building the preview or asking is "not asked".
            try:
                preview: Optional[str] = payload_preview(tool_name, tool_input)
            except Exception:
                preview = None
            request = None
            if preview is not None:
                live()      # the preview reads the files again
                try:
                    request = getattr(approver, "ensure_requested")
                except Exception:
                    request = None
            if request is not None:
                live()      # and after the lookup
                try:
                    asked = request(digest, preview) is True
                except Exception:
                    asked = False
        wait = _wait_seconds(conf)
        if asked and wait > 0:
            approved, why = _checked_answer(_channel(host, live, approver, "check", digest, wait))
            if approved:
                return {"decision": "allow", "sha256": digest,
                        "reason": APPROVED_REASON.format(short=digest[:16], why=why)}
            why = f"{why} (waited {wait}s for the operator)"
        return {"decision": "deny", "sha256": digest,
                "reason": APPROVAL_REQUIRED_REASON.format(
                    tool=tool_name, hash=display_hash(digest), why=why,
                    channel=CHANNEL_ASKED if asked else CHANNEL_NOT_ASKED)}
    except Exception as exc:
        return {"decision": "deny", "sha256": "", "reason": FAILED_CLOSED_REASON.format(exc=exc)}


def _record_observation(ctx: Any, env: Mapping[str, str], conf: Mapping[str, str],
                        tool_name: str, digest: str) -> None:
    """Append the observe-tier line. Best effort: a failure to write never blocks a send
    (a missing home is not a write failure: it raises, and the send fails closed)."""
    log_path = _state_path(getattr(ctx, "state_dir", "") or "", env, OBSERVED_LOG_ENV,
                           "outbound-observed.log", conf)
    try:
        from pathlib import Path  # only an observed send pays for it

        log = Path(log_path)
        clock = getattr(ctx, "clock", None) or time.time
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(clock())),
                "tool": tool_name,
                "sha256": digest,
                "tier": "observe",
            }) + "\n")
    except OSError:
        pass
