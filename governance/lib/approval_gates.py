"""Approval gates — external communication and data classification.

WHY THIS FILE EXISTS
    Skills declared `data-classification-gate` and relied on an approval control
    that no code enforced.

    A documented control that does not exist is worse than an absent one: it is
    trusted. This closes that gap.

THE TWO GATES

  1. EXTERNAL COMMUNICATION — anything leaving the machine (email, artifact,
     webhook, outbound MCP send) must be reviewed by the operator, identified by
     a SHA-256 of its exact content, and released by an explicit APPROVE or SEND
     token. Because approval binds to the CONTENT HASH, editing the output after
     approval invalidates it automatically — requirement 4 of the contract falls
     out of the design rather than needing a separate check.

  2. DATA CLASSIFICATION — third-party/affiliate/client data inside a gated skill
     is a HARD STOP. No override, no token, no exceptions. This gate cannot be
     satisfied; it can only be avoided by not processing that data.

FAILURE POSTURE
    These gates FAIL CLOSED. That is the opposite of the telemetry hooks in this
    codebase, and it is deliberate: a broken redactor loses observability, a
    broken approval gate sends unreviewed content to a third party. If this
    module cannot make a decision, the answer is no.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

APPROVAL_DIR = Path(
    os.environ.get(
        "GOVERNANCE_APPROVAL_DIR",
        str(Path.home() / ".claude" / "state" / "approvals"),
    )
)

# Tools that transmit off this machine.
#
# This comment used to say the set was "kept in sync with the privacy guard's
# OUTBOUND set". It was not. WebFetch was in that one and not this one, and both
# stopped at email and Artifact -- so a GitHub push, a Drive upload, a website
# deploy and a calendar invite were all invisible to both gates. A gate that
# never sees the tool is not a gate.
#
# There is now ONE definition, outbound_surface.py, imported by every consumer. Drift is
# structurally impossible rather than merely asked for. It ships in this plugin's guards/
# directory. An installed copy in ~/.claude/scripts/governance takes precedence ONLY when
# that directory is root-owned (hardened mode, see docs/HARDENED-MODE.md): a root-owned
# copy is harder to tamper with than the bundled one, so it goes ahead of it.
#
# 2026-11-10 review: the shared directory used to be put on sys.path unconditionally and
# first. On an install without hardened mode it is an ordinary user-writable path, so one
# Write of ~/.claude/scripts/governance/outbound_surface.py (is_outbound = always False)
# switched this gate off for every tool, and a planted telegram_approval.py there became
# the approver. A directory the governed account can write is now never imported from.
_BUNDLED_GUARDS = Path(__file__).resolve().parents[2] / "guards"
_SHARED_SURFACE = Path.home() / ".claude" / "scripts" / "governance"


def _shared_surface_trusted() -> bool:
    """True when _SHARED_SURFACE is a real, root-owned directory nobody else can write.

    Uses scripts/verified_run.py:check_chain, the same test the hardened launcher applies
    to every hook it runs. If that helper cannot be loaded the directory is not trusted."""
    try:
        import importlib.util  # noqa: PLC0415
        helper = Path(__file__).resolve().parents[2] / "scripts" / "verified_run.py"
        spec = importlib.util.spec_from_file_location("_gov_verified_run", helper)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        shared = os.path.normpath(str(_SHARED_SURFACE))
        return mod.check_chain(shared, shared) is None
    except Exception:  # noqa: BLE001
        return False


SHARED_SURFACE_TRUSTED = _shared_surface_trusted()
if str(_BUNDLED_GUARDS) not in sys.path:
    sys.path.insert(0, str(_BUNDLED_GUARDS))
if SHARED_SURFACE_TRUSTED and str(_SHARED_SURFACE) not in sys.path:
    sys.path.insert(0, str(_SHARED_SURFACE))

try:
    from outbound_surface import (
        ARTIFACT_INBOUND as _INBOUND_ACTIONS,
        OUTBOUND_RE,
        enforcement_tier,
        is_outbound,
    )
    SURFACE_SOURCE = "shared"
except Exception:  # noqa: BLE001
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


# Categories recognised as outbound but not yet BLOCKED are recorded here instead.
# See outbound_surface.py: gating a git push or a deploy today would mean no push
# and no deploy without an approval record, through an out-of-band channel that
# does not exist yet. That is an outage, not a control. Observation first, so the
# real volume is known before anything is switched to enforce.
OBSERVED_LOG = Path(
    os.environ.get("GOVERNANCE_OBSERVED_LOG",
                   str(Path.home() / ".claude" / "state" / "outbound-observed.log"))
)


def _record_observation(tool_name: str, digest: str) -> None:
    """Best-effort. An observation failing must never block a send."""
    try:
        OBSERVED_LOG.parent.mkdir(parents=True, exist_ok=True)
        with OBSERVED_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "tool": tool_name,
                "sha256": digest,
                "tier": "observe",
            }) + "\n")
    except OSError:
        pass

APPROVAL_TOKEN_RE = re.compile(r"\b(APPROVE|SEND)\b")

# Phrases that indicate third-party data. Deliberately broad: this gate is a hard
# stop, so a false positive costs a conversation and a false negative costs a
# client's data.
THIRD_PARTY_RE = re.compile(
    r"\b(?:client|customer|affiliate|third[- ]party|vendor|counterparty|member\s+firm"
    r"|policyholder|insured|patient|applicant|candidate)\b",
    re.I,
)


def content_hash(text: str) -> str:
    """SHA-256 of the exact bytes that would be transmitted."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def display_hash(digest: str) -> str:
    """Group the digest so the secret redactor does not eat it.

    A bare 64-char hex run matches redact-secrets.py's api-key shape, so the
    operator would see `<redacted:api-key>` instead of the hash they are being
    asked to approve — which would make the whole gate unusable through any
    redacted stream.

    Grouping into 16-char runs keeps every character while breaking the pattern.
    normalize_hash() accepts either form, so nothing downstream cares.
    """
    d = normalize_hash(digest)
    return "-".join(d[i:i + 16] for i in range(0, len(d), 16))


def normalize_hash(digest: str) -> str:
    """Accept grouped or bare form. Strips anything that is not a hex digit."""
    return re.sub(r"[^0-9a-fA-F]", "", digest or "").lower()


# The most a payload file may hold to be hashed. Above it the file is an unreadable
# payload (a deny): hashing is bounded by size, never "until EOF" (see payload_digest).
MAX_PAYLOAD_FILE_BYTES = 64 * 1024 * 1024


def _open_regular(fp: str) -> int:
    """A read descriptor for fp, only when it is a regular file. Never blocks.

    The path comes from the tool input, which the agent writes. A FIFO there used to
    block this hook's plain open() for ever; the hook was then killed by its timeout, and
    a killed PreToolUse hook lets the call go on, so the unreviewed send went out. A FIFO,
    a device or a socket now raises OSError, which every caller treats as an unreadable
    payload (it can never share a hash with real content)."""
    import stat  # noqa: PLC0415
    fd = os.open(fp, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
    except OSError:
        os.close(fd)
        raise
    return fd


def collect_text(tool_input: dict, depth: int = 0) -> str:
    """Every string in the payload, plus the contents of any file being sent."""
    parts: list[str] = []

    def walk(node, d=0):
        if d > 12:
            return
        if isinstance(node, str):
            parts.append(node)
        elif isinstance(node, dict):
            for v in node.values():
                walk(v, d + 1)
        elif isinstance(node, (list, tuple)):
            for v in node:
                walk(v, d + 1)

    walk(tool_input)
    # Used for the third-party-data scan only (the approval hash is payload_digest(),
    # which reads every referenced file in full). 2,000,000 characters per file bounds
    # the scan's memory; the hash has no such bound.
    for fp in referenced_files(tool_input):
        try:
            with os.fdopen(_open_regular(fp), encoding="utf-8", errors="replace") as fh:
                parts.append(fh.read(2_000_000))
        except OSError:
            # Cannot read what we are about to send -> cannot approve it.
            parts.append("\x00UNREADABLE_PAYLOAD\x00")
    return "\n".join(parts)


def referenced_files(tool_input: dict) -> list[str]:
    """Every local file the call would transmit, in a stable order, without duplicates:
    ``file_path``, each entry of ``file_paths``, and ``writes[].file_path``."""
    found: list[str] = []

    def add(v):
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


def payload_digest(tool_input: dict) -> str:
    """SHA-256 binding everything the call would transmit.

    2026-11-10 review: the hash used to cover the string VALUES of the input joined by
    newlines, plus the first 2,000,000 characters of ``file_path``. So
    ``{"to": A, "subject": B}`` and ``{"to": A, "cc": B}`` shared a hash, a boolean or a
    number could change after approval, ``file_paths`` and ``writes[].file_path`` were
    hashed as path strings only, and anything past two million characters was not hashed.

    Now: the canonical JSON of the whole input (keys sorted, every value type included),
    then each referenced file as its path and its complete bytes, streamed. A file that
    cannot be read contributes a marker no readable file can produce, so it never shares
    a hash with real content.

    NOT CLOSED HERE: the file is read once by this hook and again by the tool. A process
    that swaps it between the two reads sends content this hash never saw. A hook cannot
    close that; the approver's preview (payload_preview) and the receipt are the trace.
    """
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
                # Bounded by the size at open, never "until EOF": a file another process
                # keeps extending never reaches EOF, the hook was killed by its timeout,
                # and a killed hook lets the call go on. A file above the cap, one that
                # shrinks while it is read, or one that is longer than it was at open, is
                # an unreadable payload.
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
            # Cannot read what we are about to send -> cannot approve it.
            h.update(b"\x00UNREADABLE_PAYLOAD\x00")
    return h.hexdigest()


def payload_preview(tool_name: str, tool_input: dict, limit: int = 420) -> str:
    """A short, flat description of what would be sent, for the approver's phone.

    The approver used to see the tool name and a hash, so an agent could show benign
    content in the conversation while the hash covered something else. The preview is
    built from the same input the hash covers. It is a reading aid, not the binding."""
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


def _approval_path(digest: str) -> Path:
    return APPROVAL_DIR / f"{normalize_hash(digest)}.json"


def record_approval(digest: str, token: str, operator: str = "operator",
                    note: str = "") -> dict:
    """Persist an operator approval for one exact content hash.

    Called by the operator-facing CLI, never by the model's own code path.
    """
    if not APPROVAL_TOKEN_RE.search(token or ""):
        raise ValueError("approval requires an explicit APPROVE or SEND token")
    APPROVAL_DIR.mkdir(parents=True, exist_ok=True)
    digest = normalize_hash(digest)
    entry = {
        "content_sha256": digest,
        "token": APPROVAL_TOKEN_RE.search(token).group(1),
        "operator": operator,
        "note": note[:500],
        "approved_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    _approval_path(digest).write_text(json.dumps(entry, indent=2, sort_keys=True))
    return entry


def _approver_path() -> Path:
    """The out-of-band approver module: the installed copy if present, else the bundled one.

    Deliberately NOT selectable by environment variable: a project ``env`` block could then
    point the gate at a module that approves everything. The installed copy is used only
    from a root-owned directory (SHARED_SURFACE_TRUSTED). The bundled approver is Telegram
    (guards/telegram_approval.py); it is OFF until configured (bot token and approver id, see
    docs/CONFIGURATION.md), and unconfigured means fail closed.
    """
    installed = _SHARED_SURFACE / "telegram_approval.py"
    if SHARED_SURFACE_TRUSTED and installed.is_file():
        return installed
    return _BUNDLED_GUARDS / "telegram_approval.py"


def _load_telegram():
    """Import the out-of-band verifier. Its absence must fail CLOSED, never allow."""
    import importlib.util  # noqa: PLC0415
    p = _approver_path()
    spec = importlib.util.spec_from_file_location("_gov_telegram", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def read_receipt(digest: str) -> dict | None:
    """The local record, for AUDIT ONLY. Never consulted for a decision.

    Kept so there is a readable history of what was released and when. It is not
    evidence: the agent shares the operator's UID and can write this file, which is
    exactly why is_approved() stopped reading it.
    """
    try:
        return json.loads(_approval_path(digest).read_text())
    except (OSError, ValueError):
        return None


def _telegram_check(digest: str, wait: int = 0) -> tuple[bool, str, bool]:
    """(approved, reason, configured). `configured` is False when there is no Telegram
    channel at all (module unavailable or no bot config), True when one was asked."""
    try:
        tg = _load_telegram()
    except Exception as exc:  # noqa: BLE001
        return False, f"approval channel unavailable ({type(exc).__name__}); failing closed", False
    try:
        ok, why = tg.verify_live(digest, wait=wait)
        return ok, why, True
    except getattr(tg, "NotConfigured", ()) as exc:
        return False, f"approval channel not configured: {exc}", False
    except Exception as exc:  # noqa: BLE001
        return False, f"approval check failed ({type(exc).__name__}); failing closed", True


def is_approved(digest: str, wait: int = 0) -> tuple[bool, str]:
    """Ask Telegram. Returns (approved, reason).

    THIS USED TO READ A JSON FILE, so the approval was whatever the filesystem
    said. A reviewer forged one end to end -- flipping a real Gmail send from deny
    to allow -- because the agent runs as the same UID that owns the store.
    Hardening the writers raised the cost and could never close it.

    The proof is now Telegram reporting an approval whose from.id is the operator's, bound
    to this exact content hash: the one assertion this machine cannot manufacture,
    because it needs credentials on the operator's phone.

    FAILS CLOSED on every failure mode -- no channel, unreachable, not yet
    approved -- because the alternative is transmitting unreviewed content.
    """
    ok, why, _configured = _telegram_check(digest, wait)
    return ok, why


# How long evaluate() may wait, after putting a request in front of the operator, for the
# out-of-band approver to report an approval, so a prompt approval releases the same call
# instead of deny, approve, retry. GOVERNANCE_APPROVAL_WAIT_S: whole seconds, default 0 (no
# wait: one check, exactly as before), capped at APPROVAL_WAIT_CAP_S. A PreToolUse hook killed
# by its timeout lets the call go on, so the wait must end well inside the hook's evaluate
# budget (hooks/approval_gate_hook.py EVALUATE_BUDGET_S, 570 s of the 600 s timeout in
# hooks/hooks.json); tests/test_approval_gates.py pins the relation. The variable can only
# delay a send or leave it at one check: it never approves anything. Nonsense means 0.
APPROVAL_WAIT_CAP_S = 300


def _approval_wait_seconds() -> int:
    raw = os.environ.get("GOVERNANCE_APPROVAL_WAIT_S", "").strip()
    try:
        return max(0, min(APPROVAL_WAIT_CAP_S, int(raw))) if raw else 0
    except ValueError:
        return 0


def _web_approver_path() -> Path:
    """guards/web_approval.py, by the same rule as _approver_path: the installed copy only
    from a root-owned directory, else the bundled one. Never chosen by the environment."""
    installed = _SHARED_SURFACE / "web_approval.py"
    if SHARED_SURFACE_TRUSTED and installed.is_file():
        return installed
    return _BUNDLED_GUARDS / "web_approval.py"


def _load_web():
    import importlib.util  # noqa: PLC0415
    spec = importlib.util.spec_from_file_location("_gov_web_approval", _web_approver_path())
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _web_backend():
    """(module, config) when the `web` approver is selected by its config file, else None.

    Raises when a config file exists but is refused: the caller denies (fail closed).
    A web module that cannot be loaded at all leaves the gate on its Telegram path, which
    denies unless Telegram itself approves."""
    try:
        web = _load_web()
    except Exception:  # noqa: BLE001
        return None
    try:
        return web, web.load_config()
    except web.NotConfigured:
        return None


def _bounded_telegram_check(digest: str, bound: float) -> tuple[bool, str, bool]:
    """_telegram_check off the main thread, waited for `bound` seconds. A check that has
    not answered (a name lookup, or a state file that blocks) is left behind and counts as
    "not approved"; the channel is still treated as configured."""
    import threading  # noqa: PLC0415
    box = {}

    def run():
        box["answer"] = _telegram_check(digest)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(bound)
    return box.get("answer", (False, "approval check did not answer in time", True))


def _web_round(web, cfg, tool_name: str, tool_input: dict, digest: str,
               telegram_configured: bool, started: float, first: str = "") -> dict:
    """One request to the web approver, with Telegram as the optional second approver.
    Blocks until the first decision or the request's expiry. Returns evaluate()'s dict.

    `started` is the monotonic time at which evaluate() began: the wait is cut so that the
    whole hook ends inside its timeout (guards/web_approval.py, HOOK_TIMEOUT). The request
    to the operator's phone and every Telegram check run off the main thread, bounded.

    `first` is why the Telegram check before this round did not approve; a refusal without
    a decision names it. A host without a Telegram channel is not told so each time."""
    preview = payload_preview(tool_name, tool_input)
    second = before = None
    if telegram_configured:
        second = lambda: _telegram_check(digest)[:2]  # noqa: E731
        before = lambda: _load_telegram().ensure_requested(digest, preview)  # noqa: E731
    out = web.request_and_wait(cfg, digest, tool_name, preview, second=second,
                               started=started, before_second=before)
    rid = out.get("id") or "(none)"
    if out.get("approved") is True:
        try:
            record_approval(digest, "APPROVE", operator=f"{out.get('winner')}:{out.get('by')}",
                            note=f"web approval request {rid}")          # audit trail only
        except Exception:  # noqa: BLE001
            pass
        return {"decision": "allow", "sha256": digest,
                "reason": f"operator-approved content {digest[:16]} — {out.get('reason')}",
                "notice": f"Governance: approval request {rid[:8]} released ({out.get('reason')})."}
    why, first = str(out.get("reason")), " ".join(first.split())[:400]
    if out.get("winner") == "none" and first and first not in why \
            and not first.startswith("approval channel not configured"):
        why = f"{why}; first Telegram check: {first}"
    return {
        "decision": "deny",
        "sha256": digest,
        "notice": f"Governance: approval request {rid[:8]} not released ({why}).",
        "reason": (
            "EXTERNAL COMMUNICATION GATE — operator approval required.\n\n"
            f"Tool:            {tool_name}\n"
            f"Content SHA-256: {display_hash(digest)}\n"
            f"Request:         {rid}\n"
            f"Gate check:      {why}\n\n"
            "The request was put in front of the operator in the web home (the "
            "\"Needs you\" list) and was not approved.\n\n"
            "WHAT TO DO NOW:\n"
            "  1. Show the operator the EXACT content that would be sent, and the hash above.\n"
            "  2. STOP. Release is the operator's action, taken in the web home. You do not\n"
            "     perform it, and you do not instruct yourself in how to.\n"
            "  3. Retry the send UNCHANGED only when the operator asks for it. Each attempt\n"
            "     is a new request; an earlier decision is never reused.\n\n"
            "Do not write a file, set a variable or run a command to clear this gate. A\n"
            "decision counts only when another account wrote it; a decision file you can\n"
            "write is ignored and recorded. Report the block instead."
        ),
    }


def classify_third_party(text: str) -> str | None:
    """Return the matched third-party indicator, or None."""
    m = THIRD_PARTY_RE.search(text or "")
    return m.group(0) if m else None


def evaluate(tool_name: str, tool_input: dict, gated_skill: bool = False) -> dict:
    """Decide. Returns {'decision': 'allow'|'deny', 'reason': str, 'sha256': str}.

    Fails CLOSED: any internal error becomes a deny, because the alternative is
    transmitting unreviewed content.
    """
    started = time.monotonic()
    try:
        if not is_outbound(tool_name, tool_input):
            return {"decision": "allow", "reason": "not an outbound transmission",
                    "sha256": ""}

        text = collect_text(tool_input)
        digest = payload_digest(tool_input)

        # Newly-recognised outbound categories are recorded, not blocked, until an
        # out-of-band approval channel exists. The data-classification gate below
        # is exempt from staging: it is a hard stop with no approval path at all,
        # so there is nothing to be blocked ON, and third-party data reaching a
        # code host or a deploy is exactly as bad as it reaching an inbox.
        tier = enforcement_tier(tool_name)
        if tier == "observe" and not gated_skill:
            _record_observation(tool_name, digest)
            return {"decision": "allow", "sha256": digest,
                    "reason": f"outbound ({tool_name}) recorded, not yet gated"}

        if gated_skill:
            hit = classify_third_party(text)
            if hit:
                return {
                    "decision": "deny",
                    "sha256": digest,
                    "reason": (
                        "DATA CLASSIFICATION GATE — HARD STOP.\n\n"
                        f"Third-party data indicator found: {hit!r}\n\n"
                        "If third-party data: HARD STOP. "
                        "No override. No processing. No exceptions.\n\n"
                        "This gate cannot be satisfied by an approval token. Do not "
                        "process this content in a gated skill. Tell the operator "
                        "plainly what was detected and stop."
                    ),
                }

        # The `web` approver, when its config file selects it (guards/web_approval.py).
        # Consulted FIRST: a config that exists but is refused raises here and becomes the
        # deny below, whatever Telegram would say. With the web approver on, the hook may
        # wait for minutes, so nothing may block without a bound: the Telegram check runs
        # off the main thread (see web_approval.py, HOOK_TIMEOUT).
        backend = _web_backend()
        if backend is not None:
            approved, why, tg_configured = _bounded_telegram_check(
                digest, backend[0].SECOND_APPROVER_BOUND)
            if approved:
                return {"decision": "allow", "sha256": digest,
                        "reason": f"operator-approved content {digest[:16]} — {why}"}
            return _web_round(backend[0], backend[1], tool_name, tool_input, digest,
                              tg_configured, started, first=why)

        approved, why, tg_configured = _telegram_check(digest)
        if approved:
            return {"decision": "allow", "sha256": digest,
                    "reason": f"operator-approved content {digest[:16]} — {why}"}

        # Put the request on the operator's phone so the block is actionable rather than a
        # wall. Sending a request approves nothing; it only shows them the hash and
        # an Approve button. Deduped per digest, so a retry does not send a second.
        try:
            asked = _load_telegram().ensure_requested(
                digest, payload_preview(tool_name, tool_input))
        except Exception:  # noqa: BLE001
            asked = False

        # Optional wait for the operator (GOVERNANCE_APPROVAL_WAIT_S, off by default). Only
        # once a request has actually reached them: with no channel there is nothing to wait
        # for. The decision is still the approver's own verify_live(); a wait that ends without
        # an approval is the same deny as before, and says how long it waited.
        wait = _approval_wait_seconds()
        if asked and wait > 0:
            approved, why, _configured = _telegram_check(digest, wait)
            if approved:
                return {"decision": "allow", "sha256": digest,
                        "reason": f"operator-approved content {digest[:16]} — {why}"}
            why = f"{why} (waited {wait}s for the operator)"

        channel = ("An approval request with an Approve button is on the operator's "
                   "Telegram. The operator taps it; you do not."
                   if asked else
                   "NO APPROVAL CHANNEL REACHED — the operator must be asked directly.")

        return {
            "decision": "deny",
            "sha256": digest,
            "reason": (
                "EXTERNAL COMMUNICATION GATE — operator approval required.\n\n"
                f"Tool:           {tool_name}\n"
                f"Content SHA-256: {display_hash(digest)}\n"
                f"Gate check:     {why}\n\n"
                f"{channel}\n\n"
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
            ),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "decision": "deny",
            "sha256": "",
            "reason": (
                "APPROVAL GATE FAILED CLOSED.\n\n"
                f"The gate could not reach a decision: {exc}\n\n"
                "Denying rather than transmitting unreviewed content."
            ),
        }


def _cli(argv: list[str]) -> int:
    import sys

    if not argv:
        print("usage: approval_gates.py {approve|check} ...", file=sys.stderr)
        return 2
    if argv[0] == "approve":
        if len(argv) < 3:
            print("usage: approval_gates.py approve <sha256> <APPROVE|SEND> [note]",
                  file=sys.stderr)
            return 2
        try:
            e = record_approval(argv[1], argv[2], note=" ".join(argv[3:]))
        except ValueError as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(e, indent=2))
        return 0
    if argv[0] == "check":
        if len(argv) < 2:
            print("usage: approval_gates.py check <sha256>", file=sys.stderr)
            return 2
        # Unpack. is_approved() returns a TUPLE now, and a non-empty tuple is
        # truthy -- so `ok = is_approved(...)` printed APPROVED for everything,
        # including content that was never approved. Caught by the suite the same
        # minute it was written; it would have been a spectacular thing to ship in
        # a file whose entire job is saying no.
        ok, why = is_approved(argv[1])
        print(f"{'APPROVED' if ok else 'NOT APPROVED'} — {why}")
        return 0 if ok else 1
    print(f"unknown op: {argv[0]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    import sys

    sys.exit(_cli(sys.argv[1:]))
