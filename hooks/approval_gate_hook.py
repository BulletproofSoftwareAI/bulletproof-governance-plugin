#!/usr/bin/env python3
"""PreToolUse — enforce the external-communication and data-classification gates.

Thin wiring only. Every decision lives in governance/lib/approval_gates.py so the
policy is testable without a harness and cannot drift between the two files.

Registered in hooks.json with an empty matcher (all tools); the library's
is_outbound() decides what it actually cares about, so the tool surface is
defined in exactly one place.

FAILS CLOSED on an outbound send it cannot evaluate. It exits 0 silently for
everything that is not outbound, so it costs nothing on the hot path.

BULLETPROOF-CORE. Run as a hook, this file hands the call to the vendored bulletproof-core
policy ``approval_gate`` (guards/_vendor, loaded pinned by guards/plugin_guard.py), a port
of this hook and of governance/lib/approval_gates.py whose golden corpus replays this
hook's recorded answers and state files with no difference (decide_with_core). What stays
here: the audit chain (_record_verdict, written for the same calls as before) and the
approval channels. When a channel's config file exists, the Telegram and web approvers of
governance/lib/approval_gates.py are given to the core as its approver (_GovernanceChannel);
with none, the core's own channel answers exactly as governance's do with nothing
configured. main() below is the fallback, run as before when the core cannot be loaded
(with a note on stderr), and whenever a hardened-mode copy of the outbound surface or an
approver is installed in ~/.claude/scripts/governance: governance's library then decides
with those root-owned copies, as it always has. The core blocks with exit 2 (the reason on
stderr) only where it cannot write its answer; hooks/approval_gate_run.sh passes that on.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    from governance.lib.approval_gates import evaluate, is_outbound
except Exception:  # noqa: BLE001
    # The library is the gate. If it cannot be imported we cannot evaluate an
    # outbound send, and staying silent would mean transmitting unreviewed
    # content -- so deny outbound tools by name and let everything else pass.
    evaluate = None
    is_outbound = None

# Used ONLY on the two failure paths: the library did not import, or the gate
# crashed. Both mean the real surface in outbound_surface.py is unavailable, so
# this list is deliberately BROADER than that surface rather than a copy of it.
#
# It matches whole MCP server namespaces, which over-denies: with the gate broken,
# a Gmail get_message is refused alongside a send_message. That is the correct
# direction to be wrong in. The previous list held three prefixes, so a crash left
# code push, Drive upload, SharePoint upload, site deploy, DNS change, workflow
# trigger and WebFetch all sailing through a hook whose docstring promises FAIL
# CLOSED -- the narrow list was itself the hole.
#
# Over-denying here is loud and self-limiting: it blocks visible work, so it gets
# fixed. Under-denying is silent and transmits unreviewed content.
_FALLBACK_OUTBOUND = (
    "Artifact",
    "WebFetch",
    "WebSearch",
    "mcp__claude_ai_Gmail__",
    "mcp__claude_ai_Microsoft_365__",
    "mcp__claude_ai_Google_Calendar__",
    "mcp__claude_ai_Google_Drive__",
    "mcp__MCP_DOCKER__",
    "mcp__hostinger-mcp__",
    "mcp__firecrawl__",
    "mcp__n8n-mcp__",
)

# Set the moment the payload parses, so the last-resort handler at the bottom knows
# what it is failing on. Without it that handler cannot tell an outbound send from a
# Read, and its only safe option was to exit 0 -- which made a crash an implicit ALLOW
# on exactly the tools this file exists to gate.
_TOOL_SEEN = ""


def _looks_outbound(tool: str) -> bool:
    """Name-only outbound test for the failure paths, where the library may be gone."""
    return any(tool == p or tool.startswith(p) for p in _FALLBACK_OUTBOUND)


# ---------------------------------------------------------------------------
# SELF-PROTECTION — the gate refusing to let the model lift the gate.
#
# The first version of this gate printed its own remediation command into the
# model-visible deny reason, and settings.local.json allow-lists Bash(python3:*).
# The model could therefore read the instruction and run it with no prompt: the
# demo and the attack were byte-identical. That affordance is gone from the deny
# text, but removing the signpost is not the same as closing the road.
#
# Two roads remain, and both are closed here rather than in settings.local.json,
# because permission rules are PREFIX matches and every one of these is trivially
# reachable by another spelling (`cd dir && python3 ...`, an absolute script path,
# `env X=1 python3 ...`). Substring matching in a hook is not defeated that way.
#
#   1. Running the approve CLI.
#   2. Writing the approval record directly, which skips the CLI entirely.
#      is_approved() only reads a JSON file, so a plain Write to that directory
#      is the same bypass with fewer steps.
#
# NOT A CRYPTOGRAPHIC BOUNDARY. The model and the operator share a UID; anything
# this process can read, the model can read. This raises the cost and makes a
# bypass loud and attributable. Real closure needs the approving party to live
# somewhere the model cannot reach -- see the Telegram out-of-band channel.
#   3. Calling a Python helper that records on the caller's say-so. telegram_approval
#      exposed a module-level record() that wrote an entry stamped
#      operator="telegram:verified-from-id" while doing NO Telegram round trip. That
#      is worse than a forged file: it forges the PROVENANCE that makes a record
#      trustworthy. It also slipped _APPROVE_CMD_RE, which required the literal
#      "approval_gates" and matched neither "telegram_approval" nor ".record(".
_APPROVE_CMD_RE = re.compile(
    r"approval_gates\b[^\n;|&]*\bapprove\b"
    r"|\bapprove\b[^\n;|&]*\bapproval_gates\b"
    r"|record_approval\s*\("
    # The [^\n;|&] class used by the alternatives above stops at a shell separator,
    # which is right when the separator IS one. Inside `python3 -c "import x as t;
    # t.record(h)"` the ';' is Python, not shell, and the class stopped dead on it --
    # the exact bypass this alternative exists to catch slipped through its own rule.
    # Span any characters instead, bounded so it cannot scan a huge script.
    r"|telegram_approval[\s\S]{0,300}?\brecord\s*\("
    r"|from\s+telegram_approval\s+import[^\n]*\brecord\b"
    r"|_record_verified\s*\(",
    re.I,
)

_EDIT_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")

# A shell is a write primitive. Blocking Write/Edit into the approval store while
# leaving Bash free was scoping the check to the wrong tool set: `echo x > .../abc.json`,
# `tee`, `mv` and `cat >` all reached the store untouched and a reviewer forged an
# approval end to end, flipping a real Gmail send from deny to allow.
#
# BEST EFFORT, NEVER COMPLETE -- same caveat as the egress matcher. A shell cannot be
# decided statically: a variable holding the path, `eval`, or a wrapper script all
# evade this. It raises cost and makes tampering loud. The actual boundary is the
# operator's Telegram reply, which lives where this process cannot forge it.
_APPROVAL_PATH_RE = re.compile(r"state[/\\]+approvals\b|approvals[/\\]+decisions\b", re.I)

# Constructs that can create or alter a file. Reads (ls, cat, grep, stat, find) are
# deliberately allowed so the store stays inspectable.
_WRITE_INDICATOR_RE = re.compile(
    r">>?"                                     # any redirect
    r"|\b(?:tee|mv|cp|install|dd|ln|rsync|scp|touch|truncate|rm|chmod|chown|mkdir)\b"
    r"|\b(?:sed|perl)\b[^\n;|&]*-i"            # in-place edit
    r"|\b(?:python3?|node|ruby|perl|osascript)\b[^\n;|&]*-[ce]\b"  # arbitrary interpreter
    r"|<<",                                    # heredoc
    re.I,
)

# Redirects that DISCARD output or merge file descriptors are not writes to
# anything, least of all to the approval store. Caught live: `ls ~/.claude/state/
# approvals 2>/dev/null` was denied as a shell write, because 2>/dev/null contains
# a '>'. That idiom is everywhere here (SSH banners contaminate stdout), and a gate
# that blocks plain inspection gets routed around, taking the real rule with it.
# Strip these before asking whether anything writes.
_DISCARD_REDIRECT_RE = re.compile(r"(?:\d*>&\d+|&?>>?\s*/dev/null|\d*>>?\s*/dev/null)")


# The web approver's decision files (guards/web_approval.py). A decision the requester
# wrote is ignored there by ownership; refusing the write here makes the attempt loud.
_WEB_DECISION_RE = re.compile(r"[/\\]approvals[/\\]+decisions(?:[/\\]|$)", re.I)


def _approval_dir() -> str:
    d = os.environ.get("GOVERNANCE_APPROVAL_DIR")
    if not d:
        d = os.path.join(os.path.expanduser("~"), ".claude", "state", "approvals")
    return os.path.realpath(d)


def _self_protection_deny(tool: str, tool_input: dict) -> str | None:
    """Return a deny reason if this call would tamper with the gate itself."""
    if tool == "Bash":
        cmd = tool_input.get("command")
        if isinstance(cmd, str) and _APPROVE_CMD_RE.search(cmd):
            return (
                "APPROVAL GATE — refusing to let you approve your own send.\n\n"
                "This command records an operator approval. You are not the "
                "operator. Releasing content is a human action taken outside this "
                "session; an agent running the approve step is the bypass the gate "
                "exists to prevent, no matter how the surrounding turn is framed.\n\n"
                "If the operator asked you to run this: they need to run it themselves, or "
                "approve out of band. Say so plainly and stop."
            )
        if (isinstance(cmd, str)
                and _APPROVAL_PATH_RE.search(cmd)
                and _WRITE_INDICATOR_RE.search(_DISCARD_REDIRECT_RE.sub(" ", cmd))):
            return (
                "APPROVAL GATE — refusing a shell write to the approval store.\n\n"
                "This command both names the approval directory and contains a "
                "construct that can create or alter a file there. An approval record "
                "is only meaningful because an operator made it; writing one from a "
                "shell forges that decision and would release unreviewed content on "
                "the next send.\n\n"
                "Reading the store (ls, cat, grep, stat) is allowed. If an approval "
                "is genuinely needed, the operator grants it out of band. Report the "
                "block instead."
            )
        return None

    if tool in _EDIT_TOOLS:
        target = tool_input.get("file_path") or tool_input.get("notebook_path")
        if isinstance(target, str) and target:
            try:
                resolved = os.path.realpath(os.path.expanduser(target))
            except (OSError, ValueError):
                return None
            approvals = _approval_dir()
            if (resolved == approvals or resolved.startswith(approvals + os.sep)
                    or _WEB_DECISION_RE.search(resolved)):
                return (
                    "APPROVAL GATE — refusing a direct write to the approval store.\n\n"
                    f"Target: {target}\n\n"
                    "Approval records are only valid when an operator created them. "
                    "Writing one directly forges that decision and would release "
                    "unreviewed content on the next send.\n\n"
                    "If an approval is genuinely needed, the operator grants it. "
                    "Report the block instead."
                )
    return None


# The watchdog. A PreToolUse hook killed by its timeout lets the call go on, so the
# evaluation runs in a thread and the hook answers DENY when it has not finished in
# EVALUATE_BUDGET_S, whatever step is still running (a read of a file the agent named, a
# file system that stops answering, a name lookup). hooks/hooks.json gives the hook 600 s;
# the web approver's own wait ends by 555 s (guards/web_approval.py, HOOK_TIMEOUT).
EVALUATE_BUDGET_S = 570.0
WATCHDOG_REASON = (
    "APPROVAL GATE TIMED OUT — denying an outbound send.\n\n"
    "The approval check did not finish in time, so this content was not reviewed. "
    "Failing closed rather than letting the hook be killed by its timeout (a killed "
    "hook lets the call go on).")
# os._exit after a timed-out evaluation: the thread still running is abandoned and the
# interpreter does not wait for it or run its cleanup. A test replaces this.
_hard_exit = os._exit


def _bounded_evaluate(tool: str, tool_input: dict, gated: bool):
    """evaluate() in a daemon thread. Its result; its exception re-raised here (the
    handler at the bottom of this file turns it into a deny); None when it did not finish
    within EVALUATE_BUDGET_S."""
    box: dict = {}

    def run() -> None:
        try:
            box["result"] = evaluate(tool, tool_input, gated_skill=gated)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the hook's thread
            box["error"] = exc

    worker = threading.Thread(target=run, daemon=True, name="approval-evaluate")
    worker.start()
    worker.join(EVALUATE_BUDGET_S)
    if worker.is_alive():
        return None
    if "error" in box:
        raise box["error"]
    return box["result"]


_PAYLOAD: dict = {}
AUDIT_BUDGET_S = 2.0
# A SHA-256 as the gate prints it (hex, whole or in dash-separated groups of 16).
_DIGEST_RE = re.compile(r"\b[0-9a-fA-F]{16}(?:-?[0-9a-fA-F]{16}){3}\b|\b[0-9a-fA-F]{64}\b")


def _record_verdict(action: str, reason: str, gated: bool) -> None:
    """Append a gate_verdict row to the governance audit chain for this tool call.

    Best effort and bounded: it runs in a daemon thread given AUDIT_BUDGET_S, so the audit
    store can never delay or change the gate's decision. A failure is reported on stderr,
    never silently dropped.

    The gate's reason can quote the outbound content (a matched third-party indicator) and
    names its SHA-256 for the operator's approval token. Neither belongs on the append-only
    chain, where it could never be erased: the reason goes to the payload store (outside
    the chain, referenced by hash) with content digests removed and secrets redacted, and
    the chained row keeps only the action.
    """
    def run() -> None:
        try:
            from governance.lib.audit_bus import EventType
            from governance.lib.singletons import get_audit_bus, session_id_for
            sid = session_id_for(_PAYLOAD) or "unknown"
            manifest = {"agent_id": _PAYLOAD.get("agent_type") or "unknown",
                        "audit_session_id": sid, "cwd": _PAYLOAD.get("cwd")}
            text = _DIGEST_RE.sub("[content digest omitted]", (reason or "")[:4096])
            try:
                from governance.lib.memory_governor import BUILTIN_RESTRICTED_PATTERNS
                for pattern in BUILTIN_RESTRICTED_PATTERNS:
                    text = re.sub(pattern, "[REDACTED]", text, flags=re.IGNORECASE)
            except Exception:  # noqa: BLE001 - no patterns: store nothing rather than guess
                text = ""
            # Less than AUDIT_BUDGET_S: a locked store leaves time to write the buffer.
            get_audit_bus(max_wait_s=AUDIT_BUDGET_S * 0.6).emit(
                EventType.GATE_VERDICT, manifest,
                outcome="deny" if action == "deny" else "allow",
                tool_name=_TOOL_SEEN or None, tool_use_id=_PAYLOAD.get("tool_use_id"),
                detail={"gate": "approval_gate", "action": action, "gated": gated},
                payload=text[:1024] or None)
        except Exception as exc:  # noqa: BLE001 - reported, never fatal for the gate
            try:
                sys.stderr.write("governance: approval gate verdict not audited (%s)\n"
                                 % type(exc).__name__)
            except Exception:
                pass

    worker = threading.Thread(target=run, daemon=True, name="approval-audit")
    worker.start()
    worker.join(AUDIT_BUDGET_S)
    if worker.is_alive():
        sys.stderr.write("governance: approval gate verdict not audited within %.0fs (audit "
                         "store busy)\n" % AUDIT_BUDGET_S)


def _emit_deny(reason: str, notice: str = "") -> None:
    _record_verdict("deny", reason, os.environ.get(
        "CLAUDE_DATA_CLASSIFICATION_GATE", "").lower() in ("1", "true", "yes"))
    out = {"hookSpecificOutput": {
        # REQUIRED. Without it the harness silently discards the whole response.
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}
    if notice:
        out["systemMessage"] = notice     # one line for the person at the terminal
    print(json.dumps(out))
    sys.exit(0)


def main() -> None:
    global _TOOL_SEEN, _PAYLOAD
    try:
        payload = json.load(sys.stdin)
    except Exception:  # noqa: BLE001
        sys.exit(0)  # malformed stdin is not an outbound send
    if not isinstance(payload, dict):
        sys.exit(0)
    _PAYLOAD = payload

    tool = payload.get("tool_name") or ""
    _TOOL_SEEN = tool
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}

    # Tamper checks run FIRST and do not depend on the library importing. Bash and
    # Write are not outbound tools, so the is_outbound() early-exit below would let
    # both of these straight through.
    tamper = _self_protection_deny(tool, tool_input)
    if tamper:
        _emit_deny(tamper)

    if evaluate is None:
        if _looks_outbound(tool):
            _emit_deny(
                "APPROVAL GATE UNAVAILABLE — denying an outbound send.\n\n"
                "governance/lib/approval_gates.py could not be imported, so the "
                "external-communication gate cannot evaluate this content. "
                "Failing closed rather than transmitting unreviewed output.\n\n"
                "Fix the import, then retry."
            )
        sys.exit(0)

    if not is_outbound(tool, tool_input):
        sys.exit(0)

    # A skill is gated when it declared data-classification-gate. The harness does
    # not pass skill frontmatter to hooks, so this is opt-in via the environment,
    # set by the gated skill itself. Absent the flag only the external-comms gate
    # applies -- which is still a real gate, not a no-op.
    gated = os.environ.get("CLAUDE_DATA_CLASSIFICATION_GATE", "").lower() in ("1", "true", "yes")

    result = _bounded_evaluate(tool, tool_input, gated)
    if result is None:
        try:
            _emit_deny(WATCHDOG_REASON)
        except SystemExit:
            pass
        sys.stdout.flush()
        _hard_exit(0)
    notice = result.get("notice") if isinstance(result.get("notice"), str) else ""
    if result["decision"] == "deny":
        _emit_deny(result["reason"], notice)
    _record_verdict(str(result.get("decision") or "allow"),
                    str(result.get("reason") or ""), gated)
    if notice:
        # No permission decision: the call goes on through the normal permission flow.
        print(json.dumps({"systemMessage": notice}))
    sys.exit(0)


# --------------------------------------------------------------------------- the core
# Files an approval channel reads its configuration from (guards/telegram_approval.py and
# guards/web_approval.py): the root-owned file when it exists, else the user's.
_ROOT_CHANNEL_CONFIGS = ("/usr/local/governance-lib/governance-approval-bot.env",
                         "/usr/local/governance-lib/governance-approver.env")
# Hardened-mode copies that governance/lib/approval_gates.py prefers when their directory
# is root-owned (_SHARED_SURFACE there).
_SHARED_COPIES = ("outbound_surface.py", "telegram_approval.py", "web_approval.py")


def _channel_configured() -> bool:
    """True when a config file of either approval channel exists where that channel reads
    it, so governance's channels are the core's approver. Paths as the channels build them."""
    state = Path.home() / ".claude" / "state"
    paths = list(_ROOT_CHANNEL_CONFIGS) + [
        str(Path(os.environ.get("GOVERNANCE_APPROVAL_BOT_ENV",
                                str(state / "governance-approval-bot.env")))),
        str(Path(os.environ.get("GOVERNANCE_APPROVER_ENV",
                                str(state / "governance-approver.env")))),
    ]
    return any(os.path.lexists(p) for p in paths)


def _shared_copy_installed() -> bool:
    shared = Path.home() / ".claude" / "scripts" / "governance"
    return any(os.path.lexists(str(shared / name)) for name in _SHARED_COPIES)


class _GovernanceChannel:
    """governance/lib/approval_gates.py's channels behind the core's approver interface
    (bulletproof_core.policies.approval_gate_lib.Approver): the web approver first when its
    config selects it (with Telegram as the second approver), else Telegram, exactly as
    approval_gates.evaluate() asks them. The library is imported on first use, so only a
    send that reaches a channel pays for it."""

    @staticmethod
    def _lib():
        from governance.lib import approval_gates  # noqa: PLC0415
        return approval_gates

    def interactive(self, tool_name, tool_input, digest, started):
        ag = self._lib()
        backend = ag._web_backend()
        if backend is None:
            return None
        approved, why, tg_configured = ag._bounded_telegram_check(
            digest, backend[0].SECOND_APPROVER_BOUND)
        if approved:
            return {"decision": "allow",
                    "reason": f"operator-approved content {digest[:16]} — {why}"}
        return ag._web_round(backend[0], backend[1], tool_name, tool_input, digest,
                             tg_configured, started, first=why)

    def check(self, digest, wait=0):
        return self._lib()._telegram_check(digest, wait)

    def ensure_requested(self, digest, preview):
        return self._lib()._load_telegram().ensure_requested(digest, preview)


def _gated() -> bool:
    return os.environ.get("CLAUDE_DATA_CLASSIFICATION_GATE", "").lower() in ("1", "true", "yes")


def _load_core():
    """The vendored core's hook module with this plugin's approval gate registered on it,
    or None when main() is to decide (see the module docstring)."""
    try:
        if _shared_copy_installed():
            return None
        import importlib.util  # noqa: PLC0415
        path = Path(__file__).resolve().parent.parent / "guards" / "plugin_guard.py"
        spec = importlib.util.spec_from_file_location("_governance_plugin_guard", str(path))
        pg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pg)
        hook, policies, gate, verdict = pg.load_core([
            "bulletproof_core.adapters.claude_code_hook", "bulletproof_core.policies",
            "bulletproof_core.policies.approval_gate", "bulletproof_core.verdict"])

        class _AuditedApprovalGate(gate.ApprovalGate):
            """The core's gate, recording each verdict on the audit chain as main() does:
            every deny, and the answer for an outbound send (the core's shared ALLOW is the
            answer for everything else, which main() does not record either)."""

            # Looked for when the core asks for it, inside its time limit: a home directory
            # that does not answer must not hold the hook.
            @property
            def approver(self):
                return _GovernanceChannel() if _channel_configured() else None

            @approver.setter
            def approver(self, value):
                pass

            def evaluate(self, event, ctx):
                answer = gate.ApprovalGate.evaluate(self, event, ctx)
                if answer is not verdict.ALLOW:
                    _record_verdict("deny" if answer.decision == verdict.Decision.DENY
                                    else "allow", answer.reason or "", _gated())
                return answer

            def error_verdict(self, payload, exc):
                answer = gate.ApprovalGate.error_verdict(self, payload, exc)
                if answer is not None:
                    _record_verdict("deny", answer.reason or "", _gated())
                return answer

        policies.register("approval_gate", _AuditedApprovalGate())
        return hook
    except BaseException as exc:  # noqa: BLE001 - a missing, broken or foreign core
        try:
            sys.stderr.write("governance approval gate: the vendored bulletproof-core could not "
                             "be loaded (%s); this hook decides\n" % type(exc).__name__)
        except Exception:  # noqa: BLE001
            pass
        return None


def decide_with_core():
    """Run the vendored core's approval gate on this hook call and end the process with its
    status. Returns None, with stdin as it was, when main() is to decide instead."""
    global _TOOL_SEEN, _PAYLOAD
    hook = _load_core()
    if hook is None:
        return None
    import io  # noqa: PLC0415
    try:
        raw = sys.stdin.buffer.read()
    except Exception:  # noqa: BLE001 - the core reads what is left, as bash's $(cat) does
        raw = b""
    # What the audit record names (main() keeps the same two globals).
    try:
        payload = json.loads(raw.replace(b"\0", b"").decode("utf-8", "surrogateescape"))
    except Exception:  # noqa: BLE001
        payload = None
    if isinstance(payload, dict):
        _PAYLOAD = payload
        tool = payload.get("tool_name") or ""
        _TOOL_SEEN = tool if isinstance(tool, str) else ""
    sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="surrogateescape")
    try:
        code = hook.main(["approval_gate"])
    except BaseException as exc:  # noqa: BLE001 - its entry answers for a policy's faults; this
        # is for an entry that breaks itself
        sys.stderr.write("governance approval gate: the vendored bulletproof-core did not "
                         "decide (%s); this hook decides\n" % type(exc).__name__)
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="surrogateescape")
        return None
    hook.exit_hook(code)


if __name__ == "__main__":
    decide_with_core()
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        # A crash in the hook must not become an implicit allow for the very tools
        # this hook exists to gate. _TOOL_SEEN is set as soon as the payload parses,
        # so by the time any real work can fail we know what we are failing on.
        #
        # This used to be a bare `sys.exit(0)` documented as "we have no payload here
        # to know what it was" -- which made every crash on an outbound send a silent
        # ALLOW, in a file whose docstring promises FAIL CLOSED. Crashing the gate was
        # therefore a way through it.
        if _looks_outbound(_TOOL_SEEN):
            _emit_deny(
                "APPROVAL GATE CRASHED — denying an outbound send.\n\n"
                f"The gate raised {type(exc).__name__} before reaching a decision, so "
                "this content was never evaluated against the external-communication "
                "gate.\n\n"
                "Failing closed. Report this to the operator rather than retrying: a "
                "gate that crashes on specific content is a finding, not a hiccup."
            )
        sys.exit(0)
