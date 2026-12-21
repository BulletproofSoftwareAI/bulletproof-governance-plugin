"""``policy_engine``: the governance policy engine's per-tool decision.

Ported from bulletproof-governance-plugin at ``governance--v0.5.0`` (4806b26):
``governance/lib/policy_engine.py`` (``PolicyEngine.evaluate``, ``_classify_tool``,
``_tool_permitted`` and the conductor-tier rule of ``load_conductor_tier``) and the
policy-engine step of ``hooks/pre_tool_check.py`` (how an engine decision becomes the
hook's answer, including ``GOVERNANCE_HUMAN_GATE_MODE``).
tests/golden/claude_code/policy_engine replays that hook's recorded answers, audit rows
and side files with this module deciding (``tools/policy_engine_golden.py``).

What it decides, on a ``pre_tool`` event, from four host inputs:

- **tool tier**: ``exempt`` when the tool is listed under ``exempt``; else
  ``elevated`` when listed under ``elevated`` or matching an ``elevated_patterns``
  glob; else ``standard`` when listed under ``standard``; any other tool is
  ``elevated`` (unknown tools fail toward scrutiny).
- an exempt tool is allowed (audited without waiting). Every other tool must match one
  of the manifest's ``permitted_tools`` globs, or it is denied ("Tool not in agent's
  permitted_tools"). Then a ``max_autonomy_depth`` of 0 or less (or none) is a human
  gate (unscheduled), ``human_required`` is a human gate (scheduled), and an
  elevated tool under a ``MAJOR`` conductor tier is a human gate (scheduled). An
  absent or empty conductor tier is ``STANDARD``.
- **a human gate blocks**, with the hook's operator text. The host's human-gate mode
  ``audit`` turns it into an audited allow, except in root-owned policy mode, where the
  agent could have set that mode and it is ignored.

The decision is a statement-for-statement port, so it also fails where the engine
failed (a ``max_autonomy_depth`` that is not a number, a tool name that is not a
string meeting a glob): the same exception, which the host's fail-open handling sees.

What it does not do: any I/O. Reading the tool-tier file and the manifest (and the
root-owned policy directory rules for both), reading the conductor state file, and
writing the audit rows and the pending-gate record stay with the host. The host passes
the parsed values in and, through ``record``, receives each audit step in the order
the engine made it (``AuditStep``); governance writes them with its own audit bus, so
its audit store and session files are unchanged.

``POLICY``, the registered built-in, has no host configuration: no tool tiers and the
restrictive manifest (nothing permitted), the strict defaults governance itself uses
when it has no policy files, so it denies every tool. A host constructs
``PolicyEngine(tool_tiers=..., manifest=..., conductor_tier=...)`` for real use.
"""

from __future__ import annotations

import fnmatch

from ..events import EventKind
from ..verdict import ALLOW, Decision, Verdict

TYPE_CHECKING = False
if TYPE_CHECKING:  # typing only for type checkers: the policy is imported on every hook call
    from typing import Any, Callable, Optional, Tuple

__all__ = ["POLICY", "AuditStep", "EngineDecision", "HookAnswer", "PolicyEngine",
           "RESTRICTIVE_MANIFEST", "answer", "classify_tool", "conductor_tier_from_state",
           "decide", "restrictive_manifest", "tool_permitted"]

NAME = "policy_engine"

TIER_EXEMPT = "exempt"
TIER_STANDARD = "standard"
TIER_ELEVATED = "elevated"
DEFAULT_CONDUCTOR_TIER = "STANDARD"

ACTION_ALLOW = "allow"
ACTION_DENY = "deny"
ACTION_HUMAN_GATE = "human_gate"
ACTION_HUMAN_GATE_AUDIT = "human_gate_audit"

# How the host writes a step: ``emit`` (synchronously), ``emit_nowait`` (queued), or
# ``human_gate`` (governance's HUMAN_GATE row plus its pending-gate record).
EMIT = "emit"
EMIT_NOWAIT = "emit_nowait"
HUMAN_GATE = "human_gate"

# governance audit EventType values
TOOL_INVOKED = "tool_invoked"
POLICY_CHECK = "policy_check"
POLICY_DENY = "policy_deny"
CIRCUIT_BREAK = "circuit_break"
AGENT_ESCALATE = "agent_escalate"

REASON_NOT_PERMITTED = "Tool not in agent's permitted_tools"
REASON_DEPTH = "Autonomy depth exhausted"
REASON_MANIFEST = "Agent manifest requires human approval"
REASON_TIER_MATRIX = "MAJOR task + elevated tool requires human approval"

HUMAN_GATE_TEXT = ("[Governance] Human approval required: %s. "
                   "This is an operator decision; there is no in-session "
                   "approval. Tell the operator what you were about to do and "
                   "stop. (Operator: adjust the agent manifest or conductor "
                   "tier, or set GOVERNANCE_HUMAN_GATE_MODE=audit to record "
                   "human gates without blocking.)")

# governance's DEFAULT_RESTRICTIVE_MANIFEST: what an agent with no manifest gets. Read
# it through restrictive_manifest(), which returns a fresh copy (its lists included).
RESTRICTIVE_MANIFEST = {
    "manifest_id": "default-restrictive",
    "manifest_version": "1.0.0",
    "trust_level": 1,
    "data_classification": "public",
    "permitted_tools": [],
    "permitted_delegations": [],
    "human_required": True,
    "max_autonomy_depth": 0,
    "max_delegation_count": 0,
    "audit_parent_id": None,
    "audit_session_id": None,
}


def restrictive_manifest() -> dict:
    """A new copy of ``RESTRICTIVE_MANIFEST``, its lists included."""
    return {k: (list(v) if isinstance(v, list) else v) for k, v in RESTRICTIVE_MANIFEST.items()}


class AuditStep:
    """One audit row the engine asks the host to write, in the engine's order.

    ``call`` is ``EMIT``, ``EMIT_NOWAIT`` or ``HUMAN_GATE``. For the first two,
    ``event_type`` and ``outcome`` are the row's and ``detail`` its detail (None: no
    detail). For ``HUMAN_GATE``, ``gate_reason`` and ``gate_kind`` (``scheduled`` or
    ``unscheduled``) name the gate and ``detail`` is extra detail (or None); the host
    adds its gate id and wait start. The manifest and the tool name are the call's.
    """

    __slots__ = ("call", "event_type", "outcome", "detail", "gate_reason", "gate_kind")

    def __init__(self, call: str, event_type: str = "", outcome: str = "",
                 detail: Optional[dict] = None, gate_reason: str = "",
                 gate_kind: str = "") -> None:
        self.call, self.event_type, self.outcome = call, event_type, outcome
        self.detail, self.gate_reason, self.gate_kind = detail, gate_reason, gate_kind

    def _key(self) -> tuple:
        return (self.call, self.event_type, self.outcome, self.detail, self.gate_reason,
                self.gate_kind)

    def __eq__(self, other: Any) -> Any:
        if other.__class__ is self.__class__:
            return self._key() == other._key()
        return NotImplemented

    def __repr__(self) -> str:
        return "AuditStep(%s)" % ", ".join("%s=%r" % (n, getattr(self, n)) for n in self.__slots__)


class EngineDecision:
    """The engine's answer: ``action`` (``allow``, ``deny`` or ``human_gate``), its
    ``reason``, ``gate_type`` (``permitted_tools``, ``depth_exhausted``,
    ``manifest_required``, ``tier_matrix`` or "") and the audit ``steps`` it made."""

    __slots__ = ("action", "reason", "gate_type", "steps")

    def __init__(self, action: str, reason: str = "", gate_type: str = "",
                 steps: Tuple[AuditStep, ...] = ()) -> None:
        self.action, self.reason, self.gate_type, self.steps = action, reason, gate_type, steps

    def __repr__(self) -> str:
        return "EngineDecision(%s)" % ", ".join(
            "%s=%r" % (n, getattr(self, n)) for n in self.__slots__)


class HookAnswer:
    """What the host does with a decision: the ``verdict`` (allow, or deny with the
    hook's reason text), plus ``action`` and ``audit_reason``, the labels governance
    records with it (``allow``, ``deny``, ``human_gate`` or ``human_gate_audit``, and
    the engine's reason)."""

    __slots__ = ("verdict", "action", "audit_reason", "decision")

    def __init__(self, verdict: Verdict, action: str, audit_reason: str,
                 decision: EngineDecision) -> None:
        self.verdict, self.action, self.audit_reason = verdict, action, audit_reason
        self.decision = decision


def classify_tool(tool_name: Any, tool_tiers: Any) -> str:
    """``exempt``, ``elevated`` or ``standard`` (the engine's ``_classify_tool``)."""
    if tool_name in tool_tiers.get("exempt", []):
        return TIER_EXEMPT
    if tool_name in tool_tiers.get("elevated", []):
        return TIER_ELEVATED
    for pattern in tool_tiers.get("elevated_patterns", []):
        if fnmatch.fnmatch(tool_name, pattern):
            return TIER_ELEVATED
    if tool_name in tool_tiers.get("standard", []):
        return TIER_STANDARD
    # Unknown tools default to elevated: fail toward scrutiny.
    return TIER_ELEVATED


def tool_permitted(manifest: Any, tool_name: Any) -> bool:
    """Whether a ``permitted_tools`` glob matches (the engine's ``_tool_permitted``)."""
    permitted = manifest.get("permitted_tools", [])
    if not permitted:
        return False
    for pattern in permitted:
        if fnmatch.fnmatch(tool_name, pattern):
            return True
    return False


def conductor_tier_from_state(state: Any) -> Any:
    """The conductor tier a parsed conductor-state document names, or None.

    ``state["governance"]["conductor_tier"]`` as it is (any JSON value), None when
    either level is missing or not an object (``load_conductor_tier``, whose reader
    returned None for a missing or unparseable file and for any error here).
    """
    try:
        return state.get("governance", {}).get("conductor_tier")
    except Exception:
        return None


def decide(manifest: Any, tool_name: Any, tool_tiers: Any, conductor_tier: Any,
           record: Optional[Callable[[AuditStep], Any]] = None) -> EngineDecision:
    """The engine's decision for one tool call (``PolicyEngine.evaluate``).

    ``record``, when given, is called with each ``AuditStep`` as the engine makes it,
    before the next check runs, so a host that writes it there writes exactly the rows
    the engine wrote, in its order, even when a later check raises.
    """
    steps = []

    def step(s: AuditStep) -> None:
        steps.append(s)
        if record is not None:
            record(s)

    tier = classify_tool(tool_name, tool_tiers)

    # Exempt tools: always allowed, audited without waiting.
    if tier == TIER_EXEMPT:
        step(AuditStep(EMIT_NOWAIT, TOOL_INVOKED, "allow"))
        return EngineDecision(ACTION_ALLOW, steps=tuple(steps))

    # 1. Tool in permitted_tools?
    if not tool_permitted(manifest, tool_name):
        step(AuditStep(EMIT, POLICY_DENY, "deny", {"deny_reason": "tool_not_permitted"}))
        return EngineDecision(ACTION_DENY, REASON_NOT_PERMITTED, "permitted_tools", tuple(steps))

    # 2. Autonomy depth exhausted: an unscheduled gate (the agent ran out of budget),
    # also counted as an escalation.
    if manifest.get("max_autonomy_depth", 0) <= 0:
        step(AuditStep(EMIT, CIRCUIT_BREAK, "escalate"))
        step(AuditStep(EMIT, AGENT_ESCALATE, "escalate", {
            "escalation_kind": "boundary",
            "from_agent": manifest.get("agent_id", "unknown"),
            "task_description_hash": "",
            "retry_count": 0,
            "operator_action_requested": "extend autonomy depth or take over",
        }))
        step(AuditStep(HUMAN_GATE, gate_reason="autonomy_depth_exhausted",
                       gate_kind="unscheduled"))
        return EngineDecision(ACTION_HUMAN_GATE, REASON_DEPTH, "depth_exhausted", tuple(steps))

    # 3. Human approval required by the manifest: a scheduled gate.
    if manifest.get("human_required", False):
        step(AuditStep(HUMAN_GATE, gate_reason="manifest_required", gate_kind="scheduled"))
        return EngineDecision(ACTION_HUMAN_GATE, REASON_MANIFEST, "manifest_required",
                              tuple(steps))

    # Conductor tier matrix.
    effective_tier = conductor_tier or DEFAULT_CONDUCTOR_TIER

    # MAJOR + elevated: always a (scheduled) human gate.
    if tier == TIER_ELEVATED and effective_tier == "MAJOR":
        step(AuditStep(HUMAN_GATE, detail={"conductor_tier": effective_tier},
                       gate_reason="major_tier_elevated_tool", gate_kind="scheduled"))
        return EngineDecision(ACTION_HUMAN_GATE, REASON_TIER_MATRIX, "tier_matrix", tuple(steps))

    # Synchronous audit for an elevated tool or a STANDARD or MAJOR tier.
    if tier == TIER_ELEVATED or effective_tier in ("STANDARD", "MAJOR"):
        step(AuditStep(EMIT, POLICY_CHECK, "allow", {"conductor_tier": effective_tier}))
    else:
        step(AuditStep(EMIT_NOWAIT, TOOL_INVOKED, "allow"))
    return EngineDecision(ACTION_ALLOW, steps=tuple(steps))


def answer(decision: EngineDecision, human_gate_mode: Any = "",
           policy_mode: bool = False) -> HookAnswer:
    """The hook's answer to ``decision`` (pre_tool_check's policy-engine step).

    An allow is an allow; a deny blocks with ``[Governance] <reason>``; a human gate
    blocks with the operator text. ``human_gate_mode`` is the raw value of the host's
    ``GOVERNANCE_HUMAN_GATE_MODE``: ``audit`` (any case, surrounding space ignored)
    records a human gate and allows it, unless ``policy_mode`` (a root-owned policy
    directory is configured), because the agent can set that variable.
    """
    action = decision.action
    reason = decision.reason
    if action == ACTION_ALLOW:
        return HookAnswer(ALLOW, ACTION_ALLOW, "", decision)
    if action == ACTION_DENY:
        return HookAnswer(Verdict(Decision.DENY, reason="[Governance] %s" % (reason,), policy=NAME),
                          ACTION_DENY, str(reason), decision)
    if action == ACTION_HUMAN_GATE:
        mode = human_gate_mode if isinstance(human_gate_mode, str) else ""
        if mode.strip().lower() == "audit" and not policy_mode:
            return HookAnswer(ALLOW, ACTION_HUMAN_GATE_AUDIT, str(reason), decision)
        return HookAnswer(Verdict(Decision.DENY, reason=HUMAN_GATE_TEXT % (reason,), policy=NAME),
                          ACTION_HUMAN_GATE, str(reason), decision)
    raise ValueError("unknown engine action %r" % (action,))


class PolicyEngine:
    """The policy. ``tool_tiers`` is the parsed tool-tier mapping (``exempt``,
    ``standard``, ``elevated``, ``elevated_patterns`` lists); ``manifest`` the calling
    agent's manifest, or a callable taking the event and returning it (None: the
    restrictive manifest); ``conductor_tier`` the current tier (None: ``STANDARD``);
    ``human_gate_mode`` and ``policy_mode`` as for ``answer``; ``record`` receives each
    audit step (see ``decide``). The defaults are the strict ones: no tool tiers (every
    tool is elevated) and nothing permitted."""

    name = NAME
    kinds = frozenset({EventKind.PRE_TOOL})

    def __init__(self, tool_tiers: Any = None, manifest: Any = None, conductor_tier: Any = None,
                 human_gate_mode: Any = "", policy_mode: bool = False,
                 record: Optional[Callable[[AuditStep], Any]] = None) -> None:
        self.tool_tiers = {} if tool_tiers is None else tool_tiers
        self.manifest = manifest
        self.conductor_tier = conductor_tier
        self.human_gate_mode = human_gate_mode
        self.policy_mode = policy_mode
        self.record = record

    def _manifest_for(self, event: Any) -> Any:
        manifest = self.manifest(event) if callable(self.manifest) else self.manifest
        return restrictive_manifest() if manifest is None else manifest

    def answer(self, event: Any) -> HookAnswer:
        """The ``HookAnswer`` for ``event``: ``evaluate``'s verdict with the audit labels.
        An event without a tool is a call with an empty tool name, as governance's hook
        read a payload without ``tool_name``."""
        tool = event.tool
        tool_name = tool.name if tool is not None else ""
        decision = decide(self._manifest_for(event), tool_name, self.tool_tiers,
                          self.conductor_tier, self.record)
        return answer(decision, self.human_gate_mode, self.policy_mode)

    def evaluate(self, event: Any, ctx: Any) -> Verdict:
        if event.kind not in self.kinds:
            return ALLOW
        return self.answer(event).verdict


POLICY = PolicyEngine()
