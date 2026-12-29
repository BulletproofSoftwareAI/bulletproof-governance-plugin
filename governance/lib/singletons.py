"""Governance singletons — lazy initialization for all core objects.

All four core objects share the same AuditBus instance. Initialized
lazily on first access. Imported by all hook scripts.

WI-11 extension: adds lazy getters for 8 security modules.
"""

import json
import time
from typing import Optional

from governance.lib import paths
from governance.lib.audit_bus import (
    TOKEN_FILE, AuditBus, _is_token_required, load_writer_key, report_unrecorded)
from governance.lib.memory_governor import MemoryGovernor
from governance.lib.policy_engine import PolicyEngine, load_tool_tiers
from governance.lib.trust_broker import ManifestRegistry, TrustBroker

# ---------------------------------------------------------------------------
# Module-level singletons
# ---------------------------------------------------------------------------
_audit_bus: Optional[AuditBus] = None
_audit_key_problem: Optional[str] = None
_policy_engine: Optional[PolicyEngine] = None
_trust_broker: Optional[TrustBroker] = None
_registry: Optional[ManifestRegistry] = None
_governor: Optional[MemoryGovernor] = None

# Security module singletons (WI-11)
_security_qdrant = None
_security_config = None
_behavioral_monitor = None
_identity_lifecycle = None
_memory_integrity = None
_coordination_scorer = None
_threat_detection = None
_guardian_agent = None


def get_audit_bus(max_wait_s: Optional[float] = None) -> AuditBus:
    """The shipped callers' bus. max_wait_s (see AuditBus) counts on the first call."""
    global _audit_bus, _audit_key_problem
    if _audit_bus is None:
        key, pinned = None, True
        if _is_token_required():
            start = time.monotonic()
            key, _audit_key_problem, pinned = load_writer_key(
                paths.ensure_data_dir() / TOKEN_FILE, paths.audit_db_path(),
                timeout=1.0 if max_wait_s is None else min(1.0, max_wait_s / 2))
            if max_wait_s is not None:
                max_wait_s = max(0.0, max_wait_s - (time.monotonic() - start))
            if _audit_key_problem:
                # Said once per process, before anything is decided.
                report_unrecorded("GOVERNANCE_AUDIT_REQUIRE_TOKEN is on",
                                  "%s. The bus refuses this process's %s; decisions still "
                                  "apply" % (_audit_key_problem, "records" if pinned else
                                             "records, except those of low-risk calls"))
        # Per-user data dir, outside the versioned plugin directory (governance/lib/paths.py).
        _audit_bus = AuditBus(
            db_path=paths.audit_db_path(),
            buffer_path=paths.audit_buffer_path(),
            max_wait_s=max_wait_s,
            service_token=key, own_writer=key is not None, background_gated=pinned)
    return _audit_bus


def audit_key_problem() -> Optional[str]:
    """Why the write gate refuses this process's records; None when it does not."""
    get_audit_bus()
    return _audit_key_problem


def get_registry() -> ManifestRegistry:
    global _registry
    if _registry is None:
        _registry = ManifestRegistry(
            registry_path=paths.ensure_data_dir() / "active-manifests.json")
    return _registry


def get_policy_engine() -> PolicyEngine:
    global _policy_engine
    if _policy_engine is None:
        _policy_engine = PolicyEngine(
            audit_bus=get_audit_bus(),
            tool_tiers=load_tool_tiers())
    return _policy_engine


def get_trust_broker() -> TrustBroker:
    global _trust_broker
    if _trust_broker is None:
        _trust_broker = TrustBroker(
            audit_bus=get_audit_bus(),
            manifest_registry=get_registry())
    return _trust_broker


def get_governor() -> MemoryGovernor:
    global _governor
    if _governor is None:
        _governor = MemoryGovernor(audit_bus=get_audit_bus())
    return _governor


# ---------------------------------------------------------------------------
# Session state helpers
# ---------------------------------------------------------------------------
def load_session_state() -> dict:
    state_path = paths.ensure_data_dir() / "session-state.json"
    if not state_path.exists():
        return {}
    try:
        return json.loads(state_path.read_text())
    except Exception:
        return {}


_MAX_SESSION_ID_LEN = 128  # the audit store's limit for audit_session_id


def session_id_for(input_data, session_state: Optional[dict] = None) -> Optional[str]:
    """The audit session a hook call belongs to.

    Claude Code sends the session as "session_id" in every hook's stdin JSON; that value
    wins. session-state.json's audit_session_id is only the fallback for a payload without
    one. The file is rewritten only by the SessionStart hook, which the default hooks.json
    does not arm, so keying on it made the per-session delegation cap span every session
    (a stale id locked dispatches out for good) or never fire (no id at all).
    """
    sid = input_data.get("session_id") if isinstance(input_data, dict) else None
    if isinstance(sid, str):
        sid = sid.strip()
        if 0 < len(sid) <= _MAX_SESSION_ID_LEN:
            return sid
    if session_state is None:
        session_state = load_session_state()
    return session_state.get("audit_session_id")


def write_session_state(state: dict) -> None:
    state_path = paths.ensure_data_dir() / "session-state.json"
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2))


# ---------------------------------------------------------------------------
# Pending human-gate tracking — bridges PreToolUse open and PostToolUse close
# so the outcome-collector can compute approval-gate latency.
# ---------------------------------------------------------------------------
def track_pending_gate(gate_id: str, tool_name: str,
                       gate_kind: str, started_iso: str) -> None:
    """Record an open human gate so the matching response can be paired later.

    gate_kind is "scheduled" (designed-in approval) or "unscheduled"
    (mid-flight friction). Stored in session-state.json so the next
    PostToolUse hook can detect the response and emit HUMAN_GATE_RESPONSE.
    """
    try:
        state = load_session_state()
        state["pending_gate"] = {
            "gate_id": gate_id,
            "tool_name": tool_name,
            "gate_kind": gate_kind,
            "started_iso": started_iso,
        }
        write_session_state(state)
    except Exception:
        # Tracking failure must not block the gate emission itself.
        pass


def consume_pending_gate() -> dict:
    """Pop the pending gate record (one-shot) — returns {} if none.

    Called by post_tool_metrics.py once the operator response is observed
    or the gate is judged abandoned.
    """
    try:
        state = load_session_state()
        pending = state.pop("pending_gate", None)
        if pending is not None:
            write_session_state(state)
            return pending
    except Exception:
        pass
    return {}


def peek_pending_gate() -> dict:
    """Read the pending gate without clearing it. Returns {} if none."""
    try:
        return load_session_state().get("pending_gate", {}) or {}
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Security module getters (WI-11)
# ---------------------------------------------------------------------------
def get_security_config():
    """Lazy-load security configuration."""
    global _security_config
    if _security_config is None:
        from governance.lib.security.security_config import load_security_config
        _security_config = load_security_config()
    return _security_config


def get_security_qdrant():
    """Lazy-init shared Qdrant client for security collections."""
    global _security_qdrant
    if _security_qdrant is None:
        from governance.lib.security.qdrant_client import SecurityQdrantClient
        config = get_security_config()
        _security_qdrant = SecurityQdrantClient(url=config.qdrant_url)
    return _security_qdrant


def get_behavioral_monitor():
    """Lazy-init behavioral monitor."""
    global _behavioral_monitor
    if _behavioral_monitor is None:
        from governance.lib.security.behavioral_monitor import BehavioralMonitor
        _behavioral_monitor = BehavioralMonitor(
            qdrant=get_security_qdrant(),
            audit_bus=get_audit_bus(),
            config=get_security_config(),
        )
    return _behavioral_monitor


def get_identity_lifecycle():
    """Lazy-init identity lifecycle manager."""
    global _identity_lifecycle
    if _identity_lifecycle is None:
        from governance.lib.security.identity_lifecycle import IdentityLifecycleManager
        _identity_lifecycle = IdentityLifecycleManager(
            qdrant=get_security_qdrant(),
            audit_bus=get_audit_bus(),
            config=get_security_config(),
            registry=get_registry(),
            policy_engine=get_policy_engine(),
        )
    return _identity_lifecycle


def get_memory_integrity():
    """Lazy-init memory integrity verifier."""
    global _memory_integrity
    if _memory_integrity is None:
        from governance.lib.security.memory_integrity import MemoryIntegrityVerifier
        _memory_integrity = MemoryIntegrityVerifier(
            qdrant=get_security_qdrant(),
            audit_bus=get_audit_bus(),
            config=get_security_config(),
        )
    return _memory_integrity


def get_coordination_scorer():
    """Lazy-init coordination scorer."""
    global _coordination_scorer
    if _coordination_scorer is None:
        from governance.lib.security.coordination_scorer import CoordinationScorer
        _coordination_scorer = CoordinationScorer(
            qdrant=get_security_qdrant(),
            audit_bus=get_audit_bus(),
            config=get_security_config(),
        )
    return _coordination_scorer


def get_threat_detection():
    """Lazy-init threat detection engine."""
    global _threat_detection
    if _threat_detection is None:
        from governance.lib.security.threat_detection import ThreatDetectionEngine
        _threat_detection = ThreatDetectionEngine(
            qdrant=get_security_qdrant(),
            audit_bus=get_audit_bus(),
            config=get_security_config(),
        )
    return _threat_detection


def get_guardian_agent():
    """Lazy-init Guardian Agent."""
    global _guardian_agent
    if _guardian_agent is None:
        from governance.lib.security.guardian_agent import GuardianAgent
        _guardian_agent = GuardianAgent(
            qdrant=get_security_qdrant(),
            audit_bus=get_audit_bus(),
            config=get_security_config(),
            identity_mgr=get_identity_lifecycle(),
        )
    return _guardian_agent
