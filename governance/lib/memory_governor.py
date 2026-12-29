"""Governance memory governor — content classification and approval gates.

Classifies memory write content, enforces agent ceiling,
tags provenance, gates restricted/confidential writes.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from governance.lib import yamlcompat as yaml  # PyYAML when present, else the stdlib subset parser

from governance.lib.audit_bus import AuditBus, EventType, record_decision

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
CLASSIFICATION_ORDER = ["public", "internal", "confidential", "restricted"]


# ---------------------------------------------------------------------------
# GovernanceDecision
# ---------------------------------------------------------------------------
@dataclass
class GovernanceDecision:
    action: str              # allow, block, human_gate
    classification: str      # public, internal, confidential, restricted
    provenance: Optional[dict] = field(default=None)
    reason: str = ""
    gate_type: str = ""      # ceiling_exceeded | restricted_blocked | confidential_queued


# ---------------------------------------------------------------------------
# MemoryGovernor
# ---------------------------------------------------------------------------
class MemoryGovernor:
    def __init__(self, audit_bus: AuditBus):
        self.audit_bus = audit_bus
        self.classification_patterns = load_classification_patterns()

    def _classify_content(self, content: str) -> str:
        """Pattern-match content to classification level. Highest match wins."""
        for level in reversed(CLASSIFICATION_ORDER):  # restricted first
            if level == "public":
                continue
            patterns = self.classification_patterns.get(level, [])
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return level
        return "public"

    def classify_and_gate(self, manifest: dict, content: str,
                          tool_input: dict) -> GovernanceDecision:
        """Classify content and apply governance gates.

        Returns GovernanceDecision with action and optional provenance tags.
        """
        # 1. Classify content
        classification = self._classify_content(content)

        # 2. Ceiling check — agent can't write above its classification
        agent_ceiling = manifest.get("data_classification", "public")
        if CLASSIFICATION_ORDER.index(classification) > \
           CLASSIFICATION_ORDER.index(agent_ceiling):
            record_decision(
                self.audit_bus, EventType.POLICY_DENY, manifest,
                tool_name="mcp__claude-memory__memory_store",
                outcome="deny",
                detail={
                    "deny_reason": "classification_ceiling_exceeded",
                    "content_classification": classification,
                    "agent_ceiling": agent_ceiling})
            return GovernanceDecision(
                "block", classification,
                reason=f"Content classified '{classification}' exceeds "
                       f"agent ceiling '{agent_ceiling}'",
                gate_type="ceiling_exceeded")

        # 3. Restricted = block (never persist before approval)
        if classification == "restricted":
            record_decision(
                self.audit_bus, EventType.POLICY_DENY, manifest,
                tool_name="mcp__claude-memory__memory_store",
                outcome="deny",
                detail={
                    "deny_reason": "restricted_content_blocked",
                    "classification": classification})
            return GovernanceDecision(
                "block", classification,
                reason="Restricted content blocked — requires human "
                       "approval via /governance-review before storage",
                gate_type="restricted_blocked")

        # 4. Confidential = queue-and-proceed (persists with pending_review tag).
        # SCHEDULED gate — confidential classification is a designed-in policy,
        # not mid-flight friction. gate_id + gate_kind enable the
        # outcome-collector to pair this open with a HUMAN_GATE_RESPONSE later.
        if classification == "confidential":
            import uuid as _uuid
            from datetime import datetime as _dt, timezone as _tz
            from governance.lib.singletons import (
                track_pending_gate as _track_pending_gate)

            _gate_id = str(_uuid.uuid4())
            _started_iso = _dt.now(_tz.utc).isoformat()
            record_decision(
                self.audit_bus, EventType.HUMAN_GATE, manifest,
                tool_name="mcp__claude-memory__memory_store",
                outcome="escalate",
                detail={
                    "gate_id": _gate_id,
                    "gate_reason": "confidential_write_queued",
                    "gate_kind": "scheduled",
                    "prompt_shown": "Confidential memory write requires review",
                    "wait_start": _started_iso,
                    "classification": classification})
            _track_pending_gate(_gate_id,
                                "mcp__claude-memory__memory_store",
                                "scheduled", _started_iso)
            provenance = self._build_provenance(manifest)
            provenance["gov_approval_status"] = "pending_review"
            provenance["gov_gate_reason"] = (
                f"Classification '{classification}' requires review")
            return GovernanceDecision(
                "allow", classification, provenance,
                reason=f"Queued for review ('{classification}')",
                gate_type="confidential_queued")

        # 5. Public/internal — build provenance and allow
        provenance = self._build_provenance(manifest)
        record_decision(
            self.audit_bus, EventType.MEMORY_WRITE, manifest,
            tool_name="mcp__claude-memory__memory_store",
            outcome="allow",
            detail={
                "classification": classification,
                "collection": tool_input.get("collection", "claude_memories")})

        return GovernanceDecision("allow", classification, provenance)

    def _build_provenance(self, manifest: dict) -> dict:
        """Build provenance metadata tags for memory writes."""
        return {
            "gov_manifest_id": manifest.get("manifest_id", "unknown"),
            "gov_agent_id": manifest.get("agent_id",
                                         manifest.get("manifest_id", "unknown")),
            "gov_manifest_version": manifest.get("manifest_version"),
            "gov_manifest_hash": manifest.get("manifest_hash"),
            "gov_trust_level": manifest.get("trust_level"),
            "gov_classification": manifest.get("data_classification"),
            "gov_session_id": manifest.get("audit_session_id"),
            "gov_task_id": manifest.get("task_id"),
            "gov_timestamp": datetime.now(timezone.utc).isoformat(),
        }


# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------
def load_classification_patterns(path: Optional[Path] = None) -> dict:
    """Load content classification patterns from YAML."""
    if path is None:
        from governance.lib import paths
        r = paths.read_policy("classification-patterns.yaml")
        if r.text is None:
            # {} would classify everything as public (fail open), so the strict default
            # in policy mode sends every write down the confidential (review) path.
            if not r.policy_mode:  # policy mode already reported the refusal
                paths.config_problem("classification-patterns.yaml", r.refused or "missing",
                                     "no classification patterns: memory writes are not "
                                     "classified")
            return _strict_patterns() if r.strict else {}
        try:
            data = yaml.safe_load(r.text) or {}
        except Exception as e:
            paths.config_problem("classification-patterns.yaml", "does not parse (%s: %s)"
                                 % (type(e).__name__, e),
                                 "using strict defaults" if r.policy_mode
                                 else "no classification patterns: memory writes are not "
                                      "classified")
            data = None
        if not isinstance(data, dict):
            return _strict_patterns() if r.policy_mode else {}
        return data
    try:
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


# Built into the code so a refused file cannot drop them: the "restricted" patterns of
# the shipped state/classification-patterns.yaml (tests/test_policy_files.py keeps the
# two equal).
BUILTIN_RESTRICTED_PATTERNS = [
    r'\b(password|secret|api[_-]?key|private[_-]?key|token|credential)\s*[:=]\s*\S+',
    r'\b\d{3}-\d{2}-\d{4}\b',
    r'-----BEGIN\s+(RSA|EC|PRIVATE)\s+KEY-----',
    r'\b(bearer\s+[a-zA-Z0-9\-._~+/]+=*)\b',
    r'\bsession[_-]?token\s*[:=]\s*[A-Za-z0-9_\-.+/]{16,}',
    r'\b(mfa[_-]?otp|totp|hotp)\s*[:=]\s*\d{6,8}\b',
    r'\b[Bb]earer\s+ey[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b',
    r'\bAKIA[0-9A-Z]{16}\b',
    r'\b(ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b',
    r'\bAIzaSy[A-Za-z0-9_\-]{33}\b',
    r'\bya29\.[0-9A-Za-z_\-]{20,}\b',
    r'\b-----BEGIN\s+(GOOGLE|GCP|AWS|SERVICE\s+ACCOUNT)\s+PRIVATE\s+KEY-----',
    r'\b"private_key_id"\s*:\s*"[a-f0-9]{40}"',
]

# The strict default when a root-owned classification file is refused: the built-in
# restricted patterns still block, and everything else is "confidential" (queued for
# review), never "public".
STRICT_CLASSIFICATION_PATTERNS = {"restricted": BUILTIN_RESTRICTED_PATTERNS,
                                  "confidential": [r"(?s)^"]}


def _strict_patterns() -> dict:
    return {k: list(v) for k, v in STRICT_CLASSIFICATION_PATTERNS.items()}
