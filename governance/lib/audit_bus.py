"""Governance audit bus — SQLite-backed, hash-chained, append-only event store.

All governance actions emit events here. WAL mode for concurrent writes.
Bounded queue for async emission. Buffer fallback for resilience.
Every row is appended through the bp-chain v1 hash chain (governance/lib/audit_chain.py).
Standard library only: nothing on the write path may need a third-party package.
"""

import atexit
import hmac
import json
import logging
import os
import queue
import re
import secrets
import shutil
import sqlite3
import stat
import sys
import threading
import time
import unicodedata
import uuid
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Optional, Tuple

from governance.lib import audit_chain

logger = logging.getLogger("governance.audit_bus")


# ---------------------------------------------------------------------------
# Audit Access Control (PRD 18 Pillar 4 — REQ-RCA-007)
# ---------------------------------------------------------------------------
# Audit storage MUST be inaccessible to NHI agents — only the audit service
# account can read/write. In a single-process Python plugin this is enforced
# in three layers:
#
#   1. Filesystem: audit DB file mode is forced to 0600 at every connection
#      open. Only the OS user running the governance plugin can read/write.
#      Production deployments should run as a dedicated `gov-audit` user.
#
#   2. Service token: callers must possess a 32-byte (64-hex) audit service token to
#      use the write path. The operator creates it with `governance-audit init-token`:
#      the token goes to `<data dir>/audit.token` (0600) and its SHA-256 is pinned in the
#      store. With the gate on, the shipped hooks and services read the file
#      (load_writer_key) and compare it with the pin. Without the right token their
#      records are refused and reported (report_unrecorded); their decisions stand.
#      This does not stop a process of the same OS user that reads the file, writes the
#      database directly or runs without the setting.
#
#   3. Tamper evidence: every row is appended through the bp-chain v1 hash chain
#      (governance/lib/audit_chain.py). Each row stores the previous row's hash, the
#      row's own hash covers every column, checkpoints commit to Merkle roots, and
#      `governance-audit verify` names the first broken link. SQLite triggers refuse
#      UPDATE, DELETE and un-chained INSERTs; the triggers only stop bugs and casual
#      edits (whoever can write the file can drop them), the chain is the evidence.
#      Checkpoints are unsigned: anchoring them outside this file (the compliance
#      ledger, or a copy the agent cannot write) is what defeats a full rewrite.
#
# Read access is allowed without a token (auditors/dashboards must be able to
# query) but is logged. Production deployments may further restrict reads via
# the OS-level file permission combined with running the plugin under a
# dedicated user.
class AuditAccessDenied(PermissionError):
    """Raised when a caller without the service token attempts to write."""


# Sentinel used by the test harness to bypass token enforcement so that
# existing tests do not need to thread a token through every fixture. When
# the env var below is unset (default), enforcement is *advisory* — writes
# proceed but a warning is logged. This preserves backwards compatibility
# while still recording attempted bypass for forensic review.
_REQUIRE_TOKEN_ENV = "GOVERNANCE_AUDIT_REQUIRE_TOKEN"


def _is_token_required() -> bool:
    return os.environ.get(_REQUIRE_TOKEN_ENV, "").strip().lower() in (
        "1", "true", "yes", "on")


def _audit_db_file_mode(path: Path) -> Optional[int]:
    """Return the audit DB file's permission bits, or None if missing."""
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        return None


def _enforce_db_file_mode(path: Path, mode: int = 0o600) -> None:
    """Force the audit DB file (and its WAL/SHM companions) to a restrictive
    mode (default 0600).

    REQ-RCA-007: only the audit service OS account should be able to read or
    write the file. Idempotent — chmod is a no-op if already correct.

    Hardening (Phase 5 adversarial review):
      - Also tighten the SQLite WAL/SHM companion files (`<path>-wal`,
        `<path>-shm`). They contain the most recent uncommitted writes;
        leaving them at umask-default mode would defeat the chmod on the
        main DB file.
    """
    targets = [path]
    # SQLite WAL mode creates `-wal` and `-shm` companions next to the DB.
    # Their existence depends on whether WAL has been initialized; chmod
    # them when present.
    targets.append(Path(str(path) + "-wal"))
    targets.append(Path(str(path) + "-shm"))
    for target in targets:
        try:
            if target.exists():
                current = stat.S_IMODE(target.stat().st_mode)
                if current != mode:
                    os.chmod(target, mode)
        except OSError:
            # On Windows or restrictive filesystems chmod may be a partial
            # no-op. The application-level token check still applies —
            # file-mode is defense-in-depth.
            pass


_TOKEN_REGEX = __import__("re").compile(r"^[0-9a-f]{64}$")


def load_or_generate_service_token(token_path: Path) -> str:
    """Load the audit service token, or generate it on first call.

    The token is a 64-byte hex-encoded random secret stored at `token_path`
    with 0600 permissions. Callers possessing the file's contents (e.g. the
    governance plugin process running as the audit service user) can use the
    audit write path; callers without it cannot when enforcement is on.

    Hardening (Phase 5 adversarial review):
      - Atomic create-with-mode using O_CREAT|O_EXCL|O_WRONLY + 0o600 so
        the token never appears on disk at the umask-default permission
        even briefly (TOCTOU window closed).
      - Strict re-validation on read: the file MUST contain exactly 64
        lowercase hex characters; otherwise raise — never silently accept
        a corrupted or truncated token, never .strip() a value that may
        have been hand-edited or partially overwritten.
    """
    if token_path.exists():
        raw = token_path.read_text().strip()
        if not _TOKEN_REGEX.match(raw):
            raise ValueError(
                f"audit service token at {token_path} is malformed "
                "(expected 64 lowercase hex chars); refusing to load — "
                "delete the file to regenerate")
        return raw

    token_path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(32)  # 64 hex chars, 32 bytes of entropy
    fd = os.open(
        str(token_path),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        with os.fdopen(fd, "w") as f:
            f.write(token)
    except Exception:
        # If write fails, remove the half-written file so a retry can
        # recreate atomically.
        try:
            token_path.unlink()
        except OSError:
            pass
        raise
    return token


TOKEN_FILE = "audit.token"


def read_service_token(token_path: Path) -> str:
    """The token in an existing file. Raises OSError or ValueError, without the content,
    when the file is a symlink, not a regular file, not the caller's own, open to group or
    others, or does not hold exactly one token. Never creates it."""
    fd = os.open(str(token_path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("it is not a regular file")
        if st.st_uid != os.geteuid():
            raise ValueError("it belongs to another user")
        if st.st_mode & 0o077:
            raise ValueError("group or others have access to it (it must be mode 0600)")
        raw = os.read(fd, 66)   # one byte more than a key and its newline
    finally:
        os.close(fd)
    token = raw.decode("ascii", "replace")
    if len(raw) == 65 and token.endswith("\n"):
        token = token[:-1]
    if len(token) != 64 or not _TOKEN_REGEX.match(token):
        raise ValueError("it does not hold 64 lowercase hex characters and nothing else")
    return token


def load_writer_key(token_path: Path, db_path: Path, timeout: float = 1.0
                    ) -> Tuple[Optional[str], Optional[str], bool]:
    """(token, None, True) when the token file holds the key pinned in the store, else
    (None, reason, pinned). ``pinned`` is False only when the store certainly has no pin.
    The reason never contains the key. Never raises."""
    setup = "run governance-audit init-token"
    pinned = True
    try:
        pin = None
        if db_path.exists():
            # mode=rw: a store that disappears here is not created again, empty.
            conn = sqlite3.connect(db_path.absolute().as_uri() + "?mode=rw", uri=True,
                                   timeout=timeout)
            try:
                pin = audit_chain.writer_key_pin(conn)
            finally:
                conn.close()
        pinned = pin is not None
    except Exception as exc:  # noqa: BLE001 - whatever the store holds, the caller decides
        return None, "the key pinned in the store cannot be read (%s)" % type(exc).__name__, True
    try:
        token = read_service_token(token_path)
    except FileNotFoundError:
        return None, "there is no %s; %s" % (TOKEN_FILE, setup), pinned
    except ValueError as exc:
        return None, "%s cannot be used: %s" % (TOKEN_FILE, exc), pinned
    except Exception as exc:  # noqa: BLE001
        return None, "%s cannot be read (%s)" % (TOKEN_FILE, type(exc).__name__), pinned
    if pin is None:
        return None, "no key is pinned in the store; %s" % setup, False
    if not hmac.compare_digest(audit_chain.writer_key_sha256(token).encode(),
                               pin.encode("utf-8", "replace")):
        return None, "%s does not hold the key pinned in the store" % TOKEN_FILE, True
    return token, None, True


# ---------------------------------------------------------------------------
# Event Types
# ---------------------------------------------------------------------------
class EventType(str, Enum):
    TOOL_INVOKED = "tool_invoked"
    DELEGATION_EVENT = "delegation_event"
    CONTEXT_PRESSURE = "context_pressure"
    MEMORY_WRITE = "memory_write"
    MEMORY_READ = "memory_read"
    POLICY_CHECK = "policy_check"
    POLICY_DENY = "policy_deny"
    HUMAN_GATE = "human_gate"
    HUMAN_GATE_RESPONSE = "human_gate_response"
    AGENT_ESCALATE = "agent_escalate"
    MANIFEST_LOADED = "manifest_loaded"
    MANIFEST_DERIVED = "manifest_derived"
    TRUST_CHECK = "trust_check"
    TRUST_DENY = "trust_deny"
    CIRCUIT_BREAK = "circuit_break"
    BUFFER_REPLAY = "buffer_replay"

    # --- Security Runtime Events (WI-11) ---
    SECURITY_BEHAVIORAL_ANOMALY = "security.behavioral_anomaly"
    SECURITY_IDENTITY_TRANSITION = "security.identity_transition"
    SECURITY_MEMORY_INTEGRITY = "security.memory_integrity"
    SECURITY_QUARANTINE_ACTION = "security.quarantine_action"
    SECURITY_THREAT_DETECTED = "security.threat_detected"
    SECURITY_GUARDIAN_ACTION = "security.guardian_action"
    SECURITY_COORDINATION_ALERT = "security.coordination_alert"
    SECURITY_INJECTION_BLOCKED = "security.injection_blocked"
    SECURITY_EXFILTRATION_ALERT = "security.exfiltration_alert"
    SECURITY_ESCALATION_BLOCKED = "security.escalation_blocked"
    SECURITY_TOOL_ABUSE = "security.tool_abuse"
    SECURITY_IDENTITY_ROTATION = "security.identity_rotation"

    # --- External producers via the host audit-ingest receiver (REQ-OBS-005/006) ---
    ECONOMICS_COST_EVENT           = "economics.cost_event"
    ECONOMICS_BUDGET_WARNING       = "economics.budget_warning"
    ECONOMICS_BUDGET_BREACH        = "economics.budget_breach"
    ECONOMICS_BUDGET_ENFORCEMENT   = "economics.budget_enforcement"
    ECONOMICS_ANOMALY_DETECTED     = "economics.anomaly_detected"
    ECONOMICS_MODEL_ROUTED         = "economics.model_routed"
    ECONOMICS_CACHE_SAVINGS        = "economics.cache_savings"
    ECONOMICS_CHARGEBACK_GENERATED = "economics.chargeback_generated"
    SECURITY_RUNTIME_EVENT         = "security.runtime_event"

    # --- Session steps (hooks/audit_step.py and the PreToolUse hooks) ---
    # One row per step of a Claude Code session, keyed by session_id, build_id and,
    # for tool steps, tool_use_id. Free text (the prompt, tool input, tool output, the
    # final message) is stored in audit_payloads and only its hash enters the chain.
    PROMPT       = "prompt"          # UserPromptSubmit
    TOOL_CALL    = "tool_call"       # PreToolUse
    TOOL_RESULT  = "tool_result"     # PostToolUse / PostToolUseFailure
    DECISION     = "decision"        # a governance hook let a tool call through
    REFUSAL      = "refusal"         # a governance hook or the harness refused a call
    GATE_VERDICT = "gate_verdict"    # the approval gate's verdict on a gated call
    STOP         = "stop"            # Stop / SubagentStop / StopFailure


# Detail schema contract — not enforced at write, validated during export
DETAIL_SCHEMAS = {
    "tool_invoked": ["tool_input_hash", "tool_args_count"],
    "delegation_event": [
        "delegation_reason", "delegation_token",
        "task_description_hash", "target_trust_level",
        "target_classification", "autonomy_depth_remaining",
    ],
    "policy_check": [
        "rules_evaluated", "rules_matched", "evaluation_ms",
        "conductor_tier",
    ],
    "policy_deny": ["deny_reason", "rule_id", "suggested_escalation"],
    # gate_kind: "scheduled" = designed-in approval gate (External Comms,
    #            Data Classification) — these are not friction.
    #            "unscheduled" = mid-flight escalation triggered by agent
    #            confusion, missing context, or operator override request.
    # gate_id: UUID — correlates with the matching human_gate_response.
    "human_gate": [
        "gate_id", "gate_reason", "gate_kind",
        "prompt_shown", "wait_start",
    ],
    # Pairs with the originating HUMAN_GATE event via gate_id.
    # response_action: approve | deny | edit | timeout | abandon
    # wait_end: ISO timestamp when the operator responded.
    # latency_ms: convenience field = wait_end - wait_start in ms.
    "human_gate_response": [
        "gate_id", "response_action", "wait_end", "latency_ms",
    ],
    # Emitted when an agent gives up and bounces work back to the operator
    # (e.g. ambiguous spec, missing data, repeated tool failure, manifest
    # boundary violation that requires human discretion). Distinct from
    # HUMAN_GATE — gates are designed-in approval points; escalations are
    # workflow friction.
    # escalation_kind: ambiguity | missing_context | tool_failure | boundary | other
    "agent_escalate": [
        "escalation_kind", "from_agent", "task_description_hash",
        "retry_count", "operator_action_requested",
    ],
    "memory_write": ["collection", "chunk_count", "classification_source"],
    "memory_read": ["collection", "query_hash", "results_count"],
    "trust_check": [
        "requester_trust", "target_trust", "permission_requested",
    ],
    "trust_deny": ["deny_reason", "delta_trust_level"],

    # --- Security Runtime Detail Schemas (WI-11) ---
    "security.behavioral_anomaly": [
        "metric", "observed_value", "baseline_mean", "baseline_stddev",
        "z_score", "severity", "agent_class",
    ],
    "security.identity_transition": [
        "from_state", "to_state", "trigger", "credential_id",
        "scope_snapshot",
    ],
    "security.identity_rotation": [
        "old_credential_id", "new_credential_id", "rotation_trigger",
        "revocation_delay_ms",
    ],
    "security.memory_integrity": [
        "stage", "reason", "action", "anomaly_score",
        "semantic_similarity", "entry_id",
    ],
    "security.quarantine_action": [
        "entry_id", "quarantine_reason", "quarantine_stage",
        "target_collection", "action_type",
    ],
    "security.threat_detected": [
        "threat_type", "severity", "evidence_hash",
        "recommended_action", "blocked",
    ],
    "security.guardian_action": [
        "assessment_score", "action_taken", "autonomy_level",
        "was_downgraded", "original_action", "event_type_trigger",
    ],
    "security.coordination_alert": [
        "alert_type", "css_score", "tue_score", "agent_pair",
        "collusion_penalty",
    ],
    "security.injection_blocked": [
        "detection_method", "pattern_matched", "similarity_score",
        "content_hash",
    ],
    "security.exfiltration_alert": [
        "host", "data_size_bytes", "session_volume_total",
        "baseline_mean", "z_score",
    ],
    "security.escalation_blocked": [
        "tool_requested", "authorized_scope", "path_requested",
    ],
    "security.tool_abuse": [
        "detection_method", "calls_in_window", "threshold",
        "tool_sequence",
    ],

    # --- External producers (documentation-only; keys mirror
    # agent-economics src/audit/event-types.ts and runtime-security) ---
    "economics.cost_event": [
        "event_type", "model", "input_tokens", "output_tokens",
        "cache_read_tokens", "cost_cents", "latency_ms", "project_id",
        "feature_id", "routed_tier",
    ],
    "economics.budget_warning": [
        "scope_type", "scope_id", "threshold_pct", "spent_cents",
        "cap_cents", "action_taken",
    ],
    "economics.budget_breach": [
        "scope_type", "scope_id", "threshold_pct", "spent_cents",
        "cap_cents", "action_taken", "downgraded_from", "downgraded_to",
    ],
    "economics.budget_enforcement": [
        "scope_type", "scope_id", "threshold_pct", "spent_cents",
        "cap_cents", "action_taken", "checkpoint_saved", "tasks_queued",
    ],
    "economics.anomaly_detected": [
        "agent_id", "task_id", "cost_cents", "baseline_avg_cents",
        "multiplier", "action_taken", "requires_investigation",
    ],
    "economics.model_routed": [
        "task_type", "complexity_signals", "selected_tier",
        "selected_model", "estimated_cost_cents", "manual_override",
    ],
    "economics.cache_savings": [
        "layer", "key", "savings_cents", "tokens_saved",
        "cumulative_savings_cents",
    ],
    "economics.chargeback_generated": [
        "report_id", "period_start", "period_end", "scope_type",
        "scope_id", "total_cost_cents", "generation_ms",
    ],
    "security.runtime_event": [
        "rs_event_type", "severity", "source_service", "payload",
    ],

    # --- Session steps ---
    "prompt": ["hook_event", "prompt_id", "content_sha256", "content_bytes", "truncated"],
    "tool_call": ["hook_event", "content_sha256", "content_bytes", "truncated"],
    "tool_result": ["hook_event", "is_error", "duration_ms", "content_sha256",
                    "content_bytes", "truncated"],
    "decision": ["hook", "action"],
    "refusal": ["hook", "action", "reason"],
    "gate_verdict": ["gate", "action", "gated", "reason"],
    "stop": ["hook_event", "stop_hook_active", "content_sha256", "content_bytes"],
}

# PRD 18 REQ-RCA-001/002/004 — Human Attribution
#
# Every audit event MUST be traceable to an authenticated human identity. The
# `human_user_id` column carries this attribution. Reserved sentinel values:
#
#   'system'                  — background job / scheduler / agent autonomous
#                               action with no orchestrating human in scope.
#   'legacy_pre_attribution'  — pre-migration row (gap auditable for regulator
#                               queries; populated by the migration step).
#   <any other string>        — authenticated principal (OIDC user.sub or
#                               equivalent stable identifier).
#
# The application contract (`_build_event`) ALWAYS supplies a value, defaulting
# to 'system' when no human is available. The schema is therefore safe even
# without a NOT NULL constraint.
HUMAN_USER_ID_SYSTEM = "system"
HUMAN_USER_ID_LEGACY = "legacy_pre_attribution"

# Phase 5 hardening — defense-in-depth length caps so a single attribution
# field can't balloon the audit DB or its index.
HUMAN_USER_ID_MAX_LEN = 256
RESPONSIBLE_PERSON_MAX_LEN = 256
MFA_METHOD_MAX_LEN = 32
MFA_TIMESTAMP_MAX_LEN = 64


def _normalize_human_user_id(value: object) -> str:
    """Coerce a raw human_user_id value to a safe string for the audit DB.

    Phase 5 adversarial review: `_build_event` previously accepted any
    string (or non-string) the manifest dict carried, including empty
    strings, the legacy migration sentinel, or megabyte-long strings.
    The schema's NOT NULL DEFAULT 'system' covers NULL but not these
    out-of-band values. This helper enforces:

      - Non-empty after strip → else 'system'
      - Not equal to the legacy migration sentinel (rejects pollution
        from manifest dicts; legacy backfill goes through the migration
        step, not the runtime emit path)
      - Length-bounded to HUMAN_USER_ID_MAX_LEN
      - Coerced to str (a non-string value is replaced with 'system')
    """
    if not isinstance(value, str):
        return HUMAN_USER_ID_SYSTEM
    s = value.strip()
    if not s:
        return HUMAN_USER_ID_SYSTEM
    if s == HUMAN_USER_ID_LEGACY:
        # Legacy sentinel must never be set via runtime emit. The
        # migration code path writes it directly via ALTER TABLE
        # DEFAULT; runtime callers that try to forge it are coerced
        # to 'system' so an attacker can't poison new rows.
        return HUMAN_USER_ID_SYSTEM
    if len(s) > HUMAN_USER_ID_MAX_LEN:
        s = s[:HUMAN_USER_ID_MAX_LEN]
    return s


def _normalize_responsible_person(value: object) -> Optional[str]:
    """Coerce a raw responsible_person value. Returns None if unset/invalid."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    if len(s) > RESPONSIBLE_PERSON_MAX_LEN:
        s = s[:RESPONSIBLE_PERSON_MAX_LEN]
    return s


def _coerce_bool(value: object) -> bool:
    """Strict bool coercion that does NOT mistake the string 'false' for True.

    Phase 5: Python's ``bool('false')`` returns True (any non-empty string
    is truthy) which is dangerous for an MFA flag. Accept only:
      - actual bool
      - int 0/1
      - the strings 'true'/'1'/'yes'/'on' (case-insensitive) for True
      - the strings 'false'/'0'/'no'/'off' (case-insensitive) or '' for False
    Any other type returns False (fail-safe — better to record "MFA was
    not verified" than the opposite).
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        s = value.strip().lower()
        if s in ("true", "1", "yes", "on"):
            return True
        return False
    return False


def _truncate_str(value: object, cap: int) -> Optional[str]:
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    return s[:cap] if len(s) > cap else s

# ---------------------------------------------------------------------------
# External ingest (REQ-OBS-005/006, CISO C-4, C-8; endpoint contract E-2)
# ---------------------------------------------------------------------------
# Events from container producers (economics-api, runtime-security) reach the
# store only through the host audit-ingest receiver, which calls
# AuditBus.ingest_external(). Attribution and manifest fields are forced here,
# never taken from the producer.
class AuditStoreUnavailable(RuntimeError):
    """The audit store could not be written; nothing was committed or buffered."""


class ExternalEventInvalid(ValueError):
    """An external event failed validation. str(exc) is the short reason."""


EXTERNAL_EVENT_KEYS = frozenset({
    "event_id", "timestamp", "audit_session_id", "event_type", "agent_id",
    "tool_name", "task_id", "target_agent_id", "detail", "outcome",
})
DEFAULT_INGEST_MAX_AGE_SEC = 604800
INGEST_MAX_FUTURE_SEC = 300
INGEST_MAX_DETAIL_BYTES = 16384
INGEST_OUTCOMES = frozenset({"allow", "deny", "warn", "error", "info"})
# (name, min_len, max_len, required)
_INGEST_STR_FIELDS = (
    ("audit_session_id", 1, 128, True),
    ("agent_id", 1, 256, True),
    ("tool_name", 0, 128, False),
    ("task_id", 0, 128, False),
    ("target_agent_id", 0, 256, False),
)
_MAX_AGE_ENV = "GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC"
_MAX_AGE_WARNED = False


def _ingest_max_age_sec() -> int:
    """C-4 lower bound on event age. A positive integer env value wins;
    anything else logs one warning per process and returns the default."""
    global _MAX_AGE_WARNED
    raw = os.environ.get(_MAX_AGE_ENV)
    if raw is not None:
        try:
            value = int(raw)
        except ValueError:
            value = 0
        if value > 0:
            return value
        if not _MAX_AGE_WARNED:
            _MAX_AGE_WARNED = True
            logger.warning(
                "invalid GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC, using %d",
                DEFAULT_INGEST_MAX_AGE_SEC)
    return DEFAULT_INGEST_MAX_AGE_SEC


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


_EVENT_TYPE_VALUES = frozenset(e.value for e in EventType)


def _utf8_encodable(value: str) -> bool:
    """False for a string SQLite cannot store, e.g. a lone surrogate that a
    JSON "\\ud800" escape decodes to. The insert would raise UnicodeEncodeError,
    which is not a sqlite3.Error, so it must be rejected during validation."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def build_external_event(raw: dict, source: str, allowed_prefix: str,
                         received_at: str,
                         now: Optional[datetime] = None) -> dict:
    """Validate one producer event (E-2) and return the 22-key row dict.

    Raises ExternalEventInvalid with a short reason. Checks run in the
    contract order: unknown fields, event_id, timestamp window, event type and
    namespace, field lengths, outcome, detail.
    """
    if not isinstance(raw, dict):
        raise ExternalEventInvalid("invalid_event")
    unknown = set(raw) - EXTERNAL_EVENT_KEYS
    if unknown:
        raise ExternalEventInvalid(
            "unknown_field: " + ",".join(sorted(str(k) for k in unknown)))

    event_id = raw.get("event_id")
    try:
        if not isinstance(event_id, str) or \
                str(uuid.UUID(event_id)) != event_id.lower():
            raise ValueError
    except ValueError:
        raise ExternalEventInvalid("invalid_event_id") from None
    event_id = event_id.lower()

    ts_raw = raw.get("timestamp")
    try:
        if not isinstance(ts_raw, str):
            raise ValueError
        ts = datetime.fromisoformat(ts_raw)
    except ValueError:
        raise ExternalEventInvalid("invalid_timestamp") from None
    if ts.tzinfo is None or ts.utcoffset() is None:
        raise ExternalEventInvalid("invalid_timestamp")
    ts = ts.astimezone(timezone.utc)
    now = now if now is not None else _utcnow()
    if (ts - now).total_seconds() > INGEST_MAX_FUTURE_SEC:
        raise ExternalEventInvalid("future_timestamp")
    if (now - ts).total_seconds() > _ingest_max_age_sec():
        raise ExternalEventInvalid("stale_event")

    event_type = raw.get("event_type")
    if not isinstance(event_type, str) or event_type not in _EVENT_TYPE_VALUES:
        raise ExternalEventInvalid("unknown_event_type")
    if not event_type.startswith(allowed_prefix):
        raise ExternalEventInvalid(
            f"event_type {event_type} not allowed for source {source}")

    fields = {}
    for name, min_len, max_len, required in _INGEST_STR_FIELDS:
        value = raw.get(name)
        if value is None and not required:
            fields[name] = None
            continue
        if not isinstance(value, str) or len(value) < min_len \
                or not _utf8_encodable(value):
            raise ExternalEventInvalid(f"invalid_field: {name}")
        if len(value) > max_len:
            raise ExternalEventInvalid(f"field_too_long: {name}")
        fields[name] = value

    outcome = raw.get("outcome")
    if not isinstance(outcome, str) or outcome not in INGEST_OUTCOMES:
        raise ExternalEventInvalid("invalid_outcome")

    detail = raw.get("detail")
    if detail is not None and not isinstance(detail, dict):
        raise ExternalEventInvalid("invalid_detail")
    # Size is measured on compact UTF-8 JSON, the form producers serialize
    # (JSON.stringify), so a producer-side 16 KiB cap is never rejected here.
    # The UTF-8 encode also covers every nested key and string: a lone
    # surrogate anywhere in detail fails here instead of in the SQLite insert.
    try:
        size = len(json.dumps(detail or {}, separators=(",", ":"),
                              ensure_ascii=False, allow_nan=False)
                   .encode("utf-8"))
    except UnicodeEncodeError:
        raise ExternalEventInvalid("invalid_field: detail") from None
    except (TypeError, ValueError):
        raise ExternalEventInvalid("invalid_detail") from None
    if size > INGEST_MAX_DETAIL_BYTES:
        raise ExternalEventInvalid("detail_too_large")

    # C-8: the receiver's _ingest is authoritative; a producer copy is dropped.
    stored_detail = json.dumps({
        **{k: v for k, v in (detail or {}).items() if k != "_ingest"},
        "_ingest": {"source": source, "received_at": received_at},
    })

    return {
        "event_id": event_id,
        "timestamp": ts.isoformat(),
        "audit_session_id": fields["audit_session_id"],
        "event_type": event_type,
        "agent_id": fields["agent_id"],
        "manifest_id": None,
        "manifest_version": None,
        "manifest_hash": None,
        "trust_level": None,
        "data_classification": None,
        "autonomy_depth_remaining": None,
        "tool_name": fields["tool_name"],
        "task_id": fields["task_id"],
        "target_agent_id": fields["target_agent_id"],
        "context_hash": None,
        "detail": stored_detail,
        "outcome": outcome,
        "human_user_id": HUMAN_USER_ID_SYSTEM,
        "responsible_person": None,
        "mfa_verified": 0,
        "mfa_method": None,
        "mfa_timestamp": None,
    }

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    audit_session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    manifest_id TEXT,
    manifest_version TEXT,
    manifest_hash TEXT,
    trust_level INTEGER,
    data_classification TEXT,
    autonomy_depth_remaining INTEGER,
    tool_name TEXT,
    task_id TEXT,
    target_agent_id TEXT,
    context_hash TEXT,
    detail TEXT,
    outcome TEXT,
    human_user_id TEXT NOT NULL DEFAULT 'system',
    responsible_person TEXT,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    mfa_method TEXT,
    mfa_timestamp TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(audit_session_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_agent ON audit_events(agent_id);
CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_events(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_human_user ON audit_events(human_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_responsible_person ON audit_events(responsible_person);
CREATE INDEX IF NOT EXISTS idx_audit_mfa_verified ON audit_events(mfa_verified);
"""

# Columns that can be filtered in query()
_FILTERABLE_COLUMNS = {
    "event_id", "audit_session_id", "event_type", "agent_id",
    "manifest_id", "trust_level", "data_classification",
    "tool_name", "task_id", "target_agent_id", "outcome",
    "human_user_id", "responsible_person", "mfa_verified", "mfa_method",
    "build_id", "tool_use_id",
}


def _migrate_budget() -> float:
    """Seconds one process may spend hashing an old audit DB on open
    (GOVERNANCE_AUDIT_MIGRATE_BUDGET_S, default 2)."""
    try:
        v = float(os.environ.get("GOVERNANCE_AUDIT_MIGRATE_BUDGET_S", "2"))
    except ValueError:
        return 2.0
    return v if v >= 0 else 2.0


UNRECORDED_LOG = "pre-tool-check-failopen.log"


def _report_text(value: str) -> str:
    """Text a model may have chosen, as part of one report line: printable characters only,
    without what the built-in restricted patterns match, at most 300 characters."""
    text = str(value)[:4097]
    if any(unicodedata.category(c) == "Cf" for c in text):
        return "[text withheld]"  # a format character (zero width, direction) can hide a match
    text = "".join(c if c.isprintable() else " " for c in text)
    if len(text) > 4096:  # without the word that the cut splits: its rest would match nothing
        text = text[:4096].rpartition(" ")[0] + " ..."
    try:
        from governance.lib.memory_governor import BUILTIN_RESTRICTED_PATTERNS
        for pattern in BUILTIN_RESTRICTED_PATTERNS:
            text = re.sub(pattern, "[REDACTED]", text, flags=re.IGNORECASE)
    except Exception:  # noqa: BLE001 - no patterns: say nothing rather than guess
        return "[text withheld]"
    return text if len(text) <= 300 else text[:300] + "..."


def report_unrecorded(what: str, why: str) -> None:
    """Say on stderr and in <data>/logs/pre-tool-check-failopen.log that an audit record
    was not written. Never raises."""
    line = "governance: %s: not recorded (%s)" % (_report_text(what), _report_text(why))
    try:
        sys.stderr.write(line + "\n")
    except Exception:  # noqa: BLE001
        pass
    try:
        from governance.lib import paths
        log = paths.log_dir() / UNRECORDED_LOG
        log.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            os.fchmod(fd, 0o600)  # also a log that an earlier version created
            f.write("%s %s\n" % (datetime.now(timezone.utc).isoformat(), line))
    except Exception:  # noqa: BLE001
        pass


def record_decision(bus, event_type: EventType, manifest: dict, **kwargs) -> None:
    """Record a decision that has been taken. A record that cannot be written, for any
    reason, is reported and never raised: the caller still returns its decision."""
    try:
        bus.emit(event_type, manifest, **kwargs)
    except Exception as exc:  # noqa: BLE001 - the decision stands without its record
        report_unrecorded("%s for %s (the decision stands)" % (
            getattr(event_type, "value", event_type),
            kwargs.get("tool_name") or kwargs.get("target_agent_id") or "-"),
            "%s: %s" % (type(exc).__name__, exc))


class AuditBus:
    QUEUE_MAX = 256

    def __init__(self, db_path: Path, buffer_path: Path,
                 service_token: Optional[str] = None,
                 enforce_token: Optional[bool] = None,
                 max_wait_s: Optional[float] = None,
                 own_writer: bool = False,
                 background_gated: bool = True):
        """Initialize the audit bus.

        REQ-RCA-007: audit writes are gated on `service_token`. When token
        enforcement is on (env var GOVERNANCE_AUDIT_REQUIRE_TOKEN=1, or
        explicit `enforce_token=True`), every emit() requires the matching
        token; calls without it raise AuditAccessDenied. Enforcement is
        advisory by default to preserve backwards compatibility with
        pre-Pillar-4 callers — bypass attempts are logged.

        `max_wait_s` bounds the time this instance spends waiting for SQLite locks, over
        all its writes. A hook sets it below its own timeout: a locked store must not
        hold back the answer. An event that finds the store locked is buffered.

        `own_writer` is for a process that read the token itself (singletons.get_audit_bus):
        a write that names no token uses this instance's.

        `background_gated=False`: emit_nowait() and the buffer replay skip the gate, as they
        did before keys were pinned. get_audit_bus passes it while the store has no pin, so
        an upgrade loses no record that was written before.
        """
        self.db_path = db_path
        self._wait_deadline = (None if max_wait_s is None
                               else time.monotonic() + max_wait_s)
        self._schema_error: Optional[str] = None  # set when the store could not be opened
        self.buffer_path = buffer_path
        self._service_token = service_token
        self._own_writer = own_writer
        self._background_gated = background_gated
        self._enforce_token = (
            enforce_token if enforce_token is not None else _is_token_required()
        )
        self._access_violations: list = []  # in-memory counter for tests
        self.chain_error: Optional[str] = None  # set when the chain could not be opened
        self._queue: queue.Queue = queue.Queue(maxsize=self.QUEUE_MAX)
        self._worker = threading.Thread(target=self._drain, daemon=True)
        self._worker.start()
        # Hook processes exit right after their decision; without this, events queued
        # by emit_nowait() would die with the daemon worker and the step would be lost.
        atexit.register(self.flush)
        try:
            self._ensure_schema()
            self._replay_buffer_if_needed()
        except Exception as exc:  # noqa: BLE001
            # As for a broken chain below: a store that is locked, full or unreadable must
            # not raise into a caller that has yet to decide. Events are buffered, and the
            # next write tries to open the store again.
            self._schema_error = "%s: %s" % (type(exc).__name__, exc)
            sys.stderr.write("governance: the audit store could not be opened (%s); events "
                             "are buffered\n" % self._schema_error)
        # REQ-RCA-007: tighten file mode at the end of init (after the schema
        # and replay paths have created the file).
        _enforce_db_file_mode(self.db_path)

    # ------------------------------------------------------------------
    # Schema & connection
    # ------------------------------------------------------------------
    def _busy_timeout(self) -> float:
        """Seconds a connection may wait for a lock: 10, or what is left of max_wait_s."""
        if self._wait_deadline is None:
            return 10.0
        return min(10.0, max(0.0, self._wait_deadline - time.monotonic()))

    def _write_connection(self) -> sqlite3.Connection:
        """A connection for a write; first opens the store if __init__ could not."""
        if self._schema_error is not None:
            self._ensure_schema()
            self._schema_error = None
        return self._get_connection()

    def _get_connection(self) -> sqlite3.Connection:
        # Set the umask before SQLite opens/creates the file so that the
        # initial inode permissions are 0600 (defense-in-depth on top of
        # the explicit chmod that follows). The umask is process-global
        # but we restore it immediately so unrelated callers don't see
        # the tighter setting.
        old_umask = os.umask(0o077)
        try:
            conn = sqlite3.connect(self.db_path, timeout=self._busy_timeout())
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        finally:
            os.umask(old_umask)
        # Phase 5 hardening: enforce 0600 on every connection open (also
        # tightens any WAL/SHM companions that may have just been created
        # at umask-default mode). Idempotent.
        _enforce_db_file_mode(self.db_path)
        return conn

    def _ensure_schema(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._get_connection()
        try:
            self._migrate_schema(conn)
            conn.executescript(_SCHEMA_SQL)
            conn.commit()
            # bp-chain v1: chain columns, payload/checkpoint tables, a one-time hash of
            # rows written before the chain existed, append-only triggers. Idempotent.
            # Hashing a large old DB is bounded per process (resumed by the next one), so
            # a hook never runs past its timeout and loses its verdict.
            try:
                report = audit_chain.ensure_chain(conn, budget_s=_migrate_budget())
            except Exception as exc:  # noqa: BLE001
                # Never let the audit store decide a verdict: a broken chain (its metadata
                # removed, a row that cannot be hashed) must not raise into the policy
                # engine, whose caller fails open. Say so loudly; writes are refused by
                # audit_chain.append and buffered, and verify names the problem.
                self.chain_error = "%s: %s" % (type(exc).__name__, exc)
                sys.stderr.write("governance: the audit trail is NOT recording on the hash "
                                 "chain (%s). Events are buffered; run governance-audit "
                                 "verify\n" % self.chain_error)
                logger.error("audit chain unavailable: %s", self.chain_error)
                report = {}
        finally:
            conn.close()
        if not report.get("complete", True):
            sys.stderr.write(
                "governance: migrating the audit trail to the hash chain: %d row(s) hashed, "
                "%d to go; later calls continue (or run: governance-audit migrate)\n"
                % (report.get("legacy_rows", 0), report.get("pending", 0)))

    def _migrate_schema(self, conn: sqlite3.Connection) -> None:
        """Forward-compatible column additions for pre-existing audit DBs.

        CREATE TABLE IF NOT EXISTS does not add columns to an existing
        table, so older databases miss columns introduced after their
        creation. Indexes referencing those columns then fail. Apply
        ALTER TABLE ADD COLUMN before running the schema script.
        """
        cursor = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name='audit_events'")
        if cursor.fetchone() is None:
            # Fresh DB — let the schema script create the table directly.
            return

        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(audit_events)")
        }

        # (column_name, ALTER TABLE clause). DEFAULT must be a constant —
        # SQLite does not allow non-constant defaults in ALTER TABLE.
        required_columns = [
            ("human_user_id",
             "ALTER TABLE audit_events ADD COLUMN human_user_id TEXT "
             "NOT NULL DEFAULT 'legacy_pre_attribution'"),
            # PRD 18 Pillar 1 — REQ-RCA-003/004 columns. All NULL-safe so
            # legacy rows simply read NULL until backfilled.
            ("responsible_person",
             "ALTER TABLE audit_events ADD COLUMN responsible_person TEXT"),
            ("mfa_verified",
             "ALTER TABLE audit_events ADD COLUMN mfa_verified INTEGER "
             "NOT NULL DEFAULT 0"),
            ("mfa_method",
             "ALTER TABLE audit_events ADD COLUMN mfa_method TEXT"),
            ("mfa_timestamp",
             "ALTER TABLE audit_events ADD COLUMN mfa_timestamp TEXT"),
        ]
        for col_name, alter_sql in required_columns:
            if col_name not in existing_cols:
                conn.execute(alter_sql)

    # ------------------------------------------------------------------
    # Emit (synchronous, never raises)
    # ------------------------------------------------------------------
    def _check_service_token(self, caller_token: Optional[str]) -> None:
        """REQ-RCA-007: enforce the audit service token on writes.

        When enforcement is on, callers must supply a token that matches the
        bus's configured token. Constant-time comparison prevents timing
        oracle. Bypass attempts are recorded in `_access_violations` and
        emitted as a security event so forensic analysis can detect agent
        attempts to write directly to the audit DB.
        """
        if not self._enforce_token:
            # Backwards-compat path: enforcement disabled. Still record
            # token-less attempts to surface auditing gaps.
            if caller_token is None and self._service_token is not None:
                self._access_violations.append({
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "reason": "token_missing_advisory",
                })
            return

        if not self._service_token:
            raise AuditAccessDenied(
                "audit service token not configured but enforcement is on; "
                "deployment misconfiguration — refusing write")
        if caller_token is None and self._own_writer:
            return
        if caller_token is None:
            self._access_violations.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "reason": "token_missing",
            })
            raise AuditAccessDenied(
                "audit write requires service_token kwarg (REQ-RCA-007); "
                "NHI agent code paths cannot write directly")
        if not hmac.compare_digest(str(caller_token), str(self._service_token)):
            self._access_violations.append({
                "ts": datetime.now(timezone.utc).isoformat(),
                "reason": "token_mismatch",
            })
            raise AuditAccessDenied(
                "audit service token mismatch (REQ-RCA-007)")

    def emit(self, event_type: EventType, manifest: dict,
             outcome: str = "allow",
             autonomy_depth_remaining: Optional[int] = None,
             service_token: Optional[str] = None,
             **kwargs) -> str:
        """Synchronous emit. Never raises infrastructure errors.

        Token enforcement (REQ-RCA-007) is the one exception: a missing or
        bad token surfaces as AuditAccessDenied so the calling layer (which
        is necessarily privileged code, never an NHI agent) can refuse to
        proceed. With GOVERNANCE_AUDIT_REQUIRE_TOKEN=1 a caller passes
        `service_token`, or uses a bus made with `own_writer`.
        """
        self._check_service_token(service_token)
        event = self._build_event(
            event_type, manifest, outcome,
            autonomy_depth_remaining, **kwargs)
        try:
            conn = self._write_connection()
            try:
                with audit_chain.write_tx(conn):
                    self._insert_event(conn, event)
            finally:
                conn.close()
        except Exception as exc:
            logger.warning("audit store write failed (%s); event buffered",
                           type(exc).__name__)
            self._buffer_event_dict(event)
        return event["event_id"]

    def _emit_safe(self, event_type: EventType, manifest: dict,
                   outcome: str = "allow",
                   autonomy_depth_remaining: Optional[int] = None,
                   **kwargs) -> None:
        """Emit that falls back to buffer. Used by drain worker and tests."""
        event = self._build_event(
            event_type, manifest, outcome,
            autonomy_depth_remaining, **kwargs)
        try:
            conn = self._write_connection()
            try:
                with audit_chain.write_tx(conn):
                    self._insert_event(conn, event)
            finally:
                conn.close()
        except Exception as exc:
            logger.warning("audit store write failed (%s); event buffered",
                           type(exc).__name__)
            self._buffer_event_dict(event)

    # ------------------------------------------------------------------
    # Emit nowait (bounded queue + daemon worker)
    # ------------------------------------------------------------------
    def emit_nowait(self, event_type: EventType, manifest: dict,
                    **kwargs) -> None:
        """Daemon thread emit. For exempt/low-risk tool invocations. Never raises: a
        record that the write gate refuses is reported."""
        token = kwargs.pop("service_token", None)
        try:
            if self._background_gated:
                self._check_service_token(token)
        except AuditAccessDenied as exc:
            report_unrecorded("%s for %s" % (getattr(event_type, "value", event_type),
                                             kwargs.get("tool_name") or "-"),
                              "%s: %s" % (type(exc).__name__, exc))
            return
        try:
            self._queue.put_nowait(
                (event_type, manifest, kwargs))
        except queue.Full:
            self._emit_safe(event_type, manifest, **kwargs)

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait (up to timeout seconds) until every emit_nowait() event is written or
        buffered. True when the queue drained."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() >= deadline:
                logger.warning("audit queue not drained within %.1fs: %d event(s) pending",
                               timeout, self._queue.unfinished_tasks)
                return False
            time.sleep(0.01)
        return True

    def _drain(self) -> None:
        """Single worker thread drains the queue. Daemon — exits with process."""
        while True:
            event_type, manifest, kwargs = self._queue.get()
            try:
                self._emit_safe(event_type, manifest, **kwargs)
            except Exception:
                pass
            finally:
                self._queue.task_done()

    # ------------------------------------------------------------------
    # Event building
    # ------------------------------------------------------------------
    def _build_event(self, event_type: EventType, manifest: dict,
                     outcome: str = "allow",
                     autonomy_depth_remaining: Optional[int] = None,
                     **kwargs) -> dict:
        """Build a complete event dict from manifest + kwargs.

        PRD 18 Pillar 1 (REQ-RCA-001/002/003/004): Pulls human attribution
        and MFA proof from the manifest. The manifest is expected to have
        been anchored via `manifest.set_human_attribution()` before any
        event is emitted. If the manifest carries no `human_user_id` (e.g.
        a background task with no orchestrating human), the value is
        defaulted to HUMAN_USER_ID_SYSTEM so the column is never NULL.
        """
        # kwargs may override manifest-derived values explicitly (e.g. a
        # producer that knows the operator differs from the session anchor).
        # Phase 5 adversarial review hardening: every field is normalized
        # before it lands in the event dict so a polluted manifest dict
        # cannot poison the audit row (empty/legacy/megabyte strings; the
        # 'false' truthy-string trap; non-string types).
        raw_user = kwargs.get(
            "human_user_id",
            manifest.get("human_user_id"),
        )
        human_user_id = _normalize_human_user_id(raw_user)
        raw_responsible = kwargs.get(
            "responsible_person",
            manifest.get("responsible_person"),
        )
        responsible_person = _normalize_responsible_person(raw_responsible)
        raw_mfa = kwargs.get(
            "mfa_verified",
            manifest.get("mfa_verified", False),
        )
        mfa_verified = _coerce_bool(raw_mfa)
        mfa_method = _truncate_str(
            kwargs.get("mfa_method", manifest.get("mfa_method")),
            MFA_METHOD_MAX_LEN,
        )
        mfa_timestamp = _truncate_str(
            kwargs.get("mfa_timestamp", manifest.get("mfa_timestamp")),
            MFA_TIMESTAMP_MAX_LEN,
        )

        session_id = manifest.get("audit_session_id", "unknown")
        build_id = kwargs.get("build_id", manifest.get("build_id"))
        if not audit_chain.valid_id(build_id):
            build_id = audit_chain.resolve_build_id(session_id, manifest.get("cwd"))
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "audit_session_id": session_id,
            "event_type": event_type.value if isinstance(event_type, EventType) else str(event_type),
            "agent_id": manifest.get("agent_id", "unknown"),
            "manifest_id": manifest.get("manifest_id"),
            "manifest_version": manifest.get("manifest_version"),
            "manifest_hash": manifest.get("manifest_hash"),
            "trust_level": manifest.get("trust_level"),
            "data_classification": manifest.get("data_classification"),
            "autonomy_depth_remaining": autonomy_depth_remaining,
            "tool_name": kwargs.get("tool_name"),
            "task_id": kwargs.get("task_id"),
            "target_agent_id": kwargs.get("target_agent_id"),
            "context_hash": kwargs.get("context_hash"),
            "detail": json.dumps(kwargs.get("detail")) if kwargs.get("detail") else None,
            "outcome": outcome if "outcome" not in kwargs else kwargs["outcome"],
            "human_user_id": human_user_id,
            "responsible_person": responsible_person,
            "mfa_verified": 1 if mfa_verified else 0,
            "mfa_method": mfa_method,
            "mfa_timestamp": mfa_timestamp,
            "build_id": build_id,
            "tool_use_id": audit_chain.valid_id(
                kwargs.get("tool_use_id", manifest.get("tool_use_id"))),
        }
        payload = kwargs.get("payload")
        if payload is not None:
            # Free text for audit_payloads; only its hash enters the chain.
            event["_payload"] = payload if isinstance(payload, str) else json.dumps(
                payload, sort_keys=True, default=str)
        return event

    # ------------------------------------------------------------------
    # Insert
    # ------------------------------------------------------------------
    def _insert_event(self, conn: sqlite3.Connection, event: dict) -> int:
        """Append one event to the hash chain (INSERT OR IGNORE semantics). The caller
        holds audit_chain.write_tx(conn). Returns 1 if inserted, 0 if the event_id
        already existed."""
        row = dict(event)
        payload = row.pop("_payload", None)
        row["human_user_id"] = row.get("human_user_id") or HUMAN_USER_ID_SYSTEM
        row["mfa_verified"] = int(bool(row.get("mfa_verified", 0)))
        return audit_chain.append(conn, row, payload=payload)

    # ------------------------------------------------------------------
    # External ingest (host audit-ingest receiver only)
    # ------------------------------------------------------------------
    def ingest_external(self, events: list, source: str, allowed_prefix: str,
                        service_token: Optional[str] = None) -> list:
        """Validate and insert producer events in one transaction.

        Returns one result per input event, in input order:
        {"index", "event_id", "status": inserted|duplicate|rejected[, "reason"]}.
        A store failure raises AuditStoreUnavailable with nothing committed;
        events are never written to the local buffer file (the producer keeps
        them and retries, so buffering would only duplicate custody).
        """
        self._check_service_token(service_token)
        now = _utcnow()
        received_at = now.isoformat()
        results: list = [None] * len(events)
        valid: list = []
        for index, raw in enumerate(events):
            try:
                valid.append(
                    (index, build_external_event(
                        raw, source, allowed_prefix, received_at, now=now)))
            except ExternalEventInvalid as exc:
                event_id = raw.get("event_id") if isinstance(raw, dict) else None
                results[index] = {
                    "index": index,
                    "event_id": event_id if isinstance(event_id, str) else None,
                    "status": "rejected",
                    "reason": str(exc),
                }
        if valid:
            try:
                conn = self._write_connection()
                try:
                    with audit_chain.write_tx(conn):
                        for index, event in valid:
                            inserted = self._insert_event(conn, event)
                            results[index] = {
                                "index": index,
                                "event_id": event["event_id"],
                                "status": "inserted" if inserted == 1
                                else "duplicate",
                            }
                finally:
                    conn.close()
            except sqlite3.Error as exc:
                raise AuditStoreUnavailable(str(exc)) from exc
        return results

    # ------------------------------------------------------------------
    # Buffer (fallback when DB unavailable)
    # ------------------------------------------------------------------
    # Key fragments whose values must never reach the buffer file. The buffer is
    # the fallback path taken when the audit DB is unavailable, so it is written
    # unencrypted to local disk and can outlive the incident that produced it.
    _SENSITIVE_KEY_FRAGMENTS = (
        "password", "passwd", "secret", "token", "api_key", "apikey",
        "authorization", "credential", "private_key", "session_key",
    )

    @classmethod
    def _redact_sensitive(cls, value):
        """Recursively replace values whose key names look sensitive."""
        if isinstance(value, dict):
            out = {}
            for k, v in value.items():
                if any(frag in str(k).lower() for frag in cls._SENSITIVE_KEY_FRAGMENTS):
                    out[k] = "[REDACTED]"
                else:
                    out[k] = cls._redact_sensitive(v)
            return out
        if isinstance(value, list):
            return [cls._redact_sensitive(v) for v in value]
        return value

    def _buffer_event_dict(self, event: dict) -> None:
        """Append event as JSON line to buffer file, with credentials redacted."""
        try:
            self.buffer_path.parent.mkdir(parents=True, exist_ok=True)
            safe_event = self._redact_sensitive(event)
            # 0600: the buffer can contain audit detail even after redaction.
            fd = os.open(self.buffer_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(safe_event) + "\n")
        except Exception as exc:
            # Last resort: the event is lost. Say so rather than silently.
            report_unrecorded("audit event %s (%s) LOST"
                              % (event.get("event_id"), event.get("event_type")),
                              "store and buffer both failed: %s" % type(exc).__name__)

    # ------------------------------------------------------------------
    # Buffer replay
    # ------------------------------------------------------------------
    # Seconds one process may spend replaying buffered events (they run in the hook's main
    # thread, before its verdict); what is left waits for the next process.
    REPLAY_BUDGET_S = 1.0

    def _replay_buffer_if_needed(self) -> None:
        if not self.buffer_path.exists():
            return
        if self._enforce_token and self._background_gated and not self._service_token:
            return  # a replay writes records too: it waits for a process with the key
        if self.chain_error:
            # The chain refuses every write until it is repaired: replaying would only
            # re-read a growing buffer on every call. Leave it for after the repair.
            return
        replay_path = self.buffer_path.with_suffix(".replaying")
        try:
            self.buffer_path.rename(replay_path)
        except OSError:
            shutil.move(str(self.buffer_path), str(replay_path))

        # One transaction per event: an event that cannot be written stays in the buffer
        # and does not hold back the others. Bounded by REPLAY_BUDGET_S; a chain error
        # (every later write would fail the same way) stops the replay at once.
        kept: list = []
        failed = 0
        try:
            with open(replay_path) as f:
                lines = [line for line in f if line.strip()]
            deadline = time.monotonic() + self.REPLAY_BUDGET_S
            conn = self._get_connection()
            try:
                for i, line in enumerate(lines):
                    if time.monotonic() >= deadline:
                        kept.extend(lines[i:])
                        break
                    try:
                        event = json.loads(line)
                        with audit_chain.write_tx(conn):
                            self._insert_event(conn, event)
                    except audit_chain.ChainError:
                        kept.extend(lines[i:])
                        failed += 1
                        break
                    except Exception:  # noqa: BLE001 - this one event is bad
                        kept.append(line)
                        failed += 1
            finally:
                conn.close()
            kept = [x if x.endswith("\n") else x + "\n" for x in kept]
            if failed:
                logger.warning("audit buffer replay: %d event(s) could not be written", failed)
        except Exception as exc:  # noqa: BLE001 - the store is not reachable at all
            logger.warning("audit buffer replay failed (%s); buffer kept for the next run",
                           type(exc).__name__)
            try:
                replay_path.rename(self.buffer_path)
            except Exception:
                pass
            return
        try:
            if kept:
                fd = os.open(self.buffer_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.writelines(kept)
                if failed:
                    sys.stderr.write("governance: %d buffered audit event(s) not written yet; "
                                     "they stay in %s\n" % (len(kept), self.buffer_path))
            replay_path.unlink()
        except Exception as exc:  # noqa: BLE001
            logger.warning("audit buffer replay bookkeeping failed (%s)", type(exc).__name__)

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------
    def query(self, filters: dict, limit: int = 100) -> list[dict]:
        """Query events with optional filters."""
        where_parts = []
        params = []
        for key, value in filters.items():
            if key in _FILTERABLE_COLUMNS:
                where_parts.append(f"{key} = ?")
                params.append(value)

        sql = "SELECT * FROM audit_events"
        if where_parts:
            sql += " WHERE " + " AND ".join(where_parts)
        sql += " ORDER BY timestamp DESC"
        sql += f" LIMIT {int(limit)}"

        try:
            conn = self._get_connection()
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(sql, params).fetchall()
                return [dict(row) for row in rows]
            finally:
                conn.close()
        except Exception:
            return []

    def count_delegations(self, agent_id, session_id, limit: int) -> int:
        """Allowed delegations of an agent in a session, up to `limit` from the store plus
        those still waiting in the buffer. Raises when either exists and cannot be read
        (query() answers [] then); a store that does not exist yet counts as zero."""
        want = {"event_type": "delegation_event", "agent_id": agent_id,
                "audit_session_id": session_id, "outcome": "allow"}
        ids = set()
        # Buffer before store, and the buffer again after its replay file: a replay in
        # another process moves events between them, and this way none is missed.
        for path in (self.buffer_path, self.buffer_path.with_suffix(".replaying"),
                     self.buffer_path):
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except FileNotFoundError:
                continue
            for line in lines:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue  # cut off or damaged: a replay cannot use it either
                if isinstance(event, dict) and all(event.get(k) == v for k, v in want.items()):
                    ids.add(event.get("event_id"))
        try:
            os.stat(self.db_path)
        except FileNotFoundError:
            return len(ids)
        conn = self._get_connection()
        try:
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' "
                            "AND name = 'audit_events'").fetchone():
                ids.update(r[0] for r in conn.execute(
                    "SELECT event_id FROM audit_events WHERE event_type = ? AND agent_id = ? "
                    "AND audit_session_id = ? AND outcome = ? LIMIT ?",
                    (*want.values(), limit)))
        finally:
            conn.close()
        return len(ids)

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------
    def export_jsonl(self, session_id: str, output_path: Path) -> int:
        """Export session events to JSONL file. Returns event count."""
        events = self.query({"audit_session_id": session_id}, limit=10000)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            for event in events:
                f.write(json.dumps(event) + "\n")
        return len(events)

    # ------------------------------------------------------------------
    # Health check
    # ------------------------------------------------------------------
    def health_check(self) -> dict:
        """Returns db_path, event_count, buffer_pending, last_event_ts."""
        result = {
            "db_path": str(self.db_path),
            "event_count": 0,
            "buffer_pending": 0,
            "last_event_ts": None,
        }
        try:
            conn = self._get_connection()
            try:
                row = conn.execute(
                    "SELECT COUNT(*) FROM audit_events").fetchone()
                result["event_count"] = row[0] if row else 0
                row = conn.execute(
                    "SELECT MAX(timestamp) FROM audit_events").fetchone()
                result["last_event_ts"] = row[0] if row else None
            finally:
                conn.close()
        except Exception:
            pass

        try:
            if self.buffer_path.exists():
                with open(self.buffer_path) as f:
                    result["buffer_pending"] = sum(
                        1 for line in f if line.strip())
        except Exception:
            pass

        return result
