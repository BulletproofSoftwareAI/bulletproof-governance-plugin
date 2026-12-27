#!/usr/bin/env python3
"""Security PreToolUse hook — threat detection + scope enforcement.

FAILS CLOSED ON POLICY ERRORS, OPEN ON INFRASTRUCTURE ERRORS. Read that
again before citing this hook as an enforced control: it is NOT
unconditionally fail-closed, and the two carve-outs below are how it can be
silently inert while every reviewed artifact says it is armed.

  - Policy/logic exceptions  -> {"decision": "block"}  (fail CLOSED)
  - Missing dependency       -> allow + log            (fail OPEN, see :124)
  - Infrastructure exception -> allow + log            (fail OPEN, see :149)

The infra carve-out exists so a Qdrant outage cannot brick every tool call
(an OperationalError from the store would otherwise block Bash, Read, Edit,
Write and Task alike). The cost of that choice is that an infra fault
degrades this hook to a no-op, and the ONLY evidence is a line in
<data dir>/logs/security-errors.log (governance/state/ before 0.3.0).

For example, if the required Qdrant collections (agent_identity_sessions,
guardian_audit_log, forensic_events) do not exist, every upsert returns 404,
this hook falls through :149 and allows every tool call, logging
"DEGRADED (infra fail-open, ...)" on each one. scripts/create_security_collections.py
creates them.

THEREFORE: never conclude this hook is enforcing anything from its source.
Check the log for recent DEGRADED lines. An empty tail is the evidence;
this docstring is not.

Runs BEFORE pre_tool_check.py in the hook chain, which fails open by design.
"""

import json
import logging
import os
import sys
import traceback
from pathlib import Path

# Bootstrap import path
# With a root-owned policy dir (GOVERNANCE_POLICY_DIR set) the environment does not pick
# the code that runs: the hook's own location does (CLAUDE_PLUGIN_ROOT is ignored).
_OWN_ROOT = str(Path(__file__).resolve().parent.parent)
PLUGIN_ROOT = Path(_OWN_ROOT if os.environ.get("GOVERNANCE_POLICY_DIR") is not None
                   else os.environ.get("CLAUDE_PLUGIN_ROOT", _OWN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT))


def _log_error(message: str):
    """Best-effort error logging to state dir."""
    try:
        from governance.lib import paths
        log_dir = paths.log_dir()
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "security-errors.log"
        error_logger = logging.getLogger("governance.security.errors")
        if not error_logger.handlers:
            # RotatingFileHandler, not FileHandler. A single repeating infra
            # fault logs a line per tool call, so a plain handler grows the
            # file without bound until nobody reads it. An unbounded log is
            # not a record, it is a place findings go to hide. 8 MB x 4 keeps roughly the last week of a pathological
            # failure rate and stays greppable.
            from logging.handlers import RotatingFileHandler
            handler = RotatingFileHandler(
                str(log_file), maxBytes=8 * 1024 * 1024, backupCount=4,
                encoding="utf-8")
            handler.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)s %(message)s"))
            error_logger.addHandler(handler)
            error_logger.setLevel(logging.ERROR)
        error_logger.error(message)
    except Exception:
        pass


def main():
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print(json.dumps({}))
            return

        input_data = json.loads(raw)
        tool_name = input_data.get("tool_name", "")
        tool_input = input_data.get("tool_input", {})

        from governance.lib.audit_bus import report_unrecorded
        from governance.lib.singletons import (
            get_audit_bus,
            get_threat_detection,
            get_identity_lifecycle,
            get_guardian_agent,
            load_session_state,
            session_id_for,
            get_registry,
        )
        from governance.lib.manifest import resolve_manifest

        # Get session context
        from governance.lib.paths import hook_agent_id
        raw_agent_id = hook_agent_id()
        agent_id = raw_agent_id if raw_agent_id else "unknown"
        session_state = load_session_state()
        session_id = session_id_for(input_data, session_state)

        # Build manifest
        manifest = None
        if session_id:
            registry = get_registry()
            manifest = registry.get_active(agent_id, session_id)
        if not manifest:
            manifest = resolve_manifest(agent_id)
        manifest["agent_id"] = agent_id
        if session_id:
            manifest["audit_session_id"] = session_id

        # Initialize security modules. The bus first, with a bound below this hook's
        # timeout on the time it may wait for a locked store.
        get_audit_bus(max_wait_s=4.0)
        threat_engine = get_threat_detection()
        identity_mgr = get_identity_lifecycle()
        guardian = get_guardian_agent()

        # Run threat detection (all 4 sub-detectors)
        threats = threat_engine.scan(
            manifest=manifest,
            tool_name=tool_name,
            tool_input=tool_input,
            identity_mgr=identity_mgr,
        )

        # If blocking threats found, send to Guardian and block
        if threats and threat_engine.has_blocking_threat(threats):
            # Feed all threats to Guardian. The block is decided: a failure here (its
            # record, its notification) is reported and does not undo it.
            for threat in threats:
                try:
                    guardian.process_event(threat)
                except Exception as exc:  # noqa: BLE001
                    report_unrecorded("guardian event %s for %s (the block stands)"
                                      % (threat.type, tool_name),
                                      "%s: %s" % (type(exc).__name__, exc))

            # Build block reason from highest severity threat
            highest = max(threats, key=lambda t: {
                "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1
            }.get(t.severity, 0))

            print(json.dumps({
                "decision": "block",
                "reason": (
                    f"[Security] {highest.type} detected "
                    f"(severity: {highest.severity}). "
                    f"Tool '{tool_name}' blocked."
                ),
            }))
            return

        # Non-blocking threats: still notify Guardian
        for threat in threats:
            guardian.process_event(threat)

        # All clear
        print(json.dumps({}))

    except ImportError as e:
        # Missing dependency (e.g. qdrant_client not in system Python).
        # Fail OPEN — blocking all tools because a pip package is absent
        # is worse than skipping security scanning for a session.
        _log_error(f"pre_tool_security DEGRADED (missing dep, fail-open): {e}")
        print(json.dumps({}))

    except Exception as e:
        # Infrastructure-class failures (storage, network, FS) cannot
        # signal a policy violation — policy decisions are returned as
        # Threat objects, never raised. Failing closed on infra outage
        # bricks every tool call in the session, which is worse than
        # running a session without scanning. Degrade gracefully.
        infra_class_names = {
            "OperationalError",         # sqlite3 / SQLAlchemy
            "DatabaseError",            # sqlite3 / SQLAlchemy
            "IntegrityError",           # sqlite3 schema migration races
            "ConnectionError",          # qdrant / network
            "TimeoutError",             # network
            "ResponseHandlingException",  # qdrant_client
            "UnexpectedResponse",       # qdrant_client
            "FileNotFoundError",
            "PermissionError",
            "OSError",
        }
        cls_name = type(e).__name__
        if cls_name in infra_class_names or isinstance(
                e, (ConnectionError, TimeoutError, OSError)):
            _log_error(
                f"pre_tool_security DEGRADED (infra fail-open, {cls_name}): "
                f"{e}\n{traceback.format_exc()}")
            sys.stderr.write(
                f"[governance] security scan unavailable ({cls_name}); "
                f"running without runtime threat detection this turn.\n")
            print(json.dumps({}))
            return

        # Truly unknown error — fail CLOSED.
        _log_error(f"pre_tool_security fail-closed: {e}\n{traceback.format_exc()}")
        print(json.dumps({
            "decision": "block",
            "reason": (
                f"[Security] Security check failed (fail-closed): "
                f"{cls_name}"
            ),
        }))


if __name__ == "__main__":
    main()
