#!/usr/bin/env python3
"""Governance SessionStart hook — bootstrap governance for the session.

Initializes audit bus, registers conductor manifest, validates all
static manifests, writes session state. Never blocks session start.
"""

import json
import os
import sys
import uuid
from pathlib import Path

# Bootstrap import path
# With a root-owned policy dir (GOVERNANCE_POLICY_DIR set) the environment does not pick
# the code that runs: the hook's own location does (CLAUDE_PLUGIN_ROOT is ignored).
_OWN_ROOT = str(Path(__file__).resolve().parent.parent)
PLUGIN_ROOT = Path(_OWN_ROOT if os.environ.get("GOVERNANCE_POLICY_DIR") is not None
                   else os.environ.get("CLAUDE_PLUGIN_ROOT", _OWN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT))


def main():
    try:
        # Read stdin (SessionStart sends the session as "session_id")
        raw = sys.stdin.read()
        try:
            input_data = json.loads(raw) if raw.strip() else {}
        except ValueError:
            input_data = {}

        from governance.lib.audit_bus import EventType
        from governance.lib.manifest import (
            DEFAULT_RESTRICTIVE_MANIFEST,
            _hash_manifest,
            load_all_static_manifests,
            load_static_manifest,
            validate_manifest,
        )
        from governance.lib.singletons import (
            get_audit_bus,
            get_registry,
            write_session_state,
        )

        audit_bus = get_audit_bus()
        # Claude Code's own session id, the key every other hook uses (session_id_for);
        # a fresh uuid only when the payload carries none.
        sid = input_data.get("session_id") if isinstance(input_data, dict) else None
        session_id = (sid.strip() if isinstance(sid, str) and 0 < len(sid.strip()) <= 128
                      else str(uuid.uuid4()))

        # Stamp session into conductor manifest FIRST
        conductor_manifest = load_static_manifest("conductor")
        if conductor_manifest:
            conductor_manifest["audit_session_id"] = session_id
            conductor_manifest["manifest_hash"] = _hash_manifest(
                conductor_manifest)
        else:
            conductor_manifest = DEFAULT_RESTRICTIVE_MANIFEST.copy()
            conductor_manifest["agent_id"] = "conductor"
            conductor_manifest["audit_session_id"] = session_id

        # Register — downstream delegation chains inherit from this
        registry = get_registry()
        registry.purge_stale()
        registry.register_active("conductor", conductor_manifest, session_id)

        # Write session state
        write_session_state({
            "audit_session_id": session_id,
            "conductor_manifest_hash": conductor_manifest.get(
                "manifest_hash"),
        })

        # Validate all static manifests
        manifests = load_all_static_manifests()
        invalid = [m for m in manifests if not validate_manifest(m)]

        # Emit session start event
        audit_bus.emit(
            EventType.MANIFEST_LOADED, manifest=conductor_manifest,
            detail={
                "manifests_loaded": len(manifests),
                "manifests_invalid": len(invalid),
                "audit_db_health": audit_bus.health_check(),
            })

        msg = (f"[Governance] Session {session_id[:8]}... initialized. "
               f"{len(manifests)} manifests loaded.")
        if invalid:
            names = [m.get("agent_id", "?") for m in invalid]
            msg += (f" {len(invalid)} invalid "
                    f"(using restrictive defaults): {names}")

    except Exception:
        # Never block session start
        pass

    # A refused root-owned policy file is shown to the user (systemMessage) and was
    # logged to <data>/logs/policy-errors.log by read_policy; otherwise stay quiet. Its
    # own try: the banner matters most when the rest of the start-up has failed.
    try:
        from governance.lib import paths as _paths
        warnings = _paths.policy_warnings()
    except Exception:
        warnings = []
    try:
        from governance.lib.singletons import audit_key_problem
        problem = audit_key_problem()
        if problem:
            warnings = list(warnings) + [
                "[Governance] GOVERNANCE_AUDIT_REQUIRE_TOKEN is on, but %s. Decisions still "
                "apply; the hooks' audit records are refused (those of low-risk calls only "
                "once a key is pinned)." % problem]
    except Exception:
        pass
    if warnings:
        print(json.dumps({"systemMessage": "\n".join(warnings)}))
    else:
        print('{}')


if __name__ == "__main__":
    main()
