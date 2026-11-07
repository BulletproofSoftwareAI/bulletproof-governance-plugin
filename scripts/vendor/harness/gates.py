"""F2 — pre-registered verification gates.

WHY THIS EXISTS
    completion_claim_gate is REACTIVE: it intercepts a done-claim and asks a model
    to judge prose after the fact. That works, but it is expensive,
    non-deterministic, and arrives after the work is already claimed done.

    Goal-Autopilot's stronger form registers the falsifiable test BEFORE work
    begins, so "done" is structurally unreachable until a named gate has actually
    executed and passed. That is what this module provides: a declared gate is a
    commitment made while you still have no idea whether you will pass it.

THE PROPERTY THAT MATTERS
    A gate is PASSED only by running its command and observing exit 0. Nothing
    can mark a gate passed by assertion — there is deliberately no API for
    "trust me, it works". `record()` runs the command itself.

TAMPER EVIDENCE
    The command is hashed at declare time. If the command is edited afterwards,
    verify() reports `tampered`, because a gate you rewrote after seeing it fail
    is not a gate. This is not a security boundary (anything on this machine can
    rewrite the state file); it catches the accident and the self-deception, not
    an adversary.

FAILURE POSTURE
    Reads fail OPEN (a corrupt state file must not wedge every Stop hook), but an
    unmet declared gate BLOCKS. The asymmetry is deliberate: not knowing about a
    gate is recoverable, ignoring a known-failing one is not.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

STATE_DIR = Path(
    os.environ.get("HARNESS_GATE_DIR", str(Path.home() / ".claude" / "state" / "gates"))
)
RUN_TIMEOUT_SEC = 900  # a gate that cannot finish in 15 min is not a gate


def _path(session_id: str) -> Path:
    safe = "".join(c for c in (session_id or "unknown") if c.isalnum() or c in "-_")[:64]
    return STATE_DIR / f"{safe or 'unknown'}.json"


def _hash(cmd: str) -> str:
    return hashlib.sha256(cmd.encode("utf-8")).hexdigest()[:16]


def load(session_id: str) -> dict:
    """Never raises. A missing or corrupt file reads as 'no gates declared'."""
    try:
        return json.loads(_path(session_id).read_text())
    except (OSError, ValueError):
        return {}


def _save(session_id: str, data: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    p = _path(session_id)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    tmp.replace(p)  # atomic: a Stop hook may read this concurrently


def declare(session_id: str, gate_id: str, command: str, description: str = "") -> dict:
    """Register a falsifiable test BEFORE doing the work.

    Re-declaring an existing gate id with a DIFFERENT command resets it to
    pending and marks it redeclared — you may legitimately refine a gate, but the
    refinement is recorded rather than silently swallowed.
    """
    if not gate_id or not command:
        raise ValueError("gate_id and command are both required")
    data = load(session_id)
    prior = data.get(gate_id)
    entry = {
        "gate_id": gate_id,
        "command": command,
        "command_hash": _hash(command),
        "description": description,
        "status": "pending",
        "declared_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "exit_code": None,
        "ran_at": None,
        "output_tail": None,
        "redeclared": bool(prior and prior.get("command_hash") != _hash(command)),
    }
    data[gate_id] = entry
    _save(session_id, data)
    return entry


def record(session_id: str, gate_id: str, cwd: str | None = None) -> dict:
    """RUN the declared command and record the real result.

    There is no path here that marks a gate passed without executing it. That is
    the whole point of the module.
    """
    data = load(session_id)
    entry = data.get(gate_id)
    if not entry:
        raise KeyError(f"gate not declared: {gate_id}")

    # Re-check the declaration BEFORE handing it to a shell.
    #
    # verify() checked this hash, but record() did not, so a command swapped in
    # the state file between declare() and record() was executed with shell=True
    # and its result recorded as the gate's. Confirmed 2026-08-22 by editing a
    # gate's command to `echo PWNED` and calling record(): it ran, and the output
    # was stored as the gate result.
    #
    # HONEST LIMIT: command and command_hash live in the SAME 0644 file, so
    # anyone who can edit one can recompute the other -- also confirmed, the
    # tamper list stayed empty. This check catches corruption and a lazy edit,
    # NOT a deliberate attacker at the same UID. Real tamper-evidence needs the
    # hash kept somewhere the command's writer cannot reach.
    declared_hash = entry.get("command_hash")
    actual_hash = _hash(entry.get("command", ""))
    if declared_hash and declared_hash != actual_hash:
        entry["exit_code"] = 126
        entry["ran_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        entry["output_tail"] = (
            "REFUSED — the declared command does not match its recorded hash. "
            "It was NOT executed. Re-declare the gate deliberately if the change "
            "is intended."
        )
        entry["status"] = "failed"
        entry["tampered"] = True
        data[gate_id] = entry
        _save(session_id, data)
        return entry

    try:
        proc = subprocess.run(
            entry["command"],
            shell=True,
            capture_output=True,
            text=True,
            timeout=RUN_TIMEOUT_SEC,
            cwd=cwd or str(Path.home()),
        )
        exit_code = proc.returncode
        tail = ((proc.stdout or "") + (proc.stderr or ""))[-2000:]
    except subprocess.TimeoutExpired:
        exit_code = 124
        tail = f"TIMEOUT after {RUN_TIMEOUT_SEC}s"
    except Exception as exc:  # noqa: BLE001 - a broken command is a failed gate
        exit_code = 127
        tail = f"could not execute: {exc}"

    entry["exit_code"] = exit_code
    entry["ran_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    entry["output_tail"] = tail
    entry["status"] = "passed" if exit_code == 0 else "failed"
    data[gate_id] = entry
    _save(session_id, data)
    return entry


def verify(session_id: str) -> dict:
    """Summarise gate state for the Stop hook. Never raises."""
    data = load(session_id)
    unmet, tampered = [], []
    for gid, e in data.items():
        if not isinstance(e, dict):
            continue
        if _hash(e.get("command", "")) != e.get("command_hash"):
            tampered.append(gid)
        if e.get("status") != "passed":
            unmet.append({
                "gate_id": gid,
                "status": e.get("status", "pending"),
                "exit_code": e.get("exit_code"),
                "description": e.get("description", ""),
                "command": e.get("command", ""),
            })
    return {
        "declared": len(data),
        "unmet": unmet,
        "tampered": tampered,
        "all_passed": bool(data) and not unmet and not tampered,
    }


def _cli(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: gates.py {declare|run|status|verify} <session_id> [...]", file=sys.stderr)
        return 2
    op, sid = argv[0], argv[1]
    if op == "declare":
        if len(argv) < 4:
            print("usage: gates.py declare <session_id> <gate_id> <command> [description]",
                  file=sys.stderr)
            return 2
        e = declare(sid, argv[2], argv[3], argv[4] if len(argv) > 4 else "")
        print(json.dumps(e, indent=2))
        return 0
    if op == "run":
        if len(argv) < 3:
            print("usage: gates.py run <session_id> <gate_id>", file=sys.stderr)
            return 2
        e = record(sid, argv[2])
        print(json.dumps({k: e[k] for k in ("gate_id", "status", "exit_code", "ran_at")}, indent=2))
        return 0 if e["status"] == "passed" else 1
    if op in ("status", "verify"):
        v = verify(sid)
        print(json.dumps(v, indent=2))
        return 0 if v["all_passed"] or v["declared"] == 0 else 1
    print(f"unknown op: {op}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
