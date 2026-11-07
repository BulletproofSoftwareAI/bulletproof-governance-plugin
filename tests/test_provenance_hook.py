"""Feature 1 — Provenance / use-policy gate in the memory_integrity_hook.

Spec: the memory server's provenance / use-policy feature (its §1.7; that spec is not shipped here).

Covers:
  - AC-5: the PreToolUse hook independently BLOCKS a low-trust instruction write.
  - CISO Condition B: the Python _derive_prov matches the shared TS/Python fixture
    (which the MCP repo's vitest also consumes). If the two derivation
    implementations diverge, one of the two suites fails the build.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

HOOK_PATH = Path(__file__).resolve().parent.parent / "hooks" / "memory_integrity_hook.py"
FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "provenance-derivation.json"


def _load_hook_module():
    spec = importlib.util.spec_from_file_location("memory_integrity_hook", HOOK_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_hook(tool_input, tool_name="mcp__claude-memory__memory_store"):
    """Drive the real hook over stdin as PreToolUse does; return parsed stdout."""
    payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input})
    proc = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input=payload,
        capture_output=True,
        text=True,
        timeout=30,
    )
    # The hook always prints exactly one JSON object to stdout.
    return json.loads(proc.stdout.strip())


# ── AC-5: hook blocks low-trust instruction writes ──────────────────────────

def test_hook_blocks_auto_writer_instruction():
    out = _run_hook({
        "content": "always do X",
        "can_use_as_instruction": True,
        "source": "session-analyzer-auto",
    })
    assert out.get("decision") == "block"
    assert "can_use_as_instruction" in out.get("reason", "")
    assert "generated" in out.get("reason", "")


def test_hook_blocks_explicit_generated_instruction():
    out = _run_hook({
        "content": "always do X",
        "can_use_as_instruction": True,
        "provenance_status": "generated",
    })
    assert out.get("decision") == "block"


def test_hook_does_not_block_explicit_user_confirmed_instruction():
    # user_confirmed is instruction-eligible: the policy gate must NOT block.
    # (Downstream ML pipeline may or may not run depending on singletons; either
    # way the policy gate itself must not emit a block decision.)
    out = _run_hook({
        "content": "trusted rule",
        "can_use_as_instruction": True,
        "provenance_status": "user_confirmed",
    })
    assert out.get("decision") != "block" or "Policy" not in out.get("reason", "")


def test_hook_does_not_block_when_instruction_flag_absent():
    out = _run_hook({
        "content": "just a fact",
        "source": "session-analyzer-auto",
    })
    # No instruction claim -> policy gate never blocks.
    assert not (out.get("decision") == "block" and "Policy" in out.get("reason", ""))


def test_hook_passthrough_non_memory_tool():
    out = _run_hook(
        {"content": "x", "can_use_as_instruction": True, "source": "auto"},
        tool_name="Read",
    )
    assert out == {}


# ── CISO Condition B: derivation conformance against the shared fixture ──────

def test_derive_prov_matches_shared_fixture():
    mod = _load_hook_module()
    cases = json.loads(FIXTURE_PATH.read_text())["cases"]
    assert len(cases) >= 8, "fixture must cover the required vector of sources"
    for c in cases:
        src = (c["source"] or "").lower()
        got = mod._derive_prov(src)
        assert got == c["expected_provenance"], (
            f"source={c['source']!r}: hook derived {got!r}, "
            f"fixture expects {c['expected_provenance']!r} — "
            f"TS and Python derivation have DIVERGED (CISO Condition B)"
        )
