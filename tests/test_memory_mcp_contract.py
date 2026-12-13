"""Governance's memory tool references hold against bulletproof-memory's published manifest.

THE HOLE. Guards, hooks, tier lists and docs here name memory tools as
`mcp__<server>__<tool>`, with the server segment `bulletproof-memory` or its legacy
registration name `claude-memory`. Several of those names are security matches, not prose:
`destructive_action_guard` gates `memory_forget` and `memory_prune` by name,
`credential_write_guard` scans `memory_store` writes, and `state/tool-tiers.yaml` sorts them
into tiers. A tool renamed in bulletproof-memory would leave a guard matching a name nothing
calls any more, and the guard would pass every call silently. The guards also read named
arguments (`memory_forget`'s `mode`/`confirm`/`memory_ids`/`query`); a changed schema could
move them without any test here noticing.

THE CONTRACT. bulletproof-memory publishes `contracts/mcp-tools-v<N>.json`, generated from its
live tools/list: the server name, every tool name and a hash of each input schema. A copy is
vendored at `contracts/bulletproof-memory/` and pinned by SHA-256 in `pin.json`, with the
upstream commit it was copied from.

Checks:
  1. the vendored manifest matches its pin and is well-formed;
  2. every `mcp__<memory-server>__<tool>` in a git-tracked file names a tool in the manifest
     (a `*` in the tool segment is a glob and must match at least one tool);
  3. the scan is not vacuous: the guarded names are among the references found;
  4. every tool whose ARGUMENTS governance code reads still has the input schema the code was
     checked against (ARGUMENT_DEPENDENCIES). A changed hash fails with the arguments and files
     to re-check.

To re-vendor after a bulletproof-memory release, copy `contracts/mcp-tools-v<N>.json` from a
bulletproof-memory commit and update `pin.json` in the same commit. If check 4 then fails,
confirm each listed argument still exists with the same meaning in the new schema, fix the
guard if not, and only then update the hash below.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "contracts" / "bulletproof-memory"
PIN = VENDOR / "pin.json"
CONTRACT_ID = "bulletproof-memory/mcp-tools"
EXPECTED_SERVER = "bulletproof-memory"
# Registration names an operator may have given the same server; Claude Code builds the tool
# prefix from that name, so both prefixes reach the same tools.
SERVER_ALIASES = ("claude-memory",)

# Tools whose input arguments governance code reads, with the input_schema_sha256 the code was
# last checked against. Verified against bulletproof-memory packages/mcp-server/src/index.ts
# (MemoryForgetSchema, StoreMemorySchema) at the pinned commit.
ARGUMENT_DEPENDENCIES = {
    "memory_forget": {
        "input_schema_sha256": "c4c71380f97ac6bd2823c7613c86302e213542864a047aed3bdb79d6dffaaf0c",
        "arguments": ("mode", "confirm", "memory_ids", "query"),
        "read_by": ("guards/destructive_action_guard.py",),
    },
    "memory_store": {
        "input_schema_sha256": "81888445667a08666359e0997488a60efa751fb12912872cb704c93bbc5dd4af",
        "arguments": ("content", "project", "type", "provenance_status", "source",
                      "can_use_as_instruction"),
        "read_by": ("guards/credential_write_guard.py", "hooks/memory_integrity_hook.py",
                    "guards/memory_markup_guard.py"),
    },
}
# Names a guard matches on; they must be found by the scan, or the scan has gone blind.
GUARDED_TOOLS = {"memory_forget", "memory_prune", "memory_store"}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_pinned():
    pin = json.loads(PIN.read_text(encoding="utf-8"))
    raw = (VENDOR / pin["file"]).read_bytes()
    return pin, raw


def reference_pattern(servers):
    alt = "|".join(re.escape(s) for s in sorted(servers))
    return re.compile(r"mcp__(" + alt + r")__([A-Za-z0-9_*-]+)")


def tool_name(segment: str) -> str:
    """`**` is markdown emphasis, never a glob, and a trailing `-` is prose punctuation."""
    return segment.split("**", 1)[0].rstrip("-")


def find_references(files, pattern):
    out = []
    for path, rel in files:
        if path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except (IsADirectoryError, FileNotFoundError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for m in pattern.finditer(line):
                tool = tool_name(m.group(2))
                if tool:
                    out.append((rel, n, m.group(1), tool))
    return out


def unknown_references(refs, tool_names):
    bad = []
    for rel, n, server, tool in refs:
        if "*" in tool:
            if not fnmatch.filter(tool_names, tool):
                bad.append(f"{rel}:{n}: mcp__{server}__{tool} matches no tool")
        elif tool not in tool_names:
            bad.append(f"{rel}:{n}: mcp__{server}__{tool} is not a {EXPECTED_SERVER} tool")
    return bad


def tracked_files():
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True,
                         capture_output=True).stdout.decode("utf-8")
    vendor_rel = VENDOR.relative_to(ROOT).as_posix() + "/"
    return [(ROOT / n, n) for n in out.split("\0") if n and not n.startswith(vendor_rel)]


@pytest.fixture(scope="module")
def manifest():
    pin, raw = load_pinned()
    assert _sha256(raw) == pin["sha256"], (
        f"contracts/bulletproof-memory/{pin['file']} sha256 {_sha256(raw)} != pin {pin['sha256']}")
    return json.loads(raw)


@pytest.fixture(scope="module")
def tool_names(manifest):
    return sorted(t["name"] for t in manifest.get("tools", []))


@pytest.fixture(scope="module")
def pattern(manifest):
    return reference_pattern({manifest.get("server", EXPECTED_SERVER), *SERVER_ALIASES})


@pytest.fixture(scope="module")
def refs(pattern):
    return find_references(tracked_files(), pattern)


def test_manifest_is_well_formed(manifest):
    pin, _ = load_pinned()
    assert manifest.get("contract") == CONTRACT_ID
    m = re.fullmatch(r"mcp-tools-v([1-9][0-9]*)\.json", pin["file"])
    v = re.fullmatch(r"([1-9][0-9]*)\.(0|[1-9][0-9]*)\.0", str(manifest.get("version", "")))
    assert m and v and m.group(1) == v.group(1), "file name and version disagree on the major"
    assert re.fullmatch(r"[0-9a-f]{40}", str(pin.get("source", {}).get("commit", "")))
    assert manifest.get("server") == EXPECTED_SERVER, (
        "a renamed server changes every mcp__ prefix the guards match on")
    assert manifest.get("tools"), "the manifest lists no tools"


def test_every_memory_reference_names_a_real_tool(refs, tool_names):
    bad = unknown_references(refs, tool_names)
    assert not bad, f"{len(bad)} of {len(refs)} memory tool references do not resolve:\n  " + \
        "\n  ".join(bad)


def test_scan_is_not_vacuous(refs):
    named = {tool for _, _, _, tool in refs}
    assert GUARDED_TOOLS <= named, f"guarded tools not found by the scan: {sorted(GUARDED_TOOLS - named)}"
    servers = {s for _, _, s, _ in refs}
    assert servers == {EXPECTED_SERVER, *SERVER_ALIASES}, f"found references under {sorted(servers)}"
    guard_files = {rel for rel, _, _, _ in refs if rel.startswith("guards/") and "/tests/" not in rel}
    assert "guards/credential_write_guard.py" in guard_files


@pytest.mark.parametrize("tool", sorted(ARGUMENT_DEPENDENCIES))
def test_argument_dependencies_unchanged(manifest, tool):
    dep = ARGUMENT_DEPENDENCIES[tool]
    by_name = {t["name"]: t for t in manifest["tools"]}
    assert tool in by_name, f"{tool} is gone; {', '.join(dep['read_by'])} still read its arguments"
    actual = by_name[tool].get("input_schema_sha256")
    assert actual == dep["input_schema_sha256"], (
        f"{tool}'s input schema changed ({dep['input_schema_sha256'][:12]} -> {str(actual)[:12]}). "
        f"Re-check that {', '.join(dep['arguments'])} still exist with the same meaning, as read by "
        f"{', '.join(dep['read_by'])}; then update ARGUMENT_DEPENDENCIES.")
    sources = ""
    for f in dep["read_by"]:
        assert (ROOT / f).is_file(), f"{f} no longer exists; update ARGUMENT_DEPENDENCIES"
        sources += (ROOT / f).read_text(encoding="utf-8")
    unread = [a for a in dep["arguments"] if f'"{a}"' not in sources and f"'{a}'" not in sources]
    assert not unread, f"{', '.join(unread)} no longer read by {', '.join(dep['read_by'])}; update ARGUMENT_DEPENDENCIES"


# --- Controls: the checks above can fail -------------------------------------------------------

def test_control_one_byte_changed_fails_the_pin():
    pin, raw = load_pinned()
    assert _sha256(raw.replace(b"memory_recall", b"memory_recalL", 1)) != pin["sha256"]


def _scan(tmp_path, pattern, tool_names, text):
    p = tmp_path / "probe.md"
    p.write_text(text, encoding="utf-8")
    return unknown_references(find_references([(p, "probe.md")], pattern), tool_names)


def test_control_unknown_tool_is_reported_under_each_server(tmp_path, pattern, tool_names):
    ghost = "memory_" + "teleport"
    for server in (EXPECTED_SERVER, *SERVER_ALIASES):
        assert _scan(tmp_path, pattern, tool_names, f'["mcp__{server}__{ghost}"]') == [
            f"probe.md:1: mcp__{server}__{ghost} is not a {EXPECTED_SERVER} tool"]


def test_control_reference_parsing(tmp_path, pattern, tool_names):
    s = EXPECTED_SERVER
    assert len(_scan(tmp_path, pattern, tool_names, f"mcp__{s}__memory_store-v2")) == 1
    assert _scan(tmp_path, pattern, tool_names, f"mcp__{s}__memory_store- based") == []
    assert len(_scan(tmp_path, pattern, tool_names, f"**mcp__{s}__memory_stor**")) == 1
    assert _scan(tmp_path, pattern, tool_names, f"**mcp__{s}__memory_store**") == []
    assert len(_scan(tmp_path, pattern, tool_names, f"mcp__{s}__zz_" + "*")) == 1
    assert _scan(tmp_path, pattern, tool_names, f"mcp__{s}__* mcp__{s}__memory_*") == []
    assert _scan(tmp_path, pattern, tool_names, "mcp__n8n-mcp__memory_" + "teleport") == []


def test_control_changed_schema_hash_is_caught(manifest):
    tampered = json.loads(json.dumps(manifest))
    for t in tampered["tools"]:
        if t["name"] == "memory_forget":
            t["input_schema_sha256"] = "0" * 64
    with pytest.raises(AssertionError, match="input schema changed"):
        test_argument_dependencies_unchanged(tampered, "memory_forget")
