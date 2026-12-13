#!/usr/bin/env python3
"""Tests for credential_write_guard.py (rule: no hardcoded secrets).

Runs the real hook as a subprocess with the PreToolUse payload shape. All
credential-shaped strings here are SYNTHETIC and structurally invalid -- built
at runtime from parts so this test file itself is not a secret-bearing file.

Run: python3 ~/.claude/scripts/governance/tests/test_credential_write_guard.py
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

# GUARD=<path> tests a staged copy before it is installed over the root-owned live one.
GATE = Path(os.environ.get("GUARD") or Path(__file__).resolve().parent.parent / "credential_write_guard.py")

FAILURES = []
TIMINGS = []

# Synthetic values assembled at runtime. None of these are live.
FAKE_HEX64 = "0123456789abcdef" * 4
FAKE_AWS = "AKIA" + "Q7RJ2MPLXV4NW8ZK"
FAKE_BOT = "123456789" + ":" + "AAH" + "b7Kq2Wm9Xz4Tv6Yr8Nc1Pd3Lf5Jg0Hs2Qa"
FAKE_GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
FAKE_SK = "sk-" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"
FAKE_AIZA = "AIza" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA"
FAKE_AQ = "AQ." + "aB3dE5fG7hJ9kL1mN3pQ5" + "-" + "rS7tU9vW1xY3zA5bC7dE9fG1hJ3kL"


def run_gate(tool_name, tool_input):
    payload = {"tool_name": tool_name, "tool_input": tool_input}
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(GATE)],
        input=json.dumps(payload), capture_output=True, text=True, timeout=20,
    )
    TIMINGS.append(time.perf_counter() - t0)
    if proc.returncode != 0:
        raise AssertionError(f"gate exited {proc.returncode}: {proc.stderr}")
    if not proc.stdout.strip():
        # A pass prints nothing: the call goes on through Claude Code's own permission
        # flow. The guard must never answer "allow", which would skip the permission
        # prompt for every write it passes.
        return {"permissionDecision": "allow"}
    out = json.loads(proc.stdout)
    hso = out.get("hookSpecificOutput", {})
    assert hso.get("hookEventName") == "PreToolUse", "hookEventName missing -- silent no-op!"
    assert hso.get("permissionDecision") != "allow", "the guard auto-approved a write"
    return hso


def check(name, tool_name, tool_input, expect, forbid_in_reason=None):
    try:
        hso = run_gate(tool_name, tool_input)
    except Exception as exc:  # noqa: BLE001
        FAILURES.append(f"{name}: raised {exc!r}")
        print(f"  ERROR {name}: {exc!r}")
        return
    got = hso.get("permissionDecision")
    if got != expect:
        FAILURES.append(f"{name}: expected {expect}, got {got}")
        print(f"  FAIL  {name}: expected {expect}, got {got}")
        return
    # The gate must never echo the secret back into the transcript.
    if forbid_in_reason:
        reason = hso.get("permissionDecisionReason", "")
        if forbid_in_reason in reason:
            FAILURES.append(f"{name}: LEAKED the secret value into the reason")
            print(f"  FAIL  {name}: LEAKED the secret value into the reason")
            return
    print(f"  ok    {name} -> {got}")


def main():
    print(f"Testing {GATE}\n")

    # --- must BLOCK ---
    check("aws access key id in Write", "Write",
          {"file_path": "/tmp/c.py", "content": f'AWS_ID = "{FAKE_AWS}"\n'},
          "deny", forbid_in_reason=FAKE_AWS)

    check("bot token in Write", "Write",
          {"file_path": "/tmp/c.py", "content": f'BOT = "{FAKE_BOT}"\n'},
          "deny", forbid_in_reason=FAKE_BOT)

    check("github token in Edit new_string", "Edit",
          {"file_path": "/tmp/c.sh", "new_string": f'export GH={FAKE_GH}\n'},
          "deny", forbid_in_reason=FAKE_GH)

    check("sk-style key", "Write",
          {"file_path": "/tmp/c.py", "content": f'key = "{FAKE_SK}"\n'},
          "deny", forbid_in_reason=FAKE_SK)

    # Google keys in a URL: no secret-sounding name, so only the structural shapes can catch them.
    check("google AIza key in a url", "Write",
          {"file_path": "/tmp/c.sh", "content": f"curl https://x.test/v1/models?k={FAKE_AIZA}\n"},
          "deny", forbid_in_reason=FAKE_AIZA)

    check("google AQ. key in a url (AQ. format)", "Write",
          {"file_path": "/tmp/c.sh", "content": f"curl https://x.test/v1/models?k={FAKE_AQ}\n"},
          "deny", forbid_in_reason=FAKE_AQ)

    check("prose mentioning AQ. is not a key", "Write",
          {"file_path": "/tmp/n.md", "content": "Quality AQ. Next sentence starts here.\n"},
          "allow")

    check("hex64 assigned to api_key", "Write",
          {"file_path": "/tmp/c.env", "content": f'API_KEY="{FAKE_HEX64}"\n'},
          "deny", forbid_in_reason=FAKE_HEX64)

    # A real key carries hundreds of base64 chars after the banner.
    fake_body = "\n".join(["QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w"] * 4)
    check("private key block with a real body", "Write",
          {"file_path": "/tmp/id", "content":
           f"-----BEGIN OPENSSH PRIVATE KEY-----\n{fake_body}\n"
           "-----END OPENSSH PRIVATE KEY-----\n"},
          "deny")

    # The banner ALONE is how you write ABOUT a key -- in docs, and in this very
    # file. It is the typical false-positive shape.
    check("bare BEGIN banner with no key body", "Write",
          {"file_path": "/tmp/doc.md", "content":
           "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaAAA\n"},
          "allow")

    check("secret inside MultiEdit edits list", "MultiEdit",
          {"file_path": "/tmp/c.py",
           "edits": [{"old_string": "x", "new_string": f'tok = "{FAKE_HEX64}"'}]},
          "deny", forbid_in_reason=FAKE_HEX64)

    check("secret in second edit of a MultiEdit list", "MultiEdit",
          {"file_path": "/tmp/c.py",
           "edits": [{"old_string": "a", "new_string": "b = 1"},
                     {"old_string": "x", "new_string": f'token = "{FAKE_HEX64}"'}]},
          "deny", forbid_in_reason=FAKE_HEX64)

    # Checksums and commit refs are hex too. Matching hex on shape alone would
    # bury ordinary work in false positives (SBOM digests, git SHAs), so the gate
    # deliberately does not -- these must pass.
    check("git sha and sha256 checksum are not credentials", "Write",
          {"file_path": "/tmp/SBOM.md", "content":
           "commit: 1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b\n"
           f"sha256: {FAKE_HEX64}\n"},
          "allow")

    # A real key in a scratchpad or .env.example is STILL a real key -- no path
    # allowlist. This was an explicit design decision.
    check("real-looking key in .env.example still blocks", "Write",
          {"file_path": "/repo/.env.example", "content": f'API_KEY="{FAKE_HEX64}"\n'},
          "deny")

    # --- must ALLOW ---
    check("AWS documented EXAMPLE key", "Write",
          {"file_path": "/tmp/d.md", "content": 'AWS_ID = "AKIAIOSFODNN7EXAMPLE"\n'},
          "allow")

    check("placeholder value", "Write",
          {"file_path": "/repo/.env.example", "content": 'API_KEY="your-api-key-here"\n'},
          "allow")

    check("changeme", "Write",
          {"file_path": "/tmp/c.env", "content": 'PASSWORD="changeme"\n'},
          "allow")

    check("env var indirection", "Write",
          {"file_path": "/tmp/c.py",
           "content": 'API_KEY = os.environ["API_KEY"]\nTOKEN = process.env.TOKEN\n'},
          "allow")

    check("shell var reference", "Write",
          {"file_path": "/tmp/c.sh", "content": 'export API_KEY="${QDRANT_API_KEY}"\n'},
          "allow")

    check("angle-bracket template", "Write",
          {"file_path": "/tmp/c.md", "content": 'token: "<your-token-here>"\n'},
          "allow")

    check("prose merely describing a credential", "Write",
          {"file_path": "/tmp/doc.md", "content":
           "The bot token is stored in the vault. Never hardcode an api_key "
           "in source. See the infisical-vault skill for rotation.\n"},
          "allow")

    check("short low-entropy value", "Write",
          {"file_path": "/tmp/c.py", "content": 'password = "test1234"\n'},
          "allow")

    check("ordinary code with no secrets", "Write",
          {"file_path": "/tmp/c.py",
           "content": "def add(a, b):\n    return a + b\n"},
          "allow")

    # --- regression: mis-anchored quote in a shell script ---
    # A script that GREPS an env file for a key BY NAME puts a quote straight
    # after the `=`. The gate used to read that closing quote as an opening one
    # and capture the following shell text as a "value", denying a write that
    # contained no credential whatsoever. Names are assembled at runtime so this
    # test file does not itself look like a secret-bearing file.
    pw_key = "APP_ADMIN" + "_PASSWORD"
    check("grep for a key name piped through cut", "Write",
          {"file_path": "/tmp/fetch.sh", "content":
           f"ssh srv3 'grep -m1 \"^{pw_key}=\" /opt/app/.env | cut -d= -f2-'\n"},
          "allow")

    check("grep for a key name with a redirect", "Write",
          {"file_path": "/tmp/fetch.sh", "content":
           f"grep \"^{pw_key}=\" /opt/app/.env > \"$WORK/v\"\n"},
          "allow")

    check("grep for a key name chained with &&", "Write",
          {"file_path": "/tmp/fetch.sh", "content":
           'grep "^API_KEY=" cfg.env && echo "found the key"\n'},
          "allow")

    check("command substitution reading a key", "Write",
          {"file_path": "/tmp/fetch.sh", "content":
           'TOKEN="$(grep "^TOKEN=" cfg.env | cut -d= -f2-)"\n'},
          "allow")

    # The narrowing must not punch a hole in the gate: a genuine literal on a
    # line that also contains shell syntax is still a secret.
    check("real key still blocks even beside a pipe", "Write",
          {"file_path": "/tmp/c.sh",
           "content": f'export API_KEY="{FAKE_HEX64}" && ./run.sh | tee log\n'},
          "deny", forbid_in_reason=FAKE_HEX64)

    # A passphrase may contain spaces -- spaces alone must not disqualify, or
    # the SHELL_FRAGMENT_RE narrowing would have punched a hole in the gate.
    fake_phrase = "Tr0ub4dor" + " horse " + "Battery9" + " staple!"
    check("spaced passphrase is still a secret", "Write",
          {"file_path": "/tmp/c.env",
           "content": f'PASSPHRASE="{fake_phrase}"\n'},
          "deny", forbid_in_reason=fake_phrase)

    # --- memory writes: both registration names of the memory server are guarded ---
    for prefix in ("mcp__claude-memory__", "mcp__bulletproof-memory__"):
        check(f"aws key into memory_store ({prefix})", prefix + "memory_store",
              {"content": f"the deploy key is {FAKE_AWS}", "type": "fact"},
              "deny", forbid_in_reason=FAKE_AWS)
        check(f"plain fact into memory_store ({prefix})", prefix + "memory_store",
              {"content": "the deploy runs at 02:00", "type": "fact"}, "allow")
    # Negative controls: an unrelated MCP tool carrying the same content is not this
    # gate's business, and neither is a memory READ.
    check("unrelated MCP tool with a key is not guarded", "mcp__obsidian__append_content",
          {"filepath": "x.md", "content": f"the deploy key is {FAKE_AWS}"}, "allow")
    check("memory_recall is not guarded", "mcp__bulletproof-memory__memory_recall",
          {"query": f"key {FAKE_AWS}"}, "allow")

    # --- scope + fail-open ---
    check("Bash is not this gate's business", "Bash",
          {"command": f'echo "{FAKE_HEX64}"'},
          "allow")

    check("Read is not this gate's business", "Read",
          {"file_path": "/tmp/secrets.env"},
          "allow")

    check("empty content", "Write", {"file_path": "/tmp/e", "content": ""}, "allow")

    print()
    if TIMINGS:
        print(f"slowest run: {max(TIMINGS)*1000:.1f} ms (n={len(TIMINGS)})")
    if FAILURES:
        print(f"\n{len(FAILURES)} FAILURE(S):")
        for f in FAILURES:
            print(f"  - {f}")
        sys.exit(1)
    print(f"\nAll {len(TIMINGS)} cases passed.")


if __name__ == "__main__":
    main()
