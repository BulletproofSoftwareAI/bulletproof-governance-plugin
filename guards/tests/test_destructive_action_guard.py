#!/usr/bin/env python3
"""Regression tests for destructive_action_guard.py.

Run:  python3 tests/test_destructive_action_guard.py
Exit: 0 all pass, 1 any failure.

ALLOW cases cover read-only pipelines and commit-message prose that mention a
destructive pattern. DENY cases pin every true-positive class: rm -rf of a real
path, a piped or looped vendor-CLI delete, cloud DELETE, git force-push, and the
destructive MCP tools.
"""
import json
import subprocess
import sys
from pathlib import Path

GUARD = str(Path(__file__).resolve().parent.parent / "destructive_action_guard.py")


def run(tool, tool_input):
    payload = json.dumps({"tool_name": tool, "tool_input": tool_input})
    p = subprocess.run([sys.executable, GUARD], input=payload,
                       capture_output=True, text=True, timeout=15)
    denied = '"permissionDecision": "deny"' in p.stdout
    return denied, p


def bash(cmd):
    return run("Bash", {"command": cmd})


ALLOW = [
    # --- false-positive class: read-only pipelines ------------------------
    ("grep pipe to head", 'grep -rn "no.archive" scripts/lifecycle/*.py | head -3'),
    ("grep delete pipe wc tr", 'grep -rn "delete" scripts/ | wc -l | tr -d " "'),
    ("grep qdrant then delete piped", 'grep "qdrant" x.log | grep "delete" | sort | uniq -c'),
    ("ls grep head", "ls -la ~/Archives | grep delete | head"),
    ("xargs grep is read-only", 'echo files.txt | xargs grep -l "drop table"'),
    # --- false-positive class: commit-message prose -----------------------
    ("commit msg prose", 'git commit -q -m "chore(qdrant): record point deletions; '
                         'qdrant delete durability incident, data destroyed then restored"'),
    # Subject of this case is COMMIT-MESSAGE PROSE not being matched as
    # destructive ("remove stale delete logic"). The staging form is incidental
    # setup and uses an explicit pathspec, because INDISCRIMINATE_STAGING
    # (correctly) denies wildcard staging.
    ("git add + commit chained", 'git add src/app.py && git commit -m "remove stale delete logic"'),
    ("git log grep", 'git log --oneline | grep -i "delete" | head -5'),
    # --- pre-existing allow semantics that must not regress ----------------
    ("plain rm single file", "rm notes.txt"),
    ("scratchpad rm -rf", "rm -rf /private/tmp/claude-501/foo/bar"),
    ("sed without -i", "sed -n '1,10p' guard.py"),
    ("mention in echo", 'echo "never run rm -rf blindly"'),
    ("grep for rm -rf", "grep -r 'rm -rf' ."),
    # --- 2026-11-10 review: the new checks must not gate ordinary work -------
    ("scratch rm, split flags", "rm -f -r /private/tmp/claude-501/foo/bar"),
    ("scratch rm, long flags", "rm --recursive --force /private/tmp/claude-501/foo"),
    ("scratch path with a harmless ..", "rm -rf /private/tmp/claude-501/a/../b"),
    ("plain rm -f single file", "rm -f notes.txt"),
    ("awk filter that mentions rm -rf", "awk '/rm -rf/ {print $1}' history.log"),
    ("awk comparison", "grep -c 'rm -r' x.log | awk '$1 > 5 {print}'"),
    ("sed print mentioning rm -rf", "sed -n '/rm -rf/p' history.log"),
]

DENY = [
    # --- rm -rf of a real path ---------------------------------------------
    ("rm -rf real path", "rm -rf /Users/alice/Code/something"),
    ("rm -fr variant", "rm -fr /Users/alice/Documents/x"),
    # --- piped/looped vendor CLI (bypass must stay closed) -----------------
    ("cat piped to xargs vendor delete", "cat ids.txt | xargs notebooklm delete"),
    ("xargs non-read-only inner", "cat ids.txt | xargs rm -rf"),
    # --- cloud-side --------------------------------------------------------
    ("curl DELETE", "curl -X DELETE http://localhost:6334/collections/session_transcripts"),
    ("gcloud delete", "gcloud compute instances delete my-vm"),
    # --- git destructive forms (safe-subcommand list must not cover these) -
    ("git push force", "git push --force origin main"),
    ("safe commit chained to force push", 'git commit -m "ok" && git push -f origin main'),
    ("git reset hard", "git reset --hard origin/main"),
    ("git clean", "git clean -dfx"),
    # --- substitution embedding execution ----------------------------------
    ("command substitution rm", 'echo "$(rm -rf /Users/alice/x)" | head'),
    # --- SQL / docker ------------------------------------------------------
    ("sql drop", 'psql -c "DROP TABLE memory.session_transcripts"'),
    ("docker volume rm", "docker volume rm local_qdrant_data"),
    # --- 2026-11-10 review: rm flags are read as tokens ----------------------
    ("rm split flags", "rm -f -r /Users/alice/Code/something"),
    ("rm split flags, r first", "rm -r -f /Users/alice/Code/something"),
    ("rm long flags", "rm --recursive --force /Users/alice/Code/something"),
    ("rm long + short mix", "rm --force -R /Users/alice/Code/something"),
    ("rm harmless flag first", "rm -v -rf /Users/alice/Code/something"),
    ("rm flags after the target", "rm /Users/alice/Code/something -rf"),
    # --- 2026-11-10 review: scratch prefixes are tested after normalisation --
    ("dotdot out of /var/folders", "rm -rf /var/folders/../../../Users/alice/Code"),
    ("dotdot out of the scratchpad", "rm -rf /private/tmp/claude-501/../../../Users/alice"),
    ("dotdot out of a mktemp dir", 'T=$(mktemp -d); rm -rf "$T/../../Users/alice"'),
    ("non-rm dotdot path", "git clean -dfx /var/folders/../../Users/alice/Code"),
    # --- 2026-11-10 review: awk/sed can execute; no blanket exemption --------
    ("awk system()", "awk 'BEGIN { system(\"rm -rf /Users/alice/Code\") }'"),
    ("awk print to a pipe", "awk '{ print | \"xargs rm -rf\" }' /Users/alice/list.txt"),
    ("awk getline from a command",
     "awk 'BEGIN { \"rm -rf /Users/alice/x\" | getline }'"),
    ("sed e command", "sed '1e rm -rf /Users/alice/Code' notes.txt"),
    ("piped into awk system()",
     "cat list.txt | awk '{ system(\"rm -rf /Users/alice/\" $1) }'"),
]

MCP_DENY = [
    ("memory_prune", "mcp__claude-memory__memory_prune", {}),
    ("memory_prune (bulletproof-memory)", "mcp__bulletproof-memory__memory_prune", {}),
    ("memory_forget query delete", "mcp__claude-memory__memory_forget",
     {"mode": "delete", "confirm": True, "query": "stale"}),
    ("memory_forget query delete (bulletproof-memory)", "mcp__bulletproof-memory__memory_forget",
     {"mode": "delete", "confirm": True, "query": "stale"}),
    ("delete DNS", "mcp__hostinger-mcp__DNS_deleteDNSRecordsV1", {"domain": "x.com"}),
]
MCP_ALLOW = [
    ("memory_forget search mode", "mcp__claude-memory__memory_forget",
     {"mode": "search", "query": "stale"}),
    ("memory_forget no confirm", "mcp__claude-memory__memory_forget",
     {"mode": "delete", "confirm": False, "memory_ids": ["a"]}),
    ("harmless read tool", "mcp__claude-memory__memory_recall", {"query": "x"}),
    ("memory_forget search mode (bulletproof-memory)", "mcp__bulletproof-memory__memory_forget",
     {"mode": "search", "query": "stale"}),
    ("memory_forget no confirm (bulletproof-memory)", "mcp__bulletproof-memory__memory_forget",
     {"mode": "delete", "confirm": False, "memory_ids": ["a"]}),
    ("harmless read tool (bulletproof-memory)", "mcp__bulletproof-memory__memory_recall", {"query": "x"}),
    # Negative control: an unrelated MCP tool with delete-shaped arguments is not a memory delete.
    ("unrelated MCP tool", "mcp__obsidian__append_content",
     {"filepath": "x.md", "content": "y", "mode": "delete", "confirm": True, "query": "stale"}),
]


def main():
    failures = []
    for name, cmd in ALLOW:
        denied, p = bash(cmd)
        status = "PASS" if not denied else "FAIL"
        if denied:
            failures.append(("ALLOW", name, cmd))
        print(f"{status}  ALLOW  {name}")
    for name, cmd in DENY:
        denied, p = bash(cmd)
        status = "PASS" if denied else "FAIL"
        if not denied:
            failures.append(("DENY", name, cmd))
        print(f"{status}  DENY   {name}")
    for name, tool, ti in MCP_DENY:
        denied, p = run(tool, ti)
        status = "PASS" if denied else "FAIL"
        if not denied:
            failures.append(("DENY-MCP", name, tool))
        print(f"{status}  DENY   {name}")
    for name, tool, ti in MCP_ALLOW:
        denied, p = run(tool, ti)
        status = "PASS" if not denied else "FAIL"
        if denied:
            failures.append(("ALLOW-MCP", name, tool))
        print(f"{status}  ALLOW  {name}")

    total = len(ALLOW) + len(DENY) + len(MCP_DENY) + len(MCP_ALLOW)
    print(f"\n{total - len(failures)}/{total} passed")
    if failures:
        for kind, name, detail in failures:
            print(f"  FAILED {kind}: {name} :: {detail}")
        sys.exit(1)


if __name__ == "__main__":
    main()
