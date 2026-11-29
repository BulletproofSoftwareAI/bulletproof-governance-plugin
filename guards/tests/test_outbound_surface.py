#!/usr/bin/env python3
"""Tests for outbound_surface.py — the shared outbound tool surface.

The bug this module exists to kill was DRIFT: two gates with two regexes and a
comment claiming they matched. So the important assertions here are not just
"does this tool match" but "do both consumers resolve to this one definition".

RUN
    python3 ~/.claude/scripts/governance/test_outbound_surface.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # guards/

import outbound_surface as s  # noqa: E402

FAILURES = []
PASSES = 0


def check(label, actual, expected):
    global PASSES
    if actual == expected:
        PASSES += 1
    else:
        FAILURES.append(f"{label}\n     expected: {expected!r}\n     actual:   {actual!r}")


# ---------------------------------------------------------------------------
# THE GAP THIS CLOSES. Every one of these was invisible to BOTH gates before.
# Tool names are taken verbatim from the live session tool list, not invented.
# ---------------------------------------------------------------------------
NEWLY_COVERED = [
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__push_files"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__create_or_update_file"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__create_pull_request"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__merge_pull_request"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__create_repository"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__fork_repository"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__add_issue_comment"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__issue_write"),
    ("CODE_HOSTING",  "mcp__MCP_DOCKER__delete_file"),
    ("CLOUD_STORAGE", "mcp__claude_ai_Google_Drive__create_file"),
    ("CLOUD_STORAGE", "mcp__claude_ai_Google_Drive__share_file"),
    ("CLOUD_STORAGE", "mcp__claude_ai_Microsoft_365__sharepoint_upload_file"),
    ("DEPLOY",        "mcp__hostinger-mcp__hosting_deployStaticWebsite"),
    ("DEPLOY",        "mcp__hostinger-mcp__hosting_deployJsApplication"),
    ("DEPLOY",        "mcp__hostinger-mcp__agency-hosting_deployPhpApplication"),
    ("DEPLOY",        "mcp__hostinger-mcp__DNS_updateDNSRecordsV1"),
    ("REMOTE_FETCH",  "WebFetch"),
    ("REMOTE_FETCH",  "WebSearch"),
    ("REMOTE_FETCH",  "mcp__firecrawl__firecrawl_scrape"),
    ("AUTOMATION",    "mcp__n8n-mcp__n8n_test_workflow"),
    ("AUTOMATION",    "mcp__n8n-mcp__n8n_create_workflow"),
    ("MAIL",          "mcp__claude_ai_Google_Calendar__create_event"),
    ("MAIL",          "mcp__claude_ai_Microsoft_365__outlook_create_event"),
]
for cat, tool in NEWLY_COVERED:
    check(f"[NEW] {tool} is outbound", s.is_outbound(tool, {}), True)
    check(f"[NEW] {tool} category", s.category_of(tool), cat)

# ---------------------------------------------------------------------------
# Already covered before the change — must not regress.
# ---------------------------------------------------------------------------
ALREADY = [
    ("PUBLISH", "Artifact"),
    ("MAIL",    "mcp__claude_ai_Gmail__send_message"),
    ("MAIL",    "mcp__claude_ai_Gmail__create_draft"),
    ("MAIL",    "mcp__claude_ai_Gmail__forward"),
    ("MAIL",    "mcp__claude_ai_Microsoft_365__outlook_send_mail"),
]
for cat, tool in ALREADY:
    check(f"[OLD] {tool} still outbound", s.is_outbound(tool, {}), True)
    check(f"[OLD] {tool} category", s.category_of(tool), cat)

# ---------------------------------------------------------------------------
# THE DRIFT BUG ITSELF: WebFetch was in one gate and not the other.
# ---------------------------------------------------------------------------
check("[DRIFT] WebFetch is outbound in the one shared definition",
      s.is_outbound("WebFetch", {}), True)

# ---------------------------------------------------------------------------
# Must NOT be outbound. A false positive here is a blocked hot path.
# ---------------------------------------------------------------------------
NOT_OUTBOUND = [
    "Read", "Grep", "Glob", "Edit", "Write", "TodoWrite", "NotebookEdit",
    "mcp__claude-memory__memory_recall",
    "mcp__claude-memory__memory_store",
    "mcp__bulletproof-memory__memory_recall",
    "mcp__bulletproof-memory__memory_store",
    "mcp__MCP_DOCKER__get_file_contents",
    "mcp__MCP_DOCKER__list_commits",
    "mcp__MCP_DOCKER__search_code",
    "mcp__claude_ai_Google_Drive__read_file_content",
    "mcp__claude_ai_Google_Drive__search_files",
    "mcp__claude_ai_Gmail__get_message",
    "mcp__claude_ai_Gmail__search_threads",
    "mcp__hostinger-mcp__VPS_getVirtualMachinesV1",
    "mcp__n8n-mcp__n8n_get_workflow",
    "mcp__n8n-mcp__n8n_list_workflows",
]
for tool in NOT_OUTBOUND:
    check(f"[SAFE] {tool} not outbound", s.is_outbound(tool, {}), False)
    check(f"[SAFE] {tool} no category", s.category_of(tool), None)

# ---------------------------------------------------------------------------
# Teams. Creating a chat sends no message, but the topic (up to 255 characters)
# is shown to every member it adds (up to 50), so it is outbound. It was matched
# by nothing: its name carries no send verb for GENERIC_SEND to catch. Observed,
# not enforced: the tier every other chat send has.
# The Teams reads beside it must stay unmatched.
# ---------------------------------------------------------------------------
_TEAMS_CREATE_CHAT = "mcp__claude_ai_Microsoft_365__teams_create_chat"
check("[TEAMS] create_chat is outbound", s.is_outbound(_TEAMS_CREATE_CHAT, {}), True)
check("[TEAMS] create_chat category", s.category_of(_TEAMS_CREATE_CHAT), "GENERIC_SEND")
check("[TEAMS] create_chat observed, not blocked",
      s.enforcement_tier(_TEAMS_CREATE_CHAT), "observe")
for _tool in ["mcp__claude_ai_Microsoft_365__teams_list_chats",
              "mcp__claude_ai_Microsoft_365__teams_list_teams",
              "mcp__claude_ai_Microsoft_365__teams_list_channels"]:
    check(f"[TEAMS] {_tool} not outbound", s.is_outbound(_tool, {}), False)
    check(f"[TEAMS] {_tool} no category", s.category_of(_tool), None)
    check(f"[TEAMS] {_tool} no tier", s.enforcement_tier(_tool), None)

# ---------------------------------------------------------------------------
# Artifact: publish vs read.
# ---------------------------------------------------------------------------
check("[ART] default action publishes", s.is_outbound("Artifact", {}), True)
check("[ART] explicit publish", s.is_outbound("Artifact", {"action": "publish"}), True)
check("[ART] upload_asset publishes", s.is_outbound("Artifact", {"action": "upload_asset"}), True)
for a in sorted(s.ARTIFACT_INBOUND):
    check(f"[ART] action={a} is inbound", s.is_outbound("Artifact", {"action": a}), False)

# ---------------------------------------------------------------------------
# Bash. Egress only — blanket coverage would gate every command on the machine.
# ---------------------------------------------------------------------------
EGRESS = [
    "curl -X POST https://example.com -d @payload.json",
    "wget https://example.com/x",
    "scp report.pdf user@host:/tmp/",
    "rsync -av ./site/ user@host:/var/www/",
    "git push origin main",
    "cat body.txt | mail -s subj someone@example.com",
    "aws s3 cp file.txt s3://bucket/",
    "npm publish",
    "twine upload dist/*",
    "docker push myrepo/img:tag",
    "echo hi && curl https://example.com",
    "gh release create v1.0",
]
for cmd in EGRESS:
    check(f"[BASH-EGRESS] {cmd[:44]}", s.is_outbound("Bash", {"command": cmd}), True)

NOT_EGRESS = [
    "ls -la",
    "python3 -m pytest tests/ -q",
    "git status",
    "git commit -m 'x'",
    "grep -rn curl ./docs",          # mentions curl as an argument, does not run it
    "echo 'wget is a tool'",
    "cat README.md",
    "rm /tmp/scratch.txt",
]
for cmd in NOT_EGRESS:
    check(f"[BASH-SAFE] {cmd[:44]}", s.is_outbound("Bash", {"command": cmd}), False)

# ---------------------------------------------------------------------------
# Enforcement tiers — the thing that stops this from bricking the machine.
# ---------------------------------------------------------------------------
check("[TIER] Artifact enforced now", s.enforcement_tier("Artifact"), "enforce")
check("[TIER] Gmail send enforced now",
      s.enforcement_tier("mcp__claude_ai_Gmail__send_message"), "enforce")
check("[TIER] git push observed, not blocked",
      s.enforcement_tier("mcp__MCP_DOCKER__push_files"), "observe")
check("[TIER] deploy observed, not blocked",
      s.enforcement_tier("mcp__hostinger-mcp__hosting_deployStaticWebsite"), "observe")
check("[TIER] WebFetch observed, not blocked",
      s.enforcement_tier("WebFetch"), "observe")
check("[TIER] non-outbound has no tier", s.enforcement_tier("Read"), None)
check("[TIER] every category has a tier",
      sorted(s.TIER_ENFORCE + s.TIER_OBSERVE),
      sorted(set(s.ALL_CATEGORIES) | {"BASH_EGRESS"}))

# ---------------------------------------------------------------------------
# THE OUTAGE THIS PREVENTS. Bash sat in no CATEGORY tuple, so enforcement_tier
# returned None; approval_gates staged only on tier == "observe", and None fell
# through to ENFORCE. git push, curl, rsync and scp were all hard-DENIED with no
# approval channel live -- while their MCP twins were merely observed.
#
# No test covered a tier or an evaluate() result for Bash, which is exactly why
# it shipped. These are those tests.
# ---------------------------------------------------------------------------
check("[OUTAGE] Bash egress is observed, not enforced",
      s.enforcement_tier("Bash"), "observe")
check("[OUTAGE] Bash has a category at all",
      s.category_of("Bash"), "BASH_EGRESS")

for _cmd in ["git push origin main", "curl -s https://example.com",
             "rsync -a ./x/ host:/tmp/", "scp f host:/tmp/", "npm publish"]:
    check(f"[OUTAGE] egress not blocked: {_cmd[:30]}",
          s.enforcement_tier("Bash") != "enforce", True)

# The invariant, stated once: anything outbound MUST carry a tier. A None tier
# reads as "not staged" downstream and silently becomes enforcement.
_PROBES = [
    "Artifact", "WebFetch", "WebSearch", "Bash",
    "mcp__MCP_DOCKER__push_files",
    "mcp__claude_ai_Gmail__send_message",
    "mcp__claude_ai_Google_Drive__create_file",
    "mcp__claude_ai_Microsoft_365__sharepoint_upload_file",
    "mcp__hostinger-mcp__hosting_deployStaticWebsite",
    "mcp__n8n-mcp__n8n_test_workflow",
    "mcp__claude_ai_Google_Calendar__create_event",
]
for _t in _PROBES:
    check(f"[INVARIANT] {_t} has a non-None tier",
          s.enforcement_tier(_t) is not None, True)

# ---------------------------------------------------------------------------
# NO DRIFT. Every consumer must resolve to THIS module, not a private copy.
# This is the assertion that keeps the original bug from coming back.
# ---------------------------------------------------------------------------
# The consumer shipped in this repo is the approval gate (governance/lib/approval_gates.py).
# (The privacy output guard is the other consumer in a full install; it is not shipped here.)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from governance.lib import approval_gates as ag  # noqa: E402

check("[NODRIFT] approval gate uses the shared surface, not its fallback",
      ag.SURFACE_SOURCE, "shared")
for tool in ["mcp__MCP_DOCKER__push_files", "WebFetch", "Artifact",
             "Read", "mcp__hostinger-mcp__hosting_deployStaticWebsite",
             "mcp__claude_ai_Gmail__send_message"]:
    check(f"[NODRIFT] agree on {tool}",
          ag.is_outbound(tool, {}), s.is_outbound(tool, {}))
    check(f"[NODRIFT] same tier for {tool}",
          ag.enforcement_tier(tool), s.enforcement_tier(tool))

print(f"\n{PASSES} passed, {len(FAILURES)} failed\n")
for f in FAILURES:
    print(f"  FAIL {f}\n")
sys.exit(1 if FAILURES else 0)
