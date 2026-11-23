#!/usr/bin/env python3
"""THE outbound tool surface — one definition, imported by every gate.

WHY THIS FILE EXISTS
    Two gates each carried their own OUTBOUND regex, with a comment in one of
    them asserting the pair was "kept in sync". They were not: WebFetch was in
    the privacy guard and absent from the approval gate. Both also stopped at
    email and Artifact, so a GitHub push, a Drive upload, a SharePoint upload,
    a website deploy and a calendar invite all left the machine unexamined.

    A gate that never sees the tool is not a gate. Hardening the approve path
    matters less than the surface it watches, so the surface now lives in one
    place and the drift is structurally impossible rather than merely discouraged.

TWO SEPARATE QUESTIONS — do not collapse them
    1. IS IT OUTBOUND?      -> is_outbound(). Broad, and safe to be broad.
    2. IS IT GATED TODAY?   -> enforcement_tier(). Narrow, and deliberately so.

    The privacy guard only denies when the content actually contains a SOUL.md:21
    term, so it can use the full surface immediately at near-zero friction.

    The approval gate denies until an operator approves that exact content hash.
    Pointing it at the full surface right now would mean no `git push`, no deploy
    and no Drive upload without an approval record -- through an out-of-band
    channel that does not exist yet. That is not a security win, it is an outage.

    So the approval gate enforces TIER_ENFORCE and merely records TIER_OBSERVE.
    Promote a category by moving it between the tuples below, once the operator
    actually has a way to approve things.

ADDING A TOOL
    Put it in the right CATEGORY tuple. Do not add a second regex somewhere else.
    tests/ asserts every consumer resolves to this module.
"""
from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# CATEGORIES. Grouped by where the data lands, because that is what decides
# both the risk and the enforcement tier.
# ---------------------------------------------------------------------------

# Published to a URL other people can load.
PUBLISH = (
    r"Artifact",
)

# Email and calendar. A calendar invite emails every attendee, so create/update
# of an event is a send even though the tool name does not say so.
MAIL = (
    r"mcp__claude_ai_Gmail__(?:send_message|create_draft|update_draft|reply|forward)",
    r"mcp__claude_ai_Microsoft_365__outlook_(?:send_mail|send_draft|create_draft"
    r"|update_draft|forward_mail|create_reply_draft|create_reply_all_draft)",
    r"mcp__claude_ai_Google_Calendar__(?:create_event|update_event|respond_to_event)",
    r"mcp__claude_ai_Microsoft_365__outlook_(?:create_event|update_event"
    r"|respond_to_event|set_vacation)",
)

# Code hosting. Public by default and effectively permanent once pushed.
CODE_HOSTING = (
    r"mcp__MCP_DOCKER__(?:push_files|create_or_update_file|delete_file|create_branch"
    r"|create_repository|fork_repository|create_pull_request|update_pull_request"
    r"|update_pull_request_branch|merge_pull_request|pull_request_review_write"
    r"|add_comment_to_pending_review|add_reply_to_pull_request_comment"
    r"|add_issue_comment|issue_write|sub_issue_write|assign_copilot_to_issue"
    r"|request_copilot_review)",
)

# Third-party file storage.
CLOUD_STORAGE = (
    r"mcp__claude_ai_Google_Drive__(?:create_file|update_file|share_file|copy_file)",
    r"mcp__claude_ai_Microsoft_365__sharepoint_(?:upload_file|update_file|copy_item"
    r"|move_item|create_folder)",
)

# Anything that makes content reachable on the public internet.
DEPLOY = (
    r"mcp__hostinger-mcp__(?:hosting|agency-hosting)_[a-zA-Z]*[Dd]eploy[a-zA-Z0-9_]*",
    r"mcp__hostinger-mcp__hosting_(?:createWebsiteV1|importWordPressWebsiteV1"
    r"|importWordpressWebsite|generateUploadURLV1|deployStaticSiteArchiveV1)",
    r"mcp__hostinger-mcp__DNS_(?:updateDNSRecordsV1|resetDNSRecordsV1"
    r"|restoreDNSSnapshotV1|deleteDNSRecordsV1)",
    r"mcp__hostinger-mcp__horizons_createWebsiteV1",
)

# Sends the content (or a URL) to a third-party service to be processed.
REMOTE_FETCH = (
    r"WebFetch",
    r"WebSearch",
    r"mcp__firecrawl__firecrawl_(?:scrape|search|crawl|extract|map|agent"
    r"|browser_create|browser_execute)",
)

# Workflow engines that can call anything at all once triggered.
AUTOMATION = (
    r"mcp__n8n-mcp__(?:n8n_create_workflow|n8n_update_full_workflow"
    r"|n8n_update_partial_workflow|n8n_test_workflow|n8n_deploy_template"
    r"|n8n_autofix_workflow)",
)

# Catch-all for MCP servers added later whose verb is unmistakably a send, so a
# new Slack or Telegram server is covered on the day it is installed rather than
# the day someone remembers to edit this file.
#
# The leading negative lookahead is load-bearing. Without it, a bare substring
# search for "message" matched Gmail's get_message -- READING a message was
# classified as sending one. Any method whose FIRST verb is a read verb is not a
# send, whatever appears later in its name.
_READ_VERBS = (r"get|list|read|search|fetch|find|check|download|count|describe"
               r"|query|lookup|inspect|show|view|export")
GENERIC_SEND = (
    r"mcp__[a-zA-Z0-9_-]+__(?!(?:" + _READ_VERBS + r")_)"
    r"[a-z_]*(?:send|post|publish|share|email|message|notify"
    r"|upload|submit|dispatch)[a-z_]*",
    # Named here because no send verb is in it: creating a Teams chat sends no
    # message, but its topic is shown to every member the call adds.
    r"mcp__claude_ai_Microsoft_365__teams_create_chat",
)

ALL_CATEGORIES = {
    "PUBLISH": PUBLISH,
    "MAIL": MAIL,
    "CODE_HOSTING": CODE_HOSTING,
    "CLOUD_STORAGE": CLOUD_STORAGE,
    "DEPLOY": DEPLOY,
    "REMOTE_FETCH": REMOTE_FETCH,
    "AUTOMATION": AUTOMATION,
    "GENERIC_SEND": GENERIC_SEND,
}


def _compile(*groups: tuple[str, ...]) -> re.Pattern:
    alts = [alt for grp in groups for alt in grp]
    return re.compile(r"^(?:" + "|".join(alts) + r")$")


OUTBOUND_RE = _compile(*ALL_CATEGORIES.values())

_CATEGORY_RES = {name: _compile(grp) for name, grp in ALL_CATEGORIES.items()}


# ---------------------------------------------------------------------------
# ENFORCEMENT TIERS — see the module docstring. This is the knob that keeps the
# approval gate from bricking the machine before an approval channel exists.
# ---------------------------------------------------------------------------

# Gated now. These already had a human in the loop by convention, and none of
# them is on a hot path.
TIER_ENFORCE = ("PUBLISH", "MAIL")

# Recognised as outbound and recorded, but not blocked yet. Promote once the
# operator has an out-of-band way to approve a content hash.
TIER_OBSERVE = ("CODE_HOSTING", "CLOUD_STORAGE", "DEPLOY", "REMOTE_FETCH",
                "AUTOMATION", "GENERIC_SEND", "BASH_EGRESS")

# Every category must appear in exactly one tier. A category with no tier reads
# as "not staged" to a consumer and silently becomes enforced -- which is how
# Bash egress ended up hard-blocking git push. Asserted at import so the failure
# is a crash at load, not an outage in the field. An explicit raise, not assert:
# python -O strips asserts.
_ALL_TIERED = set(TIER_ENFORCE) | set(TIER_OBSERVE)
_KNOWN = set(ALL_CATEGORIES) | {"BASH_EGRESS"}
if _ALL_TIERED != _KNOWN:
    raise AssertionError(
        f"category/tier mismatch — untiered: {_KNOWN - _ALL_TIERED}, "
        f"unknown: {_ALL_TIERED - _KNOWN}"
    )


def category_of(tool_name: str) -> str | None:
    """Which category a tool falls in, or None if it is not outbound.

    Bash is special: it is not a name-matchable tool, it is a shell, and whether
    a given invocation is outbound depends on the command (see is_outbound).
    It still needs a CATEGORY, because a consumer that stages on tier reads a
    None tier as "not staged" and falls through to enforce.

    That exact hole caused an outage: enforcement_tier("Bash") returned None,
    approval_gates.evaluate() staged only on tier == "observe", and so `git push`,
    `curl`, `rsync` and `scp` were all hard-DENIED with no approval channel live
    -- while their MCP twins (push_files, deploy) were merely observed. The
    policy in the docstring and the policy in the code disagreed.

    Callers reach this only after is_outbound() has said yes, so returning a
    category for Bash here does not widen anything.
    """
    if tool_name == "Bash":
        return "BASH_EGRESS"
    for name, rx in _CATEGORY_RES.items():
        if rx.match(tool_name or ""):
            return name
    return None


def enforcement_tier(tool_name: str) -> str | None:
    """'enforce', 'observe', or None. Consumers decide what to do with it."""
    cat = category_of(tool_name)
    if cat is None:
        return None
    return "enforce" if cat in TIER_ENFORCE else "observe"


# ---------------------------------------------------------------------------
# Artifact actions that read rather than publish.
# ---------------------------------------------------------------------------
ARTIFACT_INBOUND = frozenset({
    "read", "list", "watch", "unwatch", "status",
    "read_asset", "list_assets", "delete_asset",
})


# ---------------------------------------------------------------------------
# Bash. NOT blanket-outbound -- that would gate every command on the machine.
# Only commands that visibly move bytes off the host.
#
# This is a best-effort net over a shell, not a decision procedure: `eval`, a
# variable holding the URL, or a wrapper script all evade it. It is here to
# catch the ordinary case, and it must never be described as complete.
# ---------------------------------------------------------------------------
#
# The prefix must be a COMMAND POSITION -- start of line, or just after a shell
# operator. Matching after any whitespace meant `grep -rn curl ./docs` counted as
# egress, because curl appeared as an ARGUMENT. Naming a tool is not running it.
BASH_EGRESS_RE = re.compile(
    r"(?:^|[;|&(`]|\$\()\s*(?:sudo\s+|env\s+[A-Za-z_]+=\S+\s+)*(?:"
    r"curl|wget|scp|rsync|sftp|ftp|nc|ncat|telnet"
    r"|mail|mailx|sendmail|msmtp|mutt"
    r"|git\s+push"
    r"|aws\s+s3|gcloud\s+storage|gsutil|az\s+storage"
    r"|rclone|s3cmd"
    r"|npm\s+publish|pip\s+upload|twine\s+upload|docker\s+push|gh\s+release\s+create"
    r")(?:\s|$)",
    re.I,
)


def bash_is_egress(command: str) -> bool:
    return bool(BASH_EGRESS_RE.search(command or ""))


def is_outbound(tool_name: str, tool_input: dict | None = None) -> bool:
    """Does invoking this tool with this input move content off the machine?"""
    tool_input = tool_input if isinstance(tool_input, dict) else {}

    if tool_name == "Artifact":
        return (tool_input.get("action") or "publish") not in ARTIFACT_INBOUND

    if tool_name == "Bash":
        return bash_is_egress(tool_input.get("command") or "")

    return bool(OUTBOUND_RE.match(tool_name or ""))


if __name__ == "__main__":  # quick manual inspection
    import sys
    for t in sys.argv[1:]:
        print(f"{t:60} outbound={is_outbound(t):<5} "
              f"category={category_of(t)} tier={enforcement_tier(t)}")
