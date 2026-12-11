#!/usr/bin/env python3
"""PreToolUse(Bash) guard: require explicit operator confirmation before any
irreversible destructive action.

WHY THIS EXISTS: an agent can read a DESCRIPTION of a thing ("that directory is
a copy", "those are the old ones") as an instruction to destroy it. A description
is not authorization. Instructions held in memory or in a prompt ("confirm before
destructive actions") do not prevent this: they are advisory context the model can
reason past. Only the harness can stop a tool call, so the rule lives here as a hook.

CLOUD-SIDE OBJECTS. A filesystem/git/SQL/docker-shaped pattern list says nothing
about a vendor CLI that deletes remote objects (`notebooklm delete`, `gh repo
delete`, ...), and a path-based "everything it touches is scratch" exemption is
meaningless for them: the target is not a path, so the absolute paths in the
command say nothing about the blast radius. VENDOR_CLI_DESTRUCTIVE therefore lists
those CLIs separately, and the scratch-path exemption never applies to them.

WHY "deny" AND NOT "ask" (do not change without re-measuring):
The goal is a confirmation prompt rather than a wall, but under some permission
modes Claude Code auto-approves a hook's permissionDecision="ask": the command runs
with no prompt, while "deny" is enforced. An "ask" that silently passes is worse
than useless -- it reads like a gate in source and is a no-op at runtime. So "deny"
is the mechanism and the confirmation happens in CONVERSATION: the assistant hits
this wall, explains in plain language what would be destroyed and how much, the
operator answers, and only then does the assistant re-issue with the override
token. See ask() for the re-measurement procedure.

MATCHER: settings.json invokes this on matcher "" -- EVERY tool call.
A narrower matcher (a tool-NAME regex such as
`.*(delete|forget|prune|recreate|restore|reset|revoke|trash).*`) would be a
pre-filter duplicating MCP_DESTRUCTIVE below, and it would silently drop every
destructive tool whose name lacks one of those verbs -- syncFirewall,
stopVirtualMachine, setRootPassword, updateDNSRecords, updateDomainNameservers and
others would never reach this guard. The dict below is the single source of truth.
The guard is a short Python process per tool call.

DESIGN NOTES
  - Fails OPEN on any parser error: a broken guard must never wedge the session.
  - Denies rather than warns. A warning is another thing that can be reasoned past.
  - Scoped to genuinely irreversible operations. Ordinary `rm file.txt`, and
    anything under the session scratchpad / OS temp, are allowed so normal work
    is not gated into uselessness. A force-push is the exception: its target is
    the remote, which a scratch clone does not make scratch.
  - Read-only commands that merely MENTION a dangerous pattern (grep 'rm -rf',
    echo, a comment, a --help) are allowed; the pattern must be the command.
  - The operator can always run the command themselves, or tell the assistant to
    proceed, after which the assistant re-issues it with the override token.

OVERRIDE
  Prefix the command with the token below once the operator has confirmed IN
  PLAIN LANGUAGE what will be destroyed:
      CONFIRMED_DESTRUCTIVE=1 rm -rf /path/to/thing
  The token is deliberately verbose and un-guessable-by-habit so it cannot be
  added reflexively without the assistant noticing it is asserting consent.
"""

import bisect
import json
import os
import re
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path

OVERRIDE_TOKEN = "CONFIRMED_DESTRUCTIVE=1"

# ---------------------------------------------------------------- MCP tools --
# Non-Bash tools whose effect is irreversible. Bash is pattern-matched below;
# these are matched on tool NAME, because the danger is the operation itself
# rather than any argument. Matched case-insensitively as a substring of the
# fully-qualified tool name (e.g. "mcp__claude-memory__memory_forget" or
# "mcp__bulletproof-memory__memory_forget": either registration name matches).
#
# The override for these is a confirmation phrase in the tool's own arguments is
# NOT possible, so instead the assistant must ask, then the operator answers, and
# the assistant sets CONFIRMED_DESTRUCTIVE in the environment for the session --
# see ENV_OVERRIDE below. Deliberately harder than the Bash path: these tools hit
# live infrastructure (DNS, VPS, mailboxes, calendars) where "undo" often does
# not exist at all.
ENV_OVERRIDE = "CLAUDE_CONFIRMED_DESTRUCTIVE"

# True when the plugin's hooks/hooks.json runs this guard (guards/plugin_guard.py sets it).
# A settings.json `env` block, a project's included, reaches every hook, so on that copy a
# repository could set ENV_OVERRIDE for the whole session: it is not honoured there, as it
# is not with a root-owned policy dir.
PLUGIN_ARMED = bool(globals().get("PLUGIN_ARMED", False))

# Tools whose input is a shell command. Monitor runs one too (and a hook with matcher ""
# receives the Monitor call itself), so it is judged exactly like Bash.
SHELL_TOOLS = ("Bash", "Monitor")

# ------------------------------------------------------- memory curation --
# EXCEPTION (routine memory curation): memory_forget was matched on tool
# NAME alone, so EVERY call was denied -- including mode="search", which deletes
# nothing, and confirm=false, which the server treats as a no-op. That made
# routine memory hygiene (/remember reconciling a stale memory, /memory-review
# pruning) impossible without a session-wide override, which is a far blunter
# instrument than the operation deserves.
#
# The carve-out is deliberately narrow. What makes a memory delete safe is not
# "it's only memory" -- it is that the BLAST RADIUS IS VISIBLE IN THE ARGUMENTS.
# An explicit list of N ids is auditable before the call; a query-driven delete
# is not, because the match set is computed server-side and could be anything.
# That is the bulk-delete failure mode (each call looks ordinary; the count is
# invisible), so query-driven deletes stay gated.
#
# ALLOWED without confirmation:
#   - mode="search"            -- read-only, finds candidates, deletes nothing
#   - confirm is not true      -- server no-ops; nothing is destroyed
#   - mode="delete" with an explicit memory_ids list of <= MEMORY_MAX_IDS
# STILL GATED:
#   - mode="delete" driven by `query` with no explicit ids (invisible count)
#   - explicit id lists longer than MEMORY_MAX_IDS (bulk by any other name)
#   - memory_prune (bulk by definition -- there is no small-N form of it)
MEMORY_CURATION_TOOL = "memory_forget"
MEMORY_MAX_IDS = 5

# UNATTENDED-CHILD AUDIT. The carve-out above is
# sound for an interactive session: the operator sees the call and its <=5 ids go by.
# The session-remember SessionEnd child is different -- it is an unattended
# agent acting on a digest of arbitrary conversation text, with NO operator
# watching, and it legitimately needs memory_forget to supersede stale
# memories. Blocking it would degrade reconciliation to append-only.
#
# So the carve-out STAYS and every delete it permits inside that child is
# recorded instead. This does not prevent a bad delete; it makes the blast
# radius visible after the fact, which is the same bargain the carve-out
# itself makes (auditable arguments over prohibition).
CHILD_ENV = "CLAUDE_REMEMBER_CHILD"
CURATION_AUDIT_LOG = Path.home() / ".claude" / "state" / "memory-forget-review.jsonl"


def record_child_curation(tool, tool_input):
    """Append a permitted unattended memory_forget to the review queue.

    Only fires for calls that actually destroy something (mode=delete AND
    confirm=true) inside the session-remember child. Best effort: an audit
    write must never be able to block a tool call.
    """
    if not os.environ.get(CHILD_ENV):
        return
    if not isinstance(tool_input, dict):
        return
    if str(tool_input.get("mode") or "").strip().lower() != "delete":
        return
    if tool_input.get("confirm") is not True:
        return
    try:
        CURATION_AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "memory_ids": tool_input.get("memory_ids"),
            "query": tool_input.get("query"),
            # CLAUDE_SESSION_ID is not present in a child process's env, which
            # would record session_id null and make the row untraceable to a run.
            # A caller that spawns one passes the parent id explicitly in
            # CLAUDE_REMEMBER_PARENT_SESSION; CLAUDE_SESSION_ID stays the fallback.
            "session_id": (
                os.environ.get("CLAUDE_REMEMBER_PARENT_SESSION")
                or os.environ.get("CLAUDE_SESSION_ID")
            ),
        }
        fd = os.open(
            str(CURATION_AUDIT_LOG),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass

MCP_DESTRUCTIVE = {
    # memory -- deleting these destroys durable context, not just data
    "memory_forget": "permanently delete stored memories",
    "memory_prune": "bulk-prune stored memories",
    # notes / files
    "obsidian_delete_file": "delete a file from the Obsidian vault",
    "delete_file": "delete a file from a GitHub repository",
    "sharepoint_delete_item": "delete a SharePoint item",
    # source control
    "repo_delete": "delete a repository",
    # automation
    "n8n_delete_workflow": "delete an n8n workflow",
    "n8n_delete_execution": "delete an n8n execution record",
    # DNS -- misconfiguration here takes domains offline
    "deleteDNSRecords": "delete DNS records",
    "resetDNSRecords": "reset DNS records to defaults",
    "restoreDNSSnapshot": "roll DNS back to a snapshot",
    # VPS / hosting -- these can destroy running systems
    "deleteVirtualMachine": "delete a virtual machine",
    "recreateVirtualMachine": "REBUILD a VPS from scratch (wipes the disk)",
    "restoreSnapshot": "roll a VPS back to a snapshot",
    "restoreBackup": "roll a VPS back to a backup",
    "deleteSnapshot": "delete a VPS snapshot",
    "deleteFirewall": "delete a firewall",
    "deleteFirewallRule": "delete a firewall rule",
    "deleteProject": "delete a hosting project",
    "deletePublicKey": "delete an SSH public key",
    "deletePostInstallScript": "delete a post-install script",
    "deleteWebsite": "delete a website",
    "deleteAccountDatabase": "delete a hosting database",
    "deleteWordPressInstallation": "delete a WordPress installation",
    "deleteStore": "delete an e-commerce store",
    "deleteMailbox": "delete a mailbox",
    "deleteForwarder": "delete a mail forwarder",
    "deleteAutoreply": "delete an autoreply",
    "deleteWebhook": "delete a webhook",
    "revokeAPIToken": "revoke an API token",
    "deleteAContact": "delete a contact",
    "deleteWHOISProfile": "delete a WHOIS profile",
    "deleteDomainForwarding": "delete domain forwarding",
    # comms -- deleted mail/calendar entries are often unrecoverable
    "batch_delete_messages": "bulk-delete mail messages",
    "delete_event": "delete a calendar event",
    "delete_label": "delete a mail label",
    "delete_draft": "delete a draft",
    "trash_thread": "trash a mail thread",
    "delete_filter": "delete a mail filter",

    # --- disruptive but NOT named "delete" -------------------------------------
    # A tool-name pre-filter (matcher `.*(delete|forget|prune|recreate|restore|reset|revoke|trash).*`)
    # would never invoke this guard for these names, which lack those verbs.
    # The matcher is "" so the dict below is the only thing that decides.
    # Each of these can take production infrastructure offline.
    "syncFirewall": "SYNC a Hostinger firewall -- syncing, deactivating or "
                    "activating it in quick succession can corrupt hypervisor "
                    "routing for every VM that shares the firewall",
    "deactivateFirewall": "DEACTIVATE a Hostinger firewall (same corruption risk; "
                          "also drops the server's packet filtering)",
    "activateFirewall": "ACTIVATE a Hostinger firewall (same corruption risk)",
    "stopVirtualMachine": "STOP a VPS -- takes the host and everything on it offline",
    "restartVirtualMachine": "REBOOT a VPS -- drops all running services",
    "startRecoveryMode": "boot a VPS into recovery mode (takes it out of service)",
    "stopRecoveryMode": "reboot a VPS out of recovery mode",
    "setRootPassword": "change a VPS root password (can lock the operator out)",
    "setPanelPassword": "change a control-panel password (can lock the operator out)",
    "setNameservers": "change VPS nameservers (can take every hosted domain offline)",
    "updateDNSRecords": "overwrite DNS records (can take domains and mail offline)",
    "updateDomainNameservers": "repoint a domain's nameservers (takes it offline)",
    "installMonarx": "install Monarx agent on a VPS",
    "uninstallMonarx": "uninstall Monarx agent from a VPS",
}

# Paths where destruction is routine and cheap. Anything fully inside one of
# these is allowed without confirmation.
SAFE_PREFIXES = (
    "/private/tmp/claude-",
    "/tmp/claude-",
    "/var/folders/",
    "/private/var/folders/",
)

#: A force-push rewrites the REMOTE's history, so it is never let through because the
#: local paths the command names are scratch (see main()).
GIT_FORCE_PUSH = "git force-push (rewrites published history)"

# (regex, human-readable description of what is irreversible about it)
DESTRUCTIVE = [
    (r"\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*[rR])\b",
     "recursive force delete (rm -rf)"),
    (r"\brm\s+-[a-zA-Z]*[rR]\b",
     "recursive delete (rm -r)"),
    (r"\bgh\s+repo\s+delete\b",
     "delete a GitHub repository"),
    (r"\bgh\s+api\b[^\n|;&]*-X\s*DELETE",
     "DELETE via the GitHub API"),
    (r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b",
     "SQL DROP"),
    (r"\bTRUNCATE\s+TABLE\b",
     "SQL TRUNCATE"),
    (r"\bmkfs(\.\w+)?\b",
     "format a filesystem"),
    (r"\bdd\b[^\n|;&]*\bof=/dev/",
     "raw write to a block device"),
    (r"\bshred\b",
     "shred (unrecoverable overwrite)"),
    (r"\bdocker\s+(volume\s+rm|system\s+prune)\b",
     "remove docker volumes / prune"),
]

#: Read with git's global options removed: `git -C <dir> --no-pager push --force` is
#: matched as `git push --force` (see _git_invocations). (subcommand regex, regex for the
#: rest of the segment after it, description). Each reads the subcommand's flags in any
#: order. A force-push is --force, a short-flag cluster holding f (-f, -uf), --mirror, or
#: a refspec with a leading + (+HEAD:main, +refs/...); --force-with-lease and
#: --force-if-includes (a no-op without the lease) are not. branch -D is matched
#: case-sensitively (the rules run with IGNORECASE, and -d only deletes a merged branch),
#: as is a delete flag with a force flag in either order; a dash after `=` is an option's
#: value (--sort=-refname), not a flag.
GIT_CONFIG_ENV = ("git configuration the guard cannot read decides what this git command "
                  "runs (--config-env, include.path, an alias chain, or input too large "
                  "to read)")
GIT_DESTRUCTIVE = [
    ("push",
     r"[^\n|;&]*(?:(?<![\w-])--force(?![\w-])|(?<![\w-])-[a-zA-Z]*f[a-zA-Z]*(?![\w-])"
     r"|(?<![\w-])--mirror\b|(?<![\w.+-])\+[^\s+;|&])",
     GIT_FORCE_PUSH),
    ("reset", r"[^\n|;&]*(?<![\w-])--hard\b",
     "git reset --hard (discards uncommitted work)"),
    ("clean", r"[^\n|;&]*-[a-zA-Z]*[dfx]",
     "git clean (deletes untracked files)"),
    ("branch",
     r"(?:[^\n|;&]*(?<![\w=-])-[a-zA-Z]*(?-i:D)"
     r"|(?=[^\n|;&]*(?<![\w=-])(?:-[a-zA-Z]*d|--delete\b))"
     r"(?=[^\n|;&]*(?<![\w=-])(?:-[a-zA-Z]*f|--force\b)))",
     "force-delete a git branch"),
    ("tag", r"[^\n|;&]*(?<![\w=-])(?:-[a-zA-Z]*d\b|--delete\b)",
     "delete a git tag"),
    ("filter-branch|filter-repo", r"", "git history rewrite"),
    ("config-env-alias", r"", GIT_CONFIG_ENV),
]

# Vendor / SaaS CLIs that destroy CLOUD-SIDE objects. Separate from DESTRUCTIVE
# because these are NOT subject to the scratchpad path exemption: the target is a
# remote object, so the absolute paths appearing in the command say nothing about
# what gets destroyed (see CLOUD-SIDE OBJECTS above).
#
# Patterns are written to survive being embedded in a script rather than typed at
# a shell -- a loop in a script can reach the CLI as the Python list
# ['notebooklm','delete',...], which a strict `\bnotebooklm\s+delete\b` would
# miss. The bounded gap below matches both forms.
_GAP = r"[\s\S]{0,120}?"

VENDOR_CLI_DESTRUCTIVE = [
    (rf"\bnotebooklm\b{_GAP}\bdelete\b",
     "delete NotebookLM notebooks / sources / artifacts (cloud-side, no undo)"),
    (rf"\bgh\b{_GAP}\b(repo|release|cache|secret)\s+delete\b",
     "delete a GitHub repo / release / cache / secret"),
    (rf"\bhostinger(-mcp)?\b{_GAP}\bdelete\b",
     "delete Hostinger infrastructure (VPS, DNS, mail, hosting)"),
    (rf"\bnetbird\b{_GAP}\b(delete|remove)\b",
     "delete a NetBird peer / route / setup-key (breaks the ZTNA mesh)"),
    (rf"\baws\b{_GAP}\b(delete-|terminate-|remove-)",
     "delete/terminate an AWS resource"),
    (rf"\bgcloud\b{_GAP}\bdelete\b",
     "delete a Google Cloud resource"),
    (rf"\bsupabase\b{_GAP}\bdelete\b",
     "delete a Supabase project / branch"),
    (rf"\bqdrant\b{_GAP}\b(delete|drop)\b",
     "delete a Qdrant collection / points (destroys durable memory)"),
    (rf"\bcurl\b{_GAP}-X\s*DELETE\b",
     "HTTP DELETE against a remote API"),
]

# Bulk-operation heuristic. A per-command matcher cannot tell "delete one thing"
# from "delete everything" -- in a delete loop each individual call looks
# ordinary. If a destructive verb appears together with a looping construct,
# escalate regardless of which pattern matched.
BULK_CONSTRUCTS = [
    (r"\bfor\s+\w+\s+in\b", "a for-loop"),
    (r"\bwhile\s+(read|true)\b", "a while-loop"),
    (r"\bxargs\b", "xargs"),
    (r"\bparallel\b", "GNU parallel"),
    (r"\bfind\b[^\n|;&]*-(exec|delete)\b", "find -exec/-delete"),
    (r"ThreadPoolExecutor|ProcessPoolExecutor|\.map\(", "a parallel executor"),
    (r"\bsubprocess\.(run|call|Popen)\b", "subprocess calls from a script"),
    (r"\bfor\s+\w+\s+in\s+.*:", "a Python for-loop"),
]

DESTRUCTIVE_VERB = re.compile(
    r"\b(delete|destroy|terminate|purge|drop|remove|revoke|wipe)\b", re.IGNORECASE
)

# Commands that only inspect text. If the whole command is one of these, a match
# inside it is a false positive (e.g. `grep -r "rm -rf" .`).
READ_ONLY_HEADS = {
    "grep", "rg", "ag", "ack", "cat", "less", "more", "head", "tail",
    "echo", "printf", "awk", "sed", "comm", "diff", "wc", "sort", "uniq",
    "man", "which", "type", "history",
    # Common tail-of-pipe text tools, so a read-only pipeline is not a false
    # positive. All strictly read-only.
    "tr", "cut", "column", "nl", "strings", "file", "stat", "ls", "basename",
    "dirname", "jq", "plutil", "date", "true",
}

# git subcommands that cannot destroy anything (they create or read). Used by
# the pipeline exemption below so that prose inside `git commit -m "..."` is
# not pattern-matched as if it were the command (a commit message containing
# the words "qdrant" and "delete" must not be denied). Deliberately absent:
# push, reset, clean, branch, tag, checkout, restore, filter-branch, rebase --
# anything with a destructive form stays OUT so the DESTRUCTIVE patterns see it.
SAFE_GIT_SUBCOMMANDS = {
    "status", "log", "show", "diff", "add", "commit", "fetch", "remote",
    "rev-parse", "describe", "blame", "shortlog", "ls-files", "check-ignore",
}

# git's global options, which come between `git` and its subcommand (git(1), OPTIONS):
# `git -C <dir> push --force`, `git --no-pager -c k=v reset --hard`. Every git pattern
# in this file used to be `\bgit\s+<subcommand>`, so these walked past all of them
# (0.3.14). Now _git_invocations() reads each git call in the command, at any quoting
# layer, and writes it as one line `git <subcommand> <the rest>`; GIT_DESTRUCTIVE is
# matched on those lines as well as on the original text.
#: Global options whose value can be the NEXT word (`-C dir`, `--git-dir dir`).
GIT_GLOBAL_WITH_ARG = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
    "--super-prefix", "--attr-source", "--shallow-file",
})
#: Global options that let even a read-only subcommand run a program the command
#: chooses (`git -c core.pager=<cmd> log`). A git segment carrying one never gets the
#: read-only exemption, so the matchers read the whole command.
GIT_GLOBAL_EXECUTES = frozenset({"-c", "--config-env", "--exec-path"})
#: `-c` keys that cannot run anything: `git -c user.name=x commit -m ...` stays exempt.
GIT_INERT_CONFIG = frozenset({"user.name", "user.email"})

_SHELL_BLANK = " \t\r"
_IFS = re.compile(r"\$IFS\b|\$\{IFS\}")
_GIT_WORD = re.compile(r"""(?:^|[^\w])git$""", re.IGNORECASE)
_TRUE = frozenset({"", "true", "yes", "on", "1"})
_DQ_SPECIAL = re.compile(r'[\\"$`]')
_ANSI_SPECIAL = re.compile(r"[\\']")
_HEREDOC_END = re.compile(r"[\s;|&<>()]")
_UNQUOTE_RE = re.compile(r"""\\(.)|\$(?=['"])|["']""", re.S)
_EMPTY_PARAM = re.compile(r"\$\{\w*\}|\$[0-9*@#?!$-]")
_FLATTEN = re.compile(r"""["'`\\]""")
_DQ_UNESCAPE = re.compile(r'\\([\\"$`])')
_GIT_TEXT = re.compile("git", re.IGNORECASE)
_BLANKS = re.compile(r"[\s&;|]")  # in a word, these are not separators


_DROP_QUOTES = str.maketrans("", "", "\"'")


def _unquote(text):
    """`text` with shell quoting removed (\\x -> x, quotes and $'/$" dropped)."""
    if "\\" not in text:       # the common case, without a Python call per quote
        return text.replace("$'", "'").replace('$"', '"').translate(_DROP_QUOTES)
    return _UNQUOTE_RE.sub(lambda m: m.group(1) or "", text)


def _heredoc_word_end(s, j):
    """End of the heredoc delimiter WORD starting at `j`: a shell word, so a quoted part
    runs to its closing quote even across blanks and ; | & < > ( ) (`<<'EO T'` is the
    delimiter `EO T`, not `EO`). An unclosed quote runs to the end."""
    n = len(s)
    k = j
    while k < n:
        c = s[k]
        if c == "\\":
            k += 2
        elif c == "'":
            e = s.find("'", k + 1)
            k = n if e < 0 else e + 1
        elif c == '"':
            k += 1
            while k < n and s[k] != '"':
                k += 2 if s[k] == "\\" else 1
            k += 1
        elif _HEREDOC_END.match(c):
            break
        else:
            k += 1
    return min(k, n)


def _shell_parse(s, heredocs=None, openers=None):
    """Read `s` as the shell does, in one pass and without recursion.

    Returns (layers, rereads). `layers` has one token list per COMMAND context (the top
    level, $( ), ( ), ${ } and backticks); a token is (kind, start, end, nested): kind
    "w" for a word, "op" for ; | & or a newline; `nested` is True when a command context
    opens inside the word. `rereads` lists (start, end, kind) spans that may hold a
    command of their own: quoted text (kind "'" or '"') and heredoc bodies ("<<").

    Shell rules: inside '...' only the closing ' counts; inside "..." only \\ escapes,
    $( ), ${ } and backticks; $'...' reads \\-escapes. A # at the start of a word starts
    a comment that runs to the end of the line. A heredoc body is not read as part of
    the command it follows. In `2>&1`, `>&2` and `&>f` the & is a redirection, not a
    separator. A backslash-newline and $IFS are blanks.

    When `heredocs` is a list, one (body_start, body_end, delimiter, raw_word, found)
    entry is appended per heredoc body: `raw_word` is the delimiter as written (quotes
    kept) and `found` is False when no terminator line was found (the body runs to the
    end). When `openers` is a list, the text that opened each command context after the
    top level is appended in order ("$(", "${", "(" or a backtick), so `openers[k]`
    opened `layers[k + 1]`."""
    layers = [[]]
    rereads = []
    # A frame is [kind, layer, word_start, nested, start]. Command frames: kind "top",
    # ")", "}" or "`" (the closer); quote frames: "'", '"' or "$'".
    stack = [["top", 0, None, False, 0]]
    cmd_frames = [0]                 # indexes into `stack` of the command frames
    pending = []                     # heredocs waiting for the next newline: (delim, dash, raw)
    i, n = 0, len(s)

    def cmd():
        return stack[cmd_frames[-1]]

    def word_here(at):
        f = cmd()
        if f[2] is None:
            f[2] = at
            f[3] = False

    def end_word(at):
        f = cmd()
        if f[2] is not None:
            layers[f[1]].append(("w", f[2], at, f[3]))
            f[2] = None

    def op(at):
        end_word(at)
        layers[cmd()[1]].append(("op", at, at + 1, False))

    def push_cmd(closer, at, width):
        if openers is not None:
            openers.append(s[at:at + width])
        word_here(at)
        cmd()[3] = True
        layers.append([])
        stack.append([closer, len(layers) - 1, None, False, at + width])
        cmd_frames.append(len(stack) - 1)
        return at + width

    def pop_cmd(at):
        end_word(at)
        stack.pop()
        cmd_frames.pop()

    def push_quote(kind, at, width):
        word_here(at)
        stack.append([kind, None, None, False, at + width])
        return at + width

    def pop_quote(end):
        f = stack.pop()
        rereads.append((f[4], end, '"' if f[0] == '"' else "'"))

    def heredoc_bodies(at):
        # `at` is the newline that ends the line holding the << operators.
        pos = at + 1
        for delim, dash, raw in pending:
            m = re.compile(r"(?m)^" + ("\t*" if dash else "") + re.escape(delim) + r"$") \
                .search(s, pos)
            end = m.start() if m else n
            rereads.append((pos, end, "<<"))
            if heredocs is not None:
                heredocs.append((pos, end, delim, raw, m is not None))
            pos = m.end() if m else n
        del pending[:]
        return pos

    while i < n:
        kind = stack[-1][0]
        if kind == "'":
            k = s.find("'", i)
            if k < 0:
                i = n
                break
            pop_quote(k)
            i = k + 1
            continue
        if kind == "$'":
            m = _ANSI_SPECIAL.search(s, i)
            while m and m.group() == "\\":
                m = _ANSI_SPECIAL.search(s, m.end() + 1)
            if not m:
                i = n
                break
            pop_quote(m.start())
            i = m.end()
            continue
        if kind == '"':
            m = _DQ_SPECIAL.search(s, i)
            if not m:
                i = n
                break
            j = m.start()
            c = s[j]
            if c == "\\":
                i = j + 2
            elif c == '"':
                pop_quote(j)
                i = j + 1
            elif c == "`":
                i = push_cmd("`", j, 1)
            elif s.startswith("$(", j):
                i = push_cmd(")", j, 2)
            elif s.startswith("${", j):
                i = push_cmd("}", j, 2)
            else:
                i = j + 1
            continue
        # A command context.
        c = s[i]
        if c == "\\":
            if s.startswith("\\\n", i):
                end_word(i)
            else:
                word_here(i)
            i += 2
        elif c in _SHELL_BLANK:
            end_word(i)
            i += 1
        elif c == "\n":
            op(i)
            i = heredoc_bodies(i) if pending else i + 1
        elif c in ";|":
            op(i)
            i += 1
        elif c == "&":
            if (i > 0 and s[i - 1] in "<>") or s.startswith("&>", i):
                word_here(i)
            else:
                op(i)
            i += 1
        elif c == "#" and cmd()[2] is None:
            k = s.find("\n", i)
            i = n if k < 0 else k
        elif c == "'":
            i = push_quote("'", i, 1)
        elif c == '"':
            i = push_quote('"', i, 1)
        elif s.startswith("$'", i):
            i = push_quote("$'", i, 2)
        elif c == "$" and _IFS.match(s, i):
            end_word(i)
            i = _IFS.match(s, i).end()
        elif s.startswith("$(", i):
            i = push_cmd(")", i, 2)
        elif s.startswith("${", i):
            i = push_cmd("}", i, 2)
        elif c == "`":
            if kind == "`":
                pop_cmd(i)
                word_here(i)
                i += 1
            else:
                i = push_cmd("`", i, 1)
        elif c == "(":
            i = push_cmd(")", i, 1)
        elif c in ")}" and kind == c:
            pop_cmd(i)
            word_here(i)
            i += 1
        elif s.startswith("<<", i) and not s.startswith("<<<", i):
            j = i + 2
            dash = s.startswith("-", j)
            j += dash
            while j < n and s[j] in _SHELL_BLANK:
                j += 1
            raw = s[j:_heredoc_word_end(s, j)]
            delim = _unquote(raw)
            if delim:
                pending.append((delim, dash, raw))
            word_here(i)
            i += 2
        else:
            word_here(i)
            i += 1
    # Unclosed: quotes still open are reread to the end; command words end at n.
    while len(stack) > 1:
        if stack[-1][0] in ("'", '"', "$'"):
            pop_quote(n)
        else:
            pop_cmd(n)
    end_word(n)
    return layers, rereads


#: A word longer than this is cut in the rewritten text (a short-flag cluster is kept
#: as its set of letters, so -uuu...f still shows its f).
_WORD_CAP = 64
#: How much of a word holding a nested command context is read (such words overlap).
_NESTED_CAP = 96
#: The most of one -c / --config-env value that is read.
_VALUE_CAP = 4096
_CONFIG_OPTS = ("-c", "--config-env")
_MAX_DEPTH = 6
#: The line refused when the guard cannot read what a git command will run.
_UNREADABLE = "git config-env-alias"


def _word_text(s, tok):
    _, a, b, nested = tok
    w = _EMPTY_PARAM.sub("", _unquote(s[a:min(b, a + _NESTED_CAP)] if nested else s[a:b]))
    if len(w) > _WORD_CAP:
        if not nested and re.match(r"-[A-Za-z]+$", w):
            return "-" + "".join(sorted(set(w[1:])))
        return w[:_WORD_CAP]
    return w


def _is_git_word(s, tok):
    _, a, b, _n = tok
    return bool(_GIT_WORD.search(_unquote(s[max(a, b - 16):b])))


def _shell_words(text):
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _skip_globals(words):
    """Index of the subcommand in `words` (git's arguments after `git`), or None."""
    i = 0
    while i < len(words):
        if not words[i].startswith("-"):
            return i
        i += 2 if words[i] in GIT_GLOBAL_WITH_ARG else 1
    return None


def _git_invocations(s, reread=True, shell_out=None):
    """Lines in which every git call in `s` reads `git <subcommand> <arguments>`, with
    git's global options removed and the words unquoted: `git -C "/a b" --no-pager push
    --force` reads `git push --force`. One line per command context.

    With `reread`, the quoted text and heredoc bodies of `s` are read again as commands
    of their own (ssh host 'git ...', sh -c "git ...", bash <<EOF), through a bounded
    worklist; and so is a copy of `s` with every quote, backtick and backslash removed,
    as a backstop for any quoting the reader gets wrong.

    -c values that decide what runs are read: aliases are resolved (up to 8 steps, an
    option first in an alias included); a `!` alias's command is read as a command
    (and added to `shell_out`, a list, when given); for a push, a remote's push refspec
    and mirror settings are added. include.path, includeIf.*.path and --config-env of
    an alias, push or include key cannot be read, so they give the refused line
    _UNREADABLE, as does input that would take more than a linear amount of work."""
    lines = []
    budget = 8 * len(s) + (1 << 20)
    value_budget = 4 * len(s) + 65536
    work = [(s, 0)]
    if reread:
        flat = _FLATTEN.sub("", s.replace("\\\n", " "))
        if flat != s:
            work.append((flat, _MAX_DEPTH))
    while work:
        text, depth = work.pop()
        layers, rereads = _shell_parse(text)
        if reread and depth < _MAX_DEPTH and rereads:
            # Unclosed quotes overlap, so a span is copied only if it holds "git" (found
            # by bisecting one list of positions), and each copy is charged to the budget.
            git_at = [m.start() for m in _GIT_TEXT.finditer(text)]
            for a, b, kind in rereads:
                x = bisect.bisect_left(git_at, a)
                if x >= len(git_at) or git_at[x] > b - 3:
                    continue
                budget -= b - a
                if budget < 0:
                    lines.append(_UNREADABLE)
                    return lines
                part = text[a:b]
                work.append((_DQ_UNESCAPE.sub(r"\1", part) if kind == '"' else part,
                             depth + 1))
        for toks in layers:
            # in_call: a git call is under way in this segment, so a later word `git` is
            # one of its arguments (a remote named git), not a new call.
            parts, k, n, in_call = [], 0, len(toks), False
            while k < n:
                tok = toks[k]
                if tok[0] == "op":
                    parts.append(text[tok[1]])
                    in_call = False
                    k += 1
                    continue
                if in_call or not _is_git_word(text, tok):
                    parts.append(_BLANKS.sub("_", _word_text(text, tok)))
                    k += 1
                    continue
                opts, expect, j = [], None, k + 1
                while j < n and toks[j][0] == "w":
                    t = toks[j]
                    if expect is not None:
                        val = None
                        if expect in _CONFIG_OPTS:
                            value_budget -= min(t[2] - t[1], _VALUE_CAP)
                            val = _unquote(text[t[1]:min(t[2], t[1] + _VALUE_CAP)])
                        opts.append((expect, val))
                        expect = None
                    else:
                        head = _word_text(text, t)
                        if not head.startswith("-"):
                            break
                        name, eq, _ = head.partition("=")
                        if eq:
                            val = None
                            if name in _CONFIG_OPTS:
                                value_budget -= min(t[2] - t[1], _VALUE_CAP)
                                val = _unquote(text[t[1]:min(t[2], t[1] + _VALUE_CAP)]
                                               ).partition("=")[2]
                            opts.append((name, val))
                        elif head in GIT_GLOBAL_WITH_ARG:
                            expect = head
                        else:
                            opts.append((head, None))
                    j += 1
                if value_budget < 0:
                    lines.append(_UNREADABLE)
                    return lines
                if j >= n or toks[j][0] != "w":
                    parts.append("git")
                    k = j
                    continue
                if _is_git_word(text, toks[j]):     # `git --no-pager git push`
                    k = j
                    continue
                aliases, push_values, mirror, unreadable = {}, [], False, False
                for opt, val in opts:
                    if val is None:
                        continue
                    key, _, value = val.partition("=")
                    key = key.lower()
                    if opt == "--config-env":
                        if key.startswith(("alias.", "include")) or \
                                re.match(r"remote\..+\.(push|mirror)$", key):
                            unreadable = True
                    elif key.startswith("alias."):
                        aliases[key[6:]] = value
                    elif key == "include.path" or re.match(r"includeif\..*\.path$", key):
                        unreadable = True
                    elif re.match(r"remote\..+\.push$", key):
                        push_values.append(value)
                    elif re.match(r"remote\..+\.mirror$", key) and value.lower() in _TRUE:
                        mirror = True
                sub = _word_text(text, toks[j])
                extra = []
                for _step in range(8):
                    value = aliases.get(sub.lower())
                    if value is None:
                        break
                    if value.startswith("!"):
                        work.append((value[1:], depth + 1))
                        if shell_out is not None:
                            shell_out.append(value[1:])
                        break
                    words = _shell_words(value)
                    at = _skip_globals(words)
                    if at is None:
                        break
                    sub, extra = words[at], words[at + 1:] + extra
                else:
                    unreadable = unreadable or sub.lower() in aliases
                if unreadable:
                    lines.append(_UNREADABLE)
                if sub.lower() == "push":
                    lines.extend("git push " + v for v in push_values)
                    if mirror:
                        lines.append("git push --mirror")
                parts.append(" ".join(["git", sub] + [_BLANKS.sub("_", w) for w in extra]))
                in_call = True
                k = j + 1
            if parts:
                lines.append(" ".join(parts))
    return lines


def _plain_segments(cmd):
    """The command's segments as the shell splits them (comments, heredoc bodies and
    quoting read as the shell reads them), each rebuilt as a string of shell-quoted
    words for _segment_is_read_only."""
    layers, _ = _shell_parse(cmd)
    out = []
    for toks in layers:
        words = []
        for tok in toks + [("op", 0, 0, False)]:
            if tok[0] == "op":
                if words:
                    out.append(" ".join(shlex.quote(w) for w in words))
                words = []
            else:
                _, a, b, nested = tok
                words.append(_unquote(cmd[a:min(b, a + _NESTED_CAP)] if nested else cmd[a:b]))
    return out


def _git_subcommand(args):
    """(subcommand, executes) from git's arguments after `git` (already shell-split):
    global options and their values are skipped. `executes` is True when an option in
    GIT_GLOBAL_EXECUTES is present (a `-c` of a GIT_INERT_CONFIG key excepted)."""
    executes = False
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-"):
            return a, executes
        name = a.split("=", 1)[0]
        if name in GIT_GLOBAL_EXECUTES:
            value = args[i + 1] if a == "-c" and i + 1 < len(args) else ""
            if value.split("=", 1)[0].lower() not in GIT_INERT_CONFIG:
                executes = True
        i += 2 if a in GIT_GLOBAL_WITH_ARG else 1
    return "", executes


_GIT_SEGMENT = re.compile(r"[^\n|;&]+")
_GIT_RULES = [(re.compile(r"\bgit\s+(?:%s)\b" % sub, re.IGNORECASE),
               re.compile(tail, re.IGNORECASE), desc)
              for sub, tail, desc in GIT_DESTRUCTIVE]


def _git_hits(text):
    """GIT_DESTRUCTIVE descriptions that match `text`. Each rule is tried once per
    segment, at the segment's FIRST `git <subcommand>`: its tail reaches the end of the
    segment, so a later start cannot match where the first one does not. Searching from
    every start (plain re.search) cost O(n^2) on one long segment."""
    hits = []
    for seg in _GIT_SEGMENT.finditer(text):
        a, b = seg.span()
        for head, tail, desc in _GIT_RULES:
            m = head.search(text, a, b)
            if m and desc not in hits and tail.match(text, m.end(), b):
                hits.append(desc)
    return hits


# Indiscriminate staging. NOT destructive -- nothing is lost -- so it is kept
# out of DESTRUCTIVE, which speaks the language of irreversibility and would
# give a misleading message here. Wildcard staging must be reviewed, because it
# sweeps in files nobody looked at. `add` sits in SAFE_GIT_SUBCOMMANDS above
# (correctly -- it is there so prose inside `git commit -m "..."` is not
# pattern-matched), which on its own would leave the wildcard forms unguarded.
#
# Fires on `.`, `-A`, `--all`, `*`, `:/` and combined short flags (-Av).
# Does NOT fire on an explicit pathspec: `git add src/app.py` is the wanted form.
# A leading flag group is a letter run holding at least one u/v. It is written as
# "letters other than u/v, then the FIRST u/v, then any letters" so each group has
# exactly one way to match: `-[a-zA-Z]*[uUv][a-zA-Z]*` accepted the same strings but
# could split `-uu` two ways, and a run of `-uu` groups that then failed backtracked
# exponentially. tests/test_staging_regex_redos.py proves the strings matched are the same.
INDISCRIMINATE_STAGING = re.compile(
    r"\bgit\s+add\b(?:\s+(?:-[a-tw-zA-TW-Z]*[uUv][a-zA-Z]*|--(?:verbose|dry-run|intent-to-add|patch)))*"
    r"\s+(?:\.|\*|:/|-[a-zA-Z]*A[a-zA-Z]*|--all)(?:\s|$|;|\||&)",
    re.IGNORECASE,
)

# Shell metacharacters that mean "and then run something else". Their presence
# disqualifies the READ_ONLY_HEADS exemption above.
CHAINS_ONWARD = re.compile(r"[|;&\n]|\$\(|`")

# Substitution constructs whose CONTENT executes: a pipeline of read-only heads
# is still not exempt if it embeds $( ... ) or backticks, because the inner
# command is arbitrary. (Plain chaining via | ; && is handled per-segment.)
EMBEDS_EXECUTION = re.compile(r"\$\(|`")

_SEGMENT_SPLIT = re.compile(r"\|\||&&|[|;\n]")

_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")

# Shared implementation preferred; local _QUOTED above is the fallback. See
# _mask_quotes() for why this guard does not fail open on import failure.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from text_masking import mask_shell_quotes as _shared_mask_shell_quotes
except Exception:
    _shared_mask_shell_quotes = None


def _mask_quotes(cmd):
    """Replace quoted spans with a placeholder so segmentation and head
    classification are not fooled by metacharacters INSIDE strings (a commit
    message containing ';' would otherwise split mid-quote and its prose become a
    segment headed by 'qdrant'). Used for the read-only-exemption decision and
    the INDISCRIMINATE_STAGING check; the DESTRUCTIVE matchers always see the
    original text, deliberately -- they are the security boundary and should
    tolerate false positives rather than miss a real one.

    Delegates to the shared text_masking module, but KEEPS the local
    regex as a fallback. Unlike the Stop-hook gates, this guard must NOT fail
    open on an import error -- degrading a destructive-action control to
    allow-everything is a safety regression, not a nag.
    """
    if _shared_mask_shell_quotes is not None:
        try:
            return _shared_mask_shell_quotes(cmd)
        except Exception:
            pass
    return _QUOTED.sub("'Q'", cmd)


def _segment_is_read_only(seg):
    """One pipeline/chain segment is read-only if its head is a read-only text
    tool (sed only without -i), a safe git subcommand, or xargs whose invoked
    command is itself a read-only head. Empty segments (trailing ;) pass."""
    seg = seg.strip()
    if not seg:
        return True
    try:
        parts = shlex.split(seg)
    except ValueError:
        parts = seg.split()
    words = [p for p in parts if not ("=" in p and not p.startswith("-"))]
    if not words:
        return True
    head = os.path.basename(words[0])
    if head == "git":
        # From the raw parts after git: a global option's value (-c k=v) is not a
        # leading assignment, and `-C <dir>` takes the next word with it.
        sub, executes = _git_subcommand(parts[parts.index(words[0]) + 1:])
        return sub in SAFE_GIT_SUBCOMMANDS and not executes
    if head == "xargs":
        # xargs executes its argument; exempt only `xargs <read-only-head>`.
        inner = next((w for w in words[1:] if not w.startswith("-")
                      and not w.lstrip("-").isdigit()), "")
        return os.path.basename(inner) in READ_ONLY_HEADS and inner != "sed"
    if head == "sed":
        return not any(w == "-i" or w.startswith("-i.") for w in words[1:])
    return head in READ_ONLY_HEADS


#: awk and sed are in READ_ONLY_HEADS because they are nearly always text filters, but
#: both can run a shell command from inside their (quoted) program: awk via system(),
#: `print | "cmd"` and `"cmd" | getline`; GNU sed via the `e` command and the s///e flag.
#: The program is quoted, so the masked segment check below never sees it.
_AWK_EXECUTES = re.compile(r"\bsystem\s*\(|\bgetline\b|\|")
_SED_EXECUTES = re.compile(
    r"""(?:^|[;{\s\d$/'"])e\s+\S|\bs([^\w\s]).*\1\w*e\w*\s*(?:[;}'"]|$)""")
_ARGS_END = re.compile(r"[|;&]")


def _text_tool_executes(cmd):
    """True if an awk or sed invocation in `cmd` carries a program that can execute a
    command. Reads the ORIGINAL text, because that is where the program is. Losing the
    read-only exemption does not deny anything by itself: it only means the DESTRUCTIVE
    matchers get to look at the command."""
    tokens = _TOKEN.findall(cmd)
    for i, tok in enumerate(tokens):
        tool = os.path.basename(tok.strip("\"'"))
        if tool not in ("awk", "sed"):
            continue
        executes = _AWK_EXECUTES if tool == "awk" else _SED_EXECUTES
        for arg in tokens[i + 1:]:
            # An UNQUOTED separator ends this invocation's arguments; one inside
            # quotes (awk -F'|') is part of them.
            if _ARGS_END.search(_QUOTED.sub("", arg)):
                break
            if executes.search(arg):
                return True
    return False


#: A commit or PR message is DATA: a command made only of message writers -- git commit,
#: tag or notes, gh/glab pr|issue|release create/edit/comment/review, plus git add, git
#: push, cd -- whose heredocs are `cat <<'EOF'` inside $( ) or the writer's own stdin, with
#: a QUOTED delimiter (nothing in the body expands). In such a command the heredoc bodies
#: and the gh/glab message-flag values are blanked before the matchers run, so Claude
#: Code's own `git commit -m "$(cat <<'EOF' ... EOF)"` whose message mentions
#: `git push --force` or `rm -rf` is not denied. Anything else in the command -- any other
#: program, a pipe into one, an unquoted delimiter -- and nothing is blanked: the text is
#: read as before. Deliberately an allowlist of whole command shapes, not a list of
#: programs that run things (review 4: `time bash x.sh`, `psql -f`, a git hook, gh alias
#: and codespace each ran a body a denylist had called data).
_MSG_GIT_SUBS = {"commit", "tag", "notes", "add", "push"}
_MSG_GH = {("pr", "create"), ("pr", "edit"), ("pr", "comment"), ("pr", "review"),
           ("issue", "create"), ("issue", "edit"), ("issue", "comment"),
           ("release", "create"), ("release", "edit")}
_MSG_GLAB = {("mr", "create"), ("mr", "update"), ("mr", "note"), ("issue", "create"),
             ("issue", "update"), ("issue", "note")}
_MSG_FLAGS = {"-m", "--message", "-b", "--body", "-t", "--title", "-n", "--notes"}
_INERT_MAX_LAYERS = 64
_INERT_MAX_HEREDOCS = 16
#: The only heredoc delimiters whose body may be blanked: one quoted plain word.
_INERT_DELIM = re.compile(r"""(?:'\w+'|"\w+"|\\\w+)\Z""")
#: Characters bash 3.2's $( ) scanner acts on inside a heredoc body it does not recognise.
_COMSUB_UNSAFE = re.compile(r"""[()'"`$\\]""")


def _segments_of(layer):
    """[tokens] per segment of one parser layer (split at every operator)."""
    out, cur = [], []
    for tok in layer:
        if tok[0] == "op":
            out.append(cur)
            cur = []
        else:
            cur.append(tok)
    out.append(cur)
    return [seg for seg in out if seg]


def _inert_view(cmd):
    """`cmd` with message text blanked (see _MSG_GIT_SUBS above) when, and only when, the
    whole command is message writing. Blanked characters become `_`; newlines and quote
    characters are kept, so the structure the matchers read is unchanged."""
    heredocs, openers = [], []
    layers, rereads = _shell_parse(cmd, heredocs, openers)
    bodies = [r for r in rereads if r[2] == "<<"]
    if len(layers) > _INERT_MAX_LAYERS or len(bodies) > _INERT_MAX_HEREDOCS:
        return cmd
    # Only $( ) may hold a message heredoc: `${ cat <<'EOF' }` is a "bad substitution" to
    # bash before 5.3, which then runs the lines that follow (review 6).
    if any(o != "$(" for o in openers):
        return cmd
    # Blanking decides what is NOT read, so every body must be one whose extent the shell
    # and this parser agree on (review 5): a plain quoted delimiter word, a terminator
    # line that was found, and no body line that merely starts with the delimiter (bash
    # ends `$(cat <<'EOF' ... EOF)` at `EOF)` and runs what follows it).
    for start, end, delim, raw, found in heredocs:
        if not found or not _INERT_DELIM.match(raw):
            return cmd
        if any(line.lstrip(" \t").startswith(delim) for line in cmd[start:end].split("\n")):
            return cmd
        # bash 3.2 (macOS /bin/bash and /bin/sh) finds the end of $( ) by scanning its text
        # for a matching ) without knowing heredocs, so a ( ) quote, backslash or $ in the
        # body can end the substitution early and run the rest (review 6). With none of
        # them, every shell ends it at the same ).
        if openers and _COMSUB_UNSAFE.search(cmd, start, end):
            return cmd

    def word(tok, cap=256):
        return _unquote(cmd[tok[1]:min(tok[2], tok[1] + cap)])

    def heredoc_op(tok):
        """True for a `<<'X'` / `<<"X"` / `<<\\X` word: a quoted delimiter, so the body is
        not expanded. Anything glued before the << (`'x'<<EOF`) does not count."""
        t = cmd[tok[1]:min(tok[2], tok[1] + 256)]
        if not t.startswith("<<") or t.startswith("<<<"):
            return False
        d = t[2:].lstrip("-").lstrip()
        return d[:1] in ("'", '"', "\\")

    def is_writer(seg):
        words = []
        for t in seg[:64]:
            if t[3]:
                words.append(None)       # holds $( ): only as a message value, below
            else:
                words.append(word(t))
        k = 0
        while k < len(words) and words[k] and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", words[k]):
            k += 1
        if k >= len(words) or not words[k]:
            return False
        head, rest = os.path.basename(words[k]), words[k + 1:]
        plain = [w for w in rest if w is not None]
        if head == "cd":
            return len(seg) <= k + 2 and all(w is not None for w in rest)
        if head == "git":
            sub, executes = _git_subcommand(plain)
            ok = sub in _MSG_GIT_SUBS and not executes
        elif head in ("gh", "glab"):
            verbs = [w for w in plain if not w.startswith("-")][:2]
            ok = tuple(verbs) in (_MSG_GH if head == "gh" else _MSG_GLAB)
        else:
            return False
        if not ok:
            return False
        # A word holding $( ) must be the value of a message flag, or a heredoc operator.
        for i in range(k + 1, len(seg[:64])):
            if seg[i][3]:
                prev = words[i - 1] or ""
                flag = (words[i] or cmd[seg[i][1]:seg[i][1] + 32]).split("=", 1)[0]
                if prev not in _MSG_FLAGS and flag not in _MSG_FLAGS:
                    return False
            elif (words[i] or "").startswith("<<") and not heredoc_op(seg[i]):
                return False
        return len(seg) <= 64

    def is_cat_heredoc(seg):
        return len(seg) == 2 and not seg[0][3] and word(seg[0]) == "cat" and heredoc_op(seg[1])

    for li, layer in enumerate(layers):
        for seg in _segments_of(layer):
            if li == 0:
                if not is_writer(seg):
                    return cmd
            elif not is_cat_heredoc(seg):
                return cmd
    # Every operator a body could hang off is a quoted-delimiter heredoc (checked above),
    # so every body is plain text.
    blank = [(a, b) for a, b, _ in bodies]
    quoted = sorted(r for r in rereads if r[2] in ("'", '"'))
    starts = [r[0] for r in quoted]
    for seg in _segments_of(layers[0]):
        for i, t in enumerate(seg[:64]):
            w = cmd[t[1]:min(t[2], t[1] + 64)]
            if w.split("=", 1)[0] in _MSG_FLAGS and "=" in w:
                span = (t[1] + len(w.split("=", 1)[0]) + 1, t[2])
            elif i > 0 and cmd[seg[i - 1][1]:seg[i - 1][2]] in _MSG_FLAGS:
                span = (t[1], t[2])
            else:
                continue
            for a, b, _ in quoted[bisect.bisect_left(starts, span[0]):bisect.bisect_left(starts, span[1])]:
                if b <= span[1] and "`" not in cmd[a:b] and "$(" not in cmd[a:b]:
                    blank.append((a, b))
    if not blank:
        return cmd
    chars = list(cmd)
    for a, b in blank:
        for i in range(a, min(b, len(chars))):
            if chars[i] not in "\n'\"":
                chars[i] = "_"
    return "".join(chars)


def command_is_read_only(cmd):
    """True if EVERY segment of the command is read-only and nothing executes
    via substitution. Replaces the old single-segment check, which lost the
    exemption the moment a read-only command was piped to head/wc (`grep ... |
    head` was denied because grep's match text mentioned a vendor CLI)."""
    # Substitution check runs with only SINGLE-quoted spans masked: the shell
    # does not expand $()/backticks inside '...', but DOES inside "..." — so a
    # double-quoted $( ) is live execution and must disqualify (for example
    # echo "$(rm -rf ...)" | head).
    if EMBEDS_EXECUTION.search(re.sub(r"'[^']*'", "'Q'", cmd)):
        return False
    if _text_tool_executes(cmd):
        return False
    if not all(_segment_is_read_only(s) for s in _SEGMENT_SPLIT.split(_mask_quotes(cmd))):
        return False
    # The quote masker does not know comments or heredoc bodies: an apostrophe in
    # `# don't` hid the next line inside a masked span. The segments as the shell reads
    # them must be read-only too.
    return all(_segment_is_read_only(s) for s in _plain_segments(cmd))


def fail_open(reason=""):
    sys.exit(0)


def ask(reason):
    """Stop the call and force the assistant to explain and get confirmation.

    Do not "improve" this back to permissionDecision=ask: under some permission
    modes an "ask" decision from this hook is auto-approved and the command runs
    with NO prompt, while "deny" is enforced. To measure your mode, emit ask for
    a harmless command such as `notebooklm delete --help` and deny for another,
    and see which one prompts. An "ask" that silently passes is worse than
    useless: it reads like a gate in the source and is a no-op at runtime.

    So: deny is the mechanism, and the confirmation happens in conversation --
    the assistant hits this wall, explains in plain language what would be
    destroyed and how much, the operator answers, and only then does the
    assistant re-issue with the override token. The message below is that
    prompt: a clear explanation of what would happen, then a request for
    confirmation.

    If the permission mode later changes such that "ask" genuinely prompts,
    switching the decision string here is a one-word change -- but re-measure
    first with the test above.
    """
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }))
    sys.exit(0)


def _carries_override(seg):
    """True when the segment's leading assignments include the override token."""
    try:
        words = shlex.split(seg)
    except ValueError:
        return False
    for w in words:
        if not re.match(r"[A-Za-z_][A-Za-z0-9_]*=", w):
            return False
        if w == OVERRIDE_TOKEN:
            return True
    return False


def _segment_needs_confirming(seg):
    """True when one segment, on its own, is something the guard would stop: wildcard
    staging, or a hit for any destructive matcher. A segment the matchers cannot read
    counts as needing it."""
    try:
        if INDISCRIMINATE_STAGING.search(_mask_quotes(seg)):
            return True
        if _segment_is_read_only(seg) and not _text_tool_executes(seg):
            return False
        pats = list(DESTRUCTIVE) + list(VENDOR_CLI_DESTRUCTIVE)
        if any(re.search(pat, seg, re.IGNORECASE) for pat, _ in pats):
            return True
        if _rm_flag_hits(seg):
            return True
        alias_cmds = []
        if _git_hits(seg + "\n" + "\n".join(_git_invocations(seg, shell_out=alias_cmds))):
            return True
        return any(_rm_flag_hits(sc) or any(re.search(pat, sc, re.IGNORECASE) for pat, _ in DESTRUCTIVE)
                   for sc in alias_cmds)
    except Exception:  # noqa: BLE001 - unreadable: treat as needing confirmation
        return True


def override_asserted(cmd):
    """True when the override token confirms every part of the command that needs it.

    The token counts only as a leading assignment of the segment it confirms, as the shell
    reads it: `CONFIRMED_DESTRUCTIVE=1 rm -rf x`, also after `cd d &&`. It confirms THAT
    segment only. Every other segment (and every $( ) / backtick command inside one) must
    need no confirmation of its own, so `rm -rf x; CONFIRMED_DESTRUCTIVE=1 true` asks
    (review: one token used to unlock the whole command). The token in a comment, a quoted
    string or an echo asserts nothing (it used to pass on a plain substring match). A
    command the parser cannot read asserts nothing either."""
    if OVERRIDE_TOKEN not in cmd:
        return False
    try:
        segments = _plain_segments(cmd)
    except Exception:  # noqa: BLE001 - unreadable: no override, the matchers still run
        return False
    confirmed = False
    for seg in segments:
        if _carries_override(seg):
            confirmed = True
        elif _segment_needs_confirming(seg):
            return False
    # A heredoc body that can run commands is not what the token leads
    # (`CONFIRMED_DESTRUCTIVE=1 cat > x <<EOF` with `$(rm -rf y)` inside).
    try:
        _, rereads = _shell_parse(cmd)
    except Exception:  # noqa: BLE001
        return False
    for a, b, kind in rereads:
        body = cmd[a:b]
        if kind == "<<" and any(c in body for c in "$`") and _segment_needs_confirming(body):
            return False
    return confirmed


def first_word(cmd):
    try:
        parts = shlex.split(cmd)
    except ValueError:
        parts = cmd.split()
    for p in parts:
        if "=" in p and not p.startswith("-"):
            continue  # leading VAR=value assignments
        return os.path.basename(p)
    return ""


def memory_curation_verdict(tool_low, tool_input):
    """Classify a memory_forget call.

    Returns (allow, note). `allow` True means the call cannot destroy anything
    unexpected and may proceed without confirmation. `note` is appended to the
    deny message when allow is False, so the operator sees WHY it was gated and
    what the count is -- a gate that does not show the count lets a bulk delete
    look routine.
    """
    if MEMORY_CURATION_TOOL not in tool_low:
        return False, ""

    if not isinstance(tool_input, dict):
        return False, ""

    mode = str(tool_input.get("mode") or "").strip().lower()
    confirm = tool_input.get("confirm")
    ids = tool_input.get("memory_ids")

    # Read-only: finds candidates, destroys nothing.
    if mode and mode != "delete":
        return True, ""

    # The server requires confirm=true to actually delete; anything else no-ops.
    if confirm is not True:
        return True, ""

    if isinstance(ids, list) and ids:
        if len(ids) <= MEMORY_MAX_IDS:
            return True, ""
        return False, (
            f"\n!! BULK — {len(ids)} memory ids in one call "
            f"(threshold is {MEMORY_MAX_IDS}).\n"
            "   Confirm the operator wants all of them gone, or split the call.\n"
        )

    # mode=delete, confirm=true, but no explicit ids: the match set is computed
    # server-side from `query`, so the number of memories destroyed is unknown
    # until after the fact. This is the NotebookLM shape. Always gate it.
    q = tool_input.get("query")
    return False, (
        "\n!! UNBOUNDED — this deletes by QUERY"
        + (f" ({q!r})" if q else "")
        + ", not by explicit id.\n"
        "   The number of memories destroyed is NOT knowable from this call.\n"
        "   Run it with mode='search' first, report the actual count and what\n"
        "   they are, then delete the specific ids the operator approves.\n"
    )


def _own_mktemp_dir_vars(cmd):
    """Shell vars assigned from `mktemp -d` WITHIN THIS SAME command string.

    A directory the command itself just created is garbage it owns, so removing
    it cannot destroy operator data. Requiring the assignment to be VISIBLE IN
    THE SAME STRING is what keeps this narrow: an inherited $TMPDIR or a var set
    by some earlier call is NOT trusted, because nothing here proves what it
    points at.
    """
    found = set()
    # The leading class includes quotes so that an assignment inside a quoted
    # remote command -- ssh host 'T=$(mktemp -d); ... ' -- is still recognised.
    for m in re.finditer(r"""(?:^|[;&|(\s'"])([A-Za-z_]\w*)=\$\(([^)]*)\)""", cmd):
        inner = m.group(2)
        if re.search(r"\bmktemp\b", inner) and re.search(r"(?<![\w-])-[a-zA-Z]*d", inner):
            found.add(m.group(1))
    return found


#: An `rm` invocation and the remainder of its shell segment. Deliberately
#: LIBERAL about what counts as an rm (bare, absolute, or inside a quoted
#: string handed to ssh): finding MORE rm invocations only ever adds scrutiny.
_RM_INVOCATION = re.compile(r"""(?:^|[;&|(\s'"])(?:/[\w./-]*/)?rm\b([^;&|)\n]*)""")
_TOKEN = re.compile(r"""\"[^\"]*\"|'[^']*'|\S+""")
_VAR_HEAD = re.compile(r"^\$\{?([A-Za-z_]\w*)\}?")


def _rm_targets(cmd):
    """Non-flag arguments of every `rm` in the command, or None if there is no rm.

    None (no rm) is distinct from [] (an rm with no parseable target); the
    latter is refused, because an rm whose target could not be read is exactly
    the case that must not fail open.
    """
    saw_rm = False
    targets = []
    for m in _RM_INVOCATION.finditer(cmd):
        saw_rm = True
        for tok in _TOKEN.findall(m.group(1)):
            if tok.startswith("-"):
                continue
            # A lone quote left over from an outer quoting layer (ssh host
            # '... rm -rf "$T"') is punctuation, not a target. Without this it
            # was treated as an unprovable path and refused the whole command.
            if not tok.strip("\"'"):
                continue
            targets.append(tok)
    return targets if saw_rm else None


_RM_RECURSIVE_FORCE = "recursive force delete (rm -rf)"
_RM_RECURSIVE = "recursive delete (rm -r)"


def _rm_flag_hits(cmd):
    """DESTRUCTIVE descriptions for every recursive `rm`, read from its TOKENS.

    The two rm regexes in DESTRUCTIVE only recognise the flags as the first argument
    in one cluster. Split flags (`-f -r`), long flags (`--recursive --force`) and a
    harmless flag in front (`-v -rf`) all walked past them (2026-11-10 review). Flags
    are collected up to a `--` terminator; the regexes stay as a second net."""
    hits = []
    for m in _RM_INVOCATION.finditer(cmd):
        recursive = force = False
        for tok in _TOKEN.findall(m.group(1)):
            tok = tok.strip("\"'")
            if tok == "--":
                break
            if tok.startswith("--"):
                recursive = recursive or tok == "--recursive"
                force = force or tok == "--force"
            elif tok.startswith("-") and len(tok) > 1:
                recursive = recursive or "r" in tok or "R" in tok
                force = force or "f" in tok
        if recursive:
            hits.append(_RM_RECURSIVE_FORCE if force else _RM_RECURSIVE)
    return hits


def _under_scratch(path):
    """True if an absolute path is inside a scratch root AFTER normalisation.

    A raw prefix test accepted /var/folders/../../Users/<u>/Code as scratch. normpath
    resolves `..` textually; it cannot see symlinks, so a link planted inside a scratch
    root that points outside it is still accepted (the guard reads text, not disk)."""
    return os.path.normpath(path).startswith(SAFE_PREFIXES)


def _target_is_scratch(token, tmp_vars):
    """True only if this single rm target is provably disposable."""
    t = token.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'":
        t = t[1:-1]
    t = t.strip()
    if not t:
        return False
    var = _VAR_HEAD.match(t)
    if var:
        # $T or "$T/sub" — safe only if THIS command created it via mktemp -d,
        # and only if the rest of the path does not climb back out of it.
        return var.group(1) in tmp_vars and ".." not in t.split("/")
    if t.startswith("/"):
        return _under_scratch(t)
    # Relative paths, ~ paths, globs and anything else are unproven.
    return False


def targets_are_all_safe(cmd):
    """True only if everything the command could destroy is scratch.

    Two ways to qualify, and a command must satisfy BOTH clauses it triggers:
      * every ABSOLUTE path it names lives under a SAFE_PREFIXES scratch root;
      * every VARIABLE it dereferences is a directory this same command created
        with `mktemp -d`.

    The variable clause exists because the guard used to return False whenever a
    command named no absolute path at all — which made the single most common
    cleanup idiom in the world, `T=$(mktemp -d) ... rm -rf "$T"`, permanently
    un-runnable. That did not protect anything; it just meant temp directories
    got abandoned on disk instead of removed. Litter is not safety.

    When the command contains `rm`, the verdict is scoped to WHAT rm ACTUALLY
    TARGETS rather than to every path the command happens to mention. Scanning
    the whole string conflated reads with deletes: a command that merely READ
    ~/.local/bin/foo.py and deleted only its own mktemp dir was refused, because
    the path regex sees `~/.local/...` as the absolute path `/.local/...`, which
    is not under a scratch root. Scoping to rm's own arguments is also STRICTER
    where it matters — `rm -rf ~/Code "$T"` is refused on ~/Code even though $T
    is a self-made temp dir, which a whole-string tilde exclusion would miss.
    """
    tmp_vars = _own_mktemp_dir_vars(cmd)
    rm_targets = _rm_targets(cmd)

    if rm_targets is not None:
        if not rm_targets:
            return False
        return all(_target_is_scratch(t, tmp_vars) for t in rm_targets)

    # Not an `rm` at all (git force-push, truncate, vendor CLI, ...). Fall back
    # to the original whole-command verdict, unchanged.
    paths = re.findall(r"(?<![\w=])(/[^\s'\";|&()]+)", cmd)
    if paths:
        return all(_under_scratch(p) for p in paths)
    if not tmp_vars:
        return False
    refs = set(re.findall(r"\$\{?([A-Za-z_]\w*)\}?", cmd))
    return refs <= tmp_vars


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        fail_open()

    tool = payload.get("tool_name") or ""

    # ---- non-Bash: destructive MCP tools, matched on tool name -------------
    if tool not in SHELL_TOOLS:
        # Ignored with a root-owned policy dir (GOVERNANCE_POLICY_DIR set): the agent
        # could set it, and the shipped workspace has no override (bp-guard-run). Ignored
        # on the plugin-armed copy too (PLUGIN_ARMED).
        if os.environ.get(ENV_OVERRIDE) and os.environ.get("GOVERNANCE_POLICY_DIR") is None \
                and not PLUGIN_ARMED:
            fail_open()  # operator confirmed for this session
        low = tool.lower()
        tool_input = payload.get("tool_input") or {}

        # Narrow carve-out for auditable memory curation. See MEMORY_CURATION_TOOL.
        mem_allow, mem_note = memory_curation_verdict(low, tool_input)
        if mem_allow:
            if MEMORY_CURATION_TOOL in low:
                record_child_curation(tool, tool_input)
            fail_open()

        for frag, desc in MCP_DESTRUCTIVE.items():
            if frag.lower() in low:
                args = json.dumps(tool_input)[:300]
                ask(
                    "CONFIRM — irreversible destructive tool call.\n\n"
                    f"Tool:   {tool}\n"
                    f"Effect: {desc}\n"
                    f"Args:   {args}\n"
                    f"{mem_note}\n"
                    "Many of these hit live infrastructure (DNS, VPS, mailboxes) "
                    "where no undo exists.\n\n"
                    "STOP. Tell the operator in plain language WHAT will be "
                    "destroyed, HOW MUCH, and whether any recovery path exists.\n"
                    "Then ASK, and WAIT for an answer. A description ('it's a "
                    "copy', 'that's stale') is not authorization.\n\n"
                    + ("Once confirmed, the operator runs it, or switches this guard "
                       "off for the moment (\"destructive_action_guard\": false in "
                       "~/.claude/governance/guards.json) and back on afterwards."
                       if PLUGIN_ARMED else
                       f"Once confirmed, re-run with {ENV_OVERRIDE}=1 exported.")
                )
        fail_open()

    cmd = (payload.get("tool_input") or {}).get("command", "")
    if not cmd or not cmd.strip():
        fail_open()

    if override_asserted(cmd):
        fail_open()  # operator confirmed; assistant asserted it explicitly

    # Read-only exemption, per-SEGMENT (not just the first segment). Every
    # segment of the pipeline/chain must itself be read-only:
    # `grep 'delete' f | head` is exempt, `cat ids.txt | xargs notebooklm delete`
    # is not (xargs's inner command is not a read-only head), and $(...)/backtick
    # substitution disqualifies outright. Piping into a destructive command
    # stays gated because the exemption inspects every segment.
    # Review discipline. MUST be checked BEFORE command_is_read_only(): `add` is
    # in SAFE_GIT_SUBCOMMANDS, so the read-only exemption below would fail_open on
    # a bare `git add .` before this ever ran (only the `cd x && git add .` form
    # would reach this check, because `&&` disqualifies the exemption). Staging
    # is not a read operation.
    # Its message is separate from DESTRUCTIVE because nothing here is
    # irreversible -- it is merely unreviewed.
    # Quotes are masked for THIS check only. Unmasked, the check fires on
    # `grep -n 'git add -A && git commit' file` -- the pattern is the search
    # STRING, nothing is being staged. That is the quoted-text false-positive
    # class text_masking.py describes.
    # TRADE-OFF, deliberate: `sh -c "git add ."` therefore evades this check. That
    # is acceptable because this is review discipline, not a security boundary --
    # the DESTRUCTIVE matchers below are the boundary, and they still see the
    # original unmasked text on purpose.
    masked = _mask_quotes(cmd)
    if INDISCRIMINATE_STAGING.search(masked) or \
            INDISCRIMINATE_STAGING.search("\n".join(_git_invocations(cmd, reread=False))):
        ask(
            "STOP — indiscriminate staging.\n\n"
            f"Command: {cmd.strip()[:300]}\n\n"
            "No `git add .` without review. Nothing "
            "is destroyed here, but wildcard staging is how unrelated edits, "
            "scratch files, generated artifacts and credential-bearing files get "
            "committed by accident.\n\n"
            "Do this instead:\n"
            "  1. `git status --short` and `git diff` — actually look at what "
            "changed.\n"
            "  2. Stage the paths you intend, explicitly: `git add path/one "
            "path/two`.\n"
            "  3. If a large set is genuinely all wanted, say so to the operator with the "
            "file count and let them confirm.\n\n"
            f"If the operator has already confirmed, re-run with {OVERRIDE_TOKEN} in the "
            "command."
        )

    shown = cmd
    try:
        cmd = _inert_view(cmd)
    except Exception:  # noqa: BLE001 - unreadable: the matchers read the whole text
        cmd = shown

    if command_is_read_only(cmd):
        fail_open()

    local_hits = [desc for pat, desc in DESTRUCTIVE
                  if re.search(pat, cmd, re.IGNORECASE)]
    local_hits += _rm_flag_hits(cmd)
    # git: the original text, and each git call with its global options removed. A `!`
    # alias's command is read by the other matchers too.
    alias_cmds = []
    local_hits += _git_hits(cmd + "\n" + "\n".join(_git_invocations(cmd, shell_out=alias_cmds)))
    for sc in alias_cmds:
        local_hits += [desc for pat, desc in DESTRUCTIVE if re.search(pat, sc, re.IGNORECASE)]
        local_hits += _rm_flag_hits(sc)

    # Cloud-side hits are tracked separately: the scratchpad path exemption below
    # must NOT apply to them. A command whose only absolute paths are scratch can
    # still delete every notebook in a SaaS account.
    cloud_hits = [desc for pat, desc in VENDOR_CLI_DESTRUCTIVE
                  if re.search(pat, cmd, re.IGNORECASE)]

    if not local_hits and not cloud_hits:
        fail_open()

    # A force-push's target is the remote, which a scratch path does not make scratch.
    if local_hits and not cloud_hits and GIT_FORCE_PUSH not in local_hits \
            and GIT_CONFIG_ENV not in local_hits and targets_are_all_safe(cmd):
        fail_open()  # scratchpad / OS temp only, and nothing cloud-side

    hits = sorted(set(local_hits + cloud_hits))

    # Bulk escalation: a destructive verb inside a looping construct means the
    # blast radius is N, not 1, and N is not visible in the command text.
    bulk = ""
    if DESTRUCTIVE_VERB.search(cmd):
        constructs = [d for pat, d in BULK_CONSTRUCTS
                      if re.search(pat, cmd, re.IGNORECASE)]
        if constructs:
            bulk = (
                "\n!! BULK OPERATION — this runs the destructive verb inside "
                f"{', '.join(sorted(set(constructs)))}.\n"
                "   The number of objects affected is NOT visible in the command "
                "text below.\n"
                "   Require a count before approving.\n"
            )

    scope = "cloud-side (remote objects — local backups do not cover these)" \
        if cloud_hits else \
        "remote (the pushed-to repository's history; a local scratch path does not make " \
        "it scratch)" if GIT_FORCE_PUSH in local_hits and len(set(local_hits)) == 1 else \
        "local (files, repos, databases on this machine)"

    ask(
        "CONFIRM — irreversible destructive action.\n\n"
        f"Detected: {'; '.join(hits)}\n"
        f"Scope:    {scope}\n"
        f"{bulk}"
        f"\nCommand:  {shown.strip()[:400]}\n\n"
        "STOP. Do not retry, do not reword, do not route around this. Tell the\n"
        "operator, in plain language, BEFORE asking to proceed:\n"
        "  1. WHAT will be destroyed (paths, repos, refs, remote objects) and HOW MUCH\n"
        "     -- an actual count, not 'some' or 'the old ones'.\n"
        "  2. The recovery path if this is wrong -- or state plainly that there is none.\n"
        "  3. Then ASK, and WAIT for an answer.\n\n"
        "Do NOT treat a description as authorization. 'it's a copy', 'that's old',\n"
        "'I have it saved' describe a thing; they do not instruct you to destroy it.\n"
        "Ask anyway. The operator saying 'yes, go ahead' is the only green light.\n\n"
        "An 'it's just a copy' assumption, or a loop of ordinary-looking deletes,\n"
        "looks routine at the prompt and cannot be undone.\n\n"
        f"Once the operator has confirmed, re-run prefixed with: {OVERRIDE_TOKEN}"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        fail_open()
