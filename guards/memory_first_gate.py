#!/usr/bin/env python3
"""Memory first: consult memory before touching infrastructure or hunting for config.

WHY. An instruction that says "recall memory before acting" does not hold on its own.
The expensive failure is a problem diagnosed from scratch, with the wrong component
blamed and a documented trap repeated, while the memory store already held the answer.
This gate makes the instruction mechanical.

THREE HALVES, ONE SCRIPT (dispatch is on the payload's hook_event_name / tool_name):

  record   PostToolUse on a memory recall tool. Marks this session as having
           consulted memory. State: one file per session under the state directory,
           so each new session must consult memory again.
  infra    PreToolUse on Bash. DENIES a command that touches infrastructure (remote
           shells, firewalls, service managers, container lifecycle, copies to a
           remote host) until the session has recalled memory. Deliberately narrow:
           ordinary local work (git, npm, python, ls, cat) matches only when it contains
           such a word (`grep -rn ssh src`), or the gate becomes noise and gets disabled. A command that starts with echo/printf
           passes. Once recalled, the gate is open for the rest of the session.
  search   PreToolUse on Grep|Glob. A BROAD search (not a code search) before any
           recall gets, by default, an advisory note to consult memory first; the
           search still runs. Code searches never match: a short pattern, a code
           file glob or type, a path that is a source file or inside src/ lib/ app/
           components/ pages/ test(s)/ spec/, or a Glob for code extensions.
           search_mode "deny" makes it a hard requirement; "off" disables this half.
           The advisory default is deliberate: memory informs a search, it must not
           replace one.

What it does NOT do: check that the recall was about the same topic (any recall in the
session opens the gate), or query a memory backend itself. The recall happens through
the memory server's own tool, which is what the deny message asks for.

Registration (absolute paths; arm the halves you want):
    PostToolUse  matcher: the recall tool names     -> this script   (required)
    PreToolUse   matcher "Bash"                      -> this script
    PreToolUse   matcher "Grep|Glob"                 -> this script

Configuration: `memory-guards.json` beside this script, or MEMORY_GUARDS_CONFIG=<path>
(see examples/memory-guards.example.json). Keys read here, all optional:
    recall_tools          exact tool names that count as a recall. Default: memory_recall
                          under both of bulletproof-memory's registration names,
                          mcp__bulletproof-memory__memory_recall and
                          mcp__claude-memory__memory_recall.
    infra_patterns        [{"pattern": <regex>, "label": <text>}, ...] REPLACES the
                          built-in list below.
    extra_infra_patterns  same shape, ADDED to the list in force (e.g. your own host
                          names or tools).
    recall_hint           extra text appended to the deny message (example queries,
                          known traps in your environment).
    search_mode           "advise" (default) | "deny" | "off".
MEMORY_FIRST_STATE=<dir> moves the state directory (default ~/.claude/state/memory-first).

FAILS OPEN: any internal error, unreadable config or invalid pattern allows the call
(an invalid pattern is skipped and reported on stderr). A broken gate must never brick
the session. Output contract (PreToolUse): a deny decision, additionalContext alone
for the advisory note (never an "allow", which would bypass the user's permission
rules), or no output.
"""

import json
import os
import re
import sys
import time

CONFIG_VAR = "MEMORY_GUARDS_CONFIG"
DEFAULT_RECALL_TOOLS = (
    "mcp__bulletproof-memory__memory_recall",
    "mcp__claude-memory__memory_recall",
)
SEARCH_MODES = ("advise", "deny", "off")

# Commands that touch real infrastructure, whoever's.
DEFAULT_INFRA_PATTERNS = [
    (r"\bssh\s+(?:-\S+\s+)*\S", "ssh to a remote host"),
    (r"\bfail2ban-client\b", "fail2ban"),
    (r"\bcsf\s+-", "CSF firewall"),
    (r"\biptables\b|\bip6tables\b|\biptables-save\b|\bnft\b", "netfilter rules"),
    (r"\bipset\b", "ipset"),
    (r"\bsystemctl\b|\bjournalctl\b", "systemd"),
    (r"\blaunchctl\b", "launchd"),
    (r"\bdocker\s+(run|exec|restart|stop|rm|compose)\b", "docker lifecycle"),
    (r"\brsync\b.*\S+@\S+:", "rsync to a remote host"),
    (r"\bscp\b.*\S+@\S+:", "scp to a remote host"),
]

# Investigating is not the problem; acting without context is. A command that only
# prints passes.
BENIGN_PREFIX = re.compile(r"^\s*(echo|printf)\b")

# Search classification (what counts as a code search, which always passes).
MIN_SEARCH_TERM = 4
CODE_GLOB_RE = re.compile(r"\.py|\.js|\.ts|\.tsx|\.jsx|\.go|\.rs|\.java|\.rb|\.cpp|\.c|\.h|\.swift|\.kt")
CODE_TYPES = {"py", "js", "ts", "go", "rust", "java", "ruby", "cpp", "c", "swift", "kotlin"}
CODE_PATH_RE = re.compile(
    r"\.(py|js|ts|tsx|jsx|go|rs|java|rb|cpp|cc|c|h|hpp|swift|kt|sh|bash|zsh|css|scss|html|"
    r"vue|svelte|sql)$")
CODE_DIR_RE = re.compile(r"(/src|/lib|/app|/components|/pages|/tests?|/spec)(/|$)")
CODE_GLOB_PATTERN_RE = re.compile(r"\*\.(py|js|ts|tsx|jsx|go|rs|java|rb|sh|css|html|vue|svelte)")


def state_dir():
    return os.environ.get("MEMORY_FIRST_STATE") or os.path.join(
        os.path.expanduser("~"), ".claude", "state", "memory-first")


def state_path(session_id):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(session_id or "unknown"))[:64]
    return os.path.join(state_dir(), f"{safe}.json")


def load_config():
    path = os.environ.get(CONFIG_VAR) or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "memory-guards.json")
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return {}
    return cfg if isinstance(cfg, dict) else {}


def recall_tools(cfg):
    names = cfg.get("recall_tools")
    if isinstance(names, list):
        chosen = [n.strip() for n in names if isinstance(n, str) and n.strip()]
        if chosen:
            return chosen
    return list(DEFAULT_RECALL_TOOLS)


def _compile(entries):
    out = []
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict):
            continue
        pat, label = e.get("pattern"), e.get("label")
        if not isinstance(pat, str) or not pat:
            continue
        try:
            out.append((re.compile(pat), label if isinstance(label, str) and label else pat))
        except re.error as exc:
            print(f"memory_first_gate: skipping invalid pattern {pat!r}: {exc}", file=sys.stderr)
    return out


def infra_patterns(cfg):
    if isinstance(cfg.get("infra_patterns"), list):
        pats = _compile(cfg["infra_patterns"])
    else:
        pats = [(re.compile(p), label) for p, label in DEFAULT_INFRA_PATTERNS]
    return pats + _compile(cfg.get("extra_infra_patterns"))


def search_mode(cfg):
    mode = cfg.get("search_mode")
    return mode if mode in SEARCH_MODES else "advise"


def recalled(session_id):
    return os.path.exists(state_path(session_id))


def deny(reason):
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}))
    sys.exit(0)


def advise(text):
    # No permissionDecision: an explicit "allow" would also skip the user's own
    # permission rules for this call. The note is context only.
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "additionalContext": text,
    }}))
    sys.exit(0)


def record(payload):
    """PostToolUse on a recall tool: mark memory as consulted for this session."""
    try:
        old_umask = os.umask(0o077)
        try:
            os.makedirs(state_dir(), mode=0o700, exist_ok=True)
            with open(state_path(payload.get("session_id")), "w") as fh:
                json.dump({"recalled_at": time.time(),
                           "tool": str(payload.get("tool_name") or "")[:200]}, fh)
        finally:
            os.umask(old_umask)
    except Exception as exc:  # never break the session over bookkeeping
        print(f"memory_first_gate: record failed: {exc}", file=sys.stderr)
    sys.exit(0)


def check_infra(payload, cfg):
    tool_input = payload.get("tool_input") or {}
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or not command.strip():
        sys.exit(0)
    if BENIGN_PREFIX.match(command):
        sys.exit(0)

    matched = None
    for rx, label in infra_patterns(cfg):
        if rx.search(command):
            matched = label
            break
    if not matched or recalled(payload.get("session_id")):
        sys.exit(0)

    tool = recall_tools(cfg)[0]
    reason = (
        f"BLOCKED: infrastructure command ({matched}) before consulting memory.\n\n"
        f"Call {tool} now, with a query naming the HOST and SUBSYSTEM you are about to "
        "touch, not a generic query (for example: '<host> firewall ban rules', "
        "'<service> restart procedure').\n\n"
        "Then re-run this command. The gate opens for the rest of the session."
    )
    hint = cfg.get("recall_hint")
    if isinstance(hint, str) and hint.strip():
        reason += "\n\n" + hint.strip()[:2000]
    deny(reason)


def is_code_search(tool, tool_input):
    pattern = tool_input.get("pattern")
    path = tool_input.get("path")
    pattern = pattern if isinstance(pattern, str) else ""
    path = path if isinstance(path, str) else ""
    if len(pattern) < MIN_SEARCH_TERM:
        return True
    if tool == "Grep":
        glob = tool_input.get("glob")
        ftype = tool_input.get("type")
        if isinstance(glob, str) and glob and CODE_GLOB_RE.search(glob):
            return True
        if isinstance(ftype, str) and ftype in CODE_TYPES:
            return True
    if path and CODE_PATH_RE.search(path):
        return True
    if path and CODE_DIR_RE.search(path):
        return True
    if tool == "Glob" and CODE_GLOB_PATTERN_RE.search(pattern):
        return True
    return False


def check_search(payload, cfg):
    mode = search_mode(cfg)
    if mode == "off":
        sys.exit(0)
    tool = payload.get("tool_name")
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict) or is_code_search(tool, tool_input):
        sys.exit(0)
    if recalled(payload.get("session_id")):
        sys.exit(0)
    recall = recall_tools(cfg)[0]
    if mode == "deny":
        deny(f"BLOCKED: broad search before consulting memory. Call {recall} first with a "
             "query naming what you are looking for, then search again; the gate opens for "
             "the rest of the session.")
    advise(f"[memory-first] No memory recall yet this session. Before relying on this "
           f"search, call {recall} with a query naming what you are looking for: the answer "
           "may already be recorded. The search is proceeding.")


def main():
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception as exc:
        print(f"memory_first_gate: bad payload: {exc}", file=sys.stderr)
        sys.exit(0)
    if not isinstance(payload, dict):
        sys.exit(0)

    cfg = load_config()
    event = payload.get("hook_event_name") or ""
    tool = payload.get("tool_name") or ""

    if event == "PostToolUse" and tool in recall_tools(cfg):
        record(payload)
    if event == "PreToolUse" and tool == "Bash":
        check_infra(payload, cfg)
    if event == "PreToolUse" and tool in ("Grep", "Glob"):
        check_search(payload, cfg)
    sys.exit(0)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # fail open, loudly
        print(f"memory_first_gate: {exc}", file=sys.stderr)
        sys.exit(0)
