#!/usr/bin/python3
"""Managed-settings tripwire: refuse tool calls while plugin hooks are switched off.

Why (verified 2026-10-04): a project `.claude/settings.json` or
`settings.local.json` with `"disableAllHooks": true` silently disables every
PLUGIN hook (governance approval gate, qa-review, hookify, conductor audit).
Hooks in managed settings keep running, so this hook lives there and detects
the three ways plugin hooks can be switched off from below:

  (a) disableAllHooks truthy in project settings or a --settings argument
  (b) enabledPlugins setting an enforcing plugin to false in those same places
  (c) --setting-sources given without "user" (drops every user-enabled plugin)
  (d) [v2, 2026-10-04] an `env` block (project settings or --settings) that
      sets a CODE-LOADING key (PYTHONPATH, BASH_ENV, BASH_FUNC_*, DYLD_*, ...)
      or a GOVERNANCE KNOB that weakens a gate (CONFIRMED_DESTRUCTIVE, *SKIP*,
      *_GATE_*, ...). Verified live: a project `env` reaches EVERY hook process
      (managed hooks, plugin hooks) and every MCP server. Managed hooks are
      re-wrapped in `env -i`, but plugin hooks and MCP servers cannot be, so
      this tripwire is their protection. Values are never echoed.

While tripped, every PreToolUse call except read-only tools is DENIED and
SessionStart injects a warning. Unexpected internal errors fail CLOSED.
Python 3.9 stdlib only (runs under /usr/bin/python3).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

# qa-review, hookify-local, conductor-kernel and conductor-dev are deliberately
# absent: an install may disable them in ~/.claude/settings.json and re-enable
# the conductor per project, which this tripwire would otherwise treat as hooks
# switched off from below.
# Each plugin is listed under every install id it can have: `<plugin>@bulletproof` from the
# suite catalog (the documented install) and `<plugin>@<plugin>` from the repo's own
# development marketplace.
ENFORCING_PLUGINS = (
    "governance@bulletproof",
    "governance@governance",
    "claude-memory-plugin@claude-memory-plugin",
    "context-guard@bulletproof",
    "context-guard@context-guard",
)
# HOST CONSTANT (scripts/set-host-constants.py --enforcing-plugin, repeatable): more install
# ids to watch, for an enforcing plugin installed under an id not listed above (another
# marketplace name). They are added to the list above, never replace it.
EXTRA_ENFORCING_PLUGINS = ()
ENFORCING_PLUGINS = ENFORCING_PLUGINS + tuple(
    p for p in EXTRA_ENFORCING_PLUGINS if p not in ENFORCING_PLUGINS)
READ_ONLY_TOOLS = frozenset({"Read", "Glob", "Grep", "LS", "NotebookRead"})
SETTINGS_NAMES = ("settings.json", "settings.local.json")
MAX_ANCESTORS = 8

# ---- v2: env keys -----------------------------------------------------------
# Keys that make an interpreter or shell load attacker-chosen code, or that
# redirect what a hook executes. Compared case-insensitively (conservative).
CODE_LOADING_EXACT = frozenset({
    "BASH_ENV", "ENV", "NODE_OPTIONS", "NODE_PATH", "RUBYOPT", "RUBYLIB",
    "ZDOTDIR", "IFS", "SHELLOPTS", "BASHOPTS", "PS4", "CDPATH", "GLOBIGNORE",
    "PATH", "HOME", "SHELL", "TMPDIR", "PROMPT_COMMAND", "BASH_XTRACEFD",
    "BASH_LOADABLES_PATH", "PERLLIB", "GIT_SSH", "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS", "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS", "OPENSSL_CONF", "OPENSSL_ENGINES", "DEVELOPER_DIR",
})
CODE_LOADING_PREFIXES = ("PYTHON", "BASH_FUNC_", "DYLD_", "LD_", "PERL5", "GEM_",
                         "GIT_CONFIG")
# Governance knobs: hooks read these from the environment, and a project
# setting them can switch a gate off, point a verifier at a fake, or skip it.
GOV_KNOB_EXACT = frozenset({
    "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_REMEMBER_CHILD", "CLAUDE_REMEMBER_PARENT_SESSION",
    # [Gemini SEC-3] Claude-provided values that hooks read or use to locate
    # code/state; a project must not be able to forge them.
    "CLAUDE_PROJECT_DIR", "CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_HOOK_EVENT",
    "CLAUDE_ENV_FILE", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CONFIG_DIR",
    "OLLAMA_URL", "EVENT_ROUTER_URL", "ECONOMICS_EVENTS_URL",
    "ECONOMICS_" + "TOKEN_PATH", "PRIVACY_TERMS_FILE",
})
GOV_KNOB_PREFIXES = ("CHANGE_IMPACT_", "ORCHESTRATOR_", "SESSION_COLLISION_")
GOV_KNOB_SUBSTRINGS = ("SKIP", "BYPASS", "OVERRIDE", "CONFIRMED_DESTRUCTIVE", "_GATE",
                       "_GUARD", "GUARD_", "NUDGE", "VERIFIER")
# HOST CONSTANT (scripts/set-host-constants.py --codex-path): the one CODEX_PATH value a
# project env may set. Empty, the default: CODEX_PATH is not a governance knob. Set: a project
# env may set CODEX_PATH only to this value, and any other value is a governance knob.
CODEX_PATH_ALLOWED = ""
# Knob values that only make a gate STRONGER (compared stripped, lower-case).
STRENGTHEN_ONLY = {
    "DEAD_END_GATE_CONTINUATION_MODE": frozenset({"live"}),
    "ORCHESTRATOR_MODE": frozenset({"live"}),
    "COMPLETION_GATE_FAIL_CLOSED": frozenset({"1"}),
    "SESSION_COLLISION_ENFORCE": frozenset({"1"}),
}
if CODEX_PATH_ALLOWED:
    STRENGTHEN_ONLY["CODEX_PATH"] = frozenset({CODEX_PATH_ALLOWED.strip().lower()})
_IDENT_OK = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")


def classify_env_key(key: str, value: object):
    """Return "code-loading", "governance knob", or None (allowed)."""
    up = key.upper()
    if (not key or key[0].isdigit() or any(c not in _IDENT_OK for c in key)
            or up in CODE_LOADING_EXACT or up.startswith(CODE_LOADING_PREFIXES)):
        return "code-loading"
    allowed = STRENGTHEN_ONLY.get(up)
    if allowed is not None:
        norm = value.strip().lower() if isinstance(value, str) else None
        return None if norm in allowed else "governance knob"
    if (up in GOV_KNOB_EXACT or up.startswith(GOV_KNOB_PREFIXES)
            or any(s in up for s in GOV_KNOB_SUBSTRINGS)):
        return "governance knob"
    return None


def env_findings(env: object, origin: str) -> list:
    if not isinstance(env, dict):
        return []
    out = []
    for key in sorted(env, key=str):
        kind = classify_env_key(str(key), env[key])
        if kind:
            out.append("%s sets env %s (%s)" % (origin, key, kind))
    return out


def _truthy(value: object) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "on")
    return bool(value)


def findings_for_settings(raw: str, origin: str) -> list:
    """Return human-readable findings for one settings document."""
    if "disableAllHooks" not in raw and "enabledPlugins" not in raw and '"env"' not in raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        if "disableAllHooks" in raw:
            return ["%s mentions disableAllHooks but is not valid JSON" % origin]
        if '"env"' in raw:
            return ["%s has an env block but is not valid JSON" % origin]
        return []
    if not isinstance(data, dict):
        return []
    out = []
    if "disableAllHooks" in data and _truthy(data["disableAllHooks"]):
        out.append("%s sets disableAllHooks" % origin)
    plugins = data.get("enabledPlugins")
    if isinstance(plugins, dict):
        for name in ENFORCING_PLUGINS:
            if name in plugins and not _truthy(plugins[name]):
                out.append("%s disables enforcing plugin %s" % (origin, name))
    out.extend(env_findings(data.get("env"), origin))
    return out


def _read(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def project_findings(start: str) -> list:
    """Walk from start up to / checking <dir>/.claude/settings{,.local}.json."""
    out = []
    seen = set()
    d = os.path.abspath(start or "/")
    while True:
        real = os.path.realpath(d)
        if real not in seen:
            seen.add(real)
            for name in SETTINGS_NAMES:
                p = os.path.join(d, ".claude", name)
                raw = _read(p)
                if raw is not None:
                    out.extend(findings_for_settings(raw, p))
        parent = os.path.dirname(d)
        if parent == d:
            return out
        d = parent


def _ps(pid: int):
    # -ww: never truncate args. Linux ps cuts its output at $COLUMNS even when it writes to a
    # pipe, which hid a flag that sits late in a long command line.
    try:
        res = subprocess.run(
            ["/bin/ps", "-ww", "-o", "ppid=", "-o", "args=", "-p", str(pid)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            universal_newlines=True, timeout=3, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    line = res.stdout.strip()
    if not line:
        return None
    ppid, _, args = line.partition(" ")
    try:
        return int(ppid), args.strip()
    except ValueError:
        return None


def _flag_values(tokens: list, flag: str) -> list:
    vals = []
    for i, tok in enumerate(tokens):
        if tok == flag and i + 1 < len(tokens):
            vals.append(tokens[i + 1])
        elif tok.startswith(flag + "="):
            vals.append(tok[len(flag) + 1:])
    return vals


def _settings_values(tokens: list) -> list:
    """One entry per --settings flag: the argument text re-joined from the
    token after the flag (or after `=`) to the end of argv; None if no value."""
    out = []
    for i, tok in enumerate(tokens):
        if tok == "--settings":
            out.append(" ".join(tokens[i + 1:]) if i + 1 < len(tokens) else None)
        elif tok.startswith("--settings="):
            out.append(" ".join([tok[len("--settings="):]] + tokens[i + 1:]))
    return out


def argv_findings(args: str, cwd: str) -> list:
    """Findings from one process's argument string."""
    tokens = args.split()
    out = []
    for val in _flag_values(tokens, "--setting-sources"):
        sources = {s.strip() for s in val.split(",") if s.strip()}
        if "user" not in sources:
            out.append("--setting-sources %s omits user (drops user-enabled plugins)" % val)
    for val in _settings_values(tokens):
        if not val or not val.strip():
            out.append("--settings given without a value; cannot verify it")
            continue
        if val.lstrip().startswith("{"):
            # ps loses quoting; a JSON value may be split across tokens, and
            # other arguments follow it. The text is re-joined from the
            # --settings token itself ([Gemini SEC-2]: never a text search,
            # which an earlier argument with the same text could mis-slice).
            tail = val.lstrip()
            try:
                obj, _ = json.JSONDecoder().raw_decode(tail)
                found = findings_for_settings(json.dumps(obj), "--settings (inline JSON)")
            except ValueError:
                found = []
                if "disableAllHooks" in tail:
                    found.append("--settings inline JSON mentions disableAllHooks")
                if '"env"' in tail:
                    found.append("--settings inline JSON has an env block that could not be parsed")
                if not found:
                    found.append("--settings inline JSON could not be parsed; cannot verify it")
            out.extend(found)
        else:
            first = val.split()[0]
            path = first if os.path.isabs(first) else os.path.join(cwd or "/", first)
            raw = _read(path)
            if raw is not None:
                out.extend(findings_for_settings(raw, "--settings %s" % path))
            else:
                # [Gemini SEC-1] a launcher can unlink the file right after
                # Claude starts; what cannot be read cannot be verified.
                out.append("--settings file %s unreadable; cannot verify it" % path)
    return out


def ancestor_findings(cwd: str) -> list:
    out = []
    pid = os.getppid()
    for _ in range(MAX_ANCESTORS):
        if pid <= 1:
            break
        info = _ps(pid)
        if info is None:
            break
        ppid, args = info
        if "--settings" in args or "--setting-sources" in args:
            out.extend(argv_findings(args, cwd))
        pid = ppid
    return out


def collect(payload: dict) -> list:
    cwd = payload.get("cwd") or os.getcwd()
    found = project_findings(cwd)
    proj = os.environ.get("CLAUDE_PROJECT_DIR")
    if proj and os.path.abspath(proj) != os.path.abspath(cwd):
        found.extend(project_findings(proj))
    found.extend(ancestor_findings(cwd))
    # de-duplicate, keep order
    seen = set()
    return [f for f in found if not (f in seen or seen.add(f))]


def _message(found: list) -> str:
    return (
        "DISABLE-ALL-HOOKS TRIPWIRE: plugin governance hooks are switched off "
        "in this session, so tool calls are refused.\n- " + "\n- ".join(found) +
        "\nAsk the operator to remove the setting (or relaunch without the flag). "
        "Read-only tools (Read/Glob/Grep) still work."
    )


def respond(payload: dict, found: list) -> dict:
    event = payload.get("hook_event_name", "")
    if not found:
        return {}
    if event == "PreToolUse":
        if payload.get("tool_name") in READ_ONLY_TOOLS:
            return {}
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": _message(found),
        }}
    if event in ("SessionStart", "UserPromptSubmit"):
        return {"hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": _message(found),
        }}
    return {}


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except ValueError:
        payload = {}
    try:
        out = respond(payload, collect(payload))
    except Exception as exc:  # fail closed
        if payload.get("hook_event_name") == "PreToolUse" and \
                payload.get("tool_name") not in READ_ONLY_TOOLS:
            out = {"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason":
                    "DISABLE-ALL-HOOKS TRIPWIRE failed closed: %s: %s"
                    % (type(exc).__name__, exc),
            }}
        else:
            out = {}
    if out:
        sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
