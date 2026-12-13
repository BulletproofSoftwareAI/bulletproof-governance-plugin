#!/usr/bin/env python3
"""PostToolUse hook: advisory nudge to record a ruling after AskUserQuestion.

WHY. Every AskUserQuestion the user answers is a settled decision. Settled decisions
that are not written down get re-litigated in a later session. A decision log (for
example `memory_store` with type=decision) already exists; what is missing is the
prompt to use it at the moment the ruling lands. This hook is that prompt.

It NEVER blocks. It emits `hookSpecificOutput.additionalContext` only.

LITERAL TEMPLATE ONLY. No substring of the question, the options or the answer is
ever interpolated into the emitted text. The only per-call substitution is the
hook-computed integer count of questions. The question and answers are the user's;
neither belongs in a hook's output stream. The two configurable strings below come
from a file the operator controls, never from the payload.

SCOPE. Main session only (skipped when the payload carries `agent_id`: a subagent has
no standing to log the user's rulings). Kill switch DECISION_NUDGE_DISABLED=1.
DECISION_NUDGE_SKIP_HEADLESS=1 for parity with the other headless switches.

A JSONL row per firing goes to ~/.claude/state/decision-nudge/<day>.jsonl (0700 dir,
0600 file; DECISION_NUDGE_STATE=<dir> overrides) so the fire rate can be measured;
rows older than 30 days are pruned. The row holds a timestamp, the session id (when
it has a safe shape) and the question count; no question text.

Configuration: `memory-guards.json` beside this script, or MEMORY_GUARDS_CONFIG=<path>
(see examples/memory-guards.example.json). Keys read here, both optional and wording
only:
    operator_name          who answered (default "The user")
    decision_record_hint   how to record a decision (default names memory_store)

Pure stdlib, Python 3.9+. Fails open on everything.
"""
import datetime
import json
import os
import re
import sys
from pathlib import Path

DISABLED_VAR = "DECISION_NUDGE_DISABLED"
SKIP_HEADLESS_VAR = "DECISION_NUDGE_SKIP_HEADLESS"
STATE_OVERRIDE_VAR = "DECISION_NUDGE_STATE"
CONFIG_VAR = "MEMORY_GUARDS_CONFIG"
MAX_EMIT_CHARS = 400
MAX_CONFIG_STR = 120
LOG_RETENTION_DAYS = 30
SESSION_RE = re.compile(r"\A[A-Za-z0-9_-]{8,64}\Z")

_DEFAULTS = {
    "operator_name": "The user",
    "decision_record_hint": "memory_store with type=decision (or your decision log)",
}

TEMPLATE = (
    "[decision-log] {who} answered {n} question(s). If any answer settles an option "
    "(architecture, scope, naming, infrastructure, priority), record it now with "
    "{how}: chosen, options considered, reasoning, date. Unrecorded rulings get "
    "re-litigated next session. Advisory; proceeding."
)


def load_config() -> dict:
    cfg = dict(_DEFAULTS)
    path = os.environ.get(CONFIG_VAR) or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "memory-guards.json")
    try:
        with open(path, encoding="utf-8") as fh:
            over = json.load(fh)
    except (OSError, ValueError):
        return cfg
    if isinstance(over, dict):
        for k in cfg:
            v = over.get(k)
            if isinstance(v, str) and v.strip():
                cfg[k] = " ".join(v.split())[:MAX_CONFIG_STR]
    return cfg


def state_dir() -> Path:
    override = os.environ.get(STATE_OVERRIDE_VAR)
    if override:
        return Path(override)
    return Path.home() / ".claude" / "state" / "decision-nudge"


def _prune(directory: Path) -> None:
    try:
        cutoff = datetime.date.today() - datetime.timedelta(days=LOG_RETENTION_DAYS)
        for p in directory.glob("*.jsonl"):
            try:
                if datetime.date.fromisoformat(p.stem) < cutoff:
                    p.unlink()
            except Exception:
                continue
    except Exception:
        return


def log_row(record: dict) -> None:
    try:
        directory = state_dir()
        old_umask = os.umask(0o077)
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
            day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
            path = directory / f"{day}.jsonl"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(record) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(path, 0o600)
        finally:
            os.umask(old_umask)
        _prune(directory)
    except Exception:
        return


def render(n: int, cfg: dict):
    try:
        return TEMPLATE.format(n=int(n), who=cfg["operator_name"],
                               how=cfg["decision_record_hint"])[:MAX_EMIT_CHARS]
    except Exception:
        return None


def main() -> None:
    if os.environ.get(DISABLED_VAR) == "1" or os.environ.get(SKIP_HEADLESS_VAR) == "1":
        return
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            return
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return
    except Exception:
        return
    try:
        if payload.get("agent_id"):
            return
        if (payload.get("tool_name") or "") != "AskUserQuestion":
            return
        tool_input = payload.get("tool_input") or {}
        questions = tool_input.get("questions") if isinstance(tool_input, dict) else None
        n = len(questions) if isinstance(questions, list) and questions else 1
        text = render(n, load_config())
        if not text:
            return
        session_id = str(payload.get("session_id") or "")
        log_row({
            "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session_id": session_id if SESSION_RE.match(session_id) else None,
            "questions": n,
        })
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": text,
            }
        }))
    except Exception:
        return


if __name__ == "__main__":
    main()
