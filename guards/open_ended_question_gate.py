#!/usr/bin/env python3
"""Stop hook: forbid open-ended questions to the operator. Decisions must be CHOICES.

Some operators do not want to be asked open-ended questions. When Claude needs a
decision, it must present a concrete list of options they can SELECT from -- via the
AskUserQuestion tool, or (only if that tool is unavailable) a clearly
enumerated option list in the message itself. Never "what do you want to do?",
never "how should I proceed?", never "should I X?" on its own.

An instruction-file rule alone kept being ignored, which is why
this gate exists: the rule is now mechanical, not advisory.

Behavior:
  - Looks at the FINAL assistant text of the turn (last few non-empty lines,
    which is where a question to the user actually lands).
  - If that tail asks a question AND no AskUserQuestion tool call was made
    since the last user message AND the message carries no enumerated option
    list (>= 2 numbered/lettered/bulleted-with-label choices) -> block.
  - Questions inside fenced code blocks are ignored.
  - Honors stop_hook_active (never loops). Fails OPEN on any error.

Output contract (Stop hook): {"decision":"block","reason":...} to force
re-engagement, or {} to pass through.
"""

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# Bundled layout keeps the shared stop-chain walk in _vendor/ (owned by the
# validation-gate project); an installed flat layout has it beside this file.
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "_vendor"))
try:
    from text_masking import strip_markdown_noncontent
except Exception:  # module missing/broken -> fail OPEN, never crash a turn
    strip_markdown_noncontent = None
try:
    from stop_chain import own_block_in_chain
except Exception:  # shared walk missing -> treat every chain as already spent
    own_block_in_chain = None

# Substring unique to THIS gate's block reason, so a sibling's block does not
# spend our one-block budget (OI-18). Measured: the bare stop_hook_active return
# was hiding 11 open-ended questions across 467 real continuation turns.
# --- Operator-facing wording (configurable) --------------------------------
# The rule this gate enforces is generic; the words it uses to explain a block are
# not. They come from a JSON file, by default ``stop-gates.json`` beside this script
# (root-owned when installed in hardened mode; see guards/README.md), or the path in
# STOP_GATES_CONFIG. Every key is optional and only changes message text, never the
# verdict. Missing or unreadable config -> the neutral defaults below.
_MSG_DEFAULTS = {
    "operator_name": "the user",
    "ask_tool": "AskUserQuestion",
    "dead_end_rule": "the no-dead-end rule in your instructions",
    "open_ended_rule": "the choices-not-questions rule in your instructions",
    "next_step_options": ("continue the next open task / fix or verify what you just "
                          "flagged / start a new session (say why) / stop here and park it"),
    "context_hint": "cite any relevant reference document first",
}


def _load_messages() -> dict:
    cfg = dict(_MSG_DEFAULTS)
    path = os.environ.get("STOP_GATES_CONFIG") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "stop-gates.json")
    try:
        with open(path, encoding="utf-8") as fh:
            over = json.load(fh)
    except (OSError, ValueError):
        return cfg
    if isinstance(over, dict):
        for k, v in over.items():
            if k in cfg and isinstance(v, str) and v.strip():
                cfg[k] = v.strip()
    return cfg


MSG = _load_messages()

# Must match the start of this gate's block reason below (operator-name independent).
OWN_SIGNATURES = ["You ended the turn by asking " + MSG["operator_name"]
                  + " an open-ended question"]

# How many trailing non-empty lines of the final message count as "the ask".
TAIL_LINES = 4

# Performance guard -- Stop hooks run on every turn. Same ceiling as the
# sibling gates in this directory.
MAX_TRANSCRIPT_BYTES = 10 * 1024 * 1024

ASK_TOOLS = {"AskUserQuestion", "mcp__AskUserQuestion__AskUserQuestion", MSG["ask_tool"]}

# An enumerated option list: "1." / "1)" / "a)" / "- **Option" style, needing
# at least two entries to count as a real choice set.
OPTION_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\(?\d{1,2}[.)\]]|\(?[a-dA-D][.)\]])\s+\S",
)

# Questions that are NOT decision requests directed at the operator. Blocking these
# would be noise, so they pass. Kept deliberately narrow.
BENIGN_RE = re.compile(
    r"(why (does|did|is|was)|what (does|did) (this|that|it)|"
    r"how (does|did) (this|that|it)|\?\"|\?')",
    re.IGNORECASE,
)


def emit_pass() -> None:
    print("{}")
    sys.exit(0)


def emit_block(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    sys.exit(0)


def read_entries(transcript_path: str):
    """Yield parsed JSONL entries from the transcript, oldest first."""
    if not transcript_path or not Path(transcript_path).exists():
        return []
    try:
        if Path(transcript_path).stat().st_size > MAX_TRANSCRIPT_BYTES:
            return []
        lines = Path(transcript_path).read_text(errors="ignore").splitlines()
    except Exception:
        return []
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except Exception:
            continue
    return out


def role_of(entry):
    msg = entry.get("message")
    if isinstance(msg, dict) and msg.get("role"):
        return msg.get("role")
    return entry.get("type") or ""


def content_of(entry):
    msg = entry.get("message")
    if isinstance(msg, dict):
        c = msg.get("content")
        if isinstance(c, list):
            return c
        if isinstance(c, str):
            return [{"type": "text", "text": c}]
    return []


def strip_code_blocks(text: str) -> str:
    """Strip everything a '?' can hide in without being a question to the operator.

    Fenced blocks and inline code spans are sample text, not questions. Markdown
    table rows are dropped entirely: a cell reading `?` (documenting a test case,
    a regex, a keyboard key) is not a question.

    Delegates to the shared text_masking module, which also strips quoted spans --
    so a QUOTED question ('the user asked "what now?"') does not trip it.
    Blockquote lines are dropped for the same reason.
    """
    return strip_markdown_noncontent(text)


def main() -> None:
    # Unattended runs (headless agents, e.g. over SSH) cannot answer AskUserQuestion.
    # Set per-process by the headless launcher, never in settings.json.
    if os.environ.get("OPEN_ENDED_QUESTION_GATE_SKIP_HEADLESS") == "1":
        emit_pass()
    try:
        raw = sys.stdin.read()
    except Exception:
        emit_pass()
    if not raw.strip():
        emit_pass()
    try:
        data = json.loads(raw)
    except Exception:
        emit_pass()

    # Shared masking unavailable -> fail OPEN rather than scan unmasked text.
    if strip_markdown_noncontent is None:
        emit_pass()

    entries = read_entries(data.get("transcript_path", ""))
    if not entries:
        emit_pass()

    # Never loop -- but the budget is OURS. stop_hook_active only says some gate
    # blocked in this chain; own_block_in_chain says whether it was us (OI-18).
    if data.get("stop_hook_active"):
        if own_block_in_chain is None or own_block_in_chain(entries, OWN_SIGNATURES):
            emit_pass()

    # Slice to the CURRENT turn: everything after the last user message that
    # isn't a tool_result carrier.
    start = 0
    for i in range(len(entries) - 1, -1, -1):
        if role_of(entries[i]) != "user":
            continue
        blocks = content_of(entries[i])
        if any(isinstance(b, dict) and b.get("type") == "tool_result" for b in blocks):
            continue
        start = i + 1
        break
    turn = entries[start:]
    if not turn:
        emit_pass()

    # Did we already give the operator selectable options this turn?
    for entry in turn:
        for block in content_of(entry):
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use" and block.get("name") in ASK_TOOLS:
                emit_pass()

    # Final assistant text of the turn.
    final_text = ""
    for entry in reversed(turn):
        if role_of(entry) != "assistant":
            continue
        texts = [
            b.get("text", "")
            for b in content_of(entry)
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        joined = "\n".join(t for t in texts if t)
        if joined.strip():
            final_text = joined
            break
    if not final_text.strip():
        emit_pass()

    body = strip_code_blocks(final_text)

    # An enumerated option list in the message satisfies the choices rule's
    # fallback form, so it passes even without the tool.
    option_lines = [ln for ln in body.splitlines() if OPTION_LINE_RE.match(ln)]
    if len(option_lines) >= 2:
        emit_pass()

    lines = [ln for ln in body.splitlines() if ln.strip()]
    tail = "\n".join(lines[-TAIL_LINES:])
    if "?" not in tail:
        emit_pass()
    if BENIGN_RE.search(tail):
        emit_pass()

    emit_block(
        f"You ended the turn by asking {MSG['operator_name']} an open-ended question. "
        f"{MSG['open_ended_rule'][:1].upper()}{MSG['open_ended_rule'][1:]} says decisions "
        "are requested as CHOICES that can be selected, not as open questions.\n\n"
        "The question you asked:\n"
        f"{tail.strip()[:600]}\n\n"
        f"Redo it: call the {MSG['ask_tool']} tool with 2-4 concrete, mutually "
        "exclusive options, each with its trade-off in the description, and put "
        "your recommended option FIRST labelled '(Recommended)'. "
        f"{MSG['context_hint'][:1].upper()}{MSG['context_hint'][1:]}, so the context is "
        f"there before choosing. If {MSG['ask_tool']} is genuinely unavailable, "
        "present a numbered option list instead.\n\n"
        "If you were not actually asking for a decision, restate the sentence "
        "as a statement and finish."
    )


if __name__ == "__main__":
    main()
