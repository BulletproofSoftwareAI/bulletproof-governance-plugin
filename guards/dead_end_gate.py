#!/usr/bin/env python3
"""Stop hook: forbid dead-end turns. If work remains, the operator gets CHOICES.

the no-dead-end rule ("NEVER End at a Dead End -- Always Offer Next Steps").
Its sibling gate, open_ended_question_gate.py, only fires on turns that END IN
A QUESTION. It is structurally blind to a turn that stops while work remains
and offers the operator nothing to choose from.

In the case that motivated this gate, both offending turns asked NOTHING. One was a status report, one was an
evidence-only turn produced to satisfy the completion-claim gate. Neither
contained a question mark, so the question gate passed them, and both left
the operator at a dead end. This gate closes that hole.

Behavior:
  - Establishes that WORK REMAINS via either signal:
      A. The most recent TodoWrite in the session still has pending or
         in_progress items, AND this turn did substantive work (>=1 tool use).
      B. The final assistant message says so in its own voice -- "still needs",
         "not yet done", "next steps", "open items", "deferred", etc.
  - If work remains and the turn offered NO selectable next step (no
    AskUserQuestion call, no enumerated option list of >= 2 entries) -> block.
  - Code fences, inline code and markdown table rows are stripped before the
    language scan, so a "TODO" inside a sample never trips it.
  - Sidechain (subagent) entries are ignored -- a subagent's remaining work is
    for the parent agent to report, not for this gate.
  - Fires at most once per turn chain and can never loop. Fails OPEN on any
    error.

OI-18 -- CONTINUATION TURNS. This gate does not return early on
`stop_hook_active`. That flag is a bare boolean: it says "some Stop hook blocked
earlier in this chain", not "THIS gate blocked". Returning early on it would make
every turn the completion-claim gate blocked automatically exempt from this one --
the two gates would suppress each other in exactly the case that matters: an
evidence-only turn written to satisfy the completion-claim gate that ends with
work still open.

The fix reads the transcript rather than guessing. Claude Code injects a
blocked hook's reason back as a real `user` message whose text begins
"Stop hook feedback:" (observed shape in a real transcript). So the
gate walks back to the last GENUINE user message and asks: did any feedback
message in this chain carry OUR signature? If yes -> pass, the one-block budget
is spent and a loop is impossible. If a DIFFERENT gate fired -> evaluate.

Per OI-10 the new pathway ships in SHADOW: on a continuation turn it computes
its verdict and logs it, and blocks only when DEAD_END_GATE_CONTINUATION_MODE
is exactly "live". Nothing about the original (non-continuation) pathway
changes -- that stays live. Shadow also makes the residual loop risk moot while
the fire rate is being measured: if a chain's feedback message were ever absent
from the transcript when we run, we would re-evaluate, and in shadow that
cannot produce a second block.

Output contract (Stop hook): {"decision":"block","reason":...} to force
re-engagement, or {} to pass through.
"""

import datetime
import json
import os
import random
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

# Performance guard -- Stop hooks run on every turn. Same ceiling as the
# sibling gates in this directory.
MAX_TRANSCRIPT_BYTES = 10 * 1024 * 1024

ASK_TOOLS = {"AskUserQuestion", "mcp__AskUserQuestion__AskUserQuestion", MSG["ask_tool"]}

# --- OI-18 continuation machinery ----------------------------------------
# The first words of THIS gate's own block reason. stop_chain.own_block_in_chain
# uses it to answer "was that block mine?" — see that module for the mechanism.
OWN_SIGNATURES = ["DEAD END. You are ending the turn"]

CONTINUATION_MODE_VAR = "DEAD_END_GATE_CONTINUATION_MODE"
SHADOW_RETENTION_DAYS = 30
PRUNE_ODDS = 50  # 1-in-50 invocations; never a blocking sweep

# Set in main() once we know this is a continuation turn. None on an ordinary
# turn, which keeps the original pathway completely unlogged and unchanged.
CONTINUATION_CTX = None

# Same shape the sibling gate accepts as the no-tool fallback form: at least
# two numbered/lettered entries.
OPTION_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\(?\d{1,2}[.)\]]|\(?[a-dA-D][.)\]])\s+\S",
)

# Voice-of-the-assistant tells that work is NOT finished. Curated
# for precision: each phrase asserts an incomplete state rather than merely
# mentioning one. A false positive costs one extra turn carrying options --
# cheap. A false negative is the dead end this gate exists to stop.
OPEN_WORK_RE = re.compile(
    r"(?:"
    r"remaining\s+(?:task|work|item|step|piece|finding|issue)"
    r"|(?:task|item|step|finding|issue)s?\s+remain"
    r"|still\s+(?:needs?|need\s+to|to\s+do|outstanding|pending|remaining|open)"
    # "closed" is included so a turn ending on "<item> is not closed" counts as
    # open work.
    r"|not\s+(?:yet\s+)?(?:done|complete|completed|implemented|fixed|wired|verified|tested|deployed|closed)"
    r"|(?:isn't|aren't|hasn't|haven't|is\s+not|are\s+not)\s+(?:yet\s+)?(?:done|complete|completed|implemented|fixed|wired|verified|tested|deployed|closed)"
    r"|next\s+steps?\b"
    r"|open\s+(?:item|question|task|finding|issue)s?"
    r"|left\s+to\s+do"
    r"|yet\s+to\s+be\b"
    r"|would\s+(?:still\s+)?need"
    r"|partially\s+(?:done|complete|completed|implemented)"
    r"|blocked\s+on\b"
    r"|deferred\b"
    r"|follow[-\s]?ups?\b"
    r"|\bTODO\b"
    r"|out\s+of\s+scope\s+for\s+(?:now|this)"
    r"|in\s+a\s+(?:follow[-\s]?up|later|future)\s+(?:pass|session|turn|phase)"
    r")",
    re.IGNORECASE,
)

# Tool uses that mean this turn actually DID something, as opposed to answering
# a question. Used only to qualify the TodoWrite signal.
SUBSTANTIVE_TOOL_RE = re.compile(
    r"(?:^|__)(?:Edit|MultiEdit|Write|NotebookEdit|Bash|BashOutput|Task|Agent|"
    r"Workflow|Artifact|SendMessage)$"
)


def emit_pass() -> None:
    print("{}")
    sys.exit(0)


def emit_block(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    sys.exit(0)


# --- shadow-mode machinery (OI-10), same shape as orchestrator_route.py ---

def shadow_dir() -> Path:
    return Path.home() / ".claude" / "state" / "dead-end-shadow"


def _prune(directory: Path) -> None:
    """Opportunistic 30-day retention sweep. Best-effort, never blocks."""
    try:
        if random.randrange(PRUNE_ODDS) != 0:
            return
        cutoff = datetime.date.today() - datetime.timedelta(days=SHADOW_RETENTION_DAYS)
        for p in directory.glob("*.jsonl"):
            try:
                if datetime.date.fromisoformat(p.stem) < cutoff:
                    p.unlink()
            except Exception:
                continue
    except Exception:
        return


def shadow_log(record: dict) -> None:
    """Append one JSONL row, 0700 dir / 0600 file under an explicit umask.

    The ambient umask here is 022, which would leave these world-readable. The
    rows quote a line of the operator's session, so they must not be.
    """
    try:
        directory = shadow_dir()
        old_umask = os.umask(0o077)
        try:
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
            day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
            path = directory / f"{day}.jsonl"
            line = json.dumps(record, ensure_ascii=False) + "\n"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(path, 0o600)
        finally:
            os.umask(old_umask)
        _prune(directory)
    except Exception:
        return  # the log must never be why a turn fails


def continuation_mode() -> str:
    """"live" only on an exact match. Anything else, a typo included, is shadow."""
    mode = (os.environ.get(CONTINUATION_MODE_VAR) or "").strip().lower()
    return "live" if mode == "live" else "shadow"


def log_continuation(outcome: str, signal=None, detail: str = "") -> None:
    """One row per continuation turn EVALUATED -- pass rows included.

    The pass rows are the denominator. A fire rate needs both halves, and OI-10
    says this pathway is judged on measured rate before it blocks anything.
    """
    if CONTINUATION_CTX is None:
        return
    record = dict(CONTINUATION_CTX)
    record.update({
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mode": continuation_mode(),
        "outcome": outcome,
        "would_block": outcome == "would_block",
        "signal": signal,
        "detail_head": detail[:200],
    })
    shadow_log(record)


def finish_pass(outcome: str) -> None:
    """emit_pass, but records why on a continuation turn."""
    log_continuation(outcome)
    emit_pass()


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
            entry = json.loads(line)
        except Exception:
            continue
        # A subagent's leftovers are for the parent agent to report.
        if isinstance(entry, dict) and entry.get("isSidechain"):
            continue
        out.append(entry)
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
    """Strip everything an open-work phrase can hide in without being a claim.

    Delegates to the shared text_masking module (see its docstring for the
    false-positive class). The quote-stripping matters most here: a turn
    QUOTING or REFUTING an open-work phrase is not claiming one. Someone
    else's words are not this turn's claim.
    """
    return strip_markdown_noncontent(text)


def slice_current_turn(entries):
    """Everything after the last real user message (not a tool_result carrier)."""
    start = 0
    for i in range(len(entries) - 1, -1, -1):
        if role_of(entries[i]) != "user":
            continue
        blocks = content_of(entries[i])
        if any(isinstance(b, dict) and b.get("type") == "tool_result" for b in blocks):
            continue
        start = i + 1
        break
    return entries[start:]


def latest_todo_state(entries):
    """Statuses from the most recent TodoWrite call anywhere in the session."""
    for entry in reversed(entries):
        for block in content_of(entry):
            if not isinstance(block, dict):
                continue
            if block.get("type") != "tool_use":
                continue
            if block.get("name") != "TodoWrite":
                continue
            todos = (block.get("input") or {}).get("todos")
            if isinstance(todos, list):
                return [
                    (t.get("status") or "", t.get("content") or t.get("activeForm") or "")
                    for t in todos
                    if isinstance(t, dict)
                ]
    return []


def final_assistant_text(turn) -> str:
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
            return joined
    return ""


def main() -> None:
    # Unattended runs (headless agents, e.g. over SSH) cannot answer AskUserQuestion.
    # Set per-process by the headless launcher, never in settings.json.
    if os.environ.get("DEAD_END_GATE_SKIP_HEADLESS") == "1":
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

    # Shared masking unavailable -> fail OPEN rather than scan unmasked text and
    # block on quoted prose. A missed dead end is a nag; a wrong block is friction.
    if strip_markdown_noncontent is None:
        emit_pass()

    entries = read_entries(data.get("transcript_path", ""))
    if not entries:
        emit_pass()

    # OI-18. `stop_hook_active` means SOME gate blocked, not that WE did. One
    # block per turn chain is still the whole budget -- but the budget is ours,
    # and another gate spending its own does not spend ours.
    continuation = bool(data.get("stop_hook_active"))
    if continuation:
        # No shared walk -> we cannot tell whose block it was, so assume ours
        # and keep the pre-OI-18 behaviour. Fails toward a missed nag, never
        # toward a loop.
        if own_block_in_chain is None or own_block_in_chain(entries, OWN_SIGNATURES):
            emit_pass()  # already fired in this chain; never loop
        global CONTINUATION_CTX
        CONTINUATION_CTX = {
            "session_id": data.get("session_id", "unknown"),
            "hook": "dead_end_gate",
            "path": "continuation",
        }

    turn = slice_current_turn(entries)
    if not turn:
        finish_pass("no_turn")

    # Already gave the operator something to select? Then there is no dead end.
    used_substantive_tool = False
    for entry in turn:
        for block in content_of(entry):
            if not isinstance(block, dict) or block.get("type") != "tool_use":
                continue
            name = block.get("name") or ""
            if name in ASK_TOOLS:
                finish_pass("asked")
            if SUBSTANTIVE_TOOL_RE.search(name):
                used_substantive_tool = True

    final_text = final_assistant_text(turn)
    if not final_text.strip():
        finish_pass("no_final_text")

    body = strip_code_blocks(final_text)

    # The enumerated-list fallback form, same as the choices rule allows.
    if len([ln for ln in body.splitlines() if OPTION_LINE_RE.match(ln)]) >= 2:
        finish_pass("option_list")

    # --- Does work remain? ---
    open_todos = [
        (status, text)
        for status, text in latest_todo_state(entries)
        if status in ("pending", "in_progress")
    ]

    marker = OPEN_WORK_RE.search(body)
    signal = None
    detail = ""

    if marker:
        signal = "your own closing message"
        line = next(
            (ln.strip() for ln in body.splitlines() if OPEN_WORK_RE.search(ln)),
            marker.group(0),
        )
        detail = f'It says: "{line[:300]}"'
    elif open_todos and used_substantive_tool:
        signal = "the todo list"
        listed = "\n".join(f"  - [{s}] {t[:120]}" for s, t in open_todos[:6])
        detail = f"Still open:\n{listed}"

    if not signal:
        finish_pass("no_open_work")

    # OI-10: the continuation pathway logs its verdict and blocks only once
    # DEAD_END_GATE_CONTINUATION_MODE is exactly "live". The original pathway
    # is untouched and still blocks.
    if continuation:
        log_continuation("would_block", signal=signal, detail=detail)
        if continuation_mode() != "live":
            emit_pass()

    emit_block(
        "DEAD END. You are ending the turn with work still outstanding and "
        f"nothing for {MSG['operator_name']} to select. {MSG['dead_end_rule'][:1].upper()}"
        f"{MSG['dead_end_rule'][1:]} forbids this.\n\n"
        f"Work remains according to {signal}.\n{detail}\n\n"
        "Note that the open-ended-question gate did not catch this because you did "
        "not ask a question -- that is exactly the hole this gate exists to close. "
        "Satisfying another gate (including a completion-claim gate) does NOT "
        f"discharge your obligation to hand {MSG['operator_name']} the next decision.\n\n"
        "Do this now:\n"
        "1. Anything on that list you could simply DO, do it -- options are for "
        f"decisions that belong to {MSG['operator_name']}, not for work you are avoiding.\n"
        f"2. Then call {MSG['ask_tool']} with 2-4 concrete next-step options, "
        "recommended FIRST and labelled '(Recommended)', each with its "
        f"trade-off. Draw from: {MSG['next_step_options']}. 'Stop here' may be AN "
        "option, never the only one, and never the recommendation while work remains.\n\n"
        "If every task really is complete and verified, say so plainly WITH "
        "EVIDENCE and drop the language that says otherwise."
    )


if __name__ == "__main__":
    main()
