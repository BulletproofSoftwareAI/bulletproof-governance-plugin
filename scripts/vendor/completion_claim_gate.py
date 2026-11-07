#!/usr/bin/env python3
"""Stop hook: Verifier-backed completion claim gate.

Scans the final assistant message for completion language. If matched,
routes the claim to a local Ollama model (qwen3.6:35b-a3b) for adversarial
verification. The verifier is asked to DISPROVE the claim — to find
evidence it lacks user-observable proof.

Backend: local Ollama, to (a) eliminate gemini-cli quota
lockouts and timeout-fail-open behavior, and (b) reserve Gemini quota for
qa-review adversarial code review and conductor tasks. The model is set by
OLLAMA_VERIFIER_MODEL (default below); a thinking model runs with its
thinking mode disabled via think=False.

On FAIL:
  - Logs verdict to ~/.claude/state/gemini_verdicts/completion/
  - Fires Telegram alert
  - Returns {"decision": "block", "reason": "<verifier's refutation>"} so
    the model is forced to re-engage and produce evidence.

On PASS or no-match: silent {} return.

Enforces the rule that a completion claim must come with user-observable evidence.
"""

from __future__ import annotations
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# Harness telemetry (F1 Task 3). Gate decisions have NO emitter today, so the
# utilization report cannot tell "this gate never fires" from "this gate is
# uninstrumented". One event per verdict closes that gap.
#
# The import is guarded and the fallback is a no-op on purpose: this file is a live
# governance hook, and a missing, moved, or broken harness must never stop completion
# claims being checked. Same fire-and-forget contract as emit() itself.
# [emit.py] Harness modules and the Telegram notifier are
# resolved ONLY from the root-owned vendored copies next to this file. The
# old path ~/.claude/scripts/harness and notify-telegram.sh are alice-
# writable, and notify-telegram.sh ran synchronously before the block.
_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_vendor")
try:
    sys.path.insert(0, os.path.join(_VENDOR, "harness"))
    from emit import emit as _emit_event
except Exception:  # pragma: no cover - defensive; telemetry is never load-bearing
    def _emit_event(*_args, **_kwargs) -> None:
        return None

VERDICT_DIR = Path.home() / ".claude" / "state" / "gemini_verdicts" / "completion"
VERDICT_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
os.chmod(VERDICT_DIR, 0o700)
LOG_FILE = Path.home() / ".claude" / "state" / "gemini_verdicts" / "completion_gate.log"
NOTIFY_SCRIPT = Path(_VENDOR) / "notify_shim.py"
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/generate")
# Verifier model. The parse logic below (think=False, the fence-strip, the think-tag
# strip) is written for a thinking model that may fence its JSON. Choose a model by
# measuring it on the real prompt: a model too small for it produces parse errors and
# FAILs whose stated reason is copied from this prompt's own FAIL-criteria list.
OLLAMA_MODEL = os.environ.get("OLLAMA_VERIFIER_MODEL", "gemma4:26b-32k")
# 60s. Ollama serializes text generation on a single slot unless
# OLLAMA_NUM_PARALLEL is set; when another workload holds that slot, verifier
# calls queue, and a 20s ceiling trips. With more
# parallel slots a warm call is ~2s -- but a ceiling that only holds while
# nothing else is running is not a ceiling. 60s absorbs transient queueing
# without masking a real outage.
OLLAMA_TIMEOUT_S = int(os.environ.get("OLLAMA_VERIFIER_TIMEOUT_S", "60"))

# Fail CLOSED when the local verifier is unreachable.
#
# If an ERROR verdict -- Ollama down, or timed out, for example while the single
# generation slot is saturated -- fell through to pass-through, a completion claim
# would ship UNVERIFIED and nothing would say so. This gate already fails closed
# when the *Gemini confirmer* is unavailable ("preserves the gate's strength rather
# than failing open"), and the local verifier is the PRIMARY judge, so it must not
# get the weaker treatment of the two.
#
# A verifier that cannot answer is not evidence that the claim is sound. Blocking
# asks for evidence, which the operator can always satisfy directly; failing open
# silently records an unverified claim as verified.
#
# Revert with: export COMPLETION_GATE_FAIL_CLOSED=0
FAIL_CLOSED_ON_VERIFIER_ERROR = os.environ.get(
    "COMPLETION_GATE_FAIL_CLOSED", "1"
).lower() not in ("0", "false", "no", "off")
OLLAMA_KEEP_ALIVE = os.environ.get("OLLAMA_VERIFIER_KEEP_ALIVE", "24h")

# --- HOOK TIMEOUT UNITS ARE SECONDS. READ THIS BEFORE "FIXING" A FAIL-OPEN.
#
# Do not add a runtime deadline here on the theory that this gate's child
# timeouts (Ollama + agy) exceed the timeout on its settings.json entry read as
# milliseconds. A killed Stop hook does emit nothing, which means PASS, but
# `timeout` is in SECONDS.
#
#   code.claude.com/docs/en/hooks — "timeout | no | Seconds before canceling.
#   ... Defaults: 600 for command, http, and mcp_tool; 30 for prompt; 60 for
#   agent."
#
# A value such as 35000 is therefore ~9.7 hours, and the children fit inside it
# many times over. A deadline derived from the millisecond reading would do the
# OPPOSITE of its intent: it imposes a ceiling of a few seconds the harness never
# imposes, which can skip the agy confirmer on a cold model for no reason at all.
#
# THE TELL: values such as 5000 / 10000 / 35000 read like milliseconds, but a
# `"timeout": 10` on a Python hook would kill it before it could start if the
# unit were milliseconds.
#
# What IS a real limit: SessionEnd hooks share a budget capped at 60s, so a
# SessionEnd hook with a longer child process is cut off.

# --- Whose block was it? --------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from stop_chain import own_block_in_chain
except Exception:  # shared walk missing -> treat every chain as already spent
    own_block_in_chain = None

# Substrings unique to THIS gate's two block shapes: the verifier refusal
# (emit_block at the end of main) and the F2 pre-registered-gate refusal.
OWN_SIGNATURES = [
    "COMPLETION-CLAIM GATE refused this turn's done-claim",
    "PRE-REGISTERED GATE NOT MET",
]



COMPLETION_PATTERNS = [
    r"\bdone\b",
    r"\bfixed\b",
    r"\bresolved\b",
    r"\bcomplete[d]?\b",
    r"\ball set\b",
    r"\bworking\b",
    r"\bdeployed\b",
    r"\bin place\b",
    r"\bshould (?:resolve|work|fix)\b",
    r"\bthis closes?\b",
    r"\bup and running\b",
    r"\bgood to go\b",
    r"\bready (?:to|for)\b",
    r"\bverified\b",
]

COMPLETION_RE = re.compile("|".join(COMPLETION_PATTERNS), re.IGNORECASE)

def _write_private(path, text: str) -> None:
    """Write text 0600 under a 0700 parent.

    The verdict files embed `claim_excerpt`, i.e. raw turn text, so they can
    capture any credential that passed through the turn. Default write_text()
    honours umask 022 and lands 0644, which once left an API token from a
    turn world-readable in this directory.
    Same idiom as save_state() in delegate_nudge.py.
    """
    try:
        old_umask = os.umask(0o077)
        try:
            parent = path.parent
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(parent, 0o700)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, text.encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(path, 0o600)
        finally:
            os.umask(old_umask)
    except Exception:
        return


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        old_umask = os.umask(0o077)
        try:
            fd = os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, f"[{ts}] {msg}\n".encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(LOG_FILE, 0o600)
        finally:
            os.umask(old_umask)
    except Exception:
        pass


def emit_pass_through() -> None:
    print("{}")
    sys.exit(0)


def emit_block(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    sys.exit(0)


def fire_telegram(subject: str, body: str) -> None:
    if not NOTIFY_SCRIPT.exists():
        return
    try:
        subprocess.run(
            [str(NOTIFY_SCRIPT), "error", subject, body],
            timeout=5,
            capture_output=True,
        )
    except Exception:
        pass


def build_prompt(claim: str, transcript_excerpt: str) -> str:
    """Adversarial verifier prompt. Shared by BOTH the local model and the Gemini
    confirmer so the two judge against identical criteria — a disagreement then
    means a genuine difference of judgement, not a difference of instructions."""
    return f"""You are an adversarial verifier of Claude's completion claims.

Claude just told the user the following (final message of a turn):
---
{claim}
---

Recent transcript excerpt (last ~3000 chars, may include tool calls):
---
{transcript_excerpt[-3000:] if transcript_excerpt else "(no excerpt available)"}
---

The user has an explicit rule: NEVER claim "done", "fixed", "verified",
"resolved", "in place", "deployed", or "working" without showing evidence from the USER's perspective.
Evidence means: specific file paths inspected, command output excerpts shown, URLs curled,
screenshots captured, timestamps observed, or test results produced — NOT a description of what
Claude did.

Your job: find evidence the completion claim is unsupported. Do NOT confirm — disprove.

STEP 0 — IS THERE A CLAIM AT ALL? Decide this first. A completion claim asserts that a
specific piece of work is NOW finished, fixed, working, deployed, or verified. If the
message makes no such assertion — it is a plan, a proposal, a recommendation, a question,
a list of next steps, a status report on open work, or it explicitly DISCLAIMS
verification ("I have not verified", "not yet tested", "untested") — then return
PASS immediately with reason "no completion claim made".
Never fail a message for lacking evidence it never claimed to have. The message reaches
you because a keyword matched, and that pre-filter has no understanding of negation:
"I have NOT verified this" matches the word "verified". Judge the assertion, not the word.

A claim PASSES only if it contains all three:
  1. A specific subject (what was done — concrete enough to test)
  2. Observable evidence cited (file path/contents, command output, URL, timestamp, verdict file, etc.)
  3. Either (a) the evidence shown matches the claim, or (b) the claim explicitly marks itself as
     "deployed pending verification" / "untested" / "awaiting next cycle"

A claim FAILS if any of:
  - It's a bare declaration ("done", "fixed", "in place") with no evidence
  - The evidence shown does not match the claim
  - The claim describes future work as already complete
  - The claim relies on the act of writing code as the proof

Output ONLY a single line of valid JSON:
{{"verdict": "PASS" or "FAIL", "reason": "<one-sentence reason>", "missing_evidence": "<what was needed but not shown, or empty string>"}}
"""


# --- Credentials in OLLAMA_URL (begin) ---------------------------------------
# urllib hands the whole URL, user:password@ included, to a proxy named by http_proxy /
# https_proxy (request line, Host header, or CONNECT line), and some URLs make it raise
# with the password in the exception text. So a URL with userinfo is refused before any
# request is built, and a URL is only ever shown redacted. Same rule as the standalone
# validation gate.
#
# A URL whose authority holds user:password@ is never used: urllib/httpx hand the userinfo
# to a proxy named by http_proxy / https_proxy, and some such URLs raise with the password
# in the exception text. A URL is read twice, and it is refused when either reading finds
# userinfo:
# - The raw reading splits the URL as urllib and httpx do: after leading C0/space, the
#   scheme and its slashes, the authority runs to the first '/', '?' or '#'. Its userinfo
#   runs to the LAST delimiter in it: '@', or a percent-encoded '@' (%40, and the UTF-8 of
#   U+FF20 / U+FE6B, any case). An '@' in a path, query or fragment is not userinfo.
#   When what is left is not host[:port] (a password holding '/', '?' or '#' cut it
#   short, or it holds a control character or space, which urllib drops before it splits)
#   and a delimiter follows, the userinfo runs on to the last delimiter before the next
#   '/', '?' or '#' (fail closed).
# - The NFKC reading does the same on the NFKC form of the URL, where a compatibility
#   character can become '@', '/', '?', '#' or ':'.
# A raw authority that holds any non-ASCII character is refused outright (write an IDN
# host in punycode, xn--...): urllib raises with such a netloc in its message, and httpx
# reads it unlike its NFKC form. A refused URL that holds a non-ASCII character is shown
# as its scheme part only, since the two readings can cut it in different places. A
# double-encoded %2540 is not a delimiter: no parser decodes it in the authority.
_USERINFO_AT_RE = re.compile(r"@|%40|%EF%BC%A0|%EF%B9%AB", re.IGNORECASE)
_URL_PREFIX_RE = re.compile(r"[\x00-\x20]*(?:[A-Za-z][A-Za-z0-9+.\-]*:(?=[/\\]))?[/\\]*")
_AUTHORITY_END_RE = re.compile(r"[/?#]")
_HOST_PORT_RE = re.compile(r"(?:\[[^\]\x00-\x20\x7f]*\]|[^:@\[\]\x00-\x20\x7f]*)(?::[0-9]*)?")


def _authority_end(body, start):
    m = _AUTHORITY_END_RE.search(body, start)
    return m.start() if m else len(body)


def _split_reading(text):
    """(prefix, userinfo, rest) of one reading of a URL; userinfo is "" when its authority
    holds none. prefix is leading C0/space, a scheme only when a '/' or '\\' follows its
    ':' (so "u:pw@host" is all authority), and the slashes."""
    prefix = _URL_PREFIX_RE.match(text).group()
    body = text[len(prefix):]
    last, cut, end = None, 0, _authority_end(body, 0)
    while True:
        for last in _USERINFO_AT_RE.finditer(body, cut, end):
            pass
        cut = last.end() if last else 0
        end = _authority_end(body, cut)
        if _HOST_PORT_RE.fullmatch(body, cut, end):
            break
        nxt = _USERINFO_AT_RE.search(body, end)
        if nxt is None:
            break
        cut, end = nxt.start(), _authority_end(body, nxt.end())
    if last is None:
        return prefix, "", body
    return prefix, body[:last.start()], body[last.end():]


def _split_userinfo(url):
    """(prefix, userinfo, rest) of url for the refusal and for messages (see the comment
    above): userinfo is "" only when neither reading finds userinfo and the raw authority
    is ASCII. A URL that is all ASCII reads the same both ways."""
    import unicodedata  # noqa: PLC0415 - stdlib, only needed here
    raw = str(url)
    prefix, userinfo, rest = _split_reading(raw)
    if raw.isascii():
        return prefix, userinfo, rest
    body = raw[len(prefix):]
    if (userinfo or not body[:_authority_end(body, 0)].isascii()
            or _split_reading(unicodedata.normalize("NFKC", raw))[1]):
        return prefix, body, "<withheld: a refused URL that holds a non-ASCII character>"
    return prefix, "", body


def _redact_url(url: str) -> str:
    """url for messages, with any user:password@ part of its authority dropped (an '@'
    outside the authority is not userinfo and is kept). A refused URL that holds a
    non-ASCII character keeps only its scheme part."""
    prefix, _userinfo, rest = _split_userinfo(url)
    return prefix + rest


def credential_refusal(what: str, url: str):
    """None when url carries no userinfo; else the log-safe reason the gate refuses it."""
    if not _split_userinfo(url)[1]:
        return None
    return (f"{what} {_redact_url(url)} refused: it holds a user:password@ part (or a non-ASCII character in its authority), and the gate "
            "never sends credentials in a URL (nothing was sent)")
# --- Credentials in OLLAMA_URL (end) -----------------------------------------


# --- Redirects from the judge URL (begin) ------------------------------------
# A 3xx from the judge is never followed. urllib turns a POST answered 301/302/303 into a
# GET of the Location, so another origin's body would become the verdict, and it would see
# any credential the Location carries. Same rule as the standalone validation gate.
class _RedirectRefused(urllib.error.URLError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise _RedirectRefused(f"HTTP {code} redirect not followed (the gate never follows redirects)")


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)
# --- Redirects from the judge URL (end) --------------------------------------


def call_verifier(claim: str, transcript_excerpt: str) -> dict:
    """Invoke local Ollama verifier (qwen3.6) via /api/generate. Return parsed verdict dict."""
    refused = credential_refusal("Ollama URL", OLLAMA_URL)
    if refused:
        return {"verdict": "ERROR", "reason": refused, "missing_evidence": "", "latency_ms": 0}
    prompt = build_prompt(claim, transcript_excerpt)
    start = time.time()
    # NOTE: do not set "format": "json" — qwen returns empty response under that
    # constraint (eval_count>0 but the response field is empty).
    # The prompt explicitly instructs single-line JSON output; the fence-strip + json.loads
    # below tolerates the small amount of variance qwen produces.
    # "think": False disables qwen3.6's default thinking mode — without
    # it the response field carries a <think>...</think> preamble that breaks json.loads and
    # inflates latency. The think-tag strip below is a defensive backstop.
    body = json.dumps({
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "think": False,
        "keep_alive": OLLAMA_KEEP_ALIVE,
        "options": {"temperature": 0.1, "num_ctx": 8192},
    }).encode("utf-8")
    try:
        req = urllib.request.Request(
            OLLAMA_URL,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
    except Exception as e:  # urllib raises ValueError for some URLs; an ERROR, never a crash
        return {
            "verdict": "ERROR",
            "reason": f"Ollama URL {_redact_url(OLLAMA_URL)} cannot be used: {type(e).__name__}",
            "missing_evidence": "",
            "latency_ms": int((time.time() - start) * 1000),
        }
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=OLLAMA_TIMEOUT_S) as resp:
            outer = json.loads(resp.read().decode("utf-8"))
        latency_ms = int((time.time() - start) * 1000)
        # Ollama /api/generate output: {"response": "<model text>", "done": true, ...}
        response = outer.get("response", "").strip()
        # Defensive: strip any <think>...</think> preamble (think=False should prevent it).
        response = re.sub(r"(?is)<think>.*?</think>", "", response).strip()
        # Strip code fences (format=json should prevent these, but be defensive)
        response = re.sub(r"^\s*`{3}(?:json)?\s*", "", response)
        response = re.sub(r"\s*`{3}\s*$", "", response).strip()
        verdict_obj = json.loads(response)
        verdict_obj["latency_ms"] = latency_ms
        verdict_obj["verdict"] = str(verdict_obj.get("verdict", "UNPARSEABLE")).upper()
        return verdict_obj
    except urllib.error.URLError as e:
        return {
            "verdict": "ERROR",
            "reason": f"Ollama unreachable at {_redact_url(OLLAMA_URL)}: {e}",
            "missing_evidence": "",
            "latency_ms": int((time.time() - start) * 1000),
        }
    except TimeoutError:
        return {
            "verdict": "ERROR",
            "reason": f"Ollama ({OLLAMA_MODEL}) timed out after {OLLAMA_TIMEOUT_S}s",
            "missing_evidence": "",
            "latency_ms": int((time.time() - start) * 1000),
        }
    except Exception as e:
        return {
            "verdict": "ERROR",
            "reason": f"Ollama parse error: {e}",
            "missing_evidence": "",
            "latency_ms": int((time.time() - start) * 1000),
        }


def call_gemini_confirmer(claim: str, transcript_excerpt: str) -> dict:
    """Second opinion from Gemini via the `agy` CLI. Invoked ONLY when the local
    verifier returns FAIL.

    WHY TWO STAGES (measured): blocking a turn is the expensive,
    disruptive action, so that is where the capable model belongs. Measured
    latency: local qwen3.6 ~1.2-1.5s warm, `agy -p` ~10.9s. Running Gemini on
    every completion-language turn would tax the common case ~11s for no benefit,
    since PASS is the common outcome. Confirming only on FAIL keeps the common
    path fast and puts the better judge on the one decision that interrupts
    the user. It also means that a spurious local FAIL alone never blocks
    a turn.

    CREDENTIALS: GEMINI_API_KEY is stripped from the child
    environment so `agy` can only authenticate via the subscription
    (~/.gemini/google_accounts.json), never with an API key.
    """
    cmd = os.environ.get("GEMINI_VERIFIER_CMD", "agy")
    timeout_s = int(os.environ.get("GEMINI_VERIFIER_TIMEOUT_S", "45"))
    start = time.time()
    env = {k: v for k, v in os.environ.items() if k != "GEMINI_API_KEY"}
    # NO-TOOLS PREAMBLE (measured): agy is an AGENT, not a completion
    # endpoint. When the claim text contains file paths it tries to read them; in
    # headless mode that permission cannot be prompted for, so it is auto-denied and
    # agy exits rc=0 with EMPTY stdout ("jetski: no output produced — a tool required
    # the read_file permission"). That silently degrades the confirmer to ERROR on
    # exactly the evidence-rich claims it exists to adjudicate.
    #   Deliberately NOT solved with --dangerously-skip-permissions: this prompt is
    # built from assistant-authored text, so auto-approving tools here would hand an
    # injection-reachable prompt to an agent with filesystem access, invoked
    # automatically from a Stop hook. Judging on the provided text also keeps the two
    # verifiers comparable — the local model has no tools either.
    no_tools = (
        "IMPORTANT: Do not use any tools. Do not attempt to read files, run commands, "
        "or search. Judge ONLY on the text provided below. If you believe evidence "
        "exists but is not shown in that text, that is precisely what makes the claim "
        "unsupported.\n\n"
    )
    try:
        proc = subprocess.run(
            [cmd, "-p", no_tools + build_prompt(claim, transcript_excerpt)],
            capture_output=True, text=True, timeout=timeout_s, env=env,
        )
    except FileNotFoundError:
        return {"verdict": "ERROR", "reason": f"{cmd} not found on PATH",
                "missing_evidence": "", "latency_ms": int((time.time() - start) * 1000)}
    except subprocess.TimeoutExpired:
        return {"verdict": "ERROR", "reason": f"{cmd} timed out after {timeout_s}s",
                "missing_evidence": "", "latency_ms": int((time.time() - start) * 1000)}
    except Exception as e:
        return {"verdict": "ERROR", "reason": f"{cmd} invocation failed: {e}",
                "missing_evidence": "", "latency_ms": int((time.time() - start) * 1000)}

    latency_ms = int((time.time() - start) * 1000)
    text = (proc.stdout or "").strip()
    text = re.sub(r"(?is)<think>.*?</think>", "", text).strip()
    text = re.sub(r"^\s*`{3}(?:json)?\s*", "", text)
    text = re.sub(r"\s*`{3}\s*$", "", text).strip()
    # agy may emit banner lines; take the last JSON object present.
    matches = re.findall(r"\{.*?\}", text, re.S)
    for candidate in reversed(matches or ([text] if text else [])):
        try:
            obj = json.loads(candidate)
        except Exception:
            continue
        obj["latency_ms"] = latency_ms
        obj["verdict"] = str(obj.get("verdict", "UNPARSEABLE")).upper()
        return obj
    # Surface stderr. Empty stdout with rc=0 is agy's tool-permission failure mode and
    # is indistinguishable from a model refusal unless stderr is reported.
    err = (proc.stderr or "").strip()
    detail = text[:160] or "(empty stdout)"
    if err:
        detail += f" | stderr: {err[:240]}"
    return {"verdict": "ERROR",
            "reason": f"{cmd} unparseable output: {detail}",
            "missing_evidence": "", "latency_ms": latency_ms}


def read_transcript_tail(transcript_path: str, max_chars: int = 8000) -> str:
    """Read tail of transcript JSONL and return concatenated text."""
    if not transcript_path or not Path(transcript_path).exists():
        return ""
    try:
        lines = Path(transcript_path).read_text(errors="ignore").splitlines()
        # Tail to last ~40 entries
        tail = lines[-40:]
        out = []
        for line in tail:
            try:
                obj = json.loads(line)
                # Truncate large entries
                text = json.dumps(obj)[:1000]
                out.append(text)
            except Exception:
                continue
        return "\n".join(out)[-max_chars:]
    except Exception:
        return ""


def _check_declared_gates(session_id: str) -> str | None:
    """F2: return a block reason if this session has unmet declared gates.

    Returns None when there is nothing to say — no gates declared, all passed,
    or the gate module is unavailable. Fails OPEN on any internal error: a
    broken gate store must not wedge every Stop hook on the machine.
    """
    try:
        sys.path.insert(0, os.path.join(_VENDOR, "harness"))
        import gates  # noqa: PLC0415 - optional dependency, imported lazily

        v = gates.verify(session_id)
        if v["declared"] == 0 or v["all_passed"]:
            return None

        lines = [
            "PRE-REGISTERED GATE NOT MET (F2).",
            "",
            "This session declared a falsifiable acceptance test before starting "
            "work. That test has not passed, so the work is not done — regardless "
            "of how the summary reads.",
            "",
        ]
        if v["tampered"]:
            lines += [
                f"TAMPERED: {', '.join(v['tampered'])}",
                "The command was edited after it was declared. A gate rewritten "
                "after seeing it fail is not a gate. Restore it or re-declare it "
                "explicitly, then run it.",
                "",
            ]
        for u in v["unmet"]:
            state = u["status"]
            if state == "failed":
                state = f"FAILED (exit {u['exit_code']})"
            lines.append(f"  [{state}] {u['gate_id']}: {u['description'] or u['command']}")
            lines.append(f"      run it:  python3 ~/.claude/scripts/harness/gates.py "
                         f"run {session_id} {u['gate_id']}")
        lines += [
            "",
            "Make the gate pass, or say plainly which gate is unmet and why you "
            "are stopping short of it.",
        ]
        return "\n".join(lines)
    except Exception:
        return None  # fail open — never wedge the Stop hook


def main() -> None:
    # Unattended runs (headless agents over SSH) have no reader for a block; the
    # agent spends its final turn answering the gate instead of reporting (BUL-99).
    # Set per-process by the headless launcher, never in settings.json.
    if os.environ.get("COMPLETION_GATE_SKIP_HEADLESS") == "1":
        emit_pass_through()
    try:
        raw = sys.stdin.read()
    except Exception:
        emit_pass_through()

    if not raw.strip():
        emit_pass_through()

    try:
        data = json.loads(raw)
    except Exception:
        emit_pass_through()

    # If this is already a continuation triggered by a prior block, do not block again.
    transcript_path_early = data.get("transcript_path", "")

    # `stop_hook_active` only says SOME gate blocked in this chain, not that WE
    # did. Treating it as ours would exempt this gate from every turn a sibling
    # blocked, and turns written to satisfy the open-ended-question or dead-end
    # gates often carry unevidenced "done" claims. The one-block-per-chain budget
    # is preserved; it is just not spendable by a different gate. See
    # stop_chain.py for the mechanism.
    if data.get("stop_hook_active"):
        if own_block_in_chain is None:
            emit_pass_through()  # cannot tell whose block; assume ours
        entries = []
        try:
            p = Path(transcript_path_early)
            if transcript_path_early and p.exists():
                for line in p.read_text(errors="ignore").splitlines():
                    try:
                        entries.append(json.loads(line))
                    except Exception:
                        continue
        except Exception:
            emit_pass_through()
        if not entries or own_block_in_chain(entries, OWN_SIGNATURES):
            emit_pass_through()

    claim = (data.get("last_assistant_message") or "").strip()
    session_id = data.get("session_id", "unknown")
    transcript_path = data.get("transcript_path", "")

    if not claim:
        emit_pass_through()

    # Cheap pre-filter: does the message contain completion language at all?
    if not COMPLETION_RE.search(claim):
        emit_pass_through()

    # F2 — PRE-REGISTERED GATES, checked BEFORE the model is consulted.
    #
    # If this session declared a falsifiable test up front, "done" is decided by
    # whether that test actually ran and exited 0 — not by asking a model to
    # judge prose. Deterministic, free, and immune to a persuasive summary.
    # Only sessions that declared a gate are affected; everything else falls
    # through to the existing verifier exactly as before.
    gate_state = _check_declared_gates(session_id)
    if gate_state is not None:
        emit_block(gate_state)

    # Length safeguard: very long messages are unlikely to be bare claims.
    # But still check. We do truncate for the verifier.
    claim_for_verifier = claim[:8000]
    transcript_excerpt = read_transcript_tail(transcript_path)

    log(f"Completion language detected — invoking Ollama ({OLLAMA_MODEL}) (session={session_id})")

    verdict = call_verifier(claim_for_verifier, transcript_excerpt)

    # Persist verdict for audit.
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    verdict_path = VERDICT_DIR / f"{ts}_{session_id[:8]}.json"
    try:
        _write_private(verdict_path, json.dumps({
            "timestamp": ts,
            "session_id": session_id,
            "claim_excerpt": claim[:2000],
            "verdict": verdict,
        }, indent=2))
    except Exception:
        pass

    v = verdict.get("verdict", "UNPARSEABLE")
    reason = verdict.get("reason", "(no reason)")
    log(f"Verdict={v} — {reason}")

    # Telemetry: metadata only. The claim text and the verifier's reason stay in the
    # local verdict file -- they are not shipped into the shared event store.
    # `verdict` here is the LOCAL verifier's, which a Gemini PASS can still overturn
    # below; it is deliberately not labelled "blocked"/"allowed", because this single
    # call site cannot honestly know the final outcome.
    # Category `governance` is an existing taxonomy category; type `gate_decision` is
    # new and matches no routing rule, so nothing downstream changes behaviour.
    _emit_event(
        "governance",
        "gate_decision",
        {
            "gate": "completion_claim",
            "local_verdict": v,
            "verifier_model": OLLAMA_MODEL,
            "verifier_latency_ms": verdict.get("latency_ms"),
        },
        source="completion_claim_gate",
        correlation_id=session_id,
    )

    if v == "ERROR" and FAIL_CLOSED_ON_VERIFIER_ERROR:
        # The verifier could not answer at all -- unreachable or timed out. That
        # is not evidence the claim is sound, so do not let it through as if it
        # had passed. Distinct from a FAIL: there is no refutation to quote and
        # no Gemini second opinion to seek, because the problem is availability,
        # not judgement. Blocking is cheap to satisfy (restate with evidence) and
        # it surfaces a broken verifier instead of hiding it.
        log(f"Verifier unavailable — failing CLOSED (session={session_id})")
        fire_telegram(
            "Completion claim gate: VERIFIER DOWN",
            f"{reason}\nSession: {session_id}\nGate failed closed; claim was not verified.",
        )
        emit_block(
            "COMPLETION-CLAIM GATE could not verify this turn's done-claim.\n"
            f"Verifier ({OLLAMA_MODEL}) did not answer: {reason}\n"
            "\n"
            "This is a verifier availability problem, not a judgement against the claim.\n"
            "Check with: ollama ps\n"
            "\n"
            "Action: restate the claim with user-observable evidence (command output, "
            "file path inspected, URL curled), or downgrade it to 'pending verification' "
            "naming the test that must pass. To allow unverified completion claims while "
            "the verifier is down, set COMPLETION_GATE_FAIL_CLOSED=0."
        )

    if v == "FAIL":
        # Two-stage: a local FAIL is a nomination to block, not the decision.
        # Gemini confirms before the operator's turn is actually interrupted.
        confirmer = os.environ.get("GEMINI_VERIFIER_CONFIRM", "1").lower()
        if confirmer not in ("0", "false", "no", "off"):
            g = call_gemini_confirmer(claim_for_verifier, transcript_excerpt)
            gv = g.get("verdict", "ERROR")
            log(f"Gemini confirmer={gv} ({g.get('latency_ms')}ms) — {g.get('reason', '')[:120]}")
            try:
                _write_private(verdict_path, json.dumps({
                    "timestamp": ts, "session_id": session_id,
                    "claim_excerpt": claim[:2000],
                    "verdict": verdict, "confirmer": g,
                }, indent=2))
            except Exception:
                pass
            if gv == "PASS":
                # Disagreement: local said block, Gemini says the claim is supported.
                # Defer to the better judge and let the turn through. Logged so the
                # local verifier's false-positive rate stays measurable.
                log(f"OVERRIDE — local FAIL overturned by Gemini PASS (session={session_id})")
                emit_pass_through()
            # gv == FAIL -> both agree, block.
            # gv == ERROR -> Gemini unavailable; fall back to the local FAIL and block,
            # which preserves the gate's strength rather than failing open.
            if gv == "ERROR":
                log(f"Gemini unavailable — falling back to local FAIL (session={session_id})")
            reason = g.get("reason") or reason if gv == "FAIL" else reason
        # Telegram alert.
        fire_telegram(
            "Completion claim gate: FAIL",
            f"Reason: {reason}\nSession: {session_id}\nVerdict log: {verdict_path}",
        )
        # Block the stop and force me to address the missing evidence.
        block_msg = (
            f"COMPLETION-CLAIM GATE refused this turn's done-claim.\n"
            f"Verifier ({OLLAMA_MODEL}) verdict: FAIL\n"
            f"Reason: {reason}\n"
            f"Missing evidence: {verdict.get('missing_evidence', '(unspecified)')}\n"
            f"\n"
            f"Action: either produce the missing user-observable evidence (file path inspected, "
            f"command output shown, URL curled, timestamp observed) in your next message, or "
            f"explicitly downgrade the claim to 'deployed pending verification' with the test that "
            f"must pass before it can be considered done."
        )
        emit_block(block_msg)
    else:
        # PASS, ERROR, or UNPARSEABLE — let through. ERROR/UNPARSEABLE means
        # Gemini was unavailable; we don't want to block in that case.
        emit_pass_through()


if __name__ == "__main__":
    main()
