"""``approval_gate``: the external-communication and data-classification gates.

Ported from bulletproof-governance-plugin at ``governance--v0.5.0`` (4806b26), in the
same two layers:

- this module is ``hooks/approval_gate_hook.py``: the self-protection checks, the
  name-only fallback, the watchdog and the crash handling, with no decision code;
- ``approval_gate_lib`` is ``governance/lib/approval_gates.py``: every decision. It
  is imported on the first outbound check. If it cannot be imported, the
  self-protection checks still run and an outbound-looking tool is denied by name
  (``APPROVAL GATE UNAVAILABLE``), as governance does when its library fails.

The patterns, the content hash, the third-party indicator, the tiers and every
denial text are governance's, unchanged. ``tests/golden/claude_code/approval_gate``
replays the governance hook's recorded stdout, exit code and state files through
this policy (``tools/approval_gate_golden.py``).

On a ``pre_tool`` event, in the governance hook's order:

1. **Self-protection.** A shell command is refused when it runs the approve step or
   the Telegram recorder, or when it names the approval store and holds a construct
   that can write a file. A file write or edit is refused when its target resolves
   into the approval store (``GOVERNANCE_APPROVAL_DIR``, else
   ``<state_dir>/approvals``) or into a web approver's ``approvals/decisions``
   directory. This runs for every tool.
2. **Not outbound** (``outbound_surface.is_outbound``): allowed.
3. **Observe tier** (``outbound_surface.enforcement_tier``), outside a gated skill:
   allowed, and one line is appended to the observation log
   (``GOVERNANCE_OBSERVED_LOG``, else ``<state_dir>/outbound-observed.log``).
4. **Gated skill** (``CLAUDE_DATA_CLASSIFICATION_GATE`` is 1, true or yes): every
   string in the input and every file the call would send is searched for a
   third-party indicator. A hit is a hard stop with no approval path.
5. **Approval.** The call is allowed only when the approval channel reports an
   operator approval bound to the SHA-256 of the exact content
   (``approval_gate_lib.payload_digest``: the canonical JSON of the whole input and
   the complete bytes of every file sent). Anything else is a deny that names the
   hash.

A local approval record (a receipt) is never evidence: the agent shares the
operator's account and can write one. Only the approval channel decides.

**The approval channel is not in the core.** The governance channels (the Telegram
approver and the web approver) do network and file I/O against operator
configuration, so they stay in the plugin. A host passes its channel as
``ApprovalGate(approver=...)`` (see ``approval_gate_lib.Approver``). The built-in
``POLICY`` has none, so it answers exactly as governance does when no channel is
configured: every enforce-tier send, and every send in a gated skill, is refused
(fail closed). The governance audit chain (``_record_verdict``) also stays in the
plugin.

FAILS CLOSED:

- Any error while evaluating an outbound send is a deny (``APPROVAL GATE FAILED
  CLOSED``, or ``APPROVAL GATE CRASHED`` when it escapes the evaluation).
- An error before the outbound test, on a tool whose name looks outbound, is a deny
  (``APPROVAL GATE CRASHED``).
- An evaluation that has not finished within ``budget_s`` seconds is a deny
  (``APPROVAL GATE TIMED OUT``).
- A channel's answer is checked before it is used: anything but an exact allow is a
  deny.
- With a host channel, a send whose files could not all be read in full is refused
  before the channel is asked, because no approval could bind to their bytes.
- With no ``state_dir`` from the host, the state root is ``~/.claude/state`` under
  ``HOME``. With no home at all, governance cannot import its library, and neither
  decides here: an outbound-looking name is denied (``APPROVAL GATE UNAVAILABLE``).
  Any other outbound send is denied too when a step needs that root (the default
  observation log, the default config path).

The hook reads a missing or non-object ``tool_input`` as ``{}``
(``coerce_tool_input``), as governance does, so such a call to an outbound tool is
refused, not passed. If this module itself cannot be loaded, the Claude Code hook
does what the governance launcher does for its own hook: on ``PreToolUse`` it blocks
(stderr, exit 2) an input that names an outbound-looking tool, and passes the rest
(``claude_code_hook._load_failure``).

THE SETTINGS ARE GOVERNANCE'S ENVIRONMENT VARIABLES, KEPT FOR PARITY. The built-in
policy reads them from ``ctx.env``, which breaks the core's rule that no security
setting comes from the environment (``PolicyContext``). Byte parity with governance
needs them. On Claude Code a project's settings ``env`` block reaches the hook, so
whoever writes that block chooses them, and can equally register a hook of their own:

- ``CLAUDE_DATA_CLASSIFICATION_GATE`` is the only way a skill declares itself gated,
  in governance and here. Whoever controls the environment controls it.
- ``GOVERNANCE_APPROVAL_DIR`` moves the approval store that self-protection guards.
  The store holds receipts, which are never evidence, so moving it releases nothing.
- ``GOVERNANCE_OBSERVED_LOG`` chooses the file an observe-tier send's line is
  appended to.
- ``GOVERNANCE_APPROVAL_WAIT_S`` sets how long a host channel waits (at most 300 s).
- ``GOVERNANCE_APPROVAL_BOT_ENV`` changes only the path the not-configured line names.

None of them can release an enforce-tier send. A host that must not let the
environment choose them passes ``ApprovalGate(settings=...)``. A governance launcher
does the same from its entry script.
"""

from __future__ import annotations

import os
import re
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:   # typing only for type checkers: the policy is imported on every hook call
    from typing import Any, List, Mapping, Optional, Tuple

from ..events import EventKind, ToolCategory
from ..verdict import ALLOW, Decision, Verdict

__all__ = ["POLICY", "ApprovalGate", "WorkerExit", "approval_dir", "approve_command",
           "looks_outbound", "self_protection_deny", "write_indicator"]

# --------------------------------------------------------------------------- settings
GATE_ENV = "CLAUDE_DATA_CLASSIFICATION_GATE"
APPROVAL_DIR_ENV = "GOVERNANCE_APPROVAL_DIR"
OBSERVED_LOG_ENV = "GOVERNANCE_OBSERVED_LOG"
WAIT_ENV = "GOVERNANCE_APPROVAL_WAIT_S"
BOT_CONFIG_ENV = "GOVERNANCE_APPROVAL_BOT_ENV"
BOT_CONFIG_NAME = "governance-approval-bot.env"

# The governance hook's watchdog: 570 s of the 600 s hook timeout. A PreToolUse hook
# killed by its timeout lets the call go on, so the evaluation must answer before.
EVALUATE_BUDGET_S = 570.0

# Running the approve step, or a helper that records an approval on the caller's
# say-so. Substring matching, because permission rules are prefix matches and every
# one of these is reachable by another spelling.
APPROVE_CMD_RE = re.compile(
    r"approval_gates\b[^\n;|&]*\bapprove\b"
    r"|\bapprove\b[^\n;|&]*\bapproval_gates\b"
    r"|record_approval\s*\("
    r"|telegram_approval[\s\S]{0,300}?\brecord\s*\("
    r"|from\s+telegram_approval\s+import[^\n]*\brecord\b"
    r"|_record_verified\s*\(",
    re.I,
)

# A shell is a write primitive: a command naming the approval store and holding a
# construct that can create or alter a file there. Best effort, never complete.
APPROVAL_PATH_RE = re.compile(r"state[/\\]+approvals\b|approvals[/\\]+decisions\b", re.I)
WRITE_INDICATOR_RE = re.compile(
    r">>?"
    r"|\b(?:tee|mv|cp|install|dd|ln|rsync|scp|touch|truncate|rm|chmod|chown|mkdir)\b"
    r"|\b(?:sed|perl)\b[^\n;|&]*-i"
    r"|\b(?:python3?|node|ruby|perl|osascript)\b[^\n;|&]*-[ce]\b"
    r"|<<",
    re.I,
)
# Redirects that discard output or merge descriptors write nothing.
DISCARD_REDIRECT_RE = re.compile(r"(?:\d*>&\d+|&?>>?\s*/dev/null|\d*>>?\s*/dev/null)")
# A web approver's decision files.
WEB_DECISION_RE = re.compile(r"[/\\]approvals[/\\]+decisions(?:[/\\]|$)", re.I)

# APPROVE_CMD_RE and WRITE_INDICATOR_RE, run as written, backtrack quadratically on a
# long command: an "A, then B later in the same segment" alternative is retried from
# every A. A command of a megabyte would outlast the hook's timeout, and a hook killed
# by its timeout lets the call go on. The checks therefore use these pieces, each
# linear, which match exactly what the two patterns match
# (tests/test_approval_gate.py compares them on generated commands).
_SHELL_SEP_RE = re.compile(r"[\n;|&]")
_NEWLINE_RE = re.compile(r"\n")
_AG_RE = re.compile(r"approval_gates\b", re.I)
_AG_WORD_RE = re.compile(r"\bapproval_gates\b", re.I)
_APPROVE_RE = re.compile(r"\bapprove\b", re.I)
_FROM_TG_RE = re.compile(r"from\s+telegram_approval\s+import", re.I)
_RECORD_RE = re.compile(r"\brecord\b", re.I)
_APPROVE_REST_RE = re.compile(
    r"record_approval\s*\("
    r"|telegram_approval[\s\S]{0,300}?\brecord\s*\("
    r"|_record_verified\s*\(",
    re.I,
)
_SED_PERL_RE = re.compile(r"\b(?:sed|perl)\b", re.I)
_DASH_I_RE = re.compile(r"-i", re.I)
_INTERP_RE = re.compile(r"\b(?:python3?|node|ruby|perl|osascript)\b", re.I)
_DASH_CE_RE = re.compile(r"-[ce]\b", re.I)
_WRITE_REST_RE = re.compile(
    r">>?"
    r"|\b(?:tee|mv|cp|install|dd|ln|rsync|scp|touch|truncate|rm|chmod|chown|mkdir)\b"
    r"|<<",
    re.I,
)
# DISCARD_REDIRECT_RE with each non-empty ``\d*`` started only where a run of digits
# starts. A match that takes digits takes the whole run (the redirect must follow it),
# and the scan never resumes inside a run, so re.sub replaces the same text; without
# the lookbehind every digit of a long run would retry the run. An empty ``\d*`` may
# still start anywhere (``>&2`` right after ``>&1``).
_DISCARD_LINEAR_RE = re.compile(
    r"(?:(?:(?<!\d)\d+)?>&\d+|&?>>?\s*/dev/null|(?:(?<!\d)\d+)?>>?\s*/dev/null)")


def _ordered(text: str, first: Any, second: Any, sep: Any) -> bool:
    """Whether ``first`` matches and ``second`` matches at or after its end with no
    ``sep`` match in between: ``first[^<sep>]*second``, in linear time. ``first`` and
    ``second`` must be patterns whose matches cannot overlap one another.

    A position's segment is the number of ``sep`` matches that start before it. The
    matches come in increasing order, so one pointer walks the separators for each
    pass: every step is constant time."""
    ends = [m.end() for m in first.finditer(text)]
    if not ends:
        return False
    cuts = [m.start() for m in sep.finditer(text)]
    earliest: dict = {}
    j = 0
    for end in ends:    # in order, so the first end seen in a segment is its smallest
        while j < len(cuts) and cuts[j] < end:
            j += 1
        earliest.setdefault(j, end)
    j = 0
    for m in second.finditer(text):
        start = m.start()
        while j < len(cuts) and cuts[j] < start:
            j += 1
        end = earliest.get(j)
        if end is not None and start >= end:
            return True
    return False


def approve_command(cmd: str) -> bool:
    """``APPROVE_CMD_RE.search(cmd)``, in linear time."""
    return bool(_ordered(cmd, _AG_RE, _APPROVE_RE, _SHELL_SEP_RE)
                or _ordered(cmd, _APPROVE_RE, _AG_WORD_RE, _SHELL_SEP_RE)
                or _APPROVE_REST_RE.search(cmd)
                or _ordered(cmd, _FROM_TG_RE, _RECORD_RE, _NEWLINE_RE))


def write_indicator(cmd: str) -> bool:
    """``WRITE_INDICATOR_RE.search(cmd)``, in linear time."""
    return bool(_WRITE_REST_RE.search(cmd)
                or _ordered(cmd, _SED_PERL_RE, _DASH_I_RE, _SHELL_SEP_RE)
                or _ordered(cmd, _INTERP_RE, _DASH_CE_RE, _SHELL_SEP_RE))

# Shell tools (Claude Code: Bash, Monitor) and file tools (Write, Edit, MultiEdit,
# NotebookEdit) for the self-protection checks.
EDIT_CATEGORIES = frozenset({ToolCategory.FILE_WRITE, ToolCategory.FILE_EDIT})

# Used ONLY when the gate failed before a decision: deliberately broader than the
# outbound surface (whole MCP server namespaces), the safe direction to be wrong in.
FALLBACK_OUTBOUND = (
    "Artifact",
    "WebFetch",
    "WebSearch",
    "mcp__claude_ai_Gmail__",
    "mcp__claude_ai_Microsoft_365__",
    "mcp__claude_ai_Google_Calendar__",
    "mcp__claude_ai_Google_Drive__",
    "mcp__MCP_DOCKER__",
    "mcp__hostinger-mcp__",
    "mcp__firecrawl__",
    "mcp__n8n-mcp__",
)

# --------------------------------------------------------------------------- texts
SELF_APPROVE_REASON = (
    "APPROVAL GATE — refusing to let you approve your own send.\n\n"
    "This command records an operator approval. You are not the "
    "operator. Releasing content is a human action taken outside this "
    "session; an agent running the approve step is the bypass the gate "
    "exists to prevent, no matter how the surrounding turn is framed.\n\n"
    "If the operator asked you to run this: they need to run it themselves, or "
    "approve out of band. Say so plainly and stop."
)
SHELL_WRITE_REASON = (
    "APPROVAL GATE — refusing a shell write to the approval store.\n\n"
    "This command both names the approval directory and contains a "
    "construct that can create or alter a file there. An approval record "
    "is only meaningful because an operator made it; writing one from a "
    "shell forges that decision and would release unreviewed content on "
    "the next send.\n\n"
    "Reading the store (ls, cat, grep, stat) is allowed. If an approval "
    "is genuinely needed, the operator grants it out of band. Report the "
    "block instead."
)
FILE_WRITE_REASON = (
    "APPROVAL GATE — refusing a direct write to the approval store.\n\n"
    "Target: {target}\n\n"
    "Approval records are only valid when an operator created them. "
    "Writing one directly forges that decision and would release "
    "unreviewed content on the next send.\n\n"
    "If an approval is genuinely needed, the operator grants it. "
    "Report the block instead."
)
WATCHDOG_REASON = (
    "APPROVAL GATE TIMED OUT — denying an outbound send.\n\n"
    "The approval check did not finish in time, so this content was not reviewed. "
    "Failing closed rather than letting the hook be killed by its timeout (a killed "
    "hook lets the call go on).")
CRASH_REASON = (
    "APPROVAL GATE CRASHED — denying an outbound send.\n\n"
    "The gate raised {exc_type} before reaching a decision, so "
    "this content was never evaluated against the external-communication "
    "gate.\n\n"
    "Failing closed. Report this to the operator rather than retrying: a "
    "gate that crashes on specific content is a finding, not a hiccup."
)
# Governance's text for a decision library that does not import, naming the core's.
UNAVAILABLE_REASON = (
    "APPROVAL GATE UNAVAILABLE — denying an outbound send.\n\n"
    "bulletproof_core/policies/approval_gate_lib.py could not be imported, so the "
    "external-communication gate cannot evaluate this content. "
    "Failing closed rather than transmitting unreviewed output.\n\n"
    "Fix the import, then retry."
)


# --------------------------------------------------------------------------- settings
def _env(ctx: Any) -> Mapping[str, str]:
    env = getattr(ctx, "env", None)
    return env if env is not None else {}


def _gated(conf: Mapping[str, str]) -> bool:
    return str(conf.get(GATE_ENV, "")).lower() in ("1", "true", "yes")


def _home_path(env: Mapping[str, str], path: str) -> str:
    """``os.path.expanduser(path)`` with ``$HOME`` read from ``env``; a ``~user`` path,
    or ``~`` with no ``HOME`` in ``env``, goes to ``os.path.expanduser``."""
    if not path.startswith("~"):
        return path
    i = path.find("/", 1)
    if i < 0:
        i = len(path)
    if i == 1 and "HOME" in env:
        return (str(env["HOME"]).rstrip("/") + path[i:]) or "/"
    return os.path.expanduser(path)


def _state_root(state_dir: str, env: Mapping[str, str]) -> str:
    """``state_dir``; when the host gave none, ``~/.claude/state`` under ``HOME`` from
    ``env`` (else the process's home). With no home at all it raises, as
    governance fails to start without one, so the gate fails closed instead of keeping
    its state under a directory literally named ``~``. It raises ``RuntimeError``,
    not ``OSError``: the observation writer swallows an ``OSError``."""
    if state_dir:
        return state_dir
    if not _has_home(env):
        raise RuntimeError("no home directory for the approval gate's state")
    return _home_path(env, os.path.join("~", ".claude", "state"))


def _has_home(env: Mapping[str, str]) -> bool:
    """Whether ``Path.home()`` on this interpreter would find a home, with ``HOME``
    read from ``env`` (governance's library cannot be imported when it does not).
    The home is ``HOME``, else the password database entry's directory (none: no
    home). 3.9 takes either as it is; 3.10 to 3.13 refuse one that starts with ``~``;
    3.14 and later refuse only ``~`` itself."""
    if "HOME" in env:
        home = str(env["HOME"])
    else:
        try:
            import pwd
            home = pwd.getpwuid(os.getuid()).pw_dir
        except (ImportError, KeyError):
            return False
    if sys.version_info < (3, 10):
        return True
    home = home.rstrip("/") or "/"
    if sys.version_info >= (3, 14):
        return home != "~"
    return not home.startswith("~")


def approval_dir(ctx: Any, conf: Optional[Mapping[str, str]] = None) -> str:
    """The approval store, resolved through links: ``GOVERNANCE_APPROVAL_DIR`` (from
    ``conf``, else ``ctx.env``) when it is non-empty, else ``<state root>/approvals``.
    With no ``state_dir`` it is under ``os.path.expanduser("~")``, as governance's hook
    resolves it, even where ``Path.home()`` finds no home (then ``~`` stays literal,
    from the working directory)."""
    env = _env(ctx)
    d = (conf if conf is not None else env).get(APPROVAL_DIR_ENV)
    if not d:
        root = getattr(ctx, "state_dir", "") or _home_path(env, os.path.join("~", ".claude", "state"))
        d = os.path.join(root, "approvals")
    return os.path.realpath(d)


# --------------------------------------------------------------------------- checks
def self_protection_deny(tool: Any, ctx: Any,
                         conf: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The deny reason when this call would tamper with the gate itself, else None.

    ``tool`` is the event's ``ToolRef``. A shell command (``ToolCategory.SHELL``) is
    checked for the approve step and for a shell write to the store; a file write or
    edit for a target in the store (resolved through links) or in a web approver's
    ``approvals/decisions`` (see ``approval_dir`` for the store with no home). NOT A
    CRYPTOGRAPHIC BOUNDARY: it raises the cost of a bypass and makes one loud."""
    tool_input = tool.input
    if tool.category == ToolCategory.SHELL:
        cmd = tool_input.get("command")
        if isinstance(cmd, str) and approve_command(cmd):
            return SELF_APPROVE_REASON
        if (isinstance(cmd, str) and APPROVAL_PATH_RE.search(cmd)
                and write_indicator(_DISCARD_LINEAR_RE.sub(" ", cmd))):
            return SHELL_WRITE_REASON
        return None
    if tool.category in EDIT_CATEGORIES:
        target = tool_input.get("file_path") or tool_input.get("notebook_path")
        if isinstance(target, str) and target:
            try:
                resolved = os.path.realpath(_home_path(_env(ctx), target))
            except (OSError, ValueError):
                return None
            approvals = approval_dir(ctx, conf)
            if (resolved == approvals or resolved.startswith(approvals + os.sep)
                    or WEB_DECISION_RE.search(resolved)):
                return FILE_WRITE_REASON.format(target=target)
    return None


def looks_outbound(tool_name: str) -> bool:
    """Name-only outbound test for the failure paths."""
    return any(tool_name == p or tool_name.startswith(p) for p in FALLBACK_OUTBOUND)


class WorkerExit(Exception):
    """The evaluation thread ended with an exception that is not an ``Exception``
    (``SystemExit``, ``KeyboardInterrupt``); ``original`` names it."""

    def __init__(self, original: str) -> None:
        super().__init__(original)
        self.original = original


def _decisions() -> Tuple[Any, bool]:
    """``(module, fatal)``: the decision module (``approval_gate_lib``), or None when it
    cannot be imported, and whether the import ended in something that is not an
    ``Exception`` (``SystemExit``).

    As in governance, where the hook imports ``approval_gates`` inside a try: a gate
    whose decisions cannot load still runs its self-protection checks and denies an
    outbound-looking tool by name, instead of failing as a whole. A ``SystemExit``
    from the import would end governance's hook non-zero, and its launcher then denies
    by its own, broader name test (``LAUNCHER_OUTBOUND_PREFIXES``); the hook here
    would read the exit as a pass, so the gate applies that test itself."""
    try:
        from . import approval_gate_lib
    except Exception:
        return None, False
    except BaseException:
        return None, True
    return approval_gate_lib, False


# The governance launcher's name test (hooks/approval_gate_run.sh), used where its
# hook would have exited non-zero: broader than ``looks_outbound`` (all of mcp__).
LAUNCHER_OUTBOUND_PREFIXES = ("Artifact", "WebFetch", "WebSearch", "mcp__")
# How many values ``launcher_denies`` walks before it stops and denies.
_LAUNCHER_WALK_MAX = 100_000


def launcher_denies(payload: Any) -> bool:
    """The governance launcher's test on a hook payload: its pattern finds a
    ``"tool_name"`` key, at any depth, whose string value starts with one of
    ``LAUNCHER_OUTBOUND_PREFIXES`` (it searches the raw input text, so a nested key
    counts). A payload too large to walk counts as a match."""
    stack = [payload]
    seen = 0
    while stack:
        seen += 1
        if seen > _LAUNCHER_WALK_MAX:
            return True
        value = stack.pop()
        if isinstance(value, dict):
            name = value.get("tool_name")
            if isinstance(name, str) and name.startswith(LAUNCHER_OUTBOUND_PREFIXES):
                return True
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    return False


# --------------------------------------------------------------------------- policy
class ApprovalGate:
    """The external-communication and data-classification gates as a core policy.

    ``approver`` is the host's approval channel (see ``approval_gate_lib.Approver``);
    None is the built-in one, which never approves. ``budget_s`` is the watchdog.
    ``settings``, when given, is the mapping the gate's settings (the ``*_ENV`` names
    above) are read from instead of ``ctx.env``: a host that must not let the
    environment choose them passes its own. ``HOME`` is always read from ``ctx.env``.
    """

    name = "approval_gate"
    kinds = frozenset({EventKind.PRE_TOOL})
    # Read by the hook (claude_code_hook.run): a missing or non-object tool_input is
    # read as {}, as the governance hook reads it, so the call is decided, not passed.
    coerce_tool_input = True

    def __init__(self, approver: Any = None, budget_s: float = EVALUATE_BUDGET_S,
                 settings: Optional[Mapping[str, str]] = None) -> None:
        if (isinstance(budget_s, bool) or not isinstance(budget_s, (int, float))
                or not 0 < budget_s < float("inf")):
            raise ValueError("budget_s must be a positive, finite number of seconds")
        snapshot: Optional[dict] = None
        if settings is not None:
            try:
                snapshot = dict(settings)    # read once: validated and kept as read
            except (TypeError, ValueError):
                raise ValueError("settings must map names to strings") from None
            if not all(isinstance(k, str) and isinstance(v, str) for k, v in snapshot.items()):
                raise ValueError("settings must map names to strings")
        self.approver = approver
        self.budget_s = float(budget_s)
        self.settings = snapshot

    def _conf(self, ctx: Any) -> Mapping[str, str]:
        return self.settings if self.settings is not None else _env(ctx)

    # The governance hook's main(): self-protection, the decision module, the outbound
    # test, then the bounded evaluation and its result. An exception before the
    # outbound test denies an outbound-looking tool and passes anything else, as the
    # hook's last-resort handler does; once the call is known to be outbound, any
    # exception is a deny.
    def evaluate(self, event: Any, ctx: Any) -> Verdict:
        tool = event.tool
        if event.kind not in self.kinds or tool is None:
            return ALLOW
        outbound = False
        try:
            conf = self._conf(ctx)
            tamper = self_protection_deny(tool, ctx, conf)
            if tamper:
                return self._deny(tamper)
            lib, fatal = _decisions()
            # Governance's library cannot be imported without a home (Path.home() at
            # import), so with none it decides by name, as when the import fails. A
            # host ``state_dir`` does not change that.
            if lib is None or not _has_home(_env(ctx)):
                if looks_outbound(tool.name) or (fatal and launcher_denies(
                        {"tool_name": tool.name, "tool_input": tool.input})):
                    return self._deny(UNAVAILABLE_REASON)
                if lib is None:
                    return ALLOW
            if not lib.is_outbound(tool.name, tool.input):
                return ALLOW
            outbound = True
            result = self._bounded(lib, tool.name, tool.input, _gated(conf), ctx, conf)
            if result is None:
                return self._deny(WATCHDOG_REASON)
            notice = result.get("notice") if isinstance(result.get("notice"), str) else None
            if result["decision"] == "deny":
                return self._deny(result["reason"], notice)
            return Verdict(Decision.ALLOW, reason=str(result.get("reason") or ""),
                           notice=notice or None, policy=self.name)
        except Exception as exc:
            if outbound or looks_outbound(tool.name):
                kind = exc.original if isinstance(exc, WorkerExit) else type(exc).__name__
                return self._deny(CRASH_REASON.format(exc_type=kind))
            return ALLOW

    def error_verdict(self, payload: Any, exc: BaseException) -> Optional[Verdict]:
        """The verdict when the hook fails around ``evaluate`` (read by
        ``claude_code_hook.run``), else None (pass). It is governance's last-resort
        handler, a deny for an outbound-looking name. For a failure that is not an
        ``Exception`` (``SystemExit``), governance's hook would exit non-zero, so the
        launcher's broader test (``launcher_denies``) applies as well."""
        name = payload.get("tool_name") if isinstance(payload, dict) else None
        name = name if isinstance(name, str) else ""
        if looks_outbound(name) or (not isinstance(exc, Exception) and launcher_denies(payload)):
            return self._deny(CRASH_REASON.format(exc_type=type(exc).__name__))
        return None

    def _deny(self, reason: str, notice: Optional[str] = None) -> Verdict:
        return Verdict(Decision.DENY, reason=reason, notice=notice or None, policy=self.name)

    def _bounded(self, lib: Any, tool_name: str, tool_input: dict, gated: bool, ctx: Any,
                 conf: Mapping[str, str]) -> Optional[dict]:
        """``lib.decide`` in a daemon thread: its result, its exception re-raised here
        (one that is not an ``Exception``, such as ``SystemExit``, as ``WorkerExit``),
        or None when it has not finished within ``budget_s``.

        A thread cannot be stopped. One that overruns is abandoned: it is told it was
        cancelled, and ``decide`` checks that before each step with an effect (the
        observation line, each call to the channel), so a late worker asks no one and
        writes nothing more once it reaches the next step. The governance hook exits
        its process instead; a hook process of the core ends when the verdict is
        written, taking the thread with it.
        """
        import threading  # only an outbound send pays for the thread

        box: dict = {}
        cancelled = threading.Event()
        env = _env(ctx)

        def run() -> None:
            try:
                box["result"] = lib.decide(self.approver, tool_name, tool_input, gated, ctx,
                                           env, conf, cancelled)
            except BaseException as exc:  # re-raised in the caller's thread
                box["error"] = exc

        worker = threading.Thread(target=run, daemon=True, name="approval-evaluate")
        worker.start()
        worker.join(self.budget_s)
        if worker.is_alive():
            cancelled.set()
            return None
        if "error" in box:
            err = box["error"]
            if isinstance(err, Exception):
                raise err
            raise WorkerExit(type(err).__name__)
        return box["result"]


POLICY = ApprovalGate()
