"""``self_kill_guard``: refuse a shell command that signals the agent's own process chain.

Ported from bulletproof-governance-plugin ``guards/self_kill_guard.py`` at
``governance--v0.5.0`` (4806b26). The command analysis (``segments``,
``signal_calls``, ``_fed_pgrep_patterns``, ``analyse``) and every message are
that guard's; tests/golden/claude_code/self_kill_guard replays the guard's
recorded decisions through this policy (``tools/replay.py``). Since the port it
also catches indirect ``$PPID`` forms and nested ``sh -c`` commands, and matches
agent-written patterns without a backtracking engine (see below); none of those
is in the corpus.

Why it exists: an agent can terminate itself, and to the user it looks like the
session "aborting". The reasoning error is in the detection, not the kill: a
process that shares the agent's parent is the agent, not a sibling. So the
invariant is narrow and mechanical: never deliver a signal to a pid in the
agent's own ancestor chain, read live from ``ctx.ancestry()`` (the hook process
and its ancestors, nearest first), so no pid list is ever hard-coded.

Covers, on a ``pre_tool`` event for a ``shell`` tool (``tool.input["command"]``):

1. ``kill [-SIG] <pid>``: a numeric target that is an ancestor (or self);
   ``$PPID`` in any expansion form (``${PPID:-0}``), through a variable assigned
   from it in the same command (``p=$PPID; kill $p``), or a command substitution
   that reads this shell's own or parent pid (``kill $(ps -o ppid= -p $$)``).
2. ``kill -9 -1`` / ``kill 0``: broadcast and process-group targets that
   necessarily include the agent.
3. ``pkill -f <pat>`` / ``killall <name>`` and pgrep/pidof output fed to
   ``kill``: a pattern that matches an ancestor's argv[0] (the full argv for a
   ``claude`` process).

4. The same, inside a shell's ``-c`` string (``sh -c "kill $PPID"``), nested up
   to three deep.

Everything else is allowed. Once the command contains a signalling verb, a
failure to check it is an ``ask``, never a silent allow.

A pkill/killall/pgrep pattern is written by the agent, so it is never run through
a backtracking regex engine (a slow match outlasts the hook's timeout, which lets
the call through). It matches a process when the pattern's literal runs appear in
order in the process's text (``_pattern_matches``): linear, and never narrower
than the regex, so it errs toward denying. Because the match is approximate, a
denial can name a different ancestor than the guard's regex would have (the first
one whose text holds the literal runs: ``pkill ^bar`` can name ``/opt/foobar``); the
decision is the same or stricter. A pattern Python cannot compile for a reason other
than a syntax error (``x{4294967296}``) still asks, as the guard did. Every other scan
of the command is linear too: an alias's ``${PPID-default}`` is read up to 64
characters, pgrep/pidof patterns fed to ``kill`` are collected once each (the guard
collected a run of pgrep words once per word), and the parent's argv is split once.
A bracket class is read the way Python reads it (the guard matched with Python's
``re``); one that holds a POSIX-looking ``[:``, ``[.`` or ``[=`` makes the pattern match
everything, since pkill itself reads those as POSIX classes.

Deliberately stricter than the guard, and outside the parity corpus: the nested ``-c``
scan reads any ``sh -c "..."`` text, also one that is only an argument (``echo sh -c
"kill 0"`` is denied), a command substitution anywhere in the command that reads
``$$`` or ``ppid`` marks every substitution target as reading it, and a variable
assigned from ``$PPID`` is an alias wherever the assignment stands. These only add
denials: a failure inside a check the guard did not have asks only when nothing was
found, so it never turns a deny into an ask.

This guards against accidental self-termination, not a hostile agent: a shell
can always reach a pid this text analysis does not see (``eval``, a script
file, a variable set in an earlier command).

Where the check runs decides which process is "self". Claude Code and Codex run
it in a short-lived hook process (``ctx.ancestry()[0]``), whose own pid is not
the session and is skipped; the session is its parent. In-process adapters
(LangGraph, the Agents SDK) run it inside the agent, so every entry is protected
and the agent is ``os.getpid()``.
"""

from __future__ import annotations

import os
import re
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:   # typing only for type checkers: the policy is imported on every hook call
    from typing import Any, Iterator, List, Sequence, Tuple

from ..events import EventKind, ToolCategory
from ..verdict import ALLOW, Decision, Verdict

__all__ = ["POLICY", "SelfKillGuard", "analyse", "denial_reason", "failure_reason", "segments",
           "signal_calls"]

# A quote may precede the verb too: `sh -c "kill ..."`.
_VERB_RE = re.compile(r'(?:^|[\s;&|(`$/"\'])(?:kill|pkill|killall)\b')

# Frameworks whose adapter runs policies in a separate, short-lived hook process.
_HOOK_PROCESS_FRAMEWORKS = frozenset({"claude_code", "codex"})

# $PPID in every expansion form: $PPID, ${PPID}, ${PPID:-x}, ${PPID-x}, ${PPID:=x} ...
_PPID_REF = r'\$PPID\b|\$\{PPID(?:[-:+=?][^}]*)?\}'
# The same, for scanning a whole command: the default value is bounded, so a padded
# `${PPID-` run with no closing brace cannot make the scan quadratic.
_PPID_REF_SCAN = r'\$PPID\b|\$\{PPID(?:[-:+=?][^}\s]{0,64})?\}'
# A kill target that is one variable: $NAME, ${NAME} or ${NAME<op>default}, optionally quoted.
_VAR_TARGET = re.compile(r'-?"?(?:\$([A-Za-z_]\w*)\b|\$\{([A-Za-z_]\w*)(?:[-:+=?][^}]*)?\})"?')
# A NAME=$PPID assignment, also after export/local/declare/readonly/typeset and their
# options: those words end in whitespace, which is itself a separator here, so they need
# no pattern of their own (one with `(?:-\S+\s+)*` rescanned the rest of the command at
# every declaration word, and could swallow a `;name=$PPID` inside an option word).
_ASSIGN_PREFIX = r'(?:^|[\s;&|(`])'
_PPID_ALIAS = re.compile(_ASSIGN_PREFIX + r'([A-Za-z_]\w*)="?(?:' + _PPID_REF_SCAN + r')"?(?=[\s;&|)`]|$)')
# Python's int() digit limit (3.11+, 3.10.7+, 3.9.14+), 0 where there is none.
_INT_DIGITS = getattr(sys, "get_int_max_str_digits", lambda: 0)()
_PPID_TARGET = re.compile(r'-?"?(?:' + _PPID_REF + r')"?')
# What a command substitution must contain to read this shell's own pid ($$) or a parent pid.
_SELF_PID_TOKEN = re.compile(r'\bppid\b|\$\$|\$PPID\b|\$\{PPID', re.IGNORECASE)
# sh/bash/zsh/dash/ksh <flags> "<command>": with a `c` among the flags, the command string is
# analysed too. The shell word follows a separator or a path's `/`, so no scan restarts.
_SHELL_C = re.compile(r'(?<![^\s;&|(`/])(?:sh|bash|zsh|dash|ksh)((?:\s+-[A-Za-z]+)+)\s+'
                      r'(?:"((?:[^"\\]|\\.)*)"|\'([^\']*)\')')
_MAX_NESTING = 3   # -c strings inside -c strings: up to three levels below the command


def _reads_self(cmd: str) -> bool:
    """Does a command substitution (``$(...)`` or backticks) in ``cmd`` read this shell's own
    or a parent pid? One pass each over the command, then a bisect per substitution."""
    if "$(" not in cmd and "`" not in cmd:
        return False
    tokens = [m.start() for m in _SELF_PID_TOKEN.finditer(cmd)]
    if not tokens:
        return False
    import bisect   # here, not at the top: only a command with a substitution gets here

    closes = [m.start() for m in re.finditer(r'[)`]', cmd)]
    for m in re.finditer(r'\$\(|`', cmd):
        start = m.end()
        k = bisect.bisect_left(closes, start)
        end = closes[k] if k < len(closes) else len(cmd)
        t = bisect.bisect_left(tokens, start)
        if t < len(tokens) and tokens[t] < end:
            return True
    return False


_ESCAPE_PAYLOAD = {"x": 2, "u": 4, "U": 8}
_QUANTIFIER = re.compile(r"\{\d*(?:,\d*)?\}")


def _escape_end(pat: str, i: int) -> int:
    """Index just past the escape starting at ``pat[i]`` (a backslash), payload included."""
    n = len(pat)
    nxt = pat[i + 1]
    j = i + 2
    if nxt in _ESCAPE_PAYLOAD:
        k = 0
        while j < n and k < _ESCAPE_PAYLOAD[nxt] and pat[j] in "0123456789abcdefABCDEF":
            j += 1
            k += 1
    elif nxt == "N" and j < n and pat[j] == "{":
        close = pat.find("}", j)
        j = close + 1 if close != -1 else n
    elif nxt.isdigit():   # octal (\0, \143) or a group reference (\1, \12): up to 3 digits
        while j < n and j < i + 4 and pat[j].isdigit():
            j += 1
    return j


def _class_end(pat: str, i: int) -> int:
    """Index just past the bracket class starting at ``pat[i]`` (``[``), or ``len(pat)``
    when it never closes, as Python's ``re`` reads it: a ``]`` first (after an optional
    ``^``) is a member, ``\\]`` is a member, and any other ``]`` closes it (a ``[`` inside
    is a member; Python has no POSIX classes)."""
    n = len(pat)
    j = i + 1
    if j < n and pat[j] == "^":
        j += 1
    if j < n and pat[j] == "]":
        j += 1
    while j < n:
        c = pat[j]
        if c == "\\":
            j += 2
        elif c == "]":
            return j + 1
        else:
            j += 1
    return n


_POSIX_OPEN = re.compile(r"\[[:.=]")


def _literal_runs(pat: str) -> List[str]:
    """The text ``pat`` must contain, in order, for its regex to match: its literal runs. An
    escape class, ``.``, a bracket class, an anchor or a group mark separates runs; a
    character made optional (``?``, ``*``, ``{0,``) is dropped. Linear in ``pat``.

    Dropping text only ever widens the match, so every doubtful construct is dropped:
    an escape's whole payload (``\\x63``, ``\\143``, ``\\u0063``, ``\\N{...}``), a whole
    bracket class (``[^]a]``, ``[\\]c]``). A pattern with alternation, an inline flag group
    (``(?i)``) or a POSIX-looking class (``[[:alpha:]]``) has no runs every match must
    contain: it matches all."""
    if "|" in pat or "(?" in pat:
        return []
    tokens: List[Any] = []   # a literal character, or None for "anything may be here"
    groups: List[int] = []   # token index at each open "("
    literal_at: List[int] = []   # indices of the literal tokens still standing, ascending
    i, n = 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "\\" and i + 1 < n:
            nxt = pat[i + 1]
            if nxt.isalnum():
                tokens.append(None)
            else:
                literal_at.append(len(tokens))
                tokens.append(nxt)
            i = _escape_end(pat, i)
        elif c == "[":
            end = _class_end(pat, i)
            if _POSIX_OPEN.search(pat, i + 1, end):
                # pkill reads [[:alpha:]] as a POSIX class, Python as a class and a "]":
                # no run is safe to require for both.
                return []
            tokens.append(None)
            i = end
        elif c in "*?+" or (c == "{" and _QUANTIFIER.match(pat, i)):
            optional = c in "*?"
            if c == "{":   # {m}, {m,}, {,n}, {m,n}; any other "{" is text, dropped below
                q = _QUANTIFIER.match(pat, i)
                optional = q.group(0)[1:2] in ("0", ",", "}")
                i = q.end()
            else:
                i += 1
            if optional and tokens:
                tokens[-1] = None
                if literal_at and literal_at[-1] == len(tokens) - 1:
                    literal_at.pop()
            tokens.append(None)
        else:
            if c == "(":
                groups.append(len(tokens))
            elif c == ")" and groups:
                start = groups.pop()
                after = pat[i + 1:i + 3]
                if after[:1] in ("?", "*") or after in ("{0", "{,"):
                    # The whole group is optional: blank its literal tokens. Each literal
                    # is blanked at most once, so nested optional groups stay linear.
                    while literal_at and literal_at[-1] >= start:
                        tokens[literal_at.pop()] = None
            if c in ".^$()|{":
                tokens.append(None)
            else:
                literal_at.append(len(tokens))
                tokens.append(c)
            i += 1
    runs, cur = [], []
    for t in tokens:
        if t is None:
            if cur:
                runs.append("".join(cur))
            cur = []
        else:
            cur.append(t)
    if cur:
        runs.append("".join(cur))
    return runs


def _is_invalid_regex(pat: str) -> bool:
    """Compile ``pat`` (never match it), as the guard's ``re.search`` did first. True when
    it is not a valid regex (``re.error``): the guard then matched it as a plain
    substring, and so does ``analyse``, on top of the literal runs (which read ``\\.``
    as ``.``, so ``foo\\.bar[`` would otherwise miss the text ``foo\\.bar[``). Any other
    compile failure (a repeat count over the limit, nesting too deep) made the guard
    ask, so it propagates and ``evaluate`` asks too. Compiling does not backtrack; only
    matching can."""
    if not _INT_DIGITS:
        # No digit limit (Python before 3.9.14/3.10.7/3.11): compiling a repeat count of
        # thousands of digits converts it in quadratic time, so the guard ran out its
        # hook timeout. A count's leading zeros are dropped (the same number); a count
        # still longer is far past the repeat limit, so a short count past it stands in.
        # re then compiles the pattern as the guard's re did, raising the same error at
        # the same place (an earlier syntax error still comes first).
        pat = _short_counts(pat)
    try:
        re.compile(pat)
    except re.error:
        return True
    return False


_REPEAT_COUNT = re.compile(r"\{([0-9]*)(?:,([0-9]*))?\}")   # re reads ASCII digits only
_LONG_COUNT = 4300
_PAST_REPEAT_LIMIT = "9" * 20   # above re's MAXREPEAT (at most 2**64 - 1) on any build


def _short_counts(pat: str) -> str:
    """``pat`` with each repeat count's long numbers shortened (``_short_count``). Only a
    ``{`` that re reads as a quantifier counts: not one escaped or inside a bracket class,
    where its digits are literal text (no int() conversion, no limit)."""
    out, i, n, last = [], 0, len(pat), 0
    while i < n:
        c = pat[i]
        if c == "\\":
            i = _escape_end(pat, i) if i + 1 < n else n   # a trailing \ is re's error
        elif c == "[":
            i = _class_end(pat, i)
        elif c == "{":
            m = _REPEAT_COUNT.match(pat, i)
            if m is None:
                i += 1
                continue
            out.append(pat[last:i])
            out.append(_short_count(m))
            i = last = m.end()
        else:
            i += 1
    out.append(pat[last:])
    return "".join(out)


def _short_count(m: Any) -> str:
    """A repeat count ``{m}`` / ``{m,n}`` with each long number's leading zeros dropped,
    and one still longer than ``_LONG_COUNT`` digits (past any repeat limit) replaced by
    a short number past the limit, so re raises its own OverflowError for it."""
    nums = []
    for num in m.groups():
        if num is not None and len(num) > _LONG_COUNT:
            num = num.lstrip("0") or "0"
            if len(num) > _LONG_COUNT:
                num = _PAST_REPEAT_LIMIT
        nums.append(num)
    return "{" + nums[0] + ("" if nums[1] is None else "," + nums[1]) + "}"


def _pattern_matches(pat: str, hay: str) -> bool:
    """True when every literal run of ``pat`` appears in ``hay``, in order (a pattern with
    none matches everything, as its regex would)."""
    return _runs_in_order(_literal_runs(pat), hay)


def _runs_in_order(runs: List[str], hay: str) -> bool:
    pos = 0
    for run in runs:
        k = hay.find(run, pos)
        if k == -1:
            return False
        pos = k + len(run)
    return True


def segments(cmd: str) -> List[str]:
    """Split a command line into segments on shell separators."""
    return re.split(r'(?:\|\||&&|[;|&\n()])', cmd)


# Wrappers that run the command after them: (name, options that take a value). `timeout`
# also takes its duration as the first plain word.
_WRAPPERS = {
    "sudo": ("-u", "-g", "-C", "-D", "-h", "-p", "-U"),
    "command": (), "builtin": (), "exec": ("-a",), "env": ("-u", "-C", "-S"),
    "nohup": (), "time": (), "nice": ("-n",), "timeout": ("-s", "-k", "--signal", "--kill-after"),
    "xargs": ("-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "-J", "-R"),
}

# A PID list produced by pgrep/pidof and handed to kill: `kill $(pgrep -x claude)`,
# `pgrep claude | xargs kill`. The pgrep pattern is then the real target. Only these
# calls count: a pgrep on its own (`pgrep -x claude; kill 123`) signals nothing. Read with
# a linear scan, not a backtracking regex (a padded command must not outlast the hook's
# timeout, which lets the call through).
_PGREP_VALUE_OPTS = ("-u", "-U", "-g", "-G", "-P", "-s", "-t", "-F", "-o")
_FEED_TOKEN = re.compile(r"\$\(|`|\)|\|\|?|[^\s$`)|]+|\$")


def _unq(word: str) -> str:
    return word.strip("'\"")


def _fed_pgrep_patterns(cmd: str) -> List[str]:
    """The patterns of pgrep/pidof calls whose PIDs go to ``kill``, each once, in the
    order the guard first named them. The guard read each call's words up to the next
    ``$(``, backquote, ``)`` or pipe, so a run of pgrep words was read once per word
    (quadratic, with the same patterns again); a repeat only repeats a hit, which the
    denial lists once. Here the option walk from each call stops where an earlier call's
    walk already went: the rest of that walk is the same."""
    pats: List[str] = []
    seen = set()
    for seg in re.split(r"[;&\n]", cmd):
        if "kill" not in seg or ("pgrep" not in seg and "pidof" not in seg):
            continue
        toks = _FEED_TOKEN.findall(seg)
        n = len(toks)
        bases = [os.path.basename(_unq(t)) for t in toks]
        # kill_before[i]: a `kill` word in toks[:i]. *_after[j]: that word in toks[j:].
        # stop[i]: the first of "$(", "`", ")", "|", "||" at or after i.
        kill_before = [False] * (n + 1)
        for i in range(n):
            kill_before[i + 1] = kill_before[i] or bases[i] == "kill"
        xargs_after = [False] * (n + 1)
        kill_after = [False] * (n + 1)
        stop = [n] * (n + 1)
        for i in range(n - 1, -1, -1):
            xargs_after[i] = xargs_after[i + 1] or bases[i] == "xargs"
            kill_after[i] = kill_after[i + 1] or bases[i] == "kill"
            stop[i] = i if toks[i] in ("$(", "`", ")", "|", "||") else stop[i + 1]
        walked = set()   # token indices an earlier call's option walk reached
        for i in range(n):
            if bases[i] not in ("pgrep", "pidof"):
                continue
            j = stop[i + 1] if i + 1 <= n else n
            in_subst = i > 0 and toks[i - 1] in ("$(", "`") and kill_before[i - 1]
            to_xargs = j < n and toks[j] == "|" and xargs_after[j + 1] and kill_after[j + 1]
            if not (in_subst or to_xargs):
                continue
            k = i + 1
            while k < j and k not in walked:
                walked.add(k)
                if toks[k] in _PGREP_VALUE_OPTS:
                    k += 2
                    continue
                if not toks[k].startswith("-"):
                    pat = _unq(toks[k])
                    if pat not in seen:
                        seen.add(pat)
                        pats.append(pat)
                k += 1
    return pats


def signal_calls(cmd: str) -> Iterator[Tuple[str, List[str]]]:
    """Yield (tool, [args]) for each kill/pkill/killall at a command position, after any
    wrapper that runs it (sudo, env, exec, timeout, nice, nohup, xargs, ...), plus
    pgrep/pidof calls whose PIDs are fed to kill (reported as "pgrep")."""
    fed = _fed_pgrep_patterns(cmd)
    if fed:
        yield "pgrep", fed
    for seg in segments(cmd):
        toks = seg.strip().split()
        if not toks:
            continue
        i = 0
        while i < len(toks):
            t = toks[i]
            base = os.path.basename(t)
            if re.match(r'^\w+=', t):
                i += 1
                continue
            if base not in _WRAPPERS:
                break
            takes_value = _WRAPPERS[base]
            i += 1
            while i < len(toks) and toks[i].startswith("-") and toks[i] != "-":
                opt = toks[i]
                i += 1
                if opt in takes_value and i < len(toks):
                    i += 1
            if base == "timeout" and i < len(toks):
                i += 1  # the duration
            if base == "env":
                while i < len(toks) and re.match(r'^\w+=', toks[i]):
                    i += 1
        if i >= len(toks):
            continue
        tool = os.path.basename(toks[i])
        if tool in ("kill", "pkill", "killall"):
            yield tool, toks[i + 1:]


def analyse(cmd: str, chain: Sequence[Tuple[int, str]], in_process: bool = False,
            _depth: int = 0, _shared: Any = None) -> Tuple[List[str], str]:
    """``(hits, chain_str)``: why ``cmd`` signals the chain (empty when it does not), and
    the chain as the denial shows it. ``in_process``: the check runs inside the agent
    (``os.getpid()`` is the session), not in a hook process whose parent is."""
    anc_pids = {p for p, _ in chain}
    own = os.getpid() if in_process else os.getppid()
    aliases = set(_PPID_ALIAS.findall(cmd))
    reads_self = _reads_self(cmd)
    # A pattern that cannot compile made the guard ask at once; here it is kept and the
    # scan goes on, so a later denial still denies (stricter: the guard's ask becomes a
    # deny), and the guard's ask comes back, with its exception, when nothing was found
    # or when a later failure would otherwise replace it. A nested -c command, which the guard never read, can fail
    # too; that asks only when nothing was found. Neither turns a deny into an ask.
    compile_failures: List[BaseException] = []
    nested_failures: List[BaseException] = []
    try:
        if _shared is None:
            _shared = {}   # what nested -c commands reuse: the ancestry, split once
        hits = _signal_hits(cmd, chain, in_process, anc_pids, own, aliases, reads_self,
                            compile_failures, _shared)
    except Exception:
        if compile_failures:
            raise compile_failures[0]
        raise

    if _depth < _MAX_NESTING:
        for m in _SHELL_C.finditer(cmd):
            if "c" not in m.group(1):
                continue
            # A double-quoted string loses its backslash escapes before the shell runs it.
            inner = re.sub(r'\\(.)', r'\1', m.group(2)) if m.group(2) is not None else m.group(3)
            try:
                hits.extend(analyse(inner, chain, in_process, _depth + 1, _shared)[0])
            except Exception as exc:   # noqa: BLE001 - asks below unless something was found
                nested_failures.append(exc)

    if not hits and (compile_failures or nested_failures):
        raise (compile_failures or nested_failures)[0]
    if _depth:
        return hits, ""   # the caller formats the chain once
    chain_str = " <- ".join(
        f"{p}({os.path.basename(c.split()[0]) if c else '?'})" for p, c in chain
    )
    return hits, chain_str


def _match_ancestry(pat: str, hays: Any) -> Any:
    """``(pid, argv0)`` of the first ancestor ``pat`` matches, ``()`` for none, or the
    exception compiling it raised (the guard asked on it)."""
    invalid = None
    runs = _literal_runs(pat)
    for pid, argv0, hay in hays:
        if invalid is None:
            try:
                invalid = _is_invalid_regex(pat)
            except Exception as exc:   # noqa: BLE001 - the guard asked here
                return exc
        if any(_runs_in_order(runs, h) or (invalid and pat in h) for h in hay):
            return (pid, argv0)
    return ()


def _signal_hits(cmd: str, chain: Sequence[Tuple[int, str]], in_process: bool, anc_pids: Any,
                 own: int, aliases: Any, reads_self: bool,
                 compile_failures: List[BaseException], shared: Any) -> List[str]:
    """The hits of the signal calls at ``cmd``'s own level (``analyse`` adds nested ones)."""
    hits: List[str] = []
    for tool, args in signal_calls(cmd):
        if tool == "kill":
            # Only the FIRST argument can be the signal spec (`kill -9 123`).
            # A later negative number is a process GROUP (`kill -9 -1`), not a
            # signal -- so the two cannot be filtered by shape alone.
            sig, targets = None, args
            if args and args[0].startswith("-"):
                sig, targets = args[0][1:], args[1:]
            # Signal 0 delivers nothing; it is the standard existence check
            # (`kill -0 <pid>`) and cannot terminate anything. Always allowed.
            if sig == "0":
                continue
        else:
            targets = [a.strip("'\"") for a in args if not a.startswith("-")]

        if tool == "kill":
            for t in targets:
                # $PPID in the command is the parent of the shell running it: this session
                # (or the wrapper that started the shell, which is in our ancestry too).
                if _PPID_TARGET.fullmatch(t):
                    hits.append("`$PPID` is the parent of the shell running this command: "
                                "this session's own process")
                    continue
                var = _VAR_TARGET.fullmatch(t) if aliases else None
                if var is not None and (var.group(1) or var.group(2)) in aliases:
                    hits.append(f"`{t.strip(chr(34))}` holds `$PPID`, the parent of the shell running "
                                "this command: this session's own process")
                    continue
                if reads_self and (t == "$" or "$(" in t or "`" in t):
                    hits.append("the target is a command substitution that reads this shell's own "
                                "or parent pid (`$$`, `ppid`): this session's own process")
                    continue
                if re.match(r'^-?\d+$', t):
                    digits = t.lstrip("-")
                    zeros = 0   # leading zeros, in any script: \d matches any decimal digit
                    while zeros < len(digits) and int(digits[zeros]) == 0:
                        zeros += 1
                    if len(digits) - zeros > 18 and not (_INT_DIGITS and len(digits) > _INT_DIGITS):
                        continue   # far past any pid, -1 or 0: the same no-hit, without int()
                    n = int(t)   # past Python's digit limit this raises, as in the guard
                    if n == -1:
                        hits.append("`kill -1` broadcasts to every process you own, including this session")
                    elif n == 0:
                        hits.append("`kill 0` signals this session's entire process group")
                    elif n < 0 and abs(n) in anc_pids:
                        hits.append(f"process group {abs(n)} is in this session's own ancestry")
                    elif n in anc_pids:
                        who = dict(chain).get(n, "")
                        label = "this session's own process" if n == own else "an ancestor of this session"
                        hits.append(f"PID {n} is {label} ({who[:60] or 'unknown'})")
        else:
            # pkill / killall, or a pgrep/pidof whose PIDs go to kill: does the pattern
            # match anything in our ancestry? Match argv[0] only (path and basename),
            # not the whole argv: transient shells in the ancestry carry the user's own
            # command text in their argv, which would make every pattern a self-hit.
            # For a `claude` process match the full argv too, so
            # `pkill -f dangerously-skip-permissions` is still caught; its argv is its
            # own flags, never a carried-in payload.
            # Per ancestor, split once for the whole command, nested -c strings included:
            # (pid, argv0, [texts a pattern is matched in]).
            hays = shared.get("hays")
            if hays is None:
                hays = []
                for pid, ccmd in chain:
                    if pid == os.getpid() and not in_process:
                        continue  # the checking hook process itself is not the session
                    argv0 = ccmd.split()[0] if ccmd else ""
                    base = os.path.basename(argv0)
                    hays.append((pid, argv0, [argv0, base] + ([ccmd] if base == "claude" else [])))
                shared["hays"] = hays   # shared once complete
            # A pattern is matched against the ancestry once for the whole command (a
            # repeat, in this call or another, only repeats its hit). Each distinct
            # pattern reads each ancestor's text once, as in the guard.
            outcomes = shared.setdefault("patterns", {})
            for pat in targets:
                outcome = outcomes.get(pat)
                if outcome is None:
                    outcome = outcomes[pat] = _match_ancestry(pat, hays)
                if isinstance(outcome, BaseException):
                    compile_failures.append(outcome)
                elif outcome:
                    pid, argv0 = outcome
                    hits.append(
                        f"`{tool} {pat}` matches PID {pid} in this session's own "
                        f"ancestry ({argv0[:60] or 'unknown'})"
                    )
    return hits


def denial_reason(hits: Sequence[str], chain_str: str) -> str:
    return (
        "BLOCKED — self-directed signal. " + "; ".join(dict.fromkeys(hits)) + ".\n"
        f"Your own ancestry right now: {chain_str}\n"
        "This is how a session ends itself: the 'rogue session' it signals "
        "is its own process. A `claude` process that shares "
        "your ppid is NOT a sibling: every terminal tab gets its own "
        "login->shell chain, so a shared parent means it is YOU. Same trap "
        "for 'MCP children holding the repo cwd' — those are your own.\n"
        "Before signalling any claude PID, prove it is foreign: compare its "
        "full ancestry against yours (`ps -o pid=,ppid=,command= -p <pid>` "
        "walked to init) and confirm it does not share your login shell. "
        "If you meant a different process, name that PID explicitly."
    )


def failure_reason(exc: BaseException) -> str:
    return (
        f"self_kill_guard failed to verify this command ({type(exc).__name__}: {exc}). "
        "It could NOT confirm the signal target is not this session's own "
        "process. Confirm the target PID is foreign before approving."
    )


class SelfKillGuard:
    """The policy. ``evaluate`` raises, as the guard crashed, only for input the guard
    also crashed on: a ``command`` that is not text, or a tool input that is not a
    mapping (the hook then fails open); KNOWN_DIFFS lists the recorded cases."""

    name = "self_kill_guard"
    kinds = frozenset({EventKind.PRE_TOOL})

    def evaluate(self, event: Any, ctx: Any) -> Verdict:
        tool = event.tool
        if event.kind not in self.kinds or tool is None or tool.category != ToolCategory.SHELL:
            return ALLOW
        cmd = (tool.input or {}).get("command") or ""
        if not _VERB_RE.search(cmd):
            return ALLOW
        # Past this point the command does contain a signalling verb, so a silent allow
        # is not a safe default: any internal failure asks instead.
        try:
            in_process = getattr(event, "framework", "") not in _HOOK_PROCESS_FRAMEWORKS
            hits, chain_str = analyse(cmd, ctx.ancestry(), in_process)
        except Exception as exc:
            return Verdict(Decision.ASK, reason=failure_reason(exc), policy=self.name)
        if not hits:
            return ALLOW
        return Verdict(Decision.DENY, reason=denial_reason(hits, chain_str), policy=self.name)


POLICY = SelfKillGuard()
