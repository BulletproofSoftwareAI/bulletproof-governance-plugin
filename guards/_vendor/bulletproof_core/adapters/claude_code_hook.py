"""Claude Code hook entry point: run one policy on one hook payload.

Usage::

    python -I <core>/src/bulletproof_core/adapters/claude_code_hook.py <policy>
        [--hook-event PreToolUse] [--redactor PATH]

It reads the hook payload from stdin once, translates it to a ``CoreEvent``,
runs the named policy, and writes the rendered verdict to stdout.

It fails open, like the governance guard launcher: when its input, the policy
or the renderer fails, it exits 0 and writes nothing to stdout, so the call
goes on to Claude Code's own permission flow. What a policy writes to
standard output is discarded: ``sys.stdout``, ``sys.__stdout__``, file
descriptor 1 and the child processes it starts. A policy that prints and then
raises leaks nothing. ``main`` never returns 2, which Claude Code would read as a block.

That covers failures inside this process only. The exit code is outside its
control when the process is interrupted (SIGINT ends it by that signal), when
the interpreter is missing (the shell reports 127 and Python never runs), or
when Python cannot open the script (Python exits 2 before this code runs). A
closed or broken stdout pipe is not guaranteed either: the write error is
caught, but Python may still report a failed flush when it exits.

- An event kind outside the policy's ``kinds``: no output at all.
- Bad arguments, an unknown policy, stdin that is not a JSON object, a JSON
  object the adapter cannot translate, or any exception escaping the policy
  or the renderer: a one-line note on stderr ending in ``(passing)``. The
  note names the exception type only, never its message, which could quote
  the command. A policy that wants ``ask`` on its own errors handles them itself.

``--hook-event`` defaults to ``PreToolUse``. ``--redactor`` is passed to the
policy as given; without it the policy sees an empty ``redactor_path``. A
policy that runs the redactor treats a relative path as missing and fails
closed (``secret_output_guard``), so a relative path in the hook command
refuses risky commands instead of letting them through unredacted. The
interpreter path given to the policy is ``sys.executable``.

Run as a script, it puts its own ``src`` directory first on ``sys.path``
(found from ``__file__`` with symlinks resolved), so a vendored or symlinked
copy needs no installation and ``-I`` needs nothing from the environment.

Start-up cost is paid on every hook call, so the import path stays small:
no ``dataclasses`` or ``typing``; ``subprocess`` is imported only when a
policy asks for ``ancestry``, and ``contextlib`` and ``io`` only when a policy
runs (``tests/test_import_cost.py``).
"""

from __future__ import annotations

import os
import sys

if __name__ == "__main__":
    sys.path.insert(
        0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    )

import json

from bulletproof_core.adapters.claude_code import HOOK_KINDS, render, to_core_event
from bulletproof_core.policies import PolicyContext, get_policy

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, List, Mapping, Optional, Tuple

DEFAULT_HOOK_EVENT = "PreToolUse"

MAX_ANCESTRY_DEPTH = 24  # real chains are about five deep

# By absolute path, never from PATH: policies decide on the chain ps returns.
_PS = next((p for p in ("/bin/ps", "/usr/bin/ps") if os.path.isfile(p)), "/bin/ps")


class _UsageError(Exception):
    pass


def _note(message: str, label: str = "claude_code_hook", outcome: str = "passing") -> None:
    try:
        sys.stderr.write("bulletproof-core %s: %s (%s)\n" % (label, message, outcome))
        sys.stderr.flush()
    except Exception:
        pass


def _parse_args(argv: List[str], hook_kinds: Mapping[str, Any] = HOOK_KINDS) -> Tuple[str, str, str]:
    """Return ``(policy, hook_event, redactor_path)``; raise ``_UsageError``."""
    positional = []
    hook_event = DEFAULT_HOOK_EVENT
    redactor = ""
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("--hook-event", "--redactor"):
            if i + 1 >= len(argv):
                raise _UsageError("%s needs a value" % arg)
            if arg == "--hook-event":
                hook_event = argv[i + 1]
            else:
                redactor = argv[i + 1]
            i += 2
        elif arg.startswith("-"):
            raise _UsageError("unknown option %r" % arg)
        else:
            positional.append(arg)
            i += 1
    if len(positional) != 1:
        raise _UsageError("expected exactly one policy name, got %d" % len(positional))
    if hook_event not in hook_kinds:
        raise _UsageError("unknown hook event %r" % hook_event)
    return positional[0], hook_event, redactor


JUDGE_TIMEOUT_S = 60
JUDGE_TIMEOUT_MAX_S = 3600
# Set in a judge command's environment. A hook that sees it is running inside a judge
# session (a judge that is itself an agent can load these hooks) and passes every stop
# event, so a judge never judges its own answer. A launcher that clears the environment
# clears it too; such a launcher must not run a hooked agent as its judge.
IN_JUDGE_ENV = "BULLETPROOF_CORE_IN_JUDGE"


def _split_judge_args(argv: List[str]) -> Tuple[List[str], Optional[Tuple[str, str, int]], str]:
    """Take ``--judge-cmd PATH``, ``--judge-label TEXT`` and ``--judge-timeout SECONDS``
    out of ``argv``. Return the rest, ``(path, label, timeout)`` or None, and a
    problem ("" when there is none). A bad judge option is not a usage error: the
    policy still runs, with a judge that refuses to answer, so a typo in the judge's
    configuration can never switch the deterministic stage off.

    Every argument that starts with ``--judge`` is taken out, so none can reach the
    hook's own parser and turn into a usage error that passes. A value is never an
    argument that starts with ``--``: ``--judge-cmd --hook-event Stop`` is a missing
    value, and ``--hook-event Stop`` stays. ``--judge-x=VALUE`` is accepted too."""
    rest = []
    opts = {}
    problem = ""
    i = 0
    while i < len(argv):
        arg = argv[i]
        i += 1
        if not arg.startswith("--judge"):
            rest.append(arg)
            continue
        name, eq, value = arg.partition("=")
        if name not in _JUDGE_OPTIONS:
            problem = problem or "unknown judge option %r" % name
            if not eq and i < len(argv) and not argv[i].startswith("--"):
                i += 1   # its value, so it cannot reach the hook's parser as a policy name
            continue
        if not eq:
            if i >= len(argv) or argv[i].startswith("--"):
                problem = problem or "%s needs a value" % name
                continue
            value = argv[i]
            i += 1
        if name in opts:
            problem = problem or "%s given twice" % name
        opts[name] = value
    if problem:
        return rest, None, problem
    cmd = opts.get("--judge-cmd")
    if cmd is None:
        if opts:
            return rest, None, "--judge-label and --judge-timeout need --judge-cmd"
        return rest, None, ""
    if not os.path.isabs(cmd):
        return rest, None, "--judge-cmd must be an absolute path"
    timeout = opts.get("--judge-timeout", str(JUDGE_TIMEOUT_S))
    if not (timeout.isascii() and timeout.isdigit() and len(timeout) <= 4
            and 1 <= int(timeout) <= JUDGE_TIMEOUT_MAX_S):
        return rest, None, "--judge-timeout must be 1 to %d seconds" % JUDGE_TIMEOUT_MAX_S
    label = opts.get("--judge-label") or os.path.basename(cmd)
    return rest, (cmd, label, int(timeout)), ""


_JUDGE_OPTIONS = ("--judge-cmd", "--judge-label", "--judge-timeout")


class MisconfiguredJudge:
    """Stands in for a judge whose options were wrong: every call raises ``JudgeError``
    naming the problem, so a judged claim fails closed and says why."""

    label = "judge"

    def __init__(self, problem: str) -> None:
        self.problem = problem

    def __call__(self, prompt: str) -> str:
        from bulletproof_core.policies.done_check import JudgeError

        raise JudgeError("the judge is misconfigured (%s)" % self.problem)


class CommandJudge:
    """A judge run as a command: the prompt on its stdin, its reply on stdout.

    The command is the operator's configuration (the same trust as the hook command
    itself): an absolute path, run without a shell and without arguments, with this
    process's environment plus ``IN_JUDGE_ENV=1``. A timeout, a failure to start or a
    non-zero exit raises ``JudgeError``, whose text never quotes the command's output.
    """

    def __init__(self, path: str, label: str, timeout_s: int) -> None:
        self.path, self.label, self.timeout_s = path, label, timeout_s

    def __call__(self, prompt: str) -> str:
        import subprocess  # here, not at the top: only a judged claim pays for it

        from bulletproof_core.policies.done_check import JudgeError

        env = dict(os.environ)
        env[IN_JUDGE_ENV] = "1"
        try:
            proc = subprocess.run([self.path], input=prompt.encode("utf-8"), capture_output=True,
                                  timeout=self.timeout_s, env=env)
        except subprocess.TimeoutExpired:
            raise JudgeError("no answer within %ds" % self.timeout_s) from None
        except OSError as exc:
            raise JudgeError("the judge command could not run (%s)" % type(exc).__name__) from None
        if proc.returncode != 0:
            raise JudgeError("the judge command exited %d" % proc.returncode)
        return proc.stdout.decode("utf-8", "replace")


def _ps_field(pid: int, fmt: str) -> str:
    """One ps field for ``pid``, or ``""`` on any failure."""
    import subprocess  # here, not at the top: only a policy reading ancestry pays for it

    try:
        out = subprocess.run(
            [_PS, "-o", fmt, "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return out.stdout.strip()
    except Exception:
        return ""


def ancestry() -> List[Tuple[int, str]]:
    """``[(pid, command), ...]`` for this process and its ancestors, nearest first.

    Read live from ps(1), stopping before pid 1, after ``MAX_ANCESTRY_DEPTH``
    entries, or at the first pid whose parent ps cannot report.
    """
    chain = []
    pid = os.getpid()
    for _ in range(MAX_ANCESTRY_DEPTH):
        if pid <= 1:
            break
        chain.append((pid, _ps_field(pid, "command=")))
        ppid = _ps_field(pid, "ppid=")
        if not ppid.isdigit():
            break
        pid = int(ppid)
    return chain


def _flush_real_stdout() -> None:
    try:
        if sys.__stdout__ is not None:
            sys.__stdout__.flush()
    except Exception:
        pass


class _stdout_fd_discarded:
    """Point file descriptor 1 at the null device for the block, then restore it.

    ``redirect_stdout`` only replaces ``sys.stdout``. This also catches
    ``os.write(1, ...)``, ``sys.__stdout__`` (flushed into the null device
    before fd 1 is restored) and child processes, which inherit fd 1.

    A class rather than ``contextlib.contextmanager``, so that importing the
    hook does not import ``contextlib``.
    """

    def __init__(self) -> None:
        self._saved: Optional[int] = None

    def __enter__(self) -> None:
        _flush_real_stdout()
        saved = os.dup(1)
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, 1)
            finally:
                os.close(devnull)
        except BaseException:
            os.close(saved)
            raise
        self._saved = saved

    def __exit__(self, *exc_info: object) -> bool:
        saved, self._saved = self._saved, None
        try:
            _flush_real_stdout()
            os.dup2(saved, 1)
        finally:
            os.close(saved)
        return False


def main(argv: List[str]) -> int:
    """Run the hook for ``argv`` (without the program name); return the exit code."""
    return run(argv, label="claude_code_hook", hook_kinds=HOOK_KINDS, translate=to_core_event,
               render_verdict=render, judge_excerpt=_transcript_excerpt,
               chain_pass=_claude_code_chain_pass)


def _claude_code_chain_pass(payload: dict, policy: Any, hook_event: str) -> bool:
    """Claude Code re-runs the Stop hooks after one blocks, with ``stop_hook_active``
    true. A policy with ``refusal_signatures`` refuses at most once per chain: the stop
    passes when the chain already holds one of its refusals, or when the transcript
    cannot be read to tell (``claude_code_transcript.refused_earlier_in_chain``)."""
    if hook_event not in ("Stop", "SubagentStop") or payload.get("stop_hook_active") is not True:
        return False
    signatures = getattr(policy, "refusal_signatures", None)
    if not isinstance(signatures, tuple) or not signatures:
        return False
    from bulletproof_core.adapters.claude_code_transcript import refused_earlier_in_chain

    return refused_earlier_in_chain(payload.get("transcript_path"), signatures)


def _transcript_excerpt(payload: dict) -> Callable[[], str]:
    """The judge's excerpt for a Claude Code payload: the tail of its transcript."""

    def excerpt() -> str:
        from bulletproof_core.adapters.claude_code_transcript import transcript_tail

        return transcript_tail(payload.get("transcript_path"))

    return excerpt


def run(
    argv: List[str],
    *,
    label: str,
    hook_kinds: Mapping[str, Any],
    translate: Callable[[dict, str], Any],
    render_verdict: Callable[[Any, str], Tuple[str, int]],
    reserved: Optional[Callable[[Any, str], Any]] = None,
    judge_excerpt: Optional[Callable[[dict], Callable[[], str]]] = None,
    chain_pass: Optional[Callable[[dict, Any, str], bool]] = None,
) -> int:
    """The fail-open hook body ``main`` runs, shared with other adapters' hook entry points.

    ``hook_kinds``, ``translate`` and ``render_verdict`` are the adapter's
    ``HOOK_KINDS``, ``to_core_event`` and ``render``; ``label`` names the
    entry point in stderr notes. Everything the module docstring says about
    failing open applies to every caller.

    ``reserved``, when given, sees each event the policy handles (its
    ``kinds``), never an event an unknown policy or a non-matching kind would
    pass. It returns None, or ``(verdict, rehearsal)``. The policy then
    evaluates ``rehearsal`` first, its result discarded, and ``verdict`` is
    rendered only if that evaluation finished. So a policy that is slow, raises
    or exits makes the reserved answer slow or absent in exactly the way it
    would make its own. Its exceptions fail open, as the policy's do.

    ``--judge-cmd PATH`` (with ``--judge-label`` and ``--judge-timeout``) gives the
    policy a ``CommandJudge`` as ``ctx.judge``; ``judge_excerpt``, when given, maps the
    payload to the excerpt that judge is shown. A bad judge option does not stop the
    policy: it runs with a ``MisconfiguredJudge`` (a judged claim fails closed). Inside a
    judge run (``IN_JUDGE_ENV``) every stop event passes with no output.

    ``chain_pass``, when given, sees each event the policy handles before it runs; when
    it returns True the event passes with no output (Claude Code's "blocks once" rule
    for stop hooks, ``_claude_code_chain_pass``).
    """
    try:
        argv, judge_opts, judge_problem = _split_judge_args(list(argv))
        policy_name, hook_event, redactor = _parse_args(argv, hook_kinds)
    except _UsageError as exc:
        _note(str(exc), label)
        return 0
    try:
        policy = get_policy(policy_name)
    except KeyError:
        _note("unknown policy %r" % policy_name, label)
        return 0

    try:
        payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
    except Exception as exc:
        _note("could not parse the hook input (%s)" % type(exc).__name__, label)
        return 0
    if not isinstance(payload, dict):
        _note("hook input is not a JSON object", label)
        return 0
    try:
        event = translate(payload, hook_event)
    except Exception as exc:
        _note("could not translate the event (%s)" % type(exc).__name__, label)
        return 0

    try:
        if event.kind not in policy.kinds:
            return 0
        if os.environ.get(IN_JUDGE_ENV) == "1" and event.kind.value in ("stop", "subagent_stop"):
            return 0
        if chain_pass is not None and chain_pass(payload, policy, hook_event):
            return 0
        if judge_problem:
            _note(judge_problem, label, "a judged claim is refused")
            judge = MisconfiguredJudge(judge_problem)
        else:
            judge = CommandJudge(*judge_opts) if judge_opts is not None else None
        excerpt = judge_excerpt(payload) if (judge is not None and judge_excerpt is not None) else None
        ctx = PolicyContext(ancestry=ancestry, redactor_path=redactor, python_path=sys.executable,
                            judge=judge, judge_excerpt=excerpt)
        import contextlib  # here, not at the top: only a call that runs a policy needs them
        import io

        answer = reserved(event, hook_event) if reserved is not None else None
        with _stdout_fd_discarded(), contextlib.redirect_stdout(io.StringIO()):
            if answer is None:
                verdict = policy.evaluate(event, ctx)  # what a policy prints is discarded
            else:
                verdict, rehearsal = answer
                policy.evaluate(rehearsal, ctx)  # must finish before the reserved answer
        out, code = render_verdict(verdict, hook_event)
    except BaseException as exc:  # SystemExit too: exit 2 would block the call
        _note("policy %r raised %s" % (policy_name, type(exc).__name__), label)
        return 0

    if out:
        try:
            sys.stdout.write(out)
            sys.stdout.flush()
        except Exception:
            return 0
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
