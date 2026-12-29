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
raises leaks nothing. ``main`` returns 2, which Claude Code reads as a block, only
for a policy that opts out of failing open with ``error_verdict`` (see ``run``). A policy that declares
``fail_closed = True`` as a plain attribute (``policies.declares_fail_closed``;
the install gate) blocks too, with exit 2 and a one-line note on stderr ending
in ``(blocking)``, as the governance guard it was ported from did: stdin that is
not a UTF-8 JSON object; a payload that names a tool, carries a
``tool_input.command`` and cannot be translated (stricter than the guard, which
passed any call whose tool was not ``Bash``); an exception from the policy or the
renderer; an answer that cannot be written in full; a usage error or unknown
policy on a command line that names it; a built-in fail-closed policy that cannot
be loaded, whatever it raises (``policies.BUILTIN_FAIL_CLOSED``). A payload
without a command that the adapter cannot translate still passes.

That covers failures inside this process only. The exit code is outside its
control when the process is interrupted (SIGINT ends it by that signal), when
the interpreter is missing (the shell reports 127 and Python never runs), or
when Python cannot open the script (Python exits 2 before this code runs). A
closed or broken stdout pipe is not guaranteed either for a fail-open policy:
the write error is caught, but Python may still report a failed flush when it
exits.

- An event kind outside the policy's ``kinds``: no output at all.
- A policy with ``coerce_tool_input`` set sees a missing or non-object
  ``tool_input`` as ``{}`` (on a copy of the payload) and decides the call.
- A built-in policy that cannot be loaded (``PolicyLoadError``): a note on stderr
  and exit 1 with nothing on stdout, never a pass. A launcher that fails closed on a
  non-zero exit denies. For a policy in ``_LOAD_FAILURE_DENY`` (``approval_gate``),
  on ``PreToolUse``, the hook does what its governance launcher does instead, for any
  failure to load it (``SystemExit`` included): it reads the input before the
  import, and blocks (stderr, exit 2) when that names an outbound-looking tool, else
  passes.
- Bad arguments, an unknown policy, stdin that is not a JSON object, a JSON
  object the adapter cannot translate, or any exception escaping the policy
  or the renderer: a one-line note on stderr ending in ``(passing)``, unless the
  policy has an ``error_verdict`` (see ``run``), when the note ends in what was
  done instead. The note names the exception type only, never its message, which
  could quote the command. A policy that wants ``ask`` on its own errors handles
  them itself.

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
no ``dataclasses``, ``typing`` or ``contextlib``; ``subprocess`` is imported
only when a policy asks for ``ancestry`` or a judge runs
(``tests/test_import_cost.py``).
"""

from __future__ import annotations

import io
import os
import sys

if __name__ == "__main__":
    sys.path.insert(
        0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
    )

import json

from bulletproof_core.adapters.claude_code import HOOK_KINDS, render, to_core_event
from bulletproof_core.events import _replace
from bulletproof_core.person import resolve_person
from bulletproof_core.policies import (BUILTIN_FAIL_CLOSED, HostEnv, PolicyContext,
                                       PolicyLoadError, declares_fail_closed, get_policy,
                                       type_name)
from bulletproof_core.verdict import Decision

# Built-in policies that must not fail open when they cannot be loaded, with the
# pattern their governance launcher denies on (hooks/approval_gate_run.sh: a non-zero
# hook exit denies when the raw input names one of these tools). Bytes, with bash's
# ``[[:space:]]`` in the C locale.
_LOAD_FAILURE_DENY = {
    "approval_gate": rb'"tool_name"[ \t\n\v\f\r]*:[ \t\n\v\f\r]*"(?:Artifact|WebFetch|WebSearch|mcp__)',
}
_LOAD_FAILURE_REASON = (
    "APPROVAL GATE UNAVAILABLE - denying an outbound send. The built-in policy %r could "
    "not be loaded. Failing closed rather than transmitting unreviewed content. Report "
    "this to the operator."
)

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
    _write_stderr("bulletproof-core %s: %s (%s)\n" % (label, message, outcome))


def _discard_stream(name: str, fd: int) -> None:
    """``sys.<name>`` failed to write or flush. The interpreter flushes it again as it
    exits, and a failure there replaces the exit status with 120. So its file
    descriptor is pointed at ``os.devnull`` and what is pending is flushed there; if
    that fails too (no descriptor left), ``sys.<name>`` becomes None, which the
    interpreter's last flush skips."""
    stream = getattr(sys, name, None)
    try:
        owns = stream is not None and stream.fileno() == fd
    except BaseException:
        owns = False
    if owns:  # never another descriptor than the stream's own
        _to_devnull(fd)
        try:
            stream.flush()
            return
        except BaseException:
            pass
    try:
        setattr(sys, name, None)
    except BaseException:
        pass


def _write_stderr(text: str) -> None:
    """Write to stderr. A character its encoding cannot carry is escaped. A stream
    that is broken (a write that fails as I/O, or any failed flush) is discarded
    (``_discard_stream``), never left to fail at exit; text that cannot be written
    for another reason is dropped, and so is anything else raised while writing it
    (``SystemExit`` and ``KeyboardInterrupt`` included): a note never ends the hook."""
    stream = sys.stderr
    try:
        try:
            stream.write(text)
        except UnicodeEncodeError:
            encoding = getattr(stream, "encoding", None) or "ascii"
            stream.write(text.encode(encoding, "backslashreplace").decode(encoding))
    except (OSError, ValueError, AttributeError):  # broken, closed or None
        _discard_stream("stderr", 2)
        return
    except BaseException:
        pass
    try:
        stream.flush()
    except BaseException:
        _discard_stream("stderr", 2)


class _FlushShield:
    """``sys.stdout`` or ``sys.stderr`` of a hook process that is about to exit 2
    (``exit_hook``): all of it goes to the stream it wraps, but a flush that fails is
    swallowed. The interpreter flushes both again as it exits, after ``atexit``
    callbacks that may still write, and a failure there would replace exit 2 with
    120."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream

    def write(self, text: Any) -> Any:
        return self._stream.write(text)

    def flush(self) -> None:
        try:
            self._stream.flush()
        except BaseException:
            pass

    def __enter__(self) -> Any:
        entered = self._stream.__enter__()
        return self if entered is self._stream else entered

    def __exit__(self, *exc_info: Any) -> Any:
        return self._stream.__exit__(*exc_info)

    def __getattr__(self, name: str) -> Any:
        # Not _stream (not set yet under copy or pickle: no recursion), nor protocol
        # names such as __getstate__, which belong to the shield, not the stream.
        if name == "_stream" or (name.startswith("__") and name.endswith("__")):
            raise AttributeError(name)
        return getattr(self._stream, name)


def _shield_std_streams() -> None:
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is not None and not isinstance(stream, _FlushShield):
            try:
                setattr(sys, name, _FlushShield(stream))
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


class _sys_stdout_discarded:
    """``contextlib.redirect_stdout(io.StringIO())``: ``sys.stdout`` is a fresh
    ``StringIO`` for the block (``__enter__`` returns it), then the one before it
    again, also when the block raises or replaced ``sys.stdout`` itself. A class of
    its own, so that running a policy does not import ``contextlib``. One instance
    per ``with``."""

    def __init__(self) -> None:
        self._saved: Any = None

    def __enter__(self) -> io.StringIO:
        self._saved = sys.stdout
        sys.stdout = sink = io.StringIO()
        return sink

    def __exit__(self, *exc_info: object) -> bool:
        sys.stdout, self._saved = self._saved, None
        return False


def _policy_hook(policy: Any, name: str) -> Any:
    """A policy's optional attribute; None when it is absent or looking it up raises
    anything (``SystemExit`` included)."""
    try:
        return getattr(policy, name, None)
    except BaseException:
        return None


def _policy_flag(policy: Any, name: str) -> bool:
    """A policy's optional flag, read as truth; False when reading it raises."""
    try:
        return bool(getattr(policy, name, False))
    except BaseException:
        return False


def _is_deny(verdict: Any) -> bool:
    try:
        return verdict is not None and verdict.decision == Decision.DENY
    except Exception:
        return False


def _to_devnull(fd: int) -> None:
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        if null != fd:  # a closed fd is reused by os.open: then it is already done
            try:
                os.dup2(null, fd)
            finally:
                os.close(null)
    except OSError:
        pass


def _block(reason: str) -> int:
    """A deny that could not be written to stdout: its reason on stderr, exit 2.

    The interpreter flushes ``sys.stdout`` and ``sys.stderr`` again as it exits, and
    if either flush fails (a closed pipe) it replaces the exit status with 120, which
    would not block. So a stream that cannot be flushed now is discarded
    (``_discard_stream``); a healthy one is left alone. A write that fails only at
    exit is ``exit_hook``'s concern."""
    try:
        sys.stdout.flush()
    except BaseException:
        _discard_stream("stdout", 1)
    _write_stderr(reason + "\n")
    return 2


def _read_stdin() -> bytes:
    """All of stdin, keeping what was read when reading fails, as bash's ``$(cat)``
    does. Chunks of ``read1`` where the stream has it, else ``read``."""
    chunks: List[bytes] = []
    try:
        stream = sys.stdin.buffer
        read = getattr(stream, "read1", None) or stream.read
        while True:
            chunk = read(1 << 16)
            if not chunk:
                break
            chunks.append(chunk)
    except Exception:
        pass
    try:
        return b"".join(chunks)
    except Exception:
        return b""


def _load_guarded(policy_name: str) -> Tuple[Any, Optional[str], bool]:
    """``get_policy`` for a policy in ``_LOAD_FAILURE_DENY``: ``(policy, problem,
    stdout_ok)``. Its import's stdout is discarded (it would corrupt the hook's
    answer, and the launcher discards a failed hook's output too), and any failure,
    ``SystemExit`` included, is a ``problem`` rather than the end of the hook. If
    stdout cannot be set aside or put back, that is a problem too, and ``stdout_ok``
    is False: the policy, if it loaded, is kept, and its answer goes to stderr with
    exit 2."""
    policy: Any = None
    problem: Optional[str] = None
    try:
        with _stdout_fd_discarded(), _sys_stdout_discarded():
            try:
                policy = get_policy(policy_name)
            except PolicyLoadError as exc:
                problem = str(exc)
            except BaseException as exc:
                problem = "built-in policy %r could not be loaded (%s)" % (
                    policy_name, type(exc).__name__)
    except BaseException as exc:
        if policy is None and problem is None:
            problem = "stdout could not be set aside to load built-in policy %r (%s)" % (
                policy_name, type(exc).__name__)
        return policy, problem, False
    return policy, problem, True


def _load_failure(policy_name: str, hook_event: str, label: str, problem: str,
                  raw: bytes) -> int:
    """A built-in policy in ``_LOAD_FAILURE_DENY`` that cannot be loaded: what its
    governance launcher (a ``PreToolUse`` hook) does when its hook exits non-zero. It
    matches the input it captured before the hook ran (``raw``: bash drops NUL
    bytes) against its pattern: on a match the call is blocked, with the reason on
    stderr and exit 2, which holds whatever the failed import left on stdout; else a
    pass. Any other hook event: exit 1, as for every other policy."""
    import re  # only this failure needs it

    if hook_event != "PreToolUse":
        _note(problem, label, "exit 1")
        return 1
    if not re.search(_LOAD_FAILURE_DENY[policy_name], raw.replace(b"\0", b"")):
        _note(problem, label)
        return 0
    _note(problem, label, "blocking")
    return _block(_LOAD_FAILURE_REASON % policy_name)


def _reason(verdict: Any) -> str:
    try:
        return str(verdict.reason)
    except Exception:
        return "the policy denied this call"


def _error_exit(policy: Any, payload: dict, exc: BaseException, decided: Any, hook_event: str,
                render_verdict: Callable, stdout_ok: bool = True) -> Tuple[int, str]:
    """``(exit code, outcome)`` after the hook failed around ``evaluate``.

    A policy without an ``error_verdict`` fails open: 0. One with it fails as its
    governance original does:
    - a deny the policy already decided is kept (``decided``): it could not be
      rendered, so its reason goes to stderr with exit 2, which blocks the call;
    - otherwise ``error_verdict(payload, exc)`` names the verdict, None passing;
      ``payload`` is the hook input as read, before ``coerce_tool_input``;
    - if that raises, stderr and exit 2;
    - a verdict that cannot be rendered or written goes to stderr with exit 2."""
    fn = _policy_hook(policy, "error_verdict")
    if not callable(fn):
        return 0, "passing"
    if _is_deny(decided):
        return _block(_reason(decided)), "blocking"
    try:
        verdict = fn(payload, exc)
    except BaseException as err:
        # Its last-resort handler failed: block rather than pass.
        return _block("bulletproof-core: the policy's error handler raised %s; blocking "
                      "this call" % type(err).__name__), "blocking"
    if verdict is None:
        return 0, "passing"
    if not stdout_ok and _is_deny(verdict):
        return _block(_reason(verdict)), "blocking"
    try:
        out, code = render_verdict(verdict, hook_event)
        if out:
            sys.stdout.write(out)
            sys.stdout.flush()
        return code, "denying" if _is_deny(verdict) else "passing"
    except BaseException:
        return _block(_reason(verdict)), "blocking"


def exit_hook(code: int) -> None:
    """End a hook process with ``code``: ``exit_hook(main([...]))`` in an entry script.
    Before exit 2 (a block), ``sys.stdout`` and ``sys.stderr`` are shielded
    (``_FlushShield``), so that a write at exit (an ``atexit`` callback) to a closed
    pipe cannot make the interpreter's last flush turn the block into exit 120. Only
    here, at the process's end: ``run`` and ``main`` leave a caller's streams as they
    are. A fail-closed policy's status (``_FailClosedExit``) ends harder: the ``atexit``
    callbacks run, the streams are flushed best effort and the process ends with
    ``os._exit``, which skips the rest of the interpreter's shutdown (a buffered file
    object left open is not flushed; the install gate writes its files unbuffered)."""
    if type(code) is _FailClosedExit:
        # A fail-closed policy's status (``policies.declares_fail_closed``) must stay what
        # it is whatever the interpreter's shutdown would do: an ``atexit`` callback that
        # puts back an unshielded stream with output pending on a broken pipe would make
        # its last flush turn it into 120. So the callbacks run here, the streams are
        # flushed best effort (nothing about them is inspected first), and the process
        # ends with ``os._exit``.
        try:
            import atexit  # noqa: PLC0415 - only a fail-closed block needs it

            atexit._run_exitfuncs()
        except BaseException:
            pass
        for name in ("stdout", "stderr"):
            try:
                getattr(sys, name).flush()
            except BaseException:
                pass
        os._exit(int.__int__(code))
    if code == 2:
        _shield_std_streams()
    sys.exit(code)


class _FailClosedExit(int):
    """An exit status a fail-closed policy's run ends with (2 for a block, 0 for an answer
    on stdout): equal to that int everywhere, and recognised by ``exit_hook``, which then
    ends the process with ``os._exit``. Carried by the value ``run`` returns, so no state
    outlives a call."""

    __slots__ = ()


def _blocks_closed() -> int:
    """Exit 2 for a fail-closed policy (``_FailClosedExit``)."""
    return _FailClosedExit(2)


def main(argv: List[str]) -> int:
    """Run the hook for ``argv`` (without the program name); return the exit code."""
    return run(argv, label="claude_code_hook", hook_kinds=HOOK_KINDS, translate=to_core_event,
               render_verdict=render, judge_excerpt=_transcript_excerpt,
               chain_pass=_claude_code_chain_pass, state_dir=claude_code_state_dir)


def claude_code_state_dir() -> str:
    """The policies' state directory on Claude Code: ``<home>/.claude/state``, where
    ``<home>`` is ``os.path.expanduser("~")`` (``$HOME``, else the password database),
    the home ``pathlib.Path.home()`` gives the governance guards. ``""`` when no home
    can be found."""
    home = os.path.expanduser("~")
    if not home or home == "~":
        return ""
    return os.path.join(home, ".claude", "state")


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
    state_dir: Optional[Callable[[], str]] = None,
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

    Every policy gets a snapshot of this process's environment as ``ctx.env`` (a
    ``HostEnv``, whose repr shows no value); ``state_dir``, when
    given, returns the directory passed as ``ctx.state_dir`` (``""`` otherwise).

    The event's person comes from ``person.resolve_person`` (``BULLETPROOF_PERSON``), never
    from the payload. A setting that cannot be used is noted and changes nothing else.

    A policy may opt out of failing open with ``error_verdict(payload, exc)``. When
    translating the event, building the context, evaluating, rendering or writing
    raises, a deny it already decided is kept. Otherwise ``error_verdict`` names the
    verdict to write. A deny that cannot be written goes to stderr with exit 2
    (``_error_exit``). Only ``approval_gate`` has one, for governance's last-resort
    deny.
    """
    line = list(argv)
    try:
        argv, judge_opts, judge_problem = _split_judge_args(list(line))
        policy_name, hook_event, redactor = _parse_args(argv, hook_kinds)
    except _UsageError as exc:
        # A hook line that names a fail-closed policy anywhere (even as an option's value)
        # cannot switch it off with a bad option.
        if _names_fail_closed(line):
            _note(str(exc), label, "blocking")
            return _blocks_closed()
        _note(str(exc), label)
        return 0
    raw: Optional[bytes] = None
    stdout_ok = True
    if policy_name in _LOAD_FAILURE_DENY and not _registered_fail_closed(policy_name):
        raw = _read_stdin()  # first, as its launcher captures the input before the hook
        policy, problem, stdout_ok = _load_guarded(policy_name)
        if policy is None:
            return _load_failure(policy_name, hook_event, label,
                                 problem or "built-in policy %r could not be loaded" % policy_name,
                                 raw)
    else:
        try:
            policy = get_policy(policy_name)
        except BaseException as exc:
            if policy_name in BUILTIN_FAIL_CLOSED:   # it could not be loaded: not decided
                cause = exc
                # Exact type: isinstance could run a hostile ``__class__``.
                if type(exc) is PolicyLoadError and exc.__cause__ is not None:
                    cause = exc.__cause__   # what the import raised
                _note("policy %r could not be loaded (%s)" % (policy_name, type_name(cause)),
                      label, "blocking")
                return _blocks_closed()
            if issubclass(type(exc), PolicyLoadError):   # as ``except`` matches
                # Not a pass: exit 1, which a launcher that fails closed on a non-zero exit
                # turns into a deny.
                _note(str(exc), label, "exit 1")
                return 1
            if not issubclass(type(exc), KeyError):
                raise
            if _names_fail_closed(line):   # a judge option took the gate's name as its value
                _note("unknown policy %r on a line that names a fail-closed policy" % policy_name,
                      label, "blocking")
                return _blocks_closed()
            _note("unknown policy %r" % policy_name, label)
            return 0

    # A fail-closed policy blocks where every other policy passes (module docstring);
    # asking runs no policy code.
    failed = (2, "blocking") if declares_fail_closed(policy) else (0, "passing")

    try:
        # The launcher's input is bash's: NUL bytes dropped.
        if raw is not None:
            # A stray byte is kept (surrogateescape), so the call is decided. The
            # governance hook does the same in the C locale and passes the call in a
            # UTF-8 one; the core is the stricter of the two there.
            text = raw.replace(b"\0", b"").decode("utf-8", "surrogateescape")
        else:
            text = sys.stdin.buffer.read().decode("utf-8")
        payload = json.loads(text)
    except BaseException as exc:
        if failed[0] != 2 and not issubclass(type(exc), Exception):
            raise   # as on main for every other policy
        _note("could not parse the hook input (%s)" % type_name(exc), label, failed[1])
        return _blocks_closed() if failed[0] == 2 else 0
    if not isinstance(payload, dict):
        _note("hook input is not a JSON object", label, failed[1])
        return _blocks_closed() if failed[0] == 2 else 0
    received = payload
    if _policy_flag(policy, "coerce_tool_input") and not isinstance(payload.get("tool_input"), dict):
        # The policy reads a missing or non-object tool_input as {} (``approval_gate``,
        # as its governance original does), so such a call is decided, not passed.
        payload = dict(payload, tool_input={})
    try:
        event = translate(payload, hook_event)
    except BaseException as exc:
        if failed[0] != 2 and not issubclass(type(exc), Exception):
            raise   # as on main for every other policy
        if failed[0] == 2:
            # A payload with no command still passes (the install gate's guard read only a
            # Bash command); one that carries a command, or a translation that ended in
            # anything but an ordinary exception, is not decided.
            blocks = _has_command(payload) or not issubclass(type(exc), Exception)
            _note("could not translate the event (%s)" % type_name(exc), label,
                  "blocking" if blocks else "passing")
            return _blocks_closed() if blocks else 0
        code, outcome = _error_exit(policy, received, exc, None, hook_event, render_verdict,
                                    stdout_ok)
        _note("could not translate the event (%s)" % type_name(exc), label, outcome)
        return code

    decided = None  # the policy's verdict, once its evaluation has finished
    try:
        if event.kind not in policy.kinds:
            return 0
        if os.environ.get(IN_JUDGE_ENV) == "1" and event.kind.value in ("stop", "subagent_stop"):
            return 0
        if chain_pass is not None and chain_pass(payload, policy, hook_event):
            return 0
        person, person_note = resolve_person()
        if person_note:
            _note(person_note, label, "the check goes on")
        event = _replace(event, person=person)
        if judge_problem:
            _note(judge_problem, label, "a judged claim is refused")
            judge = MisconfiguredJudge(judge_problem)
        else:
            judge = CommandJudge(*judge_opts) if judge_opts is not None else None
        excerpt = judge_excerpt(payload) if (judge is not None and judge_excerpt is not None) else None
        cwd = payload.get("cwd")
        session = payload.get("session_id")
        ctx = PolicyContext(ancestry=ancestry, redactor_path=redactor, python_path=sys.executable,
                            judge=judge, judge_excerpt=excerpt, env=HostEnv(os.environ),
                            state_dir=state_dir() if state_dir is not None else "",
                            cwd=cwd if isinstance(cwd, str) else "",
                            session=session if isinstance(session, str) else "")
        answer = reserved(event, hook_event) if reserved is not None else None
        with _stdout_fd_discarded(), _sys_stdout_discarded():
            if answer is None:
                verdict = policy.evaluate(event, ctx)  # what a policy prints is discarded
            else:
                verdict, rehearsal = answer
                policy.evaluate(rehearsal, ctx)  # must finish before the reserved answer
            decided = verdict  # before the stdout restores, which can raise too
        out, code = render_verdict(verdict, hook_event)
    except BaseException as exc:  # SystemExit too: exit 2 would block the call
        if failed[0] == 2:
            _note("policy %r raised %s" % (policy_name, type_name(exc)), label, "blocking")
            try:
                if _is_deny(decided):
                    _block(_reason(decided))   # its reason on stderr: why the call is refused
            except BaseException:
                pass   # best effort: nothing here may stop the block
            return _blocks_closed()
        code, outcome = _error_exit(policy, received, exc, decided, hook_event, render_verdict,
                                    stdout_ok)
        _note("policy %r raised %s" % (policy_name, type_name(exc)), label, outcome)
        return code

    if not stdout_ok:
        # stdout could not be put back after loading the policy: it cannot carry the answer.
        if _is_deny(decided):
            _note("stdout could not be put back after loading %r" % policy_name, label, "blocking")
            return _block(_reason(decided))
        _note("stdout could not be put back after loading %r" % policy_name, label)
        return 0
    if out:
        try:
            written = sys.stdout.write(out)
            if failed[0] == 2 and not (type(written) is int and written == len(out)):
                raise OSError("short write")   # a gate's answer: counted in full, or not sent
            sys.stdout.flush()
        except BaseException as exc:
            # An answer that could not be delivered: a fail-closed policy blocks. Point
            # descriptor 1 at the null device first, so the interpreter's own flush at exit
            # cannot fail again and turn exit 2 into 120.
            if failed[0] == 2:
                _note("could not write the answer (%s)" % type_name(exc), label, "blocking")
                if sys.stdout is sys.__stdout__:
                    _to_devnull(1)
                return _blocks_closed()
            # For a policy with error_verdict, a decided deny is kept whatever ended the
            # write (SystemExit too). Every other policy behaves as before: an
            # Exception passes, anything else propagates.
            if callable(_policy_hook(policy, "error_verdict")) and _is_deny(decided):
                return _block(_reason(decided))
            if not isinstance(exc, Exception):
                raise
            return 0
    # A fail-closed policy's answer (a deny on stdout, exit 0) keeps its status through
    # the interpreter's shutdown too (``exit_hook``).
    return _FailClosedExit(code) if failed[0] == 2 else code


def _registered_fail_closed(name: str) -> bool:
    """True when the policy registered under ``name`` declares ``fail_closed``; an
    unloaded built-in is never imported to ask."""
    from bulletproof_core import policies as _policies  # noqa: PLC0415

    try:
        policy = _policies._POLICIES.get(name)
        return policy is not None and declares_fail_closed(policy)
    except BaseException:
        return False


def _names_fail_closed(argv):
    """True when an argument names a policy that declares ``fail_closed`` (or a built-in
    one that cannot be loaded).

    Every word not starting with ``-`` counts, option values too: on a line that does not
    parse, which word was meant as the policy cannot be known, so a gate's name standing
    as its own word anywhere blocks (``--opt=NAME`` cannot be the policy and is skipped). A
    name's posture is read from ``policies.BUILTIN_FAIL_CLOSED`` or from a policy already
    registered; an unloaded built-in is never imported to ask."""
    names = [arg for arg in argv if isinstance(arg, str) and not arg.startswith("-")]
    if any(name in BUILTIN_FAIL_CLOSED for name in names):
        return True
    # A registered policy only: an unloaded built-in is not imported to ask (its posture
    # is known from BUILTIN_FAIL_CLOSED, which a test keeps in step with every built-in).
    return any(_registered_fail_closed(name) for name in names)


def _has_command(payload):
    """True when the payload names a tool (a string ``tool_name``) and carries a non-empty
    string ``tool_input.command``: a call a fail-closed policy may have to decide."""
    try:
        tool_input = payload.get("tool_input")
        command = tool_input.get("command") if isinstance(tool_input, dict) else None
        named = isinstance(payload.get("tool_name"), str)
        return named and isinstance(command, str) and command != ""
    except Exception:
        return True


if __name__ == "__main__":
    exit_hook(main(sys.argv[1:]))
