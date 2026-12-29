"""The input and output ``install_gate_guard`` decides with: its default host.

``install_gate_guard`` holds the decision; everything it reads from or writes to the
machine goes through one of these methods, so a test, a replay or a launcher can give it
another host (``InstallGateGuard(host)``). This is the guard's own I/O from
bulletproof-governance-plugin ``guards/install_gate_guard.py`` at ``governance--v0.5.0``,
unchanged in what it checks and in the text of every refusal it raises:

- ``now`` / ``monotonic``: the clock.
- ``root_policy_dirs``, ``user_policy_dir``, ``lexists``, ``getuid``, ``owner_problem``,
  ``trusted_text``: the policy directory. A root tier is accepted only root-owned; the
  user tier owned by this user or root. Neither a directory nor a file may be a symlink
  or group- or world-writable; each file is read through one descriptor opened with
  ``O_NOFOLLOW | O_NONBLOCK``, checked again on that descriptor, at most 4 MiB, UTF-8.
- ``fetch``: one registry lookup. Only the policy's ``PROXY`` is used (or none: the
  environment's proxy variables and ``no_proxy`` are never read), no redirect is
  followed (a 3xx comes back to the policy, which decides), the certificates trusted are
  OpenSSL's compiled-in bundle plus ``CA_FILE`` (``SSL_CERT_FILE`` / ``SSL_CERT_DIR`` are
  not read), an answer is at most 64 MiB, a request at most 8 s, and nothing is asked
  once less than 0.5 s of the policy's deadline is left. The deadline holds for the whole
  lookup, name resolution and TLS included: a registry that keeps sending a byte at a
  time is no longer waited for once it is reached (the guard bounded each wait only).
  ``CA_FILE`` is checked again, owner and mode, on the descriptor its certificates are
  read from.
- ``default_log``, ``append_log``: one JSON line appended to a regular file (never a
  FIFO or a symlink), created ``0640`` in a ``0750`` directory. A failure is ``False``,
  never an exception.
- ``approver``, ``list_requests``, ``read_request``: the approver. ``approver`` returns
  ``(backend, config)``, or raises ``NotConfigured`` when there is none (the default);
  the request files are read without following a link, regular files of at most 64 KiB.

Standard library only. ``ssl`` and ``urllib.request`` are imported by the first lookup,
so a command that never reaches a registry does not pay for them.
"""

from __future__ import annotations

import _thread
import json
import os
import stat
import time
from pathlib import Path

from .install_gate_guard import Refuse  # which loads threading: see there

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Callable, Iterable, List, Optional, Tuple

__all__ = ["InstallGateHost", "NotConfigured", "ROOT_POLICY_DIRS", "default_log_path",
           "default_user_policy_dir"]

ROOT_POLICY_DIRS = ("/usr/local/governance-lib/install-gate", "/opt/bp/etc/install-gate")
_FILE_CAP = 4 * 1024 * 1024
_BODY_CAP = 64 * 1024 * 1024
_REQUEST_READ_CAP = 64 * 1024
REQUEST_TIMEOUT = 8.0
_CUTOFF_GRACE = 0.5
_READ_CHUNK = 1 << 16
_MAX_LOOKUPS = 16             # lookups alive in a process: in flight, or given up on
_LOOKUPS: list = []
_LOOKUPS_LOCK = _thread.allocate_lock()


def _after_fork_in_child() -> None:
    """A child has none of its parent's lookup threads, and the lock may have been held by
    one of them when the parent forked."""
    global _LOOKUPS_LOCK
    _LOOKUPS_LOCK = _thread.allocate_lock()
    _LOOKUPS[:] = []


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


class NotConfigured(Exception):
    """No approver: every command that needs a person is refused."""


def default_user_policy_dir() -> Path:
    """``~/.claude/state/install-gate``; a path that cannot exist when there is no home."""
    try:
        return Path.home() / ".claude" / "state" / "install-gate"
    except (RuntimeError, KeyError, OSError):      # no HOME and no passwd entry: no user tier
        return Path("/nonexistent/.claude/state/install-gate")


def default_log_path() -> str:
    """``~/.claude/governance/logs/install-gate.log``, the guard's own fallback."""
    return str(Path.home() / ".claude" / "governance" / "logs" / "install-gate.log")


class InstallGateHost:
    """The machine as ``install_gate_guard`` sees it. Every argument is optional:

    - ``root_policy_dirs`` / ``user_policy_dir``: where the policy directory is looked for;
    - ``default_log``: the log when the policy names no ``LOG`` (a path, or a callable
      returning one; a launcher passes its own data directory's log here);
    - ``approver``: a callable returning ``(backend, config)`` (see the policy's module
      docstring), or None for no approver;
    - ``clock`` / ``monotonic``: ``time.time`` and ``time.monotonic``.
    """

    def __init__(self, root_policy_dirs: Iterable[str] = ROOT_POLICY_DIRS,
                 user_policy_dir: Any = None, default_log: Any = None,
                 approver: Optional[Callable[[], Tuple[Any, Any]]] = None,
                 clock: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self.root_policy_dirs = tuple(str(d) for d in root_policy_dirs)
        self.user_policy_dir = str(user_policy_dir if user_policy_dir is not None
                                   else default_user_policy_dir())
        self._default_log = default_log
        self._approver = approver
        self._clock = clock
        self._monotonic = monotonic

    # ------------------------------------------------------------------ the clock

    def now(self) -> float:
        return self._clock()

    def monotonic(self) -> float:
        return self._monotonic()

    # ------------------------------------------------------------------ the policy directory

    def lexists(self, path: str) -> bool:
        return os.path.lexists(path)

    def getuid(self) -> int:
        return os.getuid()

    def owner_problem(self, path: str, uids: tuple, want_dir: bool) -> Optional[str]:
        """Why ``path`` cannot be trusted as the policy's, or None."""
        try:
            st = os.lstat(path)
        except OSError:
            return f"{path} is missing"
        if stat.S_ISLNK(st.st_mode):
            return f"{path} is a symlink"
        if want_dir and not stat.S_ISDIR(st.st_mode):
            return f"{path} is not a directory"
        if not want_dir and not stat.S_ISREG(st.st_mode):
            return f"{path} is not a regular file"
        if st.st_uid not in uids:
            return f"{path} is owned by uid {st.st_uid}"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{path} is group- or world-writable"
        return None

    def trusted_text(self, path: str, uids: tuple) -> str:
        """The text of a policy file; raises ``Refuse`` when it cannot be trusted or read."""
        why = self.owner_problem(path, uids, False)
        if why:
            raise Refuse(f"install-gate policy refused: {why}")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise Refuse(f"install-gate policy refused: cannot open {path} ({type(exc).__name__})")
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid not in uids
                    or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or st.st_size > _FILE_CAP):
                raise Refuse(f"install-gate policy refused: {path} changed while it was read, "
                             "or is too large")
            return os.read(fd, _FILE_CAP).decode("utf-8", "strict")
        except UnicodeDecodeError:
            raise Refuse(f"install-gate policy refused: {path} is not UTF-8")
        finally:
            os.close(fd)

    # ------------------------------------------------------------------ the registries

    def fetch(self, url: str, pol: Any, deadline: float) -> Tuple[int, Optional[dict]]:
        """(status, parsed JSON or None). Raises ``Refuse`` when the registry cannot be asked.

        404 and 410 come back as ``(status, None)``; a redirect as
        ``(status, {"location": ...})``, never followed."""
        remaining = deadline - self.monotonic()
        if remaining <= 0.5:
            raise Refuse("the registry could not be asked in time")
        # Everything after this check, the imports and the TLS setup included, runs on a
        # worker the gate stops waiting for just after the deadline: a wait the guard's own
        # timeout ends still fails as the guard's did ("unreachable"); the cutoff ends what
        # that timeout cannot.
        cutoff = deadline + _CUTOFF_GRACE
        return _within(lambda: cutoff - self.monotonic(),
                       lambda stop: self._ask(url, pol, deadline, stop))

    def _ask(self, url: str, pol: Any, deadline: float, stop: Any) -> Tuple[int, Optional[dict]]:
        """One lookup, as the guard made it; ``fetch`` bounds how long it is waited for, and
        once it has stopped waiting (``stop`` set) the answer is read no further."""
        import urllib.error  # noqa: PLC0415 - here: only a lookup pays for urllib and ssl
        import urllib.request  # noqa: PLC0415

        req = urllib.request.Request(url, headers={"Accept": "application/json",
                                                   "User-Agent": "governance-install-gate"})

        handlers = [_fixed_proxy({"http": pol.proxy, "https": pol.proxy}) if pol.proxy
                    else urllib.request.ProxyHandler({}), _no_redirect()]
        if req.type == "https":                    # the scheme as urllib will send it
            handlers.append(urllib.request.HTTPSHandler(context=_tls_context(pol)))
        opener = urllib.request.build_opener(*handlers)
        left = deadline - self.monotonic()         # after the TLS setup
        if left <= 0:
            raise Refuse("the registry could not be asked in time")
        try:
            with opener.open(req, timeout=min(REQUEST_TIMEOUT, left)) as resp:
                body = _read_body(resp, stop)
                if len(body) > _BODY_CAP:
                    raise Refuse("the registry's answer is too large to check")
                status = resp.status
        except urllib.error.HTTPError as exc:
            try:
                if exc.code in (404, 410):
                    return exc.code, None
                if exc.code in _REDIRECTS:             # not followed here: the caller decides
                    return exc.code, {"location": str(exc.headers.get("Location", ""))[:500]}
                raise Refuse(f"the registry answered HTTP {exc.code}")
            finally:
                exc.close()                            # its body is never read
        except Refuse:
            raise
        except Exception as exc:  # noqa: BLE001
            raise Refuse(f"the registry is unreachable ({type(exc).__name__})")
        if status != 200:
            raise Refuse(f"the registry answered HTTP {status}")
        try:
            doc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise Refuse("the registry's answer is not JSON")
        if not isinstance(doc, dict):
            raise Refuse("the registry's answer is not a JSON object")
        return 200, doc

    # ------------------------------------------------------------------ the log

    def default_log(self) -> str:
        if self._default_log is None:
            return default_log_path()     # no home: raises, and the hook blocks (fail closed)
        if callable(self._default_log):
            return str(self._default_log())
        return str(self._default_log)

    def append_log(self, path: str, line: str) -> bool:
        """Append ``line`` to ``path``: True when it was written."""
        try:
            os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
            # The log is the session account's file: a FIFO planted there would block a plain
            # open and the hook would be killed. Non-blocking, and only a regular file.
            # Owner read/write and group read, no access for others: the same reach as its
            # 0750 directory, and a record never holds the command text.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                         stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return False
                data = line.encode("utf-8")
                # One write: a record is appended whole or reported as not written (finishing
                # a short write could interleave with another hook's record). A fragment is
                # ended with a newline, best effort, so the next record starts its own line.
                if os.write(fd, data) != len(data):
                    try:
                        os.write(fd, b"\n")
                    except OSError:
                        pass
                    return False
            finally:
                os.close(fd)
            return True
        except OSError:
            return False

    # ------------------------------------------------------------------ the approver

    def approver(self) -> Tuple[Any, Any]:
        """``(backend, config)``; raises ``NotConfigured`` when there is no approver, and
        whatever the configured callable raises when it cannot be used."""
        if self._approver is None:
            raise NotConfigured("no approver is configured here")
        return self._approver()

    def list_requests(self, cfg: Any) -> Optional[List[str]]:
        """The names in the approver's request directory, or None when it cannot be read."""
        try:
            return os.listdir(str(cfg.requests))
        except OSError:
            return None

    def read_request(self, cfg: Any, name: str) -> Optional[bytes]:
        """A request file's bytes, or None: not openable without following a link, not a
        regular file, larger than 64 KiB, or unreadable."""
        try:
            fd = os.open(os.path.join(str(cfg.requests), name),
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > _REQUEST_READ_CAP:
                return None
            return os.read(fd, _REQUEST_READ_CAP + 1)
        except OSError:
            return None
        finally:
            os.close(fd)


_REDIRECTS = (301, 302, 303, 307, 308)


def _within(left: Any, call: Any) -> Any:
    """``call()``'s result, or ``Refuse`` once ``left()`` (the seconds to the cutoff,
    measured again after the worker starts) reaches 0, whatever the lookup
    is waiting on: a name to resolve, an address to connect to, a TLS handshake, an answer
    that arrives a byte at a time. A socket timeout bounds one wait only, so a registry or
    a proxy could otherwise hold the gate past its budget and past its launcher's limit,
    leaving the call without an answer. ``call(stop)`` runs on a daemon thread the gate
    stops waiting for; ``stop`` is set then, and the lookup reads its answer no further
    (it otherwise ends with its own timeouts, or with the process; like a daemon thread,
    it never holds the process open). An answer counts only
    if the worker had it by the cutoff. A process keeps at most ``_MAX_LOOKUPS`` lookups,
    in flight or given up on (one stuck resolving a name cannot see ``stop``): each is
    counted under a lock from before its thread starts until the thread's own last step
    (a start that fails or is interrupted leaves it counted, never uncounted); past that,
    and when no thread can be started, the registry is not asked. A forked child starts
    with none."""
    if left() <= 0:
        raise Refuse("the registry could not be asked in time")
    # Nothing here imports (threading included): an import another thread holds would
    # keep the caller waiting before the cutoff could bound it.
    stop = _Flag()
    token = _Lookup()
    box: list = []

    def run() -> None:
        try:
            value = call(stop)
            box.append((left() >= 0, True, value))
        except BaseException as exc:  # noqa: BLE001 - handed to the waiting thread
            box.append((left() >= 0, False, exc))
        finally:
            try:
                _uncount(token)
            finally:
                token.finish()

    lock = _LOOKUPS_LOCK
    if not lock.acquire(True, max(0.0, left())):
        raise Refuse("the registry could not be asked in time")
    try:
        if left() <= 0:
            raise Refuse("the registry could not be asked in time")
        if len(_LOOKUPS) >= _MAX_LOOKUPS:
            raise Refuse("the registry could not be asked: earlier lookups are still stuck")
        _LOOKUPS.append(token)                 # counted before it starts
        try:
            # The low-level start returns as soon as the thread exists: it waits neither
            # for the thread to run nor on threading's own registry lock.
            _start_thread(run, ())
        except Exception:  # noqa: BLE001 - no thread, or a signal handler's raise right after
            # Whether a thread was created cannot be told from here, so the lookup stays
            # counted: only its own thread uncounts it (at worst, after many failed starts
            # in one process, its registry is no longer asked: closed, never open).
            stop.set()
            raise Refuse("the registry could not be asked: its lookup could not be started") from None
        except BaseException:
            stop.set()
            raise
    finally:
        lock.release()
    try:
        _wait_for(token, max(0.0, left()))
    finally:
        if not box:
            stop.set()
    if not box or not box[0][0]:
        stop.set()
        raise Refuse("the registry could not be asked in time")
    _in_time, ok, value = box[0]
    if ok:
        return value
    raise value


class _Flag:
    """Set once, by the waiting thread; read by the lookup's (a bool's store is atomic)."""

    __slots__ = ("_set",)

    def __init__(self) -> None:
        self._set = False

    def set(self) -> None:
        self._set = True

    def is_set(self) -> bool:
        return self._set


class _Lookup:
    """What counts one lookup: a lock held until its thread's last step releases it."""

    __slots__ = ("_running",)

    def __init__(self) -> None:
        self._running = _thread.allocate_lock()
        self._running.acquire()

    def finish(self) -> None:
        self._running.release()

    def wait(self, seconds: float) -> bool:
        """True if its thread has finished; waits at most ``seconds``. One wait per lookup:
        a wait that saw it finish takes the lock, and a second would not see it."""
        if seconds <= 0:
            return self._running.acquire(False)
        return self._running.acquire(True, min(seconds, _thread.TIMEOUT_MAX))


_start_thread = _thread.start_new_thread


def _wait_for(token: Any, seconds: float) -> None:
    token.wait(seconds)


def _uncount(token: Any) -> None:
    """A lookup's thread, at its own last step: no longer counted."""
    with _LOOKUPS_LOCK:
        if token in _LOOKUPS:
            _LOOKUPS.remove(token)


def _read_body(resp: Any, stop: Any) -> bytearray:
    """The answer's body, at most ``_BODY_CAP + 1`` bytes, as the guard's one ``read`` got
    it, read in pieces of what has arrived (``read1``) so a lookup the gate has stopped
    waiting for (``stop`` set) ends at its next piece instead of reading on."""
    body = bytearray()
    while len(body) <= _BODY_CAP:
        if stop.is_set():
            raise Refuse("the registry could not be asked in time")
        piece = resp.read1(min(_READ_CHUNK, _BODY_CAP + 1 - len(body)))
        if not piece:
            break
        body += piece
    return body


def _fixed_proxy(proxies: dict) -> Any:
    """The configured PROXY for every lookup. The stock handler skips its proxy for any host
    in no_proxy / NO_PROXY (and the macOS exceptions): the environment would choose the
    route. PROXY never carries credentials (load_policy refuses them)."""
    import urllib.parse  # noqa: PLC0415
    import urllib.request  # noqa: PLC0415

    class _FixedProxy(urllib.request.ProxyHandler):
        def proxy_open(self, req, proxy, type):  # noqa: A002 - the stdlib's signature
            proxy_type, _user, _password, hostport = urllib.request._parse_proxy(proxy)
            req.set_proxy(urllib.parse.unquote(hostport), proxy_type or req.type)
            return None

    return _FixedProxy(proxies)


def _no_redirect() -> Any:
    import urllib.request  # noqa: PLC0415

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_a, **_k):   # a 3xx answer is a failure, never followed
            return None

    return _NoRedirect()


def _tls_context(pol: Any) -> Any:
    """The certificates the lookups trust: OpenSSL's compiled-in bundle plus the policy's
    CA_FILE. SSL_CERT_FILE and SSL_CERT_DIR are not read: the session's environment must
    not choose them. (On Windows the system store is used, as Python does.)"""
    import ssl  # noqa: PLC0415

    if os.name == "nt":
        ctx = ssl.create_default_context()
    else:
        paths = ssl.get_default_verify_paths()
        cafile = paths.openssl_cafile if os.path.isfile(paths.openssl_cafile or "") else None
        capath = paths.openssl_capath if os.path.isdir(paths.openssl_capath or "") else None
        if cafile or capath:
            ctx = ssl.create_default_context(cafile=cafile, capath=capath)
        elif pol.ca_file:
            return ssl.create_default_context(cadata=_ca_text(pol.ca_file, pol.ca_uids))
        else:
            raise Refuse("no certificate bundle at OpenSSL's default path; set CA_FILE in "
                         "the gate's policy")
    if pol.ca_file:
        ctx.load_verify_locations(cadata=_ca_text(pol.ca_file, pol.ca_uids))
    return ctx


def _ca_text(path: str, uids: Optional[tuple] = None) -> str:
    """CA_FILE's text, read through one descriptor: no link, a regular file, at most 1 MiB,
    and (``uids`` given) owned by one of them and not group- or world-writable, as the
    policy checked it by path (so it cannot be swapped between a check and the read)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise Refuse(f"CA_FILE cannot be opened ({exc.strerror})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 20:
            raise Refuse("CA_FILE is not a regular file of at most 1 MiB")
        if uids is not None and st.st_uid not in uids:
            raise Refuse(f"CA_FILE is owned by uid {st.st_uid}")
        if uids is not None and st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise Refuse("CA_FILE is group- or world-writable")
        data = os.read(fd, (1 << 20) + 1)
    finally:
        os.close(fd)
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise Refuse("CA_FILE is not a PEM text file") from None
