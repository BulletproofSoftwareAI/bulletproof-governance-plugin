#!/usr/bin/env python3
"""Run one of the guards the plugin arms on install, unless its off switch is set.

hooks/hooks.json registers four guards through hooks/guard_run.sh, which runs this file
with the guard's name:

    destructive_action_guard   PreToolUse ""            (every tool, Monitor included)
    secret_output_guard        PreToolUse Bash|Monitor
    credential_write_guard     PreToolUse Write|Edit|MultiEdit|NotebookEdit + memory_store
    self_kill_guard            PreToolUse Bash          (Bash matchers see Monitor commands)

OFF SWITCHES. Each guard has its own key in ONE JSON config file, the first of these that
exists:

    1. guards.json beside this file (an administrator's file; root-owned in hardened mode)
    2. <your home>/.claude/governance/guards.json (yours)

    {"destructive_action_guard": false, "self_kill_guard": false}

A key set to false, 0, "off", "false", "no" or "0" switches that guard off; anything else,
or no key, leaves it on. The file is ignored (all guards stay on, with a note on stderr)
when it is a symlink, not a regular file, owned by anyone but you or root, group- or
world-writable, larger than 64 KiB, or not a JSON object. With a root-owned policy
directory (GOVERNANCE_POLICY_DIR set) only the administrator's file (1) is read.

NOTHING FROM THE ENVIRONMENT. A settings.json `env` block, a project's included, reaches
every hook process. So there is no environment variable for the switches, and "your home"
is the home directory the password database records for your user id: never $HOME and
never $CLAUDE_CONFIG_DIR, either of which a repository could point at a guards.json of its
own. For the same reason the destructive-action guard's session-wide environment override
(CLAUDE_CONFIRMED_DESTRUCTIVE) is not honoured for the copy armed here.

LIMIT, STATED PLAINLY: a file you own is a file the session can rewrite too. Hardened mode
(docs/HARDENED-MODE.md) closes that by installing an administrator's guards.json beside the
guards, root-owned; when it exists, yours is not read.

The guard runs in this process (runpy), with the same argv[0], __file__ and interpreter as
when it is run directly, so its own behaviour and failure posture are unchanged, apart
from the PLUGIN_ARMED flag it is given. (The four guards bulletproof-core decides run as
the core's hook entry instead; their own file is the fallback.)

BULLETPROOF-CORE. All four guards are ported to bulletproof-core, whose policies of the
same names decide here instead: the core is vendored under _vendor/bulletproof_core (_vendor/VENDORED.json pins the source commit
and each file's sha256; scripts/update_vendored_core.py refreshes it), and its Claude
Code hook entry runs in this process. Its golden corpus replays each guard's recorded
decisions through the policy with zero unlisted differences (each policy's docstring says
where it is stricter). Each vendored file is read once, checked against its pin, and
executed from those bytes (never searched for on sys.path); _vendor/
must not be a symlink and no file in it may resolve outside it (the compiled code is
cached in __pycache__, keyed by the source's pin). When the core cannot be
loaded that way, does not know the policy, or gives no answer that can be used (it crashes,
takes longer than CORE_SECONDS, prints something else, or passes the call with a note that
something went wrong), the guard's own file decides, as before. A note on stderr names the
core's version and what to update. LIMIT: a core that blocks or ignores the time limit, or leaves a
thread running, can still hang until the hook's own, and Claude Code then lets the call through. The guards' own files stay: they are
what the second-workstation installer copies, and what a guard falls back to.
For the destructive-action guard this launcher keeps two things the policy leaves to its
host: the switch-file refusal below, and the guard's review record of an unattended child's
memory deletion (_record_child_curation), written when the core decided (the guard's own file
writes its own).

The opt-in session_collision_guard and install_gate_guard, the approval gate
(hooks/approval_gate_hook.py) and the policy engine step of hooks/pre_tool_check.py decide
with the same vendored core, loaded through load_core() below; each keeps its own file as
the fallback.
"""
import importlib
import importlib.util
import io
import json
import marshal
import os
import pwd
import runpy
import signal
import stat
import sys

GUARDS = (
    "destructive_action_guard",
    "secret_output_guard",
    "credential_write_guard",
    "self_kill_guard",
)
# Decided by the vendored bulletproof-core policy of the same name (see BULLETPROOF-CORE).
CORE_POLICIES = (
    "destructive_action_guard",
    "secret_output_guard",
    "credential_write_guard",
    "self_kill_guard",
)
CONFIG_BASENAME = "guards.json"
CONFIG_MAX_BYTES = 64 * 1024
OFF_WORDS = frozenset({"off", "false", "no", "0"})
HERE = os.path.dirname(os.path.abspath(__file__))
# The account's home as the password database has it. Tests point a COPY of the plugin at
# a scratch home by editing this line; nothing at run time can change it.
USER_HOME = None


def _note(msg):
    try:
        sys.stderr.write("governance plugin_guard: %s\n" % msg)
    except Exception:
        pass


def _user_home():
    if USER_HOME:
        return USER_HOME
    try:
        return pwd.getpwuid(os.getuid()).pw_dir or None
    except (KeyError, OSError):
        return None   # a uid with no passwd entry: only the administrator's file applies


def config_paths():
    """The candidate config files, in the order they are tried."""
    paths = [os.path.join(HERE, CONFIG_BASENAME)]
    home = _user_home()
    if os.environ.get("GOVERNANCE_POLICY_DIR") is None and home:
        paths.append(os.path.join(home, ".claude", "governance", CONFIG_BASENAME))
    return paths


def read_config_file(path):
    """(JSON object, problem). (None, None) when the file does not exist. Never raises."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return None, None
    except OSError as e:
        return None, "cannot be opened (%s)" % type(e).__name__
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_uid not in (0, os.getuid()):
            return None, "owned by uid %d, not by you or root" % st.st_uid
        if st.st_mode & 0o022:
            return None, "group- or world-writable"
        if st.st_size > CONFIG_MAX_BYTES:
            return None, "larger than %d bytes" % CONFIG_MAX_BYTES
        data = os.read(fd, CONFIG_MAX_BYTES + 1)
    except OSError as e:
        return None, "cannot be read (%s)" % type(e).__name__
    finally:
        os.close(fd)
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, "not valid JSON"
    if not isinstance(obj, dict):
        return None, "not a JSON object"
    return obj, None


def load_config():
    """(settings, path or None). The first existing file wins; a refused one counts as
    found and yields no settings, so a broken admin file never falls back to the user's."""
    for path in config_paths():
        obj, problem = read_config_file(path)
        if problem is not None:
            _note("%s ignored: %s; every guard stays on" % (path, problem))
            return {}, path
        if obj is not None:
            return obj, path
    return {}, None


def is_off(value):
    if value is False:
        return True
    if type(value) is int:
        return value == 0
    if isinstance(value, str):
        return value.strip().lower() in OFF_WORDS
    return False


def guard_enabled(name):
    """False only when the config file in use switches this guard off. Never raises."""
    try:
        settings, _ = load_config()
        return not is_off(settings.get(name, True))
    except Exception as exc:  # noqa: BLE001 - a broken switch must leave the guard on
        _note("config not read (%s); %s stays on" % (type(exc).__name__, name))
        return True


# SWITCH-FILE PROTECTION. The off switches are a file the session's own user owns, so the
# agent could write it and switch the guards off before an action they would stop. Run on
# the destructive-action guard's hook (matcher "", every tool), before its own off switch is
# read, a tool call that would write a guards.json is refused: the operator edits that file
# by hand. "deny", not "ask", for the reason destructive_action_guard.py gives (an "ask" is
# auto-approved in some permission modes). Reading the file is not refused. This catches the
# plain forms (a Write/Edit/MultiEdit/NotebookEdit or any tool given a path ending in
# guards.json; a shell command naming guards.json that is not a plain read); an obfuscated
# command (the name built from parts, base64, a script file) can still get past it, which is
# what hardened mode's root-owned file closes.
SWITCH_PROTECTED_BY = "destructive_action_guard"
SHELL_TOOL_NAMES = ("Bash", "Monitor")
READ_ONLY_TOOL_NAMES = ("Read", "Grep", "Glob", "LS", "NotebookRead")
_READ_ONLY_SHELL = ("cat", "less", "more", "head", "tail", "jq", "grep", "rg", "ls", "stat",
                    "file", "wc", "diff", "test", "[", "python3 -m json.tool", "shasum",
                    "sha256sum", "md5", "md5sum")
_SHELL_WRITE_MARKS = (">", "|", ";", "&", "`", "$(", "\n")
SWITCH_DENY_REASON = (
    "Refused: this call would change a governance guard switch file (guards.json). Those "
    "switches turn safety guards off, so only the operator changes them, by hand, outside "
    "this session. Do not retry it another way. Tell the operator what you were trying to "
    "do and why, and let them decide.")


_PATH_KEY = ("path", "file", "dest", "target", "source", "uri", "name", "dir")


def _path_strings(value, depth=0, key=""):
    """String values held under a key that names a path (file_path, notebook_path, path,
    destination, source...), at any depth. Content and messages are not paths."""
    if depth > 6:
        return
    k = key.lower()
    if isinstance(value, str):
        if any(p in k for p in _PATH_KEY) or k in ("to", "from"):
            yield value
    elif isinstance(value, dict):
        for kk, v in value.items():
            for s in _path_strings(v, depth + 1, str(kk)):
                yield s
    elif isinstance(value, list):
        for v in value:
            for s in _path_strings(v, depth + 1, key):
                yield s


def _names_switch_file(text):
    return CONFIG_BASENAME in text.lower()


def _plain_read(cmd):
    """True for one simple read of a file: a read-only program, no redirect, pipe, chain or
    substitution. Anything else that names guards.json is treated as a write."""
    c = cmd.strip()
    if any(m in c for m in _SHELL_WRITE_MARKS):
        return False
    return any(c == p or c.startswith(p + " ") for p in _READ_ONLY_SHELL)


def targets_switch_file(payload):
    """True when this tool call would write, move or delete a guards.json. Never raises."""
    try:
        if not isinstance(payload, dict):
            return False
        tool = payload.get("tool_name") or ""
        tool_input = payload.get("tool_input") or {}
        if not isinstance(tool, str) or not isinstance(tool_input, dict):
            return False
        if tool in READ_ONLY_TOOL_NAMES:
            return False
        if tool in SHELL_TOOL_NAMES:
            cmd = tool_input.get("command")
            return isinstance(cmd, str) and _names_switch_file(cmd) and not _plain_read(cmd)
        # Any other tool (Write, Edit, MultiEdit, NotebookEdit, an MCP filesystem tool):
        # refused when a path argument's last part is guards.json.
        for s in _path_strings(tool_input):
            if os.path.basename(s.strip().rstrip("/\\")).lower() == CONFIG_BASENAME:
                return True
        return False
    except Exception:  # noqa: BLE001 - never crash the hook; the guard itself still runs
        return False


# AUDIT-KEY PROTECTION. Same hook and same reasons: audit_key_guard.py refuses a tool call
# that would read, copy or change the audit write gate's key (<data dir>/audit.token).
KEY_CHECK_SECONDS = 2   # with CORE_SECONDS for the guard after it, below the hook's 10


def _audit_key_refusal(payload):
    """The refusal text, or None. Never raises. A check that fails or takes too long refuses
    when a key was found, and passes the call when none was. Before the data directory has
    been looked at, it refuses with the write gate on and passes with it off, key or no key;
    a check that cannot be loaded, or not in time, passes."""
    installed, unclear = False, "Refused: the audit key (audit.token) check could not run."

    def too_slow(_signum, _frame):
        raise _CoreTooSlow()
    before = signal.signal(signal.SIGALRM, too_slow)
    signal.setitimer(signal.ITIMER_REAL, KEY_CHECK_SECONDS)
    try:
        spec = importlib.util.spec_from_file_location(
            "audit_key_guard", os.path.join(HERE, "audit_key_guard.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        unclear, installed = mod.UNCLEAR, mod.gate_on()   # until the files have been looked at
        keys, installed = mod.key_files()
        return mod.refusal(payload, keys, installed) if keys else None
    except (Exception, _CoreTooSlow) as exc:  # noqa: BLE001 - never crash the hook
        _note("the audit-key check did not finish (%s)" % type(exc).__name__)
        return unclear if installed else None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def _guard_deny(name, raw):
    """What guard ``name`` prints for ``raw`` when that is a deny, else None. For a call that
    is refused anyway: the guard still decides, and its deny is the one shown."""
    said, streams = io.StringIO(), (sys.stdin, sys.stdout)

    def too_slow(_signum, _frame):
        raise _CoreTooSlow()
    before = signal.signal(signal.SIGALRM, too_slow)
    signal.setitimer(signal.ITIMER_REAL, CORE_SECONDS)
    try:
        sys.stdin, sys.stdout = io.StringIO(raw), said
        _run_guard(name)
    except BaseException:  # noqa: BLE001 - a guard ends with SystemExit; the refusal stands
        pass
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)
        sys.stdin, sys.stdout = streams
    try:
        denied = json.loads(said.getvalue())["hookSpecificOutput"]["permissionDecision"] == "deny"
    except Exception:  # noqa: BLE001 - it said nothing, or nothing that can be read
        denied = False
    return said.getvalue() if denied else None


def _vendor_dir():
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), "_vendor")


def _read_pinned(vendor):
    """{module name: (path, source bytes, is_package)} for every vendored module, each file
    read once and checked against its sha256 in _vendor/VENDORED.json. Raises ImportError
    when _vendor/ is a symlink, the record is unreadable, or any recorded file is missing,
    is not a regular file, sits under a symlinked directory, or differs from its pin."""
    if os.path.islink(vendor):
        raise ImportError("_vendor/ is a symlink")
    plain_dirs = set()

    def read(path, rel):
        # Confinement without a realpath per file: a plain relative path, every directory
        # on the way a real directory (lstat, never a symlink), and the file itself opened
        # with O_NOFOLLOW, so nothing outside _vendor/ can be reached.
        parts = rel.split("/")
        if rel.startswith("/") or any(part in ("", ".", "..") for part in parts):
            raise ImportError("%r is not a plain relative path" % rel)
        for depth in range(1, len(parts)):
            sub = os.path.join(vendor, *parts[:depth])
            if sub not in plain_dirs:
                if not stat.S_ISDIR(os.lstat(sub).st_mode):
                    raise ImportError("%s is not a plain directory" % sub)
                plain_dirs.add(sub)
        # Non-blocking and regular files only: a FIFO must never stall the hook.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise ImportError("%s is not a regular file" % path)
            if os.fstat(fh.fileno()).st_size > _MAX_VENDORED_BYTES:
                raise ImportError("%s is larger than any vendored file" % path)
            return fh.read()

    try:
        record = json.loads(read(os.path.join(vendor, "VENDORED.json"), "VENDORED.json")
                            .decode("utf-8"))
        files = record["files"]
        modules = {}
        for rel, digest in files.items():
            path = os.path.join(vendor, rel)
            data = read(path, rel)
            if _sha256(data).hexdigest() != digest:
                raise ImportError("%s differs from its pin in VENDORED.json" % rel)
            if not rel.endswith(".py"):
                continue
            parts = rel[:-3].split("/")
            package = parts[-1] == "__init__"
            name = ".".join(parts[:-1] if package else parts)
            modules[name] = (path, data, package, digest)
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 - a missing file, bad JSON, a symlink (ELOOP)
        raise ImportError("the vendored core is not as pinned (%s)" % type(exc).__name__)
    if "bulletproof_core" not in modules:
        raise ImportError("VENDORED.json records no bulletproof_core package")
    return modules


class _PinnedCore(object):
    """Serves the bulletproof_core modules from the source bytes that were checked against
    their pins, so no file is read twice and no other bulletproof_core (sys.path,
    PYTHONPATH) can be imported in this process. The compiled code is cached next to the
    source (``__pycache__/<name>.<tag>.pinned``), keyed by the interpreter's magic number
    and the source's pinned sha256, and read only from a cache directory and file inside
    _vendor/ that the source's owner owns and no one else may write: the entry has the
    same trust as the source beside it."""

    def __init__(self, modules):
        self.modules = modules

    def find_spec(self, name, path=None, target=None):
        if name != "bulletproof_core" and not name.startswith("bulletproof_core."):
            return None
        entry = self.modules.get(name)
        if entry is None:
            raise ModuleNotFoundError("%s is not vendored" % name, name=name)
        spec = importlib.util.spec_from_loader(name, self, origin=entry[0],
                                               is_package=entry[2])
        spec.has_location = True
        return spec

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        path, data, _, digest = self.modules[module.__name__]
        exec(_pinned_code(path, data, digest), module.__dict__)


_MAX_VENDORED_BYTES = 4 * 1024 * 1024
# How long the core may take. The hooks have 10 seconds or more (hooks/hooks.json), and the
# guard's own file must still fit in when the core gives no answer.
CORE_SECONDS = 4


def _sha256(data):
    """sha256 from CPython's built-in module when there is one: importing hashlib loads
    OpenSSL, about 4 ms on every hook call."""
    for name in ("_sha2", "_sha256"):   # 3.12+, then 3.9-3.11
        try:
            return importlib.import_module(name).sha256(data)
        except (ImportError, AttributeError):
            continue
    import hashlib
    return hashlib.sha256(data)


def _trusted_like(st, owner):
    """True when ``st`` belongs to ``owner`` and only the owner may write it."""
    return st.st_uid == owner and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _own_cache_dir(path):
    """``__pycache__`` beside ``path`` (whose directories _read_pinned found plain) when it
    is itself a plain directory (lstat: not a symlink), owned by the source's owner and
    writable only by it, creating it if absent; None otherwise (a root-owned install the
    user cannot write then compiles on every call)."""
    cache_dir = os.path.join(os.path.dirname(path), "__pycache__")
    try:
        owner = os.lstat(path).st_uid
        if not os.path.lexists(cache_dir):
            os.mkdir(cache_dir, 0o755)
        st = os.lstat(cache_dir)
        if not stat.S_ISDIR(st.st_mode) or not _trusted_like(st, owner):
            return None
    except OSError:
        return None
    return cache_dir, owner


def _pinned_code(path, data, digest):
    """The code object for ``data`` (the pinned source at ``path``), from the cache when its
    key matches, else compiled and (best effort) cached. The cache is used only in the
    package's own __pycache__ directories, inside _vendor/; anywhere else it is ignored."""
    tag = getattr(sys.implementation, "cache_tag", None)
    key = importlib.util.MAGIC_NUMBER + bytes.fromhex(digest)
    cache = None
    found = _own_cache_dir(path) if tag else None
    if found:
        cache_dir, owner = found
        cache = os.path.join(cache_dir, "%s.%s.pinned" % (os.path.basename(path)[:-3], tag))
        try:
            fd = os.open(cache, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as fh:
                st = os.fstat(fh.fileno())
                if stat.S_ISREG(st.st_mode) and _trusted_like(st, owner):
                    blob = fh.read(16 * 1024 * 1024)
                    # marshal runs no code on load, but the code it returns is run: the
                    # entry is trusted exactly as the source beside it is (same directory
                    # inside _vendor/, same owner, writable by no one else), and is used
                    # only for the source bytes whose pin is in its key.
                    if blob[:len(key)] == key:
                        return marshal.loads(blob[len(key):])
        except (OSError, ValueError, EOFError, TypeError):
            pass
    code = compile(data, path, "exec", dont_inherit=True)
    if cache and _may_write_cache():
        try:
            import tempfile   # only when writing: keeps the cached path's start-up short
            fd, tmp = tempfile.mkstemp(dir=cache_dir, suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(key + marshal.dumps(code))
                os.replace(tmp, cache)   # stays 0600: only the owner ever reads it
            except BaseException:
                os.unlink(tmp)
                raise
        except Exception:  # noqa: BLE001 - a read-only install just compiles every time
            pass
    return code


# Apple's Python 3 (Command Line Tools and Xcode, CPython 3.9) writes bytecode only under
# a per-user prefix it derives from $HOME (~/Library/Caches/com.apple.python). When the
# environment is ignored (-I or -E, which every hook here runs with) or there is no HOME it
# has no prefix, and it sets sys.dont_write_bytecode itself: an interpreter default, not a
# request. These are the interpreters whose base prefix lies under:
_APPLE_PYTHON_PREFIXES = ("/Library/Developer/CommandLineTools/", "/Applications/")


def _apple_python():
    try:
        prefix = os.path.realpath(sys.base_prefix) + "/"
    except Exception:  # noqa: BLE001
        return False
    return sys.platform == "darwin" and prefix.startswith(_APPLE_PYTHON_PREFIXES) and (
        prefix.startswith(_APPLE_PYTHON_PREFIXES[0])
        or "/Contents/Developer/Library/Frameworks/Python3.framework/" in prefix)


def _may_write_cache():
    """False when bytecode writing was switched off on purpose: -B, or PYTHONDONTWRITEBYTECODE
    set to a non-empty value (read from os.environ, so it counts under -I too). True when
    the flag is not set, and when it is only Apple's own default described above (Apple's
    Python under -I or -E, or without HOME, with no pycache prefix). What cannot be told
    apart: -B given together with -I or -E on Apple's Python, which looks exactly like that
    default on 3.9 (no sys.orig_argv); no hook here passes -B."""
    if os.environ.get("PYTHONDONTWRITEBYTECODE"):
        return False
    if not sys.dont_write_bytecode:
        return True
    return (getattr(sys, "pycache_prefix", None) is None
            and (bool(sys.flags.ignore_environment) or not os.environ.get("HOME"))
            and _apple_python())


def load_core(modules, check=None):
    """Import each module in ``modules`` (``bulletproof_core...`` names) from the pinned
    bytes of _vendor/bulletproof_core only, and return them in the same order. The pinned
    finder stays on sys.meta_path, so a module the core imports later (lazily) is served
    the same way, and nothing else of that name can be. Raises ImportError when a
    bulletproof_core module is loaded already (it stays), or whatever the import raised,
    leaving no bulletproof_core module and no finder of this call behind; the caller then
    runs its own file."""
    if any(m == "bulletproof_core" or m.startswith("bulletproof_core.") for m in sys.modules):
        raise ImportError("a bulletproof_core module was already loaded")
    finder = _PinnedCore(_read_pinned(_vendor_dir()))
    sys.meta_path.insert(0, finder)
    try:
        loaded = [importlib.import_module(m) for m in modules]
        if check is not None:
            check(loaded)
        return loaded
    except BaseException:
        sys.meta_path.remove(finder)   # leave nothing behind for the fallback run
        for m in [m for m in sys.modules
                  if m == "bulletproof_core" or m.startswith("bulletproof_core.")]:
            del sys.modules[m]
        raise


def load_core_hook(name):
    """The vendored core's Claude Code hook module, with policy ``name`` imported (see
    load_core)."""
    return load_core(["bulletproof_core.adapters.claude_code_hook",
                      "bulletproof_core.policies." + name], _can_decide(name))[0]


def _can_decide(name):
    """An older core can match its pins and still not be able to decide."""
    def check(modules):
        if not callable(getattr(modules[0], "main", None)):
            raise ImportError("the core's hook has no main")
        sys.modules["bulletproof_core.policies"].get_policy(name)   # KeyError: it does not know it
    return check


# The destructive-action guard's review record of a memory deletion made by the unattended
# session-remember child (destructive_action_guard.py, record_child_curation): its carve-out
# allows such a memory_forget and relies on this after-the-fact record. The core policy
# decides the same and writes nothing; its curation_audit_record names exactly the calls the
# guard records, and this writes the guard's record for them, to the guard's file.
CURATION_CHILD_ENV = "CLAUDE_REMEMBER_CHILD"


def _record_child_curation(policy, raw):
    """Best effort, like the guard's: never raises, never changes the decision."""
    try:
        if not os.environ.get(CURATION_CHILD_ENV):
            return
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return
        tool = payload.get("tool_name") or ""
        if tool in SHELL_TOOL_NAMES:
            return
        record = policy.curation_audit_record(tool, payload.get("tool_input") or {})
        if record is None:
            return
        from datetime import datetime, timezone
        from pathlib import Path
        log = Path.home() / ".claude" / "state" / "memory-forget-review.jsonl"
        log.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": record["tool"],
            "memory_ids": record["memory_ids"],
            "query": record["query"],
            "session_id": (os.environ.get("CLAUDE_REMEMBER_PARENT_SESSION")
                           or os.environ.get("CLAUDE_SESSION_ID")),
        }
        fd = os.open(str(log), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except Exception:  # noqa: BLE001 - an audit write must never block a tool call
        pass


class _CoreTooSlow(BaseException):
    pass


def _usable(text):
    """True for what the core prints: nothing (the call passes), a deny or ask, or a rewritten
    input. It never prints an "allow", which would skip Claude Code's permission prompt."""
    if not text.strip():
        return True
    try:
        answer = json.loads(text)["hookSpecificOutput"]
        return answer.get("permissionDecision") in ("deny", "ask") or (
            "permissionDecision" not in answer and isinstance(answer.get("updatedInput"), dict))
    except RecursionError:   # a rewritten input nested very deeply, which the core can print
        return text.startswith('{"hookSpecificOutput": {')
    except Exception:  # noqa: BLE001 - anything else is not an answer
        return False


def _core_identity():
    """The vendored core's version and commit, as far as they can be read. Only for a note."""
    import re

    def find(rel, pattern):
        try:
            fd = os.open(os.path.join(_vendor_dir(), rel), os.O_RDONLY | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as fh:
                if stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    return re.search(pattern, fh.read(64 * 1024).decode("utf-8")).group(1)
        except (OSError, ValueError, AttributeError):
            pass
        return "unknown"

    return "version %s, commit %s" % (
        find("bulletproof_core/__init__.py", r'(?m)^__version__ = "([\w.+-]{1,40})"'),
        find("VENDORED.json", r'"commit": *"([0-9a-f]{7})'))


def run_core(name, raw):
    """Decide with the vendored core policy ``name`` on the hook input ``raw`` (bytes); None
    when the core gives no usable answer (the caller then runs the guard's own file)."""
    said, noted, late = io.StringIO(), io.StringIO(), []

    def too_slow(_signum, _frame):
        late.append(True)   # kept: the core turns an exception in a policy into a pass
        raise _CoreTooSlow()

    streams = sys.stdin, sys.stdout, sys.stderr
    problem, step = None, "be loaded"
    # The answer is what the core writes to sys.stdout. Descriptor 1 is the null device while it
    # runs, so nothing it writes there can stand in front of the answer or take its place.
    real_out = os.dup(1)
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, 1)
    os.close(null)
    before = signal.signal(signal.SIGALRM, too_slow)
    signal.setitimer(signal.ITIMER_REAL, CORE_SECONDS)
    try:
        hook = load_core_hook(name)
        step = "decide"
        args = [name]
        if name == "secret_output_guard":
            args += ["--redactor", os.path.join(HERE, "redact-secrets.py")]
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
        sys.stdout, sys.stderr = said, noted
        code = hook.main(args)
        if code != 0:
            problem = "it returned %.40r, not 0" % (code,)
        elif not _usable(said.getvalue()):
            problem = "its answer cannot be read"
        elif noted.getvalue() and not said.getvalue():
            problem = "it reported a problem"
    except BaseException as exc:  # noqa: BLE001 - a missing, broken, foreign or older core
        problem = type(exc).__name__
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)
    sys.stdin, sys.stdout, sys.stderr = streams
    try:
        sys.stdout.flush()   # what the core left in the first stdout's buffer goes to the null device
    except (OSError, ValueError):
        pass
    os.dup2(real_out, 1)
    os.close(real_out)
    if late:
        problem = "no answer in %d seconds" % CORE_SECONDS
    if noted.getvalue():
        sys.stderr.write(noted.getvalue()[:2000])
    if problem is None:
        sys.stdout.write(said.getvalue())
        if name == SWITCH_PROTECTED_BY:
            _record_child_curation(sys.modules["bulletproof_core.policies." + name], raw)
        return 0
    _note("the vendored bulletproof-core could not %s (%s); running %s.py. The core is %s. If this "
          "note keeps coming, update the governance plugin: it brings the core it needs."
          % (step, problem, name, _core_identity()))
    return None


def _replayable_stdin(raw):
    """A text stdin that gives ``raw`` back, in the encoding and error mode of the one it
    was read from, with the bytes underneath (``.buffer``): the core hook reads bytes, a
    guard file reads text."""
    enc = getattr(sys.stdin, "encoding", None) or "utf-8"
    errors = getattr(sys.stdin, "errors", None) or "strict"
    try:
        data = raw.encode(enc, errors)
    except (UnicodeError, LookupError):
        enc, errors = "utf-8", "surrogateescape"
        data = raw.encode(enc, errors)
    return io.TextIOWrapper(io.BytesIO(data), encoding=enc, errors=errors)


def main(argv):
    name = argv[1] if len(argv) > 1 else ""
    if name not in GUARDS:
        _note("unknown guard name %r (passing)" % name)
        return 0
    payload = None
    if name == SWITCH_PROTECTED_BY:
        try:
            raw = sys.stdin.read()
        except Exception:  # noqa: BLE001
            raw = ""
        try:
            payload = json.loads(raw)
        except (ValueError, RecursionError):
            payload = None
        reason = SWITCH_DENY_REASON if targets_switch_file(payload) else None
        said = None
        if reason is None and raw.strip():
            reason = _audit_key_refusal(payload)
            said = _guard_deny(name, raw) if reason and guard_enabled(name) else None
        if reason:
            print(said.strip() if said else json.dumps({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason}}))
            return 0
        sys.stdin = _replayable_stdin(raw)  # the core (or the guard) reads the same payload
    if not guard_enabled(name):
        try:
            sys.stdin.read()  # drain, so the writer never sees a broken pipe
        except Exception:
            pass
        return 0
    if name in CORE_POLICIES:
        try:
            raw = sys.stdin.buffer.read()
        except Exception:  # noqa: BLE001
            raw = b""
        if run_core(name, raw) is not None:
            return 0
        # The guard reads the same payload, a byte that is not UTF-8 included (as under -X utf8).
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8", errors="surrogateescape")
    return _run_guard(name)


def _run_guard(name):
    """Run the guard's own file on sys.stdin."""
    path = os.path.join(HERE, name + ".py")
    if not os.path.isfile(path):
        _note("%s is missing (passing)" % path)
        return 0
    sys.argv = [path]
    # The guard's directory first, as when it is run directly (python -I leaves it out).
    sys.path.insert(0, HERE)
    try:
        runpy.run_path(path, init_globals={"PLUGIN_ARMED": True}, run_name="__main__")
    except Exception as exc:  # noqa: BLE001 - the guards fail open on their own errors too
        _note("%s raised %s (passing)" % (name, type(exc).__name__))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
