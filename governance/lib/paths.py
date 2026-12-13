"""Where governance keeps its per-user data, and the one-time move out of the plugin root.

WHY THIS EXISTS
    Up to 0.2.0 the audit database, the hook logs and the editable ``state/*.yaml`` all
    lived inside the plugin directory. Claude Code installs every plugin version into its
    own directory (``<plugins>/cache/<marketplace>/<plugin>/<version>/``), so each update
    started a new, empty audit trail and dropped the operator's edits to the YAML files.

WHERE DATA LIVES (first match wins)
    1. ``GOVERNANCE_DATA_DIR``              explicit override.
    2. ``CLAUDE_PLUGIN_DATA``               the persistent per-plugin directory Claude Code
                                            gives hook processes (``<plugins>/data/<id>/``),
                                            kept across plugin updates.
    3. derived ``<plugins>/data/<plugin>-<marketplace>/`` when this code runs from a
       marketplace cache directory without that variable (a command run through the Bash
       tool, or a standalone script such as scripts/run-hitl-api.sh). Same id rule as
       Claude Code: every character other than a letter, digit, ``_`` or ``-`` becomes ``-``.
    4. ``${CLAUDE_CONFIG_DIR:-~/.claude}/governance/`` otherwise (a git checkout, or
       ``--plugin-dir`` without the variable).

    hooks/lib/data-dir.sh implements the same order for the bash wrappers;
    tests/test_data_dir.py checks that the two agree.

LAYOUT
    <data>/audit.db (+ -wal, -shm)   audit trail      (GOVERNANCE_AUDIT_DB overrides the file)
    <data>/audit-buffer.json          write-ahead buffer for the audit bus
    <data>/active-manifests.json      manifest registry
    <data>/session-state.json         per-session counters
    <data>/manifests/                 agent manifests (unknown.yaml seeded from the template)
    <data>/*.yaml                     editable policy files, seeded once from the plugin's
                                      read-only templates in <plugin>/state/
    <data>/logs/                      hook logs (was <plugin>/governance/state/)
    <data>/migrated/<label>/          untouched copies of every legacy directory migrated
                                      (owner-only: directories 0700, files 0600)
    <data>/.migrated-from-plugin-root.json   migration marker (the run happens once)

MIGRATION (``ensure_data_dir``)
    Runs once per data directory, under an exclusive lock. Sources are the current plugin
    root and, when this code runs from a marketplace cache, its sibling version directories
    (``<plugins>/cache/<marketplace>/<plugin>/*/``; Claude Code keeps a superseded version
    for 14 days). A sibling that is a symlink is never a source, wherever it points: it
    could name a tree that is not an install of this plugin, and a real sibling directory
    is found on its own. ``GOVERNANCE_LEGACY_ROOTS`` (colon-separated plugin directories)
    replaces that automatic list; set it empty to migrate nothing.
    ``python -m governance.lib.paths --migrate-from DIR`` imports one more old install
    later (same rules, safe to repeat).
    For each source, oldest first:
      * the whole legacy ``state/`` and ``governance/state/`` trees are copied to
        ``migrated/<label>/`` (SQLite files through the backup API, so WAL content is kept).
        ``<label>`` is ``<plugin>-<version>`` for a cache directory, else the directory's
        name. Each label belongs to one source path (its realpath, recorded in the marker,
        so a relative, absolute or symlinked spelling of the same directory is the same
        source): a different source with the same name gets ``<label>-2``, ``<label>-3``,
        ..., and a repeat run of a source reuses its own label. Without a marker entry an
        archive folder already on disk is never reused. The archive is made owner-only
        (0700/0600).
        An archived file is never overwritten: a repeat run skips an ``audit.db`` whose
        content is already archived and writes a changed one to ``audit.<n>.db`` beside it;
      * audit events are merged into ``<data>/audit.db``: the first database is copied
        whole, later ones are added with INSERT OR IGNORE on the unique ``event_id``;
      * a YAML file, a manifest, a JSON state file or a log is copied to its live place
        only when that place is still empty, taking the newest source that has it; a live
        file, edited or not, is never overwritten by a migration.
    Nothing in a source is changed or deleted. A best-effort ``state/.migrated-to`` note is
    written next to each source's old data.
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import shutil
import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Optional

MARKER_NAME = ".migrated-from-plugin-root.json"
LOCK_NAME = ".migrate.lock"
TEMPLATE_YAMLS = (
    "classification-patterns.yaml",
    "host-allowlist.yaml",
    "security-config.yaml",
    "tool-tiers.yaml",
)
TEMPLATE_MANIFESTS = ("unknown.yaml",)
# Runtime files that moved from <plugin>/state/ to <data>/ (audit.db is handled apart).
# session-state.json is not carried over (only archived under migrated/): its
# audit_session_id and pending_gate belong to the old install's last session, and a
# copied id used to scope the delegation cap to one session forever.
LEGACY_STATE_FILES = ("audit-buffer.json", "active-manifests.json", "audit.token")
_AUDIT_DB_FILES = ("audit.db", "audit.db-wal", "audit.db-shm")
_ID_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")

_ensured: set = set()


def code_root() -> Path:
    """The plugin directory this code was loaded from (templates live here)."""
    return Path(os.path.abspath(__file__)).parents[2]


def _config_dir() -> Path:
    env = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(env) if env else Path.home() / ".claude"


def cache_layout(root: Path) -> Optional[tuple]:
    """(plugins_root, marketplace, plugin, version) when root is <plugins>/cache/<m>/<p>/<v>."""
    parts = root.parts
    if len(parts) >= 5 and parts[-4] == "cache":
        return Path(*parts[:-4]), parts[-3], parts[-2], parts[-1]
    return None


def plugin_data_id(plugin: str, marketplace: str) -> str:
    return _ID_UNSAFE.sub("-", "%s@%s" % (plugin, marketplace))


def data_dir() -> Path:
    """Resolve the data directory without creating or migrating anything."""
    env = os.environ.get("GOVERNANCE_DATA_DIR")
    if env:
        return Path(env)
    env = os.environ.get("CLAUDE_PLUGIN_DATA")
    if env:
        return Path(env)
    layout = cache_layout(code_root())
    if layout is not None:
        plugins_root, market, plugin, _ver = layout
        return plugins_root / "data" / plugin_data_id(plugin, market)
    return _config_dir() / "governance"


def template_path(name: str) -> Path:
    return code_root() / "state" / name


def state_file(name: str) -> Path:
    """Path of an editable YAML policy file: the data-dir copy, else the shipped template."""
    d = ensure_data_dir()
    p = d / name
    if p.exists():
        return p
    return template_path(name)


# ---------------------------------------------------------------------------
# Root-owned policy files (_handoff/.../governance/policy-files-interface.md)
# ---------------------------------------------------------------------------
# When GOVERNANCE_POLICY_DIR names a directory, the five policy files are read from there
# and nowhere else. The directory, every parent up to /, and each file must be owned by
# root (uid 0) with no group or other write bit, so the agent's own user cannot loosen
# its guard. A file that fails any check is never read: the caller uses its strict
# defaults, and the refusal is logged and shown at session start. With the variable
# unset, the data-dir copy is used as before (the plugin-only tier, a known limitation
# in SECURITY.md), still opened with O_NOFOLLOW.
POLICY_DIR_ENV = "GOVERNANCE_POLICY_DIR"
POLICY_FILES = TEMPLATE_YAMLS + ("manifests/unknown.yaml",)
POLICY_OWNER_UID = 0  # tests may add their own uid; uid 0 is always trusted
POLICY_MAX_BYTES = 1 << 20
POLICY_LOG_NAME = "policy-errors.log"


class PolicyRead:
    """The outcome of reading one policy file.

    text: the file content, or None. refused: why a file was not used (None when it was
    used, or when the variable is unset and the file simply does not exist). policy_mode:
    True when GOVERNANCE_POLICY_DIR is set, so None text means "use strict defaults".
    """

    __slots__ = ("name", "text", "path", "refused", "policy_mode")

    def __init__(self, name, text, path, refused, policy_mode):
        self.name, self.text, self.path = name, text, path
        self.refused, self.policy_mode = refused, policy_mode

    @property
    def strict(self) -> bool:
        """True when the caller must use its strict defaults instead of any file."""
        return self.policy_mode and self.text is None


def _policy_name_ok(name: str) -> bool:
    """One of the four policy YAMLs, or manifests/<one segment>.yaml."""
    if name in TEMPLATE_YAMLS:
        return True
    if not (isinstance(name, str) and name.startswith("manifests/") and name.endswith(".yaml")):
        return False
    seg = name[len("manifests/"):-len(".yaml")]
    return bool(seg) and "/" not in seg and "\\" not in seg and not seg.startswith(".") \
        and "\x00" not in seg


def policy_dir() -> Optional[Path]:
    """The configured policy dir, or None when the variable is unset. Set but empty is
    policy mode with an unusable dir (strict defaults), never the plugin-only tier."""
    v = os.environ.get(POLICY_DIR_ENV)
    if v is None:
        return None
    return Path(v)


def _trusted_owner(uid: int) -> bool:
    return uid == 0 or uid == POLICY_OWNER_UID


def _describe(path, st, why: str) -> str:
    return "%s refused (uid %d, mode %04o, %s)" % (path, st.st_uid, st.st_mode & 0o7777, why)


def _check_node(path: Path, st, want_dir: bool) -> Optional[str]:
    import stat as _stat
    if want_dir and not _stat.S_ISDIR(st.st_mode):
        return _describe(path, st, "not a directory")
    if not want_dir and not _stat.S_ISREG(st.st_mode):
        return _describe(path, st, "not a regular file")
    if not _trusted_owner(st.st_uid):
        return _describe(path, st, "not owned by root")
    if st.st_mode & 0o022:
        return _describe(path, st, "group or other can write it")
    # Root-owned with no group or other write is not writable by a non-root uid through
    # the mode bits, but an ACL (macOS chmod +a, POSIX ACLs) can still grant write.
    me = os.geteuid()
    if me != 0 and me != POLICY_OWNER_UID and _writable_by_me(path):
        return _describe(path, st, "writable by you")
    return None


def _writable_by_me(path) -> bool:
    try:
        if os.access in os.supports_effective_ids:
            return os.access(str(path), os.W_OK, effective_ids=True)
        return os.access(str(path), os.W_OK)
    except Exception:
        return True  # cannot tell: treat as writable (refuse)


_MAX_SYMLINKS = 40


def policy_mode() -> bool:
    """True when GOVERNANCE_POLICY_DIR is set (even empty): the root-owned policy tier."""
    return os.environ.get(POLICY_DIR_ENV) is not None


def hook_agent_id() -> str:
    """The agent id a hook resolves its manifest for. CLAUDE_AGENT_ID picks the manifest
    and the agent can set it, so with a policy dir it is ignored ("unknown", the
    top-level session; nothing in the shipped stack sets it)."""
    if policy_mode():
        return "unknown"
    return os.environ.get("CLAUDE_AGENT_ID", "unknown") or "unknown"


def _resolve_policy_dir(d: Path, allow_dotdot: bool = False):
    """(the resolved dir, None) when d is safe to read from, else (None, why).

    The path is resolved here one component at a time, the way the kernel walks it, and
    EVERY node met is checked: each directory must pass _check_node, and each symlink
    (in the path as given or inside a link's target) must be owned by root and sit in a
    directory that already passed. The agent can therefore change no link or dir along
    the way, so the resolved path that is returned, and then read, is the one checked."""
    import stat as _stat
    if not d.is_absolute():
        return None, "%s refused (not an absolute path)" % d
    if ".." in d.parts and not allow_dotdot:
        return None, "%s refused (.. in the path)" % d
    cur = Path("/")
    try:
        st = os.lstat("/")
    except OSError as e:
        return None, "/ refused (%s)" % (e.strerror or type(e).__name__)
    why = _check_node(cur, st, want_dir=True)
    if why:
        return None, why
    todo = list(d.parts[1:])
    hops = 0
    while todo:
        name = todo.pop(0)
        if name in ("", "."):
            continue
        if name == "..":  # only from a link target; cur is real, so its parent is too
            cur = cur.parent
            continue
        nxt = cur / name
        try:
            st = os.lstat(str(nxt))
        except OSError as e:
            return None, "%s refused (%s)" % (nxt, e.strerror or type(e).__name__)
        if _stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > _MAX_SYMLINKS:
                return None, "%s refused (too many symlinks)" % d
            if not _trusted_owner(st.st_uid):
                return None, _describe(nxt, st, "a symlink not owned by root")
            try:
                target = Path(os.readlink(str(nxt)))
            except OSError as e:
                return None, "%s refused (%s)" % (nxt, e.strerror or type(e).__name__)
            if target.is_absolute():
                cur = Path("/")
                todo = list(target.parts[1:]) + todo
            else:
                todo = list(target.parts) + todo
            continue
        why = _check_node(nxt, st, want_dir=True)
        if why:
            return None, why
        cur = nxt
    return cur, None


def root_file_refusal(path, _hops: int = 0) -> Optional[str]:
    """None when path is a regular file root owns and nobody else can write, reached through
    directories and symlinks that pass the policy-dir rules (_resolve_policy_dir); else
    why not. In policy mode the hook wrappers source or run a file only when this passes."""
    import stat as _stat
    p = Path(str(path))
    if not p.is_absolute():
        return "%s refused (not an absolute path)" % p
    if p.name in ("", ".", ".."):
        return "%s refused (not a file name)" % p
    parent, why = _resolve_policy_dir(p.parent, allow_dotdot=_hops > 0)
    if why:
        return why
    q = parent / p.name
    try:
        st = os.lstat(str(q))
    except OSError as e:
        return "%s refused (%s)" % (q, e.strerror or type(e).__name__)
    if _stat.S_ISLNK(st.st_mode):
        if _hops >= _MAX_SYMLINKS:
            return "%s refused (too many symlinks)" % p
        if not _trusted_owner(st.st_uid):
            return _describe(q, st, "a symlink not owned by root")
        try:
            target = Path(os.readlink(str(q)))
        except OSError as e:
            return "%s refused (%s)" % (q, e.strerror or type(e).__name__)
        return root_file_refusal(target if target.is_absolute() else parent / target, _hops + 1)
    return _check_node(q, st, want_dir=False)


def interpreter_refusal(py) -> Optional[str]:
    """None when py (the governance venv's python) may run a hook in policy mode: the
    interpreter and every link to it pass root_file_refusal, and the venv dir, its lib dir
    and each site-packages dir pass the dir rules, so no module can be planted. Else why
    not. A venv the agent's user can write is the same hole as GOVERNANCE_PYTHON."""
    why = root_file_refusal(py)
    if why:
        return why
    venv = Path(str(py)).parent.parent
    real, why = _resolve_policy_dir(venv)
    if why:
        return why
    for d in [real / "lib"] + sorted(real.glob("lib/python*")) \
            + sorted(real.glob("lib/python*/site-packages")):
        if d.exists():
            _, why = _resolve_policy_dir(d)
            if why:
                return why
    cfg = real / "pyvenv.cfg"
    if not os.path.lexists(str(cfg)):
        return None
    why = root_file_refusal(cfg)
    if why:
        return why
    # The base installation the venv runs on (its stdlib): `home` and the lib dirs beside it.
    try:
        home = next((ln.split("=", 1)[1].strip() for ln in open(str(cfg), encoding="utf-8")
                     if ln.split("=", 1)[0].strip() == "home"), None)
    except (OSError, UnicodeDecodeError) as e:
        return "%s refused (%s)" % (cfg, type(e).__name__)
    if home:
        h = Path(home)
        for d in [h] + sorted(h.parent.glob("lib/python3*")):
            if d.is_absolute() and d.exists():
                _, why = _resolve_policy_dir(d)
                if why:
                    return why
    return None


# The earlier names, kept for callers outside this module. Both functions return the reason
# a path is refused (None when it may be used), so they are named for that.
trusted_root_file = root_file_refusal
trusted_interpreter = interpreter_refusal


def _read_nofollow(path: Path, check: bool, nofollow: bool = True) -> str:
    """Read a file opened with O_NOFOLLOW (nofollow=False follows a symlink, as the
    unset mode always did); with check, refuse it unless it passes the ownership rules
    on the open descriptor (no race between check and read)."""
    flags = os.O_RDONLY | (getattr(os, "O_NOFOLLOW", 0) if nofollow else 0) \
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if check:
            why = _check_node(path, st, want_dir=False)
            if why:
                raise PermissionError(why)
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode):
            raise PermissionError("%s refused (not a regular file)" % path)
        chunks, total = [], 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            if check and total > POLICY_MAX_BYTES:
                raise PermissionError("%s refused (larger than %d bytes)" % (path, POLICY_MAX_BYTES))
            chunks.append(b)
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


_reported = set()


def _report(line: str, applies: str = "using strict defaults") -> None:
    """Log a refusal once per process to <data>/logs/policy-errors.log (never raises)."""
    if line in _reported:
        return
    _reported.add(line)
    try:
        d = log_dir()
        d.mkdir(parents=True, exist_ok=True)
        with open(d / POLICY_LOG_NAME, "a", encoding="utf-8") as f:
            f.write("%s governance: policy %s; %s\n"
                    % (datetime.now(timezone.utc).isoformat(), line, applies))
    except Exception:
        pass


_config_reported = set()


def config_problem(name: str, why: str, applies: str) -> None:
    """Say loudly that a policy file could not be used: once per process on stderr (so the
    session shows it) and in <data>/logs/policy-errors.log. Never raises. Used for a file
    that is missing or does not parse when GOVERNANCE_POLICY_DIR is unset, where the old
    behaviour was to fall back without a word."""
    line = "%s: %s" % (name, why)
    if line not in _config_reported:
        _config_reported.add(line)
        try:
            sys.stderr.write("governance: policy file %s; %s\n" % (line, applies))
        except Exception:
            pass
    _report(line, applies)


def read_policy(name: str) -> PolicyRead:
    """Read one of POLICY_FILES under the rules above. Never raises."""
    if not _policy_name_ok(name):
        raise ValueError("not a policy file: %r" % name)
    d = policy_dir()
    if d is None:
        try:
            p = (manifests_dir() / name[len("manifests/"):]) if name.startswith("manifests/") \
                else state_file(name)
        except Exception as e:
            return PolicyRead(name, None, None, "%s (%s)" % (name, type(e).__name__), False)
        try:
            # Unset mode reads as main did: a symlinked data-dir file (dotfile managers
            # do this) is still followed.
            return PolicyRead(name, _read_nofollow(p, check=False, nofollow=False), p, None,
                              False)
        except FileNotFoundError:
            return PolicyRead(name, None, p, None, False)
        except Exception as e:
            return PolicyRead(name, None, p, "%s refused (%s)" % (p, e), False)
    real, why = _resolve_policy_dir(d)
    p = real / name if real is not None else d / name
    if not why and "/" in name:
        sub_real, why = _resolve_policy_dir(p.parent)
        if sub_real is not None:
            p = sub_real / p.name
    if not why:
        try:
            return PolicyRead(name, _read_nofollow(p, check=True), p, None, True)
        except FileNotFoundError:
            why = "%s refused (missing)" % p
        except PermissionError as e:
            why = str(e)
        except OSError as e:
            # ELOOP: the file is a symlink (O_NOFOLLOW)
            why = "%s refused (%s)" % (p, "a symlink" if e.errno == errno.ELOOP
                                       else (e.strerror or type(e).__name__))
        except UnicodeDecodeError:
            why = "%s refused (not UTF-8)" % p
    _report(why)
    return PolicyRead(name, None, p, why, True)


def policy_warnings() -> List[str]:
    """One line per refused policy file, for the session-start banner. [] when unset."""
    if policy_dir() is None:
        return []
    out = []
    for name in POLICY_FILES:
        r = read_policy(name)
        if r.refused:
            out.append("governance: policy %s; using strict defaults" % r.refused)
    return out


def audit_db_path() -> Path:
    override = os.environ.get("GOVERNANCE_AUDIT_DB")
    if override:
        return Path(override)
    return ensure_data_dir() / "audit.db"


def audit_buffer_path() -> Path:
    return ensure_data_dir() / "audit-buffer.json"


def manifests_dir() -> Path:
    """<policy dir>/manifests with GOVERNANCE_POLICY_DIR set (GOVERNANCE_MANIFESTS_DIR is
    then ignored: it would repoint the guard at agent-writable files); else as before."""
    d = policy_dir()
    if d is not None:
        return d / "manifests"
    env = os.environ.get("GOVERNANCE_MANIFESTS_DIR")
    if env:
        return Path(env)
    return ensure_data_dir() / "manifests"


def log_dir() -> Path:
    return ensure_data_dir() / "logs"


# ---------------------------------------------------------------------------
# Creation, seeding, migration
# ---------------------------------------------------------------------------
@contextmanager
def _locked(d: Path) -> Iterator[None]:
    fh = open(d / LOCK_NAME, "a")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fh, fcntl.LOCK_UN)
        finally:
            fh.close()


def ensure_data_dir() -> Path:
    """Create the data directory, migrate legacy state once, seed templates. Never raises
    for migration problems: they are recorded in the marker and in logs/migration.log."""
    d = data_dir()
    key = str(d)
    if key in _ensured:
        return d
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    if not (d / MARKER_NAME).exists():
        with _locked(d):
            if not (d / MARKER_NAME).exists():
                migrate_legacy(d)
    _seed_templates(d)
    _ensured.add(key)
    return d


def _seed_templates(d: Path) -> None:
    for name in TEMPLATE_YAMLS:
        _copy_if_absent(template_path(name), d / name)
    for name in TEMPLATE_MANIFESTS:
        _copy_if_absent(code_root() / "state" / "manifests" / name, d / "manifests" / name)


def _copy_if_absent(src: Path, dst: Path) -> bool:
    if dst.exists() or not src.is_file():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".tmp-%d" % os.getpid())
    shutil.copyfile(src, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dst)
    return True


def legacy_sources(root: Optional[Path] = None) -> List[Path]:
    """Plugin directories that may hold pre-0.3.0 state: siblings first (oldest to newest),
    the current root last. Only directories with a state/ or governance/state/ entry.
    GOVERNANCE_LEGACY_ROOTS (colon-separated) replaces the automatic list."""
    env = os.environ.get("GOVERNANCE_LEGACY_ROOTS")
    if env is not None and root is None:
        return [Path(x) for x in env.split(":") if x and _has_legacy_data(Path(x))]
    root = root or code_root()
    found = []
    layout = cache_layout(root)
    if layout is not None:
        try:
            for sib in root.parent.iterdir():
                if sib == root or not sib.is_dir() or sib.is_symlink():
                    continue
                found.append(sib)
        except OSError:
            pass
        found.sort(key=_source_age)  # a symlinked sibling is skipped above: see MIGRATION
    found.append(root)
    return [s for s in found if _has_legacy_data(s)]


def _source_age(p: Path) -> float:
    db = p / "state" / "audit.db"
    try:
        return (db if db.exists() else p).stat().st_mtime
    except OSError:
        return 0.0


def _has_legacy_data(src: Path) -> bool:
    st = src / "state"
    if any((st / n).exists() for n in _AUDIT_DB_FILES + LEGACY_STATE_FILES):
        return True
    if (src / "governance" / "state").is_dir():
        return True
    mdir = st / "manifests"
    if mdir.is_dir() and any(m.name not in TEMPLATE_MANIFESTS for m in mdir.glob("*.yaml")):
        return True
    return False


def _label(src: Path) -> str:
    layout = cache_layout(src)
    base = "%s-%s" % (layout[2], layout[3]) if layout else src.name or "root"
    return re.sub(r"[^A-Za-z0-9_.-]", "-", base).lstrip(".") or "root"


def _path_key(p) -> str:
    return os.path.realpath(str(p))


_UNRESOLVED = "unresolved:"  # never equal to a _path_key, which is always absolute


def _label_owners(d: Path) -> dict:
    """label -> source path key, for every archive label an earlier run recorded; the first
    run that recorded a label owns it. Since 0.3.3 the marker holds the resolved path. A
    relative path written by 0.3.0-0.3.2 (``--migrate-from`` given a relative DIR) cannot be
    resolved now, as the directory it was relative to is unknown: its label stays owned by
    no source that can be named, so it is never reused (that source gets a new label)."""
    owners: dict = {}
    try:
        runs = json.loads((d / MARKER_NAME).read_text()).get("runs", [])
    except (OSError, ValueError, AttributeError):
        return owners
    for run in runs if isinstance(runs, list) else []:
        for s in run.get("sources", []) if isinstance(run, dict) else []:
            if isinstance(s, dict) and isinstance(s.get("label"), str) and isinstance(s.get("path"), str):
                p = s["path"]
                owners.setdefault(s["label"], _path_key(p) if os.path.isabs(p) else _UNRESOLVED + p)
    return owners


def _unique_label(src: Path, d: Path, owners: dict) -> str:
    """The archive label of src: the first label it owns from an earlier run, however its
    path is spelled now (keys are resolved paths), else the first of <label>, <label>-2, ...
    that no other source owns and that is not on disk yet. Claims the label in owners, so
    two same-named sources of one run get different labels."""
    key = _path_key(src)
    for label, owner in owners.items():
        if owner == key:
            return label
    base, n = _label(src), 1
    while True:
        label = base if n == 1 else "%s-%d" % (base, n)
        owner = owners.get(label)
        if owner is None and not (d / "migrated" / label).exists():
            owners[label] = key
            return label
        n += 1


def _make_private(top: Path) -> None:
    """Archives hold copies of old audit trails: owner-only whatever the umask (copies
    keep the source's 0644, new dirs get 0755 under the usual umask 022)."""
    if not top.is_dir() or top.is_symlink():
        return
    for p in [top] + sorted(top.rglob("*")):
        try:
            if p.is_symlink():
                continue
            os.chmod(p, 0o700 if p.is_dir() else 0o600)
        except OSError:
            pass


@contextmanager
def _staged_copy(db: Path, work: Path) -> Iterator[Path]:
    """Yield a private copy of a legacy SQLite db and its -wal, made in a temp dir under work.

    Every read of an old database goes through such a copy, never the file itself: even a
    read-only SQLite connection to a WAL database creates -wal/-shm files beside it, and the
    migration promises to leave its sources exactly as it found them. The -wal is copied too,
    so events an old session never checkpointed are kept; the -shm index is rebuilt."""
    import tempfile
    with tempfile.TemporaryDirectory(dir=str(work), prefix=".migrate-") as tmp:
        staged = Path(tmp) / "audit.db"
        shutil.copyfile(db, staged)
        wal = Path(str(db) + "-wal")
        if wal.is_file():
            shutil.copyfile(wal, Path(str(staged) + "-wal"))
        yield staged


def _sqlite_backup(src: Path, dst: Path) -> None:
    """Copy a SQLite db (WAL content included) to dst through the backup API."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    s = sqlite3.connect(str(src), timeout=10)
    try:
        t = sqlite3.connect(str(dst), timeout=10)
        try:
            s.backup(t)
        finally:
            t.close()
    finally:
        s.close()


def _count(conn: sqlite3.Connection) -> int:
    try:
        return int(conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])
    except sqlite3.Error:
        return 0


def _merge_events(src: Path, dst: Path) -> int:
    """INSERT OR IGNORE every audit event of src into dst (by event_id). Returns rows added."""
    """src must be a staged copy (see _staged_copy)."""
    t = sqlite3.connect(str(dst), timeout=10)
    try:
        t.execute("ATTACH DATABASE ? AS old", (str(src),))
        try:
            old_cols = [r[1] for r in t.execute("PRAGMA old.table_info(audit_events)")]
            if not old_cols:
                return 0
            new_cols = [r[1] for r in t.execute("PRAGMA main.table_info(audit_events)")]
            if not new_cols:
                t.execute("CREATE TABLE main.audit_events AS SELECT * FROM old.audit_events WHERE 0")
                new_cols = old_cols
            from governance.lib import audit_chain
            if audit_chain.is_chained(t):
                # The live trail is hash-chained and its triggers refuse a raw INSERT, so
                # each legacy event is appended through the chain (new seq, new hashes;
                # the source's own chain values, if any, stay in its archived copy).
                before = _count(t)
                cur = t.execute('SELECT * FROM old.audit_events ORDER BY id')
                names = [d[0] for d in cur.description]
                rows = [dict(zip(names, r)) for r in cur.fetchall()]
                with audit_chain.write_tx(t):
                    for r in rows:
                        if r.get("event_id"):
                            audit_chain.append(t, {k: r.get(k) for k in
                                                   audit_chain.EVENT_COLUMNS
                                                   if k != "payload_sha256"})
                return _count(t) - before
            chain_cols = {c for c, _ in audit_chain.CHAIN_COLUMNS}
            cols = [c for c in old_cols if c in new_cols and c != "id" and c not in chain_cols]
            before = _count(t)
            # Column names come from the legacy DB; double any embedded quote so a name
            # cannot close the identifier and change the statement.
            collist = ", ".join('"%s"' % c.replace('"', '""') for c in cols)
            t.execute("INSERT OR IGNORE INTO main.audit_events (%s) SELECT %s FROM old.audit_events "
                      "ORDER BY id" % (collist, collist))
            t.commit()
            return _count(t) - before
        finally:
            t.execute("DETACH DATABASE old")
    finally:
        t.close()


def _archive_tree(src_dir: Path, dst_dir: Path, work: Path) -> None:
    for p in sorted(src_dir.rglob("*")):
        rel = p.relative_to(src_dir)
        out = dst_dir / rel
        if p.is_symlink():
            continue
        if p.is_dir():
            out.mkdir(parents=True, exist_ok=True)
            continue
        if p.name in ("audit.db-wal", "audit.db-shm"):
            continue  # folded into the backup copy of audit.db
        out.parent.mkdir(parents=True, exist_ok=True)
        if p.name == "audit.db":
            with _staged_copy(p, work) as staged:
                _archive_db(staged, out)
        elif not out.exists():
            shutil.copy2(p, out)


def _db_digest(db: Path) -> str:
    """sha256 of a SQLite db's logical content (schema and rows, WAL included)."""
    import hashlib
    h = hashlib.sha256()
    c = sqlite3.connect(str(db), timeout=10)
    try:
        for line in c.iterdump():
            h.update(line.encode("utf-8", "surrogatepass") + b"\n")
    finally:
        c.close()
    return h.hexdigest()


def _archive_db(staged: Path, out: Path) -> Optional[Path]:
    """Archive a staged legacy db at out without ever overwriting an existing archive.

    A repeat run (``--migrate-from`` of a source already migrated) finds out present. When
    out, or an earlier ``audit.<n>.db`` beside it, already holds the same content, nothing
    is written. When the source has changed since, the new content goes to the first free
    ``audit.<n>.db``. Returns the path written, or None when skipped."""
    if not out.exists():
        _sqlite_backup(staged, out)
        return out
    want = _db_digest(staged)
    for a in [out] + sorted(out.parent.glob("audit.*.db")):
        try:
            if a.is_file() and _db_digest(a) == want:
                return None
        except sqlite3.Error:
            continue  # an unreadable archive is kept as it is and never matches
    n = 1
    while out.with_name("audit.%d.db" % n).exists():
        n += 1
    alt = out.with_name("audit.%d.db" % n)
    _sqlite_backup(staged, alt)
    return alt


def migrate_legacy(d: Path, sources: Optional[List[Path]] = None) -> dict:
    """Copy pre-0.3.0 in-plugin state into data dir d. Records the run in the marker and
    returns its report. Safe to repeat: events merge by event_id, files copy only into
    empty places, archives never overwrite."""
    report = {"migrated_at": datetime.now(timezone.utc).isoformat(), "data_dir": str(d),
              "sources": [], "errors": []}
    sources = legacy_sources() if sources is None else [s for s in sources if _has_legacy_data(s)]
    live_db = d / "audit.db"
    live_from = {}
    owners = _label_owners(d)
    for src in sources:
        entry = {"path": _path_key(src), "label": _unique_label(src, d, owners), "audit_rows": 0,
                 "audit_rows_added": 0}
        try:
            arch = d / "migrated" / entry["label"]
            if (src / "state").is_dir():
                _archive_tree(src / "state", arch / "state", d)
            if (src / "governance" / "state").is_dir():
                _archive_tree(src / "governance" / "state", arch / "governance-state", d)
            old_db = src / "state" / "audit.db"
            if old_db.is_file():
                with _staged_copy(old_db, d) as staged:
                    s = sqlite3.connect(str(staged), timeout=10)
                    try:
                        entry["audit_rows"] = _count(s)
                    finally:
                        s.close()
                    if not live_db.exists():
                        _sqlite_backup(staged, live_db)
                        entry["audit_rows_added"] = entry["audit_rows"]
                    else:
                        entry["audit_rows_added"] = _merge_events(staged, live_db)
            # Newest source wins for single-copy files: later iterations overwrite the plan.
            for name in TEMPLATE_YAMLS + LEGACY_STATE_FILES:
                if (src / "state" / name).is_file():
                    live_from[name] = src / "state" / name
            mdir = src / "state" / "manifests"
            if mdir.is_dir():
                for m in mdir.glob("*.yaml"):
                    live_from["manifests/" + m.name] = m
            logs = src / "governance" / "state"
            if logs.is_dir():
                for lf in logs.iterdir():
                    if lf.is_file() and not lf.name.startswith("."):
                        live_from["logs/" + lf.name] = lf
            try:
                (src / "state").mkdir(exist_ok=True)
                (src / "state" / ".migrated-to").write_text(
                    "governance state copied to %s at %s; this copy is no longer written by "
                    "governance >= 0.3.0 and was left in place on purpose.\n"
                    % (d, report["migrated_at"]))
            except OSError:
                pass
        except Exception as e:  # noqa: BLE001 - recorded, never fatal for a hook
            report["errors"].append("%s: %s: %s" % (src, type(e).__name__, e))
        report["sources"].append(entry)
    try:
        _make_private(d / "migrated")
    except Exception as e:  # noqa: BLE001 - recorded, never fatal for a hook
        report["errors"].append("migrated: %s: %s" % (type(e).__name__, e))
    for rel, src_file in sorted(live_from.items()):
        try:
            if _copy_if_absent(src_file, d / rel):
                report.setdefault("copied", []).append(rel)
        except Exception as e:  # noqa: BLE001
            report["errors"].append("%s: %s: %s" % (rel, type(e).__name__, e))
    if live_db.exists():
        for suffix in ("", "-wal", "-shm"):
            f = Path(str(live_db) + suffix)
            if f.exists():
                try:
                    os.chmod(f, 0o600)
                except OSError:
                    pass
        c = sqlite3.connect(str(live_db), timeout=10)
        try:
            report["audit_rows_total"] = _count(c)
        finally:
            c.close()
    if not sources:
        report["note"] = "no legacy state found"
    marker = d / MARKER_NAME
    runs = []
    if marker.exists():
        try:
            runs = json.loads(marker.read_text()).get("runs", [])
        except (OSError, ValueError, AttributeError):
            runs = []
    runs.append(report)
    tmp = d / (MARKER_NAME + ".tmp")
    tmp.write_text(json.dumps({"runs": runs}, indent=2) + "\n")
    os.replace(tmp, marker)
    if report["errors"]:
        try:
            (d / "logs").mkdir(exist_ok=True)
            with open(d / "logs" / "migration.log", "a") as fh:
                for err in report["errors"]:
                    fh.write("%s %s\n" % (report["migrated_at"], err))
        except OSError:
            pass
    return report


def main(argv: Optional[list] = None) -> int:
    """`python -m governance.lib.paths [--ensure | --migrate-from DIR]`.

    No flag: print the data dir. --ensure: create it (first-run migration and template
    seeding included) and print the marker. --migrate-from DIR: import one more old install
    (a plugin directory holding state/ and governance/state/) into the data dir."""
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--migrate-from"] and len(argv) == 2:
        d = ensure_data_dir()
        with _locked(d):
            report = migrate_legacy(d, [Path(argv[1])])
        print(json.dumps(report, indent=2))
        return 1 if report["errors"] else 0
    if "--ensure" in argv:
        d = ensure_data_dir()
        marker = d / MARKER_NAME
        print(d)
        if marker.exists():
            print(marker.read_text().rstrip())
        return 0
    print(data_dir())
    return 0


if __name__ == "__main__":
    sys.exit(main())
