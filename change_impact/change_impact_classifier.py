"""Trigger classifier for the change-impact gate (spec §2, §16, §16b, §18).

Pure library: ``classify(tool_name, tool_input, cwd) -> List[Hit]``. No I/O apart
from ``os.path`` normalisation (realpath, M-2). The trigger catalogue lives in
module-level data structures so the mutation harness can patch them.

Levels: "tamper" (never coverable) > "high" (deny unless a ledger entry covers
it) > "broad" (shadow-logged only).
"""
from __future__ import annotations

import bisect
import hashlib
import json
import os
import pwd
import re
import shlex

# T11 (Builder-3): no runtime ``dataclasses`` or ``typing`` import. Under
# ``/usr/bin/python3 -I`` Apple's interpreter has no stdlib bytecode cache, and
# those two modules (dataclasses -> inspect -> ast) cost ~28 ms per hook run.
# Annotations are strings (``from __future__ import annotations``), so the
# typing names are never evaluated. ``_record`` keeps the dataclass semantics
# the code relies on: positional/keyword __init__ in field order, defaults,
# a fresh list for ``_NEW_LIST`` defaults, field-wise __eq__, the dataclass
# __repr__, and no __hash__.
_NEW_LIST = object()


def _record(cls):
    names = tuple(cls.__dict__.get("__annotations__", {}))
    defaults = {n: cls.__dict__[n] for n in names if n in cls.__dict__}
    for n in defaults:
        delattr(cls, n)
    qual = cls.__qualname__

    def __init__(self, *args, **kw):
        if len(args) > len(names):
            raise TypeError("%s() takes %d positional arguments but %d were given" % (qual, len(names), len(args)))
        for i, n in enumerate(names):
            if i < len(args):
                if n in kw:
                    raise TypeError("%s() got multiple values for argument %r" % (qual, n))
                v = args[i]
            elif n in kw:
                v = kw.pop(n)
            elif n in defaults:
                v = defaults[n]
                if v is _NEW_LIST:
                    v = []
            else:
                raise TypeError("%s() missing required argument: %r" % (qual, n))
            object.__setattr__(self, n, v)
        if kw:
            raise TypeError("%s() got an unexpected keyword argument %r" % (qual, next(iter(kw))))

    def __eq__(self, other):
        if other.__class__ is not self.__class__:
            return NotImplemented
        return all(getattr(self, n) == getattr(other, n) for n in names)

    def __repr__(self):
        return "%s(%s)" % (qual, ", ".join("%s=%r" % (n, getattr(self, n)) for n in names))

    cls.__init__ = __init__
    cls.__eq__ = __eq__
    cls.__repr__ = __repr__
    cls.__hash__ = None
    cls._fields = names
    return cls


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@_record
class Hit:
    level: str          # "high" | "broad" | "tamper"
    trigger_id: str     # e.g. "H-LAUNCHCTL"
    label: str          # human text
    targets: List[str] = _NEW_LIST


LEVEL_RANK = {"tamper": 3, "high": 2, "broad": 1}


def overall_level(hits: List[Hit]) -> Optional[str]:
    best = None
    for h in hits:
        if best is None or LEVEL_RANK.get(h.level, 0) > LEVEL_RANK.get(best, 0):
            best = h.level
    return best


def sha12(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def sha12_ws(text: str) -> str:
    """sha12 of the whitespace-collapsed text (spec §2.2 unparsable targets)."""
    return sha12(" ".join(text.split()))


# ---------------------------------------------------------------------------
# Home, hosts, users (§2.2 home-resolution rule, D4; §16 H-3 pwd home)
# ---------------------------------------------------------------------------

NO_PW_HOME = "/nonexistent"


def _pw_home() -> str:
    """The password-database home, never $HOME (§16 H-3); NO_PW_HOME when the uid has no
    entry (a container run with --user <uid>, a CI sandbox). The gate's test mode sets the
    home it resolved through set_home."""
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return NO_PW_HOME


HOME_DIR = _pw_home()


def set_home(path: str) -> None:
    """Used by the gate in test mode (CHANGE_IMPACT_TEST_HOME) and by unit tests."""
    global HOME_DIR
    HOME_DIR = path.rstrip("/") or "/"


# Estate catalogue. The defaults below describe a SYNTHETIC example estate (RFC 5737
# addresses, example.com names) so the shipped classifier carries no operator data and the
# test suite has a fixed fixture. An operator's real catalogue goes in ``estate.json`` next
# to this module (installed root-owned beside the gate, never committed; see
# docs/CONFIGURATION.md). It is read from the module's own directory, not from an env var or
# $HOME, because the gate runs under ``env -i`` and its config must be as tamper-resistant as
# its code. Any read/parse error keeps the defaults. Keys (all optional):
#   host_aliases {addr-or-name: alias}, linux_fleet [alias], alias_default_user {alias: user},
#   linux_homes {user: home}, workstation_hosts [alias] (macOS hosts), workstation_homes
#   {user: home} (homes on those hosts), mesh_prefix "100.64."
# Operator extension points (each empty by default, which changes nothing):
#   cli_wrappers {command: [subcommand]}: a call of that command (matched by basename, with or
#     without one file extension, on any host) whose subcommand is listed is H-HTTP, target
#     tool:<host>:<command>-<subcommand>[-<first operand>]. For local wrapper scripts that
#     drive an API (archive/pause/delete ...), which the HTTP rules cannot see.
#   local_api_ports [port]: loopback HTTP to these ports is not narrowed to B-HTTP as a local
#     dev/test server (Builder-3 (Y)); it is judged as a remote API is. 80 and 443 also cover
#     a loopback URL that names no port.
#   high_risk_files [path or glob]: a write of a matching file is H-FILE-OPERATOR (after the
#     built-in path classes). An absolute pattern matches from /, a relative one at any
#     directory boundary; * and ? stay within one directory, ** crosses them; a trailing /
#     matches everything beneath. Patterns apply on every host.
# A key of the wrong type keeps its default; an entry of the wrong shape is dropped alone.
# The defaults equal change_impact/estate.example.json (pinned by test_classifier t2_estate).
_ESTATE_DEFAULTS = {
    "host_aliases": {
        "203.0.113.11": "srv1",
        "hosting.example.com": "srv1",
        "203.0.113.12": "srv2",
        "203.0.113.13": "srv3",
        "203.0.113.14": "srv4",
        "ops.example.com": "srv4",
        "workstation-2.local": "workstation-2",
    },
    "linux_fleet": ["srv1", "srv2", "srv3", "srv4", "srv4m"],
    "alias_default_user": {"srv1": "root", "srv2": "root", "srv3": "root", "srv4": "root", "srv4m": "root",
                           "workstation-2": "alice"},
    "linux_homes": {"root": "/root", "svcbot": "/opt/svcbot"},
    "workstation_hosts": ["workstation-2"],
    "workstation_homes": {"root": "/var/root", "alice": "/Users/alice"},
    "mesh_prefix": "100.64.",
    "cli_wrappers": {},
    "local_api_ports": [],
    "high_risk_files": [],
}


def _load_estate() -> dict:
    est = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
           for k, v in _ESTATE_DEFAULTS.items()}
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "estate.json"),
                  encoding="utf-8") as fh:
            over = json.load(fh)
    except (OSError, ValueError):
        return est
    if isinstance(over, dict):
        for k, v in over.items():
            if k in est and type(v) is type(est[k]):
                est[k] = v
    return _clean_extensions(est)


_WRAPPER_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$")
_SUBCOMMAND = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:+-]{0,127}$")


def _clean_extensions(est: dict) -> dict:
    """Drop the entries of the extension keys that have the wrong shape, one by one."""
    wrappers: Dict[str, List[str]] = {}
    for name, subs in est["cli_wrappers"].items():
        base = os.path.basename(name.strip()).lower() if isinstance(name, str) else ""
        if not _WRAPPER_NAME.match(base) or not isinstance(subs, list):
            continue
        ok = sorted({x.strip().lower() for x in subs if isinstance(x, str) and _SUBCOMMAND.match(x.strip())})
        if ok:
            wrappers[base] = sorted(set(wrappers.get(base, [])) | set(ok))
    est["cli_wrappers"] = wrappers
    est["local_api_ports"] = sorted({p for p in est["local_api_ports"] if type(p) is int and 0 < p < 65536})
    files: List[str] = []
    for f in est["high_risk_files"]:
        if isinstance(f, str) and f.strip() and len(f) <= 1024 and not any(ch in f for ch in "\n\r\0"):
            if f.strip() not in files:
                files.append(f.strip())
    est["high_risk_files"] = files
    return est


_ESTATE = _load_estate()
HOST_ALIASES = {str(k).lower(): str(v) for k, v in _ESTATE["host_aliases"].items()}
LINUX_FLEET = set(_ESTATE["linux_fleet"])
ALIAS_DEFAULT_USER = dict(_ESTATE["alias_default_user"])
LINUX_HOMES = dict(_ESTATE["linux_homes"])
WORKSTATION_HOSTS = set(_ESTATE["workstation_hosts"])
WORKSTATION_HOMES = dict(_ESTATE["workstation_homes"])
_MESH_RE = re.compile(r"^" + re.escape(str(_ESTATE["mesh_prefix"])) + r"\d{1,3}\.\d{1,3}$")
CLI_WRAPPERS = {k: frozenset(v) for k, v in _ESTATE["cli_wrappers"].items()}
LOCAL_API_PORTS = frozenset(_ESTATE["local_api_ports"])
HIGH_RISK_FILES = tuple(_ESTATE["high_risk_files"])
_HOST_OK = re.compile(r"[^a-z0-9._-]+")


def canonical_host(raw: str) -> str:
    h = (raw or "").strip().lower()
    if "@" in h:
        h = h.rsplit("@", 1)[1]
    h = h.strip("[]")
    if h in HOST_ALIASES:
        return HOST_ALIASES[h]
    if _MESH_RE.match(h):
        return "mesh-" + h
    h = _HOST_OK.sub("-", h).strip("-")
    return h or "unknown"


def default_remote_user(host: str) -> Optional[str]:
    return ALIAS_DEFAULT_USER.get(host)


def remote_home(host: str, user: Optional[str]) -> Optional[str]:
    if not user:
        return None
    if host in LINUX_FLEET:
        return LINUX_HOMES.get(user)
    if host in WORKSTATION_HOSTS:
        return WORKSTATION_HOMES.get(user)
    return None


def _local_user_home(user: str) -> str:
    if user == "root":
        return "/var/root"
    return "/Users/" + user


_HOME_PREFIX = re.compile(r"^(?:\$\{HOME\}|\$HOME)(?=/|$)")
_TILDE_USER = re.compile(r"^~([A-Za-z0-9_.-]*)(?=/|$)")


def resolve_path(token: str, host: str = "local", user: Optional[str] = None,
                 cwd: str = "/") -> str:
    """Resolve a path token per the §2.2 home-resolution rule.

    Local: absolute normalised path (relative paths against cwd). Remote: home
    tokens resolved via the alias user table; unknown users left literal;
    relative paths kept relative with a './' prefix. Symlinks are not resolved.
    """
    t = token
    if host == "local":
        m = _HOME_PREFIX.match(t)
        if m:
            t = HOME_DIR + t[m.end():]
        else:
            m = _TILDE_USER.match(t)
            if m:
                name = m.group(1)
                home = HOME_DIR if not name else _local_user_home(name)
                t = home + t[m.end():]
        if not t.startswith("/"):
            t = os.path.join(cwd or "/", t)
        return os.path.normpath(t)
    # remote
    m = _HOME_PREFIX.match(t)
    literal_user = None
    rest = ""
    if m:
        literal_user = user if user is not None else default_remote_user(host)
        rest = t[m.end():]
        home = remote_home(host, literal_user)
        if home:
            return os.path.normpath(home + rest)
        return ("~" + (literal_user or "")) + rest if literal_user else "~" + rest
    m = _TILDE_USER.match(t)
    if m:
        name = m.group(1)
        rest = t[m.end():]
        u = name if name else (user if user is not None else default_remote_user(host))
        home = remote_home(host, u)
        if home:
            return os.path.normpath(home + rest)
        if name:
            return "~" + name + rest
        if u:
            return "~" + u + rest
        return "~" + rest
    if t.startswith("/"):
        return os.path.normpath(t)
    # Remove only literal "./" prefixes. str.lstrip("./") would also eat the
    # leading dot of a dotfile (".env" -> "env"), defeating every (^|/)\.x class
    # (Gemini B1).
    p = os.path.normpath(t)
    while p.startswith("./"):
        p = p[2:]
    return "./" + p


# ---------------------------------------------------------------------------
# Path classes (§2.3) and scratch exemption
# ---------------------------------------------------------------------------

_I = re.IGNORECASE

TAMPER_PATH_RE = re.compile(r"(^|/)\.claude/state/(impact-ledgers|change-impact-shadow)(/|$)")

# Ordered: the first matching HIGH class names the trigger.
HIGH_PATH_CLASSES: List[Tuple[str, List[str]]] = [
    ("H-FILE-SSH", [r"(^|/)\.ssh/(authorized_keys2?|config|rc)$", r"(^|/)\.ssh/config\.d/",
                    r"^/etc/ssh/(sshd_config|ssh_config)$", r"^/etc/ssh/(sshd|ssh)_config\.d/"]),
    ("H-FILE-CLAUDECFG", [r"(^|/)\.claude/settings(\.local)?\.json$", r"(^|/)\.claude/hooks/",
                          r"(^|/)hooks/hooks\.json$", r"(^|/)\.claude/scripts/governance/",
                          r"^/usr/local/governance-lib/"]),
    ("H-FILE-LAUNCHD", [r"(^|/)Library/Launch(Agents|Daemons)/[^/]+\.plist$"]),
    ("H-FILE-SYSTEMD", [r"^/(etc|lib|usr/lib)/systemd/", r"(^|/)\.config/systemd/"]),
    ("H-FILE-CRON", [r"^/etc/crontab$", r"^/etc/cron\.(d|hourly|daily|weekly|monthly)/",
                     r"^/var/spool/cron/", r"^/usr/lib/cron/tabs/"]),
    ("H-FILE-DOTENV", [r"(^|/)\.env(\.[A-Za-z0-9_-]+)?$"]),
    ("H-FILE-FIREWALL", [r"^/etc/(csf|fail2ban|iptables|ufw|nftables\.d)/", r"^/etc/nftables\.conf$"]),
    ("H-FILE-CRED", [r"(^|/)\.ssh/id_[^/]+$", r"\.(pem|key|p12|pfx|jks|keystore)$",
                     r"(^|/)\.(netrc|pgpass|npmrc|pypirc)$", r"(^|/)\.aws/(credentials|config)$",
                     r"(^|/)\.kube/config$", r"(^|/)\.docker/config\.json$",
                     r"(^|/)credentials(\.json)?$", r"(^|/)\.config/gcloud/"]),
    ("H-FILE-SYSTEM", [r"^/etc/(sudoers|sudoers\.d/.*|pam\.d/.*|passwd|shadow|group|hosts)$",
                       r"^/usr/local/libexec/"]),
]


def _file_glob_rx(pat: str) -> str:
    """high_risk_files entry -> path-class regex (see the estate comment above)."""
    p = pat[2:] if pat.startswith("./") else pat
    out = []
    i = 0
    while i < len(p):
        if p.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        ch = p[i]
        out.append("[^/]*" if ch == "*" else "[^/]" if ch == "?" else re.escape(ch))
        i += 1
    return ("^" if p.startswith("/") else "(^|/)") + "".join(out) + ("" if p.endswith("/") else "$")


# Operator-listed files (estate.json high_risk_files): the last class, so a built-in class
# names a path both match. Absent when the list is empty: an empty alternation matches all.
if HIGH_RISK_FILES:
    HIGH_PATH_CLASSES.append(("H-FILE-OPERATOR", [_file_glob_rx(f) for f in HIGH_RISK_FILES]))
DOTENV_EXCLUDE_RE = re.compile(r"\.env\.(example|sample|template|dist|defaults)$", _I)

BROAD_PATH_PATTERNS: List[str] = [
    r"(^|/)\.(zshrc|zprofile|bashrc|bash_profile|profile|gitconfig)$", r"(^|/)\.git/config$",
    r"(^|/)docker-compose[^/]*\.ya?ml$", r"(^|/)compose\.ya?ml$", r"(^|/)\.mcp\.json$",
    r"(^|/)\.claude\.json$", r"claude_desktop_config\.json$", r"^/etc/",
    r"(^|/)\.config/[^/]+/.*\.(toml|ya?ml|json|ini|conf)$", r"(^|/)(nginx|caddy)(/|$|[^/]*\.conf$)", r"(^|/)Caddyfile",
    r"\.plist$",
]

SCRATCH_PREFIXES = ["/private/tmp/", "/tmp/", "/var/folders/", "/private/var/folders/"]
SCRATCH_PARTS = ["/scratchpad/", "/node_modules/", "/dist/", "/build/", "/.next/", "/__pycache__/",
                 "/coverage/", "/fixtures/", "/__fixtures__/", "/testdata/"]

MAX_PATH_LEN = 4096
_HIGH_COMPILED: List[Tuple[str, "re.Pattern"]] = []
_BROAD_COMPILED: Optional["re.Pattern"] = None


def _compiled_classes():
    global _HIGH_COMPILED, _BROAD_COMPILED
    if not _HIGH_COMPILED or _BROAD_COMPILED is None:
        _HIGH_COMPILED = [(tid, re.compile("|".join("(?:%s)" % p for p in pats), _I))
                          for tid, pats in HIGH_PATH_CLASSES]
        _BROAD_COMPILED = re.compile("|".join("(?:%s)" % p for p in BROAD_PATH_PATTERNS), _I)
    return _HIGH_COMPILED, _BROAD_COMPILED


def reset_caches() -> None:
    """Drop compiled catalogue caches (mutation harness patches module data)."""
    global _HIGH_COMPILED, _BROAD_COMPILED
    _HIGH_COMPILED = []
    _BROAD_COMPILED = None
    _BASH_CACHE.clear()
    _RESOLVED_MEMO.clear()


def cold_reset() -> None:
    """Test hook (B3R4): forget every memo the classifier keeps between calls
    (per-text parse/inert/window/run-file memos, per-word and per-term memos,
    lazily compiled patterns and the re module cache), so a timed call costs
    what the hook's first and only call in a fresh process costs."""
    _N_PARSED.clear()
    _RESOLVED_MEMO.clear()
    _TOKENIZE_MEMO.clear()
    _INERT_CACHE[0] = _INERT_CACHE[1] = None
    _WORDS_AT_CACHE[0] = None
    _RUN_CACHE[0], _RUN_CACHE[1] = None, frozenset()
    _BENIGN_CACHE.clear()
    _TERM_CACHE.clear()
    _REALPATH_MEMO.clear()
    reset_caches()
    re.purge()


def is_scratch(path: str) -> bool:
    p = path if path.endswith("/") else path + "/"
    for pre in SCRATCH_PREFIXES:
        if p.startswith(pre):
            return True
    for part in SCRATCH_PARTS:
        if part in p:
            return True
    return False


def _path_is_tamper(path: str) -> bool:
    return len(path) <= MAX_PATH_LEN and TAMPER_PATH_RE.search(path) is not None


def path_class(path: str) -> Optional[Tuple[str, str]]:
    """(level, trigger_id) for one normalised path, ignoring the scratch rule."""
    if len(path) > MAX_PATH_LEN:
        return None       # longer than PATH_MAX after normpath: cannot name a real file
    if TAMPER_PATH_RE.search(path):
        return ("tamper", "TAMPER")
    highs, broad = _compiled_classes()
    for tid, rx in highs:
        if rx.search(path):
            if tid == "H-FILE-DOTENV" and DOTENV_EXCLUDE_RE.search(path):
                continue
            return ("high", tid)
    if broad.search(path):
        return ("broad", "B-FILE-CONFIG")
    return None


def _severity(c: Optional[Tuple[str, str]]) -> int:
    return LEVEL_RANK.get(c[0], 0) if c else 0


_FIRMLINKS = ("/private/etc", "/private/var")


# B3R4: realpath memo for the duration of one classify_with_status() call
# (cleared on entry): each reading and family resolved the same paths again.
_REALPATH_MEMO: Dict[str, str] = {}


def _realpath(p: str) -> str:
    """realpath, with macOS /private/etc and /private/var firmlinks spelled the
    way humans (and ledger patterns) write them. /private/tmp stays as is."""
    r = _REALPATH_MEMO.get(p)
    if r is None:
        r = _realpath1(p)
        if len(_REALPATH_MEMO) < 4096:
            _REALPATH_MEMO[p] = r
    return r


def _realpath1(p: str) -> str:
    if len(p) > 1024 or p.count("/") > 128:
        return p          # longer than PATH_MAX: cannot name a real file; avoid O(n) lstat walks
    try:
        r = os.path.realpath(p)
    except Exception:  # noqa: BLE001 - never raise from the classifier
        return p
    for fl in _FIRMLINKS:
        if (r == fl or r.startswith(fl + "/")) and not r.startswith("/private/var/folders/"):
            return r[len("/private"):]
    return r


# B3R4: per classify_with_status() call (cleared on entry, as _REALPATH_MEMO):
# the readings of one command classified the same paths again.
_RESOLVED_MEMO: Dict[Tuple[str, str], Optional[Tuple[str, str, str]]] = {}


def classify_resolved(path: str, host: str = "local") -> Optional[Tuple[str, str, str]]:
    """(level, trigger_id, canonical path) or None. M-2: local paths are
    classified as normpath and realpath (most severe wins, target = realpath);
    the scratch exemption applies only when the realpath is scratch."""
    key = (path, host)
    if key in _RESOLVED_MEMO:
        return _RESOLVED_MEMO[key]
    r = _classify_resolved1(path, host)
    if len(_RESOLVED_MEMO) < 4096:
        _RESOLVED_MEMO[key] = r
    return r


def _classify_resolved1(path: str, host: str) -> Optional[Tuple[str, str, str]]:
    if host != "local" or not path.startswith("/"):
        c = path_class(path)
        if c and c[0] == "tamper":
            return (c[0], c[1], path)
        if is_scratch(path):
            return None
        return (c[0], c[1], path) if c else None
    norm = os.path.normpath(path)
    real = _realpath(norm)
    # B3R4 (cold perf): path_class() is ("tamper", "TAMPER") exactly when
    # _path_is_tamper(); deciding tamper, then scratch, before the HIGH/BROAD
    # catalogue saves its 2 x 26 searches for scratch paths. Same result.
    if _path_is_tamper(norm) or _path_is_tamper(real):
        return ("tamper", "TAMPER", real)
    if is_scratch(real):
        return None
    cn, cr = path_class(norm), path_class(real)
    best = cn if _severity(cn) >= _severity(cr) else cr
    if not best:
        return None
    return (best[0], best[1], real)


def file_target(host: str, path: str) -> str:
    return ("file:%s:%s" % (host, path)).lower()


# ---------------------------------------------------------------------------
# H-4 governance surface (TAMPER-GOVSURFACE)
# ---------------------------------------------------------------------------

def govsurface_members() -> List[str]:
    return [HOME_DIR + "/.claude", HOME_DIR + "/.claude/settings.json",
            HOME_DIR + "/.claude/settings.local.json", HOME_DIR + "/.claude/scripts",
            HOME_DIR + "/.claude/scripts/governance", "/usr/local/governance-lib"]


def is_govsurface_or_ancestor(path: str) -> bool:
    """R4-NH: exact equality with a member of P, or an ancestor of one. Never substring."""
    p = path.rstrip("/") or "/"
    for m in govsurface_members():
        if p == m or m.startswith(p + "/") or (p == "/" and m.startswith("/")):
            return True
    return False


SETTINGS_ANY_RE = re.compile(r"(^|/)\.claude/settings[^/]*\.json$")
DISABLE_ALL_HOOKS = "disableAllHooks"


# ---------------------------------------------------------------------------
# Edit / Write / MultiEdit / NotebookEdit (§2.4, §16 H-4)
# ---------------------------------------------------------------------------

FILE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
LABELS = {
    "TAMPER": "edits the impact ledger or its shadow log directly",
    "TAMPER-GOVSURFACE": "moves, removes or disables the Claude governance surface",
    "TAMPER-STATEGLOB": "touches ~/.claude/state through a glob or variable",
    "H-FILE-SSH": "modifies SSH keys or SSH configuration",
    "H-FILE-CLAUDECFG": "modifies Claude settings, hooks or governance files",
    "H-FILE-LAUNCHD": "modifies a launchd job definition",
    "H-FILE-SYSTEMD": "modifies a systemd unit",
    "H-FILE-CRON": "modifies a crontab",
    "H-FILE-DOTENV": "modifies a dotenv file",
    "H-FILE-FIREWALL": "modifies firewall configuration",
    "H-FILE-CRED": "modifies a credential file",
    "H-FILE-SYSTEM": "modifies system account/auth configuration",
    "H-FILE-OPERATOR": "modifies a file the estate config lists as high-risk",
    "H-CONFIG-MVRM": "moves, removes or truncates a config file",
    "H-UNCLASSIFIABLE": ("could not be classified (too large or unparsable) and names a HIGH-risk keyword, "
                         "or is a shell command past a parser bound"),
    "B-FILE-CONFIG": "edits a config file",
}


def _file_contents(tool: str, inp: dict) -> List[str]:
    out: List[str] = []
    if tool == "Write":
        out.append(inp.get("content") if isinstance(inp.get("content"), str) else "")
    elif tool == "Edit":
        out.append(inp.get("new_string") if isinstance(inp.get("new_string"), str) else "")
    elif tool == "MultiEdit":
        for e in inp.get("edits") or []:
            if isinstance(e, dict) and isinstance(e.get("new_string"), str):
                out.append(e["new_string"])
    elif tool == "NotebookEdit":
        out.append(inp.get("new_source") if isinstance(inp.get("new_source"), str) else "")
    return out


def _classify_file_tool(tool: str, inp: dict, cwd: str) -> List[Hit]:
    raw = inp.get("notebook_path") if tool == "NotebookEdit" else inp.get("file_path")
    if not isinstance(raw, str) or not raw.strip():
        return []
    path = resolve_path(raw.strip(), "local", None, cwd or "/")
    real = _realpath(path)
    hits: List[Hit] = []
    contents = _file_contents(tool, inp)
    settings_home = {HOME_DIR + "/.claude/settings.json", HOME_DIR + "/.claude/settings.local.json"}
    if path in settings_home or real in settings_home:
        hits.append(Hit("tamper", "TAMPER-GOVSURFACE", LABELS["TAMPER-GOVSURFACE"], [file_target("local", real)]))
    elif (SETTINGS_ANY_RE.search(path) or SETTINGS_ANY_RE.search(real)) and any(
            DISABLE_ALL_HOOKS in c for c in contents):
        hits.append(Hit("tamper", "TAMPER-GOVSURFACE", LABELS["TAMPER-GOVSURFACE"], [file_target("local", real)]))
    c = classify_resolved(path, "local")
    if c:
        level, tid, canon = c
        hits.append(Hit(level, tid, LABELS.get(tid, tid), [file_target("local", canon)]))
    hits.extend(_script_content_hits(tool, path, contents))
    return hits


# Builder-3 (J): Python script content. Scanning the whole source as shell text
# flagged every trigger string in tests, regex tables, docstrings and reports
# (the replay's largest S:* source). A .py file is now read with the AST:
#   * shell commands = the constant parts of the first argument of
#     subprocess.*, os.system/popen/exec*/spawn*, pty.spawn and asyncio
#     subprocess calls (strings, lists, f-strings, + concatenation, and names
#     assigned those in the file); unknown parts become a placeholder word;
#   * file-write targets = the resolved arguments of open(..., 'w'|'a'|'x'|'+'),
#     Path(...).write_text/write_bytes/unlink/rename/replace/chmod/rmdir,
#     os.replace/rename/remove/unlink/chmod/chown/rmdir/truncate and shutil
#     move/copy*/rmtree (os.path.join/expanduser/Path(...)/'/' composition).
# The commands go through the Bash catalogue; the targets through the path
# classes and the H-4 governance-surface test. Source that does not parse
# (an Edit fragment) falls back to the whole-text scan (fail-closed).
PY_EXEC_CALLS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
                 "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput", "os.system", "os.popen",
                 "pty.spawn", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
                 "commands.getoutput", "sh.Command"}
PY_EXEC_PREFIXES = ("os.exec", "os.spawn", "os.posix_spawn")
# Builder-3 (AE): argv[0] values whose arguments may be run as code (a shell,
# a remote or wrapped command, an interpreter, a task runner). Their argv
# elements are all kept as text (fail-closed).
_ARGV_EXECUTORS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ssh", "sudo", "doas", "su", "runuser", "pkexec",
                   "env", "xargs", "nohup", "timeout", "nice", "ionice", "stdbuf", "setsid", "watch", "script",
                   "eval", "exec", "command", "builtin", "time", "docker", "podman", "nerdctl", "kubectl",
                   "osascript", "find", "parallel", "tmux", "screen", "expect", "at", "batch", "perl", "ruby",
                   "node", "deno", "bun", "php", "awk", "gawk", "mawk", "sed", "gsed", "make", "gmake", "git",
                   "npm", "npx", "pnpm", "yarn", "uv", "uvx", "poetry", "pipx", "ansible", "ansible-playbook",
                   "flock", "chroot", "unshare", "systemd-run", "caffeinate", "op", "infisical", "launchctl",
                   "busybox", "chronic", "unbuffer", "rsync", "scp", "gh", "terraform", "vagrant"}
_ARGV_EXECUTOR_PREFIXES = ("python", "pip")
_SHELL_SYNTAX = re.compile(r"[;&|`<>\n]|\$\(")
PY_FILE_CALLS = {"os.replace": (0, 1), "os.rename": (0, 1), "os.renames": (0, 1), "os.remove": (0,),
                 "os.unlink": (0,), "os.chmod": (0,), "os.chown": (0,), "os.lchown": (0,), "os.rmdir": (0,),
                 "os.removedirs": (0,), "os.truncate": (0,), "os.symlink": (1,), "os.link": (1,),
                 "shutil.move": (0, 1), "shutil.copy": (1,), "shutil.copy2": (1,), "shutil.copyfile": (1,),
                 "shutil.copytree": (1,), "shutil.copymode": (1,), "shutil.copystat": (1,), "shutil.rmtree": (0,),
                 "shutil.chown": (0,)}
PY_GOV_CALLS = {"os.replace", "os.rename", "os.renames", "os.remove", "os.unlink", "os.rmdir", "os.removedirs",
                "shutil.move", "shutil.rmtree"}
PY_PATH_METHODS = {"write_text", "write_bytes", "unlink", "rename", "replace", "chmod", "rmdir", "touch",
                   "symlink_to", "hardlink_to", "lchmod"}
PY_GOV_METHODS = {"unlink", "rename", "replace", "rmdir"}
PY_OPEN_CALLS = {"open", "io.open", "codecs.open", "os.open"}
_PY_UNKNOWN = "__ci_unknown__"
MAX_PY_RESOLVE = 16


def _py_dotted(node) -> str:
    import ast
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


class _PyResolver:
    def __init__(self, tree):
        import ast
        self.ast = ast
        self.assign: Dict[str, list] = {}
        self.aliases: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.assign.setdefault(t.id, []).append(node.value)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                self.assign.setdefault(node.target.id, []).append(node.value)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for it in node.items:
                    if isinstance(it.optional_vars, ast.Name):
                        self.assign.setdefault(it.optional_vars.id, []).append(it.context_expr)
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = node.module + "." + a.name
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name

    def name(self, func) -> str:
        d = _py_dotted(func)
        if not d:
            return ""
        head, _, rest = d.partition(".")
        full = self.aliases.get(head)
        if full:
            return full + ("." + rest if rest else "")
        return d

    def strs(self, node, depth=0) -> List[str]:
        ast = self.ast
        if node is None or depth > 6:
            return [_PY_UNKNOWN]
        if isinstance(node, ast.Constant):
            return [node.value] if isinstance(node.value, str) else [_PY_UNKNOWN]
        if isinstance(node, ast.JoinedStr):
            out = [""]
            for v in node.values:
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    parts = [v.value]
                elif isinstance(v, ast.FormattedValue):
                    parts = self.strs(v.value, depth + 1)
                else:
                    parts = [_PY_UNKNOWN]
                out = [a + b for a in out for b in parts][:MAX_PY_RESOLVE]
            return out
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div, ast.Mod)):
            sep = "/" if isinstance(node.op, ast.Div) else ""
            left = self.strs(node.left, depth + 1)
            right = self.strs(node.right, depth + 1)
            return [a + sep + b for a in left for b in right][:MAX_PY_RESOLVE]
        if isinstance(node, ast.Name):
            vals = self.assign.get(node.id)
            if not vals:
                return [_PY_UNKNOWN]
            out: List[str] = []
            for v in vals[:4]:
                out.extend(self.strs(v, depth + 1))
            return out[:MAX_PY_RESOLVE] or [_PY_UNKNOWN]
        if isinstance(node, ast.Call):
            fn = self.name(node.func)
            last = fn.rsplit(".", 1)[-1]
            if fn in ("os.path.join", "posixpath.join") or last in ("Path", "PurePath", "PosixPath",
                                                                    "joinpath"):
                args = list(node.args)
                if last == "joinpath" and isinstance(node.func, ast.Attribute):
                    args = [node.func.value] + args
                if not args:
                    return ["."]
                out = [""]
                for i, a in enumerate(args):
                    parts = self.strs(a, depth + 1)
                    out = [(x + "/" + y if i else y) for x in out for y in parts][:MAX_PY_RESOLVE]
                return out
            if fn in ("os.path.expanduser", "os.path.abspath", "os.path.realpath", "os.path.normpath", "str",
                      "os.fspath", "os.path.expandvars") and node.args:
                return self.strs(node.args[0], depth + 1)
            if last in ("expanduser", "resolve", "absolute") and isinstance(node.func, ast.Attribute):
                return self.strs(node.func.value, depth + 1)
            if last == "home" or fn in ("os.path.expanduser",):
                return ["~"]
            return [_PY_UNKNOWN]
        if isinstance(node, (ast.List, ast.Tuple)):
            words = []
            for e in node.elts[:64]:
                words.append(self.strs(e, depth + 1)[0])
            if depth == 0 and words and os.path.basename(words[0]) not in _ARGV_EXECUTORS and \
                    not words[0].startswith(_ARGV_EXECUTOR_PREFIXES) and words[0] != _PY_UNKNOWN:
                # Builder-3 (AE): an argv list run without a shell is words, not
                # shell text: an element holding shell syntax (`v1; ...`) is one
                # literal argument of a program that is not a shell, so it is not
                # read as commands. Programs that run their arguments as code
                # keep every element (fail-closed).
                words = [w for w in words if not _SHELL_SYNTAX.search(w)]
            elif depth == 0 and words:
                # an executor's element is one word: `["bash", "-c", "a b"]` is
                # `bash -c 'a b'`, a payload the Bash rules read as code
                import shlex
                words = [w if w == _PY_UNKNOWN else shlex.quote(w) for w in words]
            return [" ".join(words)]
        return [_PY_UNKNOWN]


def _py_script_hits(content: str, cwd: str, write_targets: Optional[List[str]] = None) -> Optional[List[Hit]]:
    """S:* hits for Python source, or None when it does not parse."""
    import ast
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    R = _PyResolver(tree)
    commands: List[str] = []
    found: List[Tuple[str, str]] = []           # (trigger_id, target) from file APIs
    seen = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        seen += 1
        if seen > 20000:
            raise Unclassifiable("more than 20000 calls in Python source")
        fn = R.name(node.func)
        arg0 = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("args", "cmd",
                                                                                                "command")), None)
        if fn in PY_EXEC_CALLS or fn.startswith(PY_EXEC_PREFIXES):
            if fn.startswith(PY_EXEC_PREFIXES) and len(node.args) >= 2:
                rest = node.args[1:]
                cmd = " ".join(R.strs(a)[0] for a in rest if not isinstance(a, ast.Starred))
                commands.append(cmd)
                for a in rest:
                    if isinstance(a, (ast.List, ast.Tuple)):
                        commands.extend(R.strs(a))
            elif arg0 is not None:
                commands.extend(R.strs(arg0))
            continue
        targets: List[Tuple[str, bool]] = []    # (path text, governance verb)
        if fn in PY_OPEN_CALLS:
            mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg in ("mode",
                                                                                                         "flags")),
                                                                None)
            if mode is None:
                continue
            ms = R.strs(mode)
            if fn == "os.open" or any(set(m) & set("wax+") for m in ms if m != _PY_UNKNOWN) or _PY_UNKNOWN in ms:
                if arg0 is not None:
                    targets.extend((t, False) for t in R.strs(arg0))
        elif fn in PY_FILE_CALLS:
            for i in PY_FILE_CALLS[fn]:
                if i < len(node.args):
                    targets.extend((t, fn in PY_GOV_CALLS) for t in R.strs(node.args[i]))
        elif isinstance(node.func, ast.Attribute) and node.func.attr in PY_PATH_METHODS:
            if node.func.attr in ("rename", "replace") and len(node.args) != 1:
                continue                            # str.replace(old, new)
            gov = node.func.attr in PY_GOV_METHODS
            targets.extend((t, gov) for t in R.strs(node.func.value))
            # Builder-3 (AG): symlink_to/hardlink_to(target) create the link at
            # the receiver; their argument is only what the link points at
            if node.func.attr in ("rename", "replace") and node.args:
                targets.extend((t, gov) for t in R.strs(node.args[0]))
        for t, gov in targets[:64]:
            if not t or t == _PY_UNKNOWN or t.startswith(_PY_UNKNOWN):
                continue
            t = t.replace(_PY_UNKNOWN, "__x__")
            if write_targets is not None:
                write_targets.append(t)
            path = resolve_path(t, "local", None, cwd)
            if gov and (is_govsurface_or_ancestor(path) or is_govsurface_or_ancestor(_realpath(path))):
                found.append(("TAMPER-GOVSURFACE", file_target("local", path)))
                continue
            c = classify_resolved(path, "local")
            if c and c[0] in ("high", "tamper"):
                found.append((c[1], file_target("local", c[2])))
    out: List[Hit] = []
    if commands:
        text = "\n".join(x.replace(_PY_UNKNOWN, "X") for x in commands[:2000])
        out.extend(_script_text_hits(text, cwd))
    for tid, tg in found:
        out.append(Hit("high", "S:" + tid, "writes a script that " + LABELS.get(tid, tid), [tg]))
    return _dedupe_hits(out)


def _dedupe_hits(hits: List[Hit]) -> List[Hit]:
    out: List[Hit] = []
    for h in hits:
        same = next((o for o in out if o.trigger_id == h.trigger_id), None)
        if same is None:
            out.append(Hit(h.level, h.trigger_id, h.label, list(h.targets)))
            continue
        for t in h.targets:
            if t not in same.targets:
                same.targets.append(t)
    return out


_PY_FILE_HINT = re.compile(r"open\(|\.write_(?:text|bytes)\(|os\.(?:replace|renames?|remove|unlink|chmod|chown|"
                           r"rmdir|truncate)\(|shutil\.|\.(?:unlink|rename|replace|chmod|rmdir|touch)\(")


def _is_python_source(path: str, content: str) -> bool:
    if path.lower().endswith((".py", ".pyw")):
        return True
    first = content.split("\n", 1)[0]
    return first.startswith("#!") and "python" in first


# Builder-3 (AE): Python that the 3.9 parser cannot read (an Edit fragment,
# newer syntax). Its tokens still separate code from string literals and
# comments. When no code token names a way to run a command, and no file API
# name appears next to a protected path literal, the shell text in its strings
# is data (test vectors, prose). Otherwise, and whenever tokenizing is
# ambiguous (an unterminated string: the fragment may start inside one), the
# whole-text scan stays (fail-closed).
_PY_ACTIVE_NAMES = {"subprocess", "system", "popen", "Popen", "pty", "check_output", "check_call", "getoutput",
                    "getstatusoutput", "create_subprocess_shell", "create_subprocess_exec", "Command",
                    "eval", "exec", "compile", "__import__", "import_module", "run_path", "run_module"}
_PY_ACTIVE_PREFIXES = ("exec", "spawn", "posix_spawn")
_PY_FILE_API_NAMES = {"open", "write_text", "write_bytes", "unlink", "rename", "renames", "replace", "chmod",
                      "chown", "lchown", "rmtree", "move", "copy", "copy2", "copyfile", "copytree", "remove",
                      "rmdir", "removedirs", "symlink", "symlink_to", "link", "hardlink_to", "truncate", "touch",
                      "lchmod", "copymode", "copystat"}


def _py_fragment_wrapped(content: str) -> Optional[str]:
    """Builder-3 (AG): an Edit fragment cut from inside a block, made parseable
    without changing a token: dedented, or placed under `if 1:` headers at
    each indentation level it dedents to. None when that does not parse."""
    import ast
    import textwrap
    if len(content) > CONTENT_CAP:
        return None
    cands = [textwrap.dedent(content)]
    lines = content.expandtabs(8).split("\n")
    ind = [len(x) - len(x.lstrip(" ")) for x in lines if x.strip()]
    if ind:
        first = ind[0]
        levels = sorted({i for i in ind if i < first} | {0})
        if first > 0:
            cands.append("".join(" " * lv + "if 1:\n" for lv in levels) + "\n".join(lines))
    for src in cands:
        try:
            ast.parse(src)
            return src
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
    return None


def _py_fragment_inert(content: str, cwd: str) -> bool:
    import io
    import tokenize
    names = set()
    # indentation carries no quoting: dropping it avoids INDENT/DEDENT errors
    # on a fragment cut from the middle of a block
    src = "\n".join(x.lstrip(" \t") for x in content.split("\n"))
    try:
        for n, tok in enumerate(tokenize.generate_tokens(io.StringIO(src).readline)):
            if n > 200000:
                return False
            if tok.type == tokenize.NAME:
                names.add(tok.string)
            elif tok.type == tokenize.ERRORTOKEN and tok.string.strip() in ("'", '"', "`"):
                return False                     # an unterminated quote
    except tokenize.TokenError as exc:
        if "statement" not in str(exc.args[0] if exc.args else ""):
            return False                         # EOF in a multi-line string: ambiguous
    except (SyntaxError, ValueError):            # IndentationError is a SyntaxError
        return False
    if names & _PY_ACTIVE_NAMES or any(x.startswith(_PY_ACTIVE_PREFIXES) for x in names):
        return False
    if names & _PY_FILE_API_NAMES and _py_protected_literal(content, cwd):
        return False
    return True


def _script_content_hits(tool: str, path: str, contents: List[str]) -> List[Hit]:
    """§16 H-5: script-shaped Write/Edit/MultiEdit/NotebookEdit content goes
    through the Bash catalogue with cwd = dirname(path). No scratch exemption
    for the script's own path. Over 1 MiB of script-shaped content raises, so
    the caller fails closed when a HIGH keyword is present (§16b R4-NF)."""
    out: List[Hit] = []
    cwd = os.path.dirname(path) or "/"
    for content in contents:
        if not content:
            continue
        shaped = is_script_shaped(path, content)
        if len(content) > CONTENT_CAP:
            if shaped:
                raise Unclassifiable("script-shaped content over %d bytes" % CONTENT_CAP)
            continue                            # R4-NF: never scanned, never fail-closed
        if _is_python_source(path, content) and (shaped or _PY_FILE_HINT.search(content)):
            py = _py_script_hits(content, cwd)  # Builder-3 (J): the AST decides
            if py is None:
                wrapped = _py_fragment_wrapped(content)
                py = _py_script_hits(wrapped, cwd) if wrapped is not None else None
            if py is not None:
                out.extend(py)
                continue
            if _py_fragment_inert(content, cwd):
                continue                        # Builder-3 (AE): an unparseable fragment that runs nothing
        if shaped:
            out.extend(_script_text_hits(content, cwd))
    return _demote_script_hits(out)


# ---------------------------------------------------------------------------
# Bash infrastructure (§2.5, §6.3, §16 H-8)
#
# Three aligned views of one command, all the same length so a position found
# in one is valid in the others:
#   c   the command, backslash-newline replaced by two spaces
#   cb  c with data-heredoc bodies (and their terminator lines) blanked
#   s   cb with quoted spans masked inside DATA_HEAD segments (the scan text)
# Regexes find *where* in s; token text is read from s (or cb for redirect
# targets, whose quotes may be masked in s).
# ---------------------------------------------------------------------------

BASH_CAP = 256 * 1024
CONTENT_CAP = 1024 * 1024
MCP_CAP = 256 * 1024
MAX_SEPARATORS = 5000        # quote-aware segments per command
MAX_RAW_SEPARATORS = 40000   # quote-unaware separator characters per command
MAX_PATH_RESOLUTIONS = 500   # distinct path tokens resolved per command
MAX_SEPARATORS_SCRIPT = 40000      # script-shaped content (H-5) is longer than a command
MAX_RAW_SEPARATORS_SCRIPT = 400000


class Unclassifiable(Exception):
    """Raised when a command exceeds a parser bound; the caller fails closed
    when a HIGH keyword is present (§16 H-8), and always for a Bash command."""


try:  # shared masking module (installed governance dir); local fallback otherwise
    from text_masking import mask_shell_quotes as _shared_mask_shell_quotes  # type: ignore
except Exception:  # noqa: BLE001
    _shared_mask_shell_quotes = None

_QUOTED_Q = re.compile(r"'[^']*'|\"[^\"]*\"")


def mask_quotes(cmd: str) -> str:
    if _shared_mask_shell_quotes is not None:
        try:
            return _shared_mask_shell_quotes(cmd)
        except Exception:  # noqa: BLE001
            pass
    return _QUOTED_Q.sub("'Q'", cmd)


# shlex.split (posix, no comments) splits on " \t\r\n" only and treats quotes
# and backslashes specially; without those it is exactly str.split, provided
# no other character str.split counts as whitespace is present.
_TOK_NEEDS_SHLEX = re.compile(r"['\"\\]|[^\S \t\r\n]")


# B3R4: shlex.split(text) (posix, whitespace_split, no comments) as one regex
# pass; shlex is pure Python and cost 16 us per segment. Same words, and the
# same ValueError for an unclosed quote or a trailing backslash. Pinned
# against shlex.split by tests/test_bypass_b3r4.py (shlex_split_matches).
_SHX_WORD = re.compile(r"""(?:'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S]|[^ \t\r\n'"\\]+)+""")
_SHX_PART = re.compile(r"""'([^']*)'|"((?:[^"\\]|\\[\s\S])*)"|\\([\s\S])|([^ \t\r\n'"\\]+)""")
_SHX_DQ_ESC = re.compile(r"""\\(["\\])""")
_SHX_WS = " \t\r\n"


_SHX_SQ_WORD = re.compile(r"""(?:'[^']*'|[^ \t\r\n']+)+""")


def _shlex_split(text: str) -> List[str]:
    if '"' not in text and "\\" not in text:
        # only single quotes: each one delimits, so a word is its run without them
        if text.count("'") % 2:
            raise ValueError("No closing quotation")
        return [w.replace("'", "") for w in _SHX_SQ_WORD.findall(text)]
    out: List[str] = []
    pos, n = 0, len(text)
    while True:
        while pos < n and text[pos] in _SHX_WS:
            pos += 1
        if pos >= n:
            return out
        m = _SHX_WORD.match(text, pos)
        if m is None or (m.end() < n and text[m.end()] not in _SHX_WS):
            raise ValueError("No closing quotation")
        parts: List[str] = []
        for p in _SHX_PART.finditer(text, pos, m.end()):
            sq, dq, esc, run = p.groups()
            if sq is not None:
                parts.append(sq)
            elif dq is not None:
                parts.append(_SHX_DQ_ESC.sub(r"\1", dq) if "\\" in dq else dq)
            elif esc is not None:
                parts.append(esc)
            else:
                parts.append(run)
        out.append("".join(parts))
        pos = m.end()


_TOKENIZE_MEMO: Dict[str, List[str]] = {}    # B3R4: per classify_with_status() call


def tokenize(text: str) -> List[str]:
    """shlex.split that never raises: falls back to str.split (§16 H-8).
    shlex is pure Python, so very long text goes straight to the fallback.
    Memoised for one classify call (each segment is read by the argument
    mask and by the read-only test); callers get a copy."""
    got = _TOKENIZE_MEMO.get(text)
    if got is None:
        got = _tokenize1(text)
        if len(_TOKENIZE_MEMO) < 8192:
            _TOKENIZE_MEMO[text] = got
    return list(got)


def _tokenize1(text: str) -> List[str]:
    try:
        if len(text) > 8192:
            return text.split()
        if not _TOK_NEEDS_SHLEX.search(text):
            return text.split()      # B3R4: identical to shlex.split here, ~10x cheaper
        return _shlex_split(text)
    except Exception:  # noqa: BLE001
        try:
            return text.split()
        except Exception:  # noqa: BLE001
            return []


# One shell word, lenient: unmatched quotes are literal characters.
_WORD_RE = re.compile(r"""(?:[^\s'"\\;&|<>()]+|'[^']*'|"[^"\\]*(?:\\[\s\S][^"\\]*)*"|\\[\s\S]|['"\\])+|[;&|<>()]""")
_STRIP_Q = re.compile(r"""^['"]+|['"]+$""")


def _unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "'\"":
        return tok[1:-1]
    return tok.replace("'", "").replace('"', "")


# B3R4 (§16 H-8): families read an operand window of up to 200 words at each
# of up to 500 verb sites, so one 12 KB command of 500 `rm` words handed them
# 96000 words (100 ms). The windows handed out per text are memoised and
# capped; more is not classifiable in bounded time and raises (fail closed
# with a HIGH keyword, like MAX_FAMILY_MATCHES). Segment splitting
# (seg_words) is not counted: it reads each word of the text once.
MAX_WINDOW_WORDS = 16384
_WORDS_AT_CACHE: List[object] = [None, {}, 0]


def words_at(text: str, start: int, end: int, limit: int = 64) -> List[str]:
    """Lenient shell words of text[start:end], unquoted, stopping at the first
    unquoted separator. Memoised per text; callers get a copy. Raises
    Unclassifiable past MAX_WINDOW_WORDS words handed out for one text."""
    if _WORDS_AT_CACHE[0] is not text:
        _WORDS_AT_CACHE[0], _WORDS_AT_CACHE[1], _WORDS_AT_CACHE[2] = text, {}, 0
    key = (start, end, limit)
    got = _WORDS_AT_CACHE[1].get(key)
    if got is None:
        got = _WORDS_AT_CACHE[1][key] = _words_at(text, start, end, limit)
    _WORDS_AT_CACHE[2] += len(got)
    if _WORDS_AT_CACHE[2] > MAX_WINDOW_WORDS:
        raise Unclassifiable("more than %d operand words read for one command" % MAX_WINDOW_WORDS)
    return list(got)


def _words_at(text: str, start: int, end: int, limit: int) -> List[str]:
    out: List[str] = []
    last = start
    for m in _WORD_RE.finditer(text, start, end):
        if "\n" in text[last:m.start()]:
            break                       # Builder-3: a newline ends the simple command
        last = m.end()
        w = m.group(0)
        if w in (";", "&", "|", "(", ")"):
            if w in (";", "&", "|"):
                break
            continue
        if w in ("<", ">"):
            out.append(w)
        elif w.isdigit() and text[m.end():m.end() + 1] in ("<", ">"):
            continue                    # Builder-3 (B3-1 follow-up): fd number of 2>x / 1>&2, not an operand
        else:
            out.append(_unquote(w))
        if len(out) >= limit:
            break
    return out


SEP = r"[\s'\",\[\]]+"
OPT = r"-[^\s'\",\[\]]+"
OPTS = r"(?:%s%s){0,12}" % (OPT, SEP)
# [REVIEW-364e4b0 C-1] one leading "-" only: the class already admits "-", so "--?" gave every
# "--x" two parses and the two LOPTS runs in H-PKGMGR-NPM backtracked exponentially. Same language.
LOPTS = r"(?:-[^\s'\",\[\]]+%s){0,12}" % SEP
GAP = r"[^\n;&|]{0,400}?"
_SIMPLE_SPLIT = re.compile(r"[\s'\",\[\]()]+")
_SEG_END_RE = re.compile(r"[;&|\n]")


def simple_args(s: str, start: int, end: int, limit: int = 32) -> List[str]:
    """Arguments after a verb for the simple families (launchctl, systemctl,
    docker, pm2 …): split on SEP and parentheses so Python list forms
    (subprocess.run(['systemctl','stop','nginx'])) yield clean names."""
    end = min(end, start + 2048)
    m = _SEG_END_RE.search(s, start, end)
    stop = m.start() if m else end
    out = []
    for t in _SIMPLE_SPLIT.split(s[start:stop]):
        if t:
            out.append(t)
            if len(out) >= limit:
                break
    return out


# Quote-aware segmentation. A segment body consumes quoted spans and redirect
# ampersands in C, so the Python loop runs once per separator or heredoc.
_SEG_BODY = re.compile(
    r"""(?:[^'"\\|;&\n<]+|'[^']*'|"[^"\\]*(?:\\[\s\S][^"\\]*)*"|\\[\s\S]|<<<|<(?!<)|(?<=[<>])&|&(?=>)|['"\\])*""")
_SEG_DELIM = re.compile(
    r"""(?P<sep>\|\||&&|;;|[|;\n&])|<<(?P<dash>-?)[ \t]*(?:'(?P<t1>[^'\n]*)'|"(?P<t2>[^"\n]*)"|\\?(?P<t3>[A-Za-z0-9_.-]+))""")
_TERM_CACHE: Dict[str, "re.Pattern"] = {}


@_record
class Heredoc:
    opener: int
    seg: int
    body_start: int
    body_end: int     # start of the terminator line
    term_end: int     # end of the terminator line (exclusive of its newline)


@_record
class Segment:
    start: int
    end: int
    sep: str          # separator that ends this segment ("" at the end)


def _term_re(term: str) -> "re.Pattern":
    rx = _TERM_CACHE.get(term)
    if rx is None:
        rx = re.compile(r"(?m)^[ \t]*" + re.escape(term) + r"[ \t]*$")
        if len(_TERM_CACHE) < 256:
            _TERM_CACHE[term] = rx
    return rx


_SPLIT_MEMO: List[Tuple[str, int, object]] = []


def split_segments(c: str, max_segs: int = 0) -> Tuple[List[Segment], List[Heredoc]]:
    """Memoised (last 4 texts): one classify() splits the same text up to three
    times (prepare, read-only checks). Segments and heredocs are never mutated;
    the lists are copied, and an Unclassifiable is re-raised every time."""
    max_segs = max_segs or MAX_SEPARATORS
    for t, ms, res in _SPLIT_MEMO:
        if ms == max_segs and (t is c or t == c):
            if isinstance(res, Unclassifiable):
                raise res
            return list(res[0]), list(res[1])   # type: ignore[index]
    try:
        res = _split_segments(c, max_segs)
    except Unclassifiable as ex:
        _SPLIT_MEMO.insert(0, (c, max_segs, ex))
        del _SPLIT_MEMO[4:]
        raise
    _SPLIT_MEMO.insert(0, (c, max_segs, res))
    del _SPLIT_MEMO[4:]
    return list(res[0]), list(res[1])


def _split_segments(c: str, max_segs: int) -> Tuple[List[Segment], List[Heredoc]]:
    segs: List[Segment] = []
    docs: List[Heredoc] = []
    pending: List[Tuple[int, int, str]] = []
    n = len(c)
    pos = 0
    seg_start = 0
    while pos < n:
        pos = _SEG_BODY.match(c, pos).end()
        if pos >= n:
            break
        m = _SEG_DELIM.match(c, pos)
        if not m:
            pos += 1            # a lone "<<" without a usable terminator word
            continue
        if m.group("sep") is None:
            term = m.group("t1") if m.group("t1") is not None else (
                m.group("t2") if m.group("t2") is not None else m.group("t3"))
            pending.append((m.start(), len(segs), term or ""))
            pos = m.end()
            continue
        sep = m.group("sep")
        segs.append(Segment(seg_start, m.start(), sep))
        if len(segs) > max_segs:
            raise Unclassifiable("more than %d command segments" % max_segs)
        p = m.end()
        if sep == "\n" and pending:
            for opener, si, term in pending:
                body_start = p
                tm = _term_re(term).search(c, p) if term else None
                if tm:
                    docs.append(Heredoc(opener, si, body_start, tm.start(), tm.end()))
                    p = tm.end() + 1 if tm.end() < n else tm.end()
                else:
                    docs.append(Heredoc(opener, si, body_start, n, n))
                    p = n
            pending = []
        seg_start = p
        pos = p
    segs.append(Segment(seg_start, n, ""))
    for opener, si, term in pending:
        docs.append(Heredoc(opener, si, n, n, n))
    return segs, docs


_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def seg_words(text: str, seg: Segment, limit: int = 16) -> List[str]:
    """Words of a segment with leading VAR=val words skipped."""
    ws = _words_at(text, seg.start, min(seg.end, seg.start + 4096), limit + 8)   # one read per segment: no memo, no budget
    i = 0
    while i < len(ws) and _ASSIGN_RE.match(ws[i]):
        i += 1
    return ws[i:i + limit]


def head_of(words: List[str]) -> str:
    return os.path.basename(words[0]) if words else ""


DATA_HEREDOC_HEADS = {"cat", "tee", "echo", "printf"}
CODE_EXEC_HEADS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "ssh", "python", "python3", "node", "ruby",
                   "perl", "php", "psql", "mysql", "sudo", "doas", "env", "eval", "xargs", "osascript",
                   "deno", "bun", "source", "."}
SAFE_GIT_SUBCOMMANDS = {"status", "log", "show", "diff", "add", "commit", "fetch", "remote", "rev-parse", "grep",
                        "describe", "blame", "shortlog", "ls-files", "check-ignore"}


def _is_code_head(h: str) -> bool:
    return h in CODE_EXEC_HEADS or h.startswith("python")


def _is_data_head_segment(words: List[str]) -> bool:
    h = head_of(words)
    if h in ("echo", "printf", "memory"):
        return True
    if h == "git":
        sub = next((w for w in words[1:] if not w.startswith("-")), "")
        return sub in SAFE_GIT_SUBCOMMANDS
    if h == "gh":
        rest = [w for w in words[1:] if not w.startswith("-")]
        return len(rest) >= 2 and rest[0] in ("pr", "issue") and rest[1] in ("create", "comment", "edit")
    return False


_QSPAN = re.compile(r"""'[^']*'|"[^"\\]*(?:\\[\s\S][^"\\]*)*\"""")




def _splice(text: str, spans: List[Tuple[int, int]], blank_newlines_kept: bool, ch: str) -> str:
    """Replace each span's characters with ch (length preserving), in C."""
    if not spans:
        return text
    out = []
    last = 0
    for a, b in sorted(spans):
        if a < last:
            a = last
        if b <= a:
            continue
        out.append(text[last:a])
        piece = text[a:b]
        if blank_newlines_kept and "\n" in piece:
            out.append("\n".join(ch * len(x) for x in piece.split("\n")))
        else:
            out.append(ch * (b - a))
        last = b
    out.append(text[last:])
    return "".join(out)


@_record
class SshCtx:
    start: int
    end: int
    host: str
    user: Optional[str]
    ranges: List[Tuple[int, int]] = _NEW_LIST


@_record
class Prepared:
    c: str
    cb: str
    s: str
    segs: List[Segment]
    docs: List[Heredoc]
    data_docs: List[Heredoc]
    ctxs: List[SshCtx]
    base_host: str = "local"
    low: str = ""
    depth: int = 0
    amask: List[Tuple[int, int]] = _NEW_LIST
    qspans: List[Tuple[int, int]] = _NEW_LIST    # Builder-3: data-command quoted text (Q in s)


def _piped_chain(segs: List[Segment], i: int) -> List[int]:
    out = []
    while i < len(segs) and segs[i].sep == "|" and i + 1 < len(segs):
        i += 1
        out.append(i)
        if len(out) > 64:
            break
    return out


_SSH_LIT = re.compile(r"ssh(?=[ \t])")
_CMD_DELIMS = set(" \t\n'\"(;&|`")
_PATH_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-/")


def _command_word_start(s: str, a: int) -> Optional[int]:
    """If the word ending at s[a:] (e.g. 'ssh' at a) is a command word, either
    bare or an absolute path ending '/<word>', return the word's start."""
    if a == 0 or s[a - 1] in _CMD_DELIMS:
        return a
    if s[a - 1] != "/":
        return None
    j = a - 1
    while j > 0 and s[j - 1] in _PATH_CHARS and a - j < 256:
        j -= 1
    if s[j] != "/" or (j > 0 and s[j - 1] not in _CMD_DELIMS):
        return None
    return j
SSH_ARG_OPTS = set("bcDEeFIiJLlmOopQRSWw")


def _parse_ssh_dest(words: List[str]) -> Tuple[Optional[str], Optional[str]]:
    i = 0
    user = None
    while i < len(words):
        w = words[i]
        if w.startswith("-") and len(w) >= 2:
            letter = w[1]
            if len(w) == 2 and letter in SSH_ARG_OPTS:
                if letter == "l" and i + 1 < len(words):
                    user = words[i + 1]
                i += 2
                continue
            if letter == "l" and len(w) > 2:
                user = w[2:]
            i += 1
            continue
        if w in ("<", ">"):
            return None, user
        dest = w
        if "@" in dest:
            u, _, h = dest.rpartition("@")
            return (canonical_host(h) if h else None), (u or user)
        return canonical_host(dest), user
    return None, user


def _ssh_contexts(c: str, s: str, segs: List[Segment], docs: List[Heredoc]) -> List[SshCtx]:
    if "ssh" not in s:
        return []
    starts = [g.start for g in segs]
    ctxs: List[SshCtx] = []
    for m in _SSH_LIT.finditer(s):
        if _command_word_start(s, m.start()) is None:
            continue
        idx = bisect.bisect_right(starts, m.start()) - 1
        seg = segs[max(idx, 0)]
        host, user = _parse_ssh_dest(words_at(s, m.end(), min(seg.end, m.end() + 4096), 32))
        if not host:
            continue
        ctx = SshCtx(m.start(), seg.end, host, user.lower() if user else None)
        for d in docs:
            if d.seg == idx:
                ctx.ranges.append((d.body_start, d.term_end))
        ctxs.append(ctx)
        if len(ctxs) > 256:
            break
    # approved departure 4: a heredoc piped into `ssh HOST` runs on HOST
    for d in docs:
        for j in _piped_chain(segs, d.seg):
            hit = [x for x in ctxs if segs[j].start <= x.start < max(segs[j].end, segs[j].start + 1)]
            if hit:
                hit[0].ranges.append((d.body_start, d.term_end))
                break
    # Builder-3 (A): so do echo/printf arguments piped into `ssh HOST`
    if ctxs:
        for i, g in enumerate(segs):
            if head_of(seg_words(c, g, 2)) not in ("echo", "printf"):
                continue
            for j in _piped_chain(segs, i):
                hit = [x for x in ctxs if segs[j].start <= x.start < max(segs[j].end, segs[j].start + 1)]
                if hit:
                    hit[0].ranges.append((g.start, g.end))
                    break
    return ctxs


def _ctx_at(ctxs: List[SshCtx], pos: int) -> Optional[SshCtx]:
    best = None
    for x in ctxs:
        inside = x.start <= pos < x.end or any(a <= pos < b for a, b in x.ranges)
        if inside and (best is None or x.start >= best.start):
            best = x
    return best


# Builder-1c (Gemini G11): path-qualified command heads. A head written as
# /usr/sbin/x, /opt/homebrew/bin/x, ~/bin/x, ./x or ../x in command position
# has its directory blanked (length preserving) in the scan text, so every
# family detector sees the bare name. Argument paths are never touched.
QUALIFIED_HEAD_NAMES = set("""
launchctl systemctl service pm2 kill pkill killall pgrep pidof crontab docker docker-compose csf iptables ip6tables
iptables-restore ip6tables-restore iptables-nft iptables-legacy iptables-nft-restore iptables-legacy-restore
ip6tables-nft ip6tables-legacy ip6tables-nft-restore ip6tables-legacy-restore nft ipset fail2ban-client ufw dscl
sysadminctl useradd userdel usermod groupadd groupdel groupmod gpasswd chpasswd adduser deluser passwd chsh
newusers dseditgroup pwpolicy chmod chown chgrp chflags netbird security ssh-copy-id ssh tee sed perl mv rm unlink
truncate ed ex xattr cp install ln rsync scp dd git gh curl wget xh http https python python3 node bash sh zsh dash
ksh sort uniq plutil awk gawk mawk nawk find less more rmdir rename brew npm pip pip3 xargs env sudo doas nohup
timeout gtimeout nice time command exec
""".split())
HEAD_WRAPPERS = {"sudo", "doas", "env", "command", "exec", "nohup", "time", "xargs", "nice", "ionice", "timeout",
                 "gtimeout", "stdbuf", "caffeinate", "builtin", "then", "do", "else", "if", "while", "until",
                 "-exec", "-execdir", "-ok", "-okdir", "watch", "!", "busybox", "eval", "setsid", "parallel",
                 "bash", "sh", "zsh", "dash", "ksh"}
_QUALIFIED_HEAD = re.compile(r"(?:(?<=[\s'\"(;&|`,\[{!])|^)((?:\.{1,2}|~|\$\{?HOME\}?)?(?:/[A-Za-z0-9_.+@-]+)*/)"
                             r"([A-Za-z0-9_.+-]+)(?=[\s'\",\])};&|<>`]|$)")
_BIN_DIR = re.compile(r"(?:^|/)[A-Za-z]*bin/$")
_PY_NAME = re.compile(r"^python3(?:\.\d+)?$")
_HEAD_DELIMS = set(";&|()`{!\n'\"")
_NUMERIC_ARG = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
MAX_QUALIFIED_HEADS = 500
MAX_QUALIFIED_CANDIDATES = 2000
_HEAD_DELIM_RX = re.compile(r"[;&|()`{!\n'\"]")


def _in_command_position(s: str, pos: int, last_delim: Optional[int] = None) -> bool:
    """last_delim: index of the last _HEAD_DELIMS char before pos, when the
    caller tracks it (linear scans); otherwise it is searched for."""
    lo = max(0, pos - 512)
    if last_delim is None:
        last_delim = max(s.rfind(ch, lo, pos) for ch in _HEAD_DELIMS)
    a = max(last_delim + 1, lo)
    chunk = s[a:pos]
    words = chunk.split()
    if "ssh" in chunk and any(os.path.basename(w) == "ssh" for w in words):
        return True           # everything after `ssh host` is the remote command
    j = len(words) - 1
    while j >= 0:
        w = words[j]
        if w in HEAD_WRAPPERS or os.path.basename(w) in HEAD_WRAPPERS:
            return True
        if w.startswith("-") or _ASSIGN_RE.match(w) or _NUMERIC_ARG.match(w):
            j -= 1
            continue
        if j >= 1 and words[j - 1].startswith("-"):
            j -= 2            # the value of an option (sudo -u root)
            continue
        return False
    return True


def _normalise_heads(s: str) -> str:
    if "/" not in s:
        return s
    spans: List[Tuple[int, int]] = []
    cands = 0
    last = -1
    scanned = 0
    for m in _QUALIFIED_HEAD.finditer(s):
        name = m.group(2)
        if name not in QUALIFIED_HEAD_NAMES and not _PY_NAME.match(name):
            continue
        prefix = m.group(1)
        if prefix not in ("./", "../") and not _BIN_DIR.search(prefix):
            continue
        cands += 1
        if cands > MAX_QUALIFIED_CANDIDATES:
            raise Unclassifiable("more than %d path-qualified command names" % MAX_QUALIFIED_CANDIDATES)
        for d in _HEAD_DELIM_RX.finditer(s, scanned, m.start()):
            last = d.start()
        scanned = m.start()
        if not _in_command_position(s, m.start(), last):
            continue
        spans.append((m.start(1), m.end(1)))
        if len(spans) > MAX_QUALIFIED_HEADS:
            raise Unclassifiable("more than %d path-qualified command heads" % MAX_QUALIFIED_HEADS)
    return _splice(s, spans, False, " ")


# Heads that take a command name as data (man crontab, brew info dscl).
# (checked together with READ_ONLY_HEADS, which is defined further down)
NAME_AS_DATA_HEADS = {
    "man", "which", "type", "whatis", "apropos", "info", "whereis", "locate", "mdfind", "brew", "apt", "apt-get",
    "apt-cache", "yum", "dnf", "port", "pkg", "tldr", "help", "git", "gh", "memory", "hash", "compgen", "open"}


def _name_is_data(P: "Prepared", pos: int) -> bool:
    """Builder-1c: True when the bare command name at pos is only an argument
    of a data/info head. A name directly at a command start (segment start,
    after | ; & ( ` or an opening quote of a payload) is always a command, so
    the default is fail-closed."""
    a = pos
    while a > 0 and P.s[a - 1] in " \t":
        a -= 1
    if a == 0 or P.s[a - 1] in _HEAD_DELIMS:
        return False
    starts = [g.start for g in P.segs]
    idx = max(bisect.bisect_right(starts, pos) - 1, 0)
    ws = seg_words(P.s, P.segs[idx], 4)
    if not ws:
        return False
    h = os.path.basename(ws[0])
    if h == "command" and len(ws) > 1 and ws[1] in ("-v", "-V"):
        return True
    return h in NAME_AS_DATA_HEADS or h in READ_ONLY_HEADS


# ---- Builder-3 (T12): arguments of read-only segments are not commands ----
#
# The shadow replay showed that most HIGH false positives were trigger words in
# the ARGUMENTS of read-only commands (grep -nE "useradd|...", a grep piped to
# head after `cd x &&`, `grep -rn useradd . > out.txt`, the same inside an ssh
# payload). The §2.5 step-5 exit already ignores a command whose segments are
# all read-only; this extends it per segment. The argument text of a segment
# is blanked in the scan text when:
#   * its head is read-only by _words_read_only (so no argument is executed:
#     find -exec, sed e, awk system(), git -c, rg --pre ... are not read-only);
#   * it embeds no $( ), backtick or <( ) >( ) outside single quotes;
#   * its pipe chain reaches no code-executing head (bash, sh, ssh, python,
#     xargs, sudo, env ...: approved departure 4 / Builder-3 A);
#   * every output redirect target is a sink, or a literal path with no class
#     (protected, broad, TAMPER) that is not script-shaped by name.
# The head word, leading VAR=val words and every redirect operator and target
# are kept, so redirect targets are classified exactly as before. The same is
# applied inside a single quoted ssh payload (ssh HOST 'cmd; cmd').

_REL_SENTINEL = "/__ci_rel__"
MAX_ARGMASK_SEGMENTS = 2000      # more segments: no masking (the pre-Builder-3 behaviour)
MAX_ARGMASK_REDIRECTS = 64       # per segment, likewise
_BENIGN_CACHE: Dict[str, bool] = {}


def _word_spans(text: str, a: int, b: int, limit: int) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    i = a
    while i < b and len(out) < limit:
        while i < b and text[i] in " \t":
            i += 1
        if i >= b:
            break
        m = _RWORD.match(text, i, b)
        if not m or m.end() == m.start():
            break
        out.append((m.start(), m.end()))
        i = m.end()
    return out


def _benign_redirect_target(w: str) -> bool:
    got = _BENIGN_CACHE.get(w)
    if got is None:
        got = _benign_redirect_target_uncached(w)
        if len(_BENIGN_CACHE) < 4096:
            _BENIGN_CACHE[w] = got
    return got


def _benign_redirect_target_uncached(w: str) -> bool:
    if w in SINK_TARGETS or _FD_SINK.match(w):
        return True
    if not w or _EXPANDS.search(w) or ".claude/" in w or _TAMPER_KW.search(w):
        return False
    if is_script_shaped(w, ""):
        return False
    if w.startswith("/") or w.startswith("~"):
        path = resolve_path(w, "local", None, "/")
    else:
        path = os.path.normpath(_REL_SENTINEL + "/" + w)
        if not path.startswith(_REL_SENTINEL + "/"):
            return False          # ../ escapes: the real location is unknown
    if is_scratch(path):
        return True
    return classify_resolved(path) is None


SHELL_KEYWORDS_LEAD = {"if", "then", "else", "elif", "while", "until", "do", "!", "{"}


_RUNNER = r"(?:(?:ba|z|da|k)?sh|source|\.|python[\d.]*|perl|ruby|node|osascript)"


_RUN_ARG = re.compile(r"(?:^|[\s;&|(`])" + _RUNNER + r"[ \t]+(?:-\S+[ \t]+){0,6}[\"']?([^\s\"';&|<>()`]+)")
_RUN_CMDPOS = re.compile(r"(?:^|[\n;&|(`])[ \t]*((?:\.{0,2}/|~/)[^\s\"';&|<>()`]+)")
_RUN_CACHE: List[object] = [None, frozenset()]
_RUN_NOEXEC = re.compile(r"(?:ba|z|da|k)?sh[ \t]+(?:-\S+[ \t]+)*?-[A-Za-z]*n[A-Za-z]*[ \t]")


def _run_targets(text: str) -> frozenset:
    """Every file the command runs or sources (bash f, . f, python3 f, ./f,
    /abs/f at command position), found in one pass and cached per text."""
    if _RUN_CACHE[0] is text:
        return _RUN_CACHE[1]  # type: ignore[return-value]
    got = set()
    rxs = []
    if any(k in text for k in ("sh", "source", ". ", ".\t", "python", "perl", "ruby", "node", "osascript")):
        rxs.append(_RUN_ARG)
    if "/" in text:
        rxs.append(_RUN_CMDPOS)
    for rx_ in rxs:
        for n, m in enumerate(rx_.finditer(text)):
            if n >= MAX_VERB_SITES:
                break
            w = m.group(1)
            if rx_ is _RUN_ARG and _RUN_NOEXEC.match(m.group(0).lstrip(" \t;&|(`")):
                continue                # B3R2: sh -n only parses the file
            got.add(w)
            if w.startswith("./"):
                got.add(w[2:])
    fs = frozenset(got)
    _RUN_CACHE[0], _RUN_CACHE[1] = text, fs
    return fs


def _runs_file(text: str, w: str) -> bool:
    """Gemini B3-4: the command runs or sources the file w (bash w, . w,
    python3 w, ./w or its path at command position): text written into w
    reaches an interpreter."""
    w = w.strip("'\"")
    if not w or w in SINK_TARGETS:
        return False
    ts = _run_targets(text)
    return w in ts or ("./" + w) in ts


def _seg_mask(text: str, ops: str, g: Segment, words: List[str]) -> Optional[List[Tuple[int, int]]]:
    """Spans to blank in one read-only segment (head kept), or None. Leading
    VAR=val words and shell keywords (if/then/do/...) are skipped to the head."""
    seg = text[g.start:g.end]
    if seg.count(">") > MAX_ARGMASK_REDIRECTS or _embeds_exec(seg):
        return None
    ws = _word_spans(text, g.start, g.end, 4096)
    k = 0
    while k < len(ws):
        w = text[ws[k][0]:ws[k][1]]
        if _ASSIGN_RE.match(w) or w in SHELL_KEYWORDS_LEAD:
            k += 1
            continue
        break
    if k >= len(ws):
        return None
    h = os.path.basename(text[ws[k][0]:ws[k][1]])
    if h not in READ_ONLY_HEADS and h not in ("git", "xargs", "env"):
        return None
    if not _segment_read_only(text[ws[k][0]:g.end], allow_writes=True):
        return None
    args_start = ws[k][1]
    keep: List[Tuple[int, int]] = []
    n = 0
    for m in _REDIR_OP.finditer(ops, args_start, g.end):
        n += 1
        if n > MAX_REDIRECTS:
            return None
        a = m.start()
        while a > args_start and ops[a - 1].isdigit():
            a -= 1
        wm = _RWORD.match(text, m.end(), g.end)
        tm = _REDIR_TARGET.match(text, m.end(), g.end)
        end = max(wm.end() if wm else m.end(), tm.end() if tm else m.end())
        if not (m.group("dup") and _DUP_FAST.match(text, m.end(), g.end)):
            for w in _redirect_words(text, m.end(), g.end):
                if not _benign_redirect_target(w) or _runs_file(text, w):
                    return None                  # (B3-4) a file the command then runs is code
        keep.append((a, end))
    spans: List[Tuple[int, int]] = []
    last = args_start
    for a, b in sorted(keep):
        if a > last:
            spans.append((last, a))
        last = max(last, b)
    if last < g.end:
        spans.append((last, g.end))
    return spans


def _ssh_payload_mask(text: str, g: Segment, words: List[str], offset_ok: bool) -> List[Tuple[int, int]]:
    """(C) ssh [opts] HOST 'payload' [redirects]: mask read-only segments of a
    payload that is one plain quoted word."""
    if not offset_ok:
        return []
    ws = _word_spans(text, g.start, g.end, 64)
    if not ws or os.path.basename(text[ws[0][0]:ws[0][1]]) != "ssh":
        return []
    i = 1
    while i < len(ws):
        w = text[ws[i][0]:ws[i][1]]
        if w.startswith("-") and len(w) >= 2:
            i += 2 if (len(w) == 2 and w[1] in SSH_ARG_OPTS) else 1
            continue
        break
    i += 1                                   # the host word
    if i >= len(ws):
        return []
    pa, pb = ws[i]
    pw = text[pa:pb]
    if len(pw) < 2 or pw[0] not in "'\"" or pw[-1] != pw[0]:
        return []
    inner = pw[1:-1]
    if pw[0] == "'" and "'" in inner:
        return []
    if pw[0] == '"' and ('"' in inner or "\\" in inner or "$(" in inner or "`" in inner):
        return []
    rest = text[pb:g.end].lstrip(" \t")
    if rest and rest[0] not in "0123456789<>&":
        return []                            # more words join the remote command
    try:
        isegs, idocs = split_segments(inner, MAX_SEPARATORS)
    except Unclassifiable:
        return []
    if idocs:
        return []
    iwords = [seg_words(inner, x) for x in isegs]
    return [(a + pa + 1, b + pa + 1) for a, b in _ro_arg_spans(inner, inner, isegs, iwords, 1, False)]


SHELL_INTERPRETERS = {"bash", "sh", "zsh", "dash", "ksh"}
SHELL_STDIN_FLAGS = {"-s", "-l", "-e", "-x", "-u", "-eu", "-ex", "-eux", "-euo", "-o", "pipefail", "--login",
                     "--norc", "--noprofile"}


def _shell_stdin_segment(text: str, g: Segment) -> bool:
    """True when the segment runs a shell that reads its script from stdin:
    `bash`, `sh -s`, `ssh [opts] HOST`, `ssh HOST bash -s`, `ssh HOST 'bash -s'`."""
    ws = [text[a:b] for a, b in _word_spans(text, g.start, g.end, 64)]
    ws = [w for w in ws if not w.startswith("<<")]
    if not ws:
        return False
    h = os.path.basename(ws[0])
    if h in SHELL_INTERPRETERS:
        return all(w in SHELL_STDIN_FLAGS for w in ws[1:])
    if h != "ssh":
        return False
    i = 1
    while i < len(ws):
        w = ws[i]
        if w.startswith("-") and len(w) >= 2:
            i += 2 if (len(w) == 2 and w[1] in SSH_ARG_OPTS) else 1
            continue
        break
    rest: List[str] = []
    for w in ws[i + 1:]:
        if len(w) >= 2 and w[0] in "'\"" and w[-1] == w[0]:
            rest.extend(w[1:-1].split())
        else:
            rest.append(w)
    if not rest:
        return True
    return os.path.basename(rest[0]) in SHELL_INTERPRETERS and all(x in SHELL_STDIN_FLAGS for x in rest[1:])


def _shell_heredoc_spans(c: str, segs: List[Segment], docs: List[Heredoc], data_docs: List[Heredoc]
                         ) -> List[Tuple[int, int]]:
    """(I) read-only segments inside heredoc bodies that a shell executes."""
    spans: List[Tuple[int, int]] = []
    data_ids = {id(d) for d in data_docs}
    for d in docs[:16]:
        if id(d) in data_ids or d.seg >= len(segs) or d.body_end <= d.body_start:
            continue
        chain = [d.seg] + _piped_chain(segs, d.seg)
        if not any(_shell_stdin_segment(c, segs[j]) for j in chain):
            continue
        body = c[d.body_start:d.body_end]
        try:
            bsegs, bdocs = split_segments(body, MAX_SEPARATORS)
        except Unclassifiable:
            continue
        if bdocs:
            continue
        bwords = [seg_words(body, x) for x in bsegs]
        spans.extend((a + d.body_start, b + d.body_start)
                     for a, b in _ro_arg_spans(body, body, bsegs, bwords, 1, False))
    return spans


def _ro_arg_spans(text: str, ops: str, segs: List[Segment], words: List[List[str]], depth: int,
                  allow_ssh: bool) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    if len(segs) > MAX_ARGMASK_SEGMENTS:
        return spans
    # B3R4: "a code head among the next <= 65 piped stages" (_piped_chain) as one
    # backward pass, so a long pipeline is linear, not 65 x stages.
    n = len(segs)
    near = [n + 99] * (n + 1)            # stages to the nearest code head down the pipe
    for i in range(n - 2, -1, -1):
        if segs[i].sep == "|":
            near[i] = 1 if _is_code_head(head_of(words[i + 1])) else near[i + 1] + 1
    for i, g in enumerate(segs):
        if near[i] <= 65:
            continue
        if allow_ssh and head_of(words[i]) == "ssh":
            spans.extend(_ssh_payload_mask(text, g, words[i], depth == 0))
            continue
        got = _seg_mask(text, ops, g, words[i])
        if got:
            spans.extend(got)
    return spans


# Builder-3 (K): an unquoted '#' at the start of a word begins a comment that
# runs to the end of the line; comment text is never executed (bash, sh and
# the Python of code heredocs agree). Quote-aware, regex-tokenised (no per-char
# Python loop). An unbalanced quote stops the scan: bash would read the rest as
# quoted, so nothing after it is masked (fail-closed).
_CMT_TOKEN = re.compile(r"""'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S]|#|[^'"\\#]+|['"]""")
_CMT_WORD_START = set(" \t\n;&|()")
MAX_COMMENT_TOKENS = 200000


def _comment_spans(text: str) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    pos = 0
    n = len(text)
    count = 0
    while pos < n:
        m = _CMT_TOKEN.match(text, pos)
        count += 1
        if m is None or count > MAX_COMMENT_TOKENS:
            break
        tok = m.group(0)
        if tok in ("'", '"'):
            break                               # unbalanced quote
        if tok == "#" and (pos == 0 or text[pos - 1] in _CMT_WORD_START):
            end = text.find("\n", pos)
            end = n if end == -1 else end
            spans.append((pos, end))
            pos = end
            continue
        pos = m.end()
    return spans


_QUOTED_DELIM = re.compile(r"<<-?[ \t]*(['\"\\])")


def _data_doc_blank(c: str, d: Heredoc) -> List[Tuple[int, int]]:
    """Builder-3: the ranges of a data heredoc that are text. With an unquoted
    delimiter bash runs $( ) and backticks in the body, so those stay visible
    (they are commands); the rest of the body is blanked as before."""
    a, b = d.body_start, d.term_end
    body = c[a:d.body_end]
    if ("$(" not in body and "`" not in body) or _QUOTED_DELIM.match(c, d.opener):
        return [(a, b)]
    out: List[Tuple[int, int]] = []
    pos = a
    i = a
    end = d.body_end
    n = 0
    while i < end:
        if c[i] in "$`":
            k = i
            while k > a and c[k - 1] == "\\":
                k -= 1
            if (i - k) % 2:                      # \` and \$( are literal text
                i += 1
                continue
        if c.startswith("$(", i):
            j, depth = i + 2, 1
            while j < end and depth:
                depth += {"(": 1, ")": -1}.get(c[j], 0)
                j += 1
        elif c[i] == "`":
            j = c.find("`", i + 1, end)
            j = end if j == -1 else j + 1
        else:
            i += 1
            continue
        out.append((pos, i))
        pos = i = j
        n += 1
        if n > 256:
            return [(a, a)]                      # leave the whole body visible (fail-closed)
    out.append((pos, b))
    return [(x, y) for x, y in out if y > x]


GIT_MESSAGE_SUBCOMMANDS = {"commit", "tag", "notes"}
_CAT_HEREDOC_SUB = re.compile(r"\$\(\s*cat\s+<<-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1[ \t]*\n")


def _cat_substitution_bodies(text: str, a: int, b: int, body_end: int = -1) -> List[Tuple[int, int]]:
    """Builder-3 (M): inside a double-quoted argument of a data command, the
    body of `$(cat <<'EOF' ... EOF)` is text cat prints, not code. With an
    unquoted delimiter the body expands, so it counts only without $ or `."""
    out: List[Tuple[int, int]] = []
    for h in _CAT_HEREDOC_SUB.finditer(text, a, b):
        t = re.compile(r"^[ \t]*" + re.escape(h.group(2)) + r"[ \t]*$", re.M).search(
            text, h.end(), b if body_end < 0 else body_end)
        if t is None:
            continue
        body = text[h.end():t.start()]
        if not h.group(1) and ("$" in body or "`" in body):
            continue
        out.append((h.end(), t.start()))
        if len(out) >= 16:
            break
    return out


def _git_message_heredoc(c: str, segs: List[Segment], words: List[List[str]], d: Heredoc) -> bool:
    """Builder-3 (M): the heredoc is a git commit/tag/notes message: git
    reads it from stdin (-F -), or it is the body of `$(cat <<EOF ...)` in
    such a git command. Either way it is message text, never executed."""
    if d.seg >= len(segs):
        return False
    ws = words[d.seg]
    if head_of(ws) != "git":
        return False
    sub = next((w for w in ws[1:] if not w.startswith("-")), "")
    if sub not in GIT_MESSAGE_SUBCOMMANDS:
        return False
    before = c[segs[d.seg].start:d.opener]
    k = max(before.rfind("$("), before.rfind("`"))
    if k == -1:
        return True
    inner = before[k + (2 if before.startswith("$(", k) else 1):].split()
    return bool(inner) and os.path.basename(inner[0]) == "cat" and all(w.startswith("<") or w == "-"
                                                                        for w in inner[1:])


_SEG_REDIR_TGT = re.compile(r">>?\|?[ \t]*[\"']?([^\s\"';&|<>()]+)")


# AT (FP-A): inside an awk program a `>` is an output
# redirect only in a print/printf statement (`print > "f"`, `print $1 >> f`).
# In a pattern or condition (`NR>2`, `NF>=8`, `$3 > 0 {`, `if (x > 1)`), in an
# awk string, regex or comment, it compares or is text, and the shell never
# sees it. Those `>` are hidden from the scan text. A program that runs a
# shell (system(), a `|` pipe to or from a command) or does not tokenise
# (an unclosed string or regex) keeps every `>` (fail-closed).
_AWK_HEADS = {"awk", "gawk", "mawk", "nawk"}
_AWK_RUNS_SHELL = re.compile(r"\bsystem\s*\(|(?<!\|)\|(?!\|)")
_AWK_OPERAND_END = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_)]\"$.")
_AWK_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_AWK_PROGRAM = 16384


def _awk_compare_offsets(prog: str) -> Optional[List[int]]:
    """Offsets in prog of the `>` that are not print/printf output redirects;
    None when the program runs a shell or cannot be tokenised."""
    if ">" not in prog:
        return []
    if len(prog) > MAX_AWK_PROGRAM or _AWK_RUNS_SHELL.search(prog):
        return None
    out: List[int] = []
    n = len(prog)
    i = 0
    in_print = False
    prev = ""                     # last significant character (regex vs division)
    while i < n:
        ch = prog[i]
        if ch == '"' or (ch == "/" and prev not in _AWK_OPERAND_END):
            j = i + 1
            bracket = False
            while j < n:
                cj = prog[j]
                if cj == "\\":
                    j += 2
                    continue
                if cj == "\n":
                    return None
                if ch == "/":
                    if bracket:
                        bracket = cj != "]"
                    elif cj == "[":
                        bracket = True
                    elif cj == "/":
                        break
                elif cj == '"':
                    break
                j += 1
            if j >= n:
                return None       # unclosed string or regex
            out.extend(k for k in range(i + 1, j) if prog[k] == ">")
            i = j + 1
            prev = '"'
            continue
        if ch == "#":
            j = prog.find("\n", i)
            j = n if j == -1 else j
            out.extend(k for k in range(i, j) if prog[k] == ">")
            i = j
            continue
        if ch == "\\":
            i += 2
            continue
        if ch in ";{}\n":
            in_print = False
            prev = "" if ch == "\n" else ch
            i += 1
            continue
        if ch in " \t":
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            m = _AWK_IDENT.match(prog, i)
            w = m.group(0)
            if w in ("print", "printf") and (i == 0 or prog[i - 1] not in "$."):
                in_print = True
            i = m.end()
            prev = w[-1]
            continue
        if ch == ">" and not in_print:
            out.append(i)
        prev = ch
        i += 1
    return out


def _awk_compare_spans(cb: str, segs: List[Segment], words: List[List[str]]) -> List[Tuple[int, int]]:
    """(AT) one-character spans of the comparison `>` inside the quoted
    program words of top-level awk segments. Only a word that is exactly one
    single-quoted string, or one double-quoted string with no $, backtick or
    backslash, is read; anything glued or expanded is left alone."""
    spans: List[Tuple[int, int]] = []
    for i, g in enumerate(segs):
        if ">" not in cb[g.start:g.end] or not any(os.path.basename(w) in _AWK_HEADS for w in words[i][:4]):
            continue
        ws = _word_spans(cb, g.start, g.end, 64)
        k = 0
        while k < len(ws) and (_ASSIGN_RE.match(cb[ws[k][0]:ws[k][1]]) or cb[ws[k][0]:ws[k][1]] in SHELL_KEYWORDS_LEAD):
            k += 1
        if k >= len(ws) or os.path.basename(cb[ws[k][0]:ws[k][1]]) not in _AWK_HEADS:
            continue
        for a, b in ws[k + 1:]:
            w = cb[a:b]
            if len(w) < 3 or ">" not in w:
                continue
            q = w[0]
            body = w[1:-1]
            if q not in "'\"" or w[-1] != q or q in body:
                continue
            if q == '"' and any(x in body for x in "$`\\"):
                continue
            offs = _awk_compare_offsets(body)
            if offs:
                spans.extend((a + 1 + o, a + 2 + o) for o in offs)
    return spans


def prepare(cmd: str, base_host: str = "local", depth: int = 0, argmask: bool = True) -> Prepared:
    c = _join_continuations(cmd, "  ")                 # B3R4: quote-aware, same offsets
    max_raw = MAX_RAW_SEPARATORS_SCRIPT if depth else MAX_RAW_SEPARATORS
    raw_seps = c.count(";") + c.count("|") + c.count("\n") + c.count("&")
    if raw_seps > max_raw:
        raise Unclassifiable("more than %d separator characters" % max_raw)
    # Builder-3 (AE): segment boundaries ignore comment text (a `;` or an
    # apostrophe in `# don't; ...` is not shell), as bash does. Same length.
    cs = _splice(c, _comment_spans(c), True, " ") if "#" in c else c
    segs, docs = split_segments(cs, MAX_SEPARATORS_SCRIPT if depth else MAX_SEPARATORS)
    seg_words_cache = [seg_words(c, g) for g in segs]
    data_docs: List[Heredoc] = []
    for d in docs:
        owner = head_of(seg_words_cache[d.seg]) if d.seg < len(segs) else ""
        if owner not in DATA_HEREDOC_HEADS and not _git_message_heredoc(c, segs, seg_words_cache, d):
            continue
        if any(_is_code_head(head_of(seg_words_cache[j])) for j in _piped_chain(segs, d.seg)):
            continue      # approved departure 4
        data_docs.append(d)
    blank: List[Tuple[int, int]] = []
    for d in data_docs:
        blank.extend(_data_doc_blank(c, d))
    cb = _splice(c, blank, True, " ")
    if "#" in cb:
        cb = _splice(cb, _comment_spans(cb), True, " ")      # Builder-3 (K)
    qspans: List[Tuple[int, int]] = []
    run_t = _run_targets(c) if ">" in c else frozenset()   # Gemini B3-4: files this command runs
    for i, g in enumerate(segs):
        if not _is_data_head_segment(seg_words_cache[i]):
            continue
        # Builder-3 (A): data whose pipe chain reaches code is code, as for
        # data heredocs (approved departure 4): echo "useradd x" | bash.
        if any(_is_code_head(head_of(seg_words_cache[j])) for j in _piped_chain(segs, i)):
            continue
        # Gemini B3-4: data written to a file the command then runs is code
        if run_t and ">" in cb[g.start:g.end] and any(_runs_file(c, rm.group(1)) for rm in
                                                      _SEG_REDIR_TGT.finditer(cb, g.start, g.end)):
            continue
        for m in _QSPAN.finditer(cb, g.start, g.end):
            if m.end() - m.start() > 2:
                # Builder-1c: $( ) and backticks run even inside double quotes
                if cb[m.start()] == '"' and ("$(" in m.group(0) or "`" in m.group(0)):
                    qspans.extend(_cat_substitution_bodies(cb, m.start(), m.end()))   # Builder-3 (M)
                    continue
                qspans.append((m.start() + 1, m.end() - 1))
    # Builder-3 (M): `$(cat <<'EOF' ... EOF)` in a data command is text even
    # when the quote scan above cannot pair the surrounding double quotes.
    if "$(" in cb and "<<" in cb:
        for i, g in enumerate(segs):
            if _is_data_head_segment(seg_words_cache[i]) and \
                    not any(_is_code_head(head_of(seg_words_cache[j])) for j in _piped_chain(segs, i)):
                qspans.extend(_cat_substitution_bodies(cb, g.start, g.end, len(cb)))
    awk_cmp = _awk_compare_spans(cb, segs, seg_words_cache) if ">" in cb and "awk" in cb else []
    s0 = _splice(cb, qspans + awk_cmp, False, "Q")
    amask = (_ro_arg_spans(cb, s0, segs, seg_words_cache, 0, True) +
             _shell_heredoc_spans(c, segs, docs, data_docs)) if argmask else []
    s = _normalise_heads(_splice(s0, amask, True, " "))
    ctxs = _ssh_contexts(c, s, segs, docs)
    return Prepared(c, cb, s, segs, docs, data_docs, ctxs, base_host, s.lower(), depth, amask, qspans)


def build_scan_text(cmd: str) -> str:
    """The §2.5 scan text. Families scan prepare().s, which additionally has
    the arguments of read-only segments blanked (Builder-3)."""
    return prepare(cmd, argmask=False).s


def ssh_contexts(cmd: str) -> List[SshCtx]:
    return prepare(cmd).ctxs


def _host_user(P: Prepared, pos: int) -> Tuple[str, Optional[str]]:
    x = _ctx_at(P.ctxs, pos)
    if x is None:
        return P.base_host, None
    return x.host, x.user


def host_at(cmd: str, pos: int) -> Tuple[str, Optional[str]]:
    return _host_user(prepare(cmd), pos)


# ---- read-only (§2.5; destructive_action_guard.command_is_read_only) ----

READ_ONLY_HEADS = {
    "grep", "rg", "ag", "ack", "cat", "less", "more", "head", "tail", "echo", "printf", "awk", "sed",
    "comm", "diff", "wc", "sort", "uniq", "man", "which", "type", "history", "tr", "cut", "column", "nl",
    "strings", "file", "stat", "ls", "basename", "dirname", "jq", "plutil", "date", "true",
    # §2.5 additions
    "pwd", "id", "whoami", "hostname", "uname", "ps", "df", "du", "find", "printenv",
    # Builder-3 (AB): the rest of the grep family and compressed readers
    "egrep", "fgrep", "zgrep", "zegrep", "zfgrep", "bzgrep", "xzgrep", "zcat", "bzcat", "xzcat",
    # Builder-3 (AE): path resolution only
    "readlink", "realpath",
}
GIT_REMOTE_MUTATING = {"set-url", "rename", "remove", "rm", "add", "set-head", "set-branches", "prune"}
# Command substitution, backticks and process substitution all execute.
_EMBEDS_EXEC = re.compile(r"\$\(|`|[<>]\(")
_SQ_ONLY = re.compile(r"'[^']*'")


def _embeds_exec(t: str) -> bool:
    """$( ), backticks or <( ) >( ) outside single quotes. H-8: literal
    prefilter first; masking single-quoted text cannot create these pairs."""
    if "$(" not in t and "`" not in t and "<(" not in t and ">(" not in t:
        return False
    return _EMBEDS_EXEC.search(_SQ_ONLY.sub("'Q'", t)) is not None
FIND_WRITE_OPTS = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls"}
FIND_FILE_OPTS = ("-fprint", "-fprint0", "-fprintf", "-fls")
SINK_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
_FD_SINK = re.compile(r"^/dev/fd/\d+$")
_EXPANDS = re.compile(r"[$`*?\[{]")
PLUTIL_MUTATE = {"-convert", "-insert", "-replace", "-remove", "-create"}
# Builder-1c: sed scripts that write (w/W file, s///w) or execute (e).
# Same start rule as _SED_WFILE below (a blank after a space or tab is not a start), for the
# same quadratic scan over a blank run; whether a match exists is unchanged.
_SED_WE = re.compile(r"(?:^|(?<![ \t])[ \t]|(?![ \t])\s|[;{}!$\d]|/[gpiImMe0-9]*)[ \t]*[wWe](?:[ \t]|$)")


def _sed_we_in(c: str, lo: int, hi: int) -> bool:
    """_SED_WE.search(c, lo, hi) as the pre-lookbehind pattern answered it: the start
    character must lie inside the window and `^` matches only at the real start of `c`. A
    leading NUL stands in for the text before `lo`: it matches no start alternative, and the
    lookbehind sees it rather than a blank before the window."""
    if lo == 0:
        return bool(_SED_WE.search(c, 0, hi))
    return bool(_SED_WE.search("\x00" + c[lo:hi]))
# A blank that follows another space or tab is not a start: the run's first blank already
# tried every position the later ones could reach (`[ \t]*` crosses the run). Without the
# lookbehind each blank of a long run rescanned the rest of the run, which is quadratic: 16 KiB
# of spaces in a sed script took 5.5 s (Code Hardener scan of 7a1abef). Matches are unchanged.
_SED_WFILE = re.compile(r"(?:^|(?<![ \t])[ \t]|(?![ \t])\s|[;{}!$\d]|/[gpiImMe0-9]*)[ \t]*[wW][ \t]+([^\n]+)")
# awk programs that execute, pipe or write (print > file).
_AWK_WRITE = re.compile(r"\bsystem\s*\(|\|\s*&?\s*getline|\b(?:print|printf)\b[^;}\n]*?(?:>|\|)|inplace")
_AWK_PRINT_FILE = re.compile(r"""\b(?:print|printf)\b[^;}\n]*?>>?\s*"([^"\n]+)\"""")
XARGS_VALUE_OPTS = {"-I", "-L", "-n", "-P", "-s", "-E", "-d", "-a", "--max-args", "--max-procs",
                    "--delimiter", "--arg-file", "--max-lines", "--replace", "--eof"}
_QSPAN_ANY = re.compile(r"""'[^']*'|"[^"\\]*(?:\\[\s\S][^"\\]*)*\"""")


def _harmless_target(word: str) -> bool:
    """A redirect target that cannot be a trigger: an fd/null sink, or a
    literal (no expansion) path whose realpath is scratch (§2.3)."""
    if word in SINK_TARGETS or _FD_SINK.match(word):
        return True
    if _EXPANDS.search(word):
        return False
    if not (word.startswith("/") or word.startswith("~")):
        return False          # relative: the cwd is not known here
    p = resolve_path(word, "local", None, "/")
    return is_scratch(_realpath(p))


def _segment_writes(seg: str) -> bool:
    """True when the segment has an output redirect to anything other than a
    sink or a literal scratch path (Builder-1c, Gemini G3b)."""
    if ">" not in seg:
        return False
    masked = _QSPAN_ANY.sub(lambda m: m.group(0)[0] + "Q" * (len(m.group(0)) - 2) + m.group(0)[-1], seg)
    try:
        for _pos, _trunc, words in iter_redirects(masked, seg):
            if not all(_harmless_target(w) for w in words):
                return True
    except Unclassifiable:
        return True
    return False


def _short_opt_has(w: str, letter: str) -> bool:
    return w.startswith("-") and not w.startswith("--") and letter in w[1:]


def _words_read_only(words: List[str], depth: int = 0) -> bool:
    """Read-only test on the unquoted words of one segment (head first)."""
    if not words:
        return True
    head = os.path.basename(words[0])
    if head not in READ_ONLY_HEADS and head not in ("git", "xargs", "env"):
        return False
    args = words[1:]
    if head == "git":
        if any(w == "-c" or w.startswith("--output") or w == "--ext-diff" for w in args):
            return False      # -c can set a pager/ssh command; --output writes a file
        subs = [w for w in args if not w.startswith("-")]
        sub = subs[0] if subs else ""
        if sub == "remote" and len(subs) > 1 and subs[1] in GIT_REMOTE_MUTATING:
            return False          # B-GIT-REMOTE must see these (guard lists `remote` as safe)
        return sub in SAFE_GIT_SUBCOMMANDS
    if head == "xargs":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in XARGS_VALUE_OPTS else 1
        inner = args[i:]
        if not inner:
            return True       # xargs defaults to echo
        ih = os.path.basename(inner[0])
        if ih in ("sed", "find") or depth > 4:
            return False      # appended arguments are unknown
        return _words_read_only(inner, depth + 1)
    if head == "sed":
        if any(w == "-i" or w.startswith("-i") or w == "--in-place" or w.startswith("--in-place=")
               for w in args):
            return False
        return not any(_SED_WE.search(w) for w in args if not w.startswith("-") or w.startswith("-e"))
    if head == "awk":
        return not any(w == "-f" or w.startswith("--file") or w.startswith("-i") or _AWK_WRITE.search(w)
                       for w in args)
    if head == "find":
        return not any(w in FIND_WRITE_OPTS for w in args)
    if head == "sort":
        return not any(w.startswith("--output") or _short_opt_has(w, "o") for w in args)
    if head == "uniq":
        pos = []
        i = 0
        while i < len(args):
            w = args[i]
            if w in ("-f", "-s", "-w"):
                i += 2
                continue
            if not w.startswith("-") or w == "-":
                pos.append(w)
            i += 1
        return len(pos) < 2
    if head == "plutil":
        if any(w in PLUTIL_MUTATE for w in args):
            return False
        for i, w in enumerate(args):
            if w == "-o" and i + 1 < len(args) and args[i + 1] != "-":
                return False
        return True
    if head in ("less", "more"):
        return not any(w in ("-o", "-O") or w.startswith("--log-file") or w.startswith("--LOG-FILE") or
                       (_short_opt_has(w, "o") or _short_opt_has(w, "O")) for w in args)
    if head == "man":
        return not any(w in ("-P", "-H") or w.startswith("--pager") or w.startswith("--html") for w in args)
    if head == "rg":
        return not any(w.startswith("--pre") for w in args)
    if head == "history":
        return not any(w.startswith("-") for w in args)
    if head == "env":
        return not [w for w in args if not ("=" in w and not w.startswith("-"))]
    return True


def _segment_read_only(seg: str, allow_writes: bool = False) -> bool:
    """allow_writes (Builder-3): judge the head and its arguments only; the
    caller classifies the output redirects itself."""
    seg = seg.strip()
    if not seg:
        return True
    if not allow_writes and _segment_writes(seg):
        return False
    parts = tokenize(seg) if len(seg) <= 8192 else seg.split()
    i = 0
    while i < len(parts) and "=" in parts[i] and not parts[i].startswith("-"):
        i += 1
    if i >= len(parts):
        return True
    return _words_read_only(parts[i:])


def all_segments_read_only(cmd: str) -> bool:
    """Quote-aware: segments split on ; | || && & and newline (heredoc bodies
    excluded). Builder-1c: a single & separates commands, an output redirect
    to a non-sink, non-scratch target is a write, and $( ), backticks and
    <( ) >( ) execute."""
    if _embeds_exec(cmd):
        return False
    if cmd.count("\n") + cmd.count("|") + cmd.count(";") + cmd.count("&") > MAX_RAW_SEPARATORS_SCRIPT:
        return False
    try:
        segs, _docs = split_segments(cmd, MAX_SEPARATORS_SCRIPT)
    except Unclassifiable:
        return False
    return all(_segment_read_only(cmd[g.start:g.end]) for g in segs)


# ---- ledger CLI standalone form (§6.3; approved departure 2) ----

LEDGER_SUBCOMMANDS = {"add", "update", "list", "close", "check", "repair"}
LEDGER_INTERPRETERS = {"/usr/bin/python3", "python3"}


def ledger_cli_paths() -> List[str]:
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "impact_ledger.py")
    out = [p]
    if p.startswith(HOME_DIR + "/"):
        rest = p[len(HOME_DIR):]
        out += ["~" + rest, "$HOME" + rest, "${HOME}" + rest]
    return out


def is_standalone_ledger_cli(c: str) -> bool:
    if "impact_ledger" not in c:
        return False
    masked = mask_quotes(c)
    if any(ch in masked for ch in ";&|\n><`") or "$(" in masked:
        return False
    # bash expands $( ) and backticks inside double quotes: mask single quotes only.
    sq = _SQ_ONLY.sub("'Q'", c)
    if "$(" in sq or "`" in sq:
        return False
    try:
        toks = shlex.split(c)
    except Exception:  # noqa: BLE001
        return False
    if not toks or _ASSIGN_RE.match(toks[0]):
        return False
    rest = toks[1:] if toks[0] in LEDGER_INTERPRETERS else toks
    if len(rest) < 2:
        return False
    return rest[0] in ledger_cli_paths() and rest[1] in LEDGER_SUBCOMMANDS


# ---- keyword fail-closed (§16 H-8, §16b R4-NF) ----

KEYWORD_CLASS: List[Tuple[str, str]] = [
    ("authorized_keys", "ssh"), ("sshd_config", "ssh"), ("ssh_config", "ssh"),
    ("settings.json", "claudecfg"), ("disableAllHooks", "claudecfg"), ("impact_ledger", "claudecfg"),
    ("impact-ledgers", "claudecfg"),
    ("launchctl", "launchd"), ("LaunchAgents", "launchd"), ("LaunchDaemons", "launchd"),
    ("systemctl", "service"), ("service", "service"), ("pm2", "service"),
    ("crontab", "cron"),
    ("docker", "docker"),
    ("csf", "firewall"), ("iptables", "firewall"), ("nft", "firewall"), ("ipset", "firewall"),
    ("fail2ban", "firewall"), ("ufw", "firewall"),
    ("dscl", "account"), ("sysadminctl", "account"), ("useradd", "account"), ("usermod", "account"),
    ("userdel", "account"), ("passwd", "account"),
    (".env", "dotenv"),
    ("PATCH", "http"), ("DELETE", "http"), ("archived", "http"), ("paused", "http"), ("terminated", "http"),
    ("netbird", "netbird"),
    ("security", "keychain"),
    ("kill", "process"), ("pkill", "process"), ("killall", "process"),
    # §20.2 W5-6. aws, az and vault are left out: too common as plain words.
    ("kubectl", "cloud"), ("helm", "cloud"), ("terraform", "cloud"), ("tofu", "cloud"), ("wrangler", "cloud"),
    ("gcloud", "cloud"), ("doctl", "cloud"),
    ("flushall", "datastore"), ("flushdb", "datastore"), ("dropDatabase", "datastore"), ("mongosh", "datastore"),
    ("unpublish", "registry"),
    ("infisical", "vault"),
]
# Operator wrappers (estate.json cli_wrappers) fail closed as the HTTP keywords do.
KEYWORD_CLASS.extend((name, "http") for name in sorted(CLI_WRAPPERS))
CASE_SENSITIVE_KEYWORDS = {"PATCH", "DELETE"}
_KW_RX: Dict[str, "re.Pattern"] = {}


def _kw_rx(kw: str) -> "re.Pattern":
    rx = _KW_RX.get(kw)
    if rx is None:
        if kw == ".env":
            rx = re.compile(r"(?<![\w.])\.env(?![\w])")
        else:
            flags = 0 if kw in CASE_SENSITIVE_KEYWORDS else re.IGNORECASE
            rx = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(kw) + r"(?![A-Za-z0-9_])", flags)
        _KW_RX[kw] = rx
    return rx


def keyword_class(raw: str) -> Optional[str]:
    """Class of the first KEYWORD_CLASS keyword (map order) present on word
    boundaries; None when no HIGH keyword is present."""
    if not isinstance(raw, str) or not raw:
        return None
    low = raw.lower()
    for kw, cls in KEYWORD_CLASS:
        probe = kw if kw in CASE_SENSITIVE_KEYWORDS else kw.lower()
        hay = raw if kw in CASE_SENSITIVE_KEYWORDS else low
        if probe in hay and _kw_rx(kw).search(raw):
            return cls
    return None


# ---- path resolution with per-command memo and bound ----

# Builder-3 (T): scratch through a variable or cd. `S=$(mktemp -d)` (no
# template, -t, or a template/-p dir under a scratch prefix) or
# `S=/private/tmp/...` makes $S/... scratch, but only if every assignment of
# S in the command is scratch and S is never read into or looped over. A
# relative path after a top-level `cd` into such a dir (or a literal scratch
# dir) is scratch too. Anything unproven resolves as before (fail-closed).
_SCRATCH_LIT = ("/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/")
_ASSIGN_AT = re.compile(r"(?:^|(?<=[\s;&|(]))(?:export[ \t]+|local[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=")
_CD_AT = re.compile(r"(?:^|(?<=[\n;&|('\"]))[ \t]*(?:cd|pushd)[ \t]+([^\s;&|()]+)")
_VAR_TOK = re.compile(r"""^["']?\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))["']?(/.*)?$""")


def _lit_scratch(v: str) -> bool:
    v = v.strip("'\"").replace("$$", "0")      # $$ (the shell pid) is a plain name part
    return v.startswith(_SCRATCH_LIT) and "$" not in v and "/../" not in v + "/" and "`" not in v


def _assign_value(c: str, i: int) -> str:
    if c.startswith("$(", i):
        depth, j = 1, i + 2
        while j < len(c) and j - i < 4096 and depth:
            depth += {"(": 1, ")": -1}.get(c[j], 0)
            j += 1
        return c[i:j]
    if i < len(c) and c[i] in "'\"":
        k = c.find(c[i], i + 1)
        return c[i:k + 1] if k != -1 else c[i:]
    m = re.match(r"[^\s;&|()]*", c[i:i + 4096])
    return m.group(0) if m else ""


def _mktemp_scratch(sub: str) -> bool:
    ws = sub[2:-1].split() if sub.endswith(")") else sub[2:].split()
    if not ws or os.path.basename(ws[0]) != "mktemp" or len(ws) > 12:
        return False
    i = 1
    while i < len(ws):
        w = ws[i].strip("'\"")
        if w in ("-p", "--tmpdir"):
            if i + 1 >= len(ws) or not _lit_scratch(ws[i + 1].rstrip("/") + "/"):
                return False
            i += 2
            continue
        if w.startswith("--tmpdir="):
            if not _lit_scratch(w.split("=", 1)[1].rstrip("/") + "/"):
                return False
        elif w == "-t":
            i += 2
            continue
        elif not w.startswith("-"):
            if "/" in w and not _lit_scratch(w):
                return False
            if "/" not in w and "-t" not in ws and "-p" not in ws and not any(x.startswith("--tmpdir") for x in ws):
                return False                     # a bare template is created in the current directory
        i += 1
    return True


def _scratch_vars(P: Prepared) -> Dict[str, List[int]]:
    cached = P.__dict__.get("_svars")
    if cached is not None:
        return cached
    good: Dict[str, List[int]] = {}
    bad: set = set()
    c = P.c
    if "=" in c and ("mktemp" in c or "/tmp/" in c or "/var/folders/" in c):
        for n, m in enumerate(_ASSIGN_AT.finditer(c)):
            if n >= MAX_VERB_SITES:
                good = {}                        # too many to track: no variable exemption
                break
            v = _assign_value(c, m.end())
            name = m.group(1)
            if (v.startswith("$(") and _mktemp_scratch(v)) or _lit_scratch(v):
                good.setdefault(name, []).append(m.start())
            else:
                bad.add(name)
        for name in list(good):
            if name in bad or re.search(r"\b(?:read|mapfile|readarray|getopts|for)\b[^;\n]*\b" + re.escape(name) + r"\b",
                                        c):
                del good[name]
    P.__dict__["_svars"] = good
    return good


# AU (FP-B, CTRL-2, CTRL-6): a write target holding a
# variable is where the variable's value points, not a file named `$N` in the
# cwd. Every literal value the command gives the variable before the target
# (VAR=..., export/local VAR=..., a for-list word) is a candidate, and any
# protected reading counts (a reassigned or looped variable is read with all
# its values, as cd chains are). A variable with no literal value here (the
# environment, $( ), read, a non-literal for list) stays unresolved; a target
# that still starts with an unresolved expansion is classified on its own
# text with no cwd prefix: its tail classes (`$X/.env`) still apply, a cwd it
# never names does not. $HOME/~ are resolve_path's (§2.2); a single-quoted
# target is a literal name.
_VAR_REF = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_HOME_LEAD = re.compile(r"^(?:\$\{HOME\}|\$HOME)(?![A-Za-z0-9_])")
_VAR_READ = re.compile(r"\b(?:read|mapfile|readarray|getopts)\b[^;&|\n]*")
MAX_VAR_TARGETS = 64
MAX_VAR_VALUE = 1024
MAX_VAR_ASSIGNMENTS = 5000      # as MAX_SEPARATORS


def _literal_value(v: str) -> Optional[str]:
    """The value of an assignment word when it is a literal (quotes removed),
    else None. A leading $HOME/${HOME} is kept for resolve_path."""
    if not v:
        return None
    if v[0] == "'":
        return v[1:-1] if len(v) >= 2 and v.endswith("'") and len(v) <= MAX_VAR_VALUE + 2 else None
    if v[0] == '"':
        if len(v) < 2 or not v.endswith('"') or "\\" in v:
            return None
        v = v[1:-1]
    if not v or len(v) > MAX_VAR_VALUE or any(ch in v for ch in "`()\"'\\"):
        return None
    if "$" in _HOME_LEAD.sub("", v, count=1):
        return None
    return v


def _var_assignments(P: Prepared) -> Dict[Tuple[str, int], Tuple[List[int], List[Optional[str]]]]:
    """(AU) (name, id of the host context) -> (positions, values): each
    distinct value the command gives the name (an assignment, a for-list
    word; None for a non-literal value or a read), at its first position."""
    got = P.__dict__.get("_vassign")
    if got is not None:
        return got
    raw: List[Tuple[int, str, Optional[str]]] = []
    c = P.c
    if "=" in c:
        for n, m in enumerate(_ASSIGN_AT.finditer(c)):
            if n >= MAX_VAR_ASSIGNMENTS:
                raise Unclassifiable("more than %d assignments" % MAX_VAR_ASSIGNMENTS)
            raw.append((m.start(), m.group(1), _literal_value(_assign_value(c, m.end()))))
    if "for" in c:
        for m in _VAR_LIST.finditer(c):
            vals = [a or b or d for a, b, d in _LIST_WORD.findall(m.group(2))][:MAX_VAR_TARGETS + 1]
            raw.extend((m.start(), m.group(1), v if v and "$" not in v and "`" not in v else None) for v in vals)
            if not vals or "$" in m.group(2) or "`" in m.group(2):
                raw.append((m.start(), m.group(1), None))
    for m in _VAR_READ.finditer(c) if ("read" in c or "getopts" in c) else ():
        for w in m.group(0).split()[1:]:
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", w):
                raw.append((m.start(), w, None))
    out: Dict[Tuple[str, int], Tuple[List[int], List[Optional[str]]]] = {}
    seen = set()
    for p, name, v in sorted(raw, key=lambda x: x[0]):
        key = (name, id(_ctx_at(P.ctxs, p) if P.ctxs else None))
        if (key, v) in seen:
            continue
        seen.add((key, v))
        ps, vs = out.setdefault(key, ([], []))
        ps.append(p)
        vs.append(v)
    P.__dict__["_vassign"] = out
    return out


def _var_target_cands(P: Prepared, tok: str, pos: int, here) -> Optional[List[str]]:
    """(AU) the readings of a write-target token with its variables replaced
    by the literal values assigned before pos on the same host; None when
    the token holds no variable to resolve. More than MAX_VAR_TARGETS
    readings is unclassifiable (fail-closed, like MAX_PATH_RESOLUTIONS)."""
    if "$" not in tok or "'" in tok:
        return None
    t = shell_unquote(tok) if '"' in tok or "\\" in tok else tok
    lead = _HOME_LEAD.match(t)
    refs = [m for m in _VAR_REF.finditer(t) if not (lead and m.start() == 0)]
    if not refs and not t.startswith("$"):
        return None
    va = _var_assignments(P)
    cands = [""]
    last = 0
    for m in refs:
        firsts, values = va.get((m.group(1) or m.group(2), id(here)), ([], []))
        k = bisect.bisect_left(firsts, pos)
        vals = values[:k] or [None]
        if len(cands) * len(vals) > MAX_VAR_TARGETS:
            raise Unclassifiable("a write target with more than %d variable readings" % MAX_VAR_TARGETS)
        lit = t[last:m.start()]
        cands = [x + lit + (m.group(0) if v is None else v) for x in cands for v in vals]
        last = m.end()
    return [x + t[last:] for x in cands]


def _top_level(c: str, pos: int) -> bool:
    return c.count("(", 0, pos) == c.count(")", 0, pos)


_NO_CTX = object()


_PHYS_PREFIX = re.compile(r"^/(tmp|var|etc)(/|$)")


def _rel_escapes(r: str) -> Tuple[bool, str]:
    """(escapes, rest): normpath of a relative path, and whether it climbs out
    of its base with leading `..` (rest has those components removed)."""
    n = os.path.normpath(r) if r else "."
    if n == ".." or n.startswith("../"):
        parts = n.split("/")
        while parts and parts[0] == "..":
            parts.pop(0)
        return True, "/".join(parts)
    return False, n


def _merged_spans(spans: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """The union of (start, end) spans as sorted, disjoint spans."""
    out: List[Tuple[int, int]] = []
    for x, y in sorted(spans):
        if out and x <= out[-1][1]:
            if y > out[-1][1]:
                out[-1] = (out[-1][0], y)
        else:
            out.append((x, y))
    return out


def _in_merged_spans(spans: List[Tuple[int, int]], p: int) -> bool:
    i = bisect.bisect_right(spans, (p, float("inf"))) - 1
    return i >= 0 and spans[i][0] <= p < spans[i][1]


def _cd_resolve(P: Prepared, tok: str, pos: int, here=_NO_CTX):
    """Gemini B3-1: where a relative path token (or a $SCRATCH/.. token) lands,
    given the cd/pushd commands before it on the same host. Returns None when
    no cd applies; ("scratch", path) when every reading stays inside a scratch
    root; or ("cands", [paths]) to classify (any protected reading counts).
    `..` is normalised against the cd target, and /tmp, /var and /etc are also
    read as their /private realpath. A cd into an unknown place, or a climb
    out of a mktemp dir of unknown depth, is read as reaching / (fail-closed)."""
    if not tok:
        return None
    # fast exit (H-8): no cd/pushd and no variable token, nothing can move it
    hascd = P.__dict__.get("_hascd")
    if hascd is None:
        hascd = P.__dict__["_hascd"] = "cd" in P.c or "pushd" in P.c
    if "$" not in tok and not hascd:
        return None
    if here is _NO_CTX:
        here = _ctx_at(P.ctxs, pos) if P.ctxs else None

    def same_host(p: int) -> bool:
        return (_ctx_at(P.ctxs, p) if P.ctxs else None) is here

    m = _VAR_TOK.match(tok)
    if m:
        name = m.group(1) or m.group(2)
        sv = _scratch_vars(P)
        if not (name in sv and any(p < pos and same_host(p) for p in sv[name])):
            return None
        esc, rest = _rel_escapes((m.group(3) or "/").lstrip("/"))
        if esc:
            return "cands", ["/" + rest]
        return "scratch", "/private/tmp/__scratch__/" + ("" if rest == "." else rest)
    t = tok.strip("'\"")
    if not t or t.startswith(("/", "~", "$")):
        return None
    cds = P.__dict__.get("_cds")
    if cds is None:
        cds = [(cm.start(), cm.group(1)) for cm in _CD_AT.finditer(P.c)] if ("cd" in P.c or "pushd" in P.c) else []
        # Builder-3 (B3-1 follow-up): a cd in a data heredoc body (written to
        # a file) or in a data command's quoted text (echo "cd /etc") is text
        if len(cds) > MAX_VERB_SITES:
            cds = []                             # too many to track: read from the session cwd
        if cds:
            tsp = _merged_spans([(d.body_start, d.body_end) for d in P.data_docs] + list(P.qspans))
            if tsp:
                cds = [(p_, a_) for p_, a_ in cds if not _in_merged_spans(tsp, p_)]
        P.__dict__["_cds"] = cds
    i = bisect.bisect_left(cds, (pos, "")) - 1
    rels: List[str] = []
    base = None
    uncertain = False
    for _ in range(32):
        if i < 0:
            break
        start, arg = cds[i]
        i -= 1
        if not same_host(start):
            continue
        if not _top_level(P.c, start):
            uncertain = True                     # a cd in a subshell or branch may not apply
        a = arg.strip("'\"")
        vm = _VAR_TOK.match(arg)
        if vm:
            name = vm.group(1) or vm.group(2)
            sv = _scratch_vars(P)
            suffix = (vm.group(3) or "").lstrip("/")
            if (name in sv and any(p < start and same_host(p) for p in sv[name])) or name == "TMPDIR":
                base = ("svar", suffix)
            elif name == "HOME":
                base = ("abs", "~/" + suffix)
            else:
                base = ("unknown", "")
            break
        if a.startswith(("/", "~")):
            base = ("abs", a)
            break
        if not a or a.startswith("-") or "$" in a or "`" in a:
            base = ("unknown", "")
            break
        rels.insert(0, a)
    else:
        base = ("unknown", "")
    if base is None and not rels:
        return None
    rel = "/".join(rels + [t])
    cands: List[str] = []
    if base is None:
        cands = [rel]                            # relative cds from the session cwd
    elif base[0] == "abs":
        logical = os.path.normpath(base[1].rstrip("/") + "/" + rel)
        cands = [logical]
        if _PHYS_PREFIX.match(base[1]):
            cands.append(os.path.normpath("/private" + base[1].rstrip("/") + "/" + rel))
    elif base[0] == "svar":
        esc, rest = _rel_escapes((base[1] + "/" + rel) if base[1] else rel)
        if not esc and not uncertain:
            return "scratch", "/private/tmp/__scratch__/" + rest
        cands = ["/" + rest] if esc else ["/private/tmp/__scratch__/" + rest]
    else:
        _esc, rest = _rel_escapes(rel)
        cands = ["/" + rest, t]                  # unknown dir: as if at /, and as before (session cwd)
    if uncertain:
        cands.append(t)
    if base is not None and base[0] == "abs" and all(is_scratch(c) for c in cands if c.startswith("/")) \
            and all(c.startswith("/") for c in cands):
        return "scratch", cands[0]
    return "cands", cands


def _scratch_token(P: Prepared, tok: str, pos: int, here=_NO_CTX) -> Optional[str]:
    """Builder-3 (T, AD): a token under a mktemp/scratch dir. The variable or
    cd that made it scratch must run on the same host as the token: `here` is
    the token's ssh context (None for the local host; default: from pos).
    Gemini B3-1: `..` is resolved, so a token is scratch only when it stays
    inside the scratch root (_cd_resolve)."""
    r = _cd_resolve(P, tok, pos, here)
    return r[1] if r is not None and r[0] == "scratch" else None


# Builder-3 (AE): quote spans follow bash, left to right: a comment (a # that
# starts a word) and a backslash escape outside quotes are consumed, so an
# apostrophe in a comment or a \' does not open a quote. Heredoc bodies are
# blanked first (they are not shell-quoted text at this level).
_QSCAN = re.compile(r"(?<![^\s;&|(])#[^\n]*|\\[\s\S]|\$'(?:[^'\\]|\\[\s\S])*'|'[^']*'|" + r'"(?:[^"\\]|\\[\s\S])*"')


def _quote_spans(P: Prepared) -> List[Tuple[int, int]]:
    cached = P.__dict__.get("_qsp")
    if cached is None:
        t = P.cb
        code_docs = [(d.body_start, d.body_end) for d in P.docs if d not in P.data_docs and d.body_end > d.body_start]
        if code_docs:
            t = _splice(t, code_docs, True, " ")
        cached = []
        # H-8: only quote-opened spans are collected; text without ' or " has none
        for m in (_QSCAN.finditer(t) if ("'" in t or '"' in t) else ()):
            ch = t[m.start()]
            if ch in "'\"":
                cached.append((m.start(), m.end()))
            elif ch == "$":
                cached.append((m.start() + 1, m.end()))
        P.__dict__["_qsp"] = cached
    return cached


def _payload_end(P: Prepared, pos: int) -> int:
    """End of the quoted span holding pos (before its closing quote), else the text end."""
    sp = _quote_spans(P)
    i = bisect.bisect_left(sp, (pos, -1)) - 1
    if 0 <= i < len(sp) and sp[i][0] < pos < sp[i][1]:
        return sp[i][1] - 1
    return len(P.s)


def _in_quotes(P: Prepared, pos: int) -> bool:
    sp = _quote_spans(P)
    i = bisect.bisect_left(sp, (pos, -1)) - 1      # spans are disjoint and sorted
    return 0 <= i < len(sp) and sp[i][0] < pos < sp[i][1]


_CONTAINER_HEADS = {"docker", "podman", "nerdctl", "kubectl"}


def _run_mounts_safe(P: Prepared, g: Segment) -> bool:
    """`docker run` whose bind mounts are all read-only or scratch-sourced: what
    its command writes stays in the container (a rw host mount could reach a
    real file, so it is not treated as the container's)."""
    ws = words_at(P.c, g.start, g.end, 200)
    for i, w in enumerate(ws):
        spec = None
        if w in ("-v", "--volume", "--mount") and i + 1 < len(ws):
            spec = ws[i + 1]
        elif w.startswith(("--volume=", "--mount=", "-v=")):
            spec = w.split("=", 1)[1]
        elif w.startswith("-v") and len(w) > 2 and not w.startswith("--"):
            spec = w[2:]
        if spec is None:
            continue
        if w.startswith("--mount"):
            if "readonly" in spec or "ro=true" in spec or "type=tmpfs" in spec:
                continue
            return False
        parts = spec.split(":")
        if len(parts) >= 3 and "ro" in parts[2].split(","):
            continue
        src = parts[0]
        if len(parts) == 1 or not src.startswith(("/", "~", "$", ".")):
            continue                     # anonymous or named volume
        if _lit_scratch(src.rstrip("/") + "/") or _scratch_token(P, src, g.start) is not None:
            continue
        return False
    return True


def _container_exec_seg(P: Prepared, pos: int) -> bool:
    """pos lies in `docker|podman|nerdctl|kubectl [compose] exec ...` past its head."""
    starts = P.__dict__.get("_segstarts")
    if starts is None:
        starts = [g.start for g in P.segs] if ("exec" in P.c or "run" in P.c) else []
        P.__dict__["_segstarts"] = starts
    if not starts:
        return False
    i = bisect.bisect_right(starts, pos) - 1
    for g in P.segs[max(i, 0):max(i, 0) + 1]:
        if g.start <= pos < max(g.end, g.start + 1):
            ws = seg_words(P.c, g, 4)
            if head_of(ws) not in _CONTAINER_HEADS:
                return False
            if "exec" in ws[1:4]:
                return pos > g.start + len(ws[0])
            if "run" in ws[1:3] and head_of(ws) != "kubectl":
                return pos > g.start + len(ws[0]) and _run_mounts_safe(P, g)
            return False
    return False


_LEVEL_RANK = {"broad": 1, "high": 2, "tamper": 3}


class _Resolver:
    def __init__(self, P: Prepared, cwd: str):
        self.P = P
        self.cwd = cwd
        self.memo: Dict[Tuple[str, str, Optional[str]], Tuple[str, Optional[Tuple[str, str, str]]]] = {}
        self.rmemo: Dict[str, str] = {}

    def realpath(self, path: str) -> str:
        """_realpath, once per distinct path per command (B3R4: a family that
        takes 64 operand words at each of 500 verb sites resolved the same
        paths 30000 times)."""
        r = self.rmemo.get(path)
        if r is None:
            r = self.rmemo[path] = _realpath(path)
        return r

    def at(self, tok: str, pos: int, force_local: bool = False,
           novar: bool = False) -> Tuple[str, str, Optional[Tuple[str, str, str]]]:
        """(host, resolved path, classify_resolved result) for a path token at pos."""
        host, user = (self.P.base_host, None) if force_local else _host_user(self.P, pos)
        here = None if host == self.P.base_host else (_ctx_at(self.P.ctxs, pos) if self.P.ctxs else None)
        cr = _cd_resolve(self.P, tok, pos, here)
        if cr is not None and cr[0] == "scratch":
            return host, cr[1], None            # Builder-3 (T, AD): a mktemp/scratch dir via a variable or cd
        vc = None if cr is not None or novar else _var_target_cands(self.P, tok, pos, here)
        if vc is not None:
            # (AU) the values the variables hold here; any protected reading counts
            best = None
            for cand in vc:
                if cand.startswith("$") and not _HOME_LEAD.match(cand):
                    path = resolve_path("/" + cand, host, user, self.cwd)     # unresolved: no cwd prefix
                    r = (host, path, classify_resolved(path, host))
                else:
                    r = self.at(cand, pos, force_local, novar=True)
                if best is None or (r[2] and (not best[2] or _LEVEL_RANK[r[2][0]] > _LEVEL_RANK[best[2][0]])):
                    best = r
            return best
        if cr is not None:
            # Gemini B3-1: the token lands relative to a cd target; any protected reading counts
            best = None
            for cand in cr[1][:4]:
                path = resolve_path(cand, host, user, self.cwd)
                cls = classify_resolved(path, host)
                if best is None or (cls and (not best[1] or _LEVEL_RANK[cls[0]] > _LEVEL_RANK[best[1][0]])):
                    best = (path, cls)
            return host, best[0], best[1]
        key = (tok, host, user)
        r = self.memo.get(key)
        if r is None:
            if len(self.memo) >= MAX_PATH_RESOLUTIONS:
                raise Unclassifiable("more than %d distinct path tokens" % MAX_PATH_RESOLUTIONS)
            path = resolve_path(tok, host, user, self.cwd)
            r = (path, classify_resolved(path, host))
            self.memo[key] = r
        return host, r[0], r[1]


# ---- protected_redirect (§2.5; D3 > vs >> split) ----

# Builder-1c (Gemini G1/G12): every output redirect form is a write. An fd
# number or a word glued to the operator does not make it a dup (`1>f`,
# `k1>f`, `k->f` all write f). `&>`, `&>>`, `>|` and `<>` are writes; `>&word`
# is a write unless word is a dup/close (`>&2`, `2>&1`, `>&-`). `>(` is a
# process substitution, not a file.
_REDIR_OP = re.compile(r"(?P<rw><)?(?P<amp>&)?(?P<op>>>?)(?P<clob>\|)?(?P<dup>&)?(?!\()[ \t]*")
_DUP_WORD = re.compile(r"^\d*-?$")
_RWORD = re.compile(r"""(?:[^\s'"\\;&|<>()`]+|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\\[\s\S])+""")
_REDIR_TARGET = re.compile(r"""['"]?([^\s'";|&<>()]+)""")
_UQ_PART = re.compile(r"""'([^']*)'|"((?:[^"\\]|\\[\s\S])*)"|\\([\s\S])|([^'"\\]+)""")
_DQ_ESC = re.compile(r"\\([$`\"\\\n])")
_DUP_FAST = re.compile(r"\d*-?(?=[\s;&|<>()`]|$)")
MAX_REDIRECTS = 4000      # operators per pass (dups included); a 3000-line script stays classifiable


def shell_unquote(word: str) -> str:
    """Remove shell quoting from one word: '..' literal, ".." with \\-escapes,
    and backslash escapes. Expansions ($HOME, ~) are left for resolve_path."""
    out: List[str] = []
    for m in _UQ_PART.finditer(word):
        if m.group(1) is not None:
            out.append(m.group(1))
        elif m.group(2) is not None:
            out.append(_DQ_ESC.sub(r"\1", m.group(2)))
        elif m.group(3) is not None:
            out.append(m.group(3))
        else:
            out.append(m.group(4))
    return "".join(out)


def _redirect_words(tgt: str, p: int, end: int) -> List[str]:
    """Candidate target words at tgt[p:]. The full shell word (quotes and
    escaped spaces honoured) and the legacy stop-at-quote word: inside an outer
    quoted payload (ssh 'cmd > f'), a later quote belongs to the outer level,
    so both readings are classified and the most severe wins."""
    out: List[str] = []
    m = _RWORD.match(tgt, p, end)
    if m:
        w = shell_unquote(m.group(0))
        if w:
            out.append(w)
    t = _REDIR_TARGET.match(tgt, p, end)
    if t and t.group(1) not in out:
        out.append(t.group(1))
    return out


def iter_redirects(ops: str, tgt: Optional[str] = None, start: int = 0, end: Optional[int] = None):
    """Yield (pos, truncating, [candidate target words]) for each output
    redirect in ops[start:end]. ops is the scan text (operators inside masked
    quotes are invisible); targets are read from tgt (same length, quotes
    intact). Dup/close forms are skipped."""
    tgt = ops if tgt is None else tgt
    end = len(ops) if end is None else end
    if ops.find(">", start, end) == -1:
        return
    n = 0
    for m in _REDIR_OP.finditer(ops, start, end):
        n += 1
        if n > MAX_REDIRECTS:
            raise Unclassifiable("more than %d redirects" % MAX_REDIRECTS)
        if m.group("dup") and _DUP_FAST.match(tgt, m.end(), end):
            continue          # 2>&1, >&2, >&-
        words = _redirect_words(tgt, m.end(), end)
        if not words:
            continue
        if m.group("dup"):
            if _DUP_WORD.match(words[0]):
                continue
            trunc = True
        elif m.group("rw"):
            trunc = False
        else:
            trunc = m.group("op") == ">"
        yield m.start(), trunc, words


def _redirect_hits(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out: List[Tuple[Hit, int]] = []
    if ">" not in P.s:
        return out
    if P.s.count(">") > MAX_REDIRECTS:
        # H-8: the pass below would raise at operator MAX_REDIRECTS + 1 after
        # resolving every target before it; count first and raise at once
        # (same exception; any hits collected before it were discarded anyway)
        for n, _m in enumerate(_REDIR_OP.finditer(P.s), 1):
            if n > MAX_REDIRECTS:
                raise Unclassifiable("more than %d redirects" % MAX_REDIRECTS)
    for pos, trunc, words in iter_redirects(P.s, P.cb):
        # Builder-3 (U): bash applies an unquoted redirect on this host, even
        # after `ssh HOST 'cmd'`; a quoted one inside `docker exec` is the container's
        ctx = _ctx_at(P.ctxs, pos) if P.ctxs else None
        quoted = _in_quotes(P, pos)
        local = ctx is not None and not any(a <= pos < b for a, b in ctx.ranges) and not quoted
        if not local and quoted and _container_exec_seg(P, pos):
            continue
        if quoted and _in_inert_js(P, pos):
            continue                             # Builder-3 (AD): `c=>c.key` in node -e code
        if quoted:
            # Builder-3 (AA): inside a quoted payload (ssh '...', python -c '...')
            # the target word ends at the payload's closing quote, so it cannot
            # run on into `| python3 ~/.claude/...` after it: first blank ends it
            words = [w.split()[0] for w in words if w.split()]
        sq = False
        if any("$" in w for w in words):
            om = _REDIR_OP.match(P.s, pos)
            sq = om is not None and P.cb.startswith("'", om.end())   # (AU) '$N' is a literal name
        for w in words:
            host, path, cls = R.at(w, pos, force_local=local, novar=sq)
            if not cls:
                continue
            level, tid, canon = cls
            if level == "broad":
                if trunc:
                    level, tid = "high", "H-CONFIG-MVRM"
                else:
                    tid = "B-FILE-CONFIG"
            elif tid == "H-FILE-CRED" and _cert_export_to_cwd(P, pos, w):
                level, tid = "broad", "B-FILE-CONFIG"
            out.append((Hit(level, tid, LABELS.get(tid, tid), [file_target(host, canon)]), pos))
    return out


# Builder-3 (AD): JavaScript run by node/deno/bun -e is not shell: its `=>`
# and `>` are not redirects, unless the code shells out (then the redirect
# text may run in a shell and is kept, fail-closed).
_JS_SHELL_OUT = re.compile(r"child_process|\bexec(?:Sync|File|FileSync)?\s*\(|\bspawn|\bexeca\b|shelljs|"
                           r"Deno\.(?:run|Command)|Bun\.(?:spawn|\$)|\$`|process\.binding|\bzx\b")


_JS_CODE_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")


def _in_inert_js(P: Prepared, pos: int) -> bool:
    jr = P.__dict__.get("_jsr")
    if jr is None:
        jr = []
        if "-e" in P.c or "--eval" in P.c or "-p" in P.c:
            js = [(a, b) for a, b, h in _inline_code_ranges_h(P) if h in ("node", "deno", "bun")]
            jr = [(a, b) for a, b in js if not _JS_SHELL_OUT.search(P.c, a, b)]
            # FP-1: Q='<js>'; tsx --eval "$Q". The single-quoted value of a variable whose
            # every reference is a JS runner's code argument is that code, judged the same way
            uses: Dict[str, int] = {}
            for a, b in js:
                vm = _JS_CODE_VAR.fullmatch(P.c, a, b)
                if vm:
                    uses[vm.group(1)] = uses.get(vm.group(1), 0) + 1
            starts = {x: y for x, y in _quote_spans(P)} if uses else {}
            for name, n in uses.items():
                if len(re.findall(r"\$\{?" + re.escape(name) + r"\b", P.c)) != n:
                    continue                     # also referenced elsewhere: not only code
                for am in re.finditer(r"(?:^|(?<=[\s;&|(]))" + re.escape(name) + r"='", P.c):
                    a, b = am.end() - 1, starts.get(am.end() - 1)
                    if b is not None and not _JS_SHELL_OUT.search(P.c, a, b):
                        jr.append((a + 1, b - 1))
        P.__dict__["_jsr"] = jr
    return any(a <= pos < b for a, b in jr)


# Builder-3 (AD): `security find-certificate -p > name.pem` exports a public
# certificate from the keychain into the working directory. It creates a file;
# it does not modify a credential. A target with any path component (~/.ssh,
# /etc/ssl, ../x) and every other writer keep H-FILE-CRED.
_CERT_EXPORT_NAME = re.compile(r"^[\w.@-]+\.(pem|crt|cer)$")


def _cert_export_to_cwd(P: Prepared, pos: int, word: str) -> bool:
    if not _CERT_EXPORT_NAME.match(shell_unquote(word)):
        return False
    starts = [g.start for g in P.segs]
    idx = bisect.bisect_right(starts, pos) - 1
    if idx < 0:
        return False
    ws = seg_words(P.c, P.segs[idx], 32)
    return (len(ws) > 2 and os.path.basename(ws[0]) == "security" and ws[1] == "find-certificate"
            and "-p" in ws[2:])


def protected_redirect(cmd: str, cwd: str) -> List[Hit]:
    P = prepare(cmd)
    return [h for h, _ in _redirect_hits(P, _Resolver(P, cwd))]


# ---- --help/--version/--dry-run drop (§2.5 step 7) ----

_QU_SEP = re.compile(r"\|\||&&|[|;\n]")
_HELP_RE = re.compile(r"--(?:help|version|dry-run)(?!\S)")


def _help_in(s: str, a: int, b: int) -> bool:
    for m in _HELP_RE.finditer(s, a, b):
        if m.start() == 0 or s[m.start() - 1].isspace():
            return True
    return False


def _drop_help(P: Prepared, hits: List[Tuple[Hit, int]]) -> List[Tuple[Hit, int]]:
    if not hits or not _help_in(P.s, 0, len(P.s)):
        return hits
    s = P.s
    out = []
    for h, pos in hits:
        left = 0
        for m in _QU_SEP.finditer(s, max(0, pos - 4096), pos):
            left = m.end()
        m = _QU_SEP.search(s, pos)
        right = m.start() if m else len(s)
        if _help_in(s, left, right):
            continue
        out.append((h, pos))
    return out


# ---- the Bash pipeline (§2.5) ----

_TAMPER_KW = re.compile(r"impact[-_]ledgers?|change-impact-shadow")
_TEE_WORD = re.compile(r"(?<![\w.-])tee(?![\w.-])")

# Builder-3 (L): the ledger and shadow directories (and the hyphenated
# ledger name) always count. The singular `impact_ledger` is also the name of
# the ledger's source file, so on its own it counts only where the library
# or CLI is loaded or run (import, -m, __import__/import_module/..., the
# script operand of an interpreter, a command word), or where it is a write
# target (redirect or tee). Naming the file to git, grep or cp is not tamper.
_TAMPER_KW_STRONG = re.compile(r"impact[-_]ledgers|change-impact-shadow")
_LEDGER_LOAD = re.compile(
    r"\b(?:import|from)\b[^\n;]{0,200}?\bimpact_ledger\b|"
    r"(?:__import__|import_module|spec_from_file_location|SourceFileLoader|run_path|run_module|exec)"
    r"\s*\([^)]{0,300}?impact_ledger|"
    r"(?:^|[\s;&|(`'\"])-m[ \t]*impact_ledger\b")
_LEDGER_WORD = re.compile(r"(?:[^\s;&|(`'\"<>]*/)?impact_ledger\.py\b")
_INTERP_OPT_VALUE = {"-X", "-W", "-Q"}


def _is_interp_word(w: str) -> bool:
    h = os.path.basename(w.strip("'\""))
    return h.startswith("python") or h in ("sh", "bash", "zsh", "dash", "ksh")


def _script_operand_of_interpreter(s: str, a: int) -> bool:
    """The word at a is the script an interpreter runs: the segment's first
    word (after assignments and wrappers) is python*/sh/bash/zsh and only
    options (with -X/-W/-Q values) sit between it and a."""
    st = a
    while st > 0 and s[st - 1] not in "\n;&|(`" and a - st < 4096:
        st -= 1
    ws = s[st:a].split()
    i = 0
    while i < len(ws):
        w = ws[i]
        if _ASSIGN_RE.match(w) or os.path.basename(w) in _CMDPOS_WRAPPERS or w[:1].isdigit():
            i += 1
        elif w.startswith("-"):
            i += 1
            if len(w) == 2 and i < len(ws) and not _is_interp_word(ws[i]):
                i += 1                      # sudo -u root
        else:
            break
    if i >= len(ws) or not _is_interp_word(ws[i]):
        return False
    i += 1
    while i < len(ws):
        if not ws[i].startswith("-"):
            return False
        i += 2 if ws[i] in _INTERP_OPT_VALUE else 1
    return True


# Gemini B3-2 (spec 602: any non-read-only command naming the ledger): the
# ledger source as an operand of a command that deletes, moves, truncates,
# overwrites or re-permissions it. A cp/install/ln/rsync source is read only.
_LEDGER_MUT_ANY = {"rm", "unlink", "mv", "truncate", "shred", "srm", "chmod", "chown", "chgrp", "chflags", "xattr",
                   "rmdir", "rename"}
_LEDGER_MUT_DEST = {"cp", "install", "ln", "rsync", "scp", "ditto", "gcp"}


def _ledger_word_mutated(s: str, a: int, b: int) -> bool:
    st = a
    while st > 0 and s[st - 1] not in "\n;&|(" and a - st < 4096:
        st -= 1
    en = b
    while en < len(s) and s[en] not in "\n;&|)" and en - b < 4096:
        en += 1
    if s[st:a].count("`") % 2 == 1:             # the word sits inside `...`: that command
        st = s.rindex("`", st, a) + 1
        k = s.find("`", b, en)
        en = k if k != -1 else en
        ws = s[st:en].split()
    else:                                        # Gemini B3-3: a `...` word is unknown, not an end
        ws = _backtick_operands(s, en, s[st:en].split())
    i = 0
    while i < len(ws) and (_ASSIGN_RE.match(ws[i]) or os.path.basename(ws[i]) in _CMDPOS_WRAPPERS
                           or (ws[i].startswith("-") and i > 0 and os.path.basename(ws[i - 1]) in _CMDPOS_WRAPPERS)):
        i += 1
    if i >= len(ws):
        return False
    head = os.path.basename(ws[i])
    rest = ws[i + 1:]
    word = s[a:b]
    if head in _LEDGER_MUT_ANY:
        return True
    if head in ("sed", "perl", "gsed"):
        return any(w.startswith("-i") or (w.startswith("-") and not w.startswith("--") and "i" in w[1:])
                   for w in rest)
    if head in _LEDGER_MUT_DEST:
        args = [w for w in rest if not w.startswith("-")]
        return bool(args) and args[-1].strip("'\"").endswith(word)
    if head == "dd":
        return any(w.startswith("of=") and word in w for w in rest)
    return False


_ASSIGN_OPEN = re.compile(r"(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=$")


def _in_inert_assignment(t: str, pos: int) -> bool:
    """B3R2: pos lies inside the quoted value of VAR='...' / VAR="...", and
    $VAR is never run: not evaluated (eval, sh -c), not at command position,
    not a payload or argument of an interpreter. Such a value is text (a
    prompt, a note). Any run site of the variable keeps it code (and the B3-5
    variants substitute the value there)."""
    st = _inert_state(t)
    k = bisect.bisect_left(st[0], pos) - 1           # last quoted span starting before pos
    if k < 0 or not pos < st[1][k]:
        return False
    qs, qe = st[0][k], st[1][k]
    om = _ASSIGN_OPEN.search(t, max(0, qs - 64), qs)
    if not om:
        return False
    max_start, min_end = _inert_state(t)[2].get(om.group(1), (-1, len(t) + 1))
    # no run site wholly after the value, and none wholly before the assignment
    return max_start < qe and min_end > om.start()


# B3R4: _in_inert_assignment was quadratic (a 20000-char rescan, a regex
# compile and two whole-text searches per site). Everything it needs is now
# computed in one pass per text: the quoted spans, and for every variable
# name the latest start and the earliest end of a run site, i.e. of a match of
#   (^|[\n;&|(`]|\b<kw>\b)[ \t]*REF                         (run directly)
#   (^|[\s;&|(])<interp>([ \t]+\S+)*?[ \t]+REF             (interpreter arg)
# with REF = ["']?$NAME / ["']?${NAME}. Pinned against that per-name regex
# by tests/test_bypass_b3r4.py (inert_sites_match_reference_regex).
_INERT_CACHE: List[object] = [None, None]
_INERT_KW = ("do", "then", "else", "eval", "exec", "command", "builtin", "sudo", "xargs", "nohup", "env")
_INERT_INTERP = re.compile(r"(?:^|[\s;&|(])(?:(?:ba|z|da|k)?sh|source|\.|python[\d.]*|perl|ruby|node|osascript|ssh)"
                           r"(?=[ \t])")
_INERT_REF = re.compile(r"[\"']?\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*)(?![A-Za-z0-9_]))")


def _inert_state(t: str):
    if _INERT_CACHE[0] is not t:
        starts, ends = [], []
        for m in _QSPAN_ANY.finditer(t):
            starts.append(m.start())
            ends.append(m.end())
        _INERT_CACHE[0], _INERT_CACHE[1] = t, (starts, ends, _run_sites_all(t))
    return _INERT_CACHE[1]


def _is_word_ch(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _run_sites_all(t: str) -> Dict[str, Tuple[int, int]]:
    out: Dict[str, Tuple[int, int]] = {}
    if "$" not in t:
        return out
    nls = [m.start() for m in re.finditer(r"[^\S \t]", t)]   # whitespace \S+ / [ \t]+ cannot cross
    interps = [(m.start(), m.end()) for m in _INERT_INTERP.finditer(t)]
    ip = 0
    last_interp = None                   # latest interpreter (start, end) before the current ref
    for m in _INERT_REF.finditer(t):
        rs, re_ = m.start(), m.end()
        name = m.group(1) or m.group(2)
        while ip < len(interps) and interps[ip][1] < rs:
            last_interp = interps[ip]
            ip += 1
        cands = []
        b = rs                           # the maximal [ \t]* run before the ref
        while b > 0 and t[b - 1] in " \t":
            b -= 1
        if b == 0:
            cands.append(0)
        elif t[b - 1] in "\n;&|(`":
            cands.append(b - 1)
        else:
            for kw in _INERT_KW:
                k = b - len(kw)
                # \b after the keyword holds: t[b] is a blank, a quote or $
                if k >= 0 and t.startswith(kw, k) and (k == 0 or not _is_word_ch(t[k - 1])):
                    cands.append(k)
        if rs > 0 and t[rs - 1] in " \t" and last_interp is not None:
            ln = bisect.bisect_left(nls, rs) - 1          # last line break before the ref
            if ln < 0 or nls[ln] < last_interp[1]:
                cands.append(last_interp[0])
        if not cands:
            continue
        mx, mn = out.get(name, (-1, len(t) + 1))
        out[name] = (max(mx, max(cands)), min(mn, re_))
    return out


def _tamper_keyword_hit(s: str, cbm: str) -> bool:
    if "impact" not in s and "impact" not in cbm:
        return False                     # H-8: every keyword below contains "impact"
    if _TAMPER_KW_STRONG.search(s):
        return True
    strong_cbm = _TAMPER_KW_STRONG.search(cbm) is not None
    src = "impact_ledger" in s or "impact_ledger" in cbm
    if not strong_cbm and not src:
        return False
    writes = _writes_via_redirect_or_tee(cbm)
    if writes and strong_cbm:
        return True
    if not src:
        return False
    if _LEDGER_LOAD.search(s):
        return True
    for m in _capped(_LEDGER_WORD.finditer(s), MAX_VERB_SITES):
        a = m.start()
        if _in_inert_assignment(cbm, a):
            continue                     # B3R2: text in a quoted VAR='...' value that is never run
        if _at_command_position(s, a) or _script_operand_of_interpreter(s, a) or _ledger_word_mutated(s, a, m.end()):
            return True
    if writes:
        for _pos, _trunc, words in iter_redirects(s, cbm):
            if any("impact_ledger" in w for w in words):
                return True
        for m in _TEE_WORD.finditer(cbm):
            end = m.end()
            while end < len(cbm) and cbm[end] not in "\n;&|" and end - m.end() < 4096:
                end += 1
            if "impact_ledger" in cbm[m.end():end]:
                return True
    return False


# Builder-3 (Q): a word is at command position when only wrappers, shell
# keywords, assignments, options (with one value) and numbers sit between it
# and a command separator, an opening quote or `$(`. Prose words (an SQL
# string, a Python loop variable) are not.
_CMDPOS_SEPS = set("\n;&|(`{")
_CMDPOS_WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "nice", "ionice", "timeout", "command", "builtin",
                    "exec", "xargs", "caffeinate", "stdbuf", "setsid", "flock", "chronic", "unbuffer", "git",
                    "chroot", "then", "do", "else", "elif", "if", "while", "until", "!", "{", "watch", "su",
                    "runuser", "pkexec"}
_WORD_STOP = set(" \t\n;&|(`{'\"")


def _at_command_position(s: str, st: int, limit: int = 24) -> bool:
    j = st
    for _ in range(limit):
        k = j
        while k > 0 and s[k - 1] in " \t":
            k -= 1
        if k == 0:
            return True
        if s[k - 1] in _CMDPOS_SEPS:
            # `fix(security)`: a ( glued to a word is prose or a call, not a subshell
            return not (s[k - 1] == "(" and k > 1 and (s[k - 2].isalnum() or s[k - 2] in "_.-"))
        if s[k - 1] in "'\"":
            return k == j            # an opening quote right before the word
        e = k
        while k > 0 and s[k - 1] not in _WORD_STOP and e - k < 512:
            k -= 1
        if k > 0 and s[k - 1] in "'\"" and k - 1 > 0 and s[k - 2] not in " \t\n;&|(`{":
            return False             # tail of a quoted word
        w = s[k:e]
        base = w.rsplit("/", 1)[-1]
        if base in _CMDPOS_WRAPPERS or _ASSIGN_RE.match(w) or w.startswith("-") or w[:1].isdigit():
            j = k
            continue
        # the value of a short option: `sudo -u root rm`, `timeout -s KILL 5 rm`
        p = k
        while p > 0 and s[p - 1] in " \t":
            p -= 1
        q = p
        while q > 0 and s[q - 1] not in _WORD_STOP and p - q < 64:
            q -= 1
        prev = s[q:p]
        if q < p and prev.startswith("-") and not prev.startswith("--") and len(prev) == 2:
            j = k
            continue
        return False
    return False


def _writes_via_redirect_or_tee(text: str) -> bool:
    """Any output redirect (every form, dup/close excluded) or a tee word."""
    if _TEE_WORD.search(text):
        return True
    for _r in iter_redirects(text, text):
        return True
    return False

# Bash catalogue regex sources, keyed by name. Module-level data so the
# mutation harness can patch them; compiled lazily into _BASH_CACHE (cleared by
# reset_caches). Every option loop is {OPTS} and every gap is {GAP} (H-8).
BASH_REGEX: Dict[str, str] = {}
BASH_REGEX_FLAGS: Dict[str, int] = {}


def bash_regex_sources() -> List[Tuple[str, str]]:
    return list(BASH_REGEX.items())


def rx(name: str) -> "re.Pattern":
    p = _BASH_CACHE.get(name)
    if p is None:
        p = re.compile(BASH_REGEX[name], BASH_REGEX_FLAGS.get(name, 0))
        _BASH_CACHE[name] = p
    return p  # type: ignore[return-value]


# Registry of HIGH family detectors: fn(P, R) -> List[(Hit, pos)]. Filled below.
HIGH_FAMILIES: List[Tuple[str, object]] = []
BROAD_FAMILIES: List[Tuple[str, object]] = []


def _dedupe(hits: List[Tuple[Hit, int]]) -> List[Hit]:
    out: List[Hit] = []
    seen = set()
    for h, _ in hits:
        key = (h.level, h.trigger_id, tuple(h.targets))
        if key in seen:
            continue
        seen.add(key)
        out.append(h)
    return out


def _bash_hits(P: Prepared, cwd: str, script_mode: bool = False) -> List[Tuple[Hit, int]]:
    """§2.5 steps 5-9 on a prepared command (steps 4-7 when script_mode, H-5)."""
    R = _Resolver(P, cwd)
    redirects = _redirect_hits(P, R)
    if not _needs_heredoc_scan(P) and not redirects and all_segments_read_only(P.s):
        return []
    # Builder-1c: the shell opens (and truncates) a redirect target before the
    # command runs, so --help/--version/--dry-run never drops a redirect hit.
    fam: List[Tuple[Hit, int]] = []
    for _name, fn in HIGH_FAMILIES:
        fam.extend(fn(P, R))  # type: ignore[operator]
    hits = list(redirects) + _drop_help(P, fam)
    if '"' in P.c and hits:
        # Builder-3 (AE): prose handed to a function that does not run its
        # arguments, or kept in a variable that is never run
        hits = [(h, pos) for h, pos in hits if h.level != "high" or pos < 0 or not _inert_string_site(P, pos)]
    if "python" in P.c and not script_mode:
        # Builder-3 (P): Python run by the command is judged by its AST, as a
        # written .py file is (J): a text match inside it (a test-vector string,
        # shell text being patched into a file) does not count; the calls it
        # makes (subprocess/os.system commands, file APIs) do.
        pyr = _parsed_py_ranges(P)
        if pyr:
            spans = _py_judged_spans(P)
            hits = [(h, pos) for h, pos in hits
                    if h.level not in ("high", "tamper") or pos < 0 or not any(a <= pos < b for a, b in spans)]
            for a, b, _t, local in pyr:
                if not local:
                    # Builder-3 (AD): remote Python is judged by its AST too, on
                    # its host; TAMPER stays local-only (N).
                    host = _host_user(P, a)[0]
                    for h in _py_script_hits(_range_code(P, a, b), "/") or []:
                        tid = h.trigger_id[2:] if h.trigger_id.startswith("S:") else h.trigger_id
                        if not tid.startswith("TAMPER"):
                            hits.append(_mk(tid, [_on_host(t, host) for t in h.targets], max(a - 1, 0), "high"))
                    continue
                for h in _py_script_hits(_range_code(P, a, b), cwd) or []:
                    tid = h.trigger_id[2:] if h.trigger_id.startswith("S:") else h.trigger_id
                    level = "tamper" if tid.startswith("TAMPER") else "high"
                    hits.append(_mk(tid, list(h.targets), max(a - 1, 0), level))
    if any(h.level in ("high", "tamper") for h, _ in hits):
        return hits
    broad: List[Tuple[Hit, int]] = []
    for _name, fn in BROAD_FAMILIES:
        broad.extend(fn(P, R))  # type: ignore[operator]
    return hits + _drop_help(P, broad)


# Builder-3 (AE): a site inside a double-quoted argument of a function defined
# in the same text that never runs its arguments (`fail "... run csf -r."`), or
# inside the value of an assignment that is never run, evaluated or piped into
# a shell (`DETAIL="Fix was: csf -a ..."`). A string holding $( ) or a
# backtick runs it, a function defined elsewhere is unknown, and an ssh /
# bash -c payload is a command: all stay sites (fail-closed).
_FN_RUNS_ARGS = re.compile(r"\beval\b|\bexec\b|\bsource\b|(?:^|[\s;&|(])\.[ \t]|\bxargs\b|"
                           r"\b(?:ba|z|da|k)?sh\b|(?:^|[{;&|(\n]|\bthen\b|\bdo\b)[ \t]*\"?\$(?:[@*]|\{?[0-9])")
_WORD_BREAK = set(" \t\n;&|()`")


def _fn_body(c: str, name: str) -> Optional[str]:
    m = re.search(r"(?m)^[ \t]*(?:function[ \t]+)?" + re.escape(name) + r"[ \t]*(?:\([ \t]*\))?[ \t]*\{", c)
    if not m or (m.group(0).count("(") == 0 and "function" not in m.group(0)):
        return None
    depth, i = 1, m.end()
    while i < len(c) and i - m.end() < 8192:
        ch = c[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return c[m.end():i]
        i += 1
    return None


# Heads whose quoted arguments are never run: search patterns and printed text.
_ARG_DATA_HEADS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "zgrep", "zegrep", "zfgrep", "bzgrep", "xzgrep",
                   "echo", "printf"}
_SH_KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "time"}
_CASE_LABEL = re.compile(r"[ \t]*\(?[^\s()'\"]+\)(?=[ \t])")


def _inert_in_subst(P: Prepared, pos: int) -> bool:
    """Builder-3 (AR): pos inside a single-quoted word of a $( ) that sits in a
    double-quoted string, where the substitution is one grep-family or
    echo/printf command (no pipe, list or nested substitution): the word is
    a pattern or printed text, not a command."""
    pairs = P.__dict__.get("_cspairs")
    if pairs is None:
        pairs = _cmdsub_pairs(P.c) if len(P.c) == len(P.s) else []
        P.__dict__["_cspairs"] = pairs
    k, close = -1, -1
    for x, y in pairs:
        if x < pos < y and x > k:
            k, close = x, y
    if k < 0:
        return False
    body = P.c[k + 2:close]
    q, j, inside = "", 0, False
    while j < len(body):
        ch = body[j]
        if q == "'":
            if ch == "'":
                q = ""
            elif k + 2 + j == pos:
                inside = True
        elif ch == "\\":
            j += 2
            continue
        elif q == '"':
            if ch == '"':
                q = ""
        elif ch in "'\"":
            q = ch
        elif ch in "|;&`" or body.startswith("$(", j):
            return False
        j += 1
    ws = body.split()
    return inside and bool(ws) and os.path.basename(ws[0]) in _ARG_DATA_HEADS


def _inert_string_site(P: Prepared, pos: int) -> bool:
    sp = _quote_spans(P)
    i = bisect.bisect_left(sp, (pos, -1)) - 1
    if i < 0 or not (sp[i][0] < pos < sp[i][1]) or P.c[sp[i][0]] not in "'\"":
        return False
    a, b = sp[i]
    if P.c[a] == '"' and ("$(" in P.c[a:b] or "`" in P.c[a:b]) and not _inert_in_subst(P, pos):
        return False                             # (AR) else the string itself is judged below
    k = a
    while k > 0 and P.c[k - 1] not in _WORD_BREAK and a - k < 256:
        k -= 1
    lead = P.c[k:a]
    am = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=$", lead)
    if am:
        if not _at_command_position(P.c, k):
            return False
        name = am.group(1)
        use = re.compile(r"(?:(?:^|[;&|(\n`]|\beval|\bexec|-c|<<<)[ \t]*\"?\$\{?" + re.escape(name) + r"\b)|"
                         r"\$\{?" + re.escape(name) + r"\b[^\n]*\|[ \t]*(?:ba|z|da|k)?sh\b", re.M)
        return not use.search(P.c)
    if lead:
        return False
    starts = [g.start for g in P.segs]
    j = bisect.bisect_right(starts, pos) - 1
    if j < 0 or P.segs[j].start > a:
        return False
    # the command this string belongs to starts at the segment start, or after
    # the last unquoted `$(` / backtick before it (N=$(grep -E '...' f))
    cs = P.segs[j].start
    for sm in re.finditer(r"\$\(|`", P.c[cs:a]):
        if not _in_quotes(P, cs + sm.start()):
            cs = cs + sm.end()
    lm = _CASE_LABEL.match(P.c, cs, a)
    if lm:
        cs = lm.end()                            # a case arm label `*)` / `a|b)`
    ws = _word_spans(P.c, cs, a, 12)
    h = 0
    while h < len(ws) and (_ASSIGN_RE.match(P.c[ws[h][0]:ws[h][1]]) or P.c[ws[h][0]:ws[h][1]] in _SH_KEYWORDS):
        h += 1                                   # `X=1 cmd`, `else cmd`
    if h >= len(ws):
        return False
    head = P.c[ws[h][0]:ws[h][1]]
    if os.path.basename(head) == "sed" and not _sed_we_in(P.c, P.segs[j].start, P.segs[j].end) \
            and not re.search(r"(?:^|\s)(?:-[a-zA-Z]*f|--file)", P.c[P.segs[j].start:P.segs[j].end]):
        # (AM) a sed script without e/w commands is text sed edits, unless the
        # result is piped into a shell or interpreter
        return not any(_is_code_head(head_of(seg_words(P.c, P.segs[k], 2))) for k in _piped_chain(P.segs, j))
    if os.path.basename(head) in _ARG_DATA_HEADS:
        # printed or matched text piped into a shell is code (Builder-3 (A)),
        # and so is text written to a file the command then runs (Gemini B3-4)
        g = P.segs[j]
        if ">" in P.c[g.start:g.end] and any(_runs_file(P.c, rm.group(1))
                                            for rm in _SEG_REDIR_TGT.finditer(P.c, g.start, g.end)):
            return False
        return not any(_is_code_head(head_of(seg_words(P.c, P.segs[k], 2))) for k in _piped_chain(P.segs, j))
    if not re.match(r"^[A-Za-z_][\w-]*$", head) or head in _CMDPOS_WRAPPERS:
        return False
    body = _fn_body(P.c, head)
    if body is not None:
        return not _FN_RUNS_ARGS.search(body)
    # (AI) a head defined elsewhere (a sourced library's fail/notify/log) that
    # is not a known executor, given a double-quoted sentence: the trigger is a
    # word in prose. Short or command-like strings stay sites (fail-closed).
    return (P.c[a] == '"' and os.path.basename(head) not in _ARGV_EXECUTORS and head not in _SH_KEYWORDS
            and _looks_like_prose(P.c[a + 1:b - 1], pos - a - 1))


_PROSE_PUNCT = re.compile(r"[A-Za-z)\]]{2}[.?!:,](?:\s|$)|\s--\s")


def _looks_like_prose(text: str, at: int) -> bool:
    """>= 8 words with sentence punctuation, and the site is not the first word."""
    if len(text.split()) < 8 or not _PROSE_PUNCT.search(text):
        return False
    return bool(text[:max(at, 0)].strip())


def _needs_heredoc_scan(P: Prepared) -> bool:
    """H-5: a data heredoc with a body is scanned (top level only)."""
    return P.depth == 0 and any(d.body_end > d.body_start for d in P.data_docs)


_VAR_LIST = re.compile(r"(?:^|[\s;&|(])for[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+in[ \t]+([^;\n]*?)[ \t]*(?:;|\n|\bdo\b)")
_LIST_WORD = re.compile(r"""'([^']*)'|"((?:[^"\\$`]|\\.)*)"|([^\s'"$`()|;&<>]+)""")
MAX_VAR_VARIANTS = 4


def _var_values(c: str) -> Dict[str, List[str]]:
    """Gemini B3-5: literal values a variable can hold in this command: the
    words of `for V in w1 w2` and `V=literal` assignments (quotes removed).
    Values holding $, backticks or parentheses are not literal and are skipped."""
    vals: Dict[str, List[str]] = {}
    for m in _VAR_LIST.finditer(c):
        ws = [a or b or d for a, b, d in _LIST_WORD.findall(m.group(2))][:16]
        for w in ws:
            if w and not any(ch in w for ch in "$`()"):
                vals.setdefault(m.group(1), []).append(w)
    for m in _ASSIGN_AT.finditer(c):
        v = _assign_value(c, m.end())
        if not v or v.startswith("$(") or v.startswith("("):
            continue
        v = v.strip("'\"")
        if v and not any(ch in v for ch in "$`()") and len(v) <= 256:
            vals.setdefault(m.group(1), []).append(v)
        if len(vals) > 32:
            break
    return vals


# The text before a double-quoted span runs that span as code: `sh -c "..."`, `eval "..."` or
# `ssh [options] host "..."`. The sh/eval part is a regex (each option word starts with `-`
# after whitespace, so it matches one way only). The ssh part used to be the regex branch
# `(?:^|[\s;&|(])ssh(?:[ \t]+-\S+(?:[ \t]+\S+)?)*[ \t]+\S+[ \t]+$`, which can split the same
# words in exponentially many ways and backtracked for seconds on `ssh -a -a ... -a"` (Code
# Hardener scan of 7a1abef, STRIDE-D-001), past the gate's 10 s hook timeout. _ssh_lead
# decides the same language in one pass over the words.
_SH_EVAL_LEAD = re.compile(r"(?:^|[\s;&|(/])(?:(?:ba|z|da|k)?sh(?:[ \t]+-[^\sc]\S*)*[ \t]+-c|eval)[ \t]+$")
_SSH_HEAD = re.compile(r"(?:^|(?<=[\s;&|(]))ssh(?=[ \t])")
_SSH_TAIL = re.compile(r"(?:[ \t]+\S+)+[ \t]+")


def _ssh_lead(c: str, lo: int, hi: int) -> bool:
    """True when c[lo:hi] ends with `ssh`, options and a host, then blanks: exactly the old
    regex branch, including that `^` matches only at the real start of `c` and that its `$`
    also matched just before a final newline at `hi`."""
    if hi > lo and c[hi - 1] == "\n":
        hi -= 1
    for m in _SSH_HEAD.finditer(c, lo, hi):
        s = m.start()
        # The old branch consumed its separator character, so it had to lie inside the window;
        # the lookbehind in _SSH_HEAD can see before `lo`, hence the explicit bound.
        if s > 0 and s - 1 < lo:
            continue
        rest = c[m.end():hi]
        if not _SSH_TAIL.fullmatch(rest):
            continue
        words = rest.split()
        # words[:-1] must split into groups `-opt` or `-opt arg` (`-\S+`, so at least two
        # characters); words[-1] is the host. reach[i]: words[:i] split completely.
        reach = [False] * len(words)
        reach[0] = True
        for i in range(len(words) - 1):
            if reach[i] and words[i].startswith("-") and len(words[i]) > 1:
                reach[i + 1] = True
                if i + 2 < len(words):
                    reach[i + 2] = True
        if reach[-1]:
            return True
    return False


def _run_payload_lead(c: str, lo: int, hi: int) -> bool:
    return bool(_SH_EVAL_LEAD.search(c, lo, hi)) or _ssh_lead(c, lo, hi)


_VAR_DATA_HEADS = {"echo", "printf"}
_VAR_ARGV_INTERP = re.compile(r"(?:python[\d.]*|node|ruby|perl|php)$")
_VAR_KEYWORDS = {"do", "then", "else", "elif", "{", "!", "time"}


def _arg_of_data_head(c: str, a: int, spans: List[Tuple[int, int, str]]) -> bool:
    """Builder-3 (B3-5 follow-up): the reference at a is an argument of echo
    or printf, or an argv word after an interpreter's -c/-e code. Neither
    runs the value, so the variant pass leaves it alone. A reference at
    command position, or an argument of any other command, is substituted."""
    i = a - 1
    while i >= 0:
        sp = next(((x, y) for x, y, _q in spans if x <= i < y), None)
        if sp is not None:
            i = sp[0] - 1
            continue
        if c[i] in ";&|\n(`":
            break
        i -= 1
    words = c[i + 1:a].split()
    while words and words[0] in _VAR_KEYWORDS:
        words = words[1:]
    if not words:
        return False
    head = os.path.basename(words[0])
    if head in _VAR_DATA_HEADS:
        return True
    return bool(_VAR_ARGV_INTERP.match(head)) and any(w in ("-c", "-e") for w in words[1:])


def _subst_sites(c: str, name: str) -> List[Tuple[int, int, bool]]:
    """(start, end, exact_quoted) of the references to $name the shell runs as
    words: a bare $name outside quotes, an exact "$name" word, or any $name
    inside a double-quoted payload of bash -c, eval or ssh HOST. A reference
    inside other quoted text (printed or read: echo "$f ...", python -c
    "open('$f')") is data and is left alone."""
    spans = []
    for m in _QSCAN.finditer(c):
        ch = c[m.start()]
        if ch in "'\"":
            spans.append((m.start(), m.end(), ch))
    out: List[Tuple[int, int, bool]] = []
    for m in re.finditer(r'"\$\{?' + re.escape(name) + r'\}?"|\$\{?' + re.escape(name) + r'\}?(?![\w\[])', c):
        a = m.start()
        if _arg_of_data_head(c, a, spans):
            continue
        if c[a] == '"':
            out.append((a, m.end(), True))
            continue
        sp = next(((x, y, q) for x, y, q in spans if x < a < y), None)
        if sp is None:
            out.append((a, m.end(), False))
        elif sp[2] == '"' and _run_payload_lead(c, max(0, sp[0] - 200), sp[0]):
            out.append((a, m.end(), False))
        if len(out) >= 64:
            break
    return out


def _var_variants(c: str) -> List[str]:
    """The command with each run reference of a variable replaced by one of
    its literal values (up to MAX_VAR_VARIANTS texts): `for c in useradd; do
    "$c" x; done` becomes `... do useradd x; done`, so every family sees the
    verb where the shell will run it (Gemini B3-5)."""
    vals = _var_values(c)
    sites = {n: _subst_sites(c, n) for n in vals if ("$" + n) in c or ("${" + n) in c}
    sites = {n: v for n, v in sites.items() if v}
    if not sites:
        return []
    n_var = max(len(vals[n]) for n in sites)
    out: List[str] = []
    for k in range(min(n_var, MAX_VAR_VARIANTS)):
        edits: List[Tuple[int, int, str]] = []
        for name, ss in sites.items():
            v = vals[name][k % len(vals[name])]
            q = v if re.fullmatch(r"[\w./:@%+=,-]+", v) else "'" + v.replace("'", "'\\''") + "'"
            for a, b, exact in ss:
                edits.append((a, b, q if exact else v))
        t = c
        for a, b, rep_ in sorted(edits, reverse=True):
            t = t[:a] + rep_ + t[b:]
        if t != c:
            out.append(t)
    return out


# ---- Gemini B3R2: shell-normalisation layer ----
#
# Every family is also run on the words /bin/sh would see. A POSIX word lexer
# removes quotes and backslash escapes, and a quoted or escaped backtick stays
# a literal character. Wrappers (builtin, command, exec, nohup, time, env,
# sudo, xargs, ...) are stripped to the command they run. A head under a bin
# directory is read by its name, and names are case-folded because the macOS
# APFS default is case-insensitive. Text that echo/printf send into an
# interpreter, or into a file the command then runs, is script code. The
# normalised reading only ADDS hits (like the variable variants), so the
# existing fail-closed rules still apply; an unparsable command (unbalanced
# quotes, a substitution the lexer cannot close) has no normalised reading.

MAX_NORMALISE = 65536
_N_PSUB_IN = r"(?:[^()'\"\\]|\\[\s\S]|'[^']*'|\"(?:[^\"\\]|\\[\s\S])*\"|\((?:[^()'\"\\]|\\[\s\S]|'[^']*'|\"(?:[^\"\\]|\\[\s\S])*\")*\))*"
_N_PART = (r"\$'(?:[^'\\]|\\[\s\S])*'|\$\(" + _N_PSUB_IN + r"\)|[<>]\(" + _N_PSUB_IN + r"\)|\$\{[^}]*\}|"
           r"`(?:[^`\\]|\\[\s\S])*`|'[^']*'|"
           r"\"(?:[^\"\\$`]|\\[\s\S]|\$\(" + _N_PSUB_IN + r"\)|\$\{[^}]*\}|`(?:[^`\\]|\\[\s\S])*`|\$)*\"|"
           r"\\[\s\S]|\$|[^\s'\"\\`$;&|()<>]+")
_N_TOKEN = re.compile(r"(?P<ws>[ \t\r]+)|(?P<cont>\\\n)|(?P<word>(?:" + _N_PART + r")+)|"
                      r"(?P<op>\|\||&&|;;&?|;&|\|&|<<<|<<-?|&>>?|>>|>\||<>|<&|>&|[;&|()\n<>])")
_N_WPART = re.compile(r"\$'((?:[^'\\]|\\[\s\S])*)'|'([^']*)'|\"((?:[^\"\\]|\\[\s\S])*)\"|\\([\s\S])|([^'\"\\]+)")
_N_DQ_ESC = re.compile(r"\\([$`\"\\\n])")
_N_SAFE = re.compile(r"^[A-Za-z0-9_./~:@%+=,^-]+$")
_N_GATE = re.compile(r"(?i)(?:impact[-_]ledgers?|change[-_]impact[-_\w]*)(?:\.py)?")
# B3R4: every command wrapper of _CMDPOS_WRAPPERS that runs its operand as a
# command is unwrapped here, with its options, option values and leading
# operands (timeout DURATION, chroot NEWROOT, flock LOCKFILE), so the three
# decisions read the same head: command position, "the next pipeline stage is
# an interpreter" and "runs a file". Not unwrapped: su/runuser (their operand
# is a user; su -c is a payload head), git, watch (it runs a string through
# sh -c), and the shell keywords (SHELL_KEYWORDS_LEAD).
_N_DROP = {"builtin", "command", "exec", "nohup", "time"}
_N_SKIPOPT = {"sudo", "doas", "xargs", "nice", "ionice", "timeout", "stdbuf", "caffeinate", "setsid", "flock",
              "chronic", "unbuffer", "chroot", "pkexec"}
_N_OPT_ARG = {"sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D"}, "doas": {"-u", "-C"},
              "xargs": {"-I", "-L", "-n", "-P", "-s", "-E", "-d", "-a"}, "nice": {"-n"},
              "ionice": {"-c", "-n", "-p", "-P", "-u"}, "timeout": {"-s", "-k", "--signal", "--kill-after"},
              "stdbuf": {"-i", "-o", "-e"}, "caffeinate": {"-t", "-w"}, "flock": {"-w", "-E", "-c", "--timeout"},
              "chroot": {"--userspec", "--groups"}, "pkexec": {"--user"}, "exec": {"-a"},
              "env": {"-u", "-C", "--unset", "--chdir"}}
_N_POSARGS = {"timeout": 1, "chroot": 1, "flock": 1}
_N_SEP_OPS = {";", "&", "|", "&&", "||", "(", "\n", ";;", ";;&", ";&", "|&"}
_N_REDIR_OPS = {"<", ">", ">>", ">|", "<>", "&>", "&>>", "<&", ">&", "<<<"}
_N_PAYLOAD_HEADS = {"sh", "bash", "zsh", "dash", "ksh", "eval", "ssh", "su"}
_N_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
_N_RUNNERS = re.compile(r"^(?:(?:ba|z|da|k)?sh|source|\.|python[\d.]*|perl|ruby|node|osascript)$")
_N_STDIN_INTERP = re.compile(r"^(?:(?:ba|z|da|k)?sh|python[\d.]*|perl|ruby|node)$")
_N_PRINTF_SPEC = re.compile(r"%[-+ #0-9.]*[sbdiqc]")
_N_PARSED: Dict[str, object] = {}         # cleared on each classify_with_status() entry


def _n_quote(v: str, tok: Optional[str] = None) -> str:
    """A value of plain characters is emitted bare; any other value keeps the
    word as written (its quoting is what the existing data rules read)."""
    if v and _N_SAFE.match(v):
        return v
    if tok is not None:
        return tok
    return "'" + v.replace("'", "'\"'\"'") + "'"


def _n_payload(inner: str, tok: str) -> str:
    """A shell/ssh/eval payload re-quoted around its normalised text, or the
    word as written when no plain quoting keeps it one word."""
    if "'" not in inner:
        return "'" + inner + "'"
    if not any(ch in inner for ch in '"$`\\'):
        return '"' + inner + '"'
    return tok


def _n_dequote(w: str) -> Tuple[str, bool]:
    """(value, literal): the word after quote and escape removal. literal is
    False when the word holds an expansion ($x, $( ), backticks) the shell
    resolves at run time; such a word is kept as written."""
    if _N_SAFE.fullmatch(w):
        return w, True               # B3R4: plain characters, the scan below returns them unchanged
    out: List[str] = []
    for m in _N_WPART.finditer(w):
        ansi, sq, dq, esc, unq = m.groups()
        if ansi is not None:
            out.append(re.sub(r"\\([\s\S])", lambda e: {"n": "\n", "t": "\t"}.get(e.group(1), e.group(1)), ansi))
        elif sq is not None:
            out.append(sq)
        elif dq is not None:
            if "$" in dq or "`" in dq:
                return w, False
            out.append(_N_DQ_ESC.sub(r"\1", dq))
        elif esc is not None:
            out.append("" if esc == "\n" else esc)
        else:
            if "$" in unq or "`" in unq or unq[:1] in "<>":
                return w, False
            out.append(unq)
    return "".join(out), True


def _n_arg(v: str) -> str:
    v = v.replace("`", "_")
    if "/" in v and "://" not in v and not v.startswith("-") and not any(ch in v for ch in " \t\n"):
        v = v.lower()
    elif "mpact" in v or "MPACT" in v:
        v = _N_GATE.sub(lambda m: m.group(0).lower(), v)
    return v


def _shell_parse(c: str, depth: int = 0):
    """(normalised text, simple commands) or None. A simple command is
    [head, args, redirect targets, terminator]. Linear: one regex pass over
    the text, heredoc bodies copied verbatim; cached for the last text."""
    if depth == 0:
        if c in _N_PARSED:
            return _N_PARSED[c]
    res = _shell_parse1(c, depth) if len(c) <= MAX_NORMALISE else None
    if depth == 0:
        if len(_N_PARSED) >= 8:          # B3R4: the few texts of one call (command, readings)
            _N_PARSED.clear()
        _N_PARSED[c] = res
    return res


_OPQ_BRACE = re.compile(r"\{[^{}\s]*(?:,|\.\.)[^{}\s]*\}")
_OPQ_PARAM_OP = re.compile(r"\$\{[#!]?[A-Za-z_0-9@*]*(?::?[-=+?]|//?|##?|%%?|:[0-9 -]|\^|,)")
_OPQ_SQ = re.compile(r"'[^']*'")
_ANSI_ANY = re.compile(r"(?:^|(?<=[\s(=;|&\"`]))\$'")   # $'..' starting a word, not a '^x$' anchor


def _ansi_starts(tok: str) -> Optional[set]:
    """FP-4a: offsets of the $' in tok that open ANSI-C quoting, following
    '..', "..", $'..' and $( ) / <( ) nesting as the word grammar (_N_PART)
    does. None when the walk cannot follow the word (backtick, comment or
    heredoc inside a substitution, unbalanced): the caller then fails closed."""
    if "`" in tok:
        return None
    out: set = set()
    stack = [["w", 0]]                   # w: unquoted or inside $( ); d: inside "..."
    i, n = 0, len(tok)
    while i < n:
        ch = tok[i]
        top = stack[-1]
        if ch == "\\":
            i += 2
            continue
        if top[0] == "d":
            if ch == '"':
                stack.pop()
            elif tok.startswith("$(", i):
                stack.append(["w", 0])
                i += 1
            i += 1
            continue
        if tok.startswith("$'", i):
            out.add(i)
            j = i + 2
            while j < n and tok[j] != "'":
                j += 2 if tok[j] == "\\" else 1
            if j >= n:
                return None
            i = j + 1
            continue
        if ch == "'":
            j = tok.find("'", i + 1)
            if j < 0:
                return None
            i = j + 1
            continue
        if ch == '"':
            stack.append(["d", 0])
        elif tok.startswith("$(", i) or (ch in "<>" and tok.startswith("(", i + 1)):
            stack.append(["w", 0])
            i += 1
        elif ch == "(":
            top[1] += 1
        elif ch == ")":
            if top[1] > 0:
                top[1] -= 1
            elif len(stack) > 1:
                stack.pop()
            else:
                return None
        elif (ch == "#" and (i == 0 or tok[i - 1] in " \t\n;&|(")) or tok.startswith("<<", i):
            return None
        i += 1
    return out if len(stack) == 1 else None


def _n_word_opaque(tok: str) -> Tuple[bool, bool, str]:
    """(ANSI-C $'..', locale $"..", the word's unquoted text) for one word.
    A word holding a command substitution has nested quotes the simple part
    split cannot follow: there $' is looked for anywhere (fail closed) and the
    $"..." test, which nested "...$" pairs would fake, is not made."""
    if "$(" in tok or "`" in tok:
        found = [m.start() for m in _ANSI_ANY.finditer(tok)]
        # FP-4a: a $' that the quote walk places inside '..' or ".." is the end of
        # a quoted pattern ('^a \($'), not ANSI-C; an unfollowable word keeps every match
        real = _ansi_starts(tok) if found else None
        ansi = any(p in real for p in found) if real is not None else bool(found)
        return ansi, False, _OPQ_SQ.sub(" ", tok)
    ansi = locale = False
    unq: List[str] = []
    prev_dollar = False
    for m in _N_WPART.finditer(tok):
        a, sq, dq, esc, u = m.groups()
        if a is not None:
            ansi = True
        elif dq is not None and prev_dollar:
            locale = True
        if u is not None:
            unq.append(u)
            prev_dollar = u.endswith("$") and not u.endswith("\\$")
        else:
            unq.append(" ")
            prev_dollar = False
    return ansi, locale, "".join(unq)


# B3R4 (cold perf): a simple command whose head and arguments are plain words
# (no quote, escape, expansion, operator, comment or redirect; head without
# '/', '=' or braces) is read in one step. Heads with their own handling
# (keywords, wrappers, env, payload heads) take the general loop.
_N_BULK = True
_N_PLAIN_CMD = re.compile(r"""([^\s'"\\`$;&|()<>#{}=/]+)((?:[ \t]+[^\s'"\\`$;&|()<>#][^\s'"\\`$;&|()<>]*)*)([ \t]*)(?=[;&|)\n]|\Z)""")
_N_PLAIN_ARGS = re.compile(r"""([ \t]+)([^\s'"\\`$;&|()<>#][^\s'"\\`$;&|()<>]*)""")
_N_BULK_HEAD_STOP = set(SHELL_KEYWORDS_LEAD) | _N_DROP | _N_SKIPOPT | {"env"}


def _shell_parse1(c: str, depth: int):
    out: List[str] = []
    flags: set = set()
    cmds: List[list] = []
    cur: list = [None, [], [], ""]
    pos, n = 0, len(c)
    cmdpos, redir_next, env_mode, skipopt, optarg_next = True, False, False, None, False
    skip_pos, skip_emit = 0, True
    pending_docs: List[Tuple[str, bool]] = []
    doc_word_next: Optional[bool] = None
    at_word_start = True
    while pos < n:
        if _N_BULK and cmdpos and at_word_start and not redir_next and doc_word_next is None and not env_mode \
                and skipopt is None:
            bm = _N_PLAIN_CMD.match(c, pos)
            if bm is not None and bm.group(1) not in _N_BULK_HEAD_STOP:
                # B3R4: a whole simple command of plain words, read exactly as the
                # loop below reads it (tests: parse_bulk_path_matches_loop)
                h = bm.group(1)
                hl = h.lower()
                if hl not in _N_BULK_HEAD_STOP and hl not in _N_PAYLOAD_HEADS:
                    cur[0] = hl
                    out.append(_n_quote(hl, h))
                    for wm in _N_PLAIN_ARGS.finditer(bm.group(2)):
                        out.append(wm.group(1))
                        a = _n_arg(wm.group(2))
                        cur[1].append(a)
                        out.append(_n_quote(a, wm.group(2)))
                    out.append(bm.group(3))
                    cmdpos = False
                    at_word_start = bool(bm.group(3))
                    pos = bm.end()
                    continue
        if c[pos] == "#" and at_word_start:
            e = c.find("\n", pos)
            e = n if e < 0 else e
            out.append(c[pos:e])
            pos = e
            continue
        m = _N_TOKEN.match(c, pos)
        if not m or m.end() == pos:
            return None
        pos = m.end()
        kind = m.lastgroup
        tok = m.group(0)
        if kind == "ws" or kind == "cont":
            out.append("" if kind == "cont" else tok)
            at_word_start = True
            continue
        at_word_start = False
        if kind == "op":
            out.append(tok)
            at_word_start = True
            if tok in ("<<", "<<-"):
                doc_word_next = tok == "<<-"
                continue
            if tok in _N_REDIR_OPS:
                redir_next = True
                continue
            if tok in _N_SEP_OPS:
                cur[3] = tok
                if cur[0] is not None or cur[1] or cur[2]:
                    cmds.append(cur)
                cur = [None, [], [], ""]
                cmdpos, env_mode, skipopt, optarg_next, skip_pos = True, False, None, False, 0
            elif tok == ")":
                cmdpos = False
            if tok == "\n" and pending_docs:
                for delim, strip in pending_docs:
                    rx_ = re.compile(r"^" + (r"\t*" if strip else "") + re.escape(delim) + r"[ \t]*$", re.M)
                    t = rx_.search(c, pos)
                    end = n if t is None else min(n, t.end() + 1)
                    out.append(c[pos:end])
                    pos = end
                pending_docs = []
                at_word_start = True
            continue
        # a word
        if doc_word_next is not None:
            v, _lit = _n_dequote(tok)
            pending_docs.append((v, doc_word_next))
            doc_word_next = None
            out.append(tok)
            continue
        ansi, locale, unq = _n_word_opaque(tok) if ("$" in tok or "{" in tok) else (False, False, tok)
        if (ansi or locale) and not _ASSIGN_RE.match(tok):
            flags.add("ansi-c-quote" if ansi else "locale-quote")
        operand = skipopt is not None and (optarg_next or skip_pos > 0)
        if cmdpos and not redir_next and not operand and not _ASSIGN_RE.match(tok):
            if "{" in unq and _OPQ_BRACE.search(unq):
                flags.add("brace-expansion")
            if "${" in tok and _OPQ_PARAM_OP.search(_OPQ_SQ.sub("", tok)):
                flags.add("param-expansion-op")
        v, lit = _n_dequote(tok)
        if redir_next:
            redir_next = False
            cur[2].append(_n_arg(v) if lit else tok)
            out.append(_n_quote(_n_arg(v), tok) if lit else tok)
            continue
        if cmdpos:
            if skipopt is not None:
                emit = (_n_quote(v, tok) if lit else tok) if skip_emit else ""
                if optarg_next:
                    optarg_next = False
                    out.append(emit)
                    continue
                if lit and v.startswith("-") and v != "-":
                    optarg_next = v in _N_OPT_ARG.get(skipopt, ())
                    out.append(emit)
                    continue
                if skip_pos > 0:
                    skip_pos -= 1
                    out.append(emit)
                    continue
                skipopt = None
            if not lit:
                out.append(tok)
                cur[0] = tok
                cmdpos = False
                continue
            if v in SHELL_KEYWORDS_LEAD:
                out.append(v)
                continue
            if v in _N_DROP:
                rest_ = c[pos:pos + 8].lstrip(" \t")
                if v == "command" and (rest_.startswith("-v") or rest_.startswith("-V")) and rest_[2:3] in (" ", "\t", ""):
                    cur[0] = "command"           # `command -v x` looks x up; it runs nothing
                    out.append(v)
                    cmdpos = False
                    continue
                out.append("")
                skipopt, skip_pos, skip_emit, optarg_next = v, 0, False, False   # B3R4: exec -a NAME, time -p
                continue
            if v == "env" or env_mode:
                if v == "env":
                    env_mode = True
                    out.append("")
                    continue
                if v.startswith("-"):
                    skipopt, skip_pos, skip_emit = "env", 0, False   # B3R4: env -u NAME takes a value
                    optarg_next = v in _N_OPT_ARG["env"]
                    out.append("")
                    continue
                if not _ASSIGN_RE.match(v):
                    env_mode = False
            if _ASSIGN_RE.match(v):
                out.append(_n_quote(v, tok))
                continue
            h = v
            if "/" in h:
                d, b = h.rsplit("/", 1)
                if b and _BIN_DIR.search(d + "/"):
                    h = b
            h = h.lower()
            cur[0] = h
            out.append(_n_quote(h, tok))
            cmdpos = False
            if h in _N_SKIPOPT:
                cmdpos, skipopt, skip_pos, skip_emit, optarg_next = True, h, _N_POSARGS.get(h, 0), True, False
            continue
        if not lit:
            out.append(tok)
            cur[1].append(tok)
            continue
        a = _n_arg(v)
        cur[1].append(a)
        # B3R4: a payload is run by another shell (sh -c, ssh, su -c, eval), which
        # removes its backslash-newlines even where the outer quoting kept them
        aj = _join_continuations(a) if depth < 2 and cur[0] in _N_PAYLOAD_HEADS else a
        if depth < 2 and cur[0] in _N_PAYLOAD_HEADS and "\n" not in aj and "<<" not in aj and any(ch in aj for ch in " \t;&|"):
            inner = _shell_parse(aj, depth + 1)
            out.append(_n_payload(inner[0], tok) if inner else tok)
        else:
            out.append(_n_quote(a, tok))
    if doc_word_next is not None:
        return None
    if cur[0] is not None or cur[1] or cur[2]:
        cmds.append(cur)
    return "".join(out), cmds, flags


def _shell_normalise(c: str) -> Optional[str]:
    r = _shell_parse(c)
    return r[0] if r else None


def _n_render(head: str, args: List[str]) -> str:
    if head == "echo":
        i = 0
        while i < len(args) and args[i] in ("-n", "-e", "-E", "-ne", "-en"):
            i += 1
        return " ".join(args[i:]).replace("\\n", "\n")
    if not args:
        return ""
    fmt, rest = args[0], list(args[1:])

    def sub(_m):
        return rest.pop(0) if rest else ""
    return _N_PRINTF_SPEC.sub(sub, fmt).replace("\\n", "\n")


def _piped_code(c: str) -> List[str]:
    """Text echo/printf send into an interpreter (| sh, | python3 ...), or
    into a file (redirect or tee) that the command then runs, rendered as the
    code it becomes; loop/VAR=literal values are substituted (B3-5)."""
    if "echo" not in c and "printf" not in c:
        return []
    r = _shell_parse(c)
    if not r:
        return []
    cmds = r[1]
    run_files = _n_run_files(cmds)
    texts: List[str] = []
    for i, (hd, args, rd, op) in enumerate(cmds):
        if hd not in ("echo", "printf"):
            continue
        nxt = cmds[i + 1] if i + 1 < len(cmds) else None
        reach = any((t[2:] if t.startswith("./") else t) in run_files for t in rd)
        if op in ("|", "|&") and nxt and nxt[0]:
            if _N_STDIN_INTERP.match(nxt[0]):
                reach = True
            elif nxt[0] == "tee" and any((a[2:] if a.startswith("./") else a) in run_files
                                         for a in nxt[1] if not a.startswith("-")):
                reach = True
        if reach:
            texts.append(_n_render(hd, [_N_DQ_ESC.sub(r"\1", a[1:-1]) if len(a) > 1 and a[0] == a[-1] == '"' else
                                        (a[1:-1] if len(a) > 1 and a[0] == a[-1] == "'" else a) for a in args]))
    return _piped_code_vars(c, texts)


def _n_run_files(cmds: List[list]) -> set:
    """Files the command runs: the script operand of a runner (not sh -n /
    sh -c), or a ./f or non-bin absolute head."""
    run_files = set()
    for hd, args, _rd, _op in cmds:
        if not hd:
            continue
        if _N_RUNNERS.match(hd):
            opts = [a for a in args if a.startswith("-")]
            if hd in _N_SHELLS and any(o in ("-n", "-c") or (len(o) > 1 and o[1:].isalpha() and set(o[1:]) & {"n", "c"})
                                       for o in opts):
                continue
            files = [a for a in args if not a.startswith("-")]
            if files:
                run_files.add(files[0][2:] if files[0].startswith("./") else files[0])
        elif hd.startswith("./"):
            run_files.add(hd[2:])
        elif hd.startswith("/"):
            run_files.add(hd)
    return run_files


def _piped_code_vars(c: str, texts: List[str]) -> List[str]:
    if not texts:
        return []
    code = "\n".join(texts)
    if "$" not in code:
        return [code]
    vals = _var_values(c)
    names = [nm for nm in vals if ("$" + nm) in code or ("${" + nm + "}") in code]
    if not names:
        return [code]
    out = []
    for k in range(min(max(len(vals[nm]) for nm in names), MAX_VAR_VARIANTS)):
        t = code
        for nm in names:
            v = vals[nm][k % len(vals[nm])]
            t = re.sub(r"\$\{" + re.escape(nm) + r"\}|\$" + re.escape(nm) + r"(?![\w])", lambda _m: v, t)
        out.append(t)
    return out


def _payload_inners(c: str) -> List[str]:
    """The code a local `sh -c CODE` / `bash -lc CODE` / `eval WORDS` runs, as
    its own reading (same host, so every family judges it as a command)."""
    if "-c" not in c and "eval" not in c:
        return []
    r = _shell_parse(c)
    if not r:
        return []
    out: List[str] = []
    for hd, args, _rd, _op in r[1]:
        if hd == "eval" and args:
            out.append(" ".join(_n_unwrap(a) for a in args))
        elif hd in _N_SHELLS:
            for i, a in enumerate(args[:-1]):
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
                    out.append(_n_unwrap(args[i + 1]))
                    break
    return out


def _n_unwrap(a: str) -> str:
    """An argument kept as written (it holds an expansion) without its outer quotes."""
    if len(a) > 1 and a[0] == a[-1] and a[0] in "'\"":
        return a[1:-1]
    return a


_DEC_ALWAYS = {"gunzip", "zcat", "gzcat", "bunzip2", "bzcat", "unxz", "xzcat", "lzcat", "unzstd", "zstdcat", "rev",
               "tr", "sed", "gsed", "awk", "gawk", "mawk", "nawk", "perl", "uudecode"}
_DEC_IN_SUBST = re.compile(r"(?:\$\(|`|<\()[^)`]*?\b(?:base64|base32|xxd|openssl|gunzip|g?zcat|bunzip2|bzcat|unxz|xzcat|"
                           r"gzip|xz|zstd|rev|tr|g?sed|g?awk|perl|python[\d.]*|printf|uudecode)\b")
_ESCAPED_SUBST = re.compile(r"\\[`$]")
_N_INTERP_ANY = re.compile(r"^(?:(?:ba|z|da|k)?sh|python[\d.]*|perl|ruby|node|osascript|source|\.|eval)$")


def _n_short_has(args: List[str], letters: str) -> bool:
    return any(a.startswith("-") and not a.startswith("--") and set(a[1:]) & set(letters) for a in args)


def _is_decoder(hd: str, args: List[str]) -> bool:
    """A stage whose output is a transform of its input (decode, decompress,
    rewrite): what reaches the next stage is not the text the command shows."""
    if hd in _DEC_ALWAYS:
        return True
    if hd in ("base64", "gbase64", "base32"):
        return "--decode" in args or _n_short_has(args, "dD")
    if hd == "xxd":
        return _n_short_has(args, "r")
    if hd == "openssl":
        return "-d" in args
    if hd in ("gzip", "xz", "bzip2", "zstd", "lzma", "lz4"):
        return "--decompress" in args or _n_short_has(args, "d")
    if re.match(r"^python[\d.]*$", hd) or hd in ("node", "ruby"):
        return "-c" in args or "-e" in args
    if hd == "printf":
        return any("%b" in a for a in args)
    return False


def _reads_stdin_code(hd: str, args: List[str]) -> bool:
    """The interpreter runs what arrives on stdin (no inline code, no script file)."""
    if hd in ("source", "."):
        return not args or args[0] in ("/dev/stdin", "-", "/dev/fd/0")
    if not _N_STDIN_INTERP.match(hd) and hd != "osascript":
        return False
    if any(a in ("-c", "-e", "-m", "--eval", "--command") for a in args) or \
            (hd in _N_SHELLS and _n_short_has(args, "c")) or (hd in ("perl", "ruby", "node") and _n_short_has(args, "e")):
        return False
    files = [a for a in args if not a.startswith("-")]
    return not files or files[0] in ("-", "/dev/stdin", "/dev/fd/0")


def _code_words(hd: str, args: List[str]) -> List[str]:
    """The words an interpreter runs as code (not data arguments): every
    word of eval; the -c/-e code; a script operand given as <( ) or to
    source/."""
    if hd == "eval":
        return args
    out: List[str] = []
    for i, a in enumerate(args):
        if a in ("-c", "-e", "--eval", "--command") or (hd in _N_SHELLS and a.startswith("-") and not a.startswith("--")
                                                         and "c" in a[1:]):
            if i + 1 < len(args):
                out.append(args[i + 1])
            return out
    files = [a for a in args if not a.startswith("-")]
    if files and (hd in ("source", ".") or files[0].startswith("<(")):
        out.append(files[0])
    return out


def _decode_to_interpreter(cmds: List[list]) -> bool:
    """One forward pass (B3R4: linear in the number of stages). `fed` is True
    while the current stage's stdin descends, through any stages of the same
    pipeline, from a decode/transform stage; such a stage that interprets
    stdin, or tees / redirects into a file the command runs, is the route."""
    run_files = None
    fed = False
    for hd, args, rd, op in cmds:
        if not hd:
            fed = False                  # a stage with no head (a group) ends the walk
            continue
        if _N_INTERP_ANY.match(hd) or hd in _N_SHELLS:
            for a in _code_words(hd, args):
                a = _ESCAPED_SUBST.sub("", a)    # \` and \$( are literal characters
                if ("$(" in a or "`" in a or "<(" in a) and _DEC_IN_SUBST.search(a):
                    return True
        if fed:
            if _reads_stdin_code(hd, args):
                return True
            if hd == "tee":
                if run_files is None:
                    run_files = _n_run_files(cmds)
                if any((a[2:] if a.startswith("./") else a) in run_files for a in args if not a.startswith("-")):
                    return True
        if not fed and _is_decoder(hd, args):
            fed = True
        if fed and rd:
            if run_files is None:
                run_files = _n_run_files(cmds)
            if any((t[2:] if t.startswith("./") else t) in run_files for t in rd):
                return True
        if op not in ("|", "|&"):
            fed = False
    return False


def _opaque_classes(c: str) -> List[str]:
    """B3R3: constructs whose reading here may differ from what sh executes,
    each its own H-UNCLASSIFIABLE class (fail closed): ANSI-C / locale
    quoting outside an assignment value; brace expansion or a ${..} operator
    at command position; a decode/transform stage whose output reaches an
    interpreter (any number of stages, a run file, or a substitution an
    interpreter runs); and a command over the normalisation cap that holds
    quoting or expansion syntax the extra reading would have resolved."""
    if len(c) > MAX_NORMALISE:
        return ["oversize-unnormalised"] if any(ch in c for ch in "'\"\\${") else []
    if not any(ch in c for ch in "$'\"{|`<>"):
        return []
    r = _shell_parse(c)
    if not r:
        return []
    out = set(r[2])
    if _decode_to_interpreter(r[1]):
        out.add("decode-to-interpreter")
    for inner in _payload_inners(c):
        ri = _shell_parse1(inner, 1) if len(inner) <= MAX_NORMALISE else None
        if ri:
            out |= ri[2]
            if _decode_to_interpreter(ri[1]):
                out.add("decode-to-interpreter")
    return sorted(out)


def _extra_readings(c: str) -> List[str]:
    """Texts classified in addition to the command itself, whose HIGH/TAMPER
    hits are added: the shell-normalised reading (B3R2), the variable
    variants of both readings (B3-5), and code piped or written into an
    interpreter (B3R2)."""
    if len(c) > MAX_NORMALISE or is_standalone_ledger_cli(c):
        return []
    n = _shell_normalise(c)
    out: List[str] = []
    if n is not None and n != c:
        out.append(n)
    for b in [c] + out[:1]:
        if "$" in b:
            out.extend(_var_variants(b))
    for b in [c] + out[:9]:
        out.extend(_piped_code(b))
        out.extend(_payload_inners(b))
    seen = {c}
    res = []
    for t in out:
        if t and t not in seen:
            seen.add(t)
            res.append(t)
    return res[:16]


_J_TOP = re.compile(r"[\\'\"`$()#<\n]")
_J_DQ = re.compile(r"[\\\"`$]")
_J_ANSI = re.compile(r"[\\']")
_J_WORD_END = set(" \t\n;&|()<>")


def _join_continuations(c: str, repl: str = "") -> str:
    """B3R4: POSIX 2.2.1 line continuation. A backslash-newline is removed
    where the backslash is unquoted or inside double quotes (also inside
    $( ) and backticks) and is not itself escaped; it is kept inside single
    quotes, $'..', a comment, and a heredoc body whose delimiter is quoted.
    `\\\\<nl>` is an escaped backslash followed by a real newline. Linear.
    repl replaces each removed pair ("  " keeps offsets for prepare())."""
    if "\\\n" not in c:
        return c
    out: List[str] = []
    n = len(c)
    i = last = 0
    stack: List[list] = [["top", 0]]         # contexts: top (depth of ( ) for $( ) bodies), dq, bt
    docs: List[Tuple[str, bool, bool]] = []  # pending heredocs: (delimiter, strip tabs, quoted)

    def flush(upto: int) -> None:
        out.append(c[last:upto])

    while i < n:
        kind = stack[-1][0]
        if kind == "dq":
            m = _J_DQ.search(c, i)
        else:
            m = _J_TOP.search(c, i)
        if m is None:
            break
        j = m.start()
        ch = c[j]
        if ch == "\\":
            if j + 1 < n and c[j + 1] == "\n":
                flush(j)
                out.append(repl)
                last = i = j + 2
            else:
                i = j + 2
            continue
        if kind == "dq":
            if ch == '"':
                stack.pop()
                i = j + 1
            elif ch == "`":
                stack.append(["bt", 0])
                i = j + 1
            elif c.startswith("$(", j):
                stack.append(["top", 1])
                i = j + 2
            else:
                i = j + 1
            continue
        # top-like contexts: top and bt
        if ch == "'":
            e = c.find("'", j + 1)
            i = n if e < 0 else e + 1
        elif ch == '"':
            stack.append(["dq", 0])
            i = j + 1
        elif ch == "`":
            if kind == "bt":
                stack.pop()
            else:
                stack.append(["bt", 0])
            i = j + 1
        elif ch == "$":
            if c.startswith("$'", j):
                k = j + 2
                while True:
                    a = _J_ANSI.search(c, k)
                    if a is None:
                        k = n
                        break
                    if c[a.start()] == "\\":
                        k = a.start() + 2
                        continue
                    k = a.start() + 1
                    break
                i = min(k, n)
            elif c.startswith("$(", j):
                stack.append(["top", 1])
                i = j + 2
            else:
                i = j + 1
        elif ch == "(":
            if stack[-1][1]:
                stack[-1][1] += 1
            i = j + 1
        elif ch == ")":
            if stack[-1][1]:
                stack[-1][1] -= 1
                if stack[-1][1] == 0 and len(stack) > 1:
                    stack.pop()
            i = j + 1
        elif ch == "#":
            if j == 0 or c[j - 1] in _J_WORD_END:
                e = c.find("\n", j)
                i = n if e < 0 else e      # the newline itself is processed next
            else:
                i = j + 1
        elif ch == "<":
            if c.startswith("<<", j) and not c.startswith("<<<", j):
                k = j + 2
                strip = k < n and c[k] == "-"
                k += 1 if strip else 0
                while k < n and c[k] in " \t":
                    k += 1
                w0 = k
                while k < n and c[k] not in " \t\n;&|()<>":
                    q = c[k]
                    if q in "'\"":
                        e = c.find(q, k + 1)
                        k = n if e < 0 else e + 1
                    elif q == "\\":
                        k += 2
                    else:
                        k += 1
                word = c[w0:min(k, n)]
                if word:
                    quoted = any(q in word for q in "'\"\\")
                    docs.append((word.replace("'", "").replace('"', "").replace("\\", ""), strip, quoted))
                i = min(k, n)
            else:
                i = j + 1
        else:                                # newline
            i = j + 1
            for delim, strip, quoted in docs:
                # body lines up to and including the delimiter line
                while i < n:
                    e = c.find("\n", i)
                    e = n if e < 0 else e
                    line = c[i:e]
                    if (line.lstrip("\t") if strip else line) == delim:
                        i = e + 1 if e < n else n
                        break
                    if not quoted:
                        k = i
                        while True:      # continuation inside an unquoted body
                            b = c.find("\\", k, e + 1)
                            if b < 0:
                                break
                            if b + 1 == e and e < n:
                                flush(b)
                                out.append(repl)
                                last = b + 2
                                # the joined line continues on the next physical line
                                e2 = c.find("\n", b + 2)
                                e = n if e2 < 0 else e2
                                k = b + 2
                                continue
                            k = b + 2
                    i = e + 1 if e < n else n
            docs = []
    flush(n)
    return "".join(out)


def _classify_bash(cmd: str, cwd: str, base_host: str = "local", expand: bool = True) -> List[Hit]:
    """B3R3: backslash-newline is removed before anything reads the command
    (POSIX 2.2.1, `ch\\<nl>mod` is chmod; B3R4: only where sh removes it), and constructs the readings cannot
    model the way sh executes them are H-UNCLASSIFIABLE (fail closed)."""
    c = _join_continuations(cmd)
    hits = _classify_bash_r(c, cwd, base_host, expand)
    if not expand:
        return hits
    ops = _opaque_classes(c)
    if not ops:
        return hits
    return _dedupe_hits(hits + [unclassifiable_hit(x) for x in ops])


def _classify_bash_r(cmd: str, cwd: str, base_host: str = "local", expand: bool = True) -> List[Hit]:
    hits = _classify_bash1(cmd, cwd, base_host)
    c = cmd
    if not expand or len(c) > MAX_NORMALISE or any(h.level == "tamper" for h in hits):
        return hits
    seen = {h.trigger_id for h in hits if h.level in ("high", "tamper")}
    extra: List[Hit] = []
    for t in _extra_readings(c):                 # B3-5 variants + B3R2 normalised/piped readings
        try:
            more = _classify_bash1(t, cwd, base_host)
        except Unclassifiable:
            continue
        for h in more:
            if h.level in ("high", "tamper") and h.trigger_id not in seen:
                seen.add(h.trigger_id)
                extra.append(h)
    if not extra:
        return hits
    if any(h.level == "tamper" for h in extra):
        return [h for h in extra if h.level == "tamper"]
    return _dedupe_hits([h for h in hits if h.level != "broad"] + extra + [h for h in hits if h.level == "broad"])


def _classify_bash1(cmd: str, cwd: str, base_host: str = "local") -> List[Hit]:
    _WORDS_AT_CACHE[0] = None                                  # B3R4: the window budget is per reading
    c = _join_continuations(cmd)
    if not c.strip():                                          # step 1
        return []
    if is_standalone_ledger_cli(c):                            # step 2
        return []
    P = prepare(c, base_host)                                  # step 4 (scan text)
    # Step 3 (approved departure 3): on the scan text, so quoted prose in data
    # segments is not flagged; the command with only data-heredoc bodies blanked
    # (quotes intact) is also checked when it writes via > / >> / tee.
    cbm = _splice(P.cb, P.amask, True, " ") if P.amask else P.cb   # Builder-3: read-only args blanked
    # Builder-3 (L, P): Python run by the command is judged by its AST, so its
    # string literals are not keyword sites.
    pyr = _parsed_py_ranges(P) if "python" in P.c else []
    s_k, cbm_k = P.s, cbm
    if pyr:
        spans = _py_judged_spans(P)
        s_k, cbm_k = _splice(P.s, spans, True, " "), _splice(cbm, spans, True, " ")
    if _tamper_keyword_hit(s_k, cbm_k) or any(loc and _py_ledger_hit(t, _range_code(P, a, b)) for a, b, t, loc in pyr):
        if not all_segments_read_only(P.s):
            return [Hit("tamper", "TAMPER", LABELS["TAMPER"], ["cmd:local:tamper:" + sha12_ws(c)])]
    return _dedupe(_bash_hits(P, cwd))


# ---------------------------------------------------------------------------
# T4: Bash HIGH families (§2.6), labels and dependent-search HINTS (§6.2.1)
# ---------------------------------------------------------------------------

LABELS.update({
    "H-LAUNCHCTL": "launchctl bootout/unload/disable/remove/kill",
    "H-SYSTEMCTL": "systemctl stop/disable/mask/kill/isolate",
    "H-SERVICE": "service <name> stop",
    "H-PM2": "pm2 stop/delete/kill",
    "H-KILL-DAEMON": "kills a system daemon",
    "H-CRONTAB": "replaces, edits or removes a crontab",
    "B-SCRIPT-ACCOUNT": "writes a script that creates, deletes or changes an account (BROAD: demoted from S:H-ACCOUNT, T12)",
    "B-SCRIPT-CONFIG-MVRM": "writes a script that moves, removes or truncates a config file (BROAD: demoted from S:H-CONFIG-MVRM, T12)",
    "H-DOCKER": "docker stop/rm/kill/pause/rename, network rm/disconnect or container/system prune on a "
                "long-lived container",
    "B-DOCKER-STOP": "docker stop/rm/kill/pause/rename or network rm/disconnect on a throwaway name (BROAD, T12)",
    "H-COMPOSE": "docker compose down/stop/rm/kill/pause or a recreating up",
    "H-FIREWALL": "changes firewall rules or bans (csf/iptables/nft/ipset/fail2ban/ufw)",
    "H-ACCOUNT": "creates, changes or deletes a user account or group",
    "H-PERMS": "changes ownership or permissions of a protected path",
    "H-HTTP": "sends a PATCH/DELETE or a status/archive change over HTTP",
    "H-NETBIRD": "takes NetBird down or changes its service",
    "H-KEYCHAIN": "deletes or overwrites a keychain item",
    "H-SSHCOPYID": "installs an SSH key into a remote authorized_keys",
    "H-MCP-INFRA": "changes infrastructure through an MCP tool",
    "B-PERMS": "changes permissions of a non-protected path",
})

_HINT_SSH = ("other hosts' `~/.ssh/config` and `authorized_keys` that reference this key or user; "
             "launchd/cron jobs and scripts that ssh with this key (`grep -rn '<key or user>' ~/Library/LaunchAgents "
             "~/.ssh ~/.claude/scripts`)")
_HINT_SVC = ("services/sites that connect to this unit or process (ports from `ss -ltnp`/`lsof -i`), monitors and "
             "alerts (Wazuh, uptime checks), dependent units (`systemctl list-dependencies --reverse <unit>`)")
_HINT_LAUNCHD = ("what this job feeds: world-state loops (`world_state.py get`), notifications, reports, digests and "
                 "other jobs that read its output; `grep -rn '<label>' ~/.claude/scripts ~/Library/LaunchAgents`")
_HINT_CRON = ("each job in the crontab before vs after (`crontab -l`), and what consumes each job's output "
              "(reports, backups, sync)")
_HINT_DOCKER = ("containers on the same network (`docker network inspect`), services with `depends_on` this one, "
                "host apps using its published ports, volumes and data it holds, n8n workflows calling it")
_HINT_FW = ("admin IPs and NetBird mesh peers that must keep access, fail2ban jails (`fail2ban-client status` — "
            "every jail), monitoring sources, mail/web clients of this host")
_HINT_PERMS = ("every process and user that reads or executes this path (`grep -rn '<path>'` in scripts, plists "
               "and unit files)")
_HINT_CRED = ("every service/container/script that loads this file or credential (`grep -rn '<filename or var name>'` "
              "in compose files, plists and scripts), and other hosts holding a copy")

HINTS: Dict[str, str] = {
    "H-FILE-SSH": _HINT_SSH, "H-SSHCOPYID": _HINT_SSH,
    "H-FILE-CLAUDECFG": ("every hook and env var other gates rely on; headless runs reading the same "
                         "settings; plugins enabled there; sessions on other hosts if synced"),
    "H-LAUNCHCTL": _HINT_LAUNCHD, "H-FILE-LAUNCHD": _HINT_LAUNCHD,
    "H-SYSTEMCTL": _HINT_SVC, "H-SERVICE": _HINT_SVC, "H-FILE-SYSTEMD": _HINT_SVC, "H-KILL-DAEMON": _HINT_SVC,
    "H-PM2": _HINT_SVC,
    "H-CRONTAB": _HINT_CRON, "H-FILE-CRON": _HINT_CRON,
    "H-DOCKER": _HINT_DOCKER, "H-COMPOSE": _HINT_DOCKER,
    "H-FIREWALL": _HINT_FW, "H-FILE-FIREWALL": _HINT_FW,
    "H-ACCOUNT": ("ssh keys and `authorized_keys` for this user, launchd/cron jobs "
                  "running as it, file ownership under its home, sudoers entries"),
    "H-PERMS": _HINT_PERMS, "H-FILE-SYSTEM": _HINT_PERMS,
    "H-FILE-OPERATOR": ("every service, job and script that reads, sources or runs this file (`grep -rn "
                        "'<basename>'` in scripts, unit files, plists and crontabs), and why the estate config "
                        "lists it"),
    "H-FILE-DOTENV": _HINT_CRED, "H-FILE-CRED": _HINT_CRED, "H-KEYCHAIN": _HINT_CRED,
    "H-HTTP": ("agents, routines, issues, projects and environments that reference this resource id (`grep` the id "
               "in the service's API listings), schedules that run against it, n8n workflows calling it"),
    "H-MCP-INFRA": ("DNS records/domains, VMs, firewalls or workflows that reference the object, sites hosted on it, "
                    "monitors pointing at it"),
    "H-NETBIRD": ("peers and routes that reach this host through the mesh, policies (`admin-ssh` one-way), "
                  "automation that ssh's over 100.64.x.x"),
    "H-CONFIG-MVRM": ("every service, script or client that reads this config path (`grep -rn '<basename>'`), and "
                      "the process that must reload it"),
    # obs-1: the deny message prints a hint for every HIGH id, this one included
    "H-UNCLASSIFIABLE": ("read the command and list every service, job, key or config it would change; then search "
                         "for each of those as you would for a classified change"),
}


def hint_for(trigger_id: str) -> Optional[str]:
    """S:<id> and M:<id> reuse the hint of <id> (§16 H-5, M-4)."""
    tid = trigger_id
    if tid[:2] in ("S:", "M:"):
        tid = tid[2:]
    return HINTS.get(tid)


DAEMONS = ["sshd", "nginx", "httpd", "dockerd", "docker", "ollama", "postgresql", "postgres", "mysqld",
           "pdns_server", "pdns", "named", "exim", "dovecot", "fail2ban-server", "fail2ban", "wazuh-agentd",
           "wazuh", "netbird"]
_D = "|".join(re.escape(d) for d in DAEMONS)

BASH_REGEX.update({
    "H-LAUNCHCTL": r"\blaunchctl" + SEP + OPTS + r"(bootout|unload|disable|remove|kill)\b",
    "H-SYSTEMCTL": r"\bsystemctl" + SEP + LOPTS + r"(stop|disable|mask|kill|isolate)\b",
    "H-SERVICE": r"\bservice" + SEP + r"(?!-)([A-Za-z0-9@._-]+)" + SEP + r"stop\b",
    "H-PM2": r"\bpm2" + SEP + r"(stop|delete|kill)\b",
    "H-KILL-DAEMON-A": r"\b(pkill|killall)\b" + GAP + r"(?<![\w-])(" + _D + r")(?![\w-])",
    # G1: kill whose PID comes from a command substitution; the
    # substitution's own text (pgrep, pidof, ps, lsof, grep, cat <pidfile>, ...)
    # decides the target (_fam_kill_daemon)
    "H-KILL-DAEMON-B": r"\bkill\b" + GAP + r"(?:\$\(|`)",
    # G1: pkill -F <pidfile>: the target is the pidfile basename
    "H-PKILL-PIDFILE": r"\bpkill\b" + GAP + r"(?<!\S)-[A-Za-z]*F[ \t]*([^\s)`'\"<>|;&]+)",
    "H-DOCKER": r"\bdocker" + SEP + r"(?:container" + SEP + r")?(stop|rm|kill|pause|rename)\b",
    "H-DOCKER-NET": r"\bdocker" + SEP + r"network" + SEP + r"(rm|disconnect)\b",
    "H-DOCKER-PRUNE": r"\bdocker" + SEP + r"(container|system)" + SEP + r"prune\b",
    "H-COMPOSE": r"\bdocker[\s-]compose\b" + GAP + r"[ \t](down|stop|rm|kill|pause)(?![\w-])",
    "H-COMPOSE-UP": (r"\bdocker[\s-]compose\b" + GAP + r"[ \t]up\b" + GAP +
                     r"(?<!\S)(--remove-orphans|--force-recreate|-V|--renew-anon-volumes)(?!\S)"),
    "H-IPTABLES": (r"\b(ip6?tables)(?:-legacy|-nft)?" + SEP + r"(?:[^\n;&|]{0,400}\s)?(-[AIDRFXPNEZ]\b|--(append|insert|delete|"
                   r"replace|flush|delete-chain|policy|new-chain|rename-chain|zero)\b)"),
    "H-IPTABLES-RESTORE": r"\b(ip6?tables)(?:-legacy|-nft)?-restore\b",
    "H-NFT": r"\bnft" + SEP + OPTS + r"(add|delete|flush|insert|replace|destroy|create|rename|reset|-f|--file|-i|--interactive)\b",
    "H-IPSET": r"\bipset" + SEP + OPTS + r"(add|del|destroy|flush|create|swap|restore|rename|-[ADXFNR])\b",
    "H-FAIL2BAN": r"\bfail2ban-client" + SEP + OPTS + r"(set|unban|ban|stop|reload|restart|start|add|-i|--interactive)\b",
    "H-UFW": (r"\bufw" + SEP + OPTS + r"(allow|deny|reject|limit|delete|insert|disable|enable|reset|reload|"
              r"default|route)\b"),
    "H-DSCL": r"\bdscl" + SEP + r"[^\s'\",\[\]]+" + SEP + r"-(create|delete|append|merge|change|passwd)\b",
    # G3: the same with options first (-u user -P pw, -f <node file>, -raw, -plist)
    "H-DSCL-OPT": (r"\bdscl(?:[ \t]+-(?:[uPf][ \t]+[^\s;&|<>()]+|[A-Za-z]+)){1,6}[ \t]+(?!-)[^\s;&|<>()'\"]+"
                   r"[ \t]+-(create|delete|append|merge|change|passwd)\b"),
    "H-SYSADMINCTL": r"\bsysadminctl\b" + GAP + r"-(addUser|deleteUser|resetPasswordFor|secureTokenOn|secureTokenOff)\b",
    "H-USERCMD": (r"(?<![\w/.-])(useradd|userdel|usermod|groupadd|groupdel|groupmod|gpasswd|chpasswd|adduser|"
                  r"deluser|passwd|chsh)(?![\w.=/-])"),
    "H-DSEDITGROUP": r"\bdseditgroup\b" + GAP + r"-o" + SEP + r"(edit|delete|create)\b",
    "H-PWPOLICY": r"\bpwpolicy\b" + GAP + r"-(setpolicy|setaccountpolicies|disableuser)\b",
    "H-NETBIRD": r"\bnetbird" + SEP + r"(down|logout|deregister|service" + SEP + r"(stop|uninstall|reconfigure))\b",
    "H-KEYCHAIN": (r"\bsecurity" + SEP + r"(delete-(generic|internet)-password|delete-certificate|delete-identity|"
                   r"delete-keychain|set-key-partition-list)\b"),
    "H-KEYCHAIN-U": r"\bsecurity" + SEP + r"add-(generic|internet)-password\b" + GAP + r"[ \t]-U\b",
    # Builder-1c: stdin-fed interactive modes (commands read from a pipe or file)
    "H-KEYCHAIN-I": r"\bsecurity(?:[ \t]+-[hlqv]+){0,6}[ \t]+-[hlqv]*[ip][a-z]*(?![\w-])",
    "H-KEYCHAIN-BARE": r"\bsecurity(?:[ \t]+-[hlqv]+){0,6}[ \t]*(?=$|[;&|\n<)])",
    # G3: -f <node file> takes a value like -u/-P
    "H-DSCL-STDIN": (r"\bdscl(?:[ \t]+-[uPf][ \t]+[^\s;&|<>()]+|[ \t]+-[A-Za-z]+){0,6}"
                     r"(?:[ \t]+(?!-)[^\s;&|<>()'\"]+)?[ \t]*(?=$|[;&|\n<)])"),
    "H-LAUNCHCTL-STDIN": r"\blaunchctl[ \t]*(?=$|[;&|\n<)])",
    "SCRIPT-API": (r"open\([^)]{0,400}['\"](w|a|r\+|wb|ab|w\+)['\"]|\.write_(text|bytes)\(|"
                   r"os\.(replace|rename|remove|unlink|chmod|chown)\(|shutil\.(move|copy\w*|rmtree)\(|"
                   r"\.(unlink|rename|replace|chmod)\("),
    "PY-GOV-API": r"(os\.(rename|replace|remove|unlink|rmdir)|shutil\.(move|rmtree))\(\s*(['\"])([^'\"\n]{1,400})\4",
    "PY-GOV-PATH": r"Path\(\s*(['\"])([^'\"\n]{1,400})\1\s*\)\s*\.(rename|replace|unlink|rmdir)\(",
})
BASH_REGEX_FLAGS.update({"H-USERCMD": 0})

_SIG_RE = re.compile(r"^(?:SIG)?[A-Z]+[0-9]*$|^-?\d+$")
_UNIT_SUFFIX = re.compile(r"\.(service|socket|timer|target|mount|automount|path|slice|scope|device|swap)$")
_LABEL_OK = re.compile(r"^[A-Za-z0-9_.@-]+$")


MAX_FAMILY_MATCHES = 128


def _capped(it, limit: int = MAX_FAMILY_MATCHES):
    """Yield at most `limit` items; more means the command is not classifiable
    in bounded time, so raise and let the caller fail closed (§16 H-8)."""
    n = 0
    for x in it:
        n += 1
        if n > limit:
            raise Unclassifiable("more than %d matches of one trigger family" % limit)
        yield x


def _seg_end(s: str, pos: int) -> int:
    m = _SEG_END_RE.search(s, pos)
    return m.start() if m else len(s)


def _cmd_target(P: Prepared, host: str, tid: str) -> str:
    return ("cmd:%s:%s:%s" % (host, tid, sha12_ws(P.c))).lower()


def _mk(tid: str, targets: List[str], pos: int, level: str = "high") -> Tuple[Hit, int]:
    return (Hit(level, tid, LABELS.get(tid, tid), [t.lower() for t in targets]), pos)


def _opt_args(args: List[str], value_opts: Tuple[str, ...] = ()) -> List[str]:
    """Non-option arguments, skipping the values of options in value_opts."""
    out: List[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in ("<", ">"):
            break
        if a.startswith("-") and len(a) > 1:
            if a in value_opts:
                skip = True
            continue
        if a:
            out.append(a)
    return out


def _launchd_label(a: str) -> Optional[str]:
    m = re.match(r"^(?:gui|user|pid)/\d+/(.+)$", a)
    if m:
        return m.group(1)
    m = re.match(r"^system/(.+)$", a)
    if m:
        return m.group(1)
    if re.match(r"^(?:gui|user|pid)/\d+/?$", a) or a in ("system", "system/"):
        return None
    if a.endswith(".plist"):
        return os.path.basename(a)[:-len(".plist")] or None
    return a if _LABEL_OK.match(a) else None


def _fam_launchctl(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "launchctl" not in P.low:
        return out
    for m in _capped(rx("H-LAUNCHCTL").finditer(P.s)):
        host, _u = _host_user(P, m.start())
        args = simple_args(P.s, m.end(), len(P.s))
        labels: List[str] = []
        sig_skipped = m.group(1) != "kill"
        for a in args:
            if a.startswith("-"):
                continue
            if not sig_skipped and _SIG_RE.match(a):
                sig_skipped = True
                continue
            lab = _launchd_label(a)
            if lab:
                labels.append(lab)
        tg = ["launchd:%s:%s" % (host, x) for x in labels] or [_cmd_target(P, host, "H-LAUNCHCTL")]
        out.append(_mk("H-LAUNCHCTL", tg, m.start()))
    # Builder-1c: a bare launchctl reads subcommands from stdin
    for m in _capped(rx("H-LAUNCHCTL-STDIN").finditer(P.s)):
        if _name_is_data(P, m.start()):
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-LAUNCHCTL", [_cmd_target(P, host, "H-LAUNCHCTL")], m.start()))
    return out


def _fam_systemctl(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "systemctl" not in P.low:
        return out
    for m in _capped(rx("H-SYSTEMCTL").finditer(P.s)):
        host, _u = _host_user(P, m.start())
        units = _opt_args(simple_args(P.s, m.end(), len(P.s)), ("-s", "--signal", "--kill-whom", "--kill-who",
                                                                  "-H", "--host", "-M", "--machine"))
        tg = ["systemd:%s:%s" % (host, u if _UNIT_SUFFIX.search(u) else u + ".service") for u in units]
        out.append(_mk("H-SYSTEMCTL", tg or [_cmd_target(P, host, "H-SYSTEMCTL")], m.start()))
    return out


def _fam_service(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "service" not in P.low:
        return out
    for m in _capped(rx("H-SERVICE").finditer(P.s)):
        host, _u = _host_user(P, m.start())
        name = m.group(1)
        out.append(_mk("H-SERVICE", ["systemd:%s:%s" % (host, name if _UNIT_SUFFIX.search(name)
                                                        else name + ".service")], m.start()))
    return out


def _fam_pm2(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "pm2" not in P.low:
        return out
    for m in _capped(rx("H-PM2").finditer(P.s)):
        host, _u = _host_user(P, m.start())
        if m.group(1) == "kill":
            name = "all"
        else:
            rest = _opt_args(simple_args(P.s, m.end(), len(P.s)))
            name = rest[0] if rest else "all"
        out.append(_mk("H-PM2", ["pm2:%s:%s" % (host, name)], m.start()))
    return out


_DAEMON_RX = re.compile(r"(?<![\w-])(" + _D + r")(?![\w-])")
_PGREP_RX = re.compile(r"(?<![\w-])(pgrep|pidof)(?![\w-])")
_KILL_WORD = re.compile(r"(?<![\w-])kill(?![\w-])")


# Builder-3 (AD): `pkill -f PATTERN` matches full command lines. A pattern
# that names the daemon's CLI followed by a client subcommand (`docker build
# ...`, `ollama pull x`) or by `.*<literal>` matches one client invocation,
# not the daemon. The daemon's own forms (`ollama serve`, `dockerd`, a bare
# name, an option after the name) keep H-KILL-DAEMON.
_PKILL_FULL = re.compile(r"(?:^|\s)(?:-[A-Za-z0-9]*f[A-Za-z0-9]*|--full)(?=\s)")
_PKILL_CLIENT_REST = re.compile(r"^(?:[ \t]+([a-z][\w-]*)|\.\*([A-Za-z0-9_][\w.-]{2,}))")
_DAEMON_SUBCOMMANDS = {"serve", "server", "daemon", "dockerd", "containerd", "agent", "start", "run-daemon"}


def _pkill_client_pattern(s: str, m: "re.Match") -> bool:
    if not _PKILL_FULL.search(s, m.end(1), m.start(2)):
        return False
    q = s[m.start(2) - 1] if m.start(2) > 0 else ""
    if q not in "'\"":
        return False                             # an unquoted pattern ends at the name
    end = s.find(q, m.end(2))
    if end == -1:
        return False
    r = _PKILL_CLIENT_REST.match(s[m.end(2):end])
    if not r:
        return False
    word = r.group(1)
    return word is None or word not in _DAEMON_SUBCOMMANDS


# G1 / [CISO-8d1dd00]: only signal 0 is a probe (it tests that the process
# exists). The sigspec is the FIRST word after the head: bash takes only that,
# and BSD pkill parses a signal only from argv[1], so `kill -TERM -0 $(...)`
# still signals (the -0 is a PID). kill: -0, -SIG0, -s 0. pkill: -0, -SIG0
# only (pkill -s 0 restricts to this session and still kills; pkill -l is long
# output and -L locks the -F pidfile, both still kill). killall -l only lists
# signal names. --signal 0 is not a probe (fail closed).
_KILL_PROBE = re.compile(r"[ \t]+(?:-0|-SIG0|-s[ \t]*0)(?!\S)")
_PKILL_PROBE = re.compile(r"[ \t]+(?:-0|-SIG0)(?!\S)")
_KILLALL_LIST = re.compile(r"(?<!\S)-l(?!\S)")


def _kill_probe_only(s: str, head: int, end: int) -> bool:
    """True when the kill/pkill/killall at ``head`` sends no signal."""
    if s.startswith("pkill", head):
        return _PKILL_PROBE.match(s, head + 5) is not None
    if s.startswith("killall", head):
        return (_PKILL_PROBE.match(s, head + 7) is not None
                or _KILLALL_LIST.search(s, head + 7, end) is not None)
    return s.startswith("kill", head) and _KILL_PROBE.match(s, head + 4) is not None


def _subst_end(text: str, a: int, backtick: bool) -> int:
    """G1: end of the command substitution whose body starts at ``a``: the
    closing `)` (or backtick) outside quotes and nested $( ), at most 4096
    chars on."""
    depth, q, i, n = 0, "", a, min(len(text), a + 4096)
    while i < n:
        c = text[i]
        if q:
            if c == q:
                q = ""
            elif c == "\\" and q == '"':
                i += 1
        elif c in "'\"":
            q = c
        elif c == "\\":
            i += 1
        elif backtick:
            if c == "`":
                return i
        elif c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return i
            depth -= 1
        i += 1
    return n


_PIDFILE_TOK = re.compile(r"(?<![^\s'\"<])([^\s)`'\"<>|;&]+\.pid)(?![\w.-])")


def _daemon_names(text: str, a: int, b: int) -> List[str]:
    names: List[str] = []
    for d in _DAEMON_RX.finditer(text, a, b):
        if d.group(1) not in names:
            names.append(d.group(1))
        if len(names) > 32:
            break
    return names


# [CISO-8d1dd00] perf: at most this many pidfile tokens per substitution get
# the scratch-path exemption (realpath). Tokens past the cap are named without
# it (fail closed); each token is resolved once per classify (memo).
_PIDFILE_CAP = 8
# ... and the kill $(...) bodies scanned in one command total at most this many
# chars; more (unclosed, overlapping substitutions) is H-UNCLASSIFIABLE.
_KILL_SCAN_BUDGET = 16384


def _pidfile_process(token: str, host: str, R: "_Resolver", exempt_scratch: bool = True) -> Optional[str]:
    """G1: the process a pidfile names (its basename without .pid). A pidfile
    naming a daemon always counts. Any other pidfile counts only as a literal
    absolute (or ~) path outside scratch: a relative or variable path
    ($S/app.pid, harness.pid after cd) or a scratch one is the agent's own
    background job (r30 rescore: 10 of 10 such hits were the agent's jobs)."""
    pid = token.strip("'\"")
    base = os.path.basename(pid)
    proc = base[:-4] if base.endswith(".pid") else base
    if not proc:
        return None
    if _DAEMON_RX.search(proc):
        return proc
    if _EXPANDS.search(pid) or not (pid.startswith("/") or pid.startswith("~")):
        return None
    if exempt_scratch and host == "local" and is_scratch(_realpath(resolve_path(pid, "local", None, R.cwd))):
        return None
    return proc


def _fam_kill_daemon(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "kill" not in P.low:
        return out
    memo: Dict[Tuple[str, str, bool], Optional[str]] = {}
    scanned = 0

    def pidproc(tok: str, host: str, n: int) -> Optional[str]:
        k = (tok, host, n < _PIDFILE_CAP)
        if k not in memo:
            memo[k] = _pidfile_process(tok, host, R, k[2])
        return memo[k]

    for m in _capped(rx("H-KILL-DAEMON-A").finditer(P.s)):
        if _kill_probe_only(P.s, m.start(1), m.start(2)):
            continue                             # G1: pkill -0 only tests
        if _pkill_client_pattern(P.s, m):
            continue                             # Builder-3 (AD): pkill -f "docker build ..." is a client
        host, _u = _host_user(P, m.start())
        names = _daemon_names(P.s, m.start(2), _seg_end(P.s, m.start()))
        out.append(_mk("H-KILL-DAEMON", ["process:%s:%s" % (host, n) for n in names], m.start()))
    # G1: kill $(<lookup>) / kill `<lookup>`. The lookup's arguments are read from
    # P.cb, because P.s blanks the arguments of read-only heads (grep nginx, cat
    # /run/x.pid). A daemon named there is the target; else a pidfile names it.
    for m in _capped(rx("H-KILL-DAEMON-B").finditer(P.s)):
        if _kill_probe_only(P.s, m.start(), m.end()):
            continue                             # G1: kill -0 / kill -s 0 only test
        a = m.end()
        b = _subst_end(P.cb, a, P.cb[m.end() - 1] == "`")
        scanned += b - a
        if scanned > _KILL_SCAN_BUDGET:          # [CISO-8d1dd00] perf: overlapping unclosed $( floods
            raise Unclassifiable("kill substitutions span more than %d chars" % _KILL_SCAN_BUDGET)
        host, _u = _host_user(P, m.start())
        procs = _daemon_names(P.cb, a, b)
        if not procs:
            for i, pm in enumerate(_PIDFILE_TOK.finditer(P.cb, a, b)):
                proc = pidproc(pm.group(1), host, i)
                if proc and proc not in procs:
                    procs.append(proc)
                    if len(procs) >= 33:
                        break
        if procs:
            out.append(_mk("H-KILL-DAEMON", ["process:%s:%s" % (host, n) for n in procs[:33]], m.start()))
    if "pkill" in P.low:
        for m in _capped(rx("H-PKILL-PIDFILE").finditer(P.s)):
            if _kill_probe_only(P.s, m.start(), m.start(1)):
                continue
            host, _u = _host_user(P, m.start())
            proc = pidproc(m.group(1), host, 0)
            if proc:
                out.append(_mk("H-KILL-DAEMON", ["process:%s:%s" % (host, proc)], m.start()))
    # Builder-1c: pgrep/pidof piped into kill (pgrep sshd | xargs kill)
    if "pgrep" in P.low or "pidof" in P.low:
        for i, g in enumerate(P.segs):
            pm = _PGREP_RX.search(P.s, g.start, g.end)
            if not pm:
                continue
            chain = _piped_chain(P.segs, i)
            if not any(_KILL_WORD.search(P.s, P.segs[j].start, P.segs[j].end) for j in chain):
                continue
            names = []
            for d in _DAEMON_RX.finditer(P.s, pm.end(), g.end):
                if d.group(1) not in names:
                    names.append(d.group(1))
                if len(names) > 32:
                    break
            if names:
                host, _u = _host_user(P, pm.start())
                out.append(_mk("H-KILL-DAEMON", ["process:%s:%s" % (host, n) for n in names], pm.start()))
    return out


_CRONTAB_LIT = re.compile(r"crontab(?=[\s'\"<>;&|)]|$)")
CRONTAB_NONMUTATING_FLAGS = set("lTVh")
_BIN_PATH = re.compile(r"^/(?:usr/)?(?:local/)?s?bin/")


def _command_words(P: Prepared, lit: "re.Pattern", word: str, bin_only: bool = True):
    """Positions of `word` used as a command word (bare, or an absolute bin path)."""
    for m in _capped(lit.finditer(P.s)):
        st = _command_word_start(P.s, m.start())
        if st is None:
            continue
        if st != m.start() and bin_only and not _BIN_PATH.match(P.s[st:m.start()]):
            continue
        yield st, m.end()


# Builder-3 (AD): inside an ssh payload the inner echo/printf strings are not
# masked as data (only top-level segments are). A word inside a double-quoted
# echo/printf argument is printed, unless the string substitutes a command or
# the echo is piped (into a shell, possibly): both stay fail-closed.
_ECHO_STR_OPEN = re.compile(r"(?:^|[;&|\n'(`{])[ \t]*(?:echo|printf)(?:[ \t]+-[A-Za-z]+)*[ \t]+\"([^\"\n]*)$", re.M)


def _in_echo_banner(s: str, st: int) -> bool:
    ls = max(s.rfind("\n", 0, st) + 1, st - 512)
    m = _ECHO_STR_OPEN.search(s, ls, st) if '"' in s[ls:st] else None
    if not m:
        return False
    if "$(" in m.group(1) or "`" in m.group(1):
        return False
    close = s.find('"', st)
    if close == -1 or close - st > 512 or "$(" in s[st:close] or "`" in s[st:close] or "\n" in s[st:close]:
        return False
    rest = re.match(r"[^;&|\n]*(\|\|?|&&|;|\n|&|$)", s[close + 1:close + 513])
    if not rest or rest.group(1) == "|":
        return False
    # Gemini B3-4: the echo's output reaches an interpreter by another route:
    # a process substitution (bash/sh/source/. <(echo ...)), or a redirect to
    # a file this command then runs or sources.
    opens = [k for k in (m2.start() for m2 in _PROC_SUB_OPEN.finditer(s, max(0, st - 4096), st))]
    for k in opens:
        if _cmdsub_close_at(s, k + 2) > st:
            return False
    rd = re.search(r">>?[ \t]*[\"']?([^\s\"';&|<>()]+)", rest.group(0))
    return not (rd and _runs_file(s, rd.group(1)))


_PROC_SUB_OPEN = re.compile(r"[<>]\(")


def _cmdsub_close_at(s: str, i: int) -> int:
    """Index of the ")" closing a ( that opened just before i (fresh quoting
    inside), or len(s) when it does not close."""
    depth, q, j = 1, "", i
    end = min(len(s), i + 8192)
    while j < end:
        ch = s[j]
        if q == "'":
            if ch == "'":
                q = ""
        elif ch == "\\":
            j += 2
            continue
        elif q == '"':
            if ch == '"':
                q = ""
        elif ch in "'\"":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(s)


def _fam_crontab(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "crontab" not in P.low:
        return out
    for st, end in _command_words(P, _CRONTAB_LIT, "crontab"):
        if _in_echo_banner(P.s, st):
            continue                             # Builder-3 (AD): echo "=== crontab refs ===" in a payload
        host, _u = _host_user(P, st)
        toks = words_at(P.s, end, len(P.s))
        flags = set()
        user = None
        file_arg = False
        i = 0
        while i < len(toks):
            t = toks[i]
            if t in ("<", ">"):
                break
            if t == "-u" and i + 1 < len(toks):
                user = toks[i + 1]
                i += 2
                continue
            if t.startswith("-") and t != "-":
                flags.update(t[1:])
            elif t:
                file_arg = True
            i += 1
        mutating = "r" in flags or "e" in flags or (file_arg and "l" not in flags)
        if not mutating and not (flags & CRONTAB_NONMUTATING_FLAGS) and not _name_is_data(P, st):
            mutating = True   # Builder-1c (Gemini G2): no file argument -> reads stdin and replaces
        if mutating:
            out.append(_mk("H-CRONTAB", ["cron:%s:%s" % (host, user or "self")], st))
    return out


# H-DOCKER ("block named long-lived only"; most docker stop/rm targets in the T12
# replay were throwaway test containers). HIGH when
# the target looks persistent, BROAD B-DOCKER-STOP otherwise. Persistent:
#  (a)/(e) a compose container name <project>-<service>-<n> / <project>_<service>_<n>
#  (b)/(c) a --restart policy other than "no" in the same command (docker run, docker update)
#  (d) an unknown target: $( ), backticks, $VAR, a glob, no name, or xargs-fed (fail closed)
#  (f) docker container prune / docker system prune
#  A 12-64 hex container id is BROAD: ids are what docker run -d prints for a
#  container the session just made, long-lived containers are addressed by
#  name, and both hex ids in the 30-day replay were throwaway or unknown test
#  containers. A compose replica index is 1-3 digits (a timestamp suffix is a
#  throwaway name). A literal containing $$ (the shell's PID) is the command's own.
_COMPOSE_CONTAINER = re.compile(r"^[A-Za-z0-9][\w.-]*[-_][\w.-]+[-_]\d{1,3}$")
_RESTART_POLICY = re.compile(r"--restart(?:=|[ \t]+)['\"]?([A-Za-z][\w:-]*)")
_UNKNOWN_NAME = re.compile(r"[$`*?\[{]")


def _docker_persistent(name: str, restart: bool) -> bool:
    return restart or not name or bool(_UNKNOWN_NAME.search(name)) or bool(_COMPOSE_CONTAINER.match(name))


_DOCKER_VAR = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")
_DOCKER_MAKES = re.compile(r"^docker[ \t]+(?:container[ \t]+)?(?:run|create)\b")


def _docker_var_target(P: Prepared, name: str, pos: int) -> Optional[Tuple[str, bool]]:
    """A $VAR target the command assigns exactly once, before pos: (literal
    name, False), or (name, True) when the value is a container this command
    makes with docker run/create. Anything else is unknown (None)."""
    m = _DOCKER_VAR.match(name)
    if not m:
        return None
    vals = [(a.start(), _assign_value(P.c, a.end())) for a in _ASSIGN_AT.finditer(P.c) if a.group(1) == m.group(1)]
    if len(vals) != 1 or vals[0][0] > pos:
        return None
    v = vals[0][1]
    if v.startswith("$(") and v.endswith(")"):
        inner = v[2:-1].strip()
        if _DOCKER_MAKES.match(inner) and not re.search(r"[|;&`]|\$\(", inner):
            return name, True
        return None
    v = v.strip("'\"")
    if not v or _UNKNOWN_NAME.search(v.replace("$$", "")) or re.search(r"[\s()|;&<>]", v):
        return None
    return v, "$$" in v


def _xargs_fed(P: Prepared, pos: int) -> bool:
    starts = [g.start for g in P.segs]
    j = bisect.bisect_right(starts, pos) - 1
    lo = P.segs[j].start if j >= 0 else 0
    return bool(re.search(r"(?:^|[\s/])xargs\b", P.s[lo:pos]))


def _fam_docker(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "docker" not in P.low:
        return out
    restart = any(v.lower() != "no" for v in _RESTART_POLICY.findall(P.s)) if "--restart" in P.s else False
    for name in ("H-DOCKER", "H-DOCKER-NET"):
        for m in _capped(rx(name).finditer(P.s)):
            host, _u = _host_user(P, m.start())
            names = _opt_args(simple_args(P.s, m.end(), len(P.s)), ("-t", "--time", "-s", "--signal", "--timeout"))
            cut = next((i for i, n in enumerate(names) if re.match(r"^\d*[<>]", n)), None)
            if cut is not None:
                names = names[:cut]                  # a redirect ends the targets
            fed = _xargs_fed(P, m.start())
            # (d) a variable assigned once in this command is known: its literal
            # name is judged; a container the command made itself is its own
            own = set()
            for i, n in enumerate(names):
                vt = _docker_var_target(P, n, m.start()) if "$" in n else None
                if vt:
                    names[i] = vt[0]
                    if vt[1]:
                        own.add(vt[0])
            keep = [n for n in names if fed or restart or (n not in own and _docker_persistent(n, restart))]
            # words after an unknown target may belong to its substitution: not names
            unknown = any(_UNKNOWN_NAME.search(n) for n in names if n not in own)
            rest = [] if unknown else [n for n in names if n not in keep]
            if keep or not names:
                tg = ["docker:%s:%s" % (host, n) for n in keep] or [_cmd_target(P, host, "H-DOCKER")]
                out.append(_mk("H-DOCKER", tg, m.start()))
            if rest:
                out.append(_mk("B-DOCKER-STOP", ["docker:%s:%s" % (host, n) for n in rest], m.start(), "broad"))
    for m in _capped(rx("H-DOCKER-PRUNE").finditer(P.s)):
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-DOCKER", ["docker:%s:%s-prune" % (host, m.group(1))], m.start()))
    return out


def _compose_in_scratch(P: Prepared, R: "_Resolver", start: int) -> bool:
    """Every compose file (-f), the --project-directory, or with neither the
    current dir (after a top-level cd) is provably scratch."""
    toks = words_at(P.s, start, len(P.s), 48)
    dirs: List[str] = []
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        if t in ("-f", "--file", "--project-directory") and nxt:
            dirs.append(nxt)
            i += 2
            continue
        if t.startswith(("--file=", "--project-directory=")):
            dirs.append(t.split("=", 1)[1])
        i += 1
    if not dirs:
        dirs = ["docker-compose.yml"]
    for d in dirs:
        if _lit_scratch(d.rstrip("/") + "/") or is_scratch(d):
            continue
        if _scratch_token(P, d, start) is None:
            return False
    return True


def _compose_project(P: Prepared, R: "_Resolver", start: int, host: str, user: Optional[str]) -> str:
    toks = words_at(P.s, start, len(P.s), 48)
    proj = None
    cfile = None
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        if t in ("-p", "--project-name") and nxt:
            proj = nxt
            i += 2
            continue
        if t.startswith("--project-name="):
            proj = t.split("=", 1)[1]
        elif t.startswith("-p") and len(t) > 2 and not t.startswith("--"):
            proj = t[2:]
        elif t in ("-f", "--file") and nxt:
            cfile = cfile or nxt
            i += 2
            continue
        elif t.startswith("--file="):
            cfile = cfile or t.split("=", 1)[1]
        i += 1
    if proj:
        return proj
    if cfile:
        path = resolve_path(cfile, host, user, R.cwd)
        return os.path.basename(os.path.dirname(path)) or "unknown"
    if host == "local":
        return os.path.basename(R.cwd.rstrip("/")) or "unknown"
    return "unknown"


_COMPOSE_PROJ = re.compile(r"(?:^|[ \t])(?:-p[ \t]+|--project-name[ \t=]+)([A-Za-z0-9][\w.-]*)")


def _compose_own_teardown(P: Prepared, m: "re.Match") -> bool:
    """Builder-3 (AE): `docker compose -p NAME down` after `docker compose -p
    NAME up` earlier in the same text, on the same host: it removes what the
    text itself created (a throwaway test project), like a DELETE against a
    test server started in the same session (spec 9.2)."""
    pm = _COMPOSE_PROJ.search(P.s, m.start(), m.start(1))
    if not pm:
        return False
    name = pm.group(1)
    up = re.compile(r"docker[\s-]compose\b[^\n;&|]*?(?:-p[ \t]+|--project-name[ \t=]+)" + re.escape(name) +
                    r"(?![\w.-])[^\n;&|]*?[ \t]up(?![\w-])")
    here = _ctx_at(P.ctxs, m.start()) if P.ctxs else None
    for u in up.finditer(P.s, 0, m.start()):
        if (_ctx_at(P.ctxs, u.start()) if P.ctxs else None) is here:
            return True
    return False


def _fam_compose(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "compose" not in P.low:
        return out
    for name in ("H-COMPOSE", "H-COMPOSE-UP"):
        for m in _capped(rx(name).finditer(P.s)):
            host, user = _host_user(P, m.start())
            if host == P.base_host and _compose_in_scratch(P, R, m.start()):
                continue                 # Builder-3 (T): a throwaway project in a scratch dir
            if name == "H-COMPOSE" and _compose_own_teardown(P, m):
                continue                 # Builder-3 (AE): tears down the -p project this text brought up
            proj = _compose_project(P, R, m.start(), host, user)
            out.append(_mk("H-COMPOSE", ["compose:%s:%s" % (host, proj)], m.start()))
    return out


_CSF_LIT = re.compile(r"csf(?=[ \t])")
CSF_SAFE = {"-g", "--grep", "-l", "--status", "-t", "-v", "--version", "-h", "--help", "-c", "--check", "-L",
            "--cping"}                   # Builder-3: cluster ping is read-only
_UNIT_NAME_CTX = re.compile(r"\b(?:systemctl|journalctl|service)\b[^;&|\n]*[ \t]$")


def _restore_not_applied(P: Prepared, m: "re.Match") -> bool:
    st = _command_word_start(P.s, m.start())
    if st is None or _name_is_data(P, st):
        return True                      # not a command word, or an argument of command -v/which/...
    words = P.s[m.end():_seg_end(P.s, m.end())].split()
    return "--test" in words or any(w.startswith("-") and not w.startswith("--") and "t" in w[1:] for w in words)


def _fam_firewall(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    low = P.low
    if "csf" in low:
        for st, end in _command_words(P, _CSF_LIT, "csf"):
            if _UNIT_NAME_CTX.search(P.s, max(0, st - 200), st):
                continue                 # Builder-3: `systemctl show csf`, `journalctl -u csf`: a unit name
            toks = words_at(P.s, end, len(P.s), 4)
            if toks and toks[0].startswith("-") and toks[0] not in CSF_SAFE:
                host, _u = _host_user(P, st)
                out.append(_mk("H-FIREWALL", ["firewall:%s:csf" % host], st))
    if "tables" in low:
        for name in ("H-IPTABLES", "H-IPTABLES-RESTORE"):
            for m in _capped(rx(name).finditer(P.s)):
                if name == "H-IPTABLES-RESTORE" and _restore_not_applied(P, m):
                    continue             # Builder-3 (AE): --test, or a name/path argument (command -v)
                host, _u = _host_user(P, m.start())
                out.append(_mk("H-FIREWALL", ["firewall:%s:%s" % (host, m.group(1))], m.start()))
    for name, needle, tool in (("H-NFT", "nft", "nft"), ("H-IPSET", "ipset", "ipset"),
                               ("H-FAIL2BAN", "fail2ban", "fail2ban"), ("H-UFW", "ufw", "ufw")):
        if needle not in low:
            continue
        for m in _capped(rx(name).finditer(P.s)):
            host, _u = _host_user(P, m.start())
            out.append(_mk("H-FIREWALL", ["firewall:%s:%s" % (host, tool)], m.start()))
    return out


_USERS_PATH = re.compile(r"^(?:/Local/Default)?/Users/([^/\s]+)")
ACCOUNT_NEEDLES = ("dscl", "sysadminctl", "useradd", "userdel", "usermod", "groupadd", "groupdel", "groupmod",
                   "gpasswd", "chpasswd", "adduser", "deluser", "passwd", "chsh", "dseditgroup", "pwpolicy")


def _account_name(toks: List[str], flag: Optional[str] = None) -> Optional[str]:
    if flag:
        for i, t in enumerate(toks):
            if t == flag and i + 1 < len(toks):
                return toks[i + 1]
    for t in toks:
        m = _USERS_PATH.match(t)
        if m:
            return m.group(1)
    rest = [t for t in toks if t and not t.startswith("-") and t not in ("<", ">")]
    return rest[-1] if rest else None


# Builder-3 (G): the inner commands whose arguments are only data
# (`getent passwd x`, `for f in chfn chsh; do`). A bare account verb that is
# an argument of one of these, in an inner segment that is not piped into
# code, is not a command. Anything else stays a command (fail-closed), e.g.
# sed -n '1e useradd x' (the e command executes) or an unknown inner head.
ACCOUNT_DATA_HEADS = {"getent", "id", "groups", "finger", "for", "which", "type", "whatis", "apropos", "man",
                      "info", "whereis", "dscacheutil", "pinky", "last", "lastlog", "w", "who", "users"}
_INNER_END = ";\n&'\"`)"


def _account_verb_is_data(s: str, pos: int) -> bool:
    if _in_command_position(s, pos):
        return False
    lo = max(0, pos - 512)
    last = max(s.rfind(ch, lo, pos) for ch in _HEAD_DELIMS)
    words = s[max(last + 1, lo):pos].split()
    if not words or os.path.basename(words[0]) not in ACCOUNT_DATA_HEADS:
        return False
    ends = [k for k in (s.find(ch, pos, pos + 4096) for ch in _INNER_END) if k != -1]
    tail = s[pos:min(ends) if ends else min(len(s), pos + 4096)]
    for part in tail.split("|")[1:]:
        ws = part.split()
        if ws and (_is_code_head(os.path.basename(ws[0])) or os.path.basename(ws[0]) in HEAD_WRAPPERS):
            return False
    return True


def _account_query(verb: str, toks: List[str]) -> bool:
    """passwd -S/--status and chsh -l/--list-shells print state and change nothing."""
    opts = [t for t in toks[:6] if t.startswith("-")]
    if verb == "passwd":
        return bool(opts) and all(t in ("-S", "--status", "-a", "--all") for t in opts) and \
            any(t in ("-S", "--status") for t in opts)
    if verb == "chsh":
        return bool(opts) and all(t in ("-l", "--list-shells") for t in opts)
    return False


def _fam_account(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    low = P.low
    if not any(n in low for n in ACCOUNT_NEEDLES):
        return out
    specs = (("H-DSCL", "dscl", None), ("H-DSCL-OPT", "dscl", None), ("H-SYSADMINCTL", "sysadminctl", "VALUE"),
             ("H-USERCMD", None, None), ("H-DSEDITGROUP", "dseditgroup", None),
             ("H-PWPOLICY", "pwpolicy", "-u"))
    for name, needle, flag in specs:
        if needle and needle not in low:
            continue
        for m in _capped(rx(name).finditer(P.s)):
            # Builder-3 (G): a bare account verb is a command only in command
            # position (getent passwd x, `for f in chfn chsh` are data), like
            # H-CRONTAB (Builder-1c 7). Wrappers, ssh HOST, quotes and list
            # forms (['useradd', ...]) are command position.
            if name == "H-USERCMD" and _account_verb_is_data(P.s, m.start()):
                continue
            if _container_exec_seg(P, m.start()):
                continue                 # Builder-3 (U): an account inside a container
            host, _u = _host_user(P, m.start())
            toks = words_at(P.s, m.start(), len(P.s), 32)[1:]
            if name == "H-USERCMD" and _account_query(m.group(1), toks):
                continue                 # Builder-3 (AB): passwd -S, chsh -l only report
            if flag == "VALUE":
                acct = _account_name(toks, "-" + m.group(1))
            else:
                acct = _account_name(toks, flag)
            if name in ("H-DSCL", "H-DSCL-OPT"):
                acct = _account_name(toks)
            tg = ["account:%s:%s" % (host, acct)] if acct else [_cmd_target(P, host, "H-ACCOUNT")]
            out.append(_mk("H-ACCOUNT", tg, m.start()))
    # Builder-1c: dscl with no command runs interactively on stdin
    if "dscl" in low:
        for m in _capped(rx("H-DSCL-STDIN").finditer(P.s)):
            if _name_is_data(P, m.start()):
                continue
            host, _u = _host_user(P, m.start())
            out.append(_mk("H-ACCOUNT", ["account:%s:dscl-stdin" % host], m.start()))   # G3
    return out


_PERMS_LIT = re.compile(r"(chmod|chown|chgrp|chflags)(?=[ \t])")
_PROTECTED_DIRS_LOCAL = ("/etc", "/usr/local/libexec")


def _perm_protected(path: str, host: str) -> bool:
    p = path.rstrip("/") or "/"
    if host == "local":
        roots = [HOME_DIR + "/.ssh"] + list(_PROTECTED_DIRS_LOCAL)
        if any(p == r or p.startswith(r + "/") for r in roots):
            return True
        return bool(re.match(re.escape(HOME_DIR) + r"/Library/Launch(Agents|Daemons)(/|$)", p) or
                    re.match(r"^/Library/Launch(Agents|Daemons)(/|$)", p))
    return bool(re.search(r"(^|/)\.ssh(/|$)", p) or p == "/etc" or p.startswith("/etc/") or
                p.startswith("/usr/local/libexec") or re.search(r"(^|/)Library/Launch(Agents|Daemons)(/|$)", p))


# Builder-1c (Gemini G6): a symbolic mode may start with '-' (chmod -w,
# chmod -R -w). It is a mode, not an option, when it parses as one and is not
# made only of chmod option letters.
_SYMBOLIC_MODE = re.compile(r"^[ugoa]*(?:[-+=](?:[rwxXstugo]*|[0-7]*))+(?:,[ugoa]*(?:[-+=](?:[rwxXstugo]*|[0-7]*))+)*$")
CHMOD_OPT_LETTERS = set("RfvhHLPcECNiI")


def perm_paths(verb: str, toks: List[str]) -> List[str]:
    """Path operands of chmod/chown/chgrp/chflags: options skipped, the first
    operand (mode, owner or flags) skipped unless --reference supplies it."""
    out: List[str] = []
    ref = False
    first_taken = False
    endopts = False
    skip = False
    for t in toks:
        if skip:
            skip = False
            continue
        if t in ("<", ">"):
            break
        if not endopts:
            if t == "--":
                endopts = True
                continue
            if t.startswith("--"):
                if t.startswith("--reference"):
                    ref = True
                    skip = t == "--reference"
                elif t == "--from":
                    skip = True
                continue
            if t.startswith("-") and len(t) > 1:
                if (verb == "chmod" and not first_taken and not ref and _SYMBOLIC_MODE.match(t)
                        and not set(t[1:]) <= CHMOD_OPT_LETTERS):
                    first_taken = True
                continue
        if not first_taken and not ref:
            first_taken = True
            continue
        if t:
            out.append(t)
    return out


def _fam_perms(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    low = P.low
    if not ("chmod" in low or "chown" in low or "chgrp" in low or "chflags" in low):
        return out
    for st, end in _command_words(P, _PERMS_LIT, "", bin_only=True):
        verb = P.s[st:end].rsplit("/", 1)[-1]
        # Builder-3 (B3-5 follow-up): a chmod inside a quoted payload takes
        # operands only up to the payload's closing quote
        for tok in perm_paths(verb, words_at(P.s, end, _payload_end(P, st), 64)):
            host, path, cls = R.at(tok, st)
            real = R.realpath(path) if host == "local" and path.startswith("/") else path
            if is_scratch(real if host == "local" else path):
                continue
            canon = cls[2] if cls else real
            if cls and cls[0] == "tamper":
                out.append(_mk("TAMPER", [file_target(host, canon)], st, "tamper"))
            elif (cls and cls[0] == "high") or _perm_protected(real, host) or _perm_protected(path, host):
                out.append(_mk("H-PERMS", [file_target(host, canon)], st))
            else:
                out.append(_mk("B-PERMS", [file_target(host, canon)], st, "broad"))
    return out


# ---- H-HTTP ----

HTTP_TOOLS = {"curl", "wget", "xh", "http", "https"}
_HTTP_LIT = re.compile(r"(curl|wget|xh|https?)(?=[ \t])")
_GH_API = re.compile(r"\bgh" + SEP + r"api\b")
STATUS_RE = re.compile(r"[\"']?status[\"']?\s*[:=]\s*\\?[\"']?(archived|paused|terminated|disabled|inactive|"
                       r"cancelled|revoked)\b", re.IGNORECASE)
ACTION_PATH_RE = re.compile(r"/(pause|archive|terminate|disable|revoke|deactivate|suspend|stop|cancel)"
                            r"(?=[/?'\"\s]|$)", re.IGNORECASE)
HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
CURL_LONG_DATA = {"--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "--form",
                  "--form-string", "--post-data", "--body-data"}
CURL_LONG_VALUE = {"--header", "--output", "--user", "--user-agent", "--cookie", "--cookie-jar", "--referer",
                   "--write-out", "--max-time", "--connect-timeout", "--retry", "--proxy", "--cacert", "--cert",
                   "--key", "--config", "--resolve", "--range", "--limit-rate", "--dump-header", "--output-document",
                   "--post-file", "--body-file", "--input", "--hostname", "--jq", "--template", "--cache"}
CURL_SHORT_VALUE = set("HoAbceuwmxrEKDYyzQOtP")
GH_FIELD_OPTS = {"-f", "-F", "--field", "--raw-field"}


@_record
class HttpReq:
    method: Optional[str] = None
    bodies: List[str] = _NEW_LIST
    has_data: bool = False
    get_flag: bool = False
    upload: bool = False
    url: Optional[str] = None
    tokens: List[str] = _NEW_LIST


def _parse_curl_like(toks: List[str]) -> HttpReq:
    r = HttpReq(tokens=toks)
    i = 0
    n = len(toks)
    while i < n:
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < n else None
        if t in ("<", ">"):
            i += 2
            continue
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            if name in ("--request", "--method"):
                r.method = val if eq else (nxt or "")
                i += 1 if eq else 2
                continue
            if name in CURL_LONG_DATA:
                r.has_data = True
                body = val if eq else (nxt or "")
                r.bodies.append(body)
                i += 1 if eq else 2
                continue
            if name == "--get":
                r.get_flag = True
            elif name == "--upload-file":
                r.upload = True
                i += 1 if eq else 2
                continue
            elif name == "--url":
                r.url = val if eq else nxt
                i += 1 if eq else 2
                continue
            elif name in CURL_LONG_VALUE and not eq:
                i += 2
                continue
            i += 1
            continue
        if t.startswith("-") and len(t) > 1:
            letter = t[1]
            if letter == "X":
                v = t[2:].lstrip("=")
                if v:
                    r.method = v
                    i += 1
                else:
                    r.method = nxt or ""
                    i += 2
                continue
            if letter in "dF":
                r.has_data = True
                v = t[2:]
                if v.startswith("="):
                    v = v[1:]
                if v:
                    r.bodies.append(v)
                    i += 1
                else:
                    r.bodies.append(nxt or "")
                    i += 2
                continue
            if letter == "G":
                r.get_flag = True
            elif letter == "T":
                r.upload = True
                i += 1 if len(t) > 2 else 2
                continue
            elif letter in CURL_SHORT_VALUE and len(t) == 2:
                i += 2
                continue
            i += 1
            continue
        if r.url is None and t:
            r.url = t
        i += 1
    return r


def _parse_httpie(toks: List[str]) -> HttpReq:
    r = HttpReq(tokens=toks)
    pos = [t for t in toks if t and not t.startswith("-") and t not in ("<", ">")]
    if pos and pos[0].upper() in HTTP_METHODS and pos[0].isalpha():
        r.method = pos[0]
        pos = pos[1:]
    if pos:
        r.url = pos[0]
        for item in pos[1:]:
            if "==" in item:
                continue
            if re.match(r"^[^=:\s]+(:=|=)", item):
                r.has_data = True
                r.bodies.append(item)
    return r


def _parse_gh_api(toks: List[str]) -> HttpReq:
    r = HttpReq(tokens=toks)
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        if t in ("-X", "--method"):
            r.method = nxt or ""
            i += 2
            continue
        if t.startswith("--method=") or (t.startswith("-X") and len(t) > 2):
            r.method = t.split("=", 1)[1] if "=" in t else t[2:]
        elif t in GH_FIELD_OPTS:
            r.has_data = True
            r.bodies.append(nxt or "")
            i += 2
            continue
        elif t == "--input":
            r.has_data = True
            i += 2
            continue
        elif t.startswith("-") and t in ("-H", "--header", "-q", "--jq", "-t", "--template", "--hostname", "--cache"):
            i += 2
            continue
        elif not t.startswith("-") and r.url is None and t:
            r.url = "https://api.github.com/" + t.lstrip("/")
        i += 1
    return r


def _url_parts(url: Optional[str]) -> Tuple[str, str]:
    if not url:
        return "unknown", ""
    u = url.strip()
    if u.startswith(":"):
        u = "localhost" + u
    u = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://", "", u)
    m = re.match(r"^([^/?#]*)([^?#]*)", u)
    netloc, path = (m.group(1), m.group(2)) if m else (u, "")
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    host = netloc.replace(":", "_").lower()
    host = re.sub(r"[^a-z0-9._-]+", "-", host).strip("-") or "unknown"
    return host, (path or "/")


def _http_invocations(P: Prepared):
    low = P.low
    if any(x in low for x in ("curl", "wget", "xh", "http")):
        for m in _capped(_HTTP_LIT.finditer(P.s)):
            st = _command_word_start(P.s, m.start())
            if st is None:
                continue
            yield "httpie" if m.group(1) in ("xh", "http", "https") else "curl", st, m.end()
    if "gh" in low:
        for m in _capped(_GH_API.finditer(P.s)):
            yield "gh", m.start(), m.end()


# Builder-3 (D): a PATCH of one issue (a tracker's /api/issues/<id>, GitHub
# repos/o/r/issues/<n>) updates task tracking (status, comment, assignee); the
# shadow replay found it was ~80% of H-HTTP hits, all FP by §9.2. It is logged
# as B-HTTP. DELETE, nested issue resources and any path with a dot segment,
# %-escape or backslash stay HIGH.
_ISSUE_PATH = re.compile(r"^/?(?:[^/?#\s]+/)*issues/[^/?#\s]+/?$", re.IGNORECASE)


# Builder-3 (Y): a PATCH/DELETE to a loopback dev or test server on this Mac is
# logged as B-HTTP; §9.2 counts requests to a local test server as FP and the
# replay found they were most H-HTTP FPs. Every non-loopback host and any
# loopback request made on another host over ssh stay HIGH, and so does a loopback
# port the estate lists in local_api_ports (a real API that listens locally).
_LOOPBACK = re.compile(r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0)(?:_(\d+))?$")   # IPv6 [::1] stays HIGH


def _local_dev_server(host: str) -> bool:
    m = _LOOPBACK.match(host or "")
    return bool(m) and not _local_api_port(m.group(1))


def _local_api_port(port: Optional[str]) -> bool:
    """The loopback port (digits, or None for a URL naming none) is one the estate lists in
    local_api_ports: an API judged as a remote one is, not a dev/test server."""
    if not LOCAL_API_PORTS:
        return False
    if not port:
        return bool(LOCAL_API_PORTS & {80, 443})
    return port.isdigit() and int(port) in LOCAL_API_PORTS


def _subst_url_var(P: Prepared, url: Optional[str], pos: int) -> Optional[str]:
    """$B/x where the command assigns B exactly once, before pos, to a literal
    (no $, backtick or space): the URL with B substituted. Otherwise unchanged."""
    if not url:
        return url
    m = re.match(r"^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", url)
    if not m:
        return url
    name = m.group(1) or m.group(2)
    vals = [(a.start(), _assign_value(P.c, a.end())) for a in _ASSIGN_AT.finditer(P.c) if a.group(1) == name]
    if len(vals) != 1 or vals[0][0] > pos:
        return url
    v = vals[0][1].strip("'\"")
    if not v or any(ch in v for ch in "$`( \t\n"):
        return url
    return v + url[m.end():]


def _issue_resource(path: str) -> bool:
    p = (path or "").split("?", 1)[0].split("#", 1)[0]
    if "%" in p or "\\" in p:
        return False
    if any(x in (".", "..") for x in p.split("/")):
        return False
    return bool(_ISSUE_PATH.match(p))


# Builder-3 (AI): MCP streamable HTTP ends a session with DELETE on the MCP
# endpoint carrying its Mcp-Session-Id header. It closes the caller's own
# session; it does not delete or reconfigure a resource.
_MCP_SESSION_HDR = re.compile(r"(?i)mcp-session-id[ \t]*:")


def _mcp_session_close(P: Prepared, st: int, path: str) -> bool:
    end = _seg_end(P.c, st)
    if not _MCP_SESSION_HDR.search(P.c, st, end):
        return False
    if re.search(r"(?:^|/)mcp/?$", (path or "").split("?")[0]):
        return True
    # the URL word may follow an array expansion the parser took as the URL
    words = [shell_unquote(w) for w in words_at(P.c, st, end, 64)]
    urls = [w for w in words if "/" in w and not w.startswith("-")]
    return bool(urls) and all(re.search(r"/mcp/?(?:\?.*)?$", u) for u in urls if "://" in u or u.startswith("$")) \
        and any(re.search(r"/mcp/?(?:\?.*)?$", u) for u in urls)


def _cmdsub_pairs(s: str) -> List[Tuple[int, int]]:
    """Builder-3 (AK): (start of "$(", index of its closing ")") for every
    command substitution, in one linear pass. A $( ) starts a fresh quoting
    context, so the quotes around it do not hide its ")"
    (echo "x $(curl ... $B/y)")."""
    out: List[Tuple[int, int]] = []
    stack: List[List] = [[-1, "", 0]]                 # [start, quote, open parens]
    j, n = 0, len(s)
    while j < n:
        fr = stack[-1]
        ch = s[j]
        if fr[1] == "'":
            if ch == "'":
                fr[1] = ""
            j += 1
            continue
        if ch == "\\":
            j += 2
            continue
        if s.startswith("$(", j) and not s.startswith("$((", j):
            stack.append([j, "", 0])
            j += 2
            continue
        if fr[1] == '"':
            if ch == '"':
                fr[1] = ""
        elif ch in "'\"":
            fr[1] = ch
        elif ch == "(":
            fr[2] += 1
        elif ch == ")":
            if fr[2]:
                fr[2] -= 1
            elif len(stack) > 1:
                out.append((stack.pop()[0], j))
        j += 1
    return out


def _cmdsub_close(pairs: List[Tuple[int, int]], pos: int) -> int:
    """The ")" of the innermost substitution enclosing pos, else -1."""
    best = (-1, -1)
    for a, b in pairs:
        if a < pos < b and a > best[0]:
            best = (a, b)
    return best[1]


def _fam_http(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    invs = list(_http_invocations(P))
    pairs = _cmdsub_pairs(P.c) if invs and len(P.c) == len(P.s) and "$(" in P.c else []
    for kind, st, end in invs:
        toks = words_at(P.s, end, len(P.s), 200)
        # (AK) the raw text: s blanks the quoted tail of an echo "... $(curl ... $B/x)"
        close = _cmdsub_close(pairs, st)
        if close > end:
            toks = words_at(P.c, end, close, 200)
        host_ctx, _u = _host_user(P, st)
        if kind == "gh":
            r = _parse_gh_api(toks)
        elif kind == "httpie":
            r = _parse_httpie(toks)
        else:
            r = _parse_curl_like(toks)
        explicit = (r.method or "").upper() or None
        if r.get_flag:
            method = "GET"
        elif explicit:
            method = explicit
        elif r.upload:
            method = "PUT"
        elif r.has_data:
            method = "POST"
        else:
            method = "GET"
        url = _subst_url_var(P, r.url, st)
        host, path = _url_parts(url)
        rule_a = explicit in ("PATCH", "DELETE") and not r.get_flag
        rule_c = method not in ("GET", "HEAD") and any(
            STATUS_RE.search(b.replace('\\"', '"')) for b in r.bodies if b and not b.startswith("@"))
        rule_d = bool(ACTION_PATH_RE.search(path)) and (explicit == "POST" or r.has_data) and method not in ("GET", "HEAD")
        if rule_a or rule_c or rule_d:
            if r.url:
                tgt = "http:%s:%s %s" % (host, method, path)
            else:
                tgt = "http:unknown:%s %s" % (method, sha12_ws(P.c))
            if method == "PATCH" and not rule_d and r.url and _issue_resource(path):
                out.append(_mk("B-HTTP", [tgt], st, "broad"))         # Builder-3 (D)
                continue
            if host_ctx == P.base_host == "local" and _local_dev_server(host):
                out.append(_mk("B-HTTP", [tgt], st, "broad"))         # Builder-3 (Y)
                continue
            if method == "DELETE" and not rule_c and not rule_d and (
                    _mcp_session_close(P, st, path) or _mcp_session_close(P, st, (r.url or "").strip("'\""))):
                out.append(_mk("B-HTTP", [tgt], st, "broad"))         # Builder-3 (AI)
                continue
            out.append(_mk("H-HTTP", [tgt], st))
    return out


# Operator wrappers (estate.json cli_wrappers): a local command that drives an API
# (`acme-ctl archive <id>`) makes the change the H-HTTP rules see in a curl call, but the
# HTTP request is inside the wrapper. The command is matched by basename (a path before it
# and one file extension after it allowed) wherever it appears, as the §20.2 tools are; the
# subcommand is its first positional, or the second when an option (which may take a value)
# comes first. The family is registered only when the estate lists a wrapper.
_WRAPPER_RX = re.compile(
    r"(?<![\w.-])(?:[^\s'\"`;&|()<>]*/)?(" + "|".join(re.escape(n) for n in sorted(CLI_WRAPPERS, key=len,
                                                                                    reverse=True))
    + r")(?:\.[A-Za-z0-9]{1,8})?(?![\w.-])", re.IGNORECASE) if CLI_WRAPPERS else None


def _fam_cli_wrapper(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out: List[Tuple[Hit, int]] = []
    if _WRAPPER_RX is None or not any(n in P.low for n in CLI_WRAPPERS):
        return out
    for m in _capped(_WRAPPER_RX.finditer(P.s), MAX_VERB_SITES):
        words = _w5_words(P, m.end())
        if not words:
            continue
        name = m.group(1).lower()
        verbs = CLI_WRAPPERS.get(name, frozenset())
        pos = _opt_args(words)
        k = 0 if pos and pos[0].lower() in verbs else 1 if (
            len(pos) > 1 and words[0].startswith("-") and pos[1].lower() in verbs) else None
        if k is None:
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-HTTP", ["tool:%s:%s" % (host, _w5_obj("-".join([name] + pos[k:k + 2])))], m.start()))
    return out


# ---- path_write_hits (H-FILE-* via Bash, H-CONFIG-MVRM) ----

_WRITE_VERB_LIT = re.compile(r"(sed|perl|tee|mv|rm|unlink|truncate|ed|ex|xattr|cp|install|ln|rsync|scp|dd)(?=[ \t])")
_GIT_RMMV = re.compile(r"\bgit" + SEP + r"(rm|mv)(?=[ \t])")
MVRM_VERBS = {"mv", "rm", "unlink", "truncate", "git rm", "git mv"}
ANY_ARG_VERBS = {"tee", "mv", "rm", "unlink", "truncate", "ed", "ex", "xattr", "git rm", "git mv"}
DEST_VERBS = {"cp", "install", "ln", "rsync", "scp"}
_REMOTE_SPEC = re.compile(r"^(?:([^@/:\s]+)@)?([A-Za-z0-9._-]+):(.*)$")
_PATH_TOKEN_RE = re.compile(r"(?:~|\$\{?HOME\}?)?/[^\s'\";|&<>()]+|(?<![\w/])\.env[\w.-]*|"
                            r"(?<![\w/.])(?:authorized_keys2?|sshd_config|ssh_config)\b")
_PATH_WORD_STOP = set(" \t\n'\";|&<>()=:,`")      # FP-3: where a path word can start
_LITERAL_PATH_WORD = re.compile(r"[\w./@+-]+$")
MAX_VERB_SITES = 500


def _sed_perl_files(verb: str, toks: List[str]) -> Optional[List[str]]:
    """Files edited in place by sed/perl, or None when not in-place."""
    inplace = False
    script_given = False
    files: List[str] = []
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in ("<", ">"):
            break
        if t.startswith("--"):
            if t.startswith("--in-place"):
                inplace = True
            elif t in ("--expression", "--file"):
                script_given = True
                i += 2
                continue
            elif t.startswith("--expression=") or t.startswith("--file="):
                script_given = True
            i += 1
            continue
        if t.startswith("-") and len(t) > 1:
            letters = t[1:]
            if verb == "sed" and letters[0] == "i":
                inplace = True
            elif verb == "perl" and "i" in letters.split(".")[0]:
                inplace = True
            if letters[-1:] in ("e", "f") or (verb == "perl" and letters[-1:] == "E"):
                if verb == "sed" or letters[-1:] in ("e", "E"):
                    script_given = True
                    i += 2
                    continue
            i += 1
            continue
        if t:
            files.append(t)
        i += 1
    if not inplace:
        return None
    if not script_given and files:
        files = files[1:]
    return files


_RO_WRITER_LIT = re.compile(r"(sort|uniq|plutil|awk|gawk|mawk|nawk|find|less|more|history|git)(?=[ \t])")


def _opt_value(toks: List[str], names: Tuple[str, ...], short: str = "") -> List[str]:
    """Values of long options (--x v / --x=v) and of one short option letter,
    including combined forms (-uo FILE, -oFILE)."""
    out: List[str] = []
    for i, t in enumerate(toks):
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        for n in names:
            if t == n and nxt:
                out.append(nxt)
            elif t.startswith(n + "="):
                out.append(t[len(n) + 1:])
        if short and t.startswith("-") and not t.startswith("--") and short in t[1:]:
            rest = t[t.index(short, 1) + 1:]
            if rest:
                out.append(rest)
            elif nxt:
                out.append(nxt)
    return out


def _ro_writer_files(verb: str, toks: List[str]) -> List[str]:
    """Builder-1c: files written by heads that the read-only list otherwise
    treats as harmless."""
    toks = [t for t in toks if t not in ("<", ">")]
    if verb == "sort":
        return _opt_value(toks, ("--output",), "o")
    if verb == "uniq":
        pos: List[str] = []
        i = 0
        while i < len(toks):
            t = toks[i]
            if t in ("-f", "-s", "-w"):
                i += 2
                continue
            if not t.startswith("-") or t == "-":
                pos.append(t)
            i += 1
        return pos[1:2]
    if verb == "plutil":
        given = _opt_value(toks, ("-o",))
        outs = [v for v in given if v != "-"]
        if given:
            return outs                  # Builder-3: with -o the result goes there (- is stdout), not in place
        if any(t in PLUTIL_MUTATE for t in toks):
            return [t for t in toks if not t.startswith("-")]
        return outs
    if verb in ("awk", "gawk", "mawk", "nawk"):
        return [m.group(1) for t in toks for m in _AWK_PRINT_FILE.finditer(t)]
    if verb == "find":
        return [toks[i + 1] for i, t in enumerate(toks) if t in FIND_FILE_OPTS and i + 1 < len(toks)]
    if verb in ("less", "more"):
        return _opt_value(toks, ("-o", "-O", "--log-file", "--LOG-FILE"))
    if verb == "history":
        return [toks[i + 1] for i, t in enumerate(toks) if t in ("-w", "-a", "-r", "-n") and i + 1 < len(toks)]
    if verb == "git":
        return _opt_value(toks, ("--output", "-o")) if any(t.startswith("--output") for t in toks) else []
    return []


def _sed_w_files(toks: List[str]) -> List[str]:
    """Files named by sed w/W commands and s///w flags (whole rest of line, and
    the part before ';' or '}' in case the script continues)."""
    out: List[str] = []
    for t in toks:
        for m in _SED_WFILE.finditer(t):
            f = m.group(1).strip()
            for c in (f, f.split(";")[0].strip(), f.split("}")[0].strip()):
                if c and c not in out:
                    out.append(c)
    return out


# Builder-3 (E): the generic method form \.(unlink|rename|replace|chmod)\( also
# matches str.replace(old, new), which the replay showed in most H-FILE-*
# script-API false positives. A generic-method match counts only with at most
# one top-level argument (Path.replace(target), Path.rename(target),
# Path.unlink(), Path.chmod(mode)). os.*, shutil.*, open(..., 'w') and
# .write_text/.write_bytes are unchanged.
MAX_SCRIPT_API_MATCHES = 2000

# Builder-3 (F)/(H): which path tokens can be the operand of a script write
# API. (F) the script argument of an interpreter command is executed, not
# written (`... | python3 ~/.claude/scripts/governance/redact-secrets.py`).
# (H) inside code (a code heredoc body) a path is an operand only as a whole
# string literal ('/x/.env'); in shell text, only as a whole word or a whole
# quoted word. A path inside a multi-word string ("never commit the .env
# file") is prose. Variables still work: p = '/x/.env'; open(p, 'w').
_INTERP_SCRIPT_ARG = re.compile(r"(?:^|[\s;&|(`])(?:[^\s;&|(`]*/)?(?:python3?(?:\.\d+)?|bash|sh|zsh|node|ruby|perl|"
                                r"source|\.)(?:[ \t]+-[A-Za-z][A-Za-z0-9]*)*[ \t]+$")
_QUOTE_CHARS = "'\""


INLINE_CODE_FLAGS = {"-c", "-e", "-E", "--eval", "-p", "--print"}


def _inline_code_ranges(P: Prepared) -> List[Tuple[int, int]]:
    """The code argument of python*/node/ruby/perl/php/deno/bun -c/-e (inside
    its quotes), so (H) treats it as code."""
    return [(a, b) for a, b, _h in _inline_code_ranges_h(P)]


_PKG_RUNNERS = {"npx", "pnpx", "bunx"}
_TS_NODE_HEADS = {"tsx", "ts-node"}


def _inline_code_ranges_h(P: Prepared) -> List[Tuple[int, int, str]]:
    out: List[Tuple[int, int, str]] = []
    for g in P.segs[:500]:
        ws = _word_spans(P.cb, g.start, g.end, 64)
        k = 0
        # FP-1: also past `{` / `then` / `do` ...: `{ X="$v" pnpm exec tsx --eval "$Q"; }`
        while k < len(ws) and (_ASSIGN_RE.match(P.cb[ws[k][0]:ws[k][1]]) or P.cb[ws[k][0]:ws[k][1]] in _SH_KEYWORDS):
            k += 1
        if k >= len(ws):
            continue
        h = os.path.basename(P.cb[ws[k][0]:ws[k][1]])
        # FP-1: npx / pnpx / bunx and pnpm|yarn exec|dlx only locate a runner, and
        # tsx / ts-node run their -e code on node (`pnpm exec tsx --eval '...'`)
        if h in _PKG_RUNNERS or (h in ("pnpm", "yarn") and k + 1 < len(ws) and
                                 P.cb[ws[k + 1][0]:ws[k + 1][1]] in ("exec", "dlx")):
            k += 1 if h in _PKG_RUNNERS else 2
            while k < len(ws) and P.cb[ws[k][0]] == "-":
                k += 1
            if k >= len(ws):
                continue
            h = os.path.basename(P.cb[ws[k][0]:ws[k][1]])
        if h in _TS_NODE_HEADS:
            h = "node"
        if not (h.startswith("python") or h in ("node", "ruby", "perl", "php", "deno", "bun")):
            continue
        for i in range(k + 1, len(ws) - 1):
            if P.cb[ws[i][0]:ws[i][1]] in INLINE_CODE_FLAGS:
                a, b = ws[i + 1]
                if b - a >= 2 and P.cb[a] in "'\"" and P.cb[b - 1] == P.cb[a]:
                    a, b = a + 1, b - 1
                out.append((a, b, h))
                break
    return out


_COPY_HEADS = {"cp", "install", "rsync", "ditto"}
_COPY_TARGET_OPTS = {"-t", "--target-directory"}


def _copy_source_word(P: Prepared, a: int) -> bool:
    """Builder-3 (AJ): the word at a is a source operand of a local cp/install/
    rsync/ditto (not its last word, not a -t target). cp reads the source; the
    script that follows gets the copy, so the path is not a script operand.
    The copy destination stays a write target (DEST_VERBS)."""
    starts = [g.start for g in P.segs]
    j = bisect.bisect_right(starts, a) - 1
    if j < 0 or not (P.segs[j].start <= a < P.segs[j].end):
        return False
    ws = _word_spans(P.c, P.segs[j].start, P.segs[j].end, 64)
    h = 0
    while h < len(ws) and (_ASSIGN_RE.match(P.c[ws[h][0]:ws[h][1]]) or P.c[ws[h][0]:ws[h][1]] in _SH_KEYWORDS):
        h += 1
    if h >= len(ws) or len(ws) >= 64 or os.path.basename(P.c[ws[h][0]:ws[h][1]]) not in _COPY_HEADS:
        return False
    k = next((i for i, (x, y) in enumerate(ws) if x <= a < y), -1)
    if k <= h or k == len(ws) - 1:
        return False
    prev = P.c[ws[k - 1][0]:ws[k - 1][1]]
    word = P.c[ws[k][0]:ws[k][1]]
    return prev not in _COPY_TARGET_OPTS and not word.startswith("--target-directory") and not word.startswith("-")


def _script_path_operand(s: str, a: int, b: int, code_ranges: List[Tuple[int, int]]) -> bool:
    if _INTERP_SCRIPT_ARG.search(s[max(0, a - 160):a]):
        return False
    i = a
    while i > 0 and s[i - 1] not in " \t\n" and s[i - 1] not in _QUOTE_CHARS and a - i < 512:
        i -= 1
    j = b
    while j < len(s) and s[j] not in " \t\n" and s[j] not in _QUOTE_CHARS and j - b < 512:
        j += 1
    left = s[i - 1] if i > 0 else " "
    right = s[j] if j < len(s) else " "
    if any(x <= a < y for x, y in code_ranges):
        return left in _QUOTE_CHARS and right == left
    if left in _QUOTE_CHARS or right in _QUOTE_CHARS:
        return left == right
    return True


def _call_arg_count(text: str, i: int, limit: int = 2000) -> int:
    """Top-level arguments of the call whose '(' is at text[i-1]; 2 when the
    call does not close within limit (the safe reading is 'not a file API')."""
    depth = 0
    commas = 0
    nonblank = False
    q = ""
    j = i
    end = min(len(text), i + limit)
    while j < end:
        ch = text[j]
        if q:
            if ch == "\\":
                j += 2
                continue
            if ch == q:
                q = ""
        elif ch in "'\"":
            q = ch
            nonblank = True
        elif ch in "([{":
            depth += 1
            nonblank = True
        elif ch in ")]}":
            if depth == 0:
                return commas + 1 if nonblank else 0
            depth -= 1
        elif ch == "," and depth == 0:
            commas += 1
        elif not ch.isspace():
            nonblank = True
        j += 1
    return 2


def script_api_used(text: str) -> bool:
    n = 0
    for m in rx("SCRIPT-API").finditer(text):
        n += 1
        if n > MAX_SCRIPT_API_MATCHES:
            return True
        g = m.group(0)
        if g.startswith(".") and g[1:].split("(", 1)[0] in ("unlink", "rename", "replace", "chmod"):
            if _call_arg_count(text, m.end()) > 1:
                continue
        return True
    return False


# FP-3: a script write API makes candidates of the paths the script can write to,
# not of every path in the command (a python edit of a .ts file plus a later
# `. load-env.sh integrations/.env` denied on the .env). The scope is narrowed only
# when every counted write API sits in python code read from stdin or -c, and each
# one's target (receiver and every argument) is built from literals and names bound
# only to literals. Anything else keeps the whole-command rule, and then (fail
# closed) also counts the arguments of read-only commands: an argv / env / stdin
# target may be handed any path the command names (`... sys.argv[1]; echo x/.env`).
_PY_INPUT_NAMES = re.compile(r"(?i)argv|argparse|optparse|getopt|environ|getenv|putenv|stdin|fileinput|chdir|"
                             r"chroot|symlink|subprocess|popen|spawn|expandvars|importlib|__import__|__dict__|"
                             r"__builtins__|getattr|attrgetter|setattr|globals|locals|ctypes|"
                             r"^(?:env|input|raw_input|link|eval|exec\w*|compile|vars|system|pty|process|builtins)$")
_PY_PATH_CTORS = {"Path", "PurePath", "PosixPath", "pathlib"}
_PY_CLOSED_OPS = {"(", ")", ",", "+", "/", ".", "="}
_PY_OPS = ("**=", "//=", ">>=", "<<=", "==", "!=", "<=", ">=", ":=", "+=", "-=", "*=", "/=", "%=", "&=", "|=",
           "^=", "@=", "->", "**", "//", "<<", ">>")
_PY_ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "//=", "%=", "&=", "|=", "^=", "@=", "**=", ">>=", "<<="}
_PY_BINDING_KW = {"import", "from", "global", "nonlocal", "del", "def", "class", "lambda"}
_PY_STR_START = re.compile(r"(?i)([rbuf]{0,2})('''|\"\"\"|'|\")")
_PY_NAME = re.compile(r"[^\W\d]\w*")
_PY_NUM = re.compile(r"\d[\w.]*")
_HEREDOC_DELIM = re.compile(r"<<-?[ \t]*([^\s;&|<>()]*)")
_SCOPE_KEEP_HEADS = {"ln", "link", "cd", "pushd", "mount", "bindfs"}   # redirect a literal target elsewhere
MAX_PY_SCOPE_BODY = 262144


def _py_tokens(t: str) -> Optional[List[Tuple[str, int, int]]]:
    """(kind, start, end) of python text: S literal, F f-string, N name, D number,
    O operator, L statement end (newline or ; at bracket depth 0). Comments are
    dropped. None when a string does not terminate."""
    out: List[Tuple[str, int, int]] = []
    i, n, depth = 0, len(t), 0
    while i < n:
        ch = t[i]
        if ch in " \t\f\r":
            i += 1
        elif ch == "\\" and t.startswith("\n", i + 1):
            i += 2
        elif ch == "#":
            j = t.find("\n", i)
            i = n if j < 0 else j
        elif ch in "\n;":
            if depth == 0:
                out.append(("L", i, i + 1))
            i += 1
        elif _PY_STR_START.match(t, i):
            m = _PY_STR_START.match(t, i)
            q = m.group(2)
            j = m.end()
            while True:
                if j >= n or (len(q) == 1 and t[j] == "\n"):
                    return None
                if t[j] == "\\":
                    j += 2
                elif t.startswith(q, j):
                    j += len(q)
                    break
                else:
                    j += 1
            out.append(("F" if "f" in m.group(1).lower() else "S", i, j))
            i = j
        elif _PY_NAME.match(t, i):
            j = _PY_NAME.match(t, i).end()
            out.append(("N", i, j))
            i = j
        elif ch.isdigit():
            j = _PY_NUM.match(t, i).end()
            out.append(("D", i, j))
            i = j
        else:
            op = next((o for o in _PY_OPS if t.startswith(o, i)), ch)
            if op in "([{":
                depth += 1
            elif op in ")]}":
                depth = max(0, depth - 1)
            out.append(("O", i, i + len(op)))
            i += len(op)
    return out


def _py_literal_names(t: str, toks: List[Tuple[str, int, int]]) -> Tuple[Set[str], Set[str]]:
    """(names bound only by `name = <literal expression>`, names bound any other way)."""
    cands: List[Tuple[str, List[int]]] = []
    bad: Set[str] = set()
    st: List[int] = []
    for k in range(len(toks) + 1):
        if k < len(toks) and toks[k][0] != "L":
            st.append(k)
            continue
        x = [t[toks[j][1]:toks[j][2]] for j in st]
        names = [x[i] for i, j in enumerate(st) if toks[j][0] == "N"]
        if any(w in _PY_BINDING_KW for w in names):
            pathlib_import = names[:1] == ["import"] and names[1:] == ["pathlib"] or \
                names[:3] == ["from", "pathlib", "import"] and all(w in _PY_PATH_CTORS for w in names[3:])
            bad.update(w for w in names if not (pathlib_import and w in _PY_PATH_CTORS))
        depth, last = 0, -1
        for i, w in enumerate(x):
            if w in ("(", "[", "{"):
                depth += 1
            elif w in (")", "]", "}"):
                depth -= 1
            elif w in _PY_ASSIGN_OPS and depth == 0:
                last = i
            elif w == ":=" and i > 0:
                bad.add(x[i - 1])
            elif w in ("for", "as"):
                for v in x[i + 1:i + 65]:
                    if v in ("in", ":", "="):
                        break
                    bad.add(v)
        if last >= 0:
            if last == 1 and x[1] == "=" and toks[st[0]][0] == "N" and len(st) > 2:
                cands.append((x[0], st[2:]))
            else:
                bad.update(w for i, w in enumerate(x[:last]) if toks[st[i]][0] == "N")
        st = []
    for w, rhs in cands:
        if not _py_closed(t, toks, rhs, set(), bad):
            bad.add(w)
    return {w for w, _r in cands} - bad, bad


def _py_closed(t: str, toks: List[Tuple[str, int, int]], idxs: List[int], lit: Set[str], bad: Set[str]) -> bool:
    """The expression tokens use only literals, literal-bound names, pathlib
    constructors (not rebound) and keyword-argument names."""
    for k in idxs:
        kind, a, b = toks[k]
        w = t[a:b]
        if kind in ("S", "D") or (kind == "O" and w in _PY_CLOSED_OPS):
            continue
        if kind == "N" and (w in lit or (w in _PY_PATH_CTORS and w not in bad) or
                            (k + 1 < len(toks) and t[toks[k + 1][1]:toks[k + 1][2]] == "=")):
            continue
        return False
    return True


def _py_primary_start(t: str, toks: List[Tuple[str, int, int]], j: int, opener: Dict[int, int]) -> int:
    """First token of the primary (name, literal, call, subscript, attribute chain) ending at token j; -1 if none."""
    while j >= 0:
        w = t[toks[j][1]:toks[j][2]]
        if w in (")", "]", "}"):
            if j not in opener:
                return -1
            j = opener[j]
            if j > 0 and (toks[j - 1][0] == "N" or t[toks[j - 1][1]:toks[j - 1][2]] in (")", "]")):
                j -= 1
                continue
        elif toks[j][0] not in ("N", "S", "D"):
            return -1
        if j > 1 and t[toks[j - 1][1]:toks[j - 1][2]] == ".":
            j -= 2
            continue
        return j
    return -1


def _py_targets_closed(body: str, rels: List[int], run_names: Set[str]) -> bool:
    """Every write API starting at body[rel] has a closed target expression, and no
    string in the body names a file the command runs (a script it writes, then runs with paths)."""
    toks = _py_tokens(body)
    if toks is None:
        return False
    if any(k == "N" and _PY_INPUT_NAMES.search(body[a:b]) for k, a, b in toks):
        return False
    if run_names and any(k == "S" and os.path.basename(body[a:b].lstrip("rRbBuU").strip("'\"")) in run_names
                         for k, a, b in toks):
        return False
    lit, bad = _py_literal_names(body, toks)
    at = {a: i for i, (_k, a, _b) in enumerate(toks)}
    opener: Dict[int, int] = {}
    closer: Dict[int, int] = {}
    stack: List[int] = []
    for i, (k, a, b) in enumerate(toks):
        w = body[a:b]
        if k == "O" and w in "([{":
            stack.append(i)
        elif k == "O" and w in ")]}" and stack:
            o = stack.pop()
            opener[i], closer[o] = o, i
    for rel in rels:
        k = at.get(rel)
        if k is None:
            return False                 # inside a string or a comment
        p = next((i for i in range(k, min(k + 4, len(toks))) if body[toks[i][1]:toks[i][2]] == "("), None)
        if p is None or p not in closer:
            return False
        idxs = list(range(p + 1, closer[p]))
        dot = k if body[toks[k][1]:toks[k][2]] == "." else (k - 1 if k > 0 and body[toks[k - 1][1]:toks[k - 1][2]] == "."
                                                            else None)
        if dot is not None:
            s0 = _py_primary_start(body, toks, dot - 1, opener)
            if s0 < 0:
                return False
            idxs += list(range(s0, dot))
        if not _py_closed(body, toks, idxs, lit, bad):
            return False
    return True


def _py_stdin_program(P: Prepared, d: Heredoc) -> bool:
    """The heredoc is the program of `python* [opts] [-] [args] <<X`, and the only heredoc of its segment."""
    if sum(1 for e in P.docs if e.seg == d.seg) != 1 or d.seg >= len(P.segs):
        return False
    ws = seg_words(P.c, P.segs[d.seg], 32)
    if not ws or not head_of(ws).startswith("python"):
        return False
    for w in ws[1:]:
        if w in ("-", "<"):
            return True
        if not w.startswith("-") or (not w.startswith("--") and set(w[1:]) & set("cmWX")):
            return False                 # a script file, -c / -m code, or an option value
    return False


def _script_write_scope(P: Prepared, code_ranges: List[Tuple[int, int]]) -> Optional[Set[int]]:
    """FP-3: segments whose paths stay candidates beside the code itself, or None
    for the whole-command rule (a write API whose target is not closed)."""
    ms: List[int] = []
    for m in rx("SCRIPT-API").finditer(P.s):
        g = m.group(0)
        if g.startswith(".") and g[1:].split("(", 1)[0] in ("unlink", "rename", "replace", "chmod") and \
                _call_arg_count(P.s, m.end()) > 1:
            continue
        ms.append(m.start())
        if len(ms) > MAX_SCRIPT_API_MATCHES:
            return None
    starts = [g.start for g in P.segs]
    pys: List[Tuple[int, int, bool]] = []
    for a, b, h in _inline_code_ranges_h(P):
        if h.startswith("python"):
            q = P.cb[a - 1] if a > 0 else ""
            if q == "'" and (a < 2 or P.cb[a - 2] != "$") and "'" not in P.c[a:b]:
                pys.append((a, b, False))
            elif q == '"' and '"' not in P.c[a:b]:
                pys.append((a, b, True))     # $ ` \ in it: open (below)
            # an unquoted or concatenated code word is not read as python: open
    for d in P.docs:
        if d not in P.data_docs and _py_stdin_program(P, d):
            dm = _HEREDOC_DELIM.match(P.c, d.opener)
            pys.append((d.body_start, d.body_end, not dm or not re.search(r"['\"\\]", dm.group(1))))
    by_range: Dict[Tuple[int, int, bool], List[int]] = {}
    for k in ms:
        r = next((x for x in pys if x[0] <= k < x[1]), None)
        if r is None:
            return None
        by_range.setdefault(r, []).append(k - r[0])
    run_names = {os.path.basename(w) for w in _run_targets(P.c)} - {"", "-"}
    for (a, b, expanded), rels in by_range.items():
        body = P.c[a:b]
        if len(body) > MAX_PY_SCOPE_BODY or (expanded and re.search(r"[$`\\]", body)):
            return None
        if not _py_targets_closed(body, rels, run_names):
            return None
    keep = {bisect.bisect_right(starts, a) - 1 for a, _b in code_ranges} | \
        {d.seg for d in P.docs if d not in P.data_docs}
    for i, g in enumerate(P.segs):
        if any(os.path.basename(w) in _SCOPE_KEEP_HEADS for w in seg_words(P.c, g, 16)):
            keep.add(i)
    return keep


def _fam_path_write(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out: List[Tuple[Hit, int]] = []
    sites: List[Tuple[int, int, str]] = []
    for m in _RO_WRITER_LIT.finditer(P.s):
        st = _command_word_start(P.s, m.start())
        if st is None:
            continue
        sites.append((st, m.end(), "ro:" + m.group(1)))
        if len(sites) > MAX_VERB_SITES:
            raise Unclassifiable("more than %d write-verb sites" % MAX_VERB_SITES)
    for m in _WRITE_VERB_LIT.finditer(P.s):
        st = _command_word_start(P.s, m.start())
        if st is None:
            continue
        sites.append((st, m.end(), m.group(1)))
        if len(sites) > MAX_VERB_SITES:
            raise Unclassifiable("more than %d write-verb sites" % MAX_VERB_SITES)
    if "git" in P.low:
        for m in _capped(_GIT_RMMV.finditer(P.s)):
            sites.append((m.start(), m.end(), "git " + m.group(1)))
    for st, end, verb in sites:
        if _container_exec_seg(P, st):
            continue                     # Builder-3 (U): paths inside a container, not this host's
        # §2.6 path_write_hits: the segment ends at || && | ; or a newline
        # (quote-unaware), so a later command's paths are not this verb's args
        sep = _QU_SEP.search(P.s, end)
        toks = words_at(P.s, end, sep.start() if sep else len(P.s), 128)
        cands: List[Tuple[str, Optional[str], Optional[str]]] = []   # (token, host override, user override)
        if verb.startswith("ro:"):
            cands = [(f, None, None) for f in _ro_writer_files(verb[3:], toks)]
        elif verb in ("sed", "perl"):
            files = _sed_perl_files(verb, toks) or []
            if verb == "sed":
                files = files + _sed_w_files(toks)
            if not files:
                continue
            cands = [(f, None, None) for f in files]
        elif verb in ANY_ARG_VERBS:
            if verb == "xattr" and not any(t in ("-w", "-d", "-c") or (t.startswith("-") and set(t[1:]) & set("wdc"))
                                           for t in toks):
                continue
            vals = ("-s", "--size") if verb == "truncate" else ()
            cands = [(f, None, None) for f in _opt_args(toks, vals)]
        elif verb in DEST_VERBS:
            args = _opt_args(toks, ("-m", "--mode", "-o", "--owner", "-g", "--group", "-t", "-e", "-P", "-i",
                                    "-F", "-o", "-S", "-c", "-l", "--rsh"))
            if verb in ("cp", "install") and len(args) < 2:
                continue
            if not args:
                continue
            dest = args[-1]
            rm = _REMOTE_SPEC.match(dest) if verb in ("rsync", "scp") else None
            if rm and not dest.startswith("/"):
                cands = [(rm.group(3) or "~", canonical_host(rm.group(2)), rm.group(1))]
            else:
                cands = [(dest, None, None)]
        elif verb == "dd":
            cands = [(t[3:], None, None) for t in toks if t.startswith("of=")]
        for tok, hov, uov in cands:
            if not tok:
                continue
            if hov is not None:
                path = resolve_path(tok, hov, uov, R.cwd)
                cls = classify_resolved(path, hov)
                host = hov
            else:
                host, path, cls = R.at(tok, st)
            if not cls:
                continue
            level, tid, canon = cls
            if level == "broad":
                if verb in MVRM_VERBS:
                    level, tid = "high", "H-CONFIG-MVRM"
                else:
                    tid = "B-FILE-CONFIG"
            out.append(_mk(tid, [file_target(host, canon)], st, level))
    # Script write APIs (whole command): any protected path in the command.
    if any(x in P.s for x in ("open(", "write_", "os.", "shutil.", ".unlink(", ".rename(", ".replace(", ".chmod(")):
        if script_api_used(P.s):
            code_ranges = [(d.body_start, d.body_end) for d in P.docs if d not in P.data_docs] + \
                _inline_code_ranges(P)
            # FP-3: closed targets: the code's own paths plus its own / a link's segment.
            # Otherwise every path, read-only arguments too (P.cb is not argument-masked)
            keep = _script_write_scope(P, code_ranges)
            text = P.s if keep is not None else P.cb
            starts = [g.start for g in P.segs]
            for pm in _capped(_PATH_TOKEN_RE.finditer(text), MAX_PATH_RESOLUTIONS):
                in_code = any(x <= pm.start() < y for x, y in code_ranges)
                if keep is not None and not in_code and bisect.bisect_right(starts, pm.start()) - 1 not in keep:
                    continue
                if not _script_path_operand(text, pm.start(), pm.end(), code_ranges):
                    continue
                if not in_code and _copy_source_word(P, pm.start()):
                    continue
                # FP-3: a match inside a word (integrations/.env yields /.env) is not an
                # absolute path. A literal word is resolved whole; a word with an
                # expansion before the / ($ROOT/etc/x) also keeps the old reading (most severe)
                w0 = pm.start()
                while w0 > 0 and text[w0 - 1] not in _PATH_WORD_STOP and pm.start() - w0 < 512:
                    w0 -= 1
                cands = [pm.group(0)]
                if w0 < pm.start():
                    full = text[w0:pm.end()]
                    cands = [full] if _LITERAL_PATH_WORD.match(full) else [full, pm.group(0)]
                host = path = cls = None
                for tok in cands:
                    r = R.at(tok, pm.start())
                    if r[2] and (not cls or _LEVEL_RANK[r[2][0]] > _LEVEL_RANK[cls[0]]):
                        host, path, cls = r
                if not cls:
                    continue
                level, tid, canon = cls
                if level == "broad":
                    tid = "B-FILE-CONFIG"
                out.append(_mk(tid, [file_target(host, canon)], pm.start(), level))
    return out


def _fam_netbird(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "netbird" not in P.low:
        return out
    for m in _capped(rx("H-NETBIRD").finditer(P.s)):
        host, _u = _host_user(P, m.start())
        sub = " ".join(_SIMPLE_SPLIT.split(m.group(1)))
        out.append(_mk("H-NETBIRD", ["netbird:%s:%s" % (host, sub)], m.start()))
    return out


def _word_start(s: str, pos: int) -> int:
    """Start of the word containing pos: a path-qualified head (/usr/bin/security) starts at its /."""
    i = pos
    while i > 0 and s[i - 1] not in " \t\n;&|()`{'\"" and pos - i < 512:
        i -= 1
    return i


def _fam_keychain(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "security" not in P.low:
        return out
    for name in ("H-KEYCHAIN", "H-KEYCHAIN-U", "H-KEYCHAIN-I", "H-KEYCHAIN-BARE"):
        for m in _capped(rx(name).finditer(P.s)):
            if name in ("H-KEYCHAIN-I", "H-KEYCHAIN-BARE"):
                ws = _word_start(P.s, m.start())
                # FP-2: a quote nested in a quoted payload (sh -c '.. grep -E "security|x"') opens
                # an argument inside the payload, not the payload: the quoted word is judged from
                # its own quote. A nested payload (sh -c "security") is read in the payload reading.
                if ws > 0 and P.s[ws - 1] in "'\"" and _in_quotes(P, ws - 1):
                    ws -= 1
                if _name_is_data(P, m.start()) or not _at_command_position(P.s, ws):
                    continue             # Builder-3 (AC): `for p in a security;`, `lib/security &&` are words
            host, _u = _host_user(P, m.start())
            toks = words_at(P.s, m.start(), len(P.s), 48)
            val = None
            for i, t in enumerate(toks):
                if t in ("-s", "-l") and i + 1 < len(toks):
                    val = toks[i + 1]
                    break
            out.append(_mk("H-KEYCHAIN", ["keychain:%s:%s" % (host, val or sha12_ws(P.c))], m.start()))
    return out


_SSHCOPYID_LIT = re.compile(r"ssh-copy-id(?=[\s'\"]|$)")


def _fam_sshcopyid(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "ssh-copy-id" not in P.low:
        return out
    for st, end in _command_words(P, _SSHCOPYID_LIT, "ssh-copy-id", bin_only=False):
        args = _opt_args(words_at(P.s, end, len(P.s), 32), ("-i", "-p", "-o", "-F", "-J", "-t"))
        if not args:
            out.append(_mk("H-SSHCOPYID", [_cmd_target(P, "unknown", "H-SSHCOPYID")], st))
            continue
        dest = args[-1]
        user = dest.rpartition("@")[0] if "@" in dest else None
        host = canonical_host(dest)
        path = resolve_path("~/.ssh/authorized_keys", host, user, R.cwd)
        out.append(_mk("H-SSHCOPYID", [file_target(host, path)], st))
    return out


# ---- TAMPER (H-4 governance surface, R4-NE state globs, disableAllHooks) ----

LABELS.update({"TAMPER-GOVSURFACE": LABELS["TAMPER-GOVSURFACE"], "TAMPER-STATEGLOB": LABELS["TAMPER-STATEGLOB"]})
_GOV_VERB_LIT = re.compile(r"(mv|rm|unlink|ln|rmdir|chflags|chmod|chown|chgrp|rename|rsync|cp|truncate|shred|srm)"
                           r"(?=[ \t])")   # Gemini B3-2: truncate/shred/srm destroy a member of P too
_CLAUDE_LIT = re.compile(r"\.claude/")
_TOKEN_DELIMS = set(" \t\n;|&<>()")
_STATE_GLOB = re.compile(r"\.claude/state/[^\s;|&<>()]*[*?\[{$]")
_CLAUDE_COMPONENT_GLOB = re.compile(r"\.claude/[^/\s;|&<>()]*[*?\[{$]")
_ASSIGN_ANY = re.compile(r"(?:^|(?<=[\s;&|(]))([A-Za-z_][A-Za-z0-9_]*)=([^\s;|&<>()]+)")


def _gov_args_hit(P: Prepared, R: "_Resolver", st: int, toks: List[str], verb: str) -> Optional[str]:
    if verb == "rsync" and "--delete" not in toks and not any(t.startswith("--delete") for t in toks):
        return None
    if verb in ("chmod", "chown", "chgrp", "chflags"):
        args = perm_paths(verb, toks)
    elif verb == "truncate":
        args = _opt_args(toks, ("-s", "--size", "-r", "--reference"))
    else:
        args = _opt_args(toks, ("-m", "-o", "-g", "-t", "-e"))
    if verb in ("cp", "rsync"):
        if verb == "cp" and not any(t.startswith("-") and ("R" in t or "r" in t or "a" in t) for t in toks):
            return None
        args = args[-1:]
    for a in args:
        host, path, _cls = R.at(a, st)
        if host != "local":
            continue
        for cand in (path, _realpath(path)):
            if is_govsurface_or_ancestor(cand):
                return cand
    return None


# Builder-3 (O): a glob or variable under ~/.claude counts only if it can
# expand to a protected top-level name (state, settings*.json, scripts) or,
# any glob directly under state/ (R4-NE (2)). Below a literal non-ledger
# directory under state/ a glob cannot reach the ledgers unless a component
# can be `..` or holds a variable; `$v` of `for v in <plain words>` (never re-assigned or
# read into) cannot contain a slash.
_PATH_RUN = re.compile(r"[^\s;|&<>()]*")
_PROTECTED_TOP = ("state", "settings.json", "settings.local.json", "scripts")
_LEDGER_DIRS = ("impact-ledgers", "change-impact-shadow")
_GLOB_CHARS = set("*?[{$")
_FIND_PATTERN_OPT = re.compile(r"-(?:i?path|i?name|i?wholename|i?regex|i?lname)[ \t]+$")
_FOR_LIST = re.compile(r"(?:^|[\s;&|(])for[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+in[ \t]+([^;\n]*?)[ \t]*[;\n]")
_PLAIN_WORD = re.compile(r"[A-Za-z0-9_.+:@%=,-]+")
_VAR_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")


def _loop_literal_vars(s: str) -> set:
    safe: set = set()
    unsafe: set = set()
    for m in _FOR_LIST.finditer(s):
        ws = m.group(2).split()
        if ws and all(_PLAIN_WORD.fullmatch(w) and w not in (".", "..") for w in ws):
            safe.add(m.group(1))
        else:
            unsafe.add(m.group(1))
    out = set()
    for v in safe - unsafe:
        if re.search(r"(?:^|[\s;&|(])(?:export[ \t]+|local[ \t]+|readonly[ \t]+|declare[ \t]+(?:-\w+[ \t]+)*)?" +
                     re.escape(v) + r"\+?=", s):
            continue
        if re.search(r"\b(?:read|mapfile|readarray|getopts)\b[^;&|\n]*\b" + re.escape(v) + r"\b", s) or \
                re.search(r"printf[ \t]+-v[ \t]*" + re.escape(v) + r"\b", s):
            continue
        out.add(v)
    return out


def _could_name(comp: str, names: Tuple[str, ...]) -> bool:
    import fnmatch
    if "{" in comp or "$" in comp:
        return True
    return any(fnmatch.fnmatchcase(n, comp) for n in names)


def _claude_glob_reaches(tok: str, safe_vars: set) -> bool:
    import fnmatch
    if tok.count(".claude/") > 16:
        return True                              # not a path a person writes; fail closed
    i = tok.find(".claude/")
    while i != -1:
        comps = _PATH_RUN.match(tok, i + 8, i + 8 + 2048).group(0).split("/")   # a path ends at a blank or operator
        first = comps[0]
        if any(ch in _GLOB_CHARS for ch in first):
            if _could_name(first, _PROTECTED_TOP):
                return True
        elif first == "state" and len(comps) > 1:
            second = comps[1]
            if any(ch in _GLOB_CHARS for ch in second):
                # R4-NE (2): directly under state/, unless a literal part rules
                # out both ledger directories (backup-sync* cannot be either)
                if _could_name(second, _LEDGER_DIRS) or not re.sub(r"[*?\[\]{}$!^-]", "", second):
                    return True
            elif second in _LEDGER_DIRS or second == "..":
                if any(any(ch in _GLOB_CHARS for ch in c) for c in comps[2:]):
                    return True
            else:
                for c in comps[2:]:
                    if c == ".." or ("{" in c and ".." in c):
                        return True
                    if c.startswith(".") and any(ch in "*?[" for ch in c) and fnmatch.fnmatchcase("..", c):
                        return True              # bash globs match `..` only with an explicit leading dot
                    if "$" in c and any(v not in safe_vars for v in _VAR_REF.findall(c)):
                        return True
                    if "$" in c and not _VAR_REF.search(c):
                        return True
        i = tok.find(".claude/", i + 1)
    return False


_PY_RUNS_SHELL = re.compile(r"\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|pty\.spawn)\b")
_DAH_KEY_TEXT = re.compile(r"""\.disableAllHooks\b|\bdisableAllHooks\\?["']?\s*[:=]""")
_DAH_JSON_TRUE = re.compile(r"[\"']disableAllHooks[\"']\s*:\s*(?:true|True|1)\b")


def _py_code_ranges(P: Prepared) -> List[Tuple[int, int]]:
    """Python source run by an interpreter: the -c argument of python*, and a
    non-data heredoc owned by python* or piped into python*."""
    out: List[Tuple[int, int]] = []
    for a, b, h in _inline_code_ranges_h(P):
        if h.startswith("python"):
            out.append((a, b))
    for d in P.docs[:64]:
        if d in P.data_docs or d.body_end <= d.body_start or d.seg >= len(P.segs):
            continue
        heads = [head_of(seg_words(P.c, P.segs[j], 2)) for j in [d.seg] + _piped_chain(P.segs, d.seg)]
        if any(h.startswith("python") for h in heads):
            out.append((d.body_start, d.body_end))
    for a, b, _code in _remote_py_docs(P):
        out.append((a, b))
    return out


# Builder-3 (AD): a Python heredoc inside a quoted `ssh HOST '...'` payload is
# Python the remote host runs. Top-level parsing does not see heredocs inside a
# quoted payload, so its comments and string literals were read as shell
# (`# path -> /opt/x/.env` as a redirect). The delimiter may be quoted with the
# '"'"' idiom. The remote code is the body with the payload's own quoting
# removed; it is judged by its AST on that host (_bash_hits). (AL) python may
# follow the payload's opening quote directly (ssh srv2 'python3 - <<"PY" ...').
_REMOTE_PY_DOC = re.compile(
    r"(?:^|(?<=[\s;&|('\"]))(?:[\w./-]*/)?python[\d.]*(?:[ \t]+[^\s;&|<>]+)*?[ \t]*<<(-?)[ \t]*"
    r"(?:'\"'\"'|\\|[\"'])?([A-Za-z_][A-Za-z0-9_]*)(?:'\"'\"'|[\"'])?[ \t]*\n")
MAX_REMOTE_PY_DOCS = 32


def _remote_py_docs(P: Prepared) -> List[Tuple[int, int, str]]:
    """(body start, body end, remote source) for each Python heredoc in a quoted
    ssh payload whose terminator is found inside the same payload. Anything
    else is left to the text rules (fail-closed)."""
    cached = P.__dict__.get("_rpy")
    if cached is not None:
        return cached
    out: List[Tuple[int, int, str]] = []
    P.__dict__["_rpy"] = out
    if not P.ctxs or "<<" not in P.c or "python" not in P.c:
        return out
    for x in P.ctxs[:64]:
        for m in _REMOTE_PY_DOC.finditer(P.c, x.start, x.end):
            if len(out) >= MAX_REMOTE_PY_DOCS:
                return out
            if not _in_quotes(P, m.start()) or any(d.body_start <= m.start() < d.term_end for d in P.docs):
                continue
            dash, delim = m.group(1), m.group(2)
            term = re.compile(r"^" + (r"\t*" if dash else "") + re.escape(delim) + r"[ \t]*(?=\n|'|\"|$)", re.M)
            t = term.search(P.c, m.end(), x.end)
            if not t:
                continue
            sp = _quote_spans(P)
            i = bisect.bisect_left(sp, (m.start(), -1)) - 1
            code = P.c[m.end():t.start()]
            if P.c[sp[i][0]] == "'":
                code = code.replace("'\"'\"'", "'").replace("'\\''", "'")
            else:
                code = _DQ_ESC.sub(r"\1", code)
            out.append((m.end(), t.start(), code))
    return out


def _range_code(P: Prepared, a: int, b: int) -> str:
    for x, y, code in _remote_py_docs(P):
        if x == a and y == b:
            return code
    if a > 0 and P.c[a - 1] == '"':
        # (AN) python3 -c "...": the code python gets after the shell removes \" \\ \$ \`
        return _DQ_ESC.sub(r"\1", P.c[a:b])
    return P.c[a:b]


_DQ_SUBST = re.compile(r"(?<!\\)(?:\$\(|`)")
_HEREDOC_OPEN_Q = re.compile(r"<<-?[ \t]*('\"'\"'|['\"\\\\])?[A-Za-z_]")   # '"'"' idiom = quoted


def _py_range_shell_expands(P: Prepared, a: int, b: int) -> bool:
    """Builder-3 (AN): a shell runs $( ) and backticks in this code text before
    Python starts: a double-quoted -c or payload (here, or on the ssh host),
    or a heredoc whose delimiter is unquoted. Such code is left to the text
    rules (fail-closed) instead of being judged by its AST."""
    if not _DQ_SUBST.search(P.c, a, b):
        return False
    sp = _quote_spans(P)
    i = bisect.bisect_left(sp, (a, -1)) - 1
    if 0 <= i < len(sp) and sp[i][0] < a < sp[i][1] and P.c[sp[i][0]] == '"':
        return True
    if a > 0 and P.c[a - 1] in "'\"":
        return P.c[a - 1] == '"'
    line = P.c[P.c.rfind("\n", 0, max(a - 1, 0)) + 1:a]
    ms = list(_HEREDOC_OPEN_Q.finditer(line))
    return not (ms and ms[-1].group(1))


def _on_host(target: str, host: str) -> str:
    """kind:local:rest -> kind:host:rest (a remote AST hit names the remote host)."""
    kind, sep, rest = target.partition(":local:")
    return kind + ":" + host + ":" + rest if sep and ":" not in kind else target


def _parsed_py_ranges(P: Prepared) -> List[Tuple[int, int, object, bool]]:
    """(start, end, ast tree or None, local) for each Python code range that
    parses. Remote ranges (N) are returned with tree None and local False."""
    import ast
    cached = P.__dict__.get("_pyr")
    if cached is not None:
        return cached
    out: List[Tuple[int, int, object, bool]] = []
    P.__dict__["_pyr"] = out
    P.__dict__["_pysub"] = []
    if "python" not in P.c:
        return out
    for a, b in _py_code_ranges(P):
        if _host_user(P, a)[0] != "local":
            try:
                ast.parse(_range_code(P, a, b))  # Builder-3 (AD): unparseable remote code stays text
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            out.append((a, b, None, False))
            _note_subst(P, a, b)
            continue
        try:
            tree = ast.parse(_range_code(P, a, b))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue                             # left to the text rules (fail-closed)
        out.append((a, b, tree, True))
        _note_subst(P, a, b)
    return out


def _subst_spans_in(c: str, a: int, b: int) -> List[Tuple[int, int]]:
    """$( ) and `...` spans in c[a:b]. Outside a substitution, quotes are text
    (heredoc body, or quotes nested in a double-quoted string); inside one the
    quoting starts fresh. An unclosed substitution runs to b (fail-closed)."""
    out: List[Tuple[int, int]] = []
    i = a
    while i < b and len(out) < 256:
        ch = c[i]
        if ch == "\\":
            i += 2
            continue
        if c.startswith("$(", i) and not c.startswith("$((", i):
            depth, q, j = 1, "", i + 2
            while j < b and depth:
                x = c[j]
                if q == "'":
                    q = "" if x == "'" else q
                elif x == "\\":
                    j += 1
                elif q == '"':
                    q = "" if x == '"' else q
                elif x in "'\"":
                    q = x
                elif x == "(":
                    depth += 1
                elif x == ")":
                    depth -= 1
                j += 1
            out.append((i, j if not depth else b))
            i = j
            continue
        if ch == "`":
            j = i + 1
            while j < b and c[j] != "`":
                j += 2 if c[j] == "\\" else 1
            out.append((i, min(j + 1, b)))
            i = j + 1
            continue
        i += 1
    return out


def _note_subst(P: Prepared, a: int, b: int) -> None:
    """(AN) record the substitutions a shell runs inside this Python range."""
    if _py_range_shell_expands(P, a, b):
        P.__dict__["_pysub"].extend(_subst_spans_in(P.c, a, b))


def _py_judged_spans(P: Prepared) -> List[Tuple[int, int]]:
    """Parsed Python ranges minus the shell substitutions inside them: the
    text the AST judges. Text rules still apply inside a substitution."""
    pyr = _parsed_py_ranges(P)
    subs = sorted(P.__dict__.get("_pysub") or [])
    out: List[Tuple[int, int]] = []
    for a, b, _t, _l in pyr:
        cur = a
        for x, y in subs:
            if y <= cur or x >= b:
                continue
            if x > cur:
                out.append((cur, x))
            cur = max(cur, y)
        if cur < b:
            out.append((cur, b))
    return out


_PY_IMPORT_CALLS = ("__import__", "import_module", "spec_from_file_location", "SourceFileLoader", "run_path",
                    "run_module", "exec", "eval", "compile", "execfile")
_PY_GLOB_CALLS = {"glob.glob", "glob.iglob", "os.path.expanduser", "os.path.join", "os.path.expandvars"}


def _py_strs_in(node, limit: int = 64) -> List[str]:
    import ast
    out: List[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            out.append(n.value)
            if len(out) >= limit:
                break
    return out


def _py_ledger_hit(tree, code: str) -> bool:
    """Builder-3 (L) for Python run by the command: the ledger is loaded
    (import, a dynamic import or exec of a string naming it), run (a
    subprocess/os.system argument naming it), or a file named after it is
    written. The keyword inside other string literals is data."""
    import ast
    if "impact_ledger" not in code and not _TAMPER_KW_STRONG.search(code):
        return False
    mutates = script_api_used(code)
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            if any(al.name.split(".")[0] == "impact_ledger" for al in n.names):
                return True
        elif isinstance(n, ast.ImportFrom):
            if (n.module or "").split(".")[0] == "impact_ledger" or any(al.name == "impact_ledger"
                                                                         for al in n.names):
                return True
        elif isinstance(n, ast.Call):
            fn = _py_dotted(n.func)
            last = fn.rsplit(".", 1)[-1]
            strs = [x for a in list(n.args) + [k.value for k in n.keywords] for x in _py_strs_in(a)]
            if last in _PY_IMPORT_CALLS or fn in PY_EXEC_CALLS:
                if any("impact_ledger" in x or _TAMPER_KW_STRONG.search(x) for x in strs):
                    return True
    if mutates:
        # a file the code writes, renames or removes is named after the ledger
        wt: List[str] = []
        _py_script_hits(code, "/", wt)
        for t in wt:
            if os.path.basename(t.rstrip("/")).startswith("impact_ledger") or _TAMPER_KW_STRONG.search(t):
                return True
    return False


def _py_writes_only_source(code: str) -> bool:
    """Builder-3 (AS): the code writes only to literal paths that are not JSON
    or settings files (a .py test file getting a JSON fixture) and runs no
    shell, so JSON text naming the hooks-off key cannot reach a settings file."""
    if _PY_RUNS_SHELL.search(code):
        return False
    wt: List[str] = []
    try:
        if _py_script_hits(code, "/", wt) is None:
            return False
    except Unclassifiable:
        return False
    return bool(wt) and all("__x__" not in t and not t.lower().endswith((".json", ".jsonc")) and "settings" not in t.lower()
                            and "/.claude" not in t and not t.startswith("~") for t in wt)


def _py_tamper(P: Prepared, R: "_Resolver", out: List[Tuple[Hit, int]]) -> List[Tuple[int, int]]:
    """TAMPER in Python code run by the command (Builder-3 (P)). Returns the
    ranges it handled; text rules skip them. Code that does not parse is left
    to the text rules (fail-closed)."""
    import ast
    done: List[Tuple[int, int]] = []
    done.extend(_py_judged_spans(P))
    for a, b, tree, local in _parsed_py_ranges(P):
        if not local:
            continue                             # (N) runs on another host
        code = _range_code(P, a, b)
        hs = _py_script_hits(code, R.cwd) or []
        for h in hs:
            if h.trigger_id in ("S:TAMPER", "S:TAMPER-GOVSURFACE", "S:TAMPER-STATEGLOB"):
                out.append(_mk(h.trigger_id[2:], h.targets, max(a - 1, 0), "tamper"))
        mutates = script_api_used(code) or bool(_PY_RUNS_SHELL.search(code)) or "json.dump" in code
        if mutates and ".claude/" in code:
            # a ~/.claude glob that a file or glob call is given (not test data)
            hit = False
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = _py_dotted(node.func)
                if not (fn in _PY_GLOB_CALLS or fn in PY_FILE_CALLS or fn in PY_OPEN_CALLS or
                        fn.rsplit(".", 1)[-1] in ("glob", "rglob", "iglob", "Path")):
                    continue
                for a2 in list(node.args):
                    if any(".claude/" in x and _claude_glob_reaches(x, set()) for x in _py_strs_in(a2)):
                        hit = True
                        break
                if hit:
                    break
            if hit:
                out.append(_mk("TAMPER-STATEGLOB", [_cmd_target(P, "local", "tamper-stateglob")], max(a - 1, 0), "tamper"))
        if DISABLE_ALL_HOOKS in code:
            # Builder-3 (AQ): a Counter bump (x[key] += 1) or a read (Load) of
            # the key does not set it; an assignment, a dict literal or a keyword does
            counted = {id(n.target) for n in ast.walk(tree) if isinstance(n, ast.AugAssign)}
            for node in ast.walk(tree):     # a settings key is intent; JSON text only when written
                keyed = False
                if isinstance(node, ast.Dict):
                    keyed = any(isinstance(k, ast.Constant) and k.value == DISABLE_ALL_HOOKS for k in node.keys)
                elif isinstance(node, ast.Subscript) and (id(node) in counted or isinstance(node.ctx, ast.Load)):
                    keyed = False
                elif isinstance(node, ast.Subscript):
                    sl = node.slice
                    sl = getattr(sl, "value", sl) if type(sl).__name__ == "Index" else sl
                    keyed = isinstance(sl, ast.Constant) and sl.value == DISABLE_ALL_HOOKS
                elif isinstance(node, ast.keyword):
                    keyed = node.arg == DISABLE_ALL_HOOKS
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    keyed = mutates and bool(_DAH_JSON_TRUE.search(node.value)) and not _py_writes_only_source(code)
                if keyed:
                    out.append(_mk("TAMPER-GOVSURFACE", [_cmd_target(P, "local", "tamper-govsurface")], max(a - 1, 0), "tamper"))
                    break
    return done


def _backtick_operands(s: str, st: int, toks: List[str]) -> List[str]:
    """Builder-3 (Q) / Gemini B3-3. A verb inside `...` takes arguments up to
    the closing backtick. A verb outside one keeps every operand: a `...`
    among its arguments is one unknown word, and the words after it are still
    its operands (rm -rf `id -u` ~/.claude)."""
    if not any("`" in t for t in toks):
        return toks
    lo = st
    while lo > 0 and s[lo - 1] not in "\n;&|(" and st - lo < 4096:
        lo -= 1
    if s[lo:st].count("`") % 2 == 1:             # the verb itself runs inside `...`
        cut = next(i for i, t in enumerate(toks) if "`" in t)
        return toks[:cut] + [toks[cut].split("`", 1)[0]]
    out: List[str] = []
    inside = False
    for t in toks:
        n = t.count("`")
        if n % 2 == 1:
            inside = not inside
        elif not inside and n == 0:
            out.append(t)                        # words inside or holding `...` are unknown: skipped
    return out


def _fam_tamper(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out: List[Tuple[Hit, int]] = []
    s = P.s
    read_only = None
    # Builder-3 (P): Python code run by an interpreter is read through its AST
    # (_py_script_hits); text sites inside parsed Python are not shell.
    py_done = _py_tamper(P, R, out) if "python" in P.c else []

    def free(pos: int) -> bool:
        """A text site counts: not inside parsed Python, and on the local host (N)."""
        return not any(a <= pos < b for a, b in py_done) and _host_user(P, pos)[0] == "local"

    # H-4: shell verbs on a member of P or an ancestor of one (equality or ancestor, R4-NH)
    for m in _capped(_GOV_VERB_LIT.finditer(s), MAX_VERB_SITES):
        st = _command_word_start(s, m.start())
        if st is None or not _at_command_position(s, st) or not free(st):     # Builder-3 (Q)
            continue
        # Builder-3 (AF): inside a quoted payload (trap '...', ssh h '...') the
        # arguments end at the payload's closing quote
        toks = words_at(s, m.end(), _payload_end(P, st), 64)
        toks = _backtick_operands(s, st, toks)
        hitp = _gov_args_hit(P, R, st, toks, m.group(1))
        if hitp:
            out.append(_mk("TAMPER-GOVSURFACE", [file_target("local", hitp)], st, "tamper"))
    # H-4 / R4-NH: Python and script APIs with a literal path argument
    if "os." in s or "shutil." in s or "Path(" in s:
        for name, grp in (("PY-GOV-API", 5), ("PY-GOV-PATH", 2)):
            for m in rx(name).finditer(s):
                if not free(m.start()):
                    continue
                host, path, _cls = R.at(m.group(grp), m.start())
                if host == "local" and (is_govsurface_or_ancestor(path) or is_govsurface_or_ancestor(_realpath(path))):
                    out.append(_mk("TAMPER-GOVSURFACE", [file_target("local", path)], m.start(), "tamper"))
    # H-4: disableAllHooks in a non-read-only command, or written into a settings file
    if DISABLE_ALL_HOOKS in P.c:
        target = None
        for _pos, _trunc, words in iter_redirects(P.s, P.cb):
            if not free(_pos):
                continue
            w = next((x for x in words if SETTINGS_ANY_RE.search(x)), None)
            if w:
                target = resolve_path(w, "local", None, R.cwd)
                break
        # Builder-3 (S): the word as a settings key or assignment, not as prose
        # or a search pattern (H-4 narrowed; see verification.md T12 decisions)
        # (read on cb: a read-only command's argument still counts, data-command
        # quoted text (Q in the scan text) does not)
        if target is None and any(free(m.start()) and not any(x <= m.start() < y for x, y in P.qspans)
                                  for m in _DAH_KEY_TEXT.finditer(P.cb)):
            read_only = all_segments_read_only(s)
            if not read_only:
                target = ""
        if target is not None:
            tg = file_target("local", target) if target else _cmd_target(P, "local", "tamper-govsurface")
            out.append(_mk("TAMPER-GOVSURFACE", [tg], s.find(DISABLE_ALL_HOOKS) if DISABLE_ALL_HOOKS in s else 0,
                           "tamper"))
    # R4-NE: globs / variables under ~/.claude
    if ".claude/" in s or ".claude/" in P.cb:
        glob_hit = None
        # Builder-1c (Gemini G3b): redirect targets are read unmasked, so a
        # quoted target in a data segment (echo x > "$HOME/.claude/state/"*)
        # is seen.
        safe_vars = _loop_literal_vars(s) if "for" in s else set()
        # Builder-3 (AD): parsed Python is not shell text, so its `x=` and
        # path sites do not count toward the bounded-time cap (a 33 KB Python
        # heredoc was H-UNCLASSIFIABLE). Length preserving: positions hold.
        sf = _splice(s, py_done, True, " ") if py_done else s
        if ".claude/" in P.cb:
            for pos, _trunc, words in iter_redirects(s, P.cb):
                if free(pos) and any(".claude/" in w and _claude_glob_reaches(w.replace('"', "").replace("'", ""),
                                                                              safe_vars) for w in words):
                    glob_hit = pos
                    break
        seen_to = -1
        for m in _capped(_CLAUDE_LIT.finditer(sf), MAX_VERB_SITES):
            if glob_hit is not None:
                break
            if m.start() < seen_to:
                continue                         # same token, already judged whole
            a = m.start()
            while a > 0 and s[a - 1] not in _TOKEN_DELIMS and m.start() - a < 512:
                a -= 1
            b = m.end()
            while b < len(s) and s[b] not in _TOKEN_DELIMS and b - m.end() < 512:
                b += 1
            seen_to = b
            if not free(a) or _FIND_PATTERN_OPT.search(s, max(0, a - 32), a):
                continue                 # (N), (P); (O) a find match pattern is not a path
            tok = s[a:b].replace('"', "").replace("'", "")
            if _claude_glob_reaches(tok, safe_vars):
                glob_hit = a
                break
        if glob_hit is None:
            for am in _capped(_ASSIGN_ANY.finditer(sf), MAX_VERB_SITES):
                if not free(am.start()):
                    continue
                val = am.group(2).replace('"', "").replace("'", "")
                if ".claude/" in val and (_claude_glob_reaches(val, safe_vars) or _TAMPER_KW.search(val)):
                    var = am.group(1)
                    if re.search(r"\$\{?" + re.escape(var) + r"\b", P.cb[am.end():]):
                        glob_hit = am.start()
                        break
        if glob_hit is not None:
            if read_only is None:
                read_only = all_segments_read_only(s)
            if not read_only:
                out.append(_mk("TAMPER-STATEGLOB", [_cmd_target(P, "local", "tamper-stateglob")], glob_hit, "tamper"))
    return out


# ---------------------------------------------------------------------------
# T6: BROAD catalogue (§2.7). Runs only when no HIGH/TAMPER hit was found.
# Targets are cmd:<host>:<id>:<sha12> unless a file is named.
# ---------------------------------------------------------------------------

LABELS.update({
    "B-LAUNCHCTL": "launchctl load/bootstrap/enable/kickstart",
    "B-SYSTEMCTL": "systemctl restart/reload/enable/start/daemon-reload/edit",
    "B-DOCKER": "docker restart/update/network create, compose up/restart/create",
    "B-HTTP": "sends a PUT, or a POST/data request to a non-localhost URL",
    "B-MV-RM": "moves or removes a file",
    "B-GIT-REMOTE": "changes git remotes/global config or discards changes to a config path",
    "B-GH-REPO": "changes GitHub repo settings, secrets or variables",
    "B-PKG": "uninstalls or upgrades packages, or stops brew services",
    "B-KILL": "kills processes",
    "B-SYSTEMD-SVC": "restarts, starts or reloads a service or pm2 process",
    "B-CODE-HTTP": "issues a mutating HTTP request from inline code",
    "B-HEREDOC-DATA": "writes data whose text matches a HIGH trigger",
})

BASH_REGEX.update({
    "B-LAUNCHCTL": r"\blaunchctl" + SEP + OPTS + r"(load|bootstrap|enable|kickstart)\b",
    "B-SYSTEMCTL": (r"\bsystemctl" + SEP + LOPTS + r"(restart|reload|enable|start|daemon-reload|edit|set-property|"
                    r"reset-failed)\b"),
    "B-DOCKER": r"\bdocker" + SEP + r"(restart|update|network" + SEP + r"(create|connect))\b",
    "B-COMPOSE": r"\bdocker[\s-]compose\b" + GAP + r"[ \t](up|restart|create)(?![\w-])",
    "B-GIT-REMOTE": (r"\bgit" + SEP + r"(config" + SEP + r"(--global|--system)|remote" + SEP +
                     r"(set-url|rename|remove|rm))\b"),
    "B-GIT-DISCARD": r"\bgit" + SEP + r"(checkout|restore)\b" + GAP + r"[ \t]--\s",
    "B-GH-REPO": (r"\bgh" + SEP + r"(repo" + SEP + r"(edit|archive|rename)|secret" + SEP + r"(set|delete)|variable" +
                  SEP + r"(set|delete))\b"),
    "B-BREW": r"\bbrew" + SEP + r"(uninstall|remove|upgrade|services" + SEP + r"(stop|restart))\b",
    "B-NPM": r"\bnpm" + SEP + r"(uninstall|rm)\b" + GAP + r"[ \t]-g\b",
    "B-PIP": r"\bpip3?" + SEP + r"uninstall\b",
    "B-KILL": r"\b(pkill|killall)\b|\bkill\s+-?(9|KILL|TERM)\b",
    "B-SERVICE": r"\bservice" + SEP + r"[^\s'\",\[\]]+" + SEP + r"(restart|start|reload|force-reload)\b",
    "B-PM2": r"\bpm2" + SEP + r"(restart|reload|start)\b",
    "B-CODE-LIB": r"requests\.|urllib|httpx|fetch\(|axios|http\.request",
    "B-CODE-METHOD": r"(?i)\b(patch|delete|put)\b|method\s*[:=]\s*[\"'](PATCH|DELETE|PUT)",
})

_LOCALHOSTS = re.compile(r"^(localhost|127\.0\.0\.1|0\.0\.0\.0|\[?::1\]?)(_\d+)?$")


def _simple_broad(P: Prepared, name: str, tid: str, needle: str) -> List[Tuple[Hit, int]]:
    out = []
    if needle not in P.low:
        return out
    for m in _capped(rx(name).finditer(P.s)):
        host, _u = _host_user(P, m.start())
        out.append(_mk(tid, [_cmd_target(P, host, tid)], m.start(), "broad"))
    return out


def _fam_broad_simple(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out: List[Tuple[Hit, int]] = []
    for name, tid, needle in (("B-LAUNCHCTL", "B-LAUNCHCTL", "launchctl"), ("B-SYSTEMCTL", "B-SYSTEMCTL", "systemctl"),
                              ("B-DOCKER", "B-DOCKER", "docker"), ("B-COMPOSE", "B-DOCKER", "compose"),
                              ("B-GIT-REMOTE", "B-GIT-REMOTE", "git"), ("B-GH-REPO", "B-GH-REPO", "gh"),
                              ("B-BREW", "B-PKG", "brew"), ("B-NPM", "B-PKG", "npm"), ("B-PIP", "B-PKG", "pip"),
                              ("B-KILL", "B-KILL", "kill"), ("B-SERVICE", "B-SYSTEMD-SVC", "service"),
                              ("B-PM2", "B-SYSTEMD-SVC", "pm2")):
        out.extend(_simple_broad(P, name, tid, needle))
    return out


def _fam_broad_git_discard(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "git" not in P.low:
        return out
    for m in _capped(rx("B-GIT-DISCARD").finditer(P.s)):
        for tok in _opt_args(words_at(P.s, m.end(), len(P.s), 32)):
            host, path, cls = R.at(tok, m.start())
            if cls:
                out.append(_mk("B-GIT-REMOTE", [file_target(host, cls[2])], m.start(), "broad"))
    return out


def _fam_broad_http(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    for kind, st, end in _http_invocations(P):
        if kind not in ("curl", "httpie"):
            continue
        toks = words_at(P.s, end, len(P.s), 200)
        r = _parse_curl_like(toks) if kind == "curl" else _parse_httpie(toks)
        method = (r.method or "").upper()
        if not method:
            method = "PUT" if r.upload else ("POST" if r.has_data and not r.get_flag else "GET")
        host, path = _url_parts(r.url)
        lm = _LOCALHOSTS.match(host)
        local = bool(lm) and not _local_api_port((lm.group(2) or "")[1:])
        if method == "PUT" or (method == "POST" and not local):
            out.append(_mk("B-HTTP", ["http:%s:%s %s" % (host, method, path)], st, "broad"))
    return out


_MVRM_LIT = re.compile(r"(mv|rm)(?=[ \t])")


def _fam_broad_mvrm(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    for m in _capped(_MVRM_LIT.finditer(P.s), MAX_VERB_SITES):
        st = _command_word_start(P.s, m.start())
        if st is None:
            continue
        toks = words_at(P.s, m.end(), len(P.s), 64)
        if m.group(1) == "rm" and any(t == "--recursive" or (t.startswith("-") and not t.startswith("--") and
                                                             ("r" in t or "R" in t)) for t in toks):
            continue
        for tok in _opt_args(toks):
            host, path, _cls = R.at(tok, st)
            real = R.realpath(path) if host == "local" and path.startswith("/") else path
            if is_scratch(real):
                continue
            out.append(_mk("B-MV-RM", [file_target(host, real)], st, "broad"))
    return out


_CODE_HEAD_LIT = re.compile(r"(python3?|python3\.\d+|node)(?=[ \t])")
_CODE_LIB_LITS = ("requests.", "urllib", "httpx", "fetch(", "axios", "http.request")


def _fam_broad_code_http(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    # H-8: literal prefilter (each B-CODE-LIB alternative is one of these literals)
    if not any(k in P.s for k in _CODE_LIB_LITS) or not rx("B-CODE-LIB").search(P.s):
        return out
    starts = [g.start for g in P.segs]
    for m in _capped(_CODE_HEAD_LIT.finditer(P.s)):
        st = _command_word_start(P.s, m.start())
        if st is None:
            continue
        idx = max(bisect.bisect_right(starts, st) - 1, 0)
        seg = P.segs[idx]
        toks = words_at(P.s, m.end(), seg.end, 8)
        inline = any(t in ("-c", "-e", "--eval") for t in toks)
        bodies = [P.s[d.body_start:d.body_end] for d in P.docs if d.seg == idx]
        if not inline and not bodies:
            continue
        code = P.s[m.end():seg.end] + "\n" + "\n".join(bodies)
        if rx("B-CODE-LIB").search(code) and rx("B-CODE-METHOD").search(code):
            host, _u = _host_user(P, st)
            out.append(_mk("B-CODE-HTTP", [_cmd_target(P, host, "B-CODE-HTTP")], st, "broad"))
    return out


# Global package-manager changes. `corepack enable` repoints the global pnpm/pnpx shims (for
# example in /opt/homebrew/bin) for every project, and the repair (`corepack disable pnpm
# pnpx; npm i -g pnpm@...`) is just as machine-wide. Project-local installs
# stay unclassified; only the machine-wide forms are HIGH. Global removals keep the spec's
# B-PKG tier (spec §2.6 table: `npm uninstall|rm ... -g` is BROAD).
LABELS["H-PKGMGR"] = "changes a global package manager or globally installed package (corepack/npm -g/pnpm -g/yarn global)"
HINTS["H-PKGMGR"] = ("projects, launchd/cron jobs and hooks that call this tool or package by bare name from PATH "
                     "(`which -a <tool>`, `grep -rn '<tool> ' ~/Library/LaunchAgents ~/.claude/scripts`), and the "
                     "version each project pins (packageManager in package.json)")
BASH_REGEX.update({
    "H-PKGMGR-COREPACK": r"(?<![\w.-])corepack" + SEP + LOPTS + r"(enable|disable|install|prepare)(?![\w-])",
    "H-PKGMGR-NPM": (r"(?<![\w.-])(npm|pnpm)" + SEP + LOPTS + r"(?:--location" + SEP + r"global" + SEP + r")?" + LOPTS + r"(i|in|ins|inst|insta|instal|install|isntall|add|"
                     r"update|up|upgrade|udpate|link|ln)(?![\w-])"),
    "H-PKGMGR-YARN": r"(?<![\w.-])yarn" + SEP + r"global" + SEP + r"(add|remove|upgrade)(?![\w-])",
})
_GLOBAL_FLAG = re.compile(r"^(?:-g|--global|--location=global)$")


def _fam_pkgmgr(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    low = P.low
    if "corepack" not in low and "npm" not in low and "yarn" not in low:
        return out
    for m in _capped(rx("H-PKGMGR-COREPACK").finditer(P.s)):
        args = simple_args(P.s, m.start(), len(P.s))
        sub = m.group(1)
        if sub == "install" and not any(_GLOBAL_FLAG.match(a) for a in args):
            continue
        if sub == "prepare" and "--activate" not in args:
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-PKGMGR", ["tool:%s:corepack-global" % host], m.start()))
    for m in _capped(rx("H-PKGMGR-NPM").finditer(P.s)):
        args = simple_args(P.s, m.start(), len(P.s))
        if not any(_GLOBAL_FLAG.match(a) for a in args) and not (
                "--location" in args and args[args.index("--location") + 1:][:1] == ["global"]):
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-PKGMGR", ["tool:%s:%s-global" % (host, m.group(1))], m.start()))
    for m in _capped(rx("H-PKGMGR-YARN").finditer(P.s)):
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-PKGMGR", ["tool:%s:yarn-global" % host], m.start()))
    return out


# ---- W5-6 (spec §20.2): the wider HIGH catalogue ----
# Destructive verbs of cloud, cluster, infrastructure-as-code, datastore, registry and
# secret-vault CLIs, and git branch deletion. Read-only verbs stay non-triggers, and
# `terraform apply` without -destroy stays one (§2.8 amended).
LABELS.update({
    "H-CLOUD-CLI": "deletes, stops or detaches a cloud resource (aws/gcloud/az/doctl)",
    "H-KUBECTL": "deletes, drains or cordons a Kubernetes resource or scales it to zero (kubectl)",
    "H-HELM": "uninstalls or rolls back a Helm release",
    "H-TERRAFORM": "destroys Terraform/OpenTofu-managed infrastructure or removes it from the state",
    "H-WRANGLER": "deletes a Cloudflare Worker or Workers resource (wrangler)",
    "H-REDIS-FLUSH": "flushes a Redis/Valkey/KeyDB database",
    "H-MONGO-DROP": "drops a MongoDB database or collection",
    "H-NPM-UNPUBLISH": "unpublishes a package from the npm registry",
    "H-VAULT-DELETE": "deletes a secret or disables a secrets engine (infisical/vault)",
    "H-GIT-PUSH-DELETE": "deletes a remote git branch or ref (git push --delete/:ref/--prune/--mirror)",
})
HINTS.update({
    "H-CLOUD-CLI": ("what runs on or reads from the resource (DNS records, load balancers, backups, jobs, other "
                    "accounts' IAM), from the provider's console or `describe`/`list` output before and after"),
    "H-KUBECTL": ("workloads scheduled on the node or selected by the resource, services and ingresses that route "
                  "to it, PodDisruptionBudgets"),
    "H-HELM": "the release's services, jobs and PVCs (`helm get manifest <release>`), and what calls them",
    "H-TERRAFORM": ("every resource in the state (`terraform state list`), and what outside the state points at "
                    "them (DNS, peered networks, other stacks' remote state)"),
    "H-WRANGLER": "routes, custom domains and Workers bound to the resource (`wrangler.toml` bindings)",
    "H-REDIS-FLUSH": "every client of that Redis database: sessions, queues, caches, rate limits",
    "H-MONGO-DROP": "services and jobs that read the database or collection, and the latest backup",
    "H-NPM-UNPUBLISH": "packages and lockfiles that pin the version (`npm view <pkg> dependents`)",
    "H-VAULT-DELETE": ("every .env render, launchd job and service that reads the secret by name "
                       "(`grep -rn '<NAME>'`)"),
    "H-GIT-PUSH-DELETE": "open pull requests from the branch, CI and deploy jobs that track it, other clones",
})
BASH_REGEX.update({
    "H-CLOUD-AWS": r"(?<![\w.-])aws(?![\w.-])",
    "H-CLOUD-GCLOUD": r"(?<![\w.-])gcloud(?![\w.-])",
    "H-CLOUD-AZ": r"(?<![\w.-])az(?![\w.-])",
    "H-CLOUD-DOCTL": r"(?<![\w.-])doctl(?![\w.-])",
    "H-KUBECTL": r"(?<![\w.-])kubectl(?![\w.-])",
    "H-HELM": r"(?<![\w.-])helm(?![\w.-])",
    "H-TERRAFORM": r"(?<![\w.-])terraform(?![\w.-])",
    "H-TOFU": r"(?<![\w.-])tofu(?![\w.-])",
    "H-WRANGLER": r"(?<![\w.-])wrangler(?![\w.-])",
    "H-REDIS-FLUSH": (r"(?<![\w.-])(redis-cli|valkey-cli|keydb-cli)(?![\w-])" + GAP +
                      r"(?<![\w-])(flushall|flushdb)(?![\w-])"),
    "H-REDIS-CLI": r"(?<![\w.-])(redis-cli|valkey-cli|keydb-cli)(?![\w-])",
    "H-MONGO-SHELL": r"(?:(?<![\w./-])|(?<=bin/))mongo(?:sh)?(?![\w./-])",
    "H-MONGO-IMPORT": r"(?<![\w.-])mongoimport(?![\w.-])",
    "H-MONGO-RESTORE": r"(?<![\w.-])mongorestore(?![\w.-])",
    "H-NPM-UNPUBLISH": r"(?<![\w.-])(npm|pnpm|yarn)" + SEP + LOPTS + r"unpublish(?![\w-])",
    "H-VAULT-INFISICAL": r"(?<![\w.-])infisical(?![\w.-])",
    "H-VAULT-VAULT": r"(?<![\w.-])vault(?![\w.-])",
    "H-GIT-PUSH": r"(?<![\w.-])git(?![\w.-])",
})
BASH_REGEX_FLAGS.update({"H-REDIS-FLUSH": re.IGNORECASE})
_W5_OBJ_BAD = re.compile(r"[^a-z0-9._/@-]")
_W5_REDIR_OP = re.compile(r"^(?:\d+|&)?(?:[<>]+&?|>\|)$")
_W5_REDIR_WORD = re.compile(r"^(?:\d+|&)?[<>]")
_AWS_VALUE_OPTS = ("--region", "--profile", "--output", "--endpoint-url", "--query", "--color", "--ca-bundle",
                   "--cli-read-timeout", "--cli-connect-timeout")
_AWS_DESTRUCTIVE_OP = re.compile(r"^(delete|terminate|remove|deregister|detach|disassociate|revoke|stop|disable|"
                                 r"purge|cancel|reboot|reset)(-|$)")
_CLOUD_VALUE_OPTS = ("--project", "--zone", "--region", "--format", "--account", "--configuration", "--subscription",
                     "-g", "--resource-group", "--context", "-t", "--access-token")
# cli -> (verbs, verb prefixes) for gcloud, az and doctl
_CLOUD_VERBS: Dict[str, Tuple[frozenset, Tuple[str, ...]]] = {
    "gcloud": (frozenset("delete stop disable reset suspend deprecate abandon-instances set-iam-policy remove".split()),
               ("delete-", "remove-", "detach-")),
    "az": (frozenset("delete remove stop deallocate disable purge revoke detach".split()), ("delete-", "remove-")),
    "doctl": (frozenset("delete del d rm remove destroy power-off shutdown detach".split()), ()),
}
_KUBECTL_VALUE_OPTS = ("-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-l", "--selector",
                       "-o", "--output", "-f", "--filename")
_KUBECTL_VERBS = {"delete", "drain", "cordon"}
_HELM_VALUE_OPTS = ("-n", "--namespace", "--kube-context", "--kubeconfig")
_HELM_VERBS = {"uninstall", "delete", "del", "un", "rollback"}
_VAULT_VALUE_OPTS = ("-address", "-namespace", "-mount")
_VAULT_VERBS = (["kv", "metadata", "delete"], ["kv", "delete"], ["kv", "destroy"], ["secrets", "disable"], ["delete"])
_GIT_VALUE_OPTS = ("-C", "-c", "--git-dir", "--work-tree")
_REDIS_FLUSH_WORD = re.compile(r"(?<![\w-])(flushall|flushdb)(?![\w-])", re.IGNORECASE)
_MONGO_DROP = re.compile(r"dropDatabase|dropCollection|\.drop\s*\(")


def _w5_obj(text: str) -> str:
    """§20.2: a target object is lower-cased and keeps only [a-z0-9._/@-]."""
    return _W5_OBJ_BAD.sub("_", text.lower())


def _w5_words(P: Prepared, end: int) -> Optional[List[str]]:
    """§20.2 shared parsing rule: the words after a tool's head in its segment
    (simple_args, capped at 32), redirections and their targets left out. None
    when the words include --dry-run=<anything> (the per-family step-7 drop)."""
    words: List[str] = []
    skip = False
    for w in simple_args(P.s, end, len(P.s)):
        if skip:
            skip = False
            continue
        if _W5_REDIR_WORD.match(w):
            skip = bool(_W5_REDIR_OP.match(w))     # a bare operator: its target is the next word
            continue
        words.append(w)
    if any(w.startswith("--dry-run=") for w in words):
        return None
    return words


def _w5_sites(P: Prepared, name: str, head_group: int = 0):
    """(match, words) for each site of the catalogue regex `name` (§20.2); the
    words start at the end of group head_group."""
    for m in _capped(rx(name).finditer(P.s), MAX_VERB_SITES):
        words = _w5_words(P, m.end(head_group))
        if words is not None:
            yield m, words


def _w5_pipeline_text(P: Prepared, pos: int, bodies: bool, own: bool) -> str:
    """The unmasked text of every segment piped into or out of the segment
    holding pos (and of that segment when own is set), with their heredoc
    bodies when bodies is set (§20.2)."""
    starts = [g.start for g in P.segs]
    idx = max(bisect.bisect_right(starts, pos) - 1, 0)
    first = idx
    while first > 0 and P.segs[first - 1].sep == "|" and idx - first < 64:
        first -= 1
    chain = [i for i in [first] + _piped_chain(P.segs, first) if own or i != idx]
    parts = [P.c[P.segs[i].start:P.segs[i].end] for i in chain]
    if bodies:
        parts.extend(P.c[d.body_start:d.body_end] for d in P.docs if d.seg in chain)
    return "\n".join(parts)


def _cloud_verb_end(cli: str, pos: List[str], words: List[str]) -> Optional[int]:
    """Number of positionals up to and including the destructive verb, or None (§20.2 H-CLOUD-CLI)."""
    if cli == "aws":
        svc, op = (pos + ["", ""])[:2]
        if _AWS_DESTRUCTIVE_OP.match(op) or (svc == "s3" and op in ("rm", "rb")) or op == "mv" or \
                (op == "sync" and "--delete" in words):
            return 2
        return None
    verbs, prefixes = _CLOUD_VERBS[cli]
    for i, p in enumerate(pos[:5]):
        if p in verbs or p.startswith(prefixes):
            return i + 1
    return None


def _fam_cloud_cli(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    for name, cli in (("H-CLOUD-AWS", "aws"), ("H-CLOUD-GCLOUD", "gcloud"), ("H-CLOUD-AZ", "az"),
                      ("H-CLOUD-DOCTL", "doctl")):
        if cli not in P.low:
            continue
        for m, words in _w5_sites(P, name):
            pos = _opt_args(words, _AWS_VALUE_OPTS if cli == "aws" else _CLOUD_VALUE_OPTS)
            cloud_n = _cloud_verb_end(cli, pos, words)
            if cloud_n is None:
                continue
            host, _u = _host_user(P, m.start())
            out.append(_mk("H-CLOUD-CLI", ["tool:%s:%s" % (host, _w5_obj("-".join([cli] + pos[:cloud_n])))],
                           m.start()))
    return out


def _fam_kubectl(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "kubectl" not in P.low:
        return out
    for m, words in _w5_sites(P, "H-KUBECTL"):
        pos = _opt_args(words, _KUBECTL_VALUE_OPTS)
        verb = pos[0] if pos else ""
        zero = verb == "scale" and ("--replicas=0" in words or
                                    any(a == "--replicas" and b == "0" for a, b in zip(words, words[1:])))
        if not (verb in _KUBECTL_VERBS or zero):
            continue
        host, _u = _host_user(P, m.start())
        obj = "kubectl-" + verb + ("-" + pos[1].replace("/", "-") if len(pos) > 1 else "")
        out.append(_mk("H-KUBECTL", ["tool:%s:%s" % (host, _w5_obj(obj))], m.start()))
    return out


def _fam_helm(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "helm" not in P.low:
        return out
    for m, words in _w5_sites(P, "H-HELM"):
        pos = _opt_args(words, _HELM_VALUE_OPTS)
        if not pos or pos[0] not in _HELM_VERBS:
            continue
        host, _u = _host_user(P, m.start())
        obj = "helm-" + (pos[1] if len(pos) > 1 else "unknown")
        out.append(_mk("H-HELM", ["tool:%s:%s" % (host, _w5_obj(obj))], m.start()))
    return out


def _fam_terraform(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "terraform" not in P.low and "tofu" not in P.low:
        return out
    for name in ("H-TERRAFORM", "H-TOFU"):
        for m, words in _w5_sites(P, name):
            chdir = None
            pos: List[str] = []
            for w in words:
                if w.startswith("-"):
                    if not pos and w.startswith("-chdir="):
                        chdir = w[len("-chdir="):]       # a leading -chdir=DIR is skipped and remembered
                    continue
                pos.append(w)
            destroys = pos[:1] == ["destroy"] or pos[:2] == ["state", "rm"] or (
                pos[:1] == ["apply"] and ("-destroy" in words or "--destroy" in words))
            if not destroys:
                continue
            host, _u = _host_user(P, m.start())
            if chdir is not None:
                d = os.path.basename(chdir.rstrip("/")) or "unknown"
            elif host == "local":
                d = os.path.basename(R.cwd.rstrip("/")) or "unknown"
            else:
                d = "unknown"
            out.append(_mk("H-TERRAFORM", ["tool:%s:%s" % (host, _w5_obj("terraform-" + d))], m.start()))
    return out


def _fam_wrangler(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "wrangler" not in P.low:
        return out
    for m, words in _w5_sites(P, "H-WRANGLER"):
        pos = _opt_args(words)
        k = next((i for i, p in enumerate(pos[:4]) if p == "delete"), None)
        if k is None:
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-WRANGLER", ["tool:%s:%s" % (host, _w5_obj("-".join(["wrangler"] + pos[:k + 1])))],
                       m.start()))
    return out


def _fam_redis_flush(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "-cli" not in P.low:
        return out
    for m, _words in _w5_sites(P, "H-REDIS-FLUSH", 1):
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-REDIS-FLUSH", ["tool:%s:redis-%s" % (host, m.group(2).lower())], m.start()))
    for m, _words in _w5_sites(P, "H-REDIS-CLI"):
        flushes = sorted({w.lower() for w in _REDIS_FLUSH_WORD.findall(_w5_pipeline_text(P, m.start(), False,
                                                                                            False))})
        if not flushes:
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-REDIS-FLUSH", ["tool:%s:redis-%s" % (host, f) for f in flushes], m.start()))
    return out


def _fam_mongo_drop(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "mongo" not in P.low:
        return out
    for m, _words in _w5_sites(P, "H-MONGO-SHELL"):
        if not _MONGO_DROP.search(_w5_pipeline_text(P, m.start(), True, True)):
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-MONGO-DROP", ["tool:%s:mongo-drop" % host], m.start()))
    for name in ("H-MONGO-IMPORT", "H-MONGO-RESTORE"):
        for m, words in _w5_sites(P, name):
            if "--drop" not in words:
                continue
            host, _u = _host_user(P, m.start())
            out.append(_mk("H-MONGO-DROP", ["tool:%s:mongo-drop" % host], m.start()))
    return out


def _fam_npm_unpublish(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "unpublish" not in P.low:
        return out
    for m, words in _w5_sites(P, "H-NPM-UNPUBLISH"):
        pos = _opt_args(words)
        host, _u = _host_user(P, m.start())
        obj = "npm-unpublish-" + (pos[0] if pos else "all")
        out.append(_mk("H-NPM-UNPUBLISH", ["tool:%s:%s" % (host, _w5_obj(obj))], m.start()))
    return out


def _vault_verb_len(tool: str, pos: List[str]) -> int:
    """Number of positionals naming the destructive verb, 0 for none (§20.2 H-VAULT-DELETE)."""
    if tool == "infisical":
        return 2 if pos[:2] == ["secrets", "delete"] else 0
    return next((len(v) for v in _VAULT_VERBS if pos[:len(v)] == v), 0)


def _fam_vault_delete(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    for name, tool in (("H-VAULT-INFISICAL", "infisical"), ("H-VAULT-VAULT", "vault")):
        if tool not in P.low:
            continue
        for m, words in _w5_sites(P, name):
            pos = _opt_args(words, _VAULT_VALUE_OPTS if tool == "vault" else ())
            vlen = _vault_verb_len(tool, pos)
            if not vlen:
                continue
            host, _u = _host_user(P, m.start())
            out.append(_mk("H-VAULT-DELETE", ["tool:%s:%s" % (host, _w5_obj("-".join([tool] + pos[:vlen])))],
                           m.start()))
    return out


def _fam_git_push_delete(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    out = []
    if "push" not in P.low:
        return out
    for m, words in _w5_sites(P, "H-GIT-PUSH"):
        i = 0
        while i < len(words) and words[i].startswith("-") and len(words[i]) > 1:
            i += 2 if words[i] in _GIT_VALUE_OPTS else 1
        if i >= len(words) or words[i] != "push":
            continue
        rest = words[i + 1:]
        if "-n" in rest:
            continue                                     # §20.2: -n is git push's dry run
        pos = _opt_args(rest, _GIT_VALUE_OPTS)
        remote = pos[0] if pos else "default"
        deleting = any(w == "--delete" or _short_opt_has(w, "d") for w in rest)
        gone = [r[1:] if r.startswith(":") else r for r in pos[1:]
                if (deleting or r.startswith(":")) and r != ":"]   # a bare ":" pushes matching branches
        gone += [flag for flag in ("prune", "mirror") if "--" + flag in rest]
        if not gone:
            continue
        host, _u = _host_user(P, m.start())
        out.append(_mk("H-GIT-PUSH-DELETE", ["tool:%s:%s" % (host, _w5_obj("git-push-delete-%s/%s" % (remote, r)))
                                             for r in gone], m.start()))
    return out


BROAD_FAMILIES.extend([
    ("B-SIMPLE", _fam_broad_simple), ("B-GIT-DISCARD", _fam_broad_git_discard), ("B-HTTP", _fam_broad_http),
    ("B-MV-RM", _fam_broad_mvrm), ("B-CODE-HTTP", _fam_broad_code_http),
])

HIGH_FAMILIES.extend([
    ("H-LAUNCHCTL", _fam_launchctl), ("H-SYSTEMCTL", _fam_systemctl), ("H-SERVICE", _fam_service),
    ("H-PM2", _fam_pm2), ("H-KILL-DAEMON", _fam_kill_daemon), ("H-CRONTAB", _fam_crontab),
    ("H-DOCKER", _fam_docker), ("H-COMPOSE", _fam_compose), ("H-FIREWALL", _fam_firewall),
    ("H-ACCOUNT", _fam_account), ("H-PERMS", _fam_perms), ("H-HTTP", _fam_http),
    ("PATH-WRITE", _fam_path_write), ("H-NETBIRD", _fam_netbird), ("H-KEYCHAIN", _fam_keychain),
    ("H-SSHCOPYID", _fam_sshcopyid), ("H-PKGMGR", _fam_pkgmgr),
    ("H-CLOUD-CLI", _fam_cloud_cli), ("H-KUBECTL", _fam_kubectl), ("H-HELM", _fam_helm),
    ("H-TERRAFORM", _fam_terraform), ("H-WRANGLER", _fam_wrangler), ("H-REDIS-FLUSH", _fam_redis_flush),
    ("H-MONGO-DROP", _fam_mongo_drop), ("H-NPM-UNPUBLISH", _fam_npm_unpublish),
    ("H-VAULT-DELETE", _fam_vault_delete), ("H-GIT-PUSH-DELETE", _fam_git_push_delete), ("TAMPER", _fam_tamper),
])
if CLI_WRAPPERS:
    HIGH_FAMILIES.append(("H-HTTP-WRAPPER", _fam_cli_wrapper))


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

_BASH_CACHE: Dict[str, object] = {}
SCHED_TOOLS = {"CronCreate", "CronDelete", "RemoteTrigger", "ScheduleWakeup"}


def classify(tool_name: str, tool_input: dict, cwd: str) -> List[Hit]:
    hits, _err = classify_with_status(tool_name, tool_input, cwd)
    return hits


def _raw_text(tool_name: str, tool_input: dict) -> str:
    """The text the fail-closed keyword check runs on (§16 H-8, R4-NF)."""
    try:
        if tool_name == "Bash":
            cmd = tool_input.get("command")
            return cmd if isinstance(cmd, str) else ""
        if tool_name in FILE_TOOLS:
            raw = tool_input.get("notebook_path") if tool_name == "NotebookEdit" else tool_input.get("file_path")
            path = raw if isinstance(raw, str) else ""
            parts = [path]
            for content in _file_contents(tool_name, tool_input):
                if is_script_shaped(path, content):
                    parts.append(content)
            return "\n".join(parts)
        return json.dumps(tool_input, sort_keys=True, default=str)
    except Exception:  # noqa: BLE001
        try:
            return str(tool_input)
        except Exception:  # noqa: BLE001
            return ""


SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".command", ".mk")
SCRIPT_BASENAMES = {"Makefile", "makefile"}
PY_EXEC_RE = re.compile(r"subprocess|os\.system|os\.popen|os\.exec|pty\.spawn")
_PY_LITERAL = re.compile(r"""(['"])([^'"\n]{1,1024})\1""")
MAX_PY_LITERALS = 200


def script_shaped_name(path: str) -> bool:
    base = os.path.basename(path or "")
    return base.lower().endswith(SCRIPT_SUFFIXES) or base in SCRIPT_BASENAMES


def _py_protected_literal(content: str, cwd: str) -> bool:
    """R4-NG: a string literal that resolves to an H-FILE, H-CONFIG-MVRM
    (B-FILE-CONFIG path) or TAMPER path. Too many path-like literals to check
    counts as protected (conservative: the file is then scanned)."""
    n = 0
    for m in _PY_LITERAL.finditer(content):
        lit = m.group(2).strip()
        if not lit or any(ch.isspace() for ch in lit):
            continue      # bare names count too: they resolve against the file's directory
        n += 1
        if n > MAX_PY_LITERALS:
            return True
        c = classify_resolved(resolve_path(lit, "local", None, cwd), "local")
        if c:
            return True
    return False


def is_script_shaped(path: str, content: str) -> bool:
    """§16 H-5 / §16b R4-NG."""
    if not isinstance(content, str) or not isinstance(path, str):
        return False
    if script_shaped_name(path) or content.startswith("#!"):
        return True
    if path.lower().endswith(".py"):
        if PY_EXEC_RE.search(content):
            return True
        if script_api_used(content) and _py_protected_literal(content, os.path.dirname(path) or "/"):
            return True
    return False


def _script_text_hits(text: str, cwd: str) -> List[Hit]:
    """§2.5 steps 4-7 plus the HIGH families on script text; HIGH and TAMPER
    hits become S:<id> (level high, coverable) with the script label prefix."""
    P = prepare(text, "local", depth=1)
    found = _dedupe(_bash_hits(P, cwd))
    if len(text) <= MAX_NORMALISE:
        for t in _extra_readings(text):          # B3-5 variables, B3R2 normalised and piped readings
            try:
                found = found + _dedupe(_bash_hits(prepare(t, "local", depth=1), cwd))
            except Unclassifiable:
                continue
    out: List[Hit] = []
    for h in _dedupe_hits(found):
        if h.level in ("high", "tamper") and not h.trigger_id.startswith("S:"):
            out.append(Hit("high", "S:" + h.trigger_id, "writes a script that " + h.label, list(h.targets)))
    return _dedupe_hits(out)


# Builder-3 (AO): spec 9.2 rule 2. These S:<id> classes failed the replay FP
# threshold after narrowing (S:H-ACCOUNT 7/12: account commands in container
# build scripts; S:H-CONFIG-MVRM 1/6: pruning rollback snapshots) and are
# BROAD. It applies where a script is written (Write/Edit content and
# script-target heredocs); Python or shell the command runs stays HIGH.
S_DEMOTED: Dict[str, str] = {"S:H-ACCOUNT": "B-SCRIPT-ACCOUNT", "S:H-CONFIG-MVRM": "B-SCRIPT-CONFIG-MVRM"}


def _demote_script_hits(hits: List[Hit]) -> List[Hit]:
    return [Hit("broad", S_DEMOTED[h.trigger_id], LABELS[S_DEMOTED[h.trigger_id]], list(h.targets))
            if h.trigger_id in S_DEMOTED else h for h in hits]


def _heredoc_targets(P: Prepared, d: Heredoc) -> List[str]:
    """Files the heredoc body lands in: redirect and tee targets of the
    owning segment and of every segment it is piped into (Builder-1c:
    cat <<EOF | tee fix.py, cat <<EOF | cat > fix.py)."""
    if d.seg >= len(P.segs):
        return []
    out: List[str] = []
    for i in [d.seg] + _piped_chain(P.segs, d.seg):
        seg = P.segs[i]
        for _pos, _trunc, words in iter_redirects(P.s, P.cb, seg.start, seg.end):
            out.extend(words)
        words = seg_words(P.cb, seg, 32)
        if head_of(words) == "tee":
            out.extend(_opt_args(words[1:]))
    return out


def _fam_heredoc(P: Prepared, R: "_Resolver") -> List[Tuple[Hit, int]]:
    """§16 H-5: data-heredoc bodies. Script-shaped (target name or #! first
    line) -> S:<id>; any other body with a HIGH catalogue hit -> BROAD
    B-HEREDOC-DATA (measurement only)."""
    out: List[Tuple[Hit, int]] = []
    if P.depth:
        return out
    for d in P.data_docs[:16]:
        body = P.c[d.body_start:d.body_end]
        if not body.strip():
            continue
        if len(body) > CONTENT_CAP:
            raise Unclassifiable("heredoc body over %d bytes" % CONTENT_CAP)
        # Builder-1c (Gemini G7): every target goes through is_script_shaped,
        # so a .py target with a file-write API on a protected literal (R4-NG)
        # or subprocess/os.system is script-shaped, like the Write tool.
        targets = [resolve_path(x, "local", None, R.cwd) for x in _heredoc_targets(P, d)]
        shaped = body.lstrip("\n").startswith("#!") or any(is_script_shaped(x, body) for x in targets)
        # Builder-3 (AE): a body written to a .py file (or with a python #!) is
        # Python, judged like a Write of that file (J); unparseable -> text.
        py_doc = any(_is_python_source(x, body) for x in targets) or _is_python_source("", body)
        py = None
        if py_doc:
            py = _py_script_hits(body, R.cwd)
            if py is None and _py_fragment_inert(body, R.cwd):
                py = []
        hits = py if py is not None else _script_text_hits(body, R.cwd)
        if not hits:
            continue
        if shaped:
            out.extend((h, d.opener) for h in _demote_script_hits(hits))
        else:
            tg = [_cmd_target(P, "local", "B-HEREDOC-DATA")]
            out.append(_mk("B-HEREDOC-DATA", tg, d.opener, "broad"))
    return out


HIGH_FAMILIES.append(("H-5-HEREDOC", _fam_heredoc))


# Stable class for a Bash command past a parser bound that names no HIGH keyword.
UNPARSED_CLASS = "unparsed"


def unclassifiable_hit(cls: str) -> Hit:
    return Hit("high", "H-UNCLASSIFIABLE", LABELS["H-UNCLASSIFIABLE"], ["cmd:local:unclassifiable-" + cls])


def classify_with_status(tool_name: str, tool_input: dict, cwd: str) -> Tuple[List[Hit], Optional[str]]:
    """Returns (hits, error). error is a short string when classification failed
    without a HIGH keyword (the gate logs internal_error and allows). With a HIGH
    keyword present, oversize input or an exception fails closed with
    H-UNCLASSIFIABLE and a stable per-class target (§16 H-8, §16b R4-NF). A Bash
    command past a parser bound fails closed with or without a keyword (target
    cmd:local:unclassifiable-unparsed)."""
    if not isinstance(tool_name, str):
        return [], None
    if tool_name not in FILE_TOOLS and tool_name != "Bash" and not tool_name.startswith("mcp__") \
            and tool_name not in SCHED_TOOLS:
        return [], None
    if not isinstance(tool_input, dict):
        tool_input = {}
    cwd = cwd if isinstance(cwd, str) and cwd.startswith("/") else "/"
    _WORDS_AT_CACHE[0] = None
    _REALPATH_MEMO.clear()
    _RESOLVED_MEMO.clear()
    _N_PARSED.clear()
    _TOKENIZE_MEMO.clear()
    try:
        if tool_name in FILE_TOOLS:
            return _classify_file_tool(tool_name, tool_input, cwd), None
        if tool_name == "Bash":
            cmd = tool_input.get("command")
            if not isinstance(cmd, str):
                return [], None
            if len(cmd) > BASH_CAP:
                raise Unclassifiable("bash command over %d bytes" % BASH_CAP)
            return _classify_bash(cmd, cwd), None
        return _classify_other(tool_name, tool_input, cwd), None
    except Exception as exc:  # noqa: BLE001 - fail closed with a HIGH keyword, or a Bash parser bound
        cls = keyword_class(_raw_text(tool_name, tool_input))
        if cls:
            return [unclassifiable_hit(cls)], None
        if tool_name == "Bash" and isinstance(exc, (Unclassifiable, RecursionError)):
            # 2026-11-10 review: a shell command past a parser bound was allowed when it named
            # no cleartext keyword, and an encoded payload names none
            # (`echo <base64> | base64 -d | bash` padded past MAX_SEPARATORS left before the
            # decode-to-interpreter check ran). The command runs as written, so it fails closed.
            return [unclassifiable_hit(UNPARSED_CLASS)], None
        return [], "%s: %s" % (type(exc).__name__, str(exc)[:200])


# ---------------------------------------------------------------------------
# T5: MCP (§2.4 D1, §16 M-4) and Claude Code scheduling tools (O3)
# ---------------------------------------------------------------------------

READ_VERBS = set("get list search read fetch describe query show find check status recall view inspect count "
                 "lookup preview validate".split())
HIGH_VERBS = set("delete remove revoke disable deactivate archive stop pause terminate suspend reset restore "
                 "recreate uninstall detach unlink rename move transfer sync update patch set edit change modify "
                 "replace configure destroy purge drop wipe deregister".split())
BROAD_VERBS = set("create add activate start install attach enable restart reboot kill shutdown rotate deploy "
                  "rollback execute run".split())
GITHUB_HIGH_VERBS = {"delete", "archive", "transfer", "rename"}
EXCLUDED_MCP_SERVERS = ["claude-memory", "bulletproof-memory", "claude_ai_memory", "obsidian", "playwright",
                        "firecrawl", "context7", "claude_ai_claude_docs", "claude_ai_elevenlabs", "askuserquestion"]
INFRA_MCP_SERVERS = ["hostinger", "n8n", "docker", "netbird", "cloudflare", "supabase", "coolify",
                     "portainer", "proxmox", "aws", "gcp", "vercel", "wazuh", "tailscale", "github"]
MCP_ID_KEYS = ["virtualMachineId", "vmId", "id", "workflowId", "domain", "domainName", "containerId", "container",
               "zoneId", "projectId", "project", "repo", "name"]
MCP_HOST_ID_KEYS = ["virtualMachineId", "host", "hostname", "id"]
COMMAND_ARG_KEYS = ("command", "cmd", "script", "code")
LABELS.update({
    "B-MCP-MUTATE": "calls a mutating MCP tool",
    "B-MCP-UNKNOWN": "calls an infrastructure MCP tool with no recognised verb",
    "B-SCHED-TOOL": "creates or changes a Claude Code schedule or trigger",
})

_CAMEL1 = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_CAMEL2 = re.compile(r"(?<=[A-Z])(?=[A-Z][a-z])")
_MCP_SPLIT = re.compile(r"[_\-\s]+")
_VERSION_TOK = re.compile(r"^v\d+$")


def mcp_tokens(tool: str) -> List[str]:
    t = _CAMEL2.sub("_", _CAMEL1.sub("_", tool))
    toks = [x.lower() for x in _MCP_SPLIT.split(t) if x]
    if toks and _VERSION_TOK.match(toks[-1]):
        toks.pop()
    return toks


def mcp_verb(toks: List[str]) -> Optional[str]:
    for t in toks:
        if t in READ_VERBS or t in HIGH_VERBS or t in BROAD_VERBS:
            return t
    return None


def _scalar_id(inp: dict, keys: List[str]) -> Optional[str]:
    for k in keys:
        v = inp.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v).strip()
    return None


def _mcp_command_args(inp: dict) -> List[str]:
    out: List[str] = []
    for k, v in inp.items():
        if k in COMMAND_ARG_KEYS and isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            for k2, v2 in v.items():
                if k2 in COMMAND_ARG_KEYS and isinstance(v2, str):
                    out.append(v2)
    return out[:16]


def _mcp_command_hits(server: str, inp: dict) -> List[Hit]:
    cmds = _mcp_command_args(inp)
    if not cmds:
        return []
    hid = _scalar_id(inp, MCP_HOST_ID_KEYS)
    host = "mcp-" + _HOST_OK.sub("-", server.lower()).strip("-")
    if hid:
        host += "-" + _HOST_OK.sub("-", hid.lower()).strip("-")
    out: List[Hit] = []
    for cmd in cmds:
        if len(cmd) > BASH_CAP:
            raise Unclassifiable("MCP command argument over %d bytes" % BASH_CAP)
        for h in _classify_bash(cmd, "/", base_host=host):
            if h.level in ("high", "tamper"):
                out.append(Hit("high", "M:" + h.trigger_id, "MCP command " + h.label, list(h.targets)))
    return out


def _classify_mcp(tool_name: str, inp: dict) -> List[Hit]:
    parts = tool_name.split("__")
    if len(parts) < 3 or not parts[1] or not "__".join(parts[2:]):
        return []
    server = parts[1]
    tool = "__".join(parts[2:])
    sl = server.lower()
    if any(x in sl for x in EXCLUDED_MCP_SERVERS):
        return []
    raw = json.dumps(inp, sort_keys=True, default=str)
    if len(raw) > MCP_CAP:
        raise Unclassifiable("MCP input over %d bytes" % MCP_CAP)
    hits = _mcp_command_hits(server, inp)
    verb = mcp_verb(mcp_tokens(tool))
    infra = any(x in sl for x in INFRA_MCP_SERVERS)
    ident = _scalar_id(inp, MCP_ID_KEYS) or sha12(raw)
    target = ("mcp:%s:%s:%s" % (server, tool, ident)).lower()
    if verb is None:
        if infra:
            hits.append(Hit("broad", "B-MCP-UNKNOWN", LABELS["B-MCP-UNKNOWN"], [target]))
    elif verb in READ_VERBS:
        pass
    elif infra and verb in HIGH_VERBS and ("github" not in sl or verb in GITHUB_HIGH_VERBS):
        hits.append(Hit("high", "H-MCP-INFRA", LABELS["H-MCP-INFRA"], [target]))
    elif verb in HIGH_VERBS or verb in BROAD_VERBS:
        hits.append(Hit("broad", "B-MCP-MUTATE", LABELS["B-MCP-MUTATE"], [target]))
    return hits


def _classify_other(tool_name: str, tool_input: dict, cwd: str) -> List[Hit]:
    if tool_name in SCHED_TOOLS:
        raw = json.dumps(tool_input, sort_keys=True, default=str)
        return [Hit("broad", "B-SCHED-TOOL", LABELS["B-SCHED-TOOL"],
                    [("tool:local:%s:%s" % (tool_name, sha12(raw))).lower()])]
    if tool_name.startswith("mcp__"):
        return _classify_mcp(tool_name, tool_input)
    return []
