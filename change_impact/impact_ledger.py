"""Impact ledger library and CLI for the change-impact gate (spec §3, §4).

Library: schema, ``validate_entry``, pattern validator, atomic O_NOFOLLOW I/O,
locking, corrupt handling, pruning, ``covered()``, ``ledger_key()`` and secret
masking (§16 M-1, M-5, M-7, L-1, H-6(b)).

Home (§16 H-3, §16b R4-H3, §18 R4-2): the home is the pwd home of the running
uid. ``$HOME`` is never read. ``CHANGE_IMPACT_TEST_HOME`` is honoured only in
test mode, i.e. when BOTH the abspath and the realpath of this file lie outside
``<pwd home>/.claude/scripts/governance``.

Raw ledger text exists only in the 0600 ledger file. Everything this module
prints goes through ``redact_secrets``.
"""
from __future__ import annotations

import datetime
import errno
import fcntl
import fnmatch
import hashlib
import json
import os
import pwd
import re
import stat
import sys
import time

# ---------------------------------------------------------------------------
# Constants (§3.1, §3.2, §3.3)
# ---------------------------------------------------------------------------

SCHEMA = "change-impact-ledger/v1"
KINDS = ("file", "launchd", "systemd", "cron", "docker", "compose", "firewall", "account", "http", "mcp",
         "netbird", "keychain", "pm2", "process", "tool", "cmd")
MAX_FILE_BYTES = 1024 * 1024
MAX_ENTRIES = 200
MAX_TARGETS = 20
MAX_PATTERN_LEN = 512
MAX_WILDCARDS = 2
TTL_SECONDS = 24 * 3600
FUTURE_SKEW_SECONDS = 300
MAX_APPLICATIONS = 100          # per entry; keeps a long session under the 1 MiB file limit
NOTE_READ_CAP = 1024 * 1024
PRUNE_ODDS = 50
PRUNE_AGE_DAYS = 30
TMP_PRUNE_AGE_SECONDS = 3600       # a save() tmp file older than this is crash debris (L6)
_TMP_NAME = re.compile(r"\.(?:json|stop\.txt)\.tmp\.\d+$")
INSTALLED_REL = os.path.join(".claude", "scripts", "governance")


def _estate_value(key: str, default):
    """One key from the operator's estate.json beside this module (see change_impact_classifier),
    or ``default``. Read from the module's own directory, never from env or $HOME."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "estate.json"),
                  encoding="utf-8") as fh:
            v = json.load(fh).get(key, default)
    except (OSError, ValueError, AttributeError):
        return default
    return v if type(v) is type(default) else default


# Notes vault (carried_forward evidence must name a note under <vault>/Projects/), relative to
# the account home. Overlay key "vault_rel"; the default is a neutral example location.
VAULT_REL = _estate_value("vault_rel", os.path.join("Documents", "Notes"))
TEST_HOME_VAR = "CHANGE_IMPACT_TEST_HOME"
LEDGER_SUBCOMMANDS = ("add", "update", "list", "close", "check", "repair")
LEDGER_INTERPRETERS = ("/usr/bin/python3", "python3")

ACCEPT_ACTION = "accepted_by_operator"
# Ledgers written before 0.3.4 use an earlier name for the accept action. A ledger that carries
# it still loads and validates, and the next write stores ACCEPT_ACTION in its place. The CLI
# offers only ACCEPT_ACTION; given the earlier name (in --dep or --action) it stores
# ACCEPT_ACTION, under the same quote rule. The earlier name is known here only by its sha256
# hex digest.
LEGACY_ACCEPT_ACTION_SHA256 = "47d6891c7b5044cbc9296cd7671241fa840e5c5d956543f2f14c1fd2002ebbbf"
ACTION_STATES = {
    "fix": ("planned", "verified"),
    ACCEPT_ACTION: ("accepted",),
    "carried_forward": ("carried_forward",),
}


def is_legacy_accept_action(action) -> bool:
    """True for the pre-0.3.4 accept action name (matched by its digest)."""
    if not isinstance(action, str) or not action.startswith("accepted_by_") or len(action) > 64:
        return False
    return hashlib.sha256(action.encode("utf-8", "surrogatepass")).hexdigest() == LEGACY_ACCEPT_ACTION_SHA256


def canonical_action(action):
    """The action name to store: the legacy accept name becomes ACCEPT_ACTION."""
    return ACCEPT_ACTION if is_legacy_accept_action(action) else action


def _canonicalise_actions(lg) -> None:
    """Rewrite legacy accept actions in a loaded ledger, so every write stores ACCEPT_ACTION."""
    for e in (lg.get("entries") if isinstance(lg, dict) else None) or []:
        for d in (e.get("dependents") if isinstance(e, dict) else None) or []:
            if isinstance(d, dict) and is_legacy_accept_action(d.get("action")):
                d["action"] = ACCEPT_ACTION


# Operator aliases for the accept action (estate.json overlay key "accept_action_aliases"): the
# word an operator's own policy text tells agents to use. The CLI takes an alias in --dep and
# --action and stores ACCEPT_ACTION, under the same rule (the operator's verbatim quote). An
# entry that is not a lower-case word, or that names another action or a state, is dropped, so
# an alias can never stand in for fix or carried_forward. Stored ledgers never hold an alias.
_ALIAS_OK = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_RESERVED_ACTION_WORDS = frozenset(("fix", "carried_forward", "planned", "verified", "accepted", ACCEPT_ACTION))


def _clean_accept_aliases(raw) -> tuple:
    out = []
    for a in raw if isinstance(raw, list) else []:
        if isinstance(a, str) and _ALIAS_OK.fullmatch(a) and a not in _RESERVED_ACTION_WORDS and a not in out:
            out.append(a)
    return tuple(out)


ACCEPT_ACTION_ALIASES = _clean_accept_aliases(_estate_value("accept_action_aliases", []))


def cli_action(action):
    """An action name as given to the CLI -> the name to store: ACCEPT_ACTION for the legacy
    accept name and for an estate alias, anything else unchanged (and validated as before)."""
    if isinstance(action, str) and (action in ACCEPT_ACTION_ALIASES or is_legacy_accept_action(action)):
        return ACCEPT_ACTION
    return action


STATUSES = ("open", "closed", "abandoned")

PLACEHOLDER_MARKERS = (
    "<what you are changing", "<exact command", "<what you found", "<dependent>", "<impact>",
    "<why nothing", "<command you ran", "<output excerpt", "<their exact words", "<folder>", "<reason>",
)
FILLER_VALUES = {"tbd", "todo", "n/a", "none", "-"}

_KEY_OK = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_HOST_OK = re.compile(r"^[a-z0-9._-]+$")


class LedgerError(Exception):
    """Unsafe directory, oversize ledger, or another refusal to write."""


class LockTimeout(Exception):
    """The ledger lock could not be taken within the timeout."""


# ---------------------------------------------------------------------------
# Home and test mode (H-3, R4-H3, §18 R4-2)
# ---------------------------------------------------------------------------

NO_PW_HOME = "/nonexistent"


def pw_home() -> str:
    """The password-database home, never $HOME (§16 H-3). A uid with no entry (a container
    run with --user <uid>, a CI sandbox) gets NO_PW_HOME: nothing is installed under it, so
    TEST_MODE is True and HOME_DIR is the test home or a fresh isolated dir."""
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return NO_PW_HOME


def _pw_name() -> str:
    """The account's password-database name, lower-cased; "" when the uid has no entry. Never
    $USER/$LOGNAME: a name added here stops counting as a target identifier."""
    try:
        return pwd.getpwuid(os.getuid()).pw_name.lower()
    except KeyError:
        return ""


def _under(path: str, base: str) -> bool:
    base = base.rstrip("/")
    return path == base or path.startswith(base + "/")


def compute_test_mode(file_path: str, home: str) -> bool:
    """Test mode only when BOTH abspath and realpath of ``file_path`` lie outside
    the installed governance dir (fail-safe, §18 R4-2)."""
    installed = os.path.join(home, INSTALLED_REL)
    a = os.path.dirname(os.path.abspath(file_path))
    r = os.path.dirname(os.path.realpath(file_path))
    installed_real = os.path.realpath(installed)
    inside = (_under(a, installed) or _under(r, installed) or _under(a, installed_real)
              or _under(r, installed_real))
    return not inside


def resolve_home(test_mode: bool, env=None) -> str:
    env = os.environ if env is None else env
    if test_mode:
        th = env.get(TEST_HOME_VAR) or ""
        if th.startswith("/") and os.path.isdir(th):
            return th.rstrip("/") or "/"
        return isolated_home()
    return pw_home()


def isolated_home() -> str:
    """CISO R4 (review of 3a9459f): test mode without a usable CHANGE_IMPACT_TEST_HOME gets a
    fresh per-process path under the temp dir (created only when something is written), never
    the pw home."""
    if not _ISOLATED:
        import tempfile
        _ISOLATED.append(os.path.join(tempfile.gettempdir(), "change-impact-isolated-%d-%s"
                                      % (os.getuid(), os.urandom(6).hex())))
    return _ISOLATED[0]


_ISOLATED = []


TEST_MODE = compute_test_mode(__file__, pw_home())
HOME_DIR = resolve_home(TEST_MODE)


class IsolationRefused(SystemExit):
    """A test-isolation refusal: exits 1 with the message on stderr, nothing written."""


def isolation_guard(home: str) -> str:
    """[T18-FIX] With CHANGE_IMPACT_TEST_HOME set, the state home must BE that directory and
    never the pw home. Independent of compute_test_mode / _under: the T13 mutation run stubs
    every ``-> bool`` function, and a wrong test-mode answer would send the test suites' fixture
    ledgers into the real ~/.claude/state. Production hooks run under env -i with
    a fixed allowlist and never carry the variable."""
    th = os.environ.get(TEST_HOME_VAR)
    if th is None:
        return home
    want = th.rstrip("/") or "/"
    real = pw_home().rstrip("/") or "/"
    if not want.startswith("/") or (home.rstrip("/") or "/") != want or want == real:
        raise IsolationRefused("impact_ledger: refusing: %s is set (%r) but the state home resolved to %s; "
                               "a test run never reads or writes the real ~/.claude/state" % (TEST_HOME_VAR, th, home))
    return home


def configure(home: str) -> None:
    """Point the library at ``home`` (the gate passes its own resolved home)."""
    global HOME_DIR
    HOME_DIR = isolation_guard(home.rstrip("/") or "/")


def home_dir() -> str:
    return HOME_DIR


def ledger_dir() -> str:
    return os.path.join(isolation_guard(HOME_DIR), ".claude", "state", "impact-ledgers")


def shadow_dir() -> str:
    return os.path.join(isolation_guard(HOME_DIR), ".claude", "state", "change-impact-shadow")


def vault_dir() -> str:
    return os.path.join(isolation_guard(HOME_DIR), VAULT_REL)


def ledger_path(key: str) -> str:
    return os.path.join(ledger_dir(), key + ".json")


FINGERPRINT_SUBDIR = "fingerprints"
FINGERPRINT_SCHEMA = "change-impact-fingerprint/v1"


def fingerprint_dir() -> str:
    return os.path.join(ledger_dir(), FINGERPRINT_SUBDIR)


def fingerprint_path(key: str) -> str:
    return os.path.join(fingerprint_dir(), key + ".json")


def lock_path(key: str) -> str:
    return os.path.join(ledger_dir(), key + ".lock")


def cli_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "impact_ledger.py")


# ---------------------------------------------------------------------------
# Keys, time, text helpers
# ---------------------------------------------------------------------------

def ledger_key(payload) -> str:
    """§3.4: a subagent maps to its root session's ledger."""
    if not isinstance(payload, dict):
        payload = {}
    tp = payload.get("transcript_path") or ""
    if isinstance(tp, str):
        m = re.search(r"/([0-9a-fA-F-]{36})/subagents/", tp)
        if m:
            return m.group(1)
    sid = payload.get("session_id") or "unknown"
    if not isinstance(sid, str):
        sid = "unknown"
    return re.sub(r"[^A-Za-z0-9_.-]", "_", sid)[:128] or "unknown"


def valid_key(key) -> bool:
    return isinstance(key, str) and bool(_KEY_OK.match(key)) and key not in (".", "..")


def now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s):
    """ISO-8601 to an aware UTC datetime; None when unparsable."""
    if not isinstance(s, str) or not s:
        return None
    t = s.strip()
    if t.endswith("Z") or t.endswith("z"):
        t = t[:-1] + "+00:00"
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?([+-]\d{2}:\d{2})?$", t)
    if not m:
        return None
    frac = (m.group(2) or "")[:7]
    try:
        dt = datetime.datetime.fromisoformat(m.group(1) + frac + (m.group(3) or "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(datetime.timezone.utc)


_CURLY = str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'"})
_WS = re.compile(r"\s+")


def norm(s) -> str:
    """§7.3 normalisation: lower-case, straight quotes, collapsed whitespace."""
    if not isinstance(s, str):
        return ""
    return _WS.sub(" ", s.translate(_CURLY).lower()).strip()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def sha12(text: str) -> str:
    return sha256_hex(text)[:12]


# ---------------------------------------------------------------------------
# M-7 secret masking
# ---------------------------------------------------------------------------

_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{1,64}-----[\s\S]*?-----END [A-Z0-9 ]{1,64}-----")
_URL_CRED = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
_BEARER = re.compile(r"(?i)bearer\s+\S+")
_KV_SECRET = re.compile(r"(?i)(password|passwd|pwd|token|secret|api[_-]?key|authorization|cookie)(\s*[:=]\s*|\s+)\S+")
_TOKEN_RUN = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def redact_secrets(text) -> str:
    """§16 M-7: applied to every human-facing output."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    text = _PEM.sub("<pem>", text)
    text = _URL_CRED.sub("://<redacted>@", text)
    text = _BEARER.sub("Bearer <redacted>", text)
    text = _KV_SECRET.sub(lambda m: m.group(1) + "=<redacted>", text)
    text = _TOKEN_RUN.sub(_tok_or_path, text)
    return text


# The earlier name, kept for callers outside this module.
mask_secrets = redact_secrets


def _tok_or_path(m) -> str:
    """A run that is a plain path (starts with '/', no '+' or '=', every
    '/'-component under 24 chars) is kept; anything else is a token. Without
    this, every home-dir path in a deny message or listing became '<tok>'."""
    s = m.group(0)
    if s[0] == "/" and "+" not in s and "=" not in s and all(len(c) < 24 for c in s.split("/")):
        return s
    return "<tok>"


def mask_obj(obj):
    """Mask every string inside a JSON-shaped object (JSON stays valid)."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [mask_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: mask_obj(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# Shell-word helpers shared by L-1 and H-6(b)
# ---------------------------------------------------------------------------

_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"")
_SEP_SPLIT = re.compile(r"\|\||&&|[|;&\n]")
# Adversarial N2 (review of 1a48a56): the & of a redirection (2>&1, >&2, &>file, &>>file, <&0,
# >&-) is not a separator; these are masked before the split.
_REDIR_AMP = re.compile(r"\d*[<>]&(?:\d+|-)?|&>>?")
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WRAPPERS = {"sudo", "doas", "env", "command", "nohup", "time", "nice"}


def _split_words(text: str):
    import shlex
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


_HEREDOC_OPEN = re.compile(r"<<-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def _strip_heredocs(cmd: str) -> str:
    """Drop heredoc bodies (and terminator lines); the opener stays on its line."""
    if "<<" not in cmd:
        return cmd
    lines = cmd.split("\n")
    out = []
    pending = []
    for ln in lines:
        if pending:
            if ln.strip() == pending[0]:
                pending.pop(0)
            continue
        out.append(ln)
        pending = [m.group(2) for m in _HEREDOC_OPEN.finditer(ln) if not ln[m.start():].startswith("<<<")]
    return "\n".join(out)


def _segments(cmd: str):
    """Quote-aware split on unquoted |, ||, &&, ;, & and newline. Returns raw
    segment strings (quotes intact). Heredoc bodies are dropped."""
    if not isinstance(cmd, str):
        return []
    cmd = _strip_heredocs(cmd)
    masked = _QUOTED.sub(lambda m: "\0" * len(m.group(0)), cmd)
    out = []
    start = 0
    for m in _SEP_SPLIT.finditer(masked):
        out.append(cmd[start:m.start()])
        start = m.end()
    out.append(cmd[start:])
    return [s.strip() for s in out if s.strip()]


def _head_and_args(seg: str):
    words = _split_words(seg)
    i = 0
    while i < len(words) and (_ASSIGN.match(words[i]) or words[i] in _WRAPPERS):
        i += 1
        # skip option words of a wrapper (sudo -u x, env -i)
        while i < len(words) and words[i - 1] in _WRAPPERS and words[i].startswith("-"):
            i += 1
    if i >= len(words):
        return "", []
    head = words[i]
    return os.path.basename(head) if "/" in head else head, words[i + 1:]


# ---- L-1 search-type commands ----

SEARCH_HEADS = {"grep", "egrep", "fgrep", "rg", "find", "fd", "ls", "jq", "memory_recall", "rag_search",
                "Grep", "Glob"}
_CURL_MUTATING = re.compile(r"^(-X|--request|--method)(=|$)|^-X[A-Za-z]|^(-d|--data\S*|--json|-F|--form|-T|"
                            r"--upload-file)(=|$)|^-d\S")
SSH_ARG_OPTS = set("bcDEeFIiJLlmOopQRSWw")


def _search_segment(seg: str, depth: int = 0) -> bool:
    head, args = _head_and_args(seg)
    if not head:
        return False
    if head in SEARCH_HEADS or head.endswith("__memory_recall") or head.endswith("__rag_search"):
        return True
    if head == "curl":
        for i, a in enumerate(args):
            if _CURL_MUTATING.match(a):
                if a in ("-X", "--request", "--method") and i + 1 < len(args) \
                        and args[i + 1].upper() in ("GET", "HEAD"):
                    continue
                m = re.match(r"^(?:-X|--request=|--method=|-X=)([A-Za-z]+)$", a)
                if m and m.group(1).upper() in ("GET", "HEAD"):
                    continue
                return False
        return True
    first = next((a for a in args if not a.startswith("-")), "")
    if head == "launchctl":
        return first in ("list", "print")
    if head == "systemctl":
        return first in ("list-dependencies", "status", "show")
    if head == "docker":
        return first in ("ps", "inspect", "network")
    if head == "crontab":
        return "-l" in args and "-r" not in args and "-e" not in args
    if head == "git":
        return first in ("grep", "log")
    if head == "ssh" and depth < 2:
        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("-") and len(a) >= 2:
                if a[-1] in SSH_ARG_OPTS and len(a) == 2:
                    i += 2
                else:
                    i += 1
                continue
            break
        rest = " ".join(args[i + 1:])
        return any(_search_segment(s, depth + 1) for s in _segments(rest))
    return False


def is_search_command(cmd) -> bool:
    """§16 L-1: at least one segment has a search-type head."""
    if not isinstance(cmd, str) or not cmd.strip():
        return False
    return any(_search_segment(s) for s in _segments(cmd))


# ---- H-6(b) trivial verify commands ----

TRIVIAL_HEADS = {"echo", "printf", "true", ":", "yes"}


def _resolve(path: str, cwd) -> str:
    if path.startswith("~/"):
        path = os.path.join(HOME_DIR, path[2:])
    if not path.startswith("/"):
        path = os.path.join(cwd or "/", path)
    return os.path.normpath(path)


_REDIR_TOKEN = re.compile(r"^\d*(?:>>?|&>>?|>&|<>?)")
# Builder-2c (G2): heads that only print a file's content, and stdin filters.
# A segment reading only files written this session is trivial, and a filter
# with no file argument adds no data of its own, so `cat f | grep ok` is as
# trivial as `cat f`.
FILE_READ_HEADS = {"cat", "head", "tail", "tac", "nl", "less", "more", "bat"}
FILTER_HEADS = {"grep", "egrep", "fgrep", "head", "tail", "sort", "uniq", "wc", "cut", "tr", "tac", "nl"}
_READ_VALUE_OPTS = {"head": {"-n", "-c"}, "tail": {"-n", "-c"}, "nl": {"-b", "-s", "-v", "-w", "-i"},
                    "grep": {"-e", "-f", "-m", "-A", "-B", "-C", "--regexp", "--file", "--max-count"},
                    "cut": {"-d", "-f", "-c", "-b"}, "sort": {"-k", "-t", "-o"}}
_READ_VALUE_OPTS["egrep"] = _READ_VALUE_OPTS["fgrep"] = _READ_VALUE_OPTS["grep"]


def _file_operands(head: str, args):
    """Operands of a read/filter head that name files (redirects, option
    values and numeric counts dropped; grep's pattern dropped)."""
    vopts = _READ_VALUE_OPTS.get(head, set())
    out = []
    skip = False
    pattern_given = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in ("<<", "<<-", "<<<"):
            skip = True
            continue
        if a.startswith("<<"):
            continue                             # <<EOF, <<-EOF, <<<word: stdin, not a file
        m = _REDIR_TOKEN.match(a)
        if m:
            if a.startswith("<") and m.end() < len(a):
                out.append(a[m.end():])          # cat <file
            elif a.startswith("<"):
                pass                             # cat < file: the next word is a file operand
            elif m.end() == len(a):
                skip = True                      # > file: the next word is written, not read
            continue
        if a == "-" or a == "--":
            continue
        if a.startswith("-") and len(a) > 1:
            if a in vopts:
                skip = True
                if head in ("grep", "egrep", "fgrep") and a in ("-e", "-f", "--regexp", "--file"):
                    pattern_given = True
            elif head in ("grep", "egrep", "fgrep") and (a.startswith("--regexp=") or a.startswith("--file=")):
                pattern_given = True
            continue
        if head in ("head", "tail") and a.lstrip("+").isdigit():
            continue
        if head in ("grep", "egrep", "fgrep") and not pattern_given:
            pattern_given = True                 # the first operand is the pattern
            continue
        out.append(a)
    return out


def _written(f: str, written_paths, cwd) -> bool:
    p = _resolve(f, cwd)
    if p in written_paths:
        return True
    try:
        return os.path.realpath(p) in written_paths
    except (OSError, ValueError):
        return False


def _trivial_segment(seg: str, written_paths, cwd) -> bool:
    head, args = _head_and_args(seg)
    if not head:
        return True
    if head in TRIVIAL_HEADS:
        return True
    if head in FILE_READ_HEADS or head in FILTER_HEADS:
        files = _file_operands(head, args)
        if not files:
            return head == "cat" or head in FILTER_HEADS
        if written_paths:
            return all(_written(f, written_paths, cwd) for f in files)
    return False


def is_trivial_verify(cmd, written_paths=None, cwd=None) -> bool:
    """§16 H-6(b): every segment is echo/printf/true/:/yes, or cat with no file
    argument, or cat of a file written by Write/Edit (``written_paths``)."""
    if not isinstance(cmd, str) or not cmd.strip():
        return True
    segs = _segments(cmd)
    if not segs:
        return True
    return all(_trivial_segment(s, written_paths, cwd) for s in segs)


# ---- Builder-2c (G4, G6): canonical commands for execution matching ----
# A command "ran" when a Bash tool_use executed it. Matching is done on
# canonical segments: leading VAR=val words and wrappers (sudo, env, timeout,
# nice, …) with their options are dropped, and a path-qualified head becomes
# its basename. Quoting is removed by shlex, so a mention inside an argument
# (echo "grep …") stays an argument of echo and never matches.

_CANON_WRAPPERS = _WRAPPERS | {"timeout", "gtimeout", "stdbuf", "caffeinate"}
_WRAPPER_VALUE_OPTS = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-D"}, "doas": {"-u", "-C"},
                       "env": {"-u", "-C", "-S"}, "nice": {"-n"},
                       "timeout": {"-s", "-k", "--signal", "--kill-after"},
                       "gtimeout": {"-s", "-k", "--signal", "--kill-after"}}
_DURATION = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")


def _canon_words(words):
    i = 0
    while i < len(words):
        w = words[i]
        if _ASSIGN.match(w):
            i += 1
            continue
        base = os.path.basename(w) if "/" in w else w
        if base not in _CANON_WRAPPERS:
            break
        vopts = _WRAPPER_VALUE_OPTS.get(base, ())
        i += 1
        while i < len(words) and words[i].startswith("-") and len(words[i]) > 1:
            i += 2 if words[i] in vopts else 1
        if base in ("timeout", "gtimeout") and i < len(words) and _DURATION.match(words[i]):
            i += 1
        if base == "nice" and i < len(words) and re.match(r"^-\d+$", words[i]):
            i += 1
    rest = list(words[i:])
    if rest and "/" in rest[0]:
        rest[0] = os.path.basename(rest[0])
    return rest


def canon_command(cmd):
    """(segments, separators): canonical, normalised segment texts and the
    separators between them. Heredoc bodies are dropped. Never raises."""
    if not isinstance(cmd, str) or not cmd.strip():
        return (), ()
    try:
        c = _strip_heredocs(cmd.replace("\\\n", " "))
        masked = _QUOTED.sub(lambda m: "\0" * len(m.group(0)), c)
        masked = _REDIR_AMP.sub(lambda m: "\0" * len(m.group(0)), masked)
        segs, seps = [], []
        start = 0
        bounds = [(m.start(), m.end(), m.group(0)) for m in _SEP_SPLIT.finditer(masked)] + [(len(c), len(c), "")]
        for a, b, sep in bounds:
            raw = c[start:a].strip()
            start = b
            if not raw:
                continue
            segs.append(norm(" ".join(_canon_words(_split_words(raw)))))
            seps.append(sep.strip() or (";" if sep == "\n" else sep))
        return tuple(segs), tuple(seps[:-1]) if seps else ()
    except Exception:  # noqa: BLE001 - matching never raises
        return (), ()


def command_equals(ran, recorded) -> bool:
    """H-6 equality, tolerant of wrappers and absolute heads only."""
    if norm(ran) == norm(recorded) and norm(ran):
        return True
    a, b = canon_command(ran), canon_command(recorded)
    return bool(a[0]) and a == b


def command_contains(ran, recorded) -> bool:
    """§7.3 search evidence (Builder-2c G6): the recorded command's canonical
    segments appear, contiguously, among the executed command's segments."""
    need = canon_command(recorded)[0]
    if not need:
        return False
    have = canon_command(ran)[0]
    n = len(need)
    return any(have[i:i + n] == need for i in range(len(have) - n + 1))


# [T18-FIX] §7.3 as amended: --searched is a LIST of commands. Each value splits into parts on
# top-level ; && || and newlines (a pipe stays inside its part); echo/printf/true helper parts and
# redirection words (2>/dev/null, 2>&1, &>/dev/null) are ignored on both sides.
# Output redirections and fd duplications, joined (2>&1, >&2, &>file, 2>>file, <&0) or spaced
# (2> file, &> file): none of them changes what a search ran (N2).
_SEARCH_REDIR = re.compile(r"^(?:(?:\d*|&)>{1,2}\S+|\d*[<>]&(?:\d+|-))$")
_SEARCH_REDIR_OP = re.compile(r"^(?:\d*|&)>{1,2}$")
_SEARCH_HELPERS = ("echo", "printf", "true", ":")
_TOOL_HEAD = re.compile(r"^[a-z][a-z0-9_-]*$")


def _search_seg(seg: str) -> str:
    """Drop redirections, joined (2>/dev/null) or spaced (2> /dev/null) (adversarial LOW)."""
    words = [w for w in seg.split(" ") if w]
    out, i = [], 0
    while i < len(words):
        w = words[i]
        if _SEARCH_REDIR.match(w):
            i += 1
            continue
        if _SEARCH_REDIR_OP.match(w) and i + 1 < len(words):
            i += 2
            continue
        out.append(w)
        i += 1
    return " ".join(out)


def search_parts(recorded) -> list:
    """The parts of one --searched value: tuples of canonical segments (pipes kept together)."""
    segs, seps = canon_command(recorded)
    parts, cur = [], []
    for i, seg in enumerate(segs):
        c = _search_seg(seg)
        if c:
            cur.append(c)
        if i >= len(seps) or seps[i] != "|":
            if cur:
                parts.append(tuple(cur))
            cur = []
    return [p for p in parts if not (len(p) == 1 and p[0].split(" ")[0] in _SEARCH_HELPERS)]


def search_part_key(part) -> str:
    return " | ".join(part)


def ran_search_units(ran):
    """Adversarial D3 (review of 3a9459f): the pipelines of an executed Bash command as
    (units, pure_and). Each unit is (segments, how): how is "" for a unit that runs
    unconditionally (first, or after ; or a newline), "&&" or "||" for one after a short-circuit.
    pure_and is True when every separator is && or | (exit 0 then means every unit ran)."""
    segs, seps = canon_command(ran)
    units, cur, how = [], [], ""
    for i, seg in enumerate(segs):
        c = _search_seg(seg)
        if c:
            cur.append(c)
        sep = seps[i] if i < len(seps) else None
        if sep != "|":
            if cur and not (len(cur) == 1 and cur[0].split(" ")[0] in _SEARCH_HELPERS):
                units.append((tuple(cur), how))
            cur = []
            how = sep if sep in ("&&", "||") else ""
    pure_and = bool(seps) and all(x in ("&&", "|") for x in seps)
    return units, pure_and


def part_in_unit(part, unit) -> bool:
    """The part's segments appear contiguously inside ONE pipeline (never across ; && ||)."""
    n = len(part)
    return n > 0 and any(tuple(unit[i:i + n]) == tuple(part) for i in range(len(unit) - n + 1))


def tool_query_matches(arg, inp) -> bool:
    """Adversarial D2: the part's argument equals the call's query field token-wise after
    normalisation; a bare tool name (no argument) never matches."""
    if not isinstance(inp, dict):
        return False
    q = next((inp.get(k) for k in ("query", "q", "pattern") if isinstance(inp.get(k), str)), None)
    if q is None:
        return False

    def toks(x):
        return [t.strip("\"'") for t in norm(x).split(" ") if t.strip("\"'")]
    a = toks(arg)
    return bool(a) and a == toks(q)


def tool_part(part):
    """(tool head, rest) when the part could name a tool call (memory_recall "q"), else None."""
    if len(part) != 1:
        return None
    head, _, rest = part[0].partition(" ")
    return (head, rest.strip()) if _TOOL_HEAD.match(head) else None


def tool_name_matches(name, head) -> bool:
    n = (name or "").lower()
    return bool(head) and (n == head or n.endswith("__" + head))


# CISO R2 (review of 3a9459f): words that name no particular target.
_GENERIC_IDENTS = frozenset((
    "local", "localhost", "launchd", "systemd", "docker", "service", "socket", "timer", "plist", "json", "yaml",
    "conf", "config", "http", "https", "patch", "delete", "post", "put", "get", "com", "org", "net", "www",
    "users", "library", "launchagents", "launchdaemons", "claude", "scripts", "state", "etc",
    "var", "tmp", "usr", "bin", "sbin", "opt", "home", "root", "file", "files", "path", "api", "cmd",
    "settings", "hooks", "crontab", "ssh", "host", "user")) | frozenset(
    # The operator's account name(s) name no particular target either: the pwd name of the
    # running account plus overlay key "operator_users" (default: the example account).
    [_pw_name()]
    + [str(u).lower() for u in _estate_value("operator_users", ["alice"])])


def target_idents(target) -> list:
    """Identifiers a search for ``target`` must mention: the object part of the pattern (after
    ``kind:host:``), its path basename, its dotted and slash components and a named host, each at
    least 4 chars and not generic; glob characters are dropped."""
    t = (target or "").lower()
    bits = t.split(":", 2)
    obj, host = (bits[2], bits[1]) if len(bits) == 3 else (t, "")
    out = []

    def add(x):
        x = x.strip("*?[]{}.-_ ")
        if len(x) >= 4 and x not in _GENERIC_IDENTS and x not in out and not any(c in x for c in "*?[]{}"):
            out.append(x)
    for tok in re.split(r"[^a-z0-9._@-]+", obj):
        add(tok)
        for piece in tok.split("."):
            add(piece)
    if host not in ("local", "localhost"):
        add(host)
    return out


_PLACEHOLDER_IDENTS = frozenset(("self", "root", "local", "localhost", "unknown", "any", "all"))


def target_exempt(target) -> bool:
    """Adversarial N1 (review of 1a48a56): a target with nothing a search can name is exempt from
    the must-name rule (R2): every cmd:* target (synthetic: trigger id plus a hash, or an
    unclassifiable command) and any target whose identifiers are all placeholders (self, root,
    local, sha/hash-like tokens). It still needs an evidenced, search-type part."""
    t = (target or "").lower()
    if t.startswith("cmd:"):
        return True
    real = [i for i in target_idents(t) if i not in _PLACEHOLDER_IDENTS and not i.startswith("sha")
            and not re.match(r"^[0-9a-f]{8,}$", i)]
    return not real


def targets_cover(cover, targets) -> bool:
    """Every pattern in ``targets`` is matched (literally) by a pattern in ``cover``."""
    pats = [p.lower() for p in cover or [] if isinstance(p, str)]
    ts = [t.lower() for t in targets or [] if isinstance(t, str)]
    return bool(ts) and all(any(fnmatch.fnmatchcase(t, p) for p in pats) for t in ts)


def ledger_cli_paths():
    p = cli_path()
    out = [p]
    if p.startswith(HOME_DIR + "/"):
        rest = p[len(HOME_DIR):]
        out += ["~" + rest, "$HOME" + rest, "${HOME}" + rest]
    return out


def is_ledger_cli_command(cmd) -> bool:
    """The standalone ledger CLI form (§6.3), used by the Stop gate to keep the
    CLI's own --searched/--evidence arguments out of the transcript evidence."""
    if not isinstance(cmd, str) or "impact_ledger" not in cmd:
        return False
    masked = _QUOTED.sub("'Q'", cmd)
    if any(ch in masked for ch in ";&|\n><`") or "$(" in masked:
        return False
    sq = re.sub(r"'[^']*'", "'Q'", cmd)
    if "$(" in sq or "`" in sq:
        return False
    toks = _split_words(cmd)
    if not toks or _ASSIGN.match(toks[0]):
        return False
    rest = toks[1:] if toks[0] in LEDGER_INTERPRETERS else toks
    return len(rest) >= 2 and rest[0] in ledger_cli_paths() and rest[1] in LEDGER_SUBCOMMANDS


# ---------------------------------------------------------------------------
# Validation (§3.3, M-5, L-1, H-6(b))
# ---------------------------------------------------------------------------

def validate_pattern(p) -> list:
    """§3.3 targets row. Returns a list of problems (empty when valid)."""
    if not isinstance(p, str) or not p:
        return ["target is not a non-empty string"]
    if len(p) > MAX_PATTERN_LEN:
        return ["target longer than %d chars" % MAX_PATTERN_LEN]
    if p != p.lower():
        return ["target %r is not lower-case" % p[:80]]
    parts = p.split(":", 2)
    if len(parts) != 3:
        return ["target %r is not <kind>:<host>:<object>" % p[:80]]
    kind, host, obj = parts
    if kind not in KINDS:
        return ["target kind %r is not one of %s" % (kind, ", ".join(KINDS))]
    if not _HOST_OK.match(host):
        return ["target host %r must match ^[a-z0-9._-]+$" % host]
    if not obj:
        return ["target object is empty"]
    if "[" in obj or "]" in obj:
        return ["target %r: '[' and ']' are not allowed" % p[:80]]
    n_wild = obj.count("*") + obj.count("?")
    if n_wild > MAX_WILDCARDS:
        return ["target %r has more than %d wildcards" % (p[:80], MAX_WILDCARDS)]
    if n_wild:
        first = min(i for i in (obj.find("*"), obj.find("?")) if i >= 0)
        prefix = obj[:first]
        if sum(1 for ch in prefix if ch.isalnum()) < 3:
            return ["target %r: the literal prefix before the first wildcard needs 3+ letters/digits" % p[:80]]
        if kind == "file" and "/" in obj[first:]:
            return ["target %r: file wildcards may appear only in the final path segment" % p[:80]]
    return []


def _text_problem(field: str, value) -> list:
    if not isinstance(value, str):
        return []
    low = value.lower()
    for marker in PLACEHOLDER_MARKERS:
        if marker in low:
            return ["%s contains the template placeholder %r" % (field, marker)]
    if value.strip().lower() in FILLER_VALUES:
        return ["%s is only filler (%r)" % (field, value.strip())]
    return []


def _str_len(value) -> int:
    return len(value.strip()) if isinstance(value, str) else -1


def resolve_note(note):
    """Return (realpath, problem). Vault-relative ('Projects/...') or absolute."""
    if not isinstance(note, str) or not note.strip():
        return None, "obsidian_note is missing"
    note = note.strip()
    vault = vault_dir()
    p = note if note.startswith("/") else os.path.join(vault, note)
    rp = os.path.realpath(p)
    projects = os.path.realpath(os.path.join(vault, "Projects"))
    if not rp.startswith(projects + "/"):
        return rp, "obsidian_note %s is not under the vault Projects/ dir" % note
    if not rp.endswith(".md"):
        return rp, "obsidian_note %s is not a .md file" % note
    return rp, None


def note_problem(note, name, strict: bool):
    """carried_forward note check (§3.3, M-5). ``strict`` (add/update time)
    requires an unticked ``- [ ]`` line naming the dependent; otherwise a
    ``- [ ]`` or ``- [x]`` line is enough (Stop/read time)."""
    rp, prob = resolve_note(note)
    if prob:
        return prob
    try:
        fd = os.open(rp, os.O_RDONLY | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return "obsidian_note %s is not a regular file" % note
            data = os.read(fd, NOTE_READ_CAP)
        finally:
            os.close(fd)
    except OSError:
        return "obsidian_note %s does not exist" % note
    text = data.decode("utf-8", "replace")
    nm = (name or "").strip()
    if not nm or nm.lower() not in text.lower():
        return "obsidian_note %s does not name the dependent %r" % (note, nm)
    esc = re.escape(nm)
    unticked = re.search(r"(?im)^\s*- \[ \] .*" + esc, text)
    if strict:
        if not unticked:
            return "obsidian_note %s needs an unticked '- [ ]' line naming %r" % (note, nm)
        return None
    if unticked or re.search(r"(?im)^\s*- \[[xX]\] .*" + esc, text):
        return None
    return "obsidian_note %s has no '- [ ]' or '- [x]' line naming %r" % (note, nm)


def validate_entry(entry, now=None, check_notes: bool = True, strict_notes=()) -> list:
    """§3.3. Runs in the CLI on every write and in the gate on every read.
    ``strict_notes``: dependent numbers whose carried_forward note must hold an
    unticked line (M-5 add/update time). ``check_notes=False`` skips the note
    filesystem check (the Stop gate re-runs it with its own message)."""
    probs = []
    if not isinstance(entry, dict):
        return ["entry is not an object"]
    now = now or now_utc()
    eid = entry.get("id")
    if not isinstance(eid, str) or not re.match(r"^E\d{1,4}$", eid):
        probs.append("id must look like E<n>")
    status = entry.get("status")
    if status not in STATUSES:
        probs.append("status must be one of %s" % ", ".join(STATUSES))
    created = parse_iso(entry.get("created_at"))
    if created is None:
        probs.append("created_at is not an ISO timestamp")
    elif (created - now).total_seconds() > FUTURE_SKEW_SECONDS:
        probs.append("created_at is in the future")

    targets = entry.get("targets")
    if not isinstance(targets, list) or not (1 <= len(targets) <= MAX_TARGETS):
        probs.append("targets must hold 1 to %d patterns" % MAX_TARGETS)
    else:
        for t in targets:
            probs.extend(validate_pattern(t))

    cd = entry.get("change_description")
    if _str_len(cd) < 20:
        probs.append("change_description must be at least 20 chars")
    probs.extend(_text_problem("change_description", cd))

    ds = entry.get("dependents_search")
    if not isinstance(ds, dict):
        probs.append("dependents_search is missing")
    else:
        cmds = ds.get("commands")
        if not isinstance(cmds, list) or not cmds:
            probs.append("dependents_search.commands needs at least one command")
        else:
            for c in cmds:
                if _str_len(c) < 8:
                    probs.append("dependents_search.commands items must be at least 8 chars")
                probs.extend(_text_problem("dependents_search.commands", c))
            if not any(is_search_command(c) for c in cmds if isinstance(c, str)):
                probs.append("dependents_search.commands needs a search-type command (grep, rg, find, ls, jq, "
                             "curl GET, launchctl list, systemctl list-dependencies, docker ps/inspect, "
                             "crontab -l, memory_recall, git grep/log, ...)")
        summ = ds.get("summary")
        if _str_len(summ) < 40:
            probs.append("dependents_search.summary must be at least 40 chars")
        elif isinstance(cd, str) and norm(summ) == norm(cd):
            probs.append("dependents_search.summary must differ from change_description")
        probs.extend(_text_problem("dependents_search.summary", summ))

    deps = entry.get("dependents")
    nr = entry.get("none_reason")
    has_deps = isinstance(deps, list) and len(deps) > 0
    if deps is not None and not isinstance(deps, list):
        probs.append("dependents must be a list")
    if has_deps and nr not in (None, ""):
        probs.append("set either dependents or none_reason, not both")
    if not has_deps:
        if _str_len(nr) < 30:
            probs.append("with no dependents, none_reason must be at least 30 chars")
        probs.extend(_text_problem("none_reason", nr))

    if has_deps:
        seen = set()
        for d in deps:
            probs.extend(_validate_dep(d, seen, check_notes, strict_notes))

    if status in ("closed", "abandoned") and parse_iso(entry.get("closed_at")) is None:
        probs.append("closed_at is required once the entry is %s" % status)
    if status == "abandoned":
        if _str_len(entry.get("close_reason")) < 20:
            probs.append("close_reason for an abandoned entry must be at least 20 chars")
        probs.extend(_text_problem("close_reason", entry.get("close_reason")))
        if entry.get("applications"):
            probs.append("abandoned, but applications[] shows the change was applied")
    sb = entry.get("superseded_by")
    if sb is not None:
        if not isinstance(sb, str) or not re.match(r"^E\d{1,4}$", sb) or sb == eid:
            probs.append("superseded_by must name another entry E<n>")
        elif status != "closed":
            probs.append("superseded_by is only valid on a closed entry")
    apps = entry.get("applications")
    if apps is not None and not isinstance(apps, list):
        probs.append("applications must be a list")
    return probs


def _validate_dep(d, seen: set, check_notes: bool, strict_notes) -> list:
    if not isinstance(d, dict):
        return ["dependent is not an object"]
    n = d.get("n")
    tag = "dependent %s" % n
    probs = []
    if not isinstance(n, int) or isinstance(n, bool) or n < 1 or n in seen:
        probs.append("%s: n must be a unique positive integer" % tag)
    else:
        seen.add(n)
    name = d.get("name")
    if _str_len(name) < 3:
        probs.append("%s: name must be at least 3 chars" % tag)
    probs.extend(_text_problem("%s name" % tag, name))
    if _str_len(d.get("impact")) < 10:
        probs.append("%s: impact must be at least 10 chars" % tag)
    probs.extend(_text_problem("%s impact" % tag, d.get("impact")))
    action, state = canonical_action(d.get("action")), d.get("state")
    if action not in ACTION_STATES:
        probs.append("%s: action must be fix, accepted_by_operator or carried_forward" % tag)
    elif state not in ACTION_STATES[action]:
        probs.append("%s: action %s needs state %s (got %r)" % (tag, action, " or ".join(ACTION_STATES[action]),
                                                                state))
    hist = d.get("history")
    if not isinstance(hist, list) or not hist or not isinstance(hist[0], dict) \
            or parse_iso(hist[0].get("ts")) is None:
        probs.append("%s: history must start with a timestamped creation record" % tag)
    if state == "verified":
        v = d.get("verification")
        if not isinstance(v, dict):
            probs.append("%s: verified needs a verification record" % tag)
        else:
            cmd, ev = v.get("command"), v.get("evidence")
            if _str_len(cmd) < 8:
                probs.append("%s: verification.command must be at least 8 chars" % tag)
            elif is_trivial_verify(cmd):
                probs.append("%s: verification.command is trivial (echo/printf/true/cat of a heredoc) and proves "
                             "nothing" % tag)
            if _str_len(ev) < 20:
                probs.append("%s: verification.evidence must be at least 20 chars" % tag)
            elif v.get("evidence_sha256") != sha256_hex(ev):
                probs.append("%s: verification.evidence_sha256 does not match the evidence" % tag)
            probs.extend(_text_problem("%s verification.command" % tag, cmd))
            probs.extend(_text_problem("%s verification.evidence" % tag, ev))
    if state == "accepted":
        q = d.get("acceptance_quote")
        ql = len(" ".join(q.split())) if isinstance(q, str) else 0
        if not (12 <= ql <= 500):
            probs.append("%s: acceptance_quote must be 12 to 500 chars" % tag)
        probs.extend(_text_problem("%s acceptance_quote" % tag, q))
    if state == "carried_forward":
        note = d.get("obsidian_note")
        probs.extend(_text_problem("%s obsidian_note" % tag, note))
        if check_notes:
            p = note_problem(note, name, strict=n in tuple(strict_notes))
            if p:
                probs.append("%s: %s" % (tag, p))
        elif not isinstance(note, str) or not note.strip():
            probs.append("%s: obsidian_note is missing" % tag)
    return probs


# ---------------------------------------------------------------------------
# I/O: directory checks, load, save, lock (§3.1, M-1)
# ---------------------------------------------------------------------------

def _check_dir(d: str):
    """Return None when ``d`` is a real dir we own with mode 0700, else a reason."""
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        return "missing"
    except OSError as exc:
        return "unreadable (%s)" % exc.__class__.__name__
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return "not a real directory"
    if st.st_uid != os.getuid():
        return "owned by uid %d" % st.st_uid
    if stat.S_IMODE(st.st_mode) != 0o700:
        return "mode %o, expected 700" % stat.S_IMODE(st.st_mode)
    return None


def _ensure_dir(d: str) -> None:
    old = os.umask(0o077)
    try:
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
        except FileExistsError:
            pass
        st = os.lstat(d)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise LedgerError("ledger dir %s is not a private directory owned by this user" % d)
        os.chmod(d, 0o700)
    finally:
        os.umask(old)


def read_nofollow(path: str, cap: int):
    """Read a regular file we own with O_NOFOLLOW (+O_NONBLOCK so a FIFO cannot
    hang the open). Returns (bytes, None) or (None, reason); never raises."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None, "missing"
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "symlink"
        return None, "unreadable (%s)" % (errno.errorcode.get(exc.errno, "error"))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_uid != os.getuid():
            return None, "owned by uid %d" % st.st_uid
        if st.st_size > cap:
            return None, "over %d bytes" % cap
        chunks = []
        total = 0
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            chunks.append(b)
            total += len(b)
            if total > cap:
                return None, "over %d bytes" % cap
        return b"".join(chunks), None
    except OSError as exc:
        return None, "unreadable (%s)" % (errno.errorcode.get(exc.errno, "error"))
    finally:
        os.close(fd)


def load(key: str):
    """(ledger, None) | (None, None) when absent | (None, "corrupt: <reason>").
    Never raises."""
    try:
        if not valid_key(key):
            return None, "corrupt: invalid ledger key"
        d = ledger_dir()
        dprob = _check_dir(d)
        if dprob == "missing":
            return None, None
        if dprob:
            return None, "corrupt: ledger dir %s" % dprob
        p = ledger_path(key)
        try:
            os.lstat(p)
        except FileNotFoundError:
            return None, None
        lprob = lock_problem(key)
        if lprob:
            return None, "corrupt: %s" % lprob
        data, why = read_nofollow(p, MAX_FILE_BYTES)
        if data is None:
            if why == "over %d bytes" % MAX_FILE_BYTES:
                return None, "corrupt: over 1 MiB"
            return None, "corrupt: %s" % why
        try:
            lg = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None, "corrupt: JSON error"
        if not isinstance(lg, dict) or lg.get("schema") != SCHEMA:
            return None, "corrupt: wrong schema"
        ents = lg.get("entries")
        if not isinstance(ents, list):
            return None, "corrupt: entries is not a list"
        if len(ents) > MAX_ENTRIES:
            return None, "corrupt: over %d entries" % MAX_ENTRIES
        _canonicalise_actions(lg)
        return lg, None
    except Exception as exc:  # noqa: BLE001 - load never raises
        return None, "corrupt: %s" % exc.__class__.__name__


def save(key: str, lg: dict) -> str:
    """Atomic write: O_EXCL|O_NOFOLLOW tmp at 0600, fsync, os.replace. Caller
    holds the lock. Raises LedgerError on refusal."""
    if not valid_key(key):
        raise LedgerError("invalid ledger key")
    ents = lg.get("entries") if isinstance(lg, dict) else None
    if not isinstance(ents, list) or len(ents) > MAX_ENTRIES:
        raise LedgerError("a ledger holds at most %d entries" % MAX_ENTRIES)
    data = (json.dumps(lg, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise LedgerError("ledger would exceed 1 MiB")
    d = ledger_dir()
    _ensure_dir(d)
    final = ledger_path(key)
    tmp = "%s.tmp.%d" % (final, os.getpid())
    old = os.umask(0o077)
    try:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            st = os.lstat(final)
            if not stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                raise LedgerError("ledger path is not a regular file; run repair")
        except FileNotFoundError:
            pass
        os.replace(tmp, final)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    finally:
        os.umask(old)
    return final


def lock_problem(key: str):
    """Builder-2c (L5): None when <key>.lock is absent or a regular file we
    own; otherwise a reason. A planted symlink or FIFO there is tampering, so
    the ledger is treated as corrupt (M-1) until repair replaces the lock."""
    try:
        st = os.lstat(lock_path(key))
    except FileNotFoundError:
        return None
    except OSError as exc:
        return "lock file unreadable (%s)" % exc.__class__.__name__
    if stat.S_ISLNK(st.st_mode):
        return "lock file is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return "lock file is not a regular file"
    if st.st_uid != os.getuid():
        return "lock file owned by uid %d" % st.st_uid
    return None


def fix_lock(key: str):
    """Repair helper: remove a non-regular or foreign <key>.lock (a symlink is
    unlinked, never followed). Returns (removed, refusal or None)."""
    if lock_problem(key) is None:
        return False, None
    lp = lock_path(key)
    try:
        st = os.lstat(lp)
        if stat.S_ISDIR(st.st_mode):
            return False, ("CORRUPT: %s is a directory; check that it is empty, remove it by hand with rmdir, "
                           "then run repair again" % lp)
        os.unlink(lp)
    except FileNotFoundError:
        return True, None
    except OSError as exc:
        return False, "CORRUPT: cannot remove %s (%s); remove it by hand, then run repair again" % (
            lp, exc.__class__.__name__)
    return True, None


class _Lock:
    def __init__(self, key: str, timeout: float):
        self.key = key
        self.timeout = timeout
        self.fd = None

    def __enter__(self):
        if not valid_key(self.key):
            raise LedgerError("invalid ledger key")
        _ensure_dir(ledger_dir())
        old = os.umask(0o077)
        try:
            self.fd = os.open(lock_path(self.key), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise LedgerError("the ledger lock %s is a symlink; run: %s repair --session %s"
                                  % (lock_path(self.key), cli_path(), self.key))
            raise LedgerError("cannot open the ledger lock (%s)" % exc.__class__.__name__)
        finally:
            os.umask(old)
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except (BlockingIOError, PermissionError):
                if time.monotonic() >= deadline:
                    os.close(self.fd)
                    self.fd = None
                    raise LockTimeout("ledger %s is locked by another process" % self.key)
                time.sleep(0.05)

    def __exit__(self, *exc):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None
        return False


def lock(key: str, timeout: float = 5.0) -> _Lock:
    return _Lock(key, timeout)


def new_ledger(key: str) -> dict:
    t = iso(now_utc())
    return {"schema": SCHEMA, "ledger_key": key, "created_at": t, "updated_at": t,
            "last_stop_check": None, "last_stop_block_at": None, "entries": []}


# ---------------------------------------------------------------------------
# Coverage (§3.5)
# ---------------------------------------------------------------------------

def entry_covers(e: dict, target: str, now=None) -> bool:
    now = now or now_utc()
    if not isinstance(e, dict) or e.get("status") != "open":
        return False
    created = parse_iso(e.get("created_at"))
    if created is None or (now - created).total_seconds() > TTL_SECONDS:
        return False
    pats = e.get("targets")
    if not isinstance(pats, list):
        return False
    t = (target or "").lower()
    if not any(isinstance(p, str) and fnmatch.fnmatchcase(t, p.lower()) for p in pats):
        return False
    return validate_entry(e, now=now) == []


def covering_entry(lg, target: str, now=None):
    if not isinstance(lg, dict):
        return None
    for e in lg.get("entries") or []:
        if entry_covers(e, target, now):
            return e
    return None


def covered(lg, target: str, now=None) -> bool:
    return covering_entry(lg, target, now) is not None


def change_covering_entry(lg, target: str, now=None):
    """The entry that covers a change the actual-change check found (spec §20.6): valid, not
    abandoned, created within the TTL, status open OR closed (closing after the dependents are
    verified is the normal end of a change), with a target pattern that matches."""
    if not isinstance(lg, dict):
        return None
    now = now or now_utc()
    t = (target or "").lower()
    for e in lg.get("entries") or []:
        if not isinstance(e, dict) or e.get("status") not in ("open", "closed"):
            continue
        created = parse_iso(e.get("created_at"))
        if created is None or (now - created).total_seconds() > TTL_SECONDS:
            continue
        pats = e.get("targets")
        if not isinstance(pats, list):
            continue
        if any(isinstance(p, str) and fnmatch.fnmatchcase(t, p.lower()) for p in pats) \
                and validate_entry(e, now=now) == []:
            return e
    return None


def coverage_reason(lg, target: str, now=None) -> str:
    if not isinstance(lg, dict):
        return "no ledger exists for this session"
    now = now or now_utc()
    t = (target or "").lower()
    matched = [e for e in lg.get("entries") or [] if isinstance(e, dict) and isinstance(e.get("targets"), list)
               and any(isinstance(p, str) and fnmatch.fnmatchcase(t, p.lower()) for p in e["targets"])]
    if not matched:
        return "no entry has a pattern matching this target"
    for e in matched:
        if e.get("status") != "open":
            continue
        created = parse_iso(e.get("created_at"))
        if created is None or (now - created).total_seconds() > TTL_SECONDS:
            continue
        probs = validate_entry(e, now=now)
        if probs:
            return "%s matches but is invalid: %s" % (e.get("id"), probs[0])
        return "covered by %s" % e.get("id")
    return "matching entries are closed, abandoned or older than 24h"


# ---------------------------------------------------------------------------
# Problems, prune, repair
# ---------------------------------------------------------------------------

def has_open_problems(lg) -> bool:
    """A planned dependent or an invalid non-abandoned entry."""
    for e in (lg or {}).get("entries") or []:
        if not isinstance(e, dict) or e.get("status") == "abandoned":
            continue
        if validate_entry(e) != []:
            return True
        for d in e.get("dependents") or []:
            if isinstance(d, dict) and d.get("state") == "planned":
                return True
    return False


def prune(rng=None, force: bool = False, now=None) -> list:
    """1-in-50: delete ledger files older than 30 days with no open problem,
    and *.corrupt-* / *.lock / *.stop.txt (the gate's Stop detail) files older
    than 30 days. Never raises."""
    deleted = []
    try:
        if not force:
            import random
            r = rng or random
            if r.randrange(PRUNE_ODDS) != 0:
                return deleted
        d = ledger_dir()
        if _check_dir(d):
            return deleted
        cutoff = (now or time.time()) - PRUNE_AGE_DAYS * 86400
        tmp_cutoff = (now or time.time()) - TMP_PRUNE_AGE_SECONDS
        for name in os.listdir(d):
            p = os.path.join(d, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if _TMP_NAME.search(name):
                if st.st_mtime < tmp_cutoff:     # L6: left behind by a crash inside save()
                    os.unlink(p)
                    deleted.append(name)
                continue
            if st.st_mtime >= cutoff:
                continue
            if ".corrupt-" in name or name.endswith(".lock") or name.endswith(".stop.txt"):
                os.unlink(p)
                deleted.append(name)
            elif name.endswith(".json"):
                lg, err = load(name[:-5])
                if lg is not None and err is None and not has_open_problems(lg):
                    os.unlink(p)
                    deleted.append(name)
        fd = fingerprint_dir()
        if not _check_dir(fd):
            for name in os.listdir(fd):
                p = os.path.join(fd, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff and (
                        name.endswith(".json") or ".corrupt-" in name or ".tmp." in name):
                    os.unlink(p)
                    deleted.append(os.path.join(FINGERPRINT_SUBDIR, name))
    except Exception:  # noqa: BLE001 - pruning is best effort
        return deleted
    return deleted


def repair(key: str):
    """Rename a corrupt or invalid ledger aside. Returns (exit_code, message)."""
    if not valid_key(key):
        return 2, "INVALID: --session must match [A-Za-z0-9_.-]{1,128}"
    d = ledger_dir()
    dprob = _check_dir(d)
    if dprob == "missing":
        return 2, "INVALID: no ledger exists for session %s; nothing to repair" % key
    p = ledger_path(key)
    if dprob:
        try:
            st = os.lstat(d)
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == os.getuid():
                os.chmod(d, 0o700)
                dprob = None
        except OSError:
            pass
        if dprob:
            return 3, "CORRUPT: the ledger dir %s is %s; fix or remove it by hand" % (d, dprob)
    if not os.path.lexists(p):
        return 2, "INVALID: no ledger exists for session %s; nothing to repair" % key
    lg, err = load(key)
    if lg is not None and err is None:
        bad = [e.get("id") for e in lg.get("entries") or [] if validate_entry(e) != []]
        if not bad:
            return 2, "INVALID: the ledger for %s loads and validates; refusing to repair it" % key
    stamp = now_utc().strftime("%Y%m%dT%H%M%SZ")
    dst = "%s.corrupt-%s" % (p, stamp)
    os.rename(p, dst)
    try:
        if not os.path.islink(dst):
            os.chmod(dst, 0o600)
    except OSError:
        pass
    return 0, "Moved the unreadable ledger to %s. Re-add the entries with the add command." % dst


# ---------------------------------------------------------------------------
# Shadow-log reader (L-1 abandonment cross-check, SessionStart M-1 cross-check)
# ---------------------------------------------------------------------------

def iter_shadow_rows(days: int = 7, max_rows: int = 20000, needle=None, errors=None):
    """Yield shadow rows newest first (files by date desc, lines reversed),
    at most ``max_rows`` lines read. ``needle`` is a cheap substring prefilter.
    Never raises. Malformed lines are skipped one by one. When ``errors`` is
    a list, every reason the log could not be read in full is appended to it
    (unsafe dir, unlistable dir, a day file that is a symlink, unreadable,
    not ours or over the cap, or the row budget running out); a missing dir
    or day file is not an error (Builder-2c R2-2)."""
    def _err(why):
        if errors is not None:
            errors.append(why)
    d = shadow_dir()
    dprob = _check_dir(d)
    if dprob:
        if dprob != "missing":
            _err("shadow log dir %s" % dprob)
        return
    try:
        names = sorted((n for n in os.listdir(d) if re.match(r"^\d{4}-\d{2}-\d{2}\.jsonl$", n)), reverse=True)
    except OSError as exc:
        _err("shadow log dir unlistable (%s)" % exc.__class__.__name__)
        return
    cutoff = (now_utc() - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    budget = max_rows
    for name in names:
        if name[:10] < cutoff:
            break
        if budget <= 0:
            _err("shadow log row budget (%d) exhausted" % max_rows)
            break
        data, why = read_nofollow(os.path.join(d, name), 64 * 1024 * 1024)
        if data is None:
            if why != "missing":
                _err("shadow log %s: %s" % (name, why))
            continue
        lines = data.split(b"\n")
        for raw in reversed(lines):
            if budget <= 0:
                _err("shadow log row budget (%d) exhausted" % max_rows)
                break
            if not raw:
                continue
            budget -= 1
            if needle is not None and needle not in raw:
                continue
            try:
                row = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                continue
            if isinstance(row, dict):
                yield row


def row_targets_match(row: dict, patterns) -> bool:
    """Does a shadow row's target (masked text or sha12) match any pattern?"""
    masked = row.get("target_masked") or []
    shas = row.get("target_sha12") or []
    if not isinstance(masked, list):
        masked = []
    if not isinstance(shas, list):
        shas = []
    for p in patterns or []:
        if not isinstance(p, str):
            continue
        pl = p.lower()
        if sha12(pl) in shas:
            return True
        for t in masked:
            if isinstance(t, str) and fnmatch.fnmatchcase(t.lower(), pl):
                return True
    return False


APPLIED_OUTCOMES = ("allowed_covered", "application_record_skipped")
APPLIED_MAX_ROWS = 200000


class AppliedUnknown(frozenset):
    """R2-2 fail-closed sentinel: the shadow log could not be read in full, so
    every entry counts as applied (the search check applies and abandonment
    is refused). ``unknown`` holds the reason."""

    def __new__(cls, reason: str):
        obj = super().__new__(cls)
        obj.unknown = reason
        return obj

    def __contains__(self, item) -> bool:
        return True

    def __repr__(self) -> str:
        return "AppliedUnknown(%r)" % self.unknown


def entry_ident(e) -> tuple:
    """(id, created_at): unique within a ledger even after repair restarts ids."""
    if not isinstance(e, dict):
        return (None, None)
    # Hashable whatever the ledger holds: callers test membership in a set, and a list or
    # object here raised TypeError out of the Stop gate (fail open). No real entry has either.
    eid, created = e.get("id"), e.get("created_at")
    return (eid if isinstance(eid, str) else None, created if isinstance(created, str) else None)


def applied_entries(key: str, days: int = 7, max_rows: int = APPLIED_MAX_ROWS):
    """Builder-2c (G3, L4): {(id, created_at)} of entries that covered a call
    the gate allowed, read from the shadow log's ``entries`` field. This is
    the record that survives a skipped application (lock timeout) and a
    masked target. Never raises. R2-2: when the log cannot be read in full,
    or anything unexpected happens, returns ``AppliedUnknown`` (every entry
    counts as applied), never a silently empty set."""
    out = set()
    errors = []
    try:
        needle = key.encode("utf-8") if isinstance(key, str) and key else None
        for row in iter_shadow_rows(days=days, max_rows=max_rows, needle=needle, errors=errors):
            if row.get("outcome") not in APPLIED_OUTCOMES:
                continue
            if row.get("ledger_key") != key:
                continue
            for it in row.get("entries") or []:
                if isinstance(it, dict) and isinstance(it.get("id"), str):
                    out.add((it.get("id"), it.get("created_at")))
    except Exception as exc:  # noqa: BLE001 - fail CLOSED (R2-2)
        return AppliedUnknown("shadow log read failed (%s)" % exc.__class__.__name__)
    if errors:
        return AppliedUnknown(errors[0])
    return out


# ---------------------------------------------------------------------------
# CLI (§4). Exit codes: 0 ok, 1 internal error, 2 validation failure,
# 3 corrupt ledger, 4 lock timeout, 5 check: not covered.
# Output: every ledger-supplied text and target goes through redact_secrets
# (M-7); paths, keys and command templates generated here do not need it.
# ---------------------------------------------------------------------------

EXIT_OK, EXIT_INTERNAL, EXIT_INVALID, EXIT_CORRUPT, EXIT_LOCK, EXIT_NOT_COVERED = 0, 1, 2, 3, 4, 5
CLI_LOCK_TIMEOUT = 5.0
M = redact_secrets


class _Exit(Exception):
    def __init__(self, code: int, lines=()):
        Exception.__init__(self, code)
        self.code = code
        self.lines = list(lines)


def _invalid(problems):
    return _Exit(EXIT_INVALID, ["INVALID: " + M(p) for p in problems])


def _repair_cmd(key: str) -> str:
    return "/usr/bin/python3 %s repair --session %s" % (cli_path(), key)


def _corrupt(key: str, err: str):
    return _Exit(EXIT_CORRUPT, ["CORRUPT: the ledger for session %s is unreadable (%s)." % (key, err),
                                "Run: " + _repair_cmd(key) + "   then re-add the entries."])


def _load_for_write(key: str) -> dict:
    lg, err = load(key)
    if err:
        raise _corrupt(key, err)
    return lg if lg is not None else new_ledger(key)


def _find_entry(lg: dict, eid: str) -> dict:
    for e in lg.get("entries") or []:
        if isinstance(e, dict) and e.get("id") == eid:
            return e
    raise _invalid(["no entry %s in this ledger" % eid])


def _find_dep(e: dict, n: int) -> dict:
    for d in e.get("dependents") or []:
        if isinstance(d, dict) and d.get("n") == n:
            return d
    raise _invalid(["entry %s has no dependent %d" % (e.get("id"), n)])


def _parse_dep_spec(spec: str, n: int, ts: str) -> dict:
    parts = [p.strip() for p in spec.split("::")]
    if len(parts) < 3:
        raise _invalid(["--dep needs 'NAME :: IMPACT :: ACTION[ :: NOTE_PATH_OR_QUOTE]'"])
    name, impact, action = parts[0], parts[1], cli_action(parts[2])
    extra = " :: ".join(parts[3:]).strip() if len(parts) > 3 else ""
    d = {"n": n, "name": name, "impact": impact, "action": action, "state": None, "obsidian_note": None,
         "acceptance_quote": None, "verification": None, "history": []}
    if action == "fix":
        if extra:
            raise _invalid(["--dep %r: action fix takes no 4th field" % name])
        d["state"] = "planned"
    elif action == ACCEPT_ACTION:
        if not extra:
            raise _invalid(["--dep %r: accepted_by_operator needs the operator's verbatim quote as the 4th field" % name])
        d["state"], d["acceptance_quote"] = "accepted", extra
    elif action == "carried_forward":
        if not extra:
            raise _invalid(["--dep %r: carried_forward needs the Obsidian note path as the 4th field" % name])
        d["state"], d["obsidian_note"] = "carried_forward", extra
    else:
        raise _invalid(["--dep %r: ACTION must be fix, accepted_by_operator or carried_forward" % name])
    d["history"].append({"ts": ts, "from": None, "to": d["state"]})
    return d


def _next_entry_id(lg: dict) -> str:
    best = 0
    for e in lg.get("entries") or []:
        m = re.match(r"^E(\d+)$", str(e.get("id", ""))) if isinstance(e, dict) else None
        if m:
            best = max(best, int(m.group(1)))
    return "E%d" % (best + 1)


def _save_or_invalid(key: str, lg: dict) -> str:
    lg["updated_at"] = iso(now_utc())
    try:
        return save(key, lg)
    except LedgerError as exc:
        raise _invalid([str(exc)])


def _cmd_add(a) -> list:
    if bool(a.dep) == bool(a.none_reason):
        raise _invalid(["give either --dep (one or more) or --none-reason, not both and not neither"])
    ts = iso(now_utc())
    with lock(a.session, CLI_LOCK_TIMEOUT):
        lg = _load_for_write(a.session)
        if len(lg.get("entries") or []) >= MAX_ENTRIES:
            raise _invalid(["the ledger already holds %d entries" % MAX_ENTRIES])
        deps = [_parse_dep_spec(s, i + 1, ts) for i, s in enumerate(a.dep or [])]
        e = {"id": _next_entry_id(lg), "created_at": ts, "status": "open", "closed_at": None,
             "close_reason": None, "targets": [t.strip().lower() for t in a.target],
             "change_description": a.change,
             "dependents_search": {"commands": list(a.searched), "summary": a.search_summary},
             "none_reason": a.none_reason if not deps else None, "dependents": deps, "applications": []}
        strict = tuple(d["n"] for d in deps if d["state"] == "carried_forward")
        probs = validate_entry(e, strict_notes=strict)
        if probs:
            raise _invalid(probs)
        lg.setdefault("entries", []).append(e)
        path = _save_or_invalid(a.session, lg)
    return ["%s added to %s. Covers: %s. Retry the original call now." % (e["id"], path,
                                                                           ", ".join(M(t) for t in e["targets"]))]


def _set_state(d: dict, action: str, state: str, ts: str) -> None:
    prev = d.get("state")
    d["action"], d["state"] = action, state
    if action != ACCEPT_ACTION:
        d["acceptance_quote"] = None
    if action != "carried_forward":
        d["obsidian_note"] = None
    if state != "verified":
        d["verification"] = None
    hist = d.get("history")
    if not isinstance(hist, list):
        hist = d["history"] = []
    hist.append({"ts": ts, "from": prev, "to": state})


def _cmd_update(a) -> list:
    ts = iso(now_utc())
    # [LIVE-closed-entry] `--dep N --verify-cmd … --evidence …` without --state re-evidences a
    # dependent that is already verified (allowed on a closed entry too).
    reevidence = a.dep is not None and not (a.state or a.action) and bool(a.verify_cmd) and bool(a.evidence)
    dep_ops = a.state or a.action or ("verified" if reevidence else None)
    if dep_ops and a.dep is None:
        raise _invalid(["--state/--action need --dep N"])
    if a.dep is not None and not dep_ops:
        raise _invalid(["--dep N needs --state or --action (or --verify-cmd with --evidence to re-evidence)"])
    if a.state and a.action:
        raise _invalid(["use --state or --action, not both"])
    if bool(a.searched) != bool(a.search_summary):
        raise _invalid(["--searched and --search-summary go together: re-record the whole search (--searched is "
                        "repeatable, one exact command per flag, copied verbatim from what ran)"])
    if not (dep_ops or a.add_dep or a.add_target or a.none_reason or a.searched):
        raise _invalid(["nothing to update"])
    changed = []
    with lock(a.session, CLI_LOCK_TIMEOUT):
        lg, err = load(a.session)
        if err:
            raise _corrupt(a.session, err)
        if lg is None:
            raise _invalid(["no ledger exists for session %s" % a.session])
        e = _find_entry(lg, a.entry)
        only_search = bool(a.searched) and not (dep_ops or a.add_dep or a.add_target or a.none_reason)
        # [LIVE-closed-entry]: an already-verified dependent
        # of a closed entry may be re-evidenced, with --state verified or with just --verify-cmd and
        # --evidence; otherwise evidence the Stop gate later rejects can never be corrected and
        # every turn blocks until the session ends.
        reverify = ((a.state == "verified" or reevidence) and a.dep is not None
                    and not (a.searched or a.add_dep or a.add_target or a.none_reason)
                    and _find_dep(e, a.dep).get("state") == "verified")
        # Adversarial D1 (review of 3a9459f): a closed entry may still have its search re-recorded,
        # otherwise an applied entry closed with a bad --searched blocks forever.
        if e.get("status") != "open" and not ((only_search or reverify) and e.get("status") == "closed"):
            raise _invalid(["entry %s is %s; add a new entry instead%s" % (
                a.entry, e.get("status"),
                " (a closed entry accepts only --searched with --search-summary, or --dep N --verify-cmd … "
                "--evidence … to re-evidence an already-verified dependent)" if e.get("status") == "closed"
                else "")])
        strict = []
        if dep_ops:
            d = _find_dep(e, a.dep)
            if reevidence and d.get("state") != "verified":
                raise _invalid(["dependent %d is %s; --verify-cmd/--evidence without --state re-evidences only "
                                "a verified dependent" % (a.dep, d.get("state"))])
            if reverify:
                hist = e.get("history") if isinstance(e.get("history"), list) else []
                hist.append({"ts": ts, "event": "re_evidenced", "dep": a.dep, "from": d.get("verification")})
                e["history"] = hist
            if a.state == "verified" or reevidence:
                if not a.verify_cmd or not a.evidence:
                    raise _invalid(["--state verified needs --verify-cmd and --evidence"])
                if is_trivial_verify(a.verify_cmd):
                    raise _invalid(["--verify-cmd is trivial (echo/printf/true/cat of a heredoc); run a command "
                                    "that actually checks the dependent"])
                _set_state(d, "fix", "verified", ts)
                d["verification"] = {"command": a.verify_cmd, "evidence": a.evidence,
                                     "evidence_sha256": sha256_hex(a.evidence), "recorded_at": ts}
            elif a.state == "planned" or a.action == "fix":
                _set_state(d, "fix", "planned", ts)
            elif a.action == ACCEPT_ACTION:
                if not a.quote:
                    raise _invalid(["--action accepted_by_operator needs --quote with the operator's exact words"])
                _set_state(d, ACCEPT_ACTION, "accepted", ts)
                d["acceptance_quote"] = a.quote
            elif a.action == "carried_forward":
                if not a.note:
                    raise _invalid(["--action carried_forward needs --note 'Projects/<folder>/<file>.md'"])
                _set_state(d, "carried_forward", "carried_forward", ts)
                d["obsidian_note"] = a.note
                strict.append(d.get("n"))
            changed.append("dep %d -> %s" % (a.dep, d["state"]))
        if a.add_dep:
            deps = e.get("dependents")
            if not isinstance(deps, list):
                deps = e["dependents"] = []
            for spec in a.add_dep:
                n = max([x.get("n", 0) for x in deps if isinstance(x, dict)] + [0]) + 1
                nd = _parse_dep_spec(spec, n, ts)
                deps.append(nd)
                if nd["state"] == "carried_forward":
                    strict.append(n)
                changed.append("dep %d added" % n)
            e["none_reason"] = None
        if a.add_target:
            for t in a.add_target:
                t = t.strip().lower()
                if t not in e["targets"]:
                    e["targets"].append(t)
                    changed.append("target %s added" % M(t))
        if a.none_reason:
            if e.get("dependents"):
                raise _invalid(["--none-reason is only allowed when the entry has no dependents"])
            e["none_reason"] = a.none_reason
            changed.append("none_reason set")
        if a.searched:
            # [T18-FIX] re-evidence an entry (applied or not); the old search stays in the history.
            old = e.get("dependents_search") if isinstance(e.get("dependents_search"), dict) else {}
            hist = e.get("history") if isinstance(e.get("history"), list) else []
            hist.append({"ts": ts, "event": "searched_replaced",
                         "from": {"commands": list(old.get("commands") or []), "summary": old.get("summary")}})
            e["history"] = hist
            e["dependents_search"] = {"commands": list(a.searched), "summary": a.search_summary}
            changed.append("search re-recorded (%d command(s))" % len(a.searched))
        probs = validate_entry(e, strict_notes=tuple(strict))
        if probs:
            raise _invalid(probs)
        if a.state == "verified" or reevidence:
            bad = _provenance_problem(a.session, lg, a.entry, a.dep)
            if bad:
                raise _invalid(["dependent %d: %s" % (a.dep, bad),
                                "paste an excerpt of command OUTPUT, not text you typed: run the verify command, "
                                "then copy part of what it printed into --evidence"])
        _save_or_invalid(a.session, lg)
    return ["%s updated: %s." % (a.entry, "; ".join(changed) or "no change")]


# [LIVE-closed-entry] (1) PREVENT: the provenance checks the Stop gate applies to a verified
# dependent run at update time, so evidence the gate would reject never reaches a closed entry.
# Only the deterministic provenance reasons refuse here (agent-written text, a trivial verify);
# "never run" and "not in any output" are left to Stop, where the transcript is complete.
_PROVENANCE_REASONS = ("appears in a tool input", "trivial or only reads a file written this session")


def _session_transcript(key):
    import glob
    hits = glob.glob(os.path.join(isolation_guard(HOME_DIR), ".claude", "projects", "*", key + ".jsonl"))
    hits = [h for h in hits if os.path.isfile(h) and not os.path.islink(h)]
    return max(hits, key=lambda h: os.stat(h).st_mtime) if hits else None


def _provenance_problem(key, lg, eid, n):
    tp = _session_transcript(key)
    if tp is None:
        return None
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import change_impact_gate as G
        G.setup()
        G._import_ledger()
        G._import_classifier()
        view = json.loads(json.dumps(lg))
        view["entries"] = [x for x in view.get("entries") or [] if isinstance(x, dict) and x.get("id") == eid]
        for x in view["entries"]:
            x["status"] = "open"
            x["dependents"] = [d for d in x.get("dependents") or [] if isinstance(d, dict) and d.get("n") == n]
        tx = G.TxScan(view, frozenset()).run(tp, key, with_subagents=True)
        if tx.unreadable:
            return None
        for _eid, _n, _name, p in G.transcript_problems(view, tx, frozenset()):
            if _n == n and any(r in p for r in _PROVENANCE_REASONS):
                return p
    except Exception:  # noqa: BLE001 - the Stop gate still judges; never block an update on our own error
        return None
    return None


def _md_cell(s) -> str:
    return M(" ".join(str(s if s is not None else "").split())).replace("|", "\\|")


def _dep_verification(d: dict) -> str:
    v = d.get("verification")
    if isinstance(v, dict) and v.get("command"):
        return "`%s`" % v["command"]
    if d.get("acceptance_quote"):
        return "The operator: \"%s\"" % d["acceptance_quote"]
    if d.get("obsidian_note"):
        return "note %s" % d["obsidian_note"]
    return ""


def _entry_hosts(e: dict) -> str:
    hosts = []
    for t in e.get("targets") or []:
        parts = str(t).split(":", 2)
        if len(parts) == 3 and parts[1] not in hosts:
            hosts.append(parts[1])
    return ", ".join(hosts)


def _entries_for_list(lg: dict, open_only: bool) -> list:
    out = []
    for e in lg.get("entries") or []:
        if isinstance(e, dict) and (not open_only or e.get("status") == "open"):
            out.append(e)
    return out


def _text_lines(key: str, entries: list) -> list:
    lines = ["Ledger %s (%s)" % (key, ledger_path(key))]
    if not entries:
        lines.append("  (no entries)")
    for e in entries:
        lines.append("%s [%s] created %s — targets: %s" % (e.get("id"), e.get("status"), e.get("created_at"),
                                                          ", ".join(M(t) for t in e.get("targets") or [])))
        lines.append("  change: %s" % M(e.get("change_description")))
        ds = e.get("dependents_search") or {}
        lines.append("  searched: %s — %s" % (" | ".join(M(c) for c in ds.get("commands") or []),
                                             M(ds.get("summary"))))
        probs = validate_entry(e)
        if probs:
            lines.append("  INVALID: %s" % M(probs[0]))
        if e.get("none_reason"):
            lines.append("  no dependents: %s" % M(e.get("none_reason")))
        for d in e.get("dependents") or []:
            if not isinstance(d, dict):
                continue
            ver = _dep_verification(d)
            lines.append("  dep %s \"%s\" — %s/%s — %s%s" % (d.get("n"), M(d.get("name")), d.get("action"),
                                                           d.get("state"), M(d.get("impact")),
                                                           (" — " + M(ver)) if ver else ""))
        if e.get("applications"):
            lines.append("  applications: %d" % len(e["applications"]))
        if e.get("status") != "open":
            lines.append("  closed %s%s" % (e.get("closed_at"),
                                           (" — " + M(e.get("close_reason"))) if e.get("close_reason") else ""))
    return lines


def _md_lines(key: str, entries: list) -> list:
    lines = ["Ledger `%s`" % key, "", "| # | Dependent | Host | Impact | Action | Verification | State |",
             "|---|---|---|---|---|---|---|"]
    for e in entries:
        hosts = _entry_hosts(e)
        deps = [d for d in e.get("dependents") or [] if isinstance(d, dict)]
        if not deps:
            lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                e.get("id"), "(none)", _md_cell(hosts), _md_cell(e.get("none_reason")), "-", "-", e.get("status")))
        for d in deps:
            lines.append("| %s.%s | %s | %s | %s | %s | %s | %s |" % (
                e.get("id"), d.get("n"), _md_cell(d.get("name")), _md_cell(hosts), _md_cell(d.get("impact")),
                _md_cell(d.get("action")), _md_cell(_dep_verification(d)), _md_cell(d.get("state"))))
    return lines


def _ledger_files(limit: int = MAX_ENTRIES):
    d = ledger_dir()
    if _check_dir(d):
        return []
    items = []
    for name in os.listdir(d):
        if not name.endswith(".json"):
            continue
        try:
            st = os.lstat(os.path.join(d, name))
        except OSError:
            continue
        items.append((st.st_mtime, name[:-5]))
    items.sort(reverse=True)
    return [k for _, k in items[:limit]]


def _cmd_list(a) -> list:
    if a.all_sessions:
        keys = _ledger_files()
    else:
        keys = [a.session]
    out = []
    json_out = []
    for key in keys:
        lg, err = load(key)
        if err:
            if not a.all_sessions:
                raise _corrupt(key, err)
            line = "%s: ledger unreadable (repair: %s)" % (key, _repair_cmd(key))
            if a.format == "json":
                json_out.append({"ledger_key": key, "error": err})
            else:
                out.append(line)
            continue
        if lg is None:
            if not a.all_sessions:
                if a.format == "json":
                    return [json.dumps({"ledger_key": key, "entries": []}, indent=1)]
                return ["No ledger for session %s." % key]
            continue
        entries = _entries_for_list(lg, a.open_only)
        if a.all_sessions and a.open_only and not entries:
            continue
        if a.format == "json":
            obj = dict(lg)
            obj["entries"] = entries
            json_out.append(mask_obj(obj))
        elif a.format == "md":
            out.extend(_md_lines(key, entries) + [""])
        else:
            out.extend(_text_lines(key, entries) + [""])
    if a.format == "json":
        if a.all_sessions:
            return [json.dumps({"ledgers": json_out}, indent=1, ensure_ascii=False)]
        return [json.dumps(json_out[0], indent=1, ensure_ascii=False)]
    if not out:
        return ["No open ledger entries." if a.open_only else "No ledgers."]
    return out


def _abandon_applied_rows(key: str, e: dict):
    """None when the shadow log shows no application of ``e``; otherwise the
    refusal text. An unreadable shadow log refuses (R2-2, fail closed)."""
    applied = applied_entries(key)
    if isinstance(applied, AppliedUnknown):
        return ("the shadow log cannot be read in full (%s), so the gate cannot confirm the change was never "
                "applied; fix the shadow log, or close the entry normally" % applied.unknown)
    applied_msg = ("the shadow log shows allowed_covered for this entry's targets: the change was applied, so it "
                   "cannot be abandoned")
    if entry_ident(e) in applied:
        return applied_msg
    errors = []
    for row in iter_shadow_rows(days=7, max_rows=APPLIED_MAX_ROWS, needle=b"allowed_covered", errors=errors):
        if row.get("outcome") != "allowed_covered":
            continue
        if row.get("ledger_key") != key and row.get("session_id") != key:
            continue
        if row_targets_match(row, e.get("targets")):
            return applied_msg
    if errors:
        return "the shadow log cannot be read in full (%s); abandonment refused" % errors[0]
    return None


def _supersede(lg: dict, e: dict, a, ts: str) -> None:
    """[T18-FIX] close E --superseded-by E2: E2 is a valid, non-abandoned entry that is not itself
    superseded and whose targets cover every target of E. The Stop gate then checks E2's search
    instead of E's (E's dependents are still checked); E's applications count for E2."""
    if a.abandoned is not None:
        raise _invalid(["use --abandoned or --superseded-by, not both"])
    s2 = a.superseded_by
    if s2 == a.entry:
        raise _invalid(["an entry cannot supersede itself"])
    succ = next((x for x in lg.get("entries") or [] if isinstance(x, dict) and x.get("id") == s2), None)
    probs = []
    if succ is None:
        raise _invalid(["no entry %s in this ledger" % s2])
    if succ.get("status") == "abandoned":
        probs.append("%s is abandoned; supersede with a live entry" % s2)
    if succ.get("superseded_by"):
        probs.append("%s is itself superseded by %s" % (s2, succ.get("superseded_by")))
    sp = validate_entry(succ, check_notes=False)
    if sp:
        probs.append("%s is not valid: %s" % (s2, "; ".join(sp[:3])))
    if not targets_cover(succ.get("targets"), e.get("targets")):
        probs.append("%s does not cover every target of %s (%s)" % (s2, a.entry, ", ".join(M(t) for t in e.get("targets") or [])))
    planned = [d.get("n") for d in e.get("dependents") or [] if isinstance(d, dict) and d.get("state") == "planned"]
    if planned:
        probs.append("dependent(s) %s are still planned; verify, accept or carry them forward first"
                     % ", ".join(str(n) for n in planned))
    # [LIVE-closed-entry] the successor must list every dependent of this entry (by name). The Stop
    # gate still checks this entry's own dependents [REVIEW-364e4b0 H1]: a successor's older
    # verification must not stand in for evidence of this change.
    have = set(norm(d.get("name")) for d in succ.get("dependents") or [] if isinstance(d, dict))
    lost = [d.get("name") for d in e.get("dependents") or [] if isinstance(d, dict) and norm(d.get("name")) not in have]
    if lost:
        probs.append("%s does not list dependent(s) %s of %s; add them to %s first (update --add-dep)"
                     % (s2, ", ".join("'%s'" % M(x) for x in lost), a.entry, s2))
    if probs:
        raise _invalid(probs)
    hist = e.get("history") if isinstance(e.get("history"), list) else []
    hist.append({"ts": ts, "event": "superseded", "by": s2})
    e["history"] = hist
    if e.get("status") == "abandoned":
        e["status"] = "closed"
    elif e.get("status") != "closed":
        e["status"], e["closed_at"] = "closed", ts
    e["close_reason"] = "superseded by %s (its targets and dependents cover %s)" % (s2, a.entry)
    e["superseded_by"] = s2


def _cmd_close(a) -> list:
    ts = iso(now_utc())
    with lock(a.session, CLI_LOCK_TIMEOUT):
        lg, err = load(a.session)
        if err:
            raise _corrupt(a.session, err)
        if lg is None:
            raise _invalid(["no ledger exists for session %s" % a.session])
        e = _find_entry(lg, a.entry)
        # [LIVE-closed-entry] a closed entry may still be superseded (once).
        # (an abandoned entry the shadow log shows applied, ABANDONED_APPLIED, too: otherwise a dead end)
        if e.get("status") != "open" and not (a.superseded_by is not None and e.get("status") in ("closed", "abandoned")
                                               and not e.get("superseded_by")):
            raise _invalid(["entry %s is already %s" % (a.entry, e.get("status"))])
        if a.superseded_by is not None:
            _supersede(lg, e, a, ts)
        elif a.abandoned is not None:
            reason = a.abandoned
            probs = []
            if _str_len(reason) < 20:
                probs.append("--abandoned REASON must be at least 20 chars")
            probs.extend(_text_problem("--abandoned REASON", reason))
            if e.get("applications"):
                probs.append("the gate recorded %d application(s) of this change; it was applied, so it cannot "
                             "be abandoned" % len(e["applications"]))
            ds = e.get("dependents_search") or {}
            if not any(is_search_command(c) for c in ds.get("commands") or [] if isinstance(c, str)):
                probs.append("dependents_search.commands has no search-type command (L-1)")
            refusal = None if probs else _abandon_applied_rows(a.session, e)
            if refusal:
                probs.append(refusal)
            if probs:
                raise _invalid(probs)
            e["status"], e["closed_at"], e["close_reason"] = "abandoned", ts, reason
        else:
            probs = validate_entry(e)
            planned = [d.get("n") for d in e.get("dependents") or [] if isinstance(d, dict)
                       and d.get("state") == "planned"]
            if planned:
                probs.insert(0, "dependent(s) %s are still planned; verify, accept or carry them forward first"
                             % ", ".join(str(n) for n in planned))
            if probs:
                raise _invalid(probs)
            e["status"], e["closed_at"], e["close_reason"] = "closed", ts, None
        _save_or_invalid(a.session, lg)
    return ["%s %s." % (a.entry, e["status"])]


def _cmd_check(a) -> list:
    lg, err = load(a.session)
    if err:
        raise _corrupt(a.session, err)
    t = a.target.strip().lower()
    reason = coverage_reason(lg, t)
    if covered(lg, t):
        return ["COVERED: %s (%s)" % (M(t), M(reason))]
    raise _Exit(EXIT_NOT_COVERED, ["NOT COVERED: %s — %s" % (M(t), M(reason))])


def _fingerprint_readable(p: str) -> bool:
    data, _why = read_nofollow(p, 4 * 1024 * 1024)
    if data is None:
        return False
    try:
        rec = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False
    return (isinstance(rec, dict) and rec.get("schema") == FINGERPRINT_SCHEMA
            and all(isinstance(rec.get(k), dict) for k in ("baseline", "sources", "acknowledged"))
            and all(isinstance(rec.get(k), list) for k in ("dirs", "watched")))


def repair_fingerprint(key: str):
    """Set an unreadable actual-change record aside (spec §20.6). (moved_to or None, refusal or None).
    A readable record is never touched: only the gate writes it."""
    if not valid_key(key) or _check_dir(ledger_dir()) or _check_dir(fingerprint_dir()):
        return None, None
    p = fingerprint_path(key)
    if not os.path.lexists(p):
        return None, None
    if not os.path.islink(p) and _fingerprint_readable(p):
        return None, None
    dst = "%s.corrupt-%s" % (p, now_utc().strftime("%Y%m%dT%H%M%SZ"))
    os.rename(p, dst)
    return dst, None


def _cmd_repair(a) -> list:
    removed, refusal = fix_lock(a.session) if valid_key(a.session) else (False, None)
    if refusal:
        raise _Exit(EXIT_CORRUPT, [refusal])
    with lock(a.session, CLI_LOCK_TIMEOUT):
        fp_moved, _r = repair_fingerprint(a.session)
        code, msg = repair(a.session)
    if fp_moved:
        fp_msg = ("Moved the unreadable actual-change record to %s. The next HIGH-class point takes a new "
                  "baseline." % fp_moved)
        if code == EXIT_INVALID:
            return [fp_msg]
        if code == 0:
            return [fp_msg, msg]
    if removed:
        note = "Removed the non-regular lock file %s (a symlink is never followed)." % lock_path(a.session)
        if code == EXIT_INVALID and "loads and validates" in msg:
            return [note + " The ledger itself is intact."]
        if code == 0:
            return [note, msg]
    if code:
        raise _Exit(code, [msg])
    return [msg]


def _key_arg(v: str) -> str:
    if not valid_key(v):
        raise ValueError("bad session key")
    return v


def _parser():
    import argparse

    class _P(argparse.ArgumentParser):
        def error(self, message):
            raise _Exit(EXIT_INVALID, ["INVALID: " + M(message)])

    p = _P(prog="impact_ledger.py", description="Change-impact ledger: every change that can break something records what depends on it")
    sub = p.add_subparsers(dest="sub")

    def sess(sp, required=True):
        sp.add_argument("--session", type=_key_arg, required=required)

    s = sub.add_parser("add")
    sess(s)
    s.add_argument("--target", action="append", required=True)
    s.add_argument("--change", required=True)
    s.add_argument("--searched", action="append", required=True)
    s.add_argument("--search-summary", required=True)
    s.add_argument("--dep", action="append")
    s.add_argument("--none-reason")

    s = sub.add_parser("update")
    sess(s)
    s.add_argument("--entry", required=True)
    s.add_argument("--dep", type=int)
    s.add_argument("--state", choices=["verified", "planned"])
    s.add_argument("--verify-cmd")
    s.add_argument("--evidence")
    # type= runs before the choices check: the legacy name and an estate alias arrive as
    # ACCEPT_ACTION, and help lists only the canonical names.
    s.add_argument("--action", type=cli_action, choices=[ACCEPT_ACTION, "carried_forward", "fix"])
    s.add_argument("--quote")
    s.add_argument("--note")
    s.add_argument("--add-dep", action="append")
    s.add_argument("--add-target", action="append")
    s.add_argument("--none-reason")
    s.add_argument("--searched", action="append")
    s.add_argument("--search-summary")

    s = sub.add_parser("list")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--session", type=_key_arg)
    g.add_argument("--all-sessions", action="store_true")
    s.add_argument("--open-only", action="store_true")
    s.add_argument("--format", choices=["text", "json", "md"], default="text")

    s = sub.add_parser("close")
    sess(s)
    s.add_argument("--entry", required=True)
    s.add_argument("--abandoned")
    s.add_argument("--superseded-by")

    s = sub.add_parser("check")
    sess(s)
    s.add_argument("--target", required=True)

    s = sub.add_parser("repair")
    sess(s)
    return p


COMMANDS = {"add": _cmd_add, "update": _cmd_update, "list": _cmd_list, "close": _cmd_close,
            "check": _cmd_check, "repair": _cmd_repair}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    code, lines = EXIT_OK, []
    try:
        a = _parser().parse_args(argv)
        if not a.sub:
            raise _Exit(EXIT_INVALID, ["INVALID: a subcommand is required: " + ", ".join(LEDGER_SUBCOMMANDS)])
        lines = COMMANDS[a.sub](a)
    except _Exit as ex:
        code, lines = ex.code, ex.lines
    except LockTimeout as exc:
        code, lines = EXIT_LOCK, ["LOCKED: %s (waited %.0f s). Retry in a moment." % (exc, CLI_LOCK_TIMEOUT)]
    except Exception as exc:  # noqa: BLE001 - exit 1 with a one-line reason
        code, lines = EXIT_INTERNAL, ["ERROR: %s: %s" % (exc.__class__.__name__, M(str(exc))[:300])]
    if code in (EXIT_OK, EXIT_INVALID, EXIT_CORRUPT, EXIT_LOCK, EXIT_NOT_COVERED):
        prune()
    out = "\n".join(lines)
    if out:
        sys.stdout.write(out + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
