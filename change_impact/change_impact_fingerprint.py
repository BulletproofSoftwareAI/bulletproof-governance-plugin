"""The actual-change check's fingerprints (spec §20.4-§20.6, W5-1).

At a session's first HIGH-class point the gate saves a baseline: one state
string per protected local target (files, launchd jobs, the crontab, docker
containers, the application firewall). At every Stop it takes the same
fingerprint again; changes() names each target whose state changed in a way
§20.4 counts, and the gate blocks the ones no ledger entry covers.

The record holds hashes, labels, container names and timestamps only, never
file contents or command output. Programs run only through
change_impact_probe (the §20.3 exception); this module itself keeps §16 L-2.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat

import change_impact_probe as P

SCHEMA = "change-impact-fingerprint/v1"
SUBDIR = "fingerprints"
MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_FILES = 2000
MAX_HASH_BYTES = 4 * 1024 * 1024
MAX_DIR_ENTRIES = 500
MAX_PROJECT_DIRS = 20
MAX_WATCHED = 500
SHORT = 12
DOTENV_EXCLUDE_RE = re.compile(r"\.env\.(example|sample|template|dist|defaults)$", re.IGNORECASE)
SETTINGS_NAMES = ("settings.json", "settings.local.json")
LAUNCHD_SKIP_PREFIXES = ("com.apple.", "application.", "anonymous.")
PROGRAM_KINDS = ("launchd", "docker", "cron", "firewall")
SOURCES = ("launchd", "cron", "docker", "alf")
UNAVAILABLE_TARGET = {"launchd": "launchd:local:unavailable", "cron": "cron:local:unavailable",
                      "docker": "docker:local:unavailable", "alf": "firewall:local:unavailable"}
CRON_TARGET = "cron:local:self"
ALF_TARGET = "firewall:local:alf"


class FingerprintError(Exception):
    pass


# ---------------------------------------------------------------------------
# What is fingerprinted (§20.4). "~" is the gate home; other absolute paths are
# system paths, which test mode maps under the test home.
# ---------------------------------------------------------------------------

FILES = (
    "~/.ssh/authorized_keys", "~/.ssh/authorized_keys2", "~/.ssh/config", "~/.ssh/rc",
    "/etc/ssh/sshd_config", "/etc/ssh/ssh_config",
    "~/.claude/settings.json", "~/.claude/settings.local.json",
    "/Library/Application Support/ClaudeCode/managed-settings.json",
    "/etc/crontab",
    "/etc/pf.conf", "/etc/csf/csf.conf", "/etc/csf/csf.allow", "/etc/csf/csf.deny", "/etc/nftables.conf",
    "/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/fail2ban/jail.local",
    "/etc/sudoers", "/etc/hosts", "/etc/passwd", "/etc/group",
    "~/.aws/credentials", "~/.aws/config", "~/.kube/config", "~/.docker/config.json", "~/.netrc", "~/.pgpass",
    "~/.npmrc", "~/.pypirc",
)
# (path, depth, filter): filter "any", "plist" (*.plist), "gov" (*.py/*.sh), "idkey" (id_*)
DIRS = (
    ("~/.ssh", 1, "idkey"), ("~/.ssh/config.d", 1, "any"),
    ("/etc/ssh/sshd_config.d", 1, "any"), ("/etc/ssh/ssh_config.d", 1, "any"),
    ("~/.claude/hooks", 3, "any"), ("/usr/local/governance-lib", 1, "any"),
    ("~/.claude/scripts/governance", 1, "gov"),
    ("~/Library/LaunchAgents", 1, "plist"), ("/Library/LaunchAgents", 1, "plist"),
    ("/Library/LaunchDaemons", 1, "plist"),
    ("/etc/cron.d", 1, "any"), ("/etc/pf.anchors", 1, "any"), ("/etc/iptables", 1, "any"),
    ("/etc/fail2ban/jail.d", 1, "any"),
    ("/etc/sudoers.d", 1, "any"), ("/etc/pam.d", 1, "any"), ("/usr/local/libexec", 1, "any"),
)


class Env:
    """Where to look: the gate home, and in test mode the root that system paths map under."""

    def __init__(self, home: str, test_mode: bool, deadline=None):
        self.home = home.rstrip("/") or "/"
        self.test_mode = bool(test_mode)
        self.deadline = deadline      # time.monotonic() bound shared by every probe (review W5 M1)

    def probe(self, name: str, ids=None):
        return P.run(name, self.home, self.test_mode, ids=ids, deadline=self.deadline)

    def real(self, spec: str) -> str:
        """The canonical path of a FILES/DIRS spec (what the target names)."""
        if spec == "~" or spec.startswith("~/"):
            return self.home + spec[1:]
        return spec

    def fs(self, path: str) -> str:
        """Where a canonical path is read. In test mode a system path (one outside the home)
        lives under the test home, as the managed settings and sentinel already do."""
        low, home = path.lower(), self.home.lower()
        # Watched targets arrive lower-cased (classifier targets are), so the home test is
        # case-insensitive; reading them relies on the case-insensitive default of APFS (§20.8).
        if self.test_mode and not (low == home or low.startswith(home + "/")):
            return os.path.join(self.home, path.lstrip("/"))
        return path


def file_target(path: str) -> str:
    return ("file:local:%s" % path).lower()


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def _read_capped(fs_path: str):
    fd = os.open(fs_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        chunks, n = [], 0
        while n <= MAX_HASH_BYTES:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
            n += len(b)
        return b"".join(chunks) if n <= MAX_HASH_BYTES else None
    finally:
        os.close(fd)


def _settings_bytes(data: bytes) -> bytes:
    """Claude settings without the top-level permissions key (§20.4); raw when not JSON."""
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return data
    if not isinstance(obj, dict):
        return data
    obj.pop("permissions", None)
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def file_state(env: Env, path: str) -> str:
    """One file's state string (§20.4). Never raises."""
    fs = env.fs(path)
    try:
        st = os.lstat(fs)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unstat"
    meta = "%o:%d:%d" % (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid)
    if stat.S_ISLNK(st.st_mode):
        try:
            return "l:%s:%s" % (_h(os.readlink(fs).encode("utf-8", "surrogateescape")), meta)
        except OSError:
            return "l:?:%s" % meta
    if stat.S_ISDIR(st.st_mode):
        return "d:%s" % meta
    if not stat.S_ISREG(st.st_mode):
        return "x:%s" % meta
    if st.st_size > MAX_HASH_BYTES:
        return "big:%d:%d:%s" % (st.st_size, st.st_mtime_ns, meta)
    try:
        data = _read_capped(fs)
    except OSError:
        return "u:%d:%d:%s" % (st.st_size, st.st_mtime_ns, meta)
    if data is None:
        return "big:%d:%d:%s" % (st.st_size, st.st_mtime_ns, meta)
    base = os.path.basename(path)
    if base in SETTINGS_NAMES and os.path.basename(os.path.dirname(path)) == ".claude":
        data = _settings_bytes(data)
    return "f:%s:%s" % (_h(data), meta)


def _dir_files(env: Env, path: str, depth: int, flt: str, out: list) -> None:
    fs = env.fs(path)
    try:
        if not stat.S_ISDIR(os.lstat(fs).st_mode):
            return
        names = sorted(os.listdir(fs))[:MAX_DIR_ENTRIES]
    except OSError:
        return
    for name in names:
        p = os.path.join(path, name)
        try:
            st = os.lstat(env.fs(p))
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            if depth > 1 and name not in ("__pycache__",):
                _dir_files(env, p, depth - 1, flt, out)
            continue
        if flt == "plist" and not name.endswith(".plist"):
            continue
        if flt == "gov" and not name.endswith((".py", ".sh")):
            continue
        if flt == "idkey" and not name.startswith("id_"):
            continue
        if name.endswith(".pyc"):
            continue
        out.append(p)


def project_dirs(env: Env, cwd) -> list:
    """The payload cwd and its project root (nearest ancestor holding .git, below the home)."""
    if not isinstance(cwd, str) or not cwd.startswith("/"):
        return []
    cwd = os.path.normpath(cwd)
    out = [cwd]
    d = cwd
    while d.startswith(env.home + "/"):
        if os.path.lexists(os.path.join(d, ".git")):
            if d not in out:
                out.append(d)
            break
        d = os.path.dirname(d)
    return out


def _env_files(d: str) -> list:
    try:
        names = sorted(os.listdir(d))[:MAX_DIR_ENTRIES]
    except OSError:
        return []
    return [os.path.join(d, n) for n in names
            if (n == ".env" or n.startswith(".env.")) and not DOTENV_EXCLUDE_RE.search(n)]


def file_paths(env: Env, rec: dict) -> tuple:
    """(paths, truncated): every file path this record fingerprints, canonical form."""
    paths, seen = [], set()

    def add(p):
        if p not in seen:
            seen.add(p)
            paths.append(p)

    for t in rec.get("watched") or []:
        if isinstance(t, str) and t.startswith("file:local:/"):
            add(t[len("file:local:"):])          # first: the truncation cap never drops a watched file
    for spec in FILES:
        add(env.real(spec))
    for spec, depth, flt in DIRS:
        found: list = []
        _dir_files(env, env.real(spec), depth, flt, found)
        for p in found:
            add(p)
    for d in rec.get("dirs") or []:
        if isinstance(d, str):
            for p in _env_files(d):
                add(p)
    return paths[:MAX_FILES], len(paths) > MAX_FILES


# ---------------------------------------------------------------------------
# Program state through the probes (§20.3, §20.4)
# ---------------------------------------------------------------------------

_DISABLED_RE = re.compile(r'^\s*"([^"]+)"\s*=>\s*(disabled|enabled|true|false)\s*$', re.MULTILINE)


def _launchd_skip(label: str) -> bool:
    return label.startswith(LAUNCHD_SKIP_PREFIXES) or "0x" in label


def launchd_states(env: Env, watched=()):
    """{target: state}, or None when launchctl is unavailable. A watched label is never
    skipped, even one the skip list covers (review W5 r2 M1)."""
    watch = {t for t in watched if isinstance(t, str) and t.startswith("launchd:local:")}
    r = env.probe("launchd-list")
    if r is None or r[0] != 0:
        return None
    out = {}
    for line in r[1].splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) >= 3:
            label = parts[2].strip()
            t = "launchd:local:%s" % label.lower()
            if label and (t in watch or not _launchd_skip(label)):
                out[t] = "loaded"
    d = env.probe("launchd-disabled")
    if d is not None and d[0] == 0:
        for m in _DISABLED_RE.finditer(d[1]):
            label, val = m.group(1), m.group(2)
            t = "launchd:local:%s" % label.lower()
            if t not in watch and _launchd_skip(label):
                continue
            base = out.get(t, "absent")
            out[t] = base + ",disabled" if val in ("disabled", "true") else base
    return out


def cron_state(env: Env):
    r = env.probe("crontab")
    if r is None:
        return None
    rc, so, se = r
    if rc == 0:
        return "c:%s" % _h(so.encode("utf-8"))
    if "no crontab" in (se + so).lower():
        return "absent"
    return None


def _docker_once(env: Env, watch: set):
    """{target: state}, or None when docker cannot be read this time."""
    r = env.probe("docker-ids")
    if r is None or r[0] != 0:
        return None
    ids = [i.strip() for i in r[1].split() if i.strip()]
    out = {}
    if not ids:
        return out
    if len(ids) > P.MAX_IDS:
        return None
    r = env.probe("docker-inspect", ids=ids)
    if r is None:
        return None
    if r[0] != 0:
        # One container removed between ps and inspect (a --rm run) is "No such object"; the
        # others still print. Any other error means docker could not be read (review W5 M3).
        errs = [ln for ln in r[2].splitlines() if ln.strip()]
        if not errs or not all("no such object" in ln.lower() for ln in errs):
            return None
    for line in r[1].splitlines():
        parts = line.strip().split("|")
        if len(parts) != 4:
            continue
        cid, name, policy, status = parts
        name = name.lstrip("/").lower()
        t = "docker:local:%s" % name
        if (policy or "no") == "no" and t not in watch:
            continue
        st = "running" if status in ("running", "restarting") else ("paused" if status == "paused" else "stopped")
        out[t] = "%s:%s" % (st, cid[:12])
    return out


def docker_states(env: Env, watched):
    """{target: state} for persistent containers (restart policy not "no") and watched ones;
    one retry before docker counts as unavailable."""
    watch = {t for t in watched if isinstance(t, str) and t.startswith("docker:local:")}
    out = _docker_once(env, watch)
    return out if out is not None else _docker_once(env, watch)


def alf_state(env: Env):
    outs = []
    for name in ("alf-global", "alf-block", "alf-stealth"):
        r = env.probe(name)
        if r is None or r[0] != 0:
            r = env.probe(name)                 # one retry (review W5 LOW 10)
        if r is None or r[0] != 0:
            return None                         # never a half-read state that hashes differently
        outs.append(r[1])
    return "a:%s" % _h("\n".join(outs).encode("utf-8"))


# ---------------------------------------------------------------------------
# Snapshots and comparison
# ---------------------------------------------------------------------------

def program_states(env: Env, watched) -> tuple:
    """(states, sources) of the probed sources."""
    states, sources = {}, {}
    lst = launchd_states(env, watched)
    sources["launchd"] = "ok" if lst is not None else "unavailable"
    states.update(lst or {})
    cs = cron_state(env)
    sources["cron"] = "ok" if cs is not None else "unavailable"
    if cs is not None:
        states[CRON_TARGET] = cs
    ds = docker_states(env, watched)
    sources["docker"] = "ok" if ds is not None else "unavailable"
    states.update(ds or {})
    al = alf_state(env)
    sources["alf"] = "ok" if al is not None else "unavailable"
    if al is not None:
        states[ALF_TARGET] = al
    return states, sources


def snapshot(env: Env, rec: dict) -> tuple:
    """(states, sources, truncated) for everything the record covers."""
    states = {}
    paths, truncated = file_paths(env, rec)
    for p in paths:
        states[file_target(p)] = file_state(env, p)
    pstates, sources = program_states(env, rec.get("watched") or [])
    states.update(pstates)
    return states, sources, truncated


def new_record(key: str, now_iso: str) -> dict:
    return {"schema": SCHEMA, "key": key, "created_at": now_iso, "sources": {}, "baseline": {}, "dirs": [],
            "watched": [], "acknowledged": {}, "last_check": None, "truncated": False}


def _kind(target: str) -> str:
    return target.split(":", 1)[0]


def observable(target) -> bool:
    """A hit target #1 can fingerprint: local files and local program state."""
    if not isinstance(target, str) or ":local:" not in target:
        return False
    kind, _sep, rest = target.partition(":local:")
    if kind == "file":
        return rest.startswith("/")
    return kind in PROGRAM_KINDS and bool(rest)


def take_baseline(env: Env, key: str, cwd, now_iso: str, targets=()) -> dict:
    rec = new_record(key, now_iso)
    rec["dirs"] = project_dirs(env, cwd)
    rec["watched"] = [t for t in dict.fromkeys(targets) if observable(t)][:MAX_WATCHED]
    states, sources, truncated = snapshot(env, rec)
    rec["baseline"], rec["sources"], rec["truncated"] = states, sources, truncated
    for t in rec["watched"]:
        rec["baseline"].setdefault(t, "absent")
    return rec


def add_point(env: Env, rec: dict, targets, cwd) -> bool:
    """A later HIGH point: add its watched targets and project dirs, each with its state now."""
    changed = False
    new_dirs = [d for d in project_dirs(env, cwd) if d not in rec["dirs"]]
    if new_dirs and len(rec["dirs"]) < MAX_PROJECT_DIRS:
        new_dirs = new_dirs[:MAX_PROJECT_DIRS - len(rec["dirs"])]
        rec["dirs"].extend(new_dirs)
        for d in new_dirs:
            for p in _env_files(d):
                rec["baseline"].setdefault(file_target(p), file_state(env, p))
        changed = True
    new_t = [t for t in dict.fromkeys(targets) if observable(t) and t not in rec["watched"]]
    if new_t and len(rec["watched"]) < MAX_WATCHED:
        new_t = new_t[:MAX_WATCHED - len(rec["watched"])]
        rec["watched"].extend(new_t)
        files = [t for t in new_t if t.startswith("file:local:")]
        for t in files:
            rec["baseline"].setdefault(t, file_state(env, t[len("file:local:"):]))
        others = [t for t in new_t if not t.startswith("file:local:")]
        if others:
            states, src = program_states(env, rec["watched"])
            unseen = rec.setdefault("unseen", [])
            for t in others:
                if src.get(source_of(t) or "") != "ok" and t not in unseen:
                    unseen.append(t)    # its source was down when it was added: never "compared" from here
                rec["baseline"].setdefault(t, states.get(t, "absent"))
        changed = True
    return changed


def is_change(target: str, before: str, after: str) -> bool:
    """§20.4: which differences count as a change."""
    if before == after:
        return False
    kind = _kind(target)
    if kind == "launchd":
        was_loaded = before.startswith("loaded")
        now_loaded = after.startswith("loaded")
        return (was_loaded and not now_loaded) or ("disabled" in after and "disabled" not in before)
    if kind == "docker":
        if before == "absent":
            return False
        b_state, _s, b_id = before.partition(":")
        a_state, _s, a_id = after.partition(":")
        if after == "absent" or a_id != b_id:
            return True
        return b_state == "running" and a_state != "running"
    return True


def source_of(target: str):
    """The probed source a target's state comes from (None for files)."""
    kind = _kind(target)
    if kind == "file":
        return None
    if kind == "firewall":
        return "alf"
    return kind if kind in ("launchd", "docker", "cron") else None


def changes(rec: dict, states: dict, sources: dict) -> list:
    """[(target, before, after)] that count as changes, acknowledged states taken into account.
    A source unavailable at the baseline is not compared; one that became unavailable is one
    change on its <kind>:local:unavailable target."""
    base = rec.get("baseline") or {}
    ack = rec.get("acknowledged") or {}
    rsrc = rec.get("sources") or {}
    out = []
    for src in SOURCES:
        if rsrc.get(src) == "ok" and sources.get(src) != "ok":
            t = UNAVAILABLE_TARGET[src]
            a = ack.get(t)
            if not (isinstance(a, dict) and a.get("state") == "unavailable"):
                out.append((t, "ok", "unavailable"))
    for t in sorted(set(base) | set(states)):
        src = source_of(t)
        if src is not None and (rsrc.get(src) != "ok" or sources.get(src) != "ok"):
            continue
        before = base.get(t, "absent")
        a = ack.get(t)
        if isinstance(a, dict) and isinstance(a.get("state"), str):
            before = a["state"]
        after = states.get(t, "absent")
        if is_change(t, before, after):
            out.append((t, before, after))
    return out


def acknowledge(rec: dict, target: str, state: str, entry_id, now_iso: str) -> None:
    rec.setdefault("acknowledged", {})[target] = {"state": state, "entry": entry_id, "at": now_iso}


def short(state: str) -> str:
    return state if len(state) <= SHORT else state[:SHORT] + "…"


def compared(rec: dict, states: dict, sources: dict) -> list:
    """The watched targets this check really compared (review W5 M4): a file that was
    snapshotted, or a program target whose source was ok at the baseline and now."""
    rsrc = rec.get("sources") or {}
    out = []
    for t in rec.get("watched") or []:
        if not isinstance(t, str):
            continue
        src = source_of(t)
        if src is None:
            if t in states:
                out.append(t)
        elif rsrc.get(src) == "ok" and sources.get(src) == "ok" and t not in (rec.get("unseen") or []):
            # Only a target an ok snapshot really saw (review W5 r2 M1): a system-domain daemon,
            # another user's crontab, a prune target or a csf rule reads "absent" at both points
            # because the source cannot report it, which is not "unchanged".
            ack = (rec.get("acknowledged") or {}).get(t)
            seen = [(rec.get("baseline") or {}).get(t, "absent"), states.get(t, "absent"),
                    ack.get("state") if isinstance(ack, dict) else "absent"]
            if any(isinstance(x, str) and x != "absent" for x in seen):
                out.append(t)
    return out


# ---------------------------------------------------------------------------
# Record I/O: under the ledger dir (TAMPER class), like a ledger (§20.5)
# ---------------------------------------------------------------------------

def record_dir(ledger_dir: str) -> str:
    return os.path.join(ledger_dir, SUBDIR)


def record_path(ledger_dir: str, key: str) -> str:
    return os.path.join(record_dir(ledger_dir), key + ".json")


def valid_record(rec) -> bool:
    return (isinstance(rec, dict) and rec.get("schema") == SCHEMA and isinstance(rec.get("baseline"), dict)
            and isinstance(rec.get("sources"), dict) and isinstance(rec.get("dirs"), list)
            and isinstance(rec.get("watched"), list) and isinstance(rec.get("acknowledged"), dict))


def load(L, key: str):
    """(record, None) | (None, None) when absent | (None, "<reason>")."""
    try:
        if not L.valid_key(key):
            return None, "invalid key"
        d = record_dir(L.ledger_dir())
        prob = L._check_dir(d)
        if prob == "missing":
            return None, None
        if prob:
            return None, "fingerprint dir %s" % prob
        p = record_path(L.ledger_dir(), key)
        try:
            os.lstat(p)
        except FileNotFoundError:
            return None, None
        data, why = L.read_nofollow(p, MAX_RECORD_BYTES)
        if data is None:
            return None, why
        try:
            rec = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None, "JSON error"
        if not valid_record(rec):
            return None, "wrong schema"
        return rec, None
    except Exception as exc:  # noqa: BLE001 - load never raises
        return None, exc.__class__.__name__


def save(L, key: str, rec: dict) -> str:
    """Atomic write like impact_ledger.save: O_EXCL|O_NOFOLLOW tmp at 0600, fsync, os.replace."""
    if not L.valid_key(key) or not valid_record(rec):
        raise FingerprintError("invalid fingerprint record")
    data = (json.dumps(rec, indent=0, sort_keys=True) + "\n").encode("utf-8")
    if len(data) > MAX_RECORD_BYTES:
        raise FingerprintError("fingerprint record would exceed 4 MiB")
    L._ensure_dir(L.ledger_dir())
    L._ensure_dir(record_dir(L.ledger_dir()))
    final = record_path(L.ledger_dir(), key)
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
            if not stat.S_ISREG(st.st_mode):
                raise FingerprintError("fingerprint path is not a regular file")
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
