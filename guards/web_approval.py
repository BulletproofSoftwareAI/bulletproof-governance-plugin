#!/usr/bin/env python3
"""The `web` approver backend: a request file, a decision file, and a different account.

WHAT IT IS FOR
    The Telegram approver proves a human acted by asking a third party. Where the approver
    is a local web page (the Bulletproof home app), the proof is a different one: the
    decision is a file that only ANOTHER ACCOUNT on this machine can have written.

    The approval hook runs as the governed account (the requester). It writes

        <approvals>/requests/<id>.json    id, created, tool, summary, requester, expires

    and then polls

        <approvals>/decisions/<id>.json   id, decision, by, decided, request_sha256

    until the request expires (default and maximum 480 s). Missing or expired means DENY.

THE TRUST ANCHOR IS THE OWNER OF THE DECISION FILE
    The agent shares the requester's uid, so nothing the requester can write is evidence.
    A decision counts only when ALL of these hold:
      - `decisions/` is a real directory (no symlink), owned by an account other than the
        requester, and the requester cannot write it (owner, group and other bits). It is
        opened once (O_DIRECTORY|O_NOFOLLOW), checked on that descriptor, and the
        decision is opened relative to it, so a directory swapped in afterwards is never
        the one that was checked;
      - the decision is a regular file, opened with O_NOFOLLOW, with one link, owned by
        an account other than the requester (and, when the config lists approver uids,
        by one of them), not writable by the requester and with no permission bit for
        "other";
      - its `id` is this request's id and its `request_sha256` is the SHA-256 of the
        exact request bytes this process wrote. An old decision renamed onto a new id
        fails the first; a request file rewritten after the hook wrote it (to show the
        approver a harmless summary) fails the second.
    A decision that fails any of them is IGNORED and recorded; the wait goes on and ends
    in a deny when nothing valid arrives.

    The hook never creates `decisions/`. Whoever installs the approver creates it, owned
    by the approver's account. No such directory means every request is denied.

    NOT CHECKED: POSIX ACLs and macOS extended ACLs. An ACL that lets the requester write
    `decisions/` is invisible to the mode bits read here; do not grant one.

WHICH BACKEND IS ON IS DECIDED BY A FILE, NEVER BY THE ENVIRONMENT
    A project `.claude/settings.json` `env` block reaches every hook process. The backend
    is therefore read from a config file only, under the same rule as the Telegram
    approver's config (guards/telegram_approval.py, "THE TRUST ANCHOR"):
      - /usr/local/governance-lib/governance-approver.env when it exists: it must be
        root-owned, and then nothing else is read;
      - otherwise ~/.claude/state/governance-approver.env (GOVERNANCE_APPROVER_ENV moves
        it), owned by this user or root, not group- or other-writable.
    No file: the web backend is off and the gate behaves exactly as before.
    A file that exists but is refused, or holds a bad value: the gate fails closed.

    Keys:
        GOVERNANCE_APPROVER=web                  turns this backend on
        GOVERNANCE_WEB_APPROVAL_DIR=/abs/path    REQUIRED with web: the approvals directory
                                                 (never derived from an environment variable)
        GOVERNANCE_WEB_APPROVER_UIDS=7001,7002   optional: the only accepted decision owners
        GOVERNANCE_WEB_APPROVER_GID=7001         optional: the approver's group. A request
                                                 file is group-readable (0640) only when its
                                                 group is this one; otherwise it is 0600
        GOVERNANCE_WEB_WAIT_SECONDS=480          1 to 480

TELEGRAM STAYS AN OPTIONAL SECOND APPROVER
    When the Telegram approver is configured too, both are asked. The first decision
    wins; when both are present at the same check, a web deny wins over any approval and
    otherwise the web decision wins. What each approver said is written to
    <approvals>/requests/<id>.result.json and appended to <approvals>/requests/audit.jsonl.
    Both are written by the requester: they are an audit trail, never evidence.

Standard library only, Python 3.9+ (the approval hook runs under `python3 -I`).
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import threading
import time
from pathlib import Path

ROOT_CONFIG_DIR = "/usr/local/governance-lib"
ROOT_CONFIG = Path(ROOT_CONFIG_DIR) / "governance-approver.env"
USER_CONFIG = Path(os.environ.get(
    "GOVERNANCE_APPROVER_ENV",
    str(Path.home() / ".claude" / "state" / "governance-approver.env"),
))
_CONFIG_READ_CAP = 64 * 1024
_DECISION_READ_CAP = 64 * 1024

# A hook killed by its timeout emits nothing, and nothing means ALLOW, so everything the
# approval hook does must end before the timeout in hooks/hooks.json. That timeout is 600 s:
# the value Claude Code documents as the default for command hooks, and the largest this
# repository relies on (no larger value is documented as honoured). The budget, measured
# on the monotonic clock from the moment the gate started on the call:
#   MAX_TOTAL                  540 s  the wait ends here whatever the request's expiry says
#   + SECOND_APPROVER_BOUND     10 s  a second-approver check still in flight at the end
#   + AUDIT_BOUND                5 s  the audit record
#   = 555 s, 45 s inside the timeout. tests/test_web_approver.py pins the relation.
# Nothing on the way may block without a bound: every file under requests/ and decisions/
# is opened O_NONBLOCK and must be a regular file (or directory), and the second approver
# and the audit write run off the main thread.
HOOK_TIMEOUT = 600
MAX_TOTAL = 540.0
MAX_WAIT = 480
DEFAULT_WAIT = 480
POLL_SECONDS = 2.0
SECOND_APPROVER_EVERY = 5.0
# One second-approver check may take this long; a check that has not answered by then is
# left behind (its thread is a daemon) and counts as "no decision".
SECOND_APPROVER_BOUND = 10.0
# The audit record is written off the main thread and waited for this long.
AUDIT_BOUND = 5.0

DECISIONS = ("approve", "deny")


class NotConfigured(Exception):
    """No approver config file: the web backend is off."""


class ConfigRefused(Exception):
    """A config file exists but cannot be trusted or holds a bad value: fail closed."""


class Config:
    def __init__(self, base, approver_uids=(), wait=DEFAULT_WAIT, approver_gid=None):
        self.base = Path(base)
        self.approver_uids = tuple(approver_uids)
        self.wait = int(wait)
        self.approver_gid = approver_gid

    @property
    def requests(self) -> Path:
        return self.base / "requests"

    @property
    def decisions(self) -> Path:
        return self.base / "decisions"


def _ids() -> tuple:
    """(uid, set of gids) of the requester: this process, plus every group the account is
    listed in (a group the process does not hold now can be taken with newgrp or sg).
    Tests replace this."""
    uid = os.geteuid()
    gids = {os.getegid(), os.getgid()}
    try:
        gids.update(os.getgroups())
    except OSError:
        pass
    try:
        import pwd  # noqa: PLC0415
        pw = pwd.getpwuid(uid)
        gids.update(os.getgrouplist(pw.pw_name, pw.pw_gid))
    except Exception:  # noqa: BLE001
        pass
    return uid, gids


def _can_write(st, uid: int, gids) -> bool:
    """True when the account (uid, gids) can write an object with these stat bits.

    The owner counts as a writer whatever the mode says: an owner can chmod."""
    if uid == 0 or st.st_uid == uid:
        return True
    if st.st_mode & stat.S_IWOTH:
        return True
    return bool(st.st_mode & stat.S_IWGRP) and st.st_gid in gids


# --------------------------------------------------------------------------- config

def _owner_problem(path: str, uids: tuple, want_dir: bool):
    """Same test as guards/telegram_approval.py:_owner_problem (this file has to stay
    self-contained: it is loaded by path, under `python3 -I`)."""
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
        return f"{path} is group- or world-writable (mode {stat.S_IMODE(st.st_mode):o})"
    return None


def _trusted_config_text(path: Path, uids: tuple) -> str:
    p = os.path.abspath(str(path))
    why = (_owner_problem(os.path.dirname(p), uids, want_dir=True)
           or _owner_problem(p, uids, want_dir=False))
    if why:
        raise ConfigRefused(f"approver config refused: {why}")
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ConfigRefused(f"approver config refused: cannot open {p} ({type(exc).__name__})")
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid not in uids
                or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or st.st_size > _CONFIG_READ_CAP):
            raise ConfigRefused(f"approver config refused: {p} changed while it was being read")
        return os.read(fd, _CONFIG_READ_CAP).decode("utf-8", "replace")
    finally:
        os.close(fd)


def config_source() -> tuple:
    """(path, accepted owner uids). The root-owned file wins whenever it exists."""
    if os.path.lexists(str(ROOT_CONFIG)):
        return ROOT_CONFIG, (0,)
    return USER_CONFIG, (0, os.getuid())


def load_config() -> Config:
    """The web backend's settings. NotConfigured: off. ConfigRefused: fail closed."""
    path, uids = config_source()
    if not os.path.lexists(str(path)):
        raise NotConfigured(f"{path} does not exist")
    values = {}
    for line in _trusted_config_text(path, uids).splitlines():
        line = line.split("#", 1)[0].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        values.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    backend = values.get("GOVERNANCE_APPROVER", "")
    if backend in ("", "telegram"):
        raise NotConfigured(f"{path} does not select the web approver")
    if backend != "web":
        raise ConfigRefused(f"approver config refused: GOVERNANCE_APPROVER={backend!r} "
                            "(expected web or telegram)")
    base = values.get("GOVERNANCE_WEB_APPROVAL_DIR", "")
    if not base or not os.path.isabs(base):
        # Never derived from GOVERNANCE_DATA_DIR or CLAUDE_PLUGIN_DATA: a project `env`
        # block can set both, and the governance data directory is private to one account.
        raise ConfigRefused("approver config refused: GOVERNANCE_WEB_APPROVAL_DIR must be "
                            "set to an absolute path when GOVERNANCE_APPROVER=web")
    base_path = Path(base)
    approver_uids = []
    for part in values.get("GOVERNANCE_WEB_APPROVER_UIDS", "").split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit():
            raise ConfigRefused("approver config refused: GOVERNANCE_WEB_APPROVER_UIDS "
                                "must be numeric uids separated by commas")
        approver_uids.append(int(part))
    gid_raw = values.get("GOVERNANCE_WEB_APPROVER_GID", "")
    if gid_raw and not gid_raw.isdigit():
        raise ConfigRefused("approver config refused: GOVERNANCE_WEB_APPROVER_GID must be "
                            "a numeric gid")
    wait_raw = values.get("GOVERNANCE_WEB_WAIT_SECONDS", "") or str(DEFAULT_WAIT)
    if not wait_raw.isdigit() or not 1 <= int(wait_raw) <= MAX_WAIT:
        raise ConfigRefused("approver config refused: GOVERNANCE_WEB_WAIT_SECONDS must be "
                            f"a whole number from 1 to {MAX_WAIT}")
    return Config(base_path, approver_uids, int(wait_raw),
                  int(gid_raw) if gid_raw else None)


# --------------------------------------------------------------------------- files

def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _requester_name(uid: int) -> str:
    try:
        import pwd  # noqa: PLC0415
        return pwd.getpwuid(uid).pw_name
    except Exception:  # noqa: BLE001
        return str(uid)


def _dir_stat_problem(st, d: str, cfg: Config, uid: int, gids):
    if not stat.S_ISDIR(st.st_mode):
        return f"{d} is not a directory"
    if st.st_uid == uid:
        return f"{d} is owned by the requesting account"
    if cfg.approver_uids and st.st_uid not in cfg.approver_uids and st.st_uid != 0:
        return f"{d} is owned by uid {st.st_uid}, not a configured approver"
    if _can_write(st, uid, gids):
        return f"{d} is writable by the requesting account"
    return None


def open_decisions_dir(cfg: Config) -> tuple:
    """(descriptor, None) for a decisions/ that can hold evidence, else (None, why).

    The checks run on the open descriptor, and decisions are then opened relative to it:
    whatever is renamed into place afterwards is not the directory that was checked.
    The caller closes the descriptor."""
    uid, gids = _ids()
    if uid == 0:
        return None, "the hook runs as root, which can write any decision file"
    d = str(cfg.decisions)
    try:
        st = os.lstat(d)
    except OSError:
        return None, f"{d} does not exist (the approver's installer creates it)"
    if stat.S_ISLNK(st.st_mode):
        return None, f"{d} is a symlink"
    if not stat.S_ISDIR(st.st_mode):
        return None, f"{d} is not a directory"
    try:
        fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return None, f"{d} cannot be opened ({type(exc).__name__})"
    why = _dir_stat_problem(os.fstat(fd), d, cfg, uid, gids)
    if why:
        os.close(fd)
        return None, why
    return fd, None


def decisions_dir_problem(cfg: Config):
    """None when decisions/ can hold evidence; otherwise why it cannot."""
    fd, why = open_decisions_dir(cfg)
    if fd is not None:
        os.close(fd)
    return why


def _write_private(cfg: Config, path: Path, data: bytes, flags: int, sync: bool = False) -> None:
    """Write a request-side file: 0600, or 0640 when its group is the configured
    approver group (on BSD and macOS a new file takes its directory's group, which may
    be a group every local user is in)."""
    # requests/ is writable by the requester, so anything may be waiting at this name. A
    # FIFO planted there would block a plain open for ever, the hook would be killed by
    # its timeout, and a killed hook lets the call go on. O_NONBLOCK makes that open fail
    # (ENXIO) instead, and anything that is not a regular file is refused.
    fd = os.open(str(path), flags | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path.name} is not a regular file")
        os.write(fd, data)
        shared = cfg.approver_gid is not None and os.fstat(fd).st_gid == cfg.approver_gid
        os.fchmod(fd, 0o640 if shared else 0o600)
        if sync:
            os.fsync(fd)
    finally:
        os.close(fd)


def write_request(cfg: Config, digest: str, tool: str, summary: str, now: float) -> tuple:
    """Write requests/<id>.json. Returns (id, sha256 of the bytes written, expires)."""
    uid, _gids = _ids()
    rid = secrets.token_hex(16)
    expires = now + cfg.wait
    doc = {
        "version": 1,
        "id": rid,
        "created": _iso(now),
        "expires": _iso(expires),
        "tool": str(tool)[:200],
        "summary": str(summary)[:2000],
        "requester": _requester_name(uid),
        "requester_uid": uid,
        "content_sha256": digest,
    }
    data = (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    os.makedirs(str(cfg.requests), mode=0o750, exist_ok=True)
    tmp = cfg.requests / f".{rid}.tmp"
    _write_private(cfg, tmp, data, os.O_EXCL)
    os.replace(str(tmp), str(cfg.requests / f"{rid}.json"))
    return rid, hashlib.sha256(data).hexdigest(), expires


def read_decision(cfg: Config, rid: str, request_sha256: str) -> tuple:
    """(decision, by, problem). decision is 'approve', 'deny' or None.

    None with problem None: no decision file yet. None with a problem: a file is there
    and was refused; it is never evidence."""
    uid, gids = _ids()
    dfd, why = open_decisions_dir(cfg)
    if why:
        return None, "", why
    try:
        fd = os.open(f"{rid}.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except FileNotFoundError:
        return None, "", None
    except OSError as exc:
        return None, "", f"decision file cannot be opened ({type(exc).__name__})"
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "", "decision file is not a regular file"
        if st.st_nlink != 1:
            return None, "", "decision file has more than one link"
        if st.st_uid == uid:
            return None, "", "decision file is owned by the requesting account"
        if cfg.approver_uids and st.st_uid not in cfg.approver_uids:
            return None, "", f"decision file is owned by uid {st.st_uid}, not a configured approver"
        if _can_write(st, uid, gids):
            return None, "", "decision file is writable by the requesting account"
        if st.st_mode & stat.S_IRWXO:
            return None, "", "decision file has a permission bit for other accounts"
        if st.st_size > _DECISION_READ_CAP:
            return None, "", "decision file is too large"
        raw = os.read(fd, _DECISION_READ_CAP + 1)
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, "", "decision file is not valid JSON"
    if not isinstance(doc, dict):
        return None, "", "decision file is not a JSON object"
    if doc.get("id") != rid:
        return None, "", "decision file names another request"
    if doc.get("request_sha256") != request_sha256:
        return None, "", "decision was made on a different request text"
    decision = doc.get("decision")
    if decision not in DECISIONS:
        return None, "", "decision file holds no approve or deny"
    by = doc.get("by")
    by = " ".join(by.split())[:120] if isinstance(by, str) else ""
    return decision, by or f"uid {st.st_uid}", None


# ONE APPROVAL, ONE PASS. The approval gate asks and waits inside one call, so its decision
# dies with that call. The install gate refuses first and finds the approval on a later call,
# so it has to be marked as used: requests/used/<id>, made before the command may pass.
#   - The mark is written under a temporary name, synced, and linked to its own name. The
#     link is one step and fails when the name exists: of two calls at once, one passes.
#   - A gate that stops after the link and before its answer has used the approval up.
#   - Whatever goes wrong here is a refusal. Both folders are synced once before the link, so
#     a folder that cannot be synced is refused while the approval is still unused.
# The mark names the tool call that used the approval (a hash of its id). When the same call
# is judged twice (the gate is registered twice) it passes both times: it still runs once.
# LIMIT: the mark is the requester's own file. An account that deletes it can use the
# approval again until the request expires.
USED_DIR = "used"
USED = "the approval was used already"


def _sync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _used_by(path: Path) -> str:
    """The call a mark names; "" when it cannot be read."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        doc = json.loads(os.read(fd, 4096).decode("utf-8"))
    except (OSError, ValueError):
        return ""
    finally:
        os.close(fd)
    call = doc.get("call") if isinstance(doc, dict) else ""
    return call if isinstance(call, str) else ""


def use_approval(cfg: Config, rid: str, call: str = ""):
    """Use the approval of request ``rid`` up. None when this call may pass, else why not.
    ``call`` is the tool call's id; without one a second use is always refused."""
    call = hashlib.sha256(call.encode("utf-8", "surrogateescape")).hexdigest() if call else ""
    folder = cfg.requests / USED_DIR
    final, tmp = folder / rid, folder / f".{rid}.{secrets.token_hex(8)}.tmp"
    data = (json.dumps({"id": rid, "call": call, "used": _iso(time.time())},
                       sort_keys=True) + "\n").encode("utf-8")
    try:
        os.makedirs(str(folder), mode=0o750, exist_ok=True)
        _sync_dir(folder)
        _sync_dir(cfg.requests)
        _write_private(cfg, tmp, data, os.O_EXCL, sync=True)
        try:
            os.link(str(tmp), str(final))
        except FileExistsError:
            return None if call and _used_by(final) == call else USED
        finally:
            os.unlink(str(tmp))
        _sync_dir(folder)
        _sync_dir(cfg.requests)
    except OSError as exc:
        return f"the approval could not be marked as used ({type(exc).__name__})"
    return None


class OneUse:
    """This module for a gate that finds an approval on a later call: everything as it is,
    but read_decision() returns an approval only after use_approval() has used it up. One
    object serves one call and uses one approval: another one it reads stays unused."""

    def __init__(self, backend, call: str = ""):
        self._backend = backend
        self._call = call
        self._done = False

    def __getattr__(self, name):
        return getattr(self._backend, name)

    def read_decision(self, cfg: Config, rid: str, request_sha256: str) -> tuple:
        decision, by, problem = self._backend.read_decision(cfg, rid, request_sha256)
        if decision != "approve":
            return decision, by, problem
        if self._done:
            return None, "", None
        why = use_approval(cfg, rid, self._call)
        if why:
            return None, "", why
        self._done = True
        return decision, by, None


def _append_audit(cfg: Config, rid: str, record: dict) -> None:
    """Best effort, and bounded: an audit write that fails or stalls must never change the
    decision or hold the hook. The write runs off the main thread for at most AUDIT_BOUND
    seconds (a file system that stops answering is left behind with its daemon thread)."""
    worker = threading.Thread(target=_write_audit, args=(cfg, rid, record), daemon=True)
    worker.start()
    worker.join(AUDIT_BOUND)


def _write_audit(cfg: Config, rid: str, record: dict) -> None:
    try:
        data = json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        tmp = cfg.requests / f".{rid}.{secrets.token_hex(8)}.result.tmp"
        _write_private(cfg, tmp, data.encode("utf-8"), os.O_EXCL)
        os.replace(str(tmp), str(cfg.requests / f"{rid}.result.json"))
    except OSError:
        pass
    try:
        line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
        _write_private(cfg, cfg.requests / "audit.jsonl", line.encode("utf-8"), os.O_APPEND)
    except OSError:
        pass


# --------------------------------------------------------------------------- the wait

class _Bounded:
    """Run the second approver's check off the main thread, so that a check which hangs
    (a name lookup has no timeout) cannot hold the hook past its budget. One check at a
    time: while one is in flight no other is started."""

    def __init__(self, fn):
        self.fn = fn
        self.thread = None
        self.box = None

    def busy(self) -> bool:
        return self.thread is not None and self.thread.is_alive()

    def start(self) -> None:
        box = {}

        def run():
            try:
                ok, why = self.fn()
                box["answer"] = (ok is True, " ".join(str(why).split())[:400])
            except Exception as exc:  # noqa: BLE001
                box["answer"] = (False, f"check failed ({type(exc).__name__})")
        self.box = box
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def take(self, wait: float = 0.0):
        """The finished check's (approved, reason), once; None while there is none."""
        if self.thread is None:
            return None
        self.thread.join(max(0.0, wait))
        if self.thread.is_alive():
            return None
        self.thread = None
        return self.box.get("answer", (False, "check failed"))


def request_and_wait(cfg: Config, digest: str, tool: str, summary: str,
                     second=None, clock=time.time, sleep=time.sleep,
                     mono=time.monotonic, started=None, before_second=None) -> dict:
    """Ask the web approver, and the optional second approver, and wait for the first.

    `second` is None or a callable returning (approved: bool, reason: str); it is checked
    every SECOND_APPROVER_EVERY seconds, one check at a time, each bounded by
    SECOND_APPROVER_BOUND, and may raise (recorded, never an approval). `before_second`
    is None or a callable run once, off the main thread, before the first check (the
    request to the second approver's phone).

    `started` is the monotonic time at which the gate began work on this call; the wait
    ends MAX_TOTAL seconds after it at the latest, whatever the request's expiry says.
    `clock` gives the wall-clock time written into the files; the wait itself is measured
    with `mono`, so a clock that is set back cannot stretch it.

    Returns {"approved": bool, "winner": "web"|"telegram"|"none", "by": str, "id": str,
    "reason": str, "approvers": {...}}. Every failure is a deny.
    """
    t0 = mono()
    started = t0 if started is None else started
    start = clock()
    approvers = {
        "web": {"state": "pending", "detail": ""},
        "telegram": {"state": "pending" if second else "not configured", "detail": ""},
    }
    out = {"approved": False, "winner": "none", "by": "", "id": "", "reason": "",
           "approvers": approvers}

    why = decisions_dir_problem(cfg)
    if why:
        approvers["web"] = {"state": "unavailable", "detail": why}
        out["reason"] = f"web approver unavailable: {why}"
        return out
    deadline = min(t0 + min(cfg.wait, MAX_WAIT), started + MAX_TOTAL)
    if deadline - t0 < 1.0:
        approvers["web"] = {"state": "unavailable", "detail": "no time left in the hook's budget"}
        out["reason"] = "web approver unavailable: no time left in the hook's budget"
        return out
    cfg_now = Config(cfg.base, cfg.approver_uids, max(1, int(deadline - t0)), cfg.approver_gid)
    try:
        rid, req_sha, _expires = write_request(cfg_now, digest, tool, summary, start)
    except OSError as exc:
        approvers["web"] = {"state": "unavailable",
                            "detail": f"request not written ({type(exc).__name__})"}
        out["reason"] = f"web approver unavailable: the request could not be written ({type(exc).__name__})"
        return out
    out["id"] = rid
    ignored = []
    checker = _Bounded(second) if second else None
    prelude = None
    if second and before_second:
        prelude = threading.Thread(target=lambda: _quiet(before_second), daemon=True)
        prelude.start()
    next_second = t0

    def finish(approved, winner, by, reason):
        out.update(approved=approved, winner=winner, by=by, reason=reason)
        _append_audit(cfg, rid, {
            "id": rid, "content_sha256": digest, "tool": str(tool)[:200],
            "outcome": "approved" if approved else ("denied" if winner != "none" else "expired"),
            "winner": winner, "by": by, "finished": _iso(clock()),
            "approvers": approvers, "ignored_decisions": ignored,
        })
        return out

    while True:
        now = mono()
        decision, by, problem = read_decision(cfg, rid, req_sha)
        if problem and problem not in ignored:
            ignored.append(problem)
        if decision:
            approvers["web"] = {"state": "approved" if decision == "approve" else "denied",
                                "detail": by}

        tg_ok = False
        if checker is not None and not (prelude is not None and prelude.is_alive()):
            if not checker.busy() and checker.thread is None and now >= next_second \
                    and deadline - now > SECOND_APPROVER_BOUND:
                next_second = now + SECOND_APPROVER_EVERY
                checker.start()
            # A decision already read ends the wait now; give a check that is in flight a
            # moment to land so that both approvers' answers are recorded.
            answer = checker.take(wait=1.0 if decision else 0.05)
            if answer is not None:
                tg_ok, tg_why = answer
                approvers["telegram"] = {"state": "approved" if tg_ok else "pending",
                                         "detail": tg_why}

        if decision == "deny":
            return finish(False, "web", by, f"denied in the web home by {by}")
        if decision == "approve":
            return finish(True, "web", by, f"approved in the web home by {by}")
        if tg_ok:
            return finish(True, "telegram", "telegram", approvers["telegram"]["detail"])

        if mono() >= deadline:
            if checker is not None and checker.thread is not None:
                answer = checker.take(wait=SECOND_APPROVER_BOUND) \
                    or (False, "approval check did not answer in time")
                approvers["telegram"] = {"state": "approved" if answer[0] else "pending",
                                         "detail": answer[1]}
                if answer[0]:
                    return finish(True, "telegram", "telegram", answer[1])
            if approvers["web"]["state"] == "pending" and ignored:
                approvers["web"]["detail"] = "ignored: " + "; ".join(ignored)
            waited = int(deadline - t0)
            tg_why = approvers["telegram"]["detail"]
            return finish(False, "none", "",
                          f"no decision within {waited} s"
                          + (f" (ignored: {'; '.join(ignored)})" if ignored else "")
                          + (f"; Telegram: {tg_why}" if tg_why else ""))
        sleep(max(0.0, min(POLL_SECONDS, deadline - mono())))


def _quiet(fn) -> None:
    try:
        fn()
    except Exception:  # noqa: BLE001
        pass
