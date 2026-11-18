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

    until the request expires (default 600 s). Missing or expired means DENY.

THE TRUST ANCHOR IS THE OWNER OF THE DECISION FILE
    The agent shares the requester's uid, so nothing the requester can write is evidence.
    A decision counts only when ALL of these hold:
      - `decisions/` is a real directory (no symlink), owned by an account other than the
        requester, and the requester cannot write it (owner, group and other bits);
      - the decision is a regular file, opened with O_NOFOLLOW, with one link, owned by
        an account other than the requester (and, when the config lists approver uids,
        by one of them), and not writable by the requester;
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
        GOVERNANCE_WEB_APPROVAL_DIR=/abs/path    default <governance data dir>/approvals
        GOVERNANCE_WEB_APPROVER_UIDS=7001,7002   optional: the only accepted decision owners
        GOVERNANCE_WEB_WAIT_SECONDS=600          1 to 600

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

# The longest the hook may wait. hooks/hooks.json gives the approval hook MAX_WAIT plus a
# margin (tests/test_web_approver.py pins the relation): a hook killed by its timeout
# emits nothing, and nothing means ALLOW, so the wait must always end first.
MAX_WAIT = 600
DEFAULT_WAIT = 600
POLL_SECONDS = 2.0
SECOND_APPROVER_EVERY = 5.0
# A second-approver check is started only with this much of the wait left: one Telegram
# poll is bounded at 5 s and its acknowledgement at 30 s.
SECOND_APPROVER_MIN_REMAINING = 40.0

DECISIONS = ("approve", "deny")


class NotConfigured(Exception):
    """No approver config file: the web backend is off."""


class ConfigRefused(Exception):
    """A config file exists but cannot be trusted or holds a bad value: fail closed."""


class Config:
    def __init__(self, base, approver_uids=(), wait=DEFAULT_WAIT):
        self.base = Path(base)
        self.approver_uids = tuple(approver_uids)
        self.wait = int(wait)

    @property
    def requests(self) -> Path:
        return self.base / "requests"

    @property
    def decisions(self) -> Path:
        return self.base / "decisions"


def _ids() -> tuple:
    """(uid, set of gids) of this process: the requester. Tests replace this."""
    gids = {os.getegid()}
    try:
        gids.update(os.getgroups())
    except OSError:
        pass
    return os.geteuid(), gids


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


def _default_base() -> Path:
    """<governance data dir>/approvals, by the order of governance/lib/paths.py."""
    env = os.environ.get("GOVERNANCE_DATA_DIR") or os.environ.get("CLAUDE_PLUGIN_DATA")
    if env:
        return Path(env) / "approvals"
    import sys  # noqa: PLC0415
    root = Path(__file__).resolve().parents[1]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from governance.lib import paths  # noqa: PLC0415
    return paths.data_dir() / "approvals"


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
    if base:
        if not os.path.isabs(base):
            raise ConfigRefused("approver config refused: GOVERNANCE_WEB_APPROVAL_DIR "
                                "must be an absolute path")
        base_path = Path(base)
    else:
        base_path = _default_base()
    approver_uids = []
    for part in values.get("GOVERNANCE_WEB_APPROVER_UIDS", "").split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit():
            raise ConfigRefused("approver config refused: GOVERNANCE_WEB_APPROVER_UIDS "
                                "must be numeric uids separated by commas")
        approver_uids.append(int(part))
    wait_raw = values.get("GOVERNANCE_WEB_WAIT_SECONDS", "") or str(DEFAULT_WAIT)
    if not wait_raw.isdigit() or not 1 <= int(wait_raw) <= MAX_WAIT:
        raise ConfigRefused("approver config refused: GOVERNANCE_WEB_WAIT_SECONDS must be "
                            f"a whole number from 1 to {MAX_WAIT}")
    return Config(base_path, approver_uids, int(wait_raw))


# --------------------------------------------------------------------------- files

def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _requester_name(uid: int) -> str:
    try:
        import pwd  # noqa: PLC0415
        return pwd.getpwuid(uid).pw_name
    except Exception:  # noqa: BLE001
        return str(uid)


def decisions_dir_problem(cfg: Config):
    """None when decisions/ can hold evidence; otherwise why it cannot."""
    uid, gids = _ids()
    if uid == 0:
        return "the hook runs as root, which can write any decision file"
    d = str(cfg.decisions)
    try:
        st = os.lstat(d)
    except OSError:
        return f"{d} does not exist (the approver's installer creates it)"
    if stat.S_ISLNK(st.st_mode):
        return f"{d} is a symlink"
    if not stat.S_ISDIR(st.st_mode):
        return f"{d} is not a directory"
    if st.st_uid == uid:
        return f"{d} is owned by the requesting account"
    if cfg.approver_uids and st.st_uid not in cfg.approver_uids and st.st_uid != 0:
        return f"{d} is owned by uid {st.st_uid}, not a configured approver"
    if _can_write(st, uid, gids):
        return f"{d} is writable by the requesting account"
    return None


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
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        os.write(fd, data)
        os.fchmod(fd, 0o640)   # the approver reads it through the group; umask must not hide it
    finally:
        os.close(fd)
    os.replace(str(tmp), str(cfg.requests / f"{rid}.json"))
    return rid, hashlib.sha256(data).hexdigest(), expires


def read_decision(cfg: Config, rid: str, request_sha256: str) -> tuple:
    """(decision, by, problem). decision is 'approve', 'deny' or None.

    None with problem None: no decision file yet. None with a problem: a file is there
    and was refused; it is never evidence."""
    uid, gids = _ids()
    why = decisions_dir_problem(cfg)
    if why:
        return None, "", why
    path = str(cfg.decisions / f"{rid}.json")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None, "", None
    except OSError as exc:
        return None, "", f"decision file cannot be opened ({type(exc).__name__})"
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


def _append_audit(cfg: Config, rid: str, record: dict) -> None:
    """Best effort: an audit write that fails must never change the decision."""
    try:
        data = json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        tmp = cfg.requests / f".{rid}.result.tmp"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        try:
            os.write(fd, data.encode("utf-8"))
            os.fchmod(fd, 0o640)
        finally:
            os.close(fd)
        os.replace(str(tmp), str(cfg.requests / f"{rid}.result.json"))
    except OSError:
        pass
    try:
        fd = os.open(str(cfg.requests / "audit.jsonl"),
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
        try:
            os.write(fd, (json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


# --------------------------------------------------------------------------- the wait

def request_and_wait(cfg: Config, digest: str, tool: str, summary: str,
                     second=None, clock=time.time, sleep=time.sleep) -> dict:
    """Ask the web approver, and the optional second approver, and wait for the first.

    `second` is None or a callable returning (approved: bool, reason: str); it is polled
    every SECOND_APPROVER_EVERY seconds and may raise (recorded, never an approval).

    Returns {"approved": bool, "winner": "web"|"telegram"|"none", "by": str, "id": str,
    "reason": str, "approvers": {...}}. Every failure is a deny.
    """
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
    try:
        rid, req_sha, expires = write_request(cfg, digest, tool, summary, start)
    except OSError as exc:
        approvers["web"] = {"state": "unavailable",
                            "detail": f"request not written ({type(exc).__name__})"}
        out["reason"] = f"web approver unavailable: the request could not be written ({type(exc).__name__})"
        return out
    out["id"] = rid
    deadline = min(expires, start + MAX_WAIT)
    next_second = start
    ignored = []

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
        now = clock()
        decision, by, problem = read_decision(cfg, rid, req_sha)
        if problem and problem not in ignored:
            ignored.append(problem)
        if decision:
            approvers["web"] = {"state": "approved" if decision == "approve" else "denied",
                                "detail": by}

        tg_ok = False
        if second and now >= next_second and deadline - now >= SECOND_APPROVER_MIN_REMAINING:
            next_second = now + SECOND_APPROVER_EVERY
            try:
                tg_ok, tg_why = second()
                tg_ok = tg_ok is True
            except Exception as exc:  # noqa: BLE001
                tg_ok, tg_why = False, f"check failed ({type(exc).__name__})"
            approvers["telegram"] = {"state": "approved" if tg_ok else "pending",
                                     "detail": str(tg_why)[:200]}

        if decision == "deny":
            return finish(False, "web", by, f"denied in the web home by {by}")
        if decision == "approve":
            return finish(True, "web", by, f"approved in the web home by {by}")
        if tg_ok:
            return finish(True, "telegram", "telegram", approvers["telegram"]["detail"])

        if clock() >= deadline:
            if approvers["web"]["state"] == "pending" and ignored:
                approvers["web"]["detail"] = "ignored: " + "; ".join(ignored)
            waited = int(deadline - start)
            return finish(False, "none", "",
                          f"no decision within {waited} s"
                          + (f" (ignored: {'; '.join(ignored)})" if ignored else ""))
        sleep(max(0.0, min(POLL_SECONDS, deadline - clock())))
