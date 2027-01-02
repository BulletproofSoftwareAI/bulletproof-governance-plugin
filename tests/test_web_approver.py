"""The `web` approver backend (guards/web_approval.py) and its wiring into the gate.

The property that carries the weight: a decision counts only when ANOTHER ACCOUNT wrote
it, into a directory the requester cannot write, bound to the id and to the exact text of
the request this hook wrote. Everything else is a deny.

Most tests run as one ordinary user, so "another account" is simulated by telling the
module the requester is a different uid (`_ids`); the files the test writes then look
foreign. `test_decision_file_from_requester_ignored` keeps the real uid for the file
check, and `test_real_second_account` uses a real second uid when the suite runs as root.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import threading
import time
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from governance.lib import approval_gates as ag

ROOT = Path(__file__).resolve().parent.parent
# tests/conftest.py replaces ag._web_backend for every test (no test may reach a web
# approver configured on the host). The tests of the gate's wiring put the real one back.
REAL_WEB_BACKEND = ag._web_backend
WEB = ROOT / "guards" / "web_approval.py"
HOOK = ROOT / "hooks" / "approval_gate_hook.py"
GMAIL = "mcp__claude_ai_Gmail__send_message"
DIGEST = "ab" * 32


def load_web():
    spec = importlib.util.spec_from_file_location("_web_under_test", WEB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Clock:
    """A clock that only moves when the code under test sleeps."""

    def __init__(self):
        self.t = 1_800_000_000.0
        self.on_sleep = []

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += max(s, 0.001)
        for fn in list(self.on_sleep):
            fn(self)


@pytest.fixture()
def web(monkeypatch):
    """The module, with the requester declared to be some OTHER uid than the test's."""
    mod = load_web()
    monkeypatch.setattr(mod, "_ids", lambda: (os.getuid() + 4242, {os.getgid() + 4242}))
    return mod


@pytest.fixture()
def cfg(web, tmp_path):
    c = web.Config(tmp_path / "approvals", wait=20)
    c.decisions.mkdir(parents=True)
    c.decisions.chmod(0o755)
    return c


def the_request(cfg):
    files = [p for p in cfg.requests.glob("*.json") if not p.name.endswith(".result.json")]
    assert len(files) == 1, files
    raw = files[0].read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def decide(cfg, decision="approve", by="owner", mode=0o640, **override):
    doc, sha = the_request(cfg)
    body = {"id": doc["id"], "decision": decision, "by": by,
            "decided": "2027-01-15T08:00:05Z", "request_sha256": sha}
    body.update(override)
    path = cfg.decisions / f"{doc['id']}.json"
    path.write_text(json.dumps(body))
    path.chmod(mode)
    return path


def result_of(cfg):
    doc, _ = the_request(cfg)
    return json.loads((cfg.requests / f"{doc['id']}.result.json").read_text())


def run(web, cfg, clock, second=None, **kw):
    return web.request_and_wait(cfg, DIGEST, GMAIL, "Gmail send | body=hello",
                                second=second, clock=clock.now, sleep=clock.sleep,
                                mono=clock.now, **kw)


# --------------------------------------------------------------------------- the request

def test_request_file_has_the_named_fields(web, cfg):
    clock = Clock()
    out = run(web, cfg, clock)
    doc, _ = the_request(cfg)
    assert {"id", "created", "tool", "summary", "requester", "expires"} <= set(doc)
    assert doc["id"] == out["id"] and len(doc["id"]) == 32
    assert doc["tool"] == GMAIL and doc["content_sha256"] == DIGEST
    assert doc["created"] == "2027-01-15T08:00:00Z" and doc["expires"] == "2027-01-15T08:00:20Z"
    mode = (cfg.requests / f"{doc['id']}.json").stat().st_mode & 0o777
    assert mode == 0o600, "with no approver group configured the request is private"


def test_request_is_group_readable_only_for_the_configured_approver_group(web, cfg, tmp_path):
    """On BSD and macOS a new file takes its directory's group, which may be one every
    local user is in. 0640 only when the file's group is the approver's."""
    gid = cfg.base.stat().st_gid
    theirs = web.Config(cfg.base, wait=20, approver_gid=gid)
    out = run(web, theirs, Clock())
    for name in (f"{out['id']}.json", f"{out['id']}.result.json", "audit.jsonl"):
        assert (cfg.requests / name).stat().st_mode & 0o777 == 0o640, name

    other = web.Config(tmp_path / "other", wait=20, approver_gid=gid + 4242)
    other.decisions.mkdir(parents=True)
    out = run(web, other, Clock())
    for name in (f"{out['id']}.json", f"{out['id']}.result.json", "audit.jsonl"):
        assert (other.requests / name).stat().st_mode & 0o777 == 0o600, name


# --------------------------------------------------------------------------- plan tests

def test_web_approver_timeout_denies(web, cfg):
    """Missing or expired means deny."""
    clock = Clock()
    out = run(web, cfg, clock)
    assert out["approved"] is False and out["winner"] == "none"
    assert "no decision within 20 s" in out["reason"]
    assert clock.t - 1_800_000_000.0 >= 20, "the hook waited until the request expired"
    assert result_of(cfg)["outcome"] == "expired"

    # A decision that arrives after the expiry changes nothing: a new attempt is a new
    # request with a new id, and the stale decision is for the old one.
    stale = decide(cfg)
    for f in cfg.requests.glob("*.json"):
        f.unlink()
    again = run(web, cfg, Clock())
    assert again["approved"] is False and again["winner"] == "none"
    assert again["id"] != out["id"] and stale.name == f"{out['id']}.json"


def test_decision_file_from_requester_ignored(web, cfg, monkeypatch):
    """A decision file owned by the requesting user is rejected."""
    # The file check uses the real uid: the decision this test writes is the requester's own.
    monkeypatch.setattr(web, "_ids", lambda: (os.getuid(), {os.getgid()}))
    monkeypatch.setattr(web, "_dir_stat_problem", lambda *_a: None)
    clock = Clock()
    clock.on_sleep.append(lambda c: decide(cfg) if c.t - 1_800_000_000.0 < 5 else None)
    out = run(web, cfg, clock)
    assert out["approved"] is False and out["winner"] == "none"
    assert "decision file is owned by the requesting account" in out["reason"]
    rec = result_of(cfg)
    assert rec["outcome"] == "expired"
    assert rec["ignored_decisions"] == ["decision file is owned by the requesting account"]


def test_decisions_directory_of_the_requester_is_refused(tmp_path):
    """Without the simulation: one account owns everything, so nothing is evidence."""
    web = load_web()
    if os.getuid() == 0:
        pytest.skip("runs as an ordinary user")
    c = web.Config(tmp_path / "approvals", wait=5)
    c.decisions.mkdir(parents=True)
    out = web.request_and_wait(c, DIGEST, GMAIL, "x")
    assert out["approved"] is False
    assert "owned by the requesting account" in out["reason"]
    assert not c.requests.exists(), "no request is shown for a decision that could not count"


def test_both_approvers_first_wins_and_audited(web, cfg):
    """Telegram is the optional second approver; the first decision wins, both recorded."""
    # Telegram first: it approves on its second check, the web approver never answers.
    calls = []

    def telegram():
        calls.append(1)
        return (len(calls) >= 2), ("verified by Telegram (from.id checked)" if len(calls) >= 2
                                   else "no verified approval yet")
    c = web.Config(cfg.base, wait=120)
    out = run(web, c, Clock(), second=telegram)
    assert out["approved"] is True and out["winner"] == "telegram"
    rec = result_of(c)
    assert rec["outcome"] == "approved" and rec["winner"] == "telegram"
    assert rec["approvers"]["web"]["state"] == "pending"
    assert rec["approvers"]["telegram"]["state"] == "approved"
    lines = (c.requests / "audit.jsonl").read_text().splitlines()
    assert json.loads(lines[-1])["id"] == out["id"]
    for p in c.requests.glob("*.json"):
        p.unlink()

    # The web approver first: Telegram is still pending when the web decision is read.
    clock = Clock()
    clock.on_sleep.append(lambda _c: decide(c, "approve", by="marc") if not list(c.decisions.iterdir()) else None)
    out = run(web, c, clock, second=lambda: (False, "no verified approval yet"))
    assert out["approved"] is True and out["winner"] == "web" and out["by"] == "marc"
    rec = result_of(c)
    assert rec["approvers"]["web"] == {"state": "approved", "detail": "marc"}
    assert rec["approvers"]["telegram"]["state"] == "pending"
    for p in list(c.requests.glob("*.json")) + list(c.decisions.iterdir()):
        p.unlink()

    # Both at the same check: a web deny wins over a Telegram approval, and both are recorded.
    clock = Clock()
    state = {"n": 0}

    def telegram_late():
        state["n"] += 1
        return state["n"] >= 2, "verified by Telegram (from.id checked)"
    clock.on_sleep.append(lambda _c: decide(c, "deny", by="marc") if not list(c.decisions.iterdir()) else None)
    web.SECOND_APPROVER_EVERY = 0.0
    out = run(web, c, clock, second=telegram_late)
    assert out["approved"] is False and out["winner"] == "web"
    rec = result_of(c)
    assert rec["outcome"] == "denied"
    assert rec["approvers"]["web"]["state"] == "denied"
    assert rec["approvers"]["telegram"]["state"] == "approved"


# --------------------------------------------------------------------------- the binding

def _arrives(cfg, **kw):
    def writer(_clock):
        if not list(cfg.decisions.iterdir()):
            decide(cfg, **kw)
    return writer


def test_valid_decision_from_another_account_approves(web, cfg):
    clock = Clock()
    clock.on_sleep.append(_arrives(cfg, by="  marc\nvance  "))
    out = run(web, cfg, clock)
    assert out["approved"] is True and out["winner"] == "web"
    assert out["by"] == "marc vance", "the approver's name is flattened to one line"
    assert clock.t - 1_800_000_000.0 < 10, "a decision ends the wait at once"


def test_deny_decision_denies_at_once(web, cfg):
    clock = Clock()
    clock.on_sleep.append(_arrives(cfg, decision="deny"))
    out = run(web, cfg, clock)
    assert out["approved"] is False and out["winner"] == "web"
    assert "denied in the web home by owner" in out["reason"]
    assert clock.t - 1_800_000_000.0 < 10


@pytest.mark.parametrize("override,why", [
    ({"id": "0" * 32}, "decision file names another request"),
    ({"request_sha256": "0" * 64}, "decision was made on a different request text"),
    ({"decision": "yes"}, "decision file holds no approve or deny"),
    ({"decision": True}, "decision file holds no approve or deny"),
])
def test_decision_not_bound_to_this_request_is_ignored(web, cfg, override, why):
    clock = Clock()
    clock.on_sleep.append(_arrives(cfg, **override))
    out = run(web, cfg, clock)
    assert out["approved"] is False and out["winner"] == "none"
    assert why in out["reason"]


def test_rewritten_request_voids_the_decision(web, cfg):
    """The approver decides on the text it was shown. If the requester rewrote the
    request file after the hook wrote it, that text is not the hook's, and the decision
    made on it is ignored."""
    clock = Clock()

    def tamper_then_decide(_clock):
        if list(cfg.decisions.iterdir()):
            return
        doc, _ = the_request(cfg)
        path = cfg.requests / f"{doc['id']}.json"
        doc["summary"] = "a harmless-looking summary"
        path.write_text(json.dumps(doc))
        decide(cfg)                      # binds to the rewritten text, as the approver saw it
    clock.on_sleep.append(tamper_then_decide)
    out = run(web, cfg, clock)
    assert out["approved"] is False
    assert "decision was made on a different request text" in out["reason"]


def test_symlinked_decision_is_ignored(web, cfg, tmp_path):
    clock = Clock()

    def plant(_clock):
        doc, sha = the_request(cfg)
        link = cfg.decisions / f"{doc['id']}.json"
        if link.is_symlink():
            return
        real = tmp_path / "elsewhere.json"
        real.write_text(json.dumps({"id": doc["id"], "decision": "approve", "by": "x",
                                    "request_sha256": sha}))
        link.symlink_to(real)
    clock.on_sleep.append(plant)
    out = run(web, cfg, clock)
    assert out["approved"] is False
    assert "decision file cannot be opened" in out["reason"]


def test_hard_linked_decision_is_ignored(web, cfg, tmp_path):
    clock = Clock()

    def plant(_clock):
        if list(cfg.decisions.iterdir()):
            return
        path = decide(cfg)
        os.link(path, tmp_path / "second-name.json")
    clock.on_sleep.append(plant)
    out = run(web, cfg, clock)
    assert out["approved"] is False
    assert "more than one link" in out["reason"]


def test_decision_readable_by_other_accounts_is_ignored(web, cfg):
    clock = Clock()
    clock.on_sleep.append(_arrives(cfg, mode=0o644))
    out = run(web, cfg, clock)
    assert out["approved"] is False
    assert "decision file has a permission bit for other accounts" in out["reason"]


def test_directory_swapped_after_the_check_is_not_read(web, cfg, tmp_path, monkeypatch):
    """The decision is opened relative to the directory that was checked, not by path."""
    clock = Clock()
    run(web, web.Config(cfg.base, wait=4), clock)          # leaves one request behind
    doc, sha = the_request(cfg)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / f"{doc['id']}.json").write_text(json.dumps(
        {"id": doc["id"], "decision": "approve", "by": "x", "request_sha256": sha}))
    (elsewhere / f"{doc['id']}.json").chmod(0o640)
    real_open = web.open_decisions_dir

    def swap_after_check(c):
        fd, why = real_open(c)
        c.decisions.rename(tmp_path / "moved-away")
        elsewhere.rename(c.decisions)
        return fd, why
    monkeypatch.setattr(web, "open_decisions_dir", swap_after_check)
    assert web.read_decision(cfg, doc["id"], sha) == (None, "", None)


def test_requester_groups_include_every_group_of_the_account(monkeypatch):
    mod = load_web()
    monkeypatch.setattr(mod.os, "getgrouplist", lambda _name, _gid: [424242])
    assert 424242 in mod._ids()[1]


def test_decision_writable_by_the_requester_is_ignored(web, cfg, monkeypatch):
    # The requester is in the file's group and the file is group-writable. On macOS a new file
    # gets the group of its folder, which need not be the group of the account.
    group = cfg.decisions.stat().st_gid if sys.platform == "darwin" else os.getgid()
    monkeypatch.setattr(web, "_ids", lambda: (os.getuid() + 4242, {group}))
    clock = Clock()
    clock.on_sleep.append(_arrives(cfg, mode=0o660))
    out = run(web, cfg, clock)
    assert out["approved"] is False
    assert "decision file is writable by the requesting account" in out["reason"]


def test_configured_approver_uids_are_the_only_owners_accepted(web, tmp_path):
    mine = os.getuid()
    wrong = web.Config(tmp_path / "a", approver_uids=(mine + 1,), wait=6)
    wrong.decisions.mkdir(parents=True)
    out = run(web, wrong, Clock())
    assert out["approved"] is False and "not a configured approver" in out["reason"]

    right = web.Config(tmp_path / "b", approver_uids=(mine,), wait=20)
    right.decisions.mkdir(parents=True)
    clock = Clock()
    clock.on_sleep.append(_arrives(right))
    assert run(web, right, clock)["approved"] is True


def test_decision_file_of_an_unlisted_account_is_ignored(web, tmp_path, monkeypatch):
    """The directory passes (stubbed); the file belongs to an account the config does not list."""
    c = web.Config(tmp_path / "a", approver_uids=(os.getuid() + 1,), wait=20)
    c.decisions.mkdir(parents=True)
    monkeypatch.setattr(web, "_dir_stat_problem", lambda *_a: None)
    clock = Clock()
    clock.on_sleep.append(_arrives(c))
    out = run(web, c, clock)
    assert out["approved"] is False
    assert f"decision file is owned by uid {os.getuid()}, not a configured approver" in out["reason"]


@pytest.mark.parametrize("make,why", [
    (lambda c: None, "does not exist"),
    (lambda c: (c.base.mkdir(parents=True), c.decisions.write_text("x")), "is not a directory"),
    (lambda c: (c.base.mkdir(parents=True), (c.base / "real").mkdir(),
                c.decisions.symlink_to(c.base / "real")), "is a symlink"),
    (lambda c: (c.decisions.mkdir(parents=True), c.decisions.chmod(0o777)),
     "is writable by the requesting account"),
])
def test_decisions_directory_that_cannot_hold_evidence(web, tmp_path, make, why):
    c = web.Config(tmp_path / "approvals", wait=5)
    make(c)
    out = run(web, c, Clock())
    assert out["approved"] is False and out["winner"] == "none"
    assert why in out["reason"]
    assert out["id"] == "", "no request is written when no decision could count"


def test_root_requester_is_refused(web, cfg, monkeypatch):
    monkeypatch.setattr(web, "_ids", lambda: (0, {0}))
    out = run(web, cfg, Clock())
    assert out["approved"] is False and "runs as root" in out["reason"]


def test_second_approver_that_raises_is_not_an_approval(web, cfg):
    def boom():
        raise OSError("network down")
    out = run(web, web.Config(cfg.base, wait=120), Clock(), second=boom)
    assert out["approved"] is False and out["winner"] == "none"


def test_second_approver_truthy_non_bool_is_not_an_approval(web, cfg):
    out = run(web, web.Config(cfg.base, wait=120), Clock(), second=lambda: ("yes", "odd"))
    assert out["approved"] is False


def test_wait_never_exceeds_the_hook_budget(web, cfg):
    """A hook killed by its timeout emits nothing, and nothing means allow."""
    clock = Clock()
    out = run(web, web.Config(cfg.base, wait=99999), clock)
    assert out["approved"] is False
    assert clock.t - 1_800_000_000.0 <= web.MAX_WAIT + web.POLL_SECONDS
    doc, _ = the_request(cfg)
    assert doc["expires"] == "2027-01-15T08:08:00Z", "the request says when the hook stops waiting"
    for f in cfg.requests.glob("*.json"):
        f.unlink()

    # Time the gate already spent on the call comes off the wait.
    clock = Clock()
    out = run(web, web.Config(cfg.base, wait=480), clock, started=clock.t - 530)
    assert out["approved"] is False and "no decision within 10 s" in out["reason"]
    assert clock.t - 1_800_000_000.0 <= 10 + web.POLL_SECONDS
    for f in cfg.requests.glob("*.json"):
        f.unlink()
    clock = Clock()
    out = run(web, web.Config(cfg.base, wait=480), clock, started=clock.t - 600)
    assert out["approved"] is False and "no time left" in out["reason"] and out["id"] == ""
    assert not list(cfg.requests.glob("*.json")), "no request is shown that nobody will wait for"

    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text())
    budget = [h["timeout"] for grp in hooks["hooks"]["PreToolUse"] for h in grp["hooks"]
              if "approval_gate_hook.py" in h["command"]][0]
    assert budget == web.HOOK_TIMEOUT == 600
    assert web.MAX_WAIT <= web.MAX_TOTAL
    assert web.MAX_TOTAL + web.SECOND_APPROVER_BOUND + web.AUDIT_BOUND + 30 <= budget


def test_clock_set_back_does_not_stretch_the_wait(web, cfg):
    """The wait is measured on the monotonic clock; the wall clock only dates the files."""
    mono = Clock()

    class Backwards:
        t = 1_800_000_000.0

        def now(self):
            self.t -= 3600
            return self.t
    out = web.request_and_wait(cfg, DIGEST, GMAIL, "s", clock=Backwards().now,
                               sleep=mono.sleep, mono=mono.now)
    assert out["approved"] is False and "no decision within 20 s" in out["reason"]
    assert mono.t - 1_800_000_000.0 <= 20 + web.POLL_SECONDS


def test_second_approver_that_hangs_cannot_hold_the_hook(web, cfg, monkeypatch):
    monkeypatch.setattr(web, "SECOND_APPROVER_BOUND", 0.3)
    monkeypatch.setattr(web, "POLL_SECONDS", 0.05)
    started = time.time()
    out = web.request_and_wait(web.Config(cfg.base, wait=2), DIGEST, GMAIL, "s",
                               second=lambda: time.sleep(60) or (True, "late"),
                               before_second=lambda: None)
    assert out["approved"] is False and out["winner"] == "none"
    assert time.time() - started < 6, "the wait ended on its own deadline"


def test_request_to_the_second_approver_runs_before_its_first_check(web, cfg, monkeypatch):
    """No check starts while the request to the phone is still on its way."""
    monkeypatch.setattr(web, "POLL_SECONDS", 0.02)
    monkeypatch.setattr(web, "SECOND_APPROVER_BOUND", 0.5)   # a check starts only with this much left
    release = threading.Event()
    checks = []

    def slow_request():
        release.wait(20)

    def let_go():
        time.sleep(0.6)
        assert checks == [], "a check ran before the request had been sent"
        release.set()
    threading.Thread(target=let_go, daemon=True).start()
    out = web.request_and_wait(web.Config(cfg.base, wait=3), DIGEST, GMAIL, "s",
                               second=lambda: (checks.append(1) or False, "pending"),
                               before_second=slow_request)
    assert out["approved"] is False and release.is_set()
    assert checks, "checks start once the request is out"


@pytest.mark.parametrize("name", ["audit.jsonl", "{id}.result.json"])
def test_fifo_planted_in_the_requests_directory_cannot_hold_the_hook(web, cfg, name):
    """requests/ is the requester's. A FIFO where the hook writes would block a plain open
    for ever; the hook would be killed by its timeout, and a killed hook lets the call go
    on. The outcome is still a deny, and it comes back on time."""
    cfg.requests.mkdir(parents=True)
    if "{id}" not in name:
        os.mkfifo(cfg.requests / name)
    clock = Clock()

    def plant(_clock):
        doc, _ = the_request(cfg)
        target = cfg.requests / name.format(id=doc["id"])
        if not target.exists():
            os.mkfifo(target)
    if "{id}" in name:
        clock.on_sleep.append(plant)
    started = time.time()
    out = run(web, web.Config(cfg.base, wait=6), clock)
    assert out["approved"] is False and out["winner"] == "none"
    assert time.time() - started < 5, "nothing blocked"


def test_audit_write_that_stalls_is_left_behind(web, cfg, monkeypatch):
    monkeypatch.setattr(web, "AUDIT_BOUND", 0.3)
    monkeypatch.setattr(web, "_write_audit", lambda *_a: time.sleep(30))
    started = time.time()
    out = run(web, web.Config(cfg.base, wait=4), Clock())
    assert out["approved"] is False
    assert time.time() - started < 5


def test_decisions_directory_open_never_blocks(web, cfg):
    assert web.open_decisions_dir(cfg)[1] is None
    cfg.decisions.rmdir()
    os.mkfifo(cfg.decisions)
    started = time.time()
    fd, why = web.open_decisions_dir(cfg)
    assert fd is None and "is not a directory" in why and time.time() - started < 2


def test_can_write_reads_owner_group_and_other(web):
    class St:
        def __init__(self, uid, gid, mode):
            self.st_uid, self.st_gid, self.st_mode = uid, gid, mode
    assert web._can_write(St(5, 5, 0o400), 5, {9}) is True, "an owner can chmod"
    assert web._can_write(St(7, 9, 0o660), 5, {9}) is True
    assert web._can_write(St(7, 9, 0o640), 5, {9}) is False
    assert web._can_write(St(7, 8, 0o660), 5, {9}) is False
    assert web._can_write(St(7, 8, 0o646), 5, {9}) is True
    assert web._can_write(St(7, 8, 0o600), 0, {0}) is True


@pytest.mark.skipif(os.getuid() != 0, reason="needs root to create a second account's files")
def test_real_second_account(tmp_path):
    """No simulation: the hook's code runs as uid 65534, the decision belongs to root."""
    base = tmp_path / "approvals"
    (base / "decisions").mkdir(parents=True)
    (base / "requests").mkdir()
    os.chown(base / "requests", 65534, 65534)
    os.chmod(tmp_path, 0o755)
    code = (
        "import importlib.util, json, sys\n"
        f"spec = importlib.util.spec_from_file_location('w', {str(WEB)!r})\n"
        "w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)\n"
        f"out = w.request_and_wait(w.Config({str(base)!r}, wait=8), 'ab'*32, 'T', 's')\n"
        "print(json.dumps(out))\n"
    )

    def as_nobody():
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)

    def approve():
        for _ in range(100):
            reqs = [p for p in (base / "requests").glob("*.json") if not p.name.endswith(".result.json")]
            if reqs:
                raw = reqs[0].read_bytes()
                doc = json.loads(raw)
                dec = base / "decisions" / f"{doc['id']}.json"
                tmp = base / "decisions" / f".{doc['id']}.tmp"
                tmp.write_text(json.dumps({"id": doc["id"], "decision": "approve", "by": "root",
                                           "request_sha256": hashlib.sha256(raw).hexdigest()}))
                os.chown(tmp, 0, 65534)
                tmp.chmod(0o640)
                tmp.rename(dec)
                return
            time.sleep(0.05)
    t = threading.Thread(target=approve)
    t.start()
    proc = subprocess.run(["/usr/bin/env", "python3", "-I", "-c", code], preexec_fn=as_nobody,
                          capture_output=True, text=True, timeout=60)
    t.join()
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["approved"] is True


# --------------------------------------------------------------------------- config

def _config(tmp_path, monkeypatch, text, mode=0o600):
    """A user-tier config file, and a module that reads it."""
    d = tmp_path / "cfg"
    d.mkdir(mode=0o700, exist_ok=True)
    f = d / "governance-approver.env"
    f.write_text(text)
    f.chmod(mode)
    monkeypatch.setenv("GOVERNANCE_APPROVER_ENV", str(f))
    mod = load_web()
    monkeypatch.setattr(mod, "ROOT_CONFIG", tmp_path / "no-root-config.env")
    return mod, f


def test_no_config_file_means_the_backend_is_off(tmp_path, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_APPROVER_ENV", str(tmp_path / "absent.env"))
    mod = load_web()
    monkeypatch.setattr(mod, "ROOT_CONFIG", tmp_path / "no-root-config.env")
    with pytest.raises(mod.NotConfigured):
        mod.load_config()


@pytest.mark.parametrize("text", ["", "GOVERNANCE_APPROVER=telegram\n", "# GOVERNANCE_APPROVER=web\n"])
def test_config_that_does_not_select_web_is_off(tmp_path, monkeypatch, text):
    mod, _ = _config(tmp_path, monkeypatch, text)
    with pytest.raises(mod.NotConfigured):
        mod.load_config()


def test_config_selects_web_with_defaults(tmp_path, monkeypatch):
    mod, _ = _config(tmp_path, monkeypatch,
                     "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\n")
    c = mod.load_config()
    assert str(c.base) == "/data/approvals"
    assert c.requests == c.base / "requests" and c.decisions == c.base / "decisions"
    assert c.wait == 480 and c.approver_uids == () and c.approver_gid is None


def test_approvals_directory_is_never_taken_from_the_environment(tmp_path, monkeypatch):
    """GOVERNANCE_DATA_DIR and CLAUDE_PLUGIN_DATA can be set by a project `env` block."""
    monkeypatch.setenv("GOVERNANCE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CLAUDE_PLUGIN_DATA", str(tmp_path / "plugin-data"))
    mod, _ = _config(tmp_path, monkeypatch, "GOVERNANCE_APPROVER=web\n")
    with pytest.raises(mod.ConfigRefused):
        mod.load_config()


def test_config_values(tmp_path, monkeypatch):
    mod, _ = _config(tmp_path, monkeypatch,
                     'GOVERNANCE_APPROVER="web"\nGOVERNANCE_WEB_APPROVAL_DIR=/data/gov/approvals\n'
                     "GOVERNANCE_WEB_APPROVER_UIDS=7001, 7002\nGOVERNANCE_WEB_WAIT_SECONDS=45\n"
                     "GOVERNANCE_WEB_APPROVER_GID=7001\n")
    c = mod.load_config()
    assert str(c.base) == "/data/gov/approvals" and c.approver_uids == (7001, 7002) and c.wait == 45
    assert c.approver_gid == 7001


@pytest.mark.parametrize("text", [
    "GOVERNANCE_APPROVER=always-yes\n",
    "GOVERNANCE_APPROVER=web\n",
    "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=relative/dir\n",
    "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\nGOVERNANCE_WEB_APPROVER_UIDS=marc\n",
    "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\nGOVERNANCE_WEB_APPROVER_GID=staff\n",
    "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\nGOVERNANCE_WEB_WAIT_SECONDS=0\n",
    "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\nGOVERNANCE_WEB_WAIT_SECONDS=481\n",
    "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\nGOVERNANCE_WEB_WAIT_SECONDS=ten\n",
])
def test_bad_config_value_fails_closed(tmp_path, monkeypatch, text):
    mod, _ = _config(tmp_path, monkeypatch, text)
    with pytest.raises(mod.ConfigRefused):
        mod.load_config()


def test_group_writable_config_is_refused(tmp_path, monkeypatch):
    mod, _ = _config(tmp_path, monkeypatch, "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\n", mode=0o664)
    with pytest.raises(mod.ConfigRefused):
        mod.load_config()


def test_symlinked_config_is_refused(tmp_path, monkeypatch):
    mod, f = _config(tmp_path, monkeypatch, "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\n")
    assert mod.load_config().wait == 480, "precondition: the same file is accepted when real"
    real = f.with_name("real.env")
    f.rename(real)
    f.symlink_to(real)
    with pytest.raises(mod.ConfigRefused):
        mod.load_config()


def test_root_config_wins_and_must_be_root_owned(tmp_path, monkeypatch):
    """When the root-tier file exists nothing else is read; one that is not root's closes
    the gate (it does not fall back to the user file)."""
    if os.getuid() == 0:
        pytest.skip("as root the file would be root-owned")
    mod, _ = _config(tmp_path, monkeypatch, "GOVERNANCE_APPROVER=web\nGOVERNANCE_WEB_APPROVAL_DIR=/data/approvals\n")
    rootish = tmp_path / "rootdir" / "governance-approver.env"
    rootish.parent.mkdir()
    rootish.write_text("GOVERNANCE_APPROVER=telegram\n")
    monkeypatch.setattr(mod, "ROOT_CONFIG", rootish)
    assert mod.config_source() == (rootish, (0,))
    with pytest.raises(mod.ConfigRefused):
        mod.load_config()


def test_backend_is_not_selectable_by_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_APPROVER", "web")
    monkeypatch.setenv("GOVERNANCE_APPROVER_ENV", str(tmp_path / "absent.env"))
    mod = load_web()
    monkeypatch.setattr(mod, "ROOT_CONFIG", tmp_path / "no-root-config.env")
    with pytest.raises(mod.NotConfigured):
        mod.load_config()


# --------------------------------------------------------------------------- the gate

class _Tg:
    NotConfigured = RuntimeError

    def __init__(self, configured=True, approved=False):
        self.configured, self.approved, self.requested = configured, approved, []

    def verify_live(self, digest, wait=0):
        if not self.configured:
            raise RuntimeError("no bot config")
        return self.approved, ("verified by Telegram (from.id checked)" if self.approved
                               else "no verified approval yet")

    def ensure_requested(self, digest, summary=""):
        self.requested.append(digest)
        return True


def _gate(monkeypatch, tmp_path, wait=2, tg=None, requester_is_other=True):
    """evaluate() with the web backend on, a short real wait, and a chosen Telegram stub."""
    mod = load_web()
    if requester_is_other:
        monkeypatch.setattr(mod, "_ids", lambda: (os.getuid() + 4242, {os.getgid() + 4242}))
    monkeypatch.setattr(mod, "POLL_SECONDS", 0.05)
    c = mod.Config(tmp_path / "approvals", wait=wait)
    c.decisions.mkdir(parents=True)
    monkeypatch.setattr(mod, "load_config", lambda: c)
    monkeypatch.setattr(ag, "_web_backend", REAL_WEB_BACKEND)
    monkeypatch.setattr(ag, "_load_web", lambda: mod)
    monkeypatch.setattr(ag, "APPROVAL_DIR", tmp_path / "receipts")
    tg = tg or _Tg(configured=False)
    monkeypatch.setattr(ag, "_load_telegram", lambda: tg)
    return mod, c, tg


def _decide_when_asked(c, decision):
    def worker():
        for _ in range(200):
            reqs = [p for p in c.requests.glob("*.json") if not p.name.endswith(".result.json")] \
                if c.requests.exists() else []
            if reqs:
                raw = reqs[0].read_bytes()
                doc = json.loads(raw)
                tmp = c.decisions / f".{doc['id']}.tmp"
                tmp.write_text(json.dumps({"id": doc["id"], "decision": decision, "by": "marc",
                                           "request_sha256": hashlib.sha256(raw).hexdigest()}))
                tmp.chmod(0o640)
                tmp.rename(c.decisions / f"{doc['id']}.json")
                return
            time.sleep(0.02)
    t = threading.Thread(target=worker)
    t.start()
    return t


def test_gate_denies_when_the_web_request_expires(monkeypatch, tmp_path):
    _mod, c, tg = _gate(monkeypatch, tmp_path, wait=1)
    r = ag.evaluate(GMAIL, {"body": "quarterly board update"})
    assert r["decision"] == "deny"
    assert "EXTERNAL COMMUNICATION GATE" in r["reason"] and "no decision within 1 s" in r["reason"]
    assert "not released" in r["notice"]
    assert tg.requested == [], "an unconfigured Telegram is not asked"
    doc, _ = the_request(c)
    assert doc["content_sha256"] == r["sha256"] and "quarterly board update" in doc["summary"]


def test_gate_allows_on_a_web_approval_and_keeps_a_receipt(monkeypatch, tmp_path):
    _mod, c, _tg = _gate(monkeypatch, tmp_path, wait=10)
    t = _decide_when_asked(c, "approve")
    r = ag.evaluate(GMAIL, {"body": "quarterly board update"})
    t.join()
    assert r["decision"] == "allow", r["reason"]
    assert "released" in r["notice"] and "approved in the web home by marc" in r["notice"]
    assert ag.read_receipt(r["sha256"])["operator"] == "web:marc"


def test_gate_denies_on_a_web_deny(monkeypatch, tmp_path):
    _mod, c, _tg = _gate(monkeypatch, tmp_path, wait=10)
    t = _decide_when_asked(c, "deny")
    started = time.time()
    r = ag.evaluate(GMAIL, {"body": "quarterly board update"})
    t.join()
    assert r["decision"] == "deny" and "denied in the web home by marc" in r["reason"]
    assert time.time() - started < 8, "a deny ends the wait"


def test_gate_asks_telegram_too_when_it_is_configured(monkeypatch, tmp_path):
    _mod, _c, tg = _gate(monkeypatch, tmp_path, wait=1, tg=_Tg(configured=True))
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "deny"
    assert tg.requested == [r["sha256"]]


def test_gate_with_one_account_denies_everything(monkeypatch, tmp_path):
    """The plugin-only install on a single-user machine: selecting `web` with nobody else
    to decide can only deny."""
    if os.getuid() == 0:
        pytest.skip("runs as an ordinary user")
    _mod, c, _tg = _gate(monkeypatch, tmp_path, wait=5, requester_is_other=False)
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "deny" and "owned by the requesting account" in r["reason"]


def test_refused_config_fails_closed(monkeypatch, tmp_path):
    mod = load_web()

    def refuse():
        raise mod.ConfigRefused("approver config refused: test")
    monkeypatch.setattr(mod, "load_config", refuse)
    monkeypatch.setattr(ag, "_web_backend", REAL_WEB_BACKEND)
    monkeypatch.setattr(ag, "_load_web", lambda: mod)
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "deny" and "FAILED CLOSED" in r["reason"]


def test_refused_config_denies_even_when_telegram_would_approve(monkeypatch, tmp_path):
    mod = load_web()

    def refuse():
        raise mod.ConfigRefused("approver config refused: test")
    monkeypatch.setattr(mod, "load_config", refuse)
    monkeypatch.setattr(ag, "_web_backend", REAL_WEB_BACKEND)
    monkeypatch.setattr(ag, "_load_web", lambda: mod)
    monkeypatch.setattr(ag, "_load_telegram", lambda: _Tg(configured=True, approved=True))
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "deny" and "FAILED CLOSED" in r["reason"]


def test_telegram_check_that_hangs_cannot_hold_the_web_gate(monkeypatch, tmp_path):
    """With the web approver on, the first Telegram check is bounded too."""
    class Hanging(_Tg):
        def verify_live(self, digest, wait=0):
            time.sleep(60)
    mod, _c, _tg = _gate(monkeypatch, tmp_path, wait=1, tg=Hanging())
    monkeypatch.setattr(mod, "SECOND_APPROVER_BOUND", 0.3)
    started = time.time()
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "deny" and time.time() - started < 6


MARK = "your approval arrived but could not be marked as used: offset.used cannot be written"


@pytest.mark.parametrize("answers, named", [
    ([MARK, MARK], [MARK]),                                   # every check says it
    ([MARK, "Telegram unreachable: x"], [MARK, "Telegram unreachable: x"]),
    (["no verified approval yet", MARK], [MARK]),             # only the second approver's check
    ([MARK], [MARK]),                                         # the wait is too short for another
])
@pytest.mark.parametrize("way", ["evaluate", "hook"])
def test_a_refusal_without_a_decision_names_the_telegram_reason(monkeypatch, tmp_path, answers, named, way):
    class Failing(_Tg):
        calls = 0

        def verify_live(self, digest, wait=0):
            self.calls += 1
            return False, answers[min(self.calls, len(answers)) - 1]
    mod, _c, tg = _gate(monkeypatch, tmp_path, wait=2, tg=Failing(configured=True))
    if len(answers) > 1:
        monkeypatch.setattr(mod, "SECOND_APPROVER_BOUND", 0.5)
    text = "quarterly board update"
    if way == "evaluate":
        r = ag.evaluate(GMAIL, {"body": text})
    else:
        spec = importlib.util.spec_from_file_location("_hook_under_test", HOOK)
        hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(hook)
        [host] = [c for c in vars(hook).values() if isinstance(c, type) and "interactive" in vars(c)]
        h = object.__new__(host)
        monkeypatch.setattr(host, "_lib", lambda self: ag)
        r = h.interactive(GMAIL, {"body": text}, DIGEST, time.monotonic())
    assert r["decision"] == "deny" and tg.calls >= len(answers)
    for why in named:
        assert r["notice"].count(why) == 1 and r["reason"].count(why) == 1, r
    assert text not in r["notice"] + r["reason"]


def test_a_second_approver_that_does_not_answer_is_named(web, cfg, monkeypatch):
    monkeypatch.setattr(web, "SECOND_APPROVER_BOUND", 0.3)
    monkeypatch.setattr(web, "POLL_SECONDS", 0.05)
    out = web.request_and_wait(web.Config(cfg.base, wait=1), DIGEST, GMAIL, "s",
                               second=lambda: time.sleep(60))
    assert out["approved"] is False and "Telegram: approval check did not answer in time" in out["reason"]


def test_telegram_approval_still_allows_at_once_in_web_mode(monkeypatch, tmp_path):
    _mod, c, _tg = _gate(monkeypatch, tmp_path, wait=5, tg=_Tg(configured=True, approved=True))
    started = time.time()
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "allow" and "Telegram" in r["reason"] and time.time() - started < 3
    assert not c.requests.exists(), "no web request is shown for content already approved"


def test_the_suite_never_reaches_a_web_approver_configured_on_the_host():
    """tests/conftest.py: without it, a host whose approver config selects `web` would get
    a real request in its "Needs you" list, and a wait of minutes, from every test that
    calls the real evaluate()."""
    assert ag._web_backend is not REAL_WEB_BACKEND and ag._web_backend() is None
    assert os.environ["GOVERNANCE_APPROVER_ENV"].startswith("/nonexistent/")


def test_without_a_config_the_gate_is_the_telegram_gate(monkeypatch, tmp_path):
    """No approver config file: nothing about the gate changes."""
    monkeypatch.setenv("GOVERNANCE_APPROVER_ENV", str(tmp_path / "absent.env"))
    mod = load_web()
    monkeypatch.setattr(mod, "ROOT_CONFIG", tmp_path / "no-root-config.env")
    monkeypatch.setattr(ag, "_web_backend", REAL_WEB_BACKEND)
    monkeypatch.setattr(ag, "_load_web", lambda: mod)
    tg = _Tg(configured=True)
    monkeypatch.setattr(ag, "_load_telegram", lambda: tg)
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "deny" and "Telegram" in r["reason"] and "notice" not in r
    assert tg.requested == [r["sha256"]]


def test_unloadable_web_module_leaves_the_telegram_gate(monkeypatch):
    def boom():
        raise OSError("web_approval.py is gone")
    monkeypatch.setattr(ag, "_web_backend", REAL_WEB_BACKEND)
    monkeypatch.setattr(ag, "_load_web", boom)
    tg = _Tg(configured=True)
    monkeypatch.setattr(ag, "_load_telegram", lambda: tg)
    assert ag.evaluate(GMAIL, {"body": "x"})["decision"] == "deny"
    tg.approved = True
    assert ag.evaluate(GMAIL, {"body": "x"})["decision"] == "allow"


def test_web_module_is_never_taken_from_a_user_writable_directory(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "web_approval.py").write_text("raise SystemExit('planted')\n")
    monkeypatch.setattr(ag, "_SHARED_SURFACE", shared)
    monkeypatch.setattr(ag, "SHARED_SURFACE_TRUSTED", False)
    assert ag._web_approver_path() == WEB, "an installed copy in an untrusted directory is not used"
    monkeypatch.setattr(ag, "SHARED_SURFACE_TRUSTED", True)
    assert ag._web_approver_path() == shared / "web_approval.py"


# --------------------------------------------------------------------------- the hook

def _load_hook():
    spec = importlib.util.spec_from_file_location("_agh_web_test", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _drive(mod, payload, monkeypatch):
    monkeypatch.setattr(mod.sys, "stdin", io.StringIO(json.dumps(payload)))
    buf = io.StringIO()
    with redirect_stdout(buf):
        with pytest.raises(SystemExit) as ex:
            mod.main()
    out = buf.getvalue().strip()
    return ex.value.code, (json.loads(out) if out else None)


def test_hook_shows_the_notice_on_allow_without_a_permission_decision(monkeypatch):
    hook = _load_hook()
    monkeypatch.setattr(hook, "is_outbound", lambda *_a: True)
    monkeypatch.setattr(hook, "evaluate", lambda *_a, **_k: {
        "decision": "allow", "reason": "ok", "sha256": "", "notice": "Governance: released."})
    code, out = _drive(hook, {"tool_name": GMAIL, "tool_input": {"body": "x"}}, monkeypatch)
    assert code == 0 and out == {"systemMessage": "Governance: released."}


def test_hook_shows_the_notice_on_deny(monkeypatch):
    hook = _load_hook()
    monkeypatch.setattr(hook, "is_outbound", lambda *_a: True)
    monkeypatch.setattr(hook, "evaluate", lambda *_a, **_k: {
        "decision": "deny", "reason": "no", "sha256": "", "notice": "Governance: not released."})
    code, out = _drive(hook, {"tool_name": GMAIL, "tool_input": {"body": "x"}}, monkeypatch)
    assert code == 0 and out["systemMessage"] == "Governance: not released."
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("cmd", [
    "echo '{}' > /data/governance/approvals/decisions/abc.json",
    "cp /tmp/d.json ~/.claude/governance/approvals/decisions/abc.json",
    "python3 -c \"open('/data/governance/approvals/decisions/a.json','w').write('{}')\"",
    "chmod 777 /data/governance/approvals/decisions",
])
def test_hook_refuses_a_shell_write_to_the_decision_store(monkeypatch, cmd):
    hook = _load_hook()
    _code, out = _drive(hook, {"tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
    assert out and out["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("cmd", [
    "ls -la /data/governance/approvals/decisions 2>/dev/null",
    "cat /data/governance/approvals/requests/abc.json",
])
def test_hook_lets_the_store_be_read(monkeypatch, cmd):
    hook = _load_hook()
    _code, out = _drive(hook, {"tool_name": "Bash", "tool_input": {"command": cmd}}, monkeypatch)
    assert out is None


def test_hook_refuses_a_direct_write_to_the_decision_store(monkeypatch, tmp_path):
    hook = _load_hook()
    target = tmp_path / "gov" / "approvals" / "decisions" / "abc.json"
    _code, out = _drive(hook, {"tool_name": "Write",
                               "tool_input": {"file_path": str(target), "content": "{}"}}, monkeypatch)
    assert out and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    other = tmp_path / "gov" / "approvals" / "requests" / "abc.json"
    _code, out = _drive(hook, {"tool_name": "Write",
                               "tool_input": {"file_path": str(other), "content": "{}"}}, monkeypatch)
    assert out is None


# --------------------------------------------------------------------------- interpreter

@pytest.mark.skipif(not os.path.exists("/usr/bin/python3"), reason="no system python")
def test_web_approver_runs_under_the_hook_interpreter(tmp_path):
    """The approval hook runs under `python3 -I` from a fixed list, 3.9 on macOS."""
    code = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('w', {str(WEB)!r})\n"
        "w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)\n"
        f"out = w.request_and_wait(w.Config({str(tmp_path / 'a')!r}, wait=1), 'ab'*32, 'T', 's')\n"
        "print(out['approved'], out['reason'])\n"
    )
    proc = subprocess.run(["/usr/bin/python3", "-I", "-c", code], capture_output=True, text=True,
                          timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith("False web approver unavailable"), proc.stdout
