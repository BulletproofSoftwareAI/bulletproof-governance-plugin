"""Tests for the external-communication and data-classification gates.

Two properties carry the weight:
  * approval binds to the CONTENT HASH, so editing after approval resets the gate
  * the data-classification gate is a HARD STOP that no token can satisfy
"""
import json
import sys
from pathlib import Path

import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from governance.lib import approval_gates as ag  # noqa: E402


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(ag, "APPROVAL_DIR", tmp_path / "approvals")


GMAIL = "mcp__claude_ai_Gmail__send_message"


# --- scope -----------------------------------------------------------------

def test_non_outbound_tools_are_ignored():
    for tool in ("Bash", "Read", "Write", "Grep", "Task"):
        r = ag.evaluate(tool, {"command": "anything"})
        assert r["decision"] == "allow"


def test_artifact_read_is_not_outbound():
    assert ag.is_outbound("Artifact", {"action": "read", "url": "x"}) is False


def test_artifact_publish_is_outbound():
    assert ag.is_outbound("Artifact", {"file_path": "/tmp/x.html"}) is True


# --- external communication gate -------------------------------------------

def test_unapproved_send_is_denied_and_shows_the_hash():
    r = ag.evaluate(GMAIL, {"body": "quarterly board update"})
    assert r["decision"] == "deny"
    assert "EXTERNAL COMMUNICATION GATE" in r["reason"]
    assert len(r["sha256"]) == 64
    # Shown GROUPED, not bare: a 64-char hex run matches redact-secrets.py's
    # api-key shape and the operator saw <redacted:api-key> instead of the hash.
    assert ag.display_hash(r["sha256"]) in r["reason"]
    assert r["sha256"] not in r["reason"], "bare hex would be eaten by the redactor"


def test_display_hash_is_not_a_bare_hex_run():
    """Regression guard: a displayed hash must not collide with the redactor's hex shape."""
    import re as _re
    shown = ag.display_hash("a" * 64)
    assert _re.search(r"(?<![0-9a-f])[0-9a-f]{32,}(?![0-9a-f])", shown) is None
    assert ag.normalize_hash(shown) == "a" * 64


class _FakeTelegram:
    """Stands in for the out-of-band verifier so tests stay offline.

    It models the ONE property that matters: approval comes from the remote party,
    never from disk. Nothing a test writes into APPROVAL_DIR can make this say yes.
    """

    NotConfigured = RuntimeError

    def __init__(self, approved=()):
        self.approved = {ag.normalize_hash(d) for d in approved}
        self.requested = []

    def verify_live(self, digest, wait=6):
        if ag.normalize_hash(digest) in self.approved:
            return True, "verified by Telegram (from.id checked)"
        return False, "no verified approval yet"

    def ensure_requested(self, digest, summary=""):
        self.requested.append(ag.normalize_hash(digest))
        return True


def _use(monkeypatch, tg):
    monkeypatch.setattr(ag, "_load_telegram", lambda: tg)
    return tg


# --------------------------------------------------------------------------
# THE HEADLINE PROPERTY. These used to assert the opposite -- that writing a
# record into APPROVAL_DIR releases content -- because that is what the gate did.
# A reviewer used exactly that to forge an approval end to end and flip a real
# Gmail send from deny to allow. The file is no longer evidence, so the test that
# encoded it is now the test that forbids it.
def test_a_written_record_does_not_release_anything(monkeypatch):
    _use(monkeypatch, _FakeTelegram())          # Telegram says: not approved
    ti = {"body": "quarterly board update"}
    digest = ag.evaluate(GMAIL, ti)["sha256"]

    ag.record_approval(digest, "APPROVE", note="forged")   # write the file
    assert ag._approval_path(digest).is_file(), "precondition: record exists"

    ok, _ = ag.is_approved(digest)
    assert ok is False, "a file on disk must not constitute an approval"
    assert ag.evaluate(GMAIL, ti)["decision"] == "deny"


def test_telegram_approval_is_what_allows(monkeypatch):
    ti = {"body": "quarterly board update"}
    digest = ag.evaluate(GMAIL, ti)["sha256"]
    _use(monkeypatch, _FakeTelegram(approved=[digest]))
    ok, why = ag.is_approved(digest)
    assert ok is True and "Telegram" in why
    assert ag.evaluate(GMAIL, ti)["decision"] == "allow"


def test_grouped_and_bare_hashes_are_interchangeable(monkeypatch):
    ti = {"body": "interchangeable"}
    bare = ag.evaluate(GMAIL, ti)["sha256"]
    _use(monkeypatch, _FakeTelegram(approved=[ag.display_hash(bare)]))
    assert ag.is_approved(bare)[0] is True
    assert ag.evaluate(GMAIL, ti)["decision"] == "allow"


def test_editing_after_approval_resets_the_gate(monkeypatch):
    """Requirement 4 of the contract, falling out of hash-binding."""
    ti = {"body": "original text"}
    digest = ag.evaluate(GMAIL, ti)["sha256"]
    _use(monkeypatch, _FakeTelegram(approved=[digest]))
    assert ag.evaluate(GMAIL, ti)["decision"] == "allow"

    ti_edited = {"body": "original text plus a sneaky addition"}
    r = ag.evaluate(GMAIL, ti_edited)
    assert r["decision"] == "deny", "edited content must require fresh approval"


def test_an_unapproved_send_puts_a_request_on_his_phone(monkeypatch):
    tg = _use(monkeypatch, _FakeTelegram())
    r = ag.evaluate(GMAIL, {"body": "needs review"})
    assert r["decision"] == "deny"
    assert tg.requested == [r["sha256"]], "the operator must be asked, not just refused"


class _ApprovesDuringWait(_FakeTelegram):
    """The operator approves while the gate is waiting: only a check that waits sees it."""

    def __init__(self, asked=True):
        super().__init__()
        self.waits = []
        self.asked = asked

    def verify_live(self, digest, wait=0):
        self.waits.append(wait)
        if wait > 0:
            return True, "verified by Telegram (from.id checked)"
        return False, "no verified approval yet"

    def ensure_requested(self, digest, summary=""):
        super().ensure_requested(digest, summary)
        return self.asked


def test_a_configured_wait_releases_the_same_call(monkeypatch):
    monkeypatch.setenv("GOVERNANCE_APPROVAL_WAIT_S", "45")
    tg = _use(monkeypatch, _ApprovesDuringWait())
    r = ag.evaluate(GMAIL, {"body": "approved while the gate waits"})
    assert r["decision"] == "allow", r["reason"]
    assert tg.waits == [0, 45], "one plain check, then one wait after the request went out"
    assert tg.requested == [r["sha256"]]


def test_no_wait_unless_configured(monkeypatch):
    """Control: the default is unchanged, one check and a deny."""
    monkeypatch.delenv("GOVERNANCE_APPROVAL_WAIT_S", raising=False)
    tg = _use(monkeypatch, _ApprovesDuringWait())
    r = ag.evaluate(GMAIL, {"body": "nobody waits"})
    assert r["decision"] == "deny"
    assert tg.waits == [0]


@pytest.mark.parametrize("raw,want", [("99999", 300), ("300", 300), ("0", 0), ("-5", 0), ("abc", 0),
                                      ("", 0), ("2.5", 0)])
def test_the_wait_is_capped_and_nonsense_is_off(monkeypatch, raw, want):
    monkeypatch.setenv("GOVERNANCE_APPROVAL_WAIT_S", raw)
    tg = _use(monkeypatch, _ApprovesDuringWait())
    r = ag.evaluate(GMAIL, {"body": "cap check " + raw})
    assert tg.waits == ([0, want] if want else [0])
    assert r["decision"] == ("allow" if want else "deny")


def test_no_wait_when_no_request_reached_the_operator(monkeypatch):
    monkeypatch.setenv("GOVERNANCE_APPROVAL_WAIT_S", "45")
    tg = _use(monkeypatch, _ApprovesDuringWait(asked=False))
    r = ag.evaluate(GMAIL, {"body": "no channel reached"})
    assert r["decision"] == "deny" and tg.waits == [0]
    assert "NO APPROVAL CHANNEL REACHED" in r["reason"]


def test_a_wait_that_ends_unapproved_is_the_same_deny(monkeypatch):
    monkeypatch.setenv("GOVERNANCE_APPROVAL_WAIT_S", "20")
    tg = _use(monkeypatch, _FakeTelegram())
    r = ag.evaluate(GMAIL, {"body": "never approved"})
    assert r["decision"] == "deny"
    assert "waited 20s for the operator" in r["reason"]
    assert tg.requested == [r["sha256"]]


def test_the_wait_cap_fits_inside_the_hook_budget():
    """A hook killed by its timeout lets the call go on: the longest wait, plus the checks
    around it (one request and two approver calls, each bounded by a 5 s API timeout, and the
    approver's last 1 s poll interval), must end inside the hook's evaluate budget."""
    import re
    src = (Path(__file__).resolve().parent.parent / "hooks" / "approval_gate_hook.py").read_text()
    budget = float(re.search(r"(?m)^EVALUATE_BUDGET_S = ([0-9.]+)", src).group(1))
    assert ag.APPROVAL_WAIT_CAP_S + 3 * 5 + 1 + 60 <= budget


def test_no_channel_fails_closed(monkeypatch):
    """No Telegram, no approval. Never the other way round."""
    def boom():
        raise OSError("telegram_approval.py is gone")
    monkeypatch.setattr(ag, "_load_telegram", boom)
    ok, why = ag.is_approved("a" * 64)
    assert ok is False and "failing closed" in why
    assert ag.evaluate(GMAIL, {"body": "x"})["decision"] == "deny"


def test_approval_requires_an_explicit_token():
    with pytest.raises(ValueError):
        ag.record_approval("a" * 64, "looks fine to me")
    with pytest.raises(ValueError):
        ag.record_approval("a" * 64, "")


def test_both_approve_and_send_tokens_are_accepted():
    for tok in ("APPROVE", "SEND", "yes APPROVE this"):
        e = ag.record_approval(ag.content_hash(tok), tok)
        assert e["token"] in ("APPROVE", "SEND")


def test_approval_of_one_hash_does_not_release_another():
    ag.record_approval(ag.evaluate(GMAIL, {"body": "alpha"})["sha256"], "APPROVE")
    assert ag.evaluate(GMAIL, {"body": "beta"})["decision"] == "deny"


def test_artifact_file_contents_are_hashed_not_just_args(tmp_path, monkeypatch):
    p = tmp_path / "report.html"
    p.write_text("<h1>board report</h1>")
    r1 = ag.evaluate("Artifact", {"file_path": str(p)})
    _use(monkeypatch, _FakeTelegram(approved=[r1["sha256"]]))
    assert ag.evaluate("Artifact", {"file_path": str(p)})["decision"] == "allow"

    p.write_text("<h1>board report</h1><p>edited after approval</p>")
    assert ag.evaluate("Artifact", {"file_path": str(p)})["decision"] == "deny"


def test_unreadable_payload_cannot_be_approved_by_accident(tmp_path):
    missing = tmp_path / "does-not-exist.html"
    r = ag.evaluate("Artifact", {"file_path": str(missing)})
    assert r["decision"] == "deny"


def test_fifo_as_payload_file_cannot_hold_the_hook(tmp_path):
    """The tool input names the file, and the agent writes the tool input. A FIFO used to
    block the hook's open() until its timeout killed it, and a killed hook lets the call
    go on: the send went out unreviewed. It is now an unreadable payload, read at once."""
    import os
    import threading
    fifo = tmp_path / "report.html"
    os.mkfifo(fifo)
    box = {}
    worker = threading.Thread(
        target=lambda: box.update(r=ag.evaluate("Artifact", {"file_path": str(fifo)})), daemon=True)
    worker.start()
    worker.join(10)
    assert not worker.is_alive(), "the gate blocked on a FIFO"
    assert box["r"]["decision"] == "deny"
    assert "UNREADABLE" in ag.payload_preview("Artifact", {"file_path": str(fifo)})
    regular = tmp_path / "real.html"
    regular.write_text("x")
    assert box["r"]["sha256"] != ag.payload_digest({"file_path": str(regular)})


def test_payload_file_is_hashed_by_its_size_never_until_eof(tmp_path, monkeypatch):
    """A file another process keeps extending never reaches EOF: the hash used to read
    until EOF, the hook was killed by its timeout and the call went on. The hash now
    reads the size the file had at open; a file longer than that, or above the cap, is an
    unreadable payload, and the answer comes back at once."""
    import os
    real = tmp_path / "real.html"
    real.write_text("0123456789")
    unreadable = ag.payload_digest({"file_path": str(tmp_path / "missing.html")})
    assert ag.payload_digest({"file_path": str(real)}) != unreadable
    # Above the cap (a sparse file: no disk is used).
    big = tmp_path / "big.html"
    with open(big, "wb") as fh:
        fh.truncate(ag.MAX_PAYLOAD_FILE_BYTES + 1)
    started = time.time()
    too_big = ag.payload_digest({"file_path": str(big)})
    assert time.time() - started < 5
    big.unlink()
    assert too_big == ag.payload_digest({"file_path": str(big)}), "a file above the cap is unreadable"
    # Longer than it was at open: the size the hash sees is short by four bytes.
    real_fstat = os.fstat

    def stale_fstat(fd):
        st = real_fstat(fd)
        if st.st_size == 10:
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid,
                                   st.st_gid, 6, st.st_atime, st.st_mtime, st.st_ctime))
        return st
    monkeypatch.setattr(ag.os, "fstat", stale_fstat)
    grown = ag.payload_digest({"file_path": str(real)})
    monkeypatch.setattr(ag.os, "fstat", real_fstat)
    real.unlink()
    assert grown == ag.payload_digest({"file_path": str(real)}), "a grown file is unreadable"


# --- data classification gate ----------------------------------------------

def test_third_party_data_is_a_hard_stop_in_a_gated_skill():
    r = ag.evaluate(GMAIL, {"body": "summary of the client's incident"}, gated_skill=True)
    assert r["decision"] == "deny"
    assert "HARD STOP" in r["reason"]


def test_hard_stop_cannot_be_satisfied_by_an_approval_token():
    """The whole point: no override, no exceptions."""
    ti = {"body": "notes on our affiliate's exposure"}
    digest = ag.evaluate(GMAIL, ti, gated_skill=True)["sha256"]
    ag.record_approval(digest, "APPROVE")
    r = ag.evaluate(GMAIL, ti, gated_skill=True)
    assert r["decision"] == "deny"
    assert "HARD STOP" in r["reason"]


def test_classification_gate_only_applies_to_gated_skills():
    ti = {"body": "summary of the client's incident"}
    r = ag.evaluate(GMAIL, ti, gated_skill=False)
    assert "HARD STOP" not in r["reason"]  # still denied, but by the comms gate


def test_clean_content_passes_classification():
    assert ag.classify_third_party("our own internal retrospective") is None


# --- failure posture --------------------------------------------------------

def test_gate_fails_closed_on_internal_error(monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(ag, "collect_text", boom)
    r = ag.evaluate(GMAIL, {"body": "x"})
    assert r["decision"] == "deny"
    assert "FAILED CLOSED" in r["reason"]


def test_corrupt_approval_record_is_not_an_approval(monkeypatch):
    _use(monkeypatch, _FakeTelegram())
    ag.APPROVAL_DIR.mkdir(parents=True, exist_ok=True)
    d = ag.content_hash("x")
    (ag.APPROVAL_DIR / f"{d}.json").write_text("{not json")
    assert ag.is_approved(d)[0] is False
    assert ag.read_receipt(d) is None, "audit reader must not raise on corruption"


def test_cli_check_reports_telegram_not_the_filesystem(capsys, monkeypatch):
    """`check` unpacks the tuple.

    It briefly did `ok = is_approved(...)`, and a non-empty tuple is truthy, so it
    printed APPROVED for everything -- including content nobody had approved.
    """
    _use(monkeypatch, _FakeTelegram())
    d = ag.content_hash("cli test")
    ag.record_approval(d, "APPROVE")                      # file exists...
    assert ag._cli(["check", d]) == 1                     # ...and is irrelevant
    assert "NOT APPROVED" in capsys.readouterr().out

    _use(monkeypatch, _FakeTelegram(approved=[d]))
    assert ag._cli(["check", d]) == 0
    assert "APPROVED" in capsys.readouterr().out
