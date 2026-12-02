"""A uid with no password-database entry falls back instead of crashing.

Containers run with `docker --user <uid>` and CI sandboxes start processes whose uid is not
in /etc/passwd, so `pwd.getpwuid(os.getuid())` raises KeyError. Code Hardener scan
2026-11-16 (scanner-failures RESULT.md section 2e): scripts/verified_run.py raised
"KeyError: getpwuid(): uid not found: 20016" at import, and every module that looked up its
own account failed the same way.

Each case patches pwd.getpwuid to raise KeyError, with $HOME and the user-name variables
either pointing at a decoy or removed, and asserts the fallback. The governance modules
take the home from the password database only (spec §16 H-3: $HOME is never read), so the
decoy must never appear. Each has a control with the entry present, where the behaviour is
the one before the fix.
"""
import importlib.util
import os
import pwd
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CI = ROOT / "change_impact"
CI_TESTS = CI / "tests"
SCRIPTS = ROOT / "scripts"
NAME_VARS = ("LOGNAME", "USER", "LNAME", "USERNAME")
DECOY = "zzdecoyaccount"
REAL = pwd.getpwuid(os.getuid())


def _no_entry(uid):
    raise KeyError("getpwuid(): uid not found: %d" % uid)


@pytest.fixture
def fresh_modules(monkeypatch):
    """sys.path and sys.modules as they were once the test ends (the modules under test are
    loaded under fresh names and import their siblings by plain name)."""
    before = set(sys.modules)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.delenv("CHANGE_IMPACT_TEST_HOME", raising=False)
    yield
    for name in set(sys.modules) - before:
        del sys.modules[name]


@pytest.fixture(params=["decoy-env", "no-env"])
def no_passwd(request, monkeypatch, tmp_path, fresh_modules):
    """No passwd entry for this uid; $HOME and the user-name variables name a decoy that
    exists, or are unset."""
    monkeypatch.setattr(pwd, "getpwuid", _no_entry)
    decoy_home = tmp_path / DECOY
    if request.param == "decoy-env":
        decoy_home.mkdir()
        monkeypatch.setenv("HOME", str(decoy_home))
        for k in NAME_VARS:
            monkeypatch.setenv(k, DECOY)
    else:
        monkeypatch.delenv("HOME", raising=False)
        for k in NAME_VARS:
            monkeypatch.delenv(k, raising=False)
    return str(decoy_home)


def _load(path, *, add_dir=None):
    if add_dir is not None:
        sys.path.insert(0, str(add_dir))
    name = "_nopw_%s_%s" % (Path(path).stem.replace("-", "_"), os.urandom(4).hex())
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------- scripts/verified_run.py

def test_verified_run_imports_and_refuses_without_entry(no_passwd, capsys):
    V = _load(SCRIPTS / "verified_run.py")
    assert V.GOVROOT is None
    with pytest.raises(SystemExit) as exc:
        V.main(["/usr/bin/python3", os.path.join(no_passwd, ".claude", "scripts", "governance", "g.py")])
    assert exc.value.code == 2  # blocks the hook, never runs it
    err = capsys.readouterr().err
    assert "uid %d has no password-database entry" % os.getuid() in err
    assert DECOY not in err


def test_verified_run_control_entry_present(fresh_modules, capsys):
    V = _load(SCRIPTS / "verified_run.py")
    assert V.GOVROOT == os.path.join(REAL.pw_dir, ".claude", "scripts", "governance")
    with pytest.raises(SystemExit) as exc:
        V.main(["/usr/bin/python3", "/tmp/elsewhere.py"])
    assert exc.value.code == 2
    assert "/tmp/elsewhere.py is outside %s" % V.GOVROOT in capsys.readouterr().err


# --------------------------------------------------------------------------- change_impact gate

def test_gate_home_falls_back_to_test_mode(no_passwd):
    G = _load(CI / "change_impact_gate.py", add_dir=CI)
    assert G._pw_home() == "/nonexistent"
    assert G.compute_test_mode(G.GATE_FILE, G._pw_home()) is True
    ctx = G.make_context(G.compute_test_mode(G.GATE_FILE, G._pw_home()), env=dict(os.environ))
    assert ctx.home.startswith(os.path.join(tempfile.gettempdir(), "change-impact-isolated-%d-" % os.getuid()))
    prod = G.make_context(test_mode=False, env=dict(os.environ))
    assert prod.home == "/nonexistent" and prod.require_root
    assert G.isolation_guard(ctx.home) == ctx.home


def test_gate_home_control_entry_present(fresh_modules, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    G = _load(CI / "change_impact_gate.py", add_dir=CI)
    assert G._pw_home() == REAL.pw_dir
    assert G.make_context(test_mode=False, env={"HOME": str(tmp_path)}).home == REAL.pw_dir


# --------------------------------------------------------------------------- impact_ledger

def test_ledger_imports_with_isolated_home_and_no_env_name(no_passwd):
    L = _load(CI / "impact_ledger.py", add_dir=CI)
    assert L.pw_home() == "/nonexistent"
    assert L.TEST_MODE is True
    assert L.HOME_DIR.startswith(os.path.join(tempfile.gettempdir(), "change-impact-isolated-%d-" % os.getuid()))
    assert L.resolve_home(test_mode=False, env=dict(os.environ)) == "/nonexistent"
    assert L._pw_name() == ""
    assert DECOY not in L._GENERIC_IDENTS
    assert DECOY in L.target_idents("file:local:/srv/%s/app.conf" % DECOY)


def test_ledger_control_entry_present(fresh_modules, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    L = _load(CI / "impact_ledger.py", add_dir=CI)
    assert L.pw_home() == REAL.pw_dir
    assert L.resolve_home(test_mode=False, env={"HOME": str(tmp_path)}) == REAL.pw_dir
    assert L._pw_name() == REAL.pw_name.lower()
    assert REAL.pw_name.lower() in L._GENERIC_IDENTS


# --------------------------------------------------------------------------- classifier

def test_classifier_imports_with_fallback_home(no_passwd):
    C = _load(CI / "change_impact_classifier.py", add_dir=CI)
    assert C.HOME_DIR == "/nonexistent"
    assert C.resolve_path("~/.ssh/authorized_keys") == "/nonexistent/.ssh/authorized_keys"


def test_classifier_control_entry_present(fresh_modules, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    C = _load(CI / "change_impact_classifier.py", add_dir=CI)
    assert C.HOME_DIR == REAL.pw_dir


# --------------------------------------------------------------------------- smoke

def test_smoke_home_falls_back(no_passwd):
    S = _load(CI / "smoke.py", add_dir=CI)
    assert S.pw_home() == "/nonexistent"


def test_smoke_control_entry_present(fresh_modules, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    assert _load(CI / "smoke.py", add_dir=CI).pw_home() == REAL.pw_dir


# --------------------------------------------------------------------------- shadow_replay

def test_shadow_replay_asks_for_projects_dir(no_passwd, tmp_path, capsys):
    R = _load(CI / "shadow_replay.py", add_dir=CI)
    assert R.main(["--out", str(tmp_path / "out")]) == 2
    err = capsys.readouterr().err
    assert "uid %d has no password-database entry; pass --projects-dir" % os.getuid() in err
    assert not (tmp_path / "out").exists()


def test_shadow_replay_control_default_from_passwd(fresh_modules, monkeypatch, tmp_path, capsys):
    R = _load(CI / "shadow_replay.py", add_dir=CI)
    fake = pwd.struct_passwd((REAL.pw_name, "*", REAL.pw_uid, REAL.pw_gid, "", str(tmp_path), "/bin/sh"))
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: fake)
    assert R.main(["--out", str(tmp_path / "out")]) == 2
    assert "shadow_replay: projects dir not found" in capsys.readouterr().err


# --------------------------------------------------------------------------- guards/web_approval.py
# Already wrapped before this fix (except Exception); these prove it. Its config paths come
# from Path.home(), which reads $HOME first, so $HOME is set here (a container run with
# --user <uid> gets HOME=/).

def test_web_approval_requester_without_entry(monkeypatch, tmp_path, fresh_modules):
    monkeypatch.setattr(pwd, "getpwuid", _no_entry)
    monkeypatch.setenv("HOME", str(tmp_path))
    for k in NAME_VARS:
        monkeypatch.setenv(k, DECOY)
    W = _load(ROOT / "guards" / "web_approval.py")
    uid, gids = W._ids()
    assert uid == os.geteuid() and os.getegid() in gids
    assert W._requester_name(os.getuid()) == str(os.getuid())


def test_web_approval_control_entry_present(fresh_modules):
    W = _load(ROOT / "guards" / "web_approval.py")
    assert W._requester_name(os.getuid()) == REAL.pw_name


# --------------------------------------------------------------------------- test support

def test_test_support_without_entry(no_passwd):
    H = _load(CI_TESTS / "_harness.py", add_dir=CI_TESTS)
    assert H.pw_home() == "/nonexistent"
    assert H.SKIP_FORBIDDEN_UID == -1
    host = _load(CI_TESTS / "_host.py", add_dir=CI_TESTS)
    sys.modules["_harness"] = H
    with pytest.raises(H.SkipCase, match="no password-database entry"):
        host.require_configured_account("probe")
    iso = _load(CI_TESTS / "test_test_isolation.py", add_dir=CI_TESTS)
    assert iso.REAL_HOME == "/nonexistent"
    for rel in ("test_vendor_gates.py", "test_harden_gate_supersede.py"):
        mod = _load(SCRIPTS / "tests" / rel, add_dir=SCRIPTS / "tests")
        assert mod._PW_HOME == "/nonexistent", rel


def test_test_support_control_entry_present(fresh_modules):
    H = _load(CI_TESTS / "_harness.py", add_dir=CI_TESTS)
    assert H.pw_home() == REAL.pw_dir
    assert _load(CI_TESTS / "test_test_isolation.py", add_dir=CI_TESTS).REAL_HOME == REAL.pw_dir
    for rel in ("test_vendor_gates.py", "test_harden_gate_supersede.py"):
        assert _load(SCRIPTS / "tests" / rel, add_dir=SCRIPTS / "tests")._PW_HOME == REAL.pw_dir, rel
