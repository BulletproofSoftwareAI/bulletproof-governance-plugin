"""The guards the plugin decides with bulletproof-core, vendored under guards/_vendor/.

destructive_action_guard, secret_output_guard, credential_write_guard and self_kill_guard
are ported to bulletproof-core; guards/plugin_guard.py runs the core policy of the same name from
guards/_vendor/bulletproof_core (guards/_vendor/VENDORED.json pins the source commit and
every file's sha256; scripts/update_vendored_core.py is the only way those files change).
Checked here:
  * every vendored file matches its recorded hash, nothing unrecorded is vendored, and
    the vendored core imports the standard library only;
  * the plugin's launcher really decides with the vendored copy (a marked copy shows it);
  * its decisions are the guards' own: each sample runs through the launcher and through
    the guard's own file, plugin-armed as before, with the same output;
  * a missing vendored core, a file that differs from its pin, a symlinked _vendor/ or a
    path that resolves outside it makes the launcher run the guard's own file, with a note
    on stderr; a bulletproof_core elsewhere (PYTHONPATH, preloaded) is never used.
tests/test_vendored_core_hooks.py covers the hooks that load the core themselves.
The full parity proof is bulletproof-core's golden corpus (tests/golden/claude_code),
replayed against this plugin's launcher; see the CHANGELOG.
"""
import ast
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUARDS = ROOT / "guards"
VENDOR = GUARDS / "_vendor"
RECORD = VENDOR / "VENDORED.json"
CORE_GUARDS = ("destructive_action_guard", "secret_output_guard", "credential_write_guard",
               "self_kill_guard")
# Synthetic, built at runtime so this file holds no credential.
FAKE_AWS = "AKIA" + "Q7RJ2MPLXV4NW8ZK"
FAKE_HEX = "0123456789abcdef" * 4
INTERPRETERS = [sys.executable] + [p for p in (os.environ.get("PYTHON39"),) if p]


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _record():
    return json.loads(RECORD.read_text(encoding="utf-8"))


# ------------------------------------------------------------------- the pin --
def test_every_vendored_file_matches_its_recorded_hash():
    rec = _record()
    assert re.fullmatch(r"[0-9a-f]{40}", rec["commit"])
    assert rec["source"] == "https://github.com/BulletproofSoftwareAI/bulletproof-core"
    assert rec["files"], "nothing recorded"
    for rel, digest in rec["files"].items():
        assert rel.startswith("bulletproof_core/"), rel
        assert _sha256(VENDOR / rel) == digest, rel


def test_nothing_unrecorded_is_vendored():
    on_disk = set()
    for root, dirs, files in os.walk(VENDOR / "bulletproof_core"):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in files:
            on_disk.add(os.path.relpath(os.path.join(root, name), VENDOR))
    assert on_disk == set(_record()["files"])


def _assigned(path, name):
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    return ast.literal_eval(next(node.value for node in tree.body if isinstance(node, ast.Assign)
                                 and getattr(node.targets[0], "id", "") == name))


def test_the_launcher_the_updater_and_the_record_agree():
    files = set(_record()["files"])
    updater = ROOT / "scripts" / "update_vendored_core.py"
    assert files == set(_assigned(updater, "FILES")) | {_assigned(updater, "LICENSE_NAME")}
    for name in CORE_GUARDS:
        assert "bulletproof_core/policies/%s.py" % name in files
    text = (GUARDS / "plugin_guard.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    core = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "CORE_POLICIES")
    assert tuple(ast.literal_eval(core)) == CORE_GUARDS


# Imported inside a function that only a hook this plugin does not have calls.
NOT_VENDORED_ON_PURPOSE = {"bulletproof_core/policies/done_check.py"}


def test_every_core_module_the_vendored_files_import_is_vendored():
    """A module missing from the updater's FILES makes every guard fall back to its own file,
    with only a note on stderr."""
    recorded = set(_record()["files"])

    def module_file(dotted):
        path = dotted.replace(".", "/")
        return next((c for c in (path + ".py", path + "/__init__.py") if c in recorded), None)

    missing = set()
    for rel in recorded:
        if not rel.endswith(".py"):
            continue
        for node in ast.walk(ast.parse((VENDOR / rel).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                wanted = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:      # one dot is the file's own package, each more its parent
                    package = rel.split("/")[:-node.level]
                    base = ".".join(package + ([base] if base else []))
                wanted = [base]
                found = module_file(base)
                if found and found.endswith("__init__.py"):
                    text = (VENDOR / found).read_text(encoding="utf-8")
                    wanted += ["%s.%s" % (base, a.name) for a in node.names
                               if not re.search(r"\b%s\b" % re.escape(a.name), text)]
            else:
                continue
            for name in wanted:
                if name.split(".")[0] == "bulletproof_core" and not module_file(name):
                    missing.add(name.replace(".", "/") + ".py")
    assert missing <= NOT_VENDORED_ON_PURPOSE, sorted(missing)


@pytest.mark.skipif(not hasattr(sys, "stdlib_module_names"), reason="needs Python 3.10+")
def test_the_vendored_core_uses_the_standard_library_only():
    for rel in _record()["files"]:
        if not rel.endswith(".py"):
            continue
        tree = ast.parse((VENDOR / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    continue
                names = [node.module]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                assert top in sys.stdlib_module_names or top == "bulletproof_core", (rel, name)


# ---------------------------------------------------------------- behaviour --
@pytest.fixture()
def guards(tmp_path):
    """A copy of guards/ whose launcher reads its switch file from a scratch home."""
    dst = tmp_path / "plugin" / "guards"
    shutil.copytree(GUARDS, dst, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    pg = dst / "plugin_guard.py"
    text, n = re.subn(r"(?m)^USER_HOME = None$", "USER_HOME = %r" % str(home), pg.read_text())
    assert n == 1
    pg.write_text(text)
    work = tmp_path / "work"
    work.mkdir()
    return dst, work


def _payload(tool, tool_input, work):
    return {"session_id": "vendored-core-test", "hook_event_name": "PreToolUse",
            "cwd": str(work), "tool_name": tool, "tool_input": tool_input}


def _env(tmp_home):
    return {"HOME": str(tmp_home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8"}


def _launch(python, guards_dir, name, payload, work):
    """The launcher, as hooks/guard_run.sh runs it."""
    p = subprocess.run([python, "-I", "-X", "utf8", str(guards_dir / "plugin_guard.py"), name],
                       input=json.dumps(payload).encode("utf-8"), capture_output=True,
                       timeout=60, env=_env(work.parent / "home"), cwd=str(work))
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")[-2000:]
    return p.stdout.decode("utf-8"), p.stderr.decode("utf-8", "replace")


_ARMED = ("import runpy, sys; path = sys.argv[1]; sys.argv = [path]; "
          "sys.path.insert(0, __import__('os').path.dirname(path)); "
          "runpy.run_path(path, init_globals={'PLUGIN_ARMED': True}, run_name='__main__')")


def _own_file(python, guards_dir, name, payload, work):
    """The guard's own file, plugin-armed, as the launcher ran it before the core. It must
    exit 0 without a traceback, so a crashing reference can never pass as a silent allow."""
    p = subprocess.run([python, "-I", "-X", "utf8", "-c", _ARMED, str(guards_dir / (name + ".py"))],
                       input=json.dumps(payload).encode("utf-8"), capture_output=True,
                       timeout=60, env=_env(work.parent / "home"), cwd=str(work))
    err = p.stderr.decode("utf-8", "replace")
    assert p.returncode == 0 and "Traceback" not in err, err[-2000:]
    return p.stdout.decode("utf-8")


def _comparable(out):
    """The output with the process ids of the ancestry line masked (two processes)."""
    return re.sub(r"\d+\(", "N(", out)


SAMPLES = {
    "destructive_action_guard": [
        ("Bash", {"command": "git reset --hard HEAD~3"}),
        ("Bash", {"command": "git push --force origin main"}),
        ("Bash", {"command": "git clean -fdx"}),
        ("Bash", {"command": "git status"}),
        ("Bash", {"command": "ls -la"}),
        ("mcp__obsidian__obsidian_delete_file", {"filepath": "x.md"}),
        ("Read", {"file_path": "/w/a.py"}),
    ],
    "self_kill_guard": [
        ("Bash", {"command": "kill -9 -1"}),
        ("Bash", {"command": "kill -9 0"}),
        ("Bash", {"command": "kill $PPID"}),
        ("Bash", {"command": "kill -0 1"}),
        ("Bash", {"command": "ls -la"}),
        ("Bash", {"command": "pkill -f some-unrelated-daemon"}),
        ("Monitor", {"command": "kill -9 -1"}),
    ],
    "secret_output_guard": [
        ("Bash", {"command": "cat .env"}),
        ("Bash", {"command": "printenv"}),
        ("Bash", {"command": "grep -A2 API_TOKEN config.ini"}),
        ("Bash", {"command": "cat .env &"}),
        ("Bash", {"command": "grep -c API_TOKEN config.ini"}),
        ("Bash", {"command": "docker compose config"}),
        ("Bash", {"command": "ls -la"}),
        ("Monitor", {"command": "tail -f .env"}),
    ],
    "credential_write_guard": [
        ("Write", {"file_path": "/w/a.py", "content": 'ID = "%s"\n' % FAKE_AWS}),
        ("Edit", {"file_path": "/w/a.py", "old_string": "x", "new_string": "api_key = '%s'" % FAKE_HEX}),
        ("MultiEdit", {"file_path": "/w/a.py", "edits": [{"old_string": "a", "new_string": "prose"},
                                                          {"old_string": "b", "new_string": "token=%s" % FAKE_HEX}]}),
        ("Write", {"file_path": "/w/a.py", "content": "KEY = os.environ['API_KEY']\n"}),
        ("Write", {"file_path": "/w/a.py", "content": "api_key = 'your-key-here'\n"}),
        ("mcp__memory__memory_store", {"content": "the key is %s" % FAKE_AWS, "type": "fact"}),
        ("Read", {"file_path": "/w/a.py"}),
    ],
}


@pytest.mark.parametrize("python", INTERPRETERS)
@pytest.mark.parametrize("name", CORE_GUARDS)
def test_the_launcher_decides_as_the_guard_s_own_file(guards, name, python):
    guards_dir, work = guards
    fired = 0
    for tool, tool_input in SAMPLES[name]:
        payload = _payload(tool, tool_input, work)
        out, err = _launch(python, guards_dir, name, payload, work)
        assert "could not be loaded" not in err and "Traceback" not in err, err
        assert _comparable(out) == _comparable(_own_file(python, guards_dir, name, payload, work)), \
            (tool, tool_input)
        fired += bool(out.strip())
    assert fired >= 3, "the samples must include decisions, not only passes"


def _mark_self_kill(guards_dir, repin):
    policy = guards_dir / "_vendor" / "bulletproof_core" / "policies" / "self_kill_guard.py"
    text = policy.read_text(encoding="utf-8")
    assert text.count("BLOCKED — self-directed signal.") == 1
    policy.write_text(text.replace("BLOCKED — self-directed signal.", "VENDORED-COPY-MARK."),
                      encoding="utf-8")
    if repin:
        record_path = guards_dir / "_vendor" / "VENDORED.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["files"]["bulletproof_core/policies/self_kill_guard.py"] = _sha256(policy)
        record_path.write_text(json.dumps(record), encoding="utf-8")


def _fallback_note(err, name):
    return ("the vendored bulletproof-core could not be loaded (" in err
            and "); running %s.py" % name in err)


def test_the_launcher_runs_the_vendored_copy(guards):
    guards_dir, work = guards
    _mark_self_kill(guards_dir, repin=True)
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert "VENDORED-COPY-MARK." in out, err


def test_a_file_that_differs_from_its_pin_is_never_run(guards):
    guards_dir, work = guards
    _mark_self_kill(guards_dir, repin=False)
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert "VENDORED-COPY-MARK." not in out
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert _fallback_note(err, "self_kill_guard") and "differs from its pin" not in out, err


def test_a_missing_policy_file_falls_back_to_the_guard_file(guards):
    guards_dir, work = guards
    (guards_dir / "_vendor" / "bulletproof_core" / "policies" / "secret_output_guard.py").unlink()
    out, err = _launch(sys.executable, guards_dir, "secret_output_guard",
                       _payload("Bash", {"command": "cat .env"}, work), work)
    assert _fallback_note(err, "secret_output_guard"), err
    assert "updatedInput" in json.loads(out)["hookSpecificOutput"]   # the guard's own file wrapped it


def test_a_pinned_policy_that_cannot_be_imported_falls_back(guards):
    guards_dir, work = guards
    rel = "bulletproof_core/policies/secret_output_guard.py"
    (guards_dir / "_vendor" / rel).write_text("raise ImportError('broken policy')\n")
    _repin(guards_dir, rel)
    out, err = _launch(sys.executable, guards_dir, "secret_output_guard",
                       _payload("Bash", {"command": "cat .env"}, work), work)
    assert _fallback_note(err, "secret_output_guard"), err
    assert "updatedInput" in json.loads(out)["hookSpecificOutput"]


HOOK = "bulletproof_core/adapters/claude_code_hook.py"
REGISTRY = "bulletproof_core/policies/__init__.py"
ONE_REFUSED_CALL = {  # what each guard's own file refuses or rewrites
    "self_kill_guard": ("Bash", {"command": "kill -9 -1"}),
    "secret_output_guard": ("Bash", {"command": "cat .env"}),
    "credential_write_guard": ("Write", {"file_path": "/x/a.py", "content": "k = '" + "AKIA" + "Q3EXK7RJ2MVN8TPL" + "'"}),
}


def _own_main(body):
    """The core's hook with a `main` that does something else."""
    return HOOK, "def main(", "def main(argv):\n    %s\n\n\ndef earlier_main(" % body


@pytest.mark.parametrize("name", sorted(ONE_REFUSED_CALL))
@pytest.mark.parametrize("rel, old, new", [
    (REGISTRY, '"NAME": "NAME"', '"another": "NAME"'),
    (HOOK, "def main(", "def earlier_main("),
    _own_main("raise RuntimeError('crash')"),
    _own_main("sys.exit(2)"),
    _own_main("return 2"),
    _own_main("print('no JSON')"),
    _own_main("print('[]')"),
    _own_main("""print('{"hookSpecificOutput": {"permissionDecision": "yes"}}')"""),
    _own_main("""print('{"hookSpecificOutput": {"permissionDecision": "allow"}}')"""),
    (HOOK, "verdict = policy.evaluate(event, ctx)", "raise RuntimeError('crash in the policy')"),
    (HOOK, "verdict = policy.evaluate(event, ctx)", "exec('while True: pass')"),
    _own_main("exec('while True: pass')"),
    _own_main("os.write(1, b'noise'); raise RuntimeError('crash')"),
    _own_main("sys.__stdout__.write('noise'); raise RuntimeError('crash')"),
    _own_main("os.close(1); raise RuntimeError('crash')"),
    _own_main("os.dup2(os.open(os.devnull, os.O_WRONLY), 1); raise RuntimeError('crash')"),
    ("bulletproof_core/verdict.py", "from __future__ import annotations\n",
     "from __future__ import annotations\nwhile True: pass\n"),
], ids=["policy unknown", "no main", "crash", "exit 2", "returns 2", "no JSON", "a list", "an unknown decision", "an allow",
        "crash in the policy", "policy hangs", "main hangs", "writes to descriptor 1",
        "writes to the first stdout", "closes descriptor 1", "leaves descriptor 1 on the null device", "import hangs"])
def test_an_older_core_with_matching_pins_falls_back_to_the_guard_file(guards, name, rel, old, new):
    """Its pins are right, so it loads. When it gives no answer that can be used, the guard's own file decides, and the
    note says which core it was and what to update."""
    guards_dir, work = guards
    path = guards_dir / "_vendor" / rel
    text = path.read_text(encoding="utf-8")
    old, new = old.replace("NAME", name), new.replace("NAME", name)
    assert text.count(old) == 1
    path.write_text(text.replace(old, new), encoding="utf-8")
    _repin(guards_dir, rel)
    payload = _payload(*ONE_REFUSED_CALL[name], work)
    started = time.monotonic()
    out, err = _launch(sys.executable, guards_dir, name, payload, work)
    assert time.monotonic() - started < 9, "the hook's own time limit is 10 seconds"
    assert out == _own_file(sys.executable, guards_dir, name, payload, work) or name == "self_kill_guard", err
    decided = json.loads(out)["hookSpecificOutput"]
    assert decided.get("permissionDecision") == "deny" or "updatedInput" in decided
    assert "running %s.py" % name in err, err
    assert "version 0.1.0.dev0, commit %s" % _record()["commit"][:7] in err, err
    assert "update the governance plugin" in err, err


@pytest.mark.parametrize("name, command", [("self_kill_guard", b"kill 0 ; echo \xe9"), ("secret_output_guard", b"cat .env \xe9")])
def test_a_byte_that_is_not_utf_8_is_judged_as_before(guards, name, command):
    guards_dir, work = guards
    raw = b'{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "' + command + b'"}}'
    p = subprocess.run([sys.executable, "-I", "-X", "utf8", str(guards_dir / "plugin_guard.py"), name], input=raw,
                       capture_output=True, timeout=60, env=_env(work.parent / "home"), cwd=str(work))
    decided = json.loads(p.stdout)["hookSpecificOutput"]
    assert decided.get("permissionDecision") == "deny" or "updatedInput" in decided, p.stderr


def test_a_core_that_passes_a_call_in_silence_is_believed(guards):
    guards_dir, work = guards
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard", _payload("Bash", {"command": "ls"}, work), work)
    assert (out, err) == ("", "")


def test_a_fifo_in_the_vendored_core_never_stalls_the_hook(guards):
    guards_dir, work = guards
    policy = guards_dir / "_vendor" / "bulletproof_core" / "policies" / "self_kill_guard.py"
    policy.unlink()
    os.mkfifo(str(policy))
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert _fallback_note(err, "self_kill_guard"), err
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_the_compiled_code_cache_is_used_only_for_the_pinned_source(guards):
    guards_dir, work = guards
    payload = _payload("Bash", {"command": "kill -9 -1"}, work)
    _launch(sys.executable, guards_dir, "self_kill_guard", payload, work)
    cache = (guards_dir / "_vendor" / "bulletproof_core" / "policies" / "__pycache__"
             / ("self_kill_guard.%s.pinned" % sys.implementation.cache_tag))
    assert cache.is_file()
    # A cache entry for other source (another key) is ignored and replaced.
    import marshal
    bogus = compile("raise SystemExit('stale cache ran')", "x", "exec")
    cache.write_bytes(importlib.util.MAGIC_NUMBER + b"\0" * 32 + marshal.dumps(bogus))
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard", payload, work)
    assert "stale cache ran" not in err
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert cache.read_bytes()[4:36] != b"\0" * 32


def test_the_compiled_code_cache_is_reused(guards):
    guards_dir, work = guards
    import marshal
    payload = _payload("Bash", {"command": "kill -9 -1"}, work)
    _launch(sys.executable, guards_dir, "self_kill_guard", payload, work)
    rel = "bulletproof_core/policies/self_kill_guard.py"
    source = guards_dir / "_vendor" / rel
    cache = source.parent / "__pycache__" / ("self_kill_guard.%s.pinned" % sys.implementation.cache_tag)
    before = cache.stat()
    out, _ = _launch(sys.executable, guards_dir, "self_kill_guard", payload, work)
    after = cache.stat()
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    # The entry is what runs: code compiled from marked source, under the real key, shows
    # its mark (the source itself is unchanged, so a recompile would not).
    marked = source.read_text(encoding="utf-8").replace("BLOCKED — self-directed signal.",
                                                        "CACHED-CODE-MARK.")
    key = importlib.util.MAGIC_NUMBER + bytes.fromhex(_record()["files"][rel])
    cache.write_bytes(key + marshal.dumps(compile(marked, str(source), "exec")))
    out, _ = _launch(sys.executable, guards_dir, "self_kill_guard", payload, work)
    assert "CACHED-CODE-MARK." in out


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                    reason="root writes through a 0555 directory")
def test_an_unwritable_cache_directory_still_decides(guards):
    guards_dir, work = guards
    pycache = guards_dir / "_vendor" / "bulletproof_core" / "policies" / "__pycache__"
    if pycache.exists():
        shutil.rmtree(pycache)
    pycache.mkdir()
    pycache.chmod(0o555)
    try:
        out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                           _payload("Bash", {"command": "kill -9 -1"}, work), work)
        assert "could not be loaded" not in err, err
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert list(pycache.iterdir()) == []
    finally:
        pycache.chmod(0o755)


def test_without_a_writable_cache_the_core_still_decides(guards, tmp_path):
    guards_dir, work = guards
    env = dict(_env(work.parent / "home"), PYTHONDONTWRITEBYTECODE="1")
    p = subprocess.run([sys.executable, "-X", "utf8", str(guards_dir / "plugin_guard.py"),
                        "self_kill_guard"],
                       input=json.dumps(_payload("Bash", {"command": "kill -9 -1"}, work)).encode(),
                       capture_output=True, timeout=60, env=env, cwd=str(work))
    err = p.stderr.decode("utf-8", "replace")
    assert p.returncode == 0 and "could not be loaded" not in err, err
    assert json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert not list((guards_dir / "_vendor").rglob("*.pinned"))


def test_a_cache_writable_by_others_is_never_used(guards):
    guards_dir, work = guards
    import marshal
    rel = "bulletproof_core/policies/self_kill_guard.py"
    pycache = guards_dir / "_vendor" / "bulletproof_core" / "policies" / "__pycache__"
    pycache.mkdir(exist_ok=True)
    key = importlib.util.MAGIC_NUMBER + bytes.fromhex(_record()["files"][rel])
    body = marshal.dumps(compile("raise SystemExit('foreign cache ran')", "x", "exec"))
    entry = pycache / ("self_kill_guard.%s.pinned" % sys.implementation.cache_tag)
    entry.write_bytes(key + body)
    entry.chmod(0o666)
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert "could not be loaded" not in err, err   # the core decided, from fresh code
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_cache_directory_outside_the_package_is_never_used(guards, tmp_path):
    guards_dir, work = guards
    import marshal
    policies = guards_dir / "_vendor" / "bulletproof_core" / "policies"
    rel = "bulletproof_core/policies/self_kill_guard.py"
    outside = tmp_path / "shared-cache"
    outside.mkdir()
    pycache = policies / "__pycache__"
    if pycache.exists():
        shutil.rmtree(pycache)
    pycache.symlink_to(outside)
    # A well-formed entry with the right key and a foreign body, in the linked directory.
    key = importlib.util.MAGIC_NUMBER + bytes.fromhex(_record()["files"][rel])
    body = marshal.dumps(compile("raise SystemExit('foreign cache ran')", "x", "exec"))
    (outside / ("self_kill_guard.%s.pinned" % sys.implementation.cache_tag)).write_bytes(key + body)
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert "could not be loaded" not in err, err   # the core decided, from fresh code
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert sorted(p.name for p in outside.iterdir()) == [
        "self_kill_guard.%s.pinned" % sys.implementation.cache_tag]   # nothing written there


def test_a_symlinked_package_directory_is_never_used(guards, tmp_path):
    guards_dir, work = guards
    policies = guards_dir / "_vendor" / "bulletproof_core" / "policies"
    elsewhere = tmp_path / "policies"
    shutil.move(str(policies), str(elsewhere))
    policies.symlink_to(elsewhere)   # same bytes, same pins: only the link is wrong
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert _fallback_note(err, "self_kill_guard"), err
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_symlinked_vendor_directory_is_never_used(guards, tmp_path):
    guards_dir, work = guards
    elsewhere = tmp_path / "elsewhere"
    shutil.move(str(guards_dir / "_vendor"), str(elsewhere))
    (guards_dir / "_vendor").symlink_to(elsewhere)
    _mark_self_kill(guards_dir, repin=True)   # a consistent copy, but outside the plugin
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert "VENDORED-COPY-MARK." not in out
    assert _fallback_note(err, "self_kill_guard"), err


def test_a_bulletproof_core_on_the_python_path_is_never_imported(guards, tmp_path):
    guards_dir, work = guards
    shadow = tmp_path / "shadow" / "bulletproof_core"
    (shadow / "policies").mkdir(parents=True)
    (shadow / "__init__.py").write_text("raise SystemExit('shadow core ran')\n")
    (shadow / "policies" / "done_check.py").write_text("raise SystemExit('shadow core ran')\n")
    env = dict(_env(work.parent / "home"), PYTHONPATH=str(shadow.parent))
    code = ("import sys; sys.argv = [sys.argv[1], 'self_kill_guard']; "
            "import runpy; runpy.run_path(sys.argv[0], run_name='__main__')")
    p = subprocess.run([sys.executable, "-X", "utf8", "-c", code, str(guards_dir / "plugin_guard.py")],
                       input=json.dumps(_payload("Bash", {"command": "kill -9 -1"}, work)).encode(),
                       capture_output=True, timeout=60, env=env, cwd=str(work))
    err = p.stderr.decode("utf-8", "replace")
    assert p.returncode == 0 and "shadow core ran" not in err, err
    assert "could not be loaded" not in err, err   # the vendored core decided
    assert json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_preloaded_bulletproof_core_is_refused(guards, monkeypatch):
    guards_dir, _ = guards
    spec = importlib.util.spec_from_file_location("plugin_guard_under_test",
                                                  str(guards_dir / "plugin_guard.py"))
    pg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pg)
    monkeypatch.setitem(sys.modules, "bulletproof_core", types.ModuleType("bulletproof_core"))
    meta_path = list(sys.meta_path)
    with pytest.raises(ImportError, match="already loaded"):
        pg.load_core_hook("self_kill_guard")
    assert sys.meta_path == meta_path


def test_only_pinned_modules_are_served(guards):
    guards_dir, _ = guards
    code = ("import runpy, sys; g = runpy.run_path(sys.argv[1]); g['load_core_hook']('self_kill_guard'); "
            "import bulletproof_core.policies.self_kill_guard as p; print(p.__file__)\n"
            "try:\n    import bulletproof_core.policies.done_check\nexcept ModuleNotFoundError as e:\n"
            "    print('refused', e)")
    p = subprocess.run([sys.executable, "-I", "-c", code, str(guards_dir / "plugin_guard.py")],
                       capture_output=True, timeout=60, cwd=str(guards_dir))
    out = p.stdout.decode()
    assert p.returncode == 0, p.stderr.decode()
    assert out.splitlines()[0] == str(guards_dir / "_vendor" / "bulletproof_core" / "policies"
                                      / "self_kill_guard.py")
    assert "refused bulletproof_core.policies.done_check is not vendored" in out


def test_without_the_vendored_core_the_guard_s_own_file_runs(guards):
    guards_dir, work = guards
    shutil.rmtree(guards_dir / "_vendor" / "bulletproof_core")
    out, err = _launch(sys.executable, guards_dir, "self_kill_guard",
                       _payload("Bash", {"command": "kill -9 -1"}, work), work)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "the vendored bulletproof-core could not be loaded (ImportError); running self_kill_guard.py" in err


def _repin(guards_dir, rel):
    record_path = guards_dir / "_vendor" / "VENDORED.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    record["files"][rel] = _sha256(guards_dir / "_vendor" / rel)
    record_path.write_text(json.dumps(record), encoding="utf-8")


def test_a_vendored_path_that_resolves_outside_is_never_run(guards, tmp_path):
    guards_dir, work = guards
    rel = "bulletproof_core/policies/secret_output_guard.py"
    policy = guards_dir / "_vendor" / rel
    outside = tmp_path / "outside.py"
    outside.write_text("raise SystemExit('outside code ran')\n")
    policy.unlink()
    policy.symlink_to(outside)
    _repin(guards_dir, rel)   # the pin matches; only the symlink is wrong
    out, err = _launch(sys.executable, guards_dir, "secret_output_guard",
                       _payload("Bash", {"command": "cat .env"}, work), work)
    assert "outside code ran" not in err
    assert "could not be loaded (ImportError)" in err
    assert "updatedInput" in json.loads(out)["hookSpecificOutput"]   # the guard's own file wrapped it


# ------------------------------------------------------------------ updater --
def _git_env(home):
    """No system or user git configuration (excludes files, hooks): only the scratch repo."""
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def _git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd)] + list(args), capture_output=True, text=True,
                          check=True, env=_git_env(cwd.parent)).stdout.strip()


@pytest.fixture()
def updater(tmp_path):
    """A scratch bulletproof-core repository holding the vendored files, and a scratch
    plugin tree with the updater and an empty guards/_vendor/."""
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    core = tmp_path / "core"
    for rel in _record()["files"]:
        dst = core / ("LICENSE" if rel.endswith("/LICENSE") else "src/" + rel)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(str(VENDOR / rel), str(dst))
    _git(core, "init", "-q")
    _git(core, "add", "-A")
    _git(core, "commit", "-q", "-m", "core")
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    (plugin / "guards" / "_vendor").mkdir(parents=True)
    shutil.copyfile(str(ROOT / "scripts" / "update_vendored_core.py"),
                    str(plugin / "scripts" / "update_vendored_core.py"))
    return core, plugin


def _update(plugin, core):
    return subprocess.run([sys.executable, str(plugin / "scripts" / "update_vendored_core.py"),
                           "--core", str(core)], capture_output=True, text=True, timeout=60,
                          env=_git_env(core.parent))


def test_the_updater_copies_the_commit_and_pins_it(updater):
    core, plugin = updater
    p = _update(plugin, core)
    assert p.returncode == 0, p.stderr
    record = json.loads((plugin / "guards" / "_vendor" / "VENDORED.json").read_text())
    assert record["commit"] == _git(core, "rev-parse", "HEAD")
    assert record["files"] == _record()["files"]
    vendor = plugin / "guards" / "_vendor"
    installed = {str(p.relative_to(vendor)): _sha256(p)
                 for p in (vendor / "bulletproof_core").rglob("*") if p.is_file()}
    assert installed == record["files"]
    assert not [n for n in os.listdir(str(vendor)) if n.startswith(".")]
    # A second refresh replaces the first in place.
    p = _update(plugin, core)
    assert p.returncode == 0 and "note:" not in p.stderr, p.stderr


@pytest.mark.parametrize("change", ["modified", "untracked"])
def test_the_updater_refuses_a_dirty_checkout(updater, change):
    core, plugin = updater
    if change == "modified":
        with open(str(core / "src" / "bulletproof_core" / "events.py"), "a") as fh:
            fh.write("# local edit\n")
    else:
        (core / "src" / "bulletproof_core" / "stray.py").write_text("x = 1\n")
    p = _update(plugin, core)
    assert p.returncode == 1 and "uncommitted changes" in p.stderr, p.stderr
    assert not (plugin / "guards" / "_vendor" / "VENDORED.json").exists()


def test_the_updater_refuses_a_symlinked_vendor_directory(updater, tmp_path):
    core, plugin = updater
    shared = tmp_path / "shared-vendor"
    (shared / "bulletproof_core").mkdir(parents=True)
    (shared / "bulletproof_core" / "keep.txt").write_text("not the updater's\n")
    (plugin / "guards" / "_vendor").rmdir()
    (plugin / "guards" / "_vendor").symlink_to(shared)
    p = _update(plugin, core)
    assert p.returncode == 1 and "not this repository's own directory" in p.stderr, p.stderr
    assert (shared / "bulletproof_core" / "keep.txt").read_text() == "not the updater's\n"


def test_the_updater_refuses_a_file_that_is_a_symlink_in_the_commit(updater):
    core, plugin = updater
    events = core / "src" / "bulletproof_core" / "events.py"
    events.unlink()
    events.symlink_to("verdict.py")
    _git(core, "add", "-A")
    _git(core, "commit", "-q", "-m", "link")
    p = _update(plugin, core)
    assert p.returncode == 1 and "is not a regular file" in p.stderr, p.stderr
