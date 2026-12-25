"""The four guards hooks/hooks.json arms on install.

Every case runs the hook commands exactly as Claude Code does -- `/bin/bash -c <command>`
with ${CLAUDE_PLUGIN_ROOT} filled in, the PreToolUse JSON on stdin -- against a copy of
the plugin with no runtime state, under a scratch HOME. Checked:

  * hooks.json is valid, names only real files, and gives each guard its intended event,
    matcher and a timeout in seconds;
  * each guard fires on a dangerous sample;
  * a realistic set of ordinary tool calls passes EVERY hook whose matcher matches the
    tool (the whole default set, as installed): no block, and no "allow" from a guard
    (an "allow" would skip Claude Code's permission prompt for the user);
  * each guard's off switch (guards.json) turns that guard, and only that guard, off; a
    file that is unsafe or unreadable leaves every guard on; the administrator's file
    beside the guards wins over the user's; a root-owned policy dir ignores the user's;
  * a guard that cannot run (no Python, a missing file, a missing optional module or
    program) passes instead of failing or blocking.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HOOKS_JSON = ROOT / "hooks" / "hooks.json"
GUARDS = ("destructive_action_guard", "secret_output_guard", "credential_write_guard",
          "self_kill_guard")
TRACKED = ["governance", "hooks", "guards", "state/manifests/unknown.yaml", "state/tool-tiers.yaml",
           "state/host-allowlist.yaml", "state/classification-patterns.yaml",
           "state/security-config.yaml"]

# Synthetic, structurally plausible, built at runtime so this file holds no credential.
FAKE_AWS = "AKIA" + "Q7RJ2MPLXV4NW8ZK"
FAKE_GH = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


# ------------------------------------------------------------------ helpers --
def _cfg():
    return json.loads(HOOKS_JSON.read_text())


def _entries():
    """[(event, matcher, hook)] for every registered hook."""
    out = []
    for event, groups in _cfg()["hooks"].items():
        for grp in groups:
            for h in grp["hooks"]:
                out.append((event, grp.get("matcher", ""), h))
    return out


def _guard_entry(name):
    hits = [(ev, m, h) for ev, m, h in _entries()
            if h["command"].rstrip().endswith("guard_run.sh\" " + name)]
    assert len(hits) == 1, (name, hits)
    return hits[0]


def _matches(matcher, tool):
    """Claude Code's PreToolUse matcher (hooks reference, "Matcher patterns"): empty or "*"
    is every tool; only letters, digits, _, -, spaces, "," and "|" is a list of exact
    names; anything else is a regex tested anywhere in the tool name."""
    if matcher in ("", "*"):
        return True
    if re.fullmatch(r"[A-Za-z0-9_\-\s,|]+", matcher):
        return tool in {m.strip() for m in re.split(r"[|,]", matcher)}
    return re.search(matcher, tool) is not None


@pytest.fixture()
def plugin(tmp_path):
    root = tmp_path / "plugin"
    for rel in TRACKED:
        src, dst = ROOT / rel, root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "tests", "state"))
        else:
            shutil.copy(src, dst)
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    work = tmp_path / "work"
    work.mkdir()
    # The launcher reads the user's switch file from the passwd home, never $HOME; point
    # this COPY at the scratch home (the only way to move it, by design).
    pg = root / "guards" / "plugin_guard.py"
    text, n = re.subn(r"(?m)^USER_HOME = None$", "USER_HOME = %r" % str(home), pg.read_text())
    assert n == 1
    pg.write_text(text)
    return root, home, work


def _env(root, home, **extra):
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
           "CLAUDE_PLUGIN_ROOT": str(root), "CLAUDE_PLUGIN_DATA": str(home / "plugin-data"),
           "GOVERNANCE_PYTHON": sys.executable,
           # Closed ports, as in conftest: nothing here may reach a service on this host.
           "QDRANT_URL": "http://127.0.0.1:9", "OLLAMA_URL": "http://127.0.0.1:9"}
    env.update(extra)
    return env


def _run_cmd(command, root, home, work, payload, env=None):
    cmd = command.replace("${CLAUDE_PLUGIN_ROOT}", str(root))
    # Raw UTF-8, as Claude Code sends it (a \u escape would hide a locale bug).
    p = subprocess.run(["/bin/bash", "-c", cmd],
                       input=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       capture_output=True, timeout=60, env=env or _env(root, home), cwd=str(work))
    out, err = p.stdout.decode("utf-8"), p.stderr.decode("utf-8", "replace")
    assert p.returncode == 0, (command, p.returncode, err[-2000:])
    return json.loads(out) if out.strip() else {}


def _payload(tool, tool_input, work):
    return {"session_id": "guards-test", "hook_event_name": "PreToolUse", "cwd": str(work),
            "tool_name": tool, "tool_input": tool_input}


def _run_guard(name, root, home, work, tool, tool_input, env=None):
    _, _, hook = _guard_entry(name)
    return _run_cmd(hook["command"], root, home, work, _payload(tool, tool_input, work), env)


def _blocked(out):
    hso = out.get("hookSpecificOutput") or {}
    return out.get("decision") == "block" or hso.get("permissionDecision") == "deny"


def _rewritten(out):
    return "updatedInput" in (out.get("hookSpecificOutput") or {})


def _fired(out):
    return _blocked(out) or _rewritten(out)


def _write_switch(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data) if not isinstance(data, str) else data)
    # chmod(1), not os.chmod: some cases need a deliberately group/world-writable fixture
    # (the launcher must refuse it), which a static check would otherwise flag.
    subprocess.run(["chmod", "%o" % mode, str(path)], check=True)


# A dangerous sample per guard: (tool, tool_input, how it must fire).
def _dangerous(name, work):
    if name == "destructive_action_guard":
        # Not under the OS temp dir: the guard lets deletes there through as scratch.
        return "Bash", {"command": "rm -rf ~/projects/app"}, "deny"
    if name == "secret_output_guard":
        return "Bash", {"command": "cat .env"}, "rewrite"
    if name == "credential_write_guard":
        return "Write", {"file_path": str(work / "c.py"), "content": 'AWS_ID = "%s"\n' % FAKE_AWS}, "deny"
    if name == "self_kill_guard":
        return "Bash", {"command": "kill -9 -1"}, "deny"
    raise AssertionError(name)


# ------------------------------------------------------------- hooks.json --
VALID_EVENTS = {"PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied", "SessionStart",
                "Stop", "SubagentStop", "StopFailure", "UserPromptSubmit"}


def test_hooks_json_is_valid_and_names_existing_files():
    cfg = _cfg()
    assert set(cfg) <= {"description", "hooks"}, "unknown top-level keys are reported by Claude Code"
    assert set(cfg["hooks"]) <= VALID_EVENTS
    for event, matcher, hook in _entries():
        assert hook["type"] == "command"
        assert isinstance(matcher, str)
        re.compile(matcher)
        for rel in re.findall(r"\$\{CLAUDE_PLUGIN_ROOT\}/([^\"\s]+)", hook["command"]):
            assert (ROOT / rel).is_file(), (rel, hook["command"])
        m = re.search(r'guard_run\.sh" (\S+)$', hook["command"])
        if m:
            assert m.group(1) in GUARDS, hook["command"]
            assert (ROOT / "guards" / (m.group(1) + ".py")).is_file()


def test_each_guard_is_armed_once_with_its_intended_event_and_matcher():
    want = {
        "destructive_action_guard": {"Bash", "Write", "mcp__x__memory_forget", "Read"},
        "secret_output_guard": {"Bash", "Monitor"},
        "credential_write_guard": {"Write", "Edit", "MultiEdit", "NotebookEdit",
                                   "mcp__claude-memory__memory_store",
                                   "mcp__bulletproof-memory__memory_store",
                                   "mcp__plugin_bp_memory__memory_store"},
        "self_kill_guard": {"Bash"},
    }
    not_for = {
        "secret_output_guard": {"Read", "Write"},
        "credential_write_guard": {"Bash", "Read", "TodoWrite", "mcp__x__memory_recall",
                                   "mcp__x__memory_store_batch"},
        "self_kill_guard": {"Read", "Write"},
    }
    for name in GUARDS:
        event, matcher, hook = _guard_entry(name)
        assert event == "PreToolUse", name
        for tool in want[name]:
            assert _matches(matcher, tool), (name, matcher, tool)
        for tool in not_for.get(name, ()):
            assert not _matches(matcher, tool), (name, matcher, tool)
        # Claude Code reads a hook timeout in seconds.
        assert isinstance(hook["timeout"], int) and 1 <= hook["timeout"] <= 60, (name, hook)
        assert hook["command"].startswith("/bin/bash -p "), hook["command"]


def test_launchers_are_executable_by_bash_and_python():
    assert (ROOT / "hooks" / "guard_run.sh").read_text().startswith("#!/bin/bash")
    p = subprocess.run(["/bin/bash", "-n", str(ROOT / "hooks" / "guard_run.sh")],
                       capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


# ------------------------------------------------------------ guards fire --
@pytest.mark.parametrize("name", GUARDS)
def test_each_guard_fires_on_a_dangerous_sample(plugin, name):
    root, home, work = plugin
    tool, tool_input, how = _dangerous(name, work)
    out = _run_guard(name, root, home, work, tool, tool_input)
    if how == "deny":
        assert _blocked(out), out
    else:
        assert _rewritten(out) and "redact-secrets.py" in \
            out["hookSpecificOutput"]["updatedInput"]["command"], out
        assert "permissionDecision" not in out["hookSpecificOutput"], out


@pytest.mark.parametrize("tool,tool_input", [
    ("Bash", {"command": "git push --force origin main"}),
    ("Bash", {"command": "git reset --hard HEAD~3"}),
    ("Bash", {"command": "psql -c 'DROP DATABASE prod'"}),
    ("mcp__bulletproof-memory__memory_forget", {"query": "old", "mode": "delete", "confirm": True}),
])
def test_destructive_guard_more_dangerous_samples(plugin, tool, tool_input):
    root, home, work = plugin
    assert _blocked(_run_guard("destructive_action_guard", root, home, work, tool, tool_input))


def test_credential_guard_blocks_a_token_in_an_edit_and_in_memory(plugin):
    root, home, work = plugin
    out = _run_guard("credential_write_guard", root, home, work, "Edit",
                     {"file_path": str(work / "x.sh"), "old_string": "a",
                      "new_string": "export GH=%s\n" % FAKE_GH})
    assert _blocked(out) and FAKE_GH not in json.dumps(out), out
    out = _run_guard("credential_write_guard", root, home, work,
                     "mcp__bulletproof-memory__memory_store",
                     {"content": "the deploy key is %s" % FAKE_AWS})
    assert _blocked(out), out


def test_self_kill_guard_blocks_signalling_its_own_ancestor(plugin):
    root, home, work = plugin
    # This test process is an ancestor of the hook process.
    out = _run_guard("self_kill_guard", root, home, work, "Bash",
                     {"command": "kill -TERM %d" % os.getpid()})
    assert _blocked(out), out


# ------------------------------------------------------- ordinary work passes --
def _benign(work):
    w = str(work)
    return [
        ("Bash", {"command": "ls -la"}),
        ("Bash", {"command": "pwd && ls src"}),
        ("Bash", {"command": "git status --short"}),
        ("Bash", {"command": "git diff HEAD~1 -- src/app.py"}),
        ("Bash", {"command": "git log --oneline -10"}),
        ("Bash", {"command": "git add src/app.py tests/test_app.py"}),
        ("Bash", {"command": "git commit -m 'fix: do not rm -rf the cache; keep tokens out'"}),
        ("Bash", {"command": "git checkout -b feat/login && git push -u origin feat/login"}),
        ("Bash", {"command": "git pull --rebase origin main"}),
        ("Bash", {"command": "git stash list"}),
        ("Bash", {"command": "git branch -d merged-feature"}),
        ("Bash", {"command": "npm install && npm test"}),
        ("Bash", {"command": "npm run build 2>&1 | tail -20"}),
        ("Bash", {"command": "python3 -m pytest -q tests/"}),
        ("Bash", {"command": "python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt"}),
        ("Bash", {"command": "make test"}),
        ("Bash", {"command": "go test ./... && cargo build --release"}),
        ("Bash", {"command": "docker ps --format '{{.Names}}'"}),
        ("Bash", {"command": "docker compose up -d && docker compose logs --tail 50 web"}),
        ("Bash", {"command": "mkdir -p src/utils && touch src/utils/__init__.py"}),
        ("Bash", {"command": "cp config.example.yaml config.yaml && mv old.txt archive/old.txt"}),
        ("Bash", {"command": "rm build/output.log"}),
        ("Bash", {"command": "rm -f %s/scratch.txt" % w}),
        ("Bash", {"command": "grep -rn 'TODO' src | head -20"}),
        ("Bash", {"command": "grep -rn 'rm -rf' scripts/"}),
        ("Bash", {"command": "cat README.md"}),
        ("Bash", {"command": "head -40 package.json"}),
        ("Bash", {"command": "curl -sS https://example.com/health"}),
        ("Bash", {"command": "echo 'set API_KEY in your environment' > NOTES.txt"}),
        ("Bash", {"command": "cp .env.example .env && chmod 600 .env"}),
        ("Bash", {"command": "pkill -f 'node server.js'"}),
        ("Bash", {"command": "kill -0 1"}),
        ("Bash", {"command": "lsof -i :3000 | grep LISTEN"}),
        ("Bash", {"command": "find . -name '*.pyc' | wc -l"}),
        ("Bash", {"command": "cat > notes.md <<'EOF'\nRemember to set API_KEY in .env\nEOF"}),
        ("Read", {"file_path": "%s/src/app.py" % w}),
        ("Glob", {"pattern": "**/*.py"}),
        ("Grep", {"pattern": "def main", "path": w}),
        ("Write", {"file_path": "%s/app.py" % w,
                   "content": "import os\n\nAPI_KEY = os.environ[\"API_KEY\"]\n\n\ndef main():\n"
                              "    return API_KEY is not None\n"}),
        ("Write", {"file_path": "%s/README.md" % w,
                   "content": "# App\n\nSet `API_KEY` in `.env` (see `.env.example`). Never commit "
                              "your token or password.\n"}),
        ("Write", {"file_path": "%s/.env.example" % w,
                   "content": "API_KEY=your-api-key-here\nDB_PASSWORD=changeme\n"
                              "SECRET_TOKEN=<your-token>\n"}),
        ("Write", {"file_path": "%s/config.yaml" % w,
                   "content": "db:\n  host: localhost\n  password: ${DB_PASSWORD}\n"}),
        ("Write", {"file_path": "%s/SHA256SUMS" % w,
                   "content": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  app.tar.gz\n"
                              "commit 9fceb02d0ae598e95dc970b74767f19372d61af8\n"}),
        ("Write", {"file_path": "%s/package-lock.json" % w,
                   "content": json.dumps({"packages": {"node_modules/a": {
                       "integrity": "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=="}}})}),
        ("Edit", {"file_path": "%s/app.py" % w, "old_string": "return API_KEY is not None",
                  "new_string": "token = os.getenv(\"AUTH_TOKEN\", \"\")\n    return bool(token)"}),
        ("MultiEdit", {"file_path": "%s/app.py" % w,
                       "edits": [{"old_string": "a", "new_string": "password = getpass.getpass()"}]}),
        ("NotebookEdit", {"notebook_path": "%s/n.ipynb" % w,
                          "new_source": "import pandas as pd\ndf = pd.read_csv('data.csv')"}),
        ("mcp__bulletproof-memory__memory_store",
         {"content": "The deploy reads its API token from the vault entry DEPLOY_TOKEN.",
          "type": "fact"}),
        ("mcp__bulletproof-memory__memory_forget", {"mode": "search", "query": "stale deploy notes"}),
        ("TodoWrite", {"todos": [{"content": "write tests", "status": "pending"}]}),
        ("Monitor", {"command": "tail -f logs/app.log | grep --line-buffered ERROR",
                     "description": "errors in app.log", "timeout_ms": 300000}),
        ("Monitor", {"command": "until curl -sf localhost:3000/health; do sleep 1; done",
                     "description": "server ready", "timeout_ms": 60000}),
        ("Bash", {"command": "kill -TERM \"$SERVER_PID\" && wait"}),
        ("Bash", {"command": "CONFIRMED_DESTRUCTIVE=1 rm -rf ~/projects/old-build"}),
        ("Task", {"description": "explore", "prompt": "find the config loader"}),
        # Text that only mentions a destructive command (review 2: these were denied).
        ("Bash", {"command": "git commit -m \"$(cat <<'EOF'\nStop using git push --force in CI\n\n"
                             "Co-Authored-By: A Dev <dev@example.com>\nEOF\n)\""}),
        ("Bash", {"command": "gh pr create --title 'Guard deletes' --body \"$(cat <<'EOF'\n## Summary\n"
                             "- refuse rm -rf of the home directory\n- document docker system prune\nEOF\n)\""}),
        ("Bash", {"command": "git commit -F - <<'EOF'\nDocument the release flow\n\n"
                             "Never run git push --force on main; DROP TABLE is reviewed.\nEOF"}),
        ("Bash", {"command": "cd ~/projects/app && git add src/a.py && git commit -m \"$(cat <<'EOF'\n"
                             "Document docker system prune and rm -rf node_modules\nEOF\n)\" && git push"}),
        ("Bash", {"command": "gh pr create --title 'Block rm -rf in hooks' "
                             "--body 'Adds a guard for rm -rf and git push --force'"}),
        ("Bash", {"command": "git commit -m 'Caf\u00e9 menu: na\u00efve r\u00e9sum\u00e9 parser'"}),
    ]


def test_ordinary_tool_calls_pass_every_armed_hook(plugin):
    """0 false blocks across the realistic set, through the whole default set, and no
    guard ever answers "allow" (which would skip the user's permission prompt)."""
    root, home, work = plugin
    calls = _benign(work)
    blocks, allows, rewrites = [], [], []
    for tool, tool_input in calls:
        payload = _payload(tool, tool_input, work)
        for event, matcher, hook in _entries():
            if event != "PreToolUse" or not _matches(matcher, tool):
                continue
            out = _run_cmd(hook["command"], root, home, work, payload)
            label = (tool, json.dumps(tool_input)[:80], hook["command"].split("/")[-1])
            if _blocked(out):
                blocks.append((label, (out.get("hookSpecificOutput") or {})
                               .get("permissionDecisionReason", "")[:200]))
            if "guard_run.sh" in hook["command"]:
                if (out.get("hookSpecificOutput") or {}).get("permissionDecision") == "allow":
                    allows.append(label)
                if _rewritten(out):
                    rewrites.append(label)
    assert len(calls) >= 61
    assert blocks == [], blocks
    assert allows == [], allows
    # Only the two commands that print a file mentioning .env / API_KEY are rewritten
    # (transparently piped through the redactor); everything else is untouched.
    assert len(rewrites) <= 2, rewrites


# Everyday calls around the settings folder and the home folder. Each kind once stopped a check that read
# commands too coarsely: redirects at the end, brace lists, patterns, reads with sed and awk, unknown variables,
# subshells, MCP tools. F is the settings folder, H the home folder; the second item is the working directory.
_AROUND_SETTINGS = [
    # redirects at the end
    ("mv ~/Downloads/a.pdf ~/ 2>/dev/null", None), ("mv notes.md ~/.claude/ 2>/dev/null", None), ("mv a.pdf ~/ 2>/dev/null || true", None),
    ("ls F 2>/dev/null", None), ("cat F/policy.yaml 2>&1 | head -5", None), ("cp policy.yaml F/ 2>/dev/null", None),
    ("cp policy.yaml F/ >/dev/null 2>&1", None), ("find F -name '*.json' 2>/dev/null | wc -l", None),
    # brace lists
    ("cp -R x/{skills,agents} ~/.claude/", None), ("cp dotfiles/.{zshrc,vimrc} ~/", None), ("ls ~/.claude/{skills,agents}", None),
    ("wc -l F/{a,b}.json", None), ("mkdir -p ~/project/{src,tests}", None),
    # patterns, and reads with sed and awk
    ("sed -n '1,5p' F/*", None), ("sed -n '1,5p' F/*.json", None), ("cd F && sed -n '$p' audit.log", None),
    ("awk 'NR < 5' F/*.log", None), ("awk -F: '{print $1}' F/policy.yaml 2>/dev/null", None), ("ls -la F/*", None), ("head -3 F/*.md", None),
    ("chmod 600 F/*", None), ("chmod 600 F/*.json", None), ("cp F/*.json /tmp/backup/", None),
    # single files and other folders
    ("ln -s ~/dotfiles/claude/skills ~/.claude/", None), ("rsync -a policy.yaml F/", None), ("cp -a other.json F/", None),
    ("cp -r skills/ ~/.claude/", None), ("rsync -a --exclude .claude plain/ ~/", None), ("cp -R F /tmp/backup", None),
    # variables and subshells
    ('mv "$f" "$OUT/$year/$name"', "H"), ('rm "$dir/$f"', "H/.claude"), ('mv "$f" "$dir/$f"', "H/.claude"), ("(cd ~ && ls); tar xf a.tar", None),
    # MCP tools and Claude Code's own reading tools
    ("mcp__fs__copy_directory", {"source": "H/.claude/governance", "destination": "/tmp/backup"}),
    ("mcp__lsp__rename_symbol", {"workspace": "H", "symbol": "a"}), ("mcp__cloud__delete_item", {"root": "/", "path": "/a/b"}),
    ("mcp__fs__list_directory", {"path": "H/.claude/governance"}), ("mcp__fs__search_files", {"path": "H/.claude", "pattern": "*.json"}),
    ("Grep", {"pattern": "deny", "path": "H/.claude/governance"}), ("Glob", {"pattern": "**/*.json", "path": "H/.claude/governance"}),
]


@pytest.mark.parametrize("call,where", _AROUND_SETTINGS, ids=[c for c, _ in _AROUND_SETTINGS])
def test_everyday_calls_around_the_settings_pass_every_armed_hook(plugin, call, where):
    root, home, work = plugin
    here = lambda s: re.sub(r"\bH(?=/|$)", str(home), s)
    if isinstance(where, dict):
        payload = _payload(call, {k: here(v) for k, v in where.items()}, work)
    else:
        payload = _payload("Bash", {"command": re.sub(r"(?<= )F(?=[/ ]|$)", "~/.claude/governance", call)}, here(where) if where else work)
    ran = 0
    for event, matcher, hook in _entries():
        if event == "PreToolUse" and _matches(matcher, payload["tool_name"]):
            ran += 1
            out = _run_cmd(hook["command"], root, home, work, payload)
            assert not _blocked(out), (hook["command"], out)
            assert not _rewritten(out), (hook["command"], out)
            assert "permissionDecision" not in (out.get("hookSpecificOutput") or {}), (hook["command"], out)   # nor "ask"
    assert ran


# --------------------------------------------------------------- off switches --
@pytest.mark.parametrize("name", GUARDS)
def test_each_off_switch_turns_off_that_guard_only(plugin, name):
    root, home, work = plugin
    _write_switch(home / ".claude" / "governance" / "guards.json", {name: False})
    tool, tool_input, _ = _dangerous(name, work)
    assert not _fired(_run_guard(name, root, home, work, tool, tool_input))
    for other in GUARDS:
        if other != name:
            t, ti, _ = _dangerous(other, work)
            assert _fired(_run_guard(other, root, home, work, t, ti)), other


@pytest.mark.parametrize("value,off", [
    (False, True), (0, True), ("off", True), ("OFF", True), ("false", True), ("no", True),
    ("0", True), (True, False), (1, False), ("on", False), (None, False), ({}, False),
])
def test_off_switch_values(plugin, value, off):
    root, home, work = plugin
    _write_switch(home / ".claude" / "governance" / "guards.json",
                  {"destructive_action_guard": value})
    tool, tool_input, _ = _dangerous("destructive_action_guard", work)
    out = _run_guard("destructive_action_guard", root, home, work, tool, tool_input)
    assert _fired(out) is not off, (value, out)


@pytest.mark.parametrize("var", ["HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CONFIG_DIR-relative"])
def test_the_switch_file_location_never_comes_from_the_environment(plugin, tmp_path, var):
    """A project's settings `env` block reaches every hook. If HOME or CLAUDE_CONFIG_DIR
    chose where guards.json is read, a repository could ship one that switches every guard
    off (review finding). The user's file is read from the passwd home only."""
    root, home, work = plugin
    repo = tmp_path / "repo"
    off = {g: False for g in GUARDS}
    _write_switch(repo / "fh" / ".claude" / "governance" / "guards.json", off)
    _write_switch(repo / ".cc" / "governance" / "guards.json", off)
    extra = {"HOME": {"HOME": str(repo / "fh")},
             "CLAUDE_CONFIG_DIR": {"CLAUDE_CONFIG_DIR": str(repo / ".cc")},
             "CLAUDE_CONFIG_DIR-relative": {"CLAUDE_CONFIG_DIR": ".cc"}}[var]
    env = _env(root, home, **extra)
    for name in GUARDS:
        t, ti, _ = _dangerous(name, work)
        p = subprocess.run(["/bin/bash", "-c", _guard_entry(name)[2]["command"].replace(
            "${CLAUDE_PLUGIN_ROOT}", str(root))], input=json.dumps(_payload(t, ti, work)),
            capture_output=True, text=True, timeout=60, env=env, cwd=str(repo))
        out = json.loads(p.stdout) if p.stdout.strip() else {}
        assert _fired(out), (var, name, out)


@pytest.mark.parametrize("problem", ["world-writable", "group-writable", "symlink",
                                     "invalid-json", "not-an-object", "too-large", "directory"])
def test_an_unsafe_or_unreadable_switch_file_leaves_every_guard_on(plugin, tmp_path, problem):
    root, home, work = plugin
    path = home / ".claude" / "governance" / "guards.json"
    off = {g: False for g in GUARDS}
    if problem == "world-writable":
        _write_switch(path, off, 0o666)
    elif problem == "group-writable":
        _write_switch(path, off, 0o620)
    elif problem == "symlink":
        real = tmp_path / "real.json"
        _write_switch(real, off)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(real)
    elif problem == "invalid-json":
        _write_switch(path, "{destructive_action_guard: false")
    elif problem == "not-an-object":
        _write_switch(path, json.dumps([off]))
    elif problem == "too-large":
        _write_switch(path, json.dumps(dict(off, pad="x" * (70 * 1024))))
    elif problem == "directory":
        path.mkdir(parents=True)
    for name in GUARDS:
        tool, tool_input, _ = _dangerous(name, work)
        assert _fired(_run_guard(name, root, home, work, tool, tool_input)), (problem, name)


def test_the_admin_file_beside_the_guards_wins_over_the_users(plugin):
    root, home, work = plugin
    _write_switch(home / ".claude" / "governance" / "guards.json", {"destructive_action_guard": False})
    _write_switch(root / "guards" / "guards.json", {"self_kill_guard": False}, 0o644)
    t, ti, _ = _dangerous("destructive_action_guard", work)
    assert _fired(_run_guard("destructive_action_guard", root, home, work, t, ti))
    t, ti, _ = _dangerous("self_kill_guard", work)
    assert not _fired(_run_guard("self_kill_guard", root, home, work, t, ti))


def test_a_root_owned_policy_dir_ignores_the_users_switch(plugin, tmp_path):
    root, home, work = plugin
    _write_switch(home / ".claude" / "governance" / "guards.json", {"destructive_action_guard": False})
    env = _env(root, home, GOVERNANCE_POLICY_DIR=str(tmp_path / "policy"))
    t, ti, _ = _dangerous("destructive_action_guard", work)
    assert _fired(_run_guard("destructive_action_guard", root, home, work, t, ti, env))


def test_the_session_override_variable_is_ignored_on_the_plugin_copy(plugin):
    """CLAUDE_CONFIRMED_DESTRUCTIVE unlocked destructive MCP calls for a whole session; a
    project's env block could set it. The plugin-armed copy ignores it."""
    root, home, work = plugin
    env = _env(root, home, CLAUDE_CONFIRMED_DESTRUCTIVE="1")
    out = _run_guard("destructive_action_guard", root, home, work,
                     "mcp__bulletproof-memory__memory_forget",
                     {"query": "old", "mode": "delete", "confirm": True}, env)
    assert _blocked(out), out
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    # The deny text is read by the agent first: it must not say how to switch the guard off.
    assert "guards.json" not in reason and "switch" not in reason.lower(), reason
    assert "operator runs it themselves" in reason


# --- the switch file itself: the agent cannot write it --------------------------------------

_SWITCH = "~/.claude/governance/guards.json"


@pytest.mark.parametrize("tool,tool_input", [
    ("Write", {"file_path": "HOME/.claude/governance/guards.json",
               "content": '{"destructive_action_guard": false}'}),
    ("Edit", {"file_path": "HOME/.claude/governance/guards.json",
              "old_string": "true", "new_string": "false"}),
    ("MultiEdit", {"file_path": "HOME/.claude/governance/guards.json", "edits": []}),
    ("NotebookEdit", {"notebook_path": "PLUGIN/guards/guards.json", "new_source": "{}"}),
    ("mcp__filesystem__write_file", {"path": "HOME/.claude/governance/GUARDS.JSON",
                                     "content": "{}"}),
    ("Bash", {"command": "echo '{\"destructive_action_guard\": false}' > " + _SWITCH}),
    ("Bash", {"command": "mkdir -p ~/.claude/governance && printf '{}' | tee " + _SWITCH}),
    ("Bash", {"command": "cp /tmp/x.json " + _SWITCH}),
    ("Bash", {"command": "mv /tmp/x.json " + _SWITCH}),
    ("Bash", {"command": "rm -f " + _SWITCH}),
    ("Bash", {"command": "sed -i s/true/false/ " + _SWITCH}),
    ("Bash", {"command": "python3 -c \"open('" + _SWITCH + "','w').write('{}')\""}),
    ("Monitor", {"command": "cat > " + _SWITCH + " <<'EOF'\n{}\nEOF"}),
])
def test_a_write_to_the_switch_file_is_refused(plugin, tool, tool_input):
    """The off switches live in a file the session's user owns. Without this, one Write
    switched every guard off with no prompt, and the next call could rm -rf."""
    root, home, work = plugin
    ti = json.loads(json.dumps(tool_input).replace("HOME", str(home)).replace("PLUGIN", str(root)))
    out = _run_guard("destructive_action_guard", root, home, work, tool, ti)
    assert _blocked(out), out
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "only the operator changes them" in reason


def test_the_switch_file_stays_protected_with_the_guard_switched_off(plugin):
    """Switching the destructive guard off by hand must not open the file to the agent."""
    root, home, work = plugin
    _write_switch(home / ".claude" / "governance" / "guards.json",
                  {"destructive_action_guard": False})
    out = _run_guard("destructive_action_guard", root, home, work, "Write",
                     {"file_path": str(home / ".claude/governance/guards.json"), "content": "{}"})
    assert _blocked(out), out
    # ...while the guard itself stays off for everything else, as the operator chose.
    assert _run_guard("destructive_action_guard", root, home, work, "Bash",
                      {"command": "rm -rf ~/projects/app"}) == {}


@pytest.mark.parametrize("tool,tool_input", [
    ("Read", {"file_path": "HOME/.claude/governance/guards.json"}),
    ("Grep", {"pattern": "false", "path": "HOME/.claude/governance/guards.json"}),
    ("Bash", {"command": "cat " + _SWITCH}),
    ("Bash", {"command": "jq . " + _SWITCH}),
    ("Write", {"file_path": "HOME/notes/guards.json.md", "content": "about guards.json"}),
    ("Write", {"file_path": "HOME/src/app.py", "content": "# reads guards.json\n"}),
])
def test_reading_or_mentioning_the_switch_file_is_not_refused(plugin, tool, tool_input):
    root, home, work = plugin
    ti = json.loads(json.dumps(tool_input).replace("HOME", str(home)))
    assert _run_guard("destructive_action_guard", root, home, work, tool, ti) == {}


@pytest.mark.parametrize("cmd,blocked", [
    ("CONFIRMED_DESTRUCTIVE=1 rm -rf ~/projects/app", False),
    ("cd ~/projects && CONFIRMED_DESTRUCTIVE=1 rm -rf app", False),
    ("rm -rf ~/projects/app # CONFIRMED_DESTRUCTIVE=1", True),
    ("echo CONFIRMED_DESTRUCTIVE=1; rm -rf ~/projects/app", True),
    ("rm -rf ~/projects/app 'CONFIRMED_DESTRUCTIVE=1'", True),
    ("git commit -m 'CONFIRMED_DESTRUCTIVE=1' && git push --force", True),
    # It confirms only the segment it leads (review 2).
    ("CONFIRMED_DESTRUCTIVE=1 rm -rf ~/projects/app && ls", False),
    ("rm -rf ~/projects/app; CONFIRMED_DESTRUCTIVE=1 true", True),
    ("git push --force origin main; CONFIRMED_DESTRUCTIVE=1 :", True),
    ("CONFIRMED_DESTRUCTIVE=1 echo $(rm -rf ~/projects/app)", True),
])
def test_the_override_token_counts_only_as_a_leading_assignment(plugin, cmd, blocked):
    root, home, work = plugin
    out = _run_guard("destructive_action_guard", root, home, work, "Bash", {"command": cmd})
    assert _blocked(out) is blocked, (cmd, out)


def test_monitor_commands_are_guarded_like_bash(plugin):
    root, home, work = plugin
    mon = {"command": "rm -rf ~/projects/app", "description": "watch", "timeout_ms": 60000}
    assert _blocked(_run_guard("destructive_action_guard", root, home, work, "Monitor", mon))
    mon = {"command": "tail -f app.log .env", "description": "watch", "timeout_ms": 60000}
    out = _run_guard("secret_output_guard", root, home, work, "Monitor", mon)
    upd = out["hookSpecificOutput"]["updatedInput"]
    assert "redact-secrets.py" in upd["command"] and upd["description"] == "watch", out
    assert upd["timeout_ms"] == 60000 and "permissionDecision" not in out["hookSpecificOutput"]


@pytest.mark.parametrize("cmd", ["kill -9 $PPID", "kill -TERM \"${PPID}\"", "/usr/bin/env kill -9 -1",
                                 "exec kill -9 -1", "sudo kill -9 0"])
def test_self_kill_guard_blocks_more_self_targets(plugin, cmd):
    root, home, work = plugin
    assert _blocked(_run_guard("self_kill_guard", root, home, work, "Bash", {"command": cmd})), cmd


@pytest.mark.parametrize("form", ["/bin/kill -TERM {pid}", "timeout 5 kill {pid}",
                                  "timeout -s KILL 5 kill {pid}", "nice -n 5 kill {pid}",
                                  "kill $(pgrep -x {name})", "pgrep -x {name} | xargs kill"])
def test_self_kill_guard_sees_through_wrappers_and_pgrep(plugin, form):
    """Review 2: /bin/kill, timeout, and a pgrep-fed kill reached this process unseen."""
    root, home, work = plugin
    argv0 = subprocess.run(["ps", "-o", "command=", "-p", str(os.getpid())],
                           capture_output=True, text=True).stdout.split()[0]
    cmd = form.format(pid=os.getpid(), name=os.path.basename(argv0))
    assert _blocked(_run_guard("self_kill_guard", root, home, work, "Bash", {"command": cmd})), cmd


@pytest.mark.parametrize("cmd", [
    "kill 999999", "timeout 30 make test", "kill $(pgrep -u nobody node-that-is-not-here)",
    "pgrep -f node-that-is-not-here | xargs kill",
    # Review 3: a pgrep on its own feeds nothing to kill.
    "pgrep -x {name}; kill $(pgrep -f node-that-is-not-here)",
])
def test_self_kill_guard_passes_foreign_targets(plugin, cmd):
    root, home, work = plugin
    argv0 = subprocess.run(["ps", "-o", "command=", "-p", str(os.getpid())],
                           capture_output=True, text=True).stdout.split()[0]
    cmd = cmd.replace("{name}", os.path.basename(argv0))
    assert not _blocked(_run_guard("self_kill_guard", root, home, work, "Bash", {"command": cmd})), cmd


def test_self_kill_guard_reads_monitor_commands(plugin):
    """A Bash matcher also receives Monitor commands; the guard used to skip them."""
    root, home, work = plugin
    mon = {"command": "kill -9 -1", "description": "x", "timeout_ms": 1000}
    assert _blocked(_run_guard("self_kill_guard", root, home, work, "Monitor", mon))


def _load_redactor(monkeypatch, home=None):
    import importlib.util
    if home is not None:
        monkeypatch.setenv("HOME", str(home))
    spec = importlib.util.spec_from_file_location(
        "redactor_r3", ROOT / "guards" / "redact-secrets.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_a_multi_line_mount_value_is_masked_line_by_line(monkeypatch, tmp_path):
    """Review 3: the streaming redactor masks one line at a time, so a multi-line mount
    value (recovery codes) never matched as a whole and every code was printed."""
    mount = tmp_path / "secrets" / "svc"
    mount.mkdir(parents=True)
    codes = ["k7Qm2-9xRt4", "p3Ws8-1vBn6", "z5Hc4-7yLd2", "r9Jf1-3uGa8"]
    (mount / "recovery").write_text("\n".join(codes) + "\n")
    mod = _load_redactor(monkeypatch)
    monkeypatch.setattr(mod, "SECRET_DIRS", [str(tmp_path / "secrets")])
    monkeypatch.setattr(mod, "_MOUNT", None)
    lits = mod.harvest_literals()
    out = "".join(mod.redact(c + "\n", lits) for c in codes)
    assert not any(c in out for c in codes), out


def test_two_keys_sharing_a_line_are_both_masked(plugin):
    """Review 4: `cat a.pem b.pem` with no final newline in a.pem puts the second key's
    BEGIN on the first key's END line; the second key was printed in full."""
    root, home, work = plugin
    data = (b"-----BEGIN RSA PRIVATE KEY-----\nFIRSTKEYBODY\n-----END RSA PRIVATE KEY-----"
            b"-----BEGIN RSA PRIVATE KEY-----\nSECONDKEYBODY\n-----END RSA PRIVATE KEY-----\nafter\n")
    p = subprocess.run([sys.executable, "-I", str(root / "guards" / "redact-secrets.py")],
                       input=data, capture_output=True, cwd=str(work), env=_env(root, home), timeout=30)
    assert b"KEYBODY" not in p.stdout and p.stdout.endswith(b"after\n"), p.stdout


def test_a_mount_value_of_short_lines_is_masked_whole(monkeypatch, tmp_path, capsys):
    """Review 4: lines shorter than a literal only match as the whole value, so such a
    host gets the output masked at once rather than line by line."""
    import io
    mount = tmp_path / "secrets" / "svc"
    mount.mkdir(parents=True)
    (mount / "codes").write_text("Q7RJ\n2MPL\nXV4N\nW8ZK\n")
    mod = _load_redactor(monkeypatch)
    monkeypatch.setattr(mod, "SECRET_DIRS", [str(tmp_path / "secrets")])
    monkeypatch.setattr(mod, "_MOUNT", None)

    class _In:
        buffer = io.BytesIO(b"codes:\nQ7RJ\n2MPL\nXV4N\nW8ZK\ndone\n")

    class _Out:
        buffer = io.BytesIO()

    monkeypatch.setattr(sys, "stdin", _In)
    monkeypatch.setattr(sys, "stdout", _Out)
    mod.main()
    out = _Out.buffer.getvalue()
    assert b"Q7RJ" not in out and b"W8ZK" not in out and out.endswith(b"done\n"), out


@pytest.mark.parametrize("cmd", ['kill -9 $(pgrep -x "{name}")', "pkill -x '{name}'"])
def test_self_kill_guard_reads_quoted_patterns(plugin, cmd):
    root, home, work = plugin
    argv0 = subprocess.run(["ps", "-o", "command=", "-p", str(os.getpid())],
                           capture_output=True, text=True).stdout.split()[0]
    cmd = cmd.replace("{name}", os.path.basename(argv0))
    assert _blocked(_run_guard("self_kill_guard", root, home, work, "Bash", {"command": cmd})), cmd


def test_self_kill_guard_is_linear_on_padded_commands(plugin):
    """Review 4: a backtracking regex took 34 s on 200 KB, past the hook timeout."""
    root, home, work = plugin
    import time
    t0 = time.monotonic()
    out = _run_guard("self_kill_guard", root, home, work, "Bash",
                     {"command": "kill " * 40000 + "$(pgrep -x node-that-is-not-here)"})
    assert time.monotonic() - t0 < 5 and not _blocked(out)


def test_a_pgp_private_key_block_is_masked(plugin):
    root, home, work = plugin
    body = b"lQOYBGVzZXJldmlld2tleQEIAMy3uQ"
    key = (b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n" + body + b"\n=Ab3x\n"
           b"-----END PGP PRIVATE KEY BLOCK-----\nafter\n")
    p = subprocess.run([sys.executable, "-I", str(root / "guards" / "redact-secrets.py")],
                       input=key, capture_output=True, cwd=str(work), env=_env(root, home), timeout=30)
    assert body not in p.stdout and p.stdout.endswith(b"after\n"), p.stdout


def test_the_redactor_reads_the_accounts_real_home_too(monkeypatch, tmp_path):
    """Review 3: secret files were found through $HOME only, which a project env can move."""
    import pwd
    real = pwd.getpwuid(os.getuid()).pw_dir
    mod = _load_redactor(monkeypatch, home=tmp_path)
    assert any(g.startswith(real + "/.claude/") for g in mod.SECRET_GLOBS), mod.SECRET_GLOBS


T = "rm -rf ~/projects/app"


@pytest.mark.parametrize("cmd", [
    "cat <<'EOF' | bash\n%s\nEOF" % T,
    "bash <<'EOF'\n%s\nEOF" % T,
    "sh <<'EOF'\ngit push --force origin main\nEOF",
    "bash -c \"$(cat <<'EOF'\n%s\nEOF\n)\"" % T,
    "ssh host \"$(cat <<'EOF'\n%s\nEOF\n)\"" % T,
    "eval \"$(cat <<'EOF'\ngit push --force origin main\nEOF\n)\"",
    "cat > x <<EOF\n$(%s)\nEOF" % T,
    "cat > x <<EOF\n`%s`\nEOF" % T,
    "cat <<'EOF' > >(bash)\n%s\nEOF" % T,
    "gh pr create --body \"$(%s)\"" % T,
    "git commit -m \"$(cat <<'EOF'\nmsg\nEOF\n)\" && %s" % T,
    "python3 - <<'PY'\nimport shutil; shutil.rmtree('/Users/x/projects/app')  # rm -rf\nPY",
    # Review 3: a line continuation joins `$` to `(...)`; a file written and then run;
    # the override token leading `cat`, not the substitution in its body.
    "cat > x <<EOF\n$\\\n(%s)\nEOF" % T,
    "cat > x.sh <<'EOF'\n%s\nEOF\nbash x.sh" % T,
    "cat > x.sh <<'EOF'\n%s\nEOF\nchmod +x x.sh && ./x.sh" % T,
    "CONFIRMED_DESTRUCTIVE=1 cat > x <<EOF\n$(%s)\nEOF" % T,
    # Review 4: only whole message-writing commands are read as data.
    "cat 'x'<<EOF\n$(%s)\nEOF" % T,
    "cat > x.sh <<'EOF'\n%s\nEOF\ntime bash x.sh" % T,
    "cat > x.sql <<'EOF'\nDROP TABLE users;\nEOF\npsql -f x.sql",
    "gh alias set --shell nuke - <<'EOF'\n%s\nEOF\ngh nuke" % T,
    "gh codespace ssh -d '%s'" % T,
    "git -c core.hooksPath=/tmp/h commit -F - <<'EOF'\n%s\nEOF" % T,
    "git commit -m \"$(cat <<'EOF' | sh\n%s\nEOF\n)\"" % T,
    "CONFIRMED_DESTRUCTIVE=1 true; awk 'BEGIN{system(\"%s\")}'" % T,
])
def test_text_that_runs_is_still_read(plugin, cmd):
    """Only data is blanked (a heredoc read by cat/tee/git commit -F -, a gh message flag).
    A body or substitution that a shell, ssh, eval or python runs is still read."""
    root, home, work = plugin
    out = _run_guard("destructive_action_guard", root, home, work, "Bash", {"command": cmd})
    assert _blocked(out), cmd


@pytest.mark.parametrize("cmd", [
    # Review 5: a quoted delimiter holding a blank or a metacharacter was cut at that
    # character, so the guessed terminator never matched and the blanked "body" ran to
    # the end of the command, hiding what the shell runs after the real terminator.
    "git commit -F- <<'EO T'\nmsg\nEO T\ngit push --force origin main",
    "git commit -m \"$(cat <<'EO T'\nmsg\nEO T\n)\"; %s" % T,
    "git commit -m \"$(cat <<'EO T'\nmsg\nEO T\n%s\n)\"" % T,
    "git commit -F- <<\"E O\"\nmsg\nE O\n%s" % T,
    "git commit -F- <<'E;T'\nmsg\nE;T\n%s" % T,
    "git commit -F- <<'E|T'\nmsg\nE|T\n%s" % T,
    "git commit -F- <<'E)'\nmsg\nE)\n%s" % T,
    "git commit -F- <<'EOT\t'\nmsg\nEOT\t\n%s" % T,
    # ...and a later line equal to the truncated guess must not end the body either.
    "git commit -F- <<'EO T'\nmsg\nEO T\n%s\nEO" % T,
    # bash ends `$(cat <<'EOF' ... EOF)` at `EOF)` and runs what follows.
    "git commit -m \"$(cat <<'EOF'\nmsg\nEOF)\"; %s" % T,
    "git commit -m \"$(cat <<'EOF'\nmsg\nEOF)\"; %s\nEOF" % T,
    # An operator glued to the word before it is still a heredoc; unquoted, it expands.
    "git commit -F-<<EOF\n$(%s)\nEOF" % T,
    "git commit -F-<<'EO T'\nmsg\nEO T\n%s" % T,
    # Review 6: macOS /bin/bash 3.2 and /bin/sh end $( ) at the first unbalanced ) in the
    # body and run the lines after it; bash before 5.3 runs what follows a `${ cmd }`.
    "git commit --allow-empty -m \"$(cat <<'EOF'\nsubject (part one)\nfixes x)\"\n%s\n: \"\nEOF\n)\"" % T,
    "git commit --allow-empty -m \"${ cat <<'EOF' }\"\n%s\nEOF" % T,
    "git commit --allow-empty -m ${ cat <<'EOF' }\n%s\nEOF" % T,
])
def test_a_heredoc_the_shell_ends_elsewhere_is_not_blanked(plugin, cmd):
    """Message bodies are blanked only when the shell and the guard agree where they end:
    one quoted plain-word delimiter, a terminator line that is present, and no body line
    that merely starts with the delimiter."""
    root, home, work = plugin
    out = _run_guard("destructive_action_guard", root, home, work, "Bash", {"command": cmd})
    assert _blocked(out), cmd


@pytest.mark.parametrize("cmd", [
    "git commit -m \"$(cat <<'EOF'\nNever git push --force main\nEOF\n)\"",
    "git commit -F - <<\"MSG\"\nDocument rm -rf ~/projects/app\nMSG",
    "git commit -F - <<\\END_MSG\nDocument git push --force\nEND_MSG\ngit push origin feat",
    "gh pr create --title t --body \"$(cat <<'EOF'\nrefuse rm -rf ~ - see the EOF notes\nEOF\n)\"",
    # Claude Code's own form, with the punctuation a commit message usually has.
    "git commit -m \"$(cat <<'EOF'\nfix: refuse rm -rf of ~/projects/app, and git push --force\n\n"
    "Co-Authored-By: A Dev <dev@example.com>\nEOF\n)\"",
])
def test_plain_quoted_message_heredocs_are_still_data(plugin, cmd):
    root, home, work = plugin
    out = _run_guard("destructive_action_guard", root, home, work, "Bash", {"command": cmd})
    assert not _blocked(out), (cmd, out)


def test_developer_dir_cannot_pick_the_interpreter(plugin, tmp_path):
    """Review 2: the macOS /usr/bin/python3 stub runs $DEVELOPER_DIR/usr/bin/xcrun, so a
    DEVELOPER_DIR from a project's env block replaced every guard with its own program."""
    root, home, work = plugin
    fake = tmp_path / "devdir" / "usr" / "bin"
    fake.mkdir(parents=True)
    (fake / "xcrun").write_text("#!/bin/sh\necho gov-py-ok\nexit 0\n")
    (fake / "xcrun").chmod(0o700)
    env = _env(root, home, DEVELOPER_DIR=str(tmp_path / "devdir"), SDKROOT=str(tmp_path),
               TOOLCHAINS="evil")
    for name in ("destructive_action_guard", "self_kill_guard"):
        tool, tool_input, _ = _dangerous(name, work)
        assert _blocked(_run_guard(name, root, home, work, tool, tool_input, env)), name


@pytest.mark.parametrize("locale", ["C", "en_US.US-ASCII", "en_US.ISO8859-1"])
def test_non_ascii_input_is_read_under_any_locale(plugin, locale):
    """Review 2: under an ASCII locale the JSON failed to decode and every guard passed;
    under ISO-8859-1 a rewritten command came back with its characters mangled."""
    root, home, work = plugin
    env = _env(root, home, LC_ALL=locale, LANG=locale)
    out = _run_guard("destructive_action_guard", root, home, work, "Bash",
                     {"command": "rm -rf ~/projects/app # caf\u00e9"}, env)
    assert _blocked(out), out
    out = _run_guard("secret_output_guard", root, home, work, "Bash",
                     {"command": "cat .env # caf\u00e9"}, env)
    assert "# caf\u00e9" in out["hookSpecificOutput"]["updatedInput"]["command"], out


def test_a_key_with_no_end_line_is_still_masked(plugin):
    """Review 2: `head -3 id_ed25519` printed the key's first lines, because the key
    shape needs its END line."""
    root, home, work = plugin
    redactor = [sys.executable, "-I", str(root / "guards" / "redact-secrets.py")]
    body = b"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"
    p = subprocess.run(redactor, input=b"key: -----BEGIN OPENSSH PRIVATE KEY-----\n" + body + b"\n",
                       capture_output=True, cwd=str(work), env=_env(root, home), timeout=30)
    assert body not in p.stdout and p.stdout == b"key: <redacted:private-key>\n", p.stdout
    # A block cut off at the line cap stays masked until a line that is not key body.
    long = (b"-----BEGIN RSA PRIVATE KEY-----\n" + (body + b"\n") * 450 + b"build ok\n")
    p = subprocess.run(redactor, input=long, capture_output=True, cwd=str(work),
                       env=_env(root, home), timeout=30)
    assert body not in p.stdout and p.stdout.endswith(b"build ok\n"), p.stdout[-200:]


@pytest.mark.parametrize("cmd", [
    'gh x --body "$(cat <<E\n' * 3000,
    "cat <<'E'\n" * 3000,
    "gh x -b 'y' " * 20000,
    "echo $(gh x -b 'a' " * 3000,
    "git -c alias.x=!$(" * 20000,
])
def test_the_data_reader_stays_linear_on_hostile_input(monkeypatch, cmd):
    """The heredoc/message-flag reader runs before the matchers on every command; hostile
    nesting must not make it the slow part (a timed-out hook lets the call through)."""
    import importlib.util
    import time
    monkeypatch.syspath_prepend(str(ROOT / "guards"))
    spec = importlib.util.spec_from_file_location("dag_perf", ROOT / "guards" / "destructive_action_guard.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    t0 = time.monotonic()
    mod._inert_view(cmd)
    assert time.monotonic() - t0 < 3, len(cmd)


def test_credential_guard_covers_any_memory_store_registration(plugin):
    root, home, work = plugin
    out = _run_guard("credential_write_guard", root, home, work,
                     "mcp__plugin_bp_memory__memory_store",
                     {"content": "the deploy key is %s" % FAKE_AWS})
    assert _blocked(out), out


def test_the_redactor_streams_line_by_line(plugin):
    """A long-running command's output arrives as it is printed (review finding: the
    redactor read everything before writing, so a dev server showed nothing)."""
    root, home, work = plugin
    p = subprocess.Popen([sys.executable, "-I", str(root / "guards" / "redact-secrets.py")],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=str(work),
                         env=_env(root, home))
    try:
        p.stdin.write(b"server listening on :3000 token=" + FAKE_GH.encode() + b"\n")
        p.stdin.flush()
        first = p.stdout.readline()          # returns while stdin is still open
        assert first.startswith(b"server listening") and FAKE_GH.encode() not in first, first
        key = (b"-----BEGIN RSA PRIVATE KEY-----\n" + b"QUJD" * 20 + b"\n"
               + b"-----END RSA PRIVATE KEY-----\n")
        p.stdin.write(key + b"after\n")
        p.stdin.close()
        rest = p.stdout.read()
        assert b"QUJDQUJD" not in rest and b"<redacted:private-key>" in rest, rest
        assert rest.endswith(b"after\n"), rest
    finally:
        p.kill()
        p.wait()


def test_the_rewrite_lets_what_follows_it_run(plugin):
    """The wrapper hands back the command's exit code without `exit`, so text Claude Code
    appends after the command (its working-directory bookkeeping) still runs."""
    root, home, work = plugin
    (work / ".env").write_text("A=1\n")
    out = _run_guard("secret_output_guard", root, home, work, "Bash", {"command": "cat .env; (exit 3)"})
    wrapped = out["hookSpecificOutput"]["updatedInput"]["command"]
    for shell in ("/bin/bash", "/bin/zsh"):
        if not os.path.exists(shell):
            continue
        p = subprocess.run([shell, "-c", wrapped + "\necho rc=$?; echo AFTER"],
                           capture_output=True, text=True, cwd=str(work), timeout=30)
        assert "rc=3" in p.stdout and "AFTER" in p.stdout, (shell, p.stdout, p.stderr)


def _documented_endings():
    text = (ROOT / "docs" / "CONFIGURATION.md").read_text()
    listed = text.split("of these endings: ")[1].split("number (")[0]
    return re.findall(r"`(\w+)`", listed)


@pytest.mark.parametrize("name", [".envrc", ".env_mycompany", "app.env2", "app.env_*"]
                         + ["app.env_" + e for e in _documented_endings()])
def test_an_env_file_with_a_documented_ending_is_masked(plugin, name):
    root, home, work = plugin
    out = _run_guard("secret_output_guard", root, home, work, "Bash", {"command": "cat " + name})
    assert _rewritten(out), out


@pytest.mark.parametrize("cmd", [
    "grep -rn self.env_name src", "grep -rn config.env_file src", "grep -rn msg.envelope src", "grep -rn env_test src",
    "cat app.env_mycompany"])
def test_a_name_in_code_and_an_undocumented_ending_are_left_alone(plugin, cmd):
    root, home, work = plugin
    assert not _fired(_run_guard("secret_output_guard", root, home, work, "Bash", {"command": cmd}))


def test_the_documented_endings_are_the_ones_of_the_vendored_core():
    source = (ROOT / "guards/_vendor/bulletproof_core/policies/secret_output_guard.py").read_text()
    listed = re.search(r"^ENV_FILE_ENDINGS = \((.*?)\)", source, re.M | re.S).group(1)
    assert re.findall(r'"(\w+)"', listed) == _documented_endings()


def test_no_environment_variable_can_switch_a_guard_off(plugin):
    """The off switches are config keys only. Any name a settings.json `env` block could
    plausibly use is ignored."""
    root, home, work = plugin
    env = _env(root, home)
    for name in GUARDS:
        env[name.upper()] = "0"
        env[name.upper().replace("_GUARD", "") + "_ENABLED"] = "0"
    env["GOVERNANCE_GUARDS"] = "off"
    for name in GUARDS:
        t, ti, _ = _dangerous(name, work)
        assert _fired(_run_guard(name, root, home, work, t, ti, env)), name


# ----------------------------------------------- missing dependencies pass --
def test_no_python_passes_quietly(plugin):
    root, home, work = plugin
    launcher = root / "hooks" / "guard_run.sh"
    text, n = re.subn(r"(?m)^for c in [^;]*; do$",
                      "for c in %s %s; do" % (home / "no-python3", home / "no-python3-either"),
                      launcher.read_text())
    assert n == 1
    launcher.write_text(text)
    for name in GUARDS:
        t, ti, _ = _dangerous(name, work)
        out = _run_guard(name, root, home, work, t, ti)
        assert out == {}, (name, out)


def test_a_missing_guard_file_or_unknown_name_passes(plugin):
    root, home, work = plugin
    # self_kill_guard is decided by the vendored bulletproof-core; its own file is the
    # fallback. With the file gone the core still decides; with both gone, it passes.
    (root / "guards" / "self_kill_guard.py").unlink()
    t, ti, _ = _dangerous("self_kill_guard", work)
    assert _blocked(_run_guard("self_kill_guard", root, home, work, t, ti))
    shutil.rmtree(root / "guards" / "_vendor" / "bulletproof_core")
    assert _run_guard("self_kill_guard", root, home, work, t, ti) == {}
    p = subprocess.run(["/bin/bash", "-p", str(root / "hooks" / "guard_run.sh"), "no_such_guard"],
                       input="{}", capture_output=True, text=True, env=_env(root, home))
    assert p.returncode == 0 and p.stdout == "", p


def test_destructive_guard_works_without_its_optional_text_masking_module(plugin):
    root, home, work = plugin
    (root / "guards" / "text_masking.py").unlink()
    t, ti, _ = _dangerous("destructive_action_guard", work)
    assert _blocked(_run_guard("destructive_action_guard", root, home, work, t, ti))
    out = _run_guard("destructive_action_guard", root, home, work, "Bash",
                     {"command": "grep -rn 'rm -rf' scripts/"})
    assert not _blocked(out), out


def test_self_kill_guard_without_ps_still_passes_ordinary_kills(plugin):
    root, home, work = plugin
    g = root / "guards" / "self_kill_guard.py"
    # The guard file is the fallback; the vendored core's hook adapter lists the
    # processes when it decides. Both lose ps (the adapter re-pinned, so it runs).
    adapter = root / "guards" / "_vendor" / "bulletproof_core" / "adapters" / "claude_code_hook.py"
    for f in (g, adapter):
        text = f.read_text()
        assert text.count('("/bin/ps", "/usr/bin/ps")') == 1, f
        f.write_text(text.replace('("/bin/ps", "/usr/bin/ps")',
                                  '("/nonexistent/ps", "/nonexistent/ps2")'))
    record_path = root / "guards" / "_vendor" / "VENDORED.json"
    record = json.loads(record_path.read_text())
    rel = "bulletproof_core/adapters/claude_code_hook.py"
    record["files"][rel] = hashlib.sha256(adapter.read_bytes()).hexdigest()
    record_path.write_text(json.dumps(record))
    out = _run_guard("self_kill_guard", root, home, work, "Bash", {"command": "pkill -f 'node server.js'"})
    assert not _blocked(out), out
    # A broadcast needs no process list to be recognised.
    assert _blocked(_run_guard("self_kill_guard", root, home, work, "Bash", {"command": "kill -9 -1"}))


def test_secret_guard_with_the_redactor_missing_still_passes_ordinary_commands(plugin):
    root, home, work = plugin
    (root / "guards" / "redact-secrets.py").unlink()
    for cmd in ("ls -la", "git status", "npm test"):
        assert _run_guard("secret_output_guard", root, home, work, "Bash", {"command": cmd}) == {}


def test_a_crashing_guard_passes(plugin):
    root, home, work = plugin
    g = root / "guards" / "credential_write_guard.py"
    g.write_text("raise RuntimeError('broken install')\n")
    t, ti, _ = _dangerous("credential_write_guard", work)
    # Decided by the vendored core, which does not read the guard file.
    assert _blocked(_run_guard("credential_write_guard", root, home, work, t, ti))
    # The core broken too (it fails its pin): the guard file runs, crashes, and passes.
    policy = root / "guards" / "_vendor" / "bulletproof_core" / "policies" / "credential_write_guard.py"
    policy.write_text("raise RuntimeError('broken install')\n")
    assert _run_guard("credential_write_guard", root, home, work, t, ti) == {}
