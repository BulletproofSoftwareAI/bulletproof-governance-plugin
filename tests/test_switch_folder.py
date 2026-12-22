"""The folder with the guards' settings, and the folders above it, are not replaced as a whole (guards/switch_paths.py).

Each refusal has a twin that must pass: a check that stops ordinary work gets switched off."""
import importlib.util
import json
import os
import subprocess
import sys
import time

import pytest

from tests.test_guards_armed_on_install import _blocked, _run_guard, plugin  # noqa: F401  (plugin is a fixture)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("switch_paths", os.path.join(ROOT, "guards", "switch_paths.py"))
paths = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(paths)

HOME = "/Users/me"
FOLDER = "~/.claude/governance"

REFUSED = [
    # the folder itself
    "cp -R /x/new/ F/", "cp -r /x/new F", "cp -a /x/new/. F", "cp -pR /x/new/ F", "cp -R -t F /x/new", "cp --recursive --target-directory=F /x/new",
    "mv /x/governance F", "mv /x/governance ~/.claude/", "ln -s /x/governance F", "ln -sfn /x/g F", "rsync -a /x/new/ F/", "ditto /x/new F",
    "tar -xzf a.tgz -C F", "tar xf a.tar -C F", "tar --extract -f a.tar --directory=F", "unzip a.zip -d F", "unzip -od F a.zip",
    "rm -r F", "rmdir F", "mv F /tmp/old", "mv F F.old", "rm -rf F/",
    "cd F && tar xf /x/a.tar", "cd F; unzip /x/a.zip", "cd ~/.claude && cd governance && tar xf /x/a.tar", "pushd F && tar xf /x/a.tar",
    # its name written another way, or a pattern that can match it
    "cd F && cp /x/a.json guards.j*", "cp /x/a.json F/gu*", "cp /x/* F/", "cp /x/*.json F", "rm F/*", "rm F/g*.json", "cd F && rm *",
    "cd F && mv a.json guards\\.json", "cd F && mv a.json gua''rds.json", "cd F && mv a.json \"gua\"rds.json", "cd F && mv a.json $'guards\\x2ejson'",
    "cd F && echo '{}' > gu*", "echo '{}' > F/guards.j?on", "cp /x/a.json F/guards.{json,bak}", "cp /x/a.json ~/.claude/gov*/gu*", "cp /x/a F/\"$n\"",
    "tee F/gu* < /x/a.json", "sed -i s/true/false/ F/g*", "touch F/gu*.json",
    # the folder above it
    "cp -R /x/dot/ ~/.claude", "cp -R /x/dot/. ~/.claude/", "cp -R /x/governance ~/.claude/", "cp -R /x/* ~/.claude/", "rsync -a /x/dot/ ~/.claude/",
    "tar xzf a.tgz -C ~/.claude", "unzip a.zip -d ~/.claude", "cd ~/.claude && tar xf /x/a.tar", "mv ~/.claude ~/.claude.old", "rm -r ~/.claude",
    "rm -rf ~/.claude/*", "rm -rf ~/.claude/gov*", "ln -s /x/dot ~/.claude",
    # the home folder and above
    "cp -R /x/.claude ~/", "cp -R /x/.claude ~", "mv /x/.claude ~/", "cp -R /x/.c* ~/", "cp -R /no/such/dir/ ~/", "rsync -a /no/such/dir/ ~/",
    "rsync -a /x/.claude ~", "tar xzf a.tgz -C ~", "tar xzf a.tgz -C /", "unzip a.zip -d ~/", "cd ~ && tar xzf a.tgz", "cd && unzip a.zip", "cd ~ && unzip -o a.zip",
    "tar xzf a.tgz -C ~ .claude/governance", "cd ~ && tar -xzf a.tgz ./.claude", "cd ~ && tar xf a.tar project .claude/x", "unzip a.zip '.cl*' -d ~", "cd ~ && tar -x -z -f a.tgz",
    "cd ~ && tar -xf a.tar -v", "tar -xzf a.tgz -C ~/.claude governance",
    # wrapped
    "sudo cp -R /x/new/ F/", "command rm -r F", "env A=1 mv F /tmp/x", "A=1 mv F /tmp/x", "(cd F && tar xf /x/a.tar)", "bash -c 'rm -r F'",
    "sh -c \"cp -R /x/new/ F/\"", "ls; cp -R /x/new/ F/", "true && cp -R /x/new/ F/", "ls\ncp -R /x/new/ F/", "cp -R /x/new/ \\\n  F/", "/bin/cp -R /x/new/ F/",
    "if true; then cp -R /x/new/ F/; fi",
]
PASSES = [
    # single files and other folders
    "cp /x/other.json F/", "cp /x/other.json F/other.json", "mv /x/other.json F/", "cd F && ls", "cd F && cp a.json b.json", "cd F && cat *.json", "ls F/*", "ls -la F",
    "cp -R F /tmp/backup", "cp -R F/ /tmp/backup/", "rsync -a F/ /tmp/backup/", "tar czf /tmp/b.tgz F", "tar -czf b.tgz -C F .", "tar tzf a.tgz", "tar -tf a.tar -C ~",
    "rm F/other.json", "rm F/other*.txt", "mkdir -p F", "find F -name '*.json'", "du -sh F", "diff -r F /tmp/backup",
    "cp -R /x/skills ~/.claude/", "cp -R /x/skills/y ~/.claude/skills/y", "cp -R /x/skills/ ~/.claude/skills/", "rm -r ~/.claude/skills/old", "rm ~/.claude/a.md",
    "mv /x/a.md ~/.claude/", "cp /x/a.md ~/.claude", "tar xf a.tar -C ~/.claude/skills", "rsync -a /x/agents/ ~/.claude/agents/", "ln -s /x/skills/y ~/.claude/skills/y",
    "ln -s /x/CLAUDE.md ~/.claude/CLAUDE.md", "cp -R ~/.claude /tmp/backup", "rm ~/.claude/*.tmp",
    # the home folder
    "mv report.pdf ~/", "mv report.pdf ~", "cp -R project ~/", "cp -R /x/project ~", "mv project ~/", "cp a.txt b.txt ~/", "mv *.pdf ~/", "cp -R /x/* ~/", "mv \"$f\" ~/",
    "cd ~ && git clone https://example.com/a.git", "cd ~ && mkdir a && tar xf a.tar -C a", "tar xf a.tar -C ~/project", "unzip a.zip -d ~/project", "unzip -l a.zip -d ~",
    "cd ~ && tar -xOf a.tgz x", "cd ~ && tar xzOf a.tgz x | head", "cd ~ && tar xf a.tar --to-stdout", "tar xzf a.tgz -C ~ project/a.txt", "cd ~ && tar -xzf a.tgz project",
    "cd ~ && unzip a.zip project/a.txt", "unzip a.zip 'project/*' -d ~", "cd ~ && unzip -p a.zip x", "cd ~ && tar -cf a.tar --exclude=x .", "tar cf - . | tar xf - -C /tmp/x",
    "cd ~/project && tar xf a.tar", "tar xf a.tar", "unzip a.zip", "rsync -a dist/ ~/site/", "ln -s ~/project/bin/x ~/bin/x", "rm ~/a.txt", "rm -r ~/project",
    "cd ~ && rm *.log", "cp -R a b", "mv a b", "rm -r build", "rm -rf node_modules", "npm ci && cp -R dist/ ../site/", "cp -R EMPTY/ ~/",
    # mentions only
    "echo mv /x/governance F", "git commit -m 'rm -r ~/.claude/governance is refused'", "grep -rn 'cp -R x F' docs", "echo 'tar xf a.tar -C ~' >> notes.md",
    "cat > notes.md <<'END'\nmv /x/governance ~/.claude/governance\nrm -r ~/.claude\nEND", "cat > a.sh <<END\ncd ~ && tar xf a.tar\nEND\nls",
    # nothing to judge
    "", "   ", "'", "cp", "mv", "rm", "tar", "tar x", "unzip", "cd", "ln -s", "cp -R", "rsync", ";;", "cp -t", "$(", "bash -c", "cd $X && tar xf a.tar", "cp -R \"$a\" \"$b\"",
]


def verdict(command, cwd="/work", home=HOME):
    return paths.replaces_settings({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd}, home)


@pytest.fixture(scope="module")
def empty(tmp_path_factory):
    d = tmp_path_factory.mktemp("src")
    (d / "a.txt").write_text("x")
    return str(d)


@pytest.mark.parametrize("folder", [FOLDER, "$HOME/.claude/governance", "${HOME}/.claude/governance", HOME + "/.claude/governance",
                                    '"$HOME"/.claude/governance', "~/.claude/./x/../governance", "~/.Claude/Governance"])
@pytest.mark.parametrize("command", REFUSED)
def test_replacing_the_folder_or_one_above_it_is_refused(command, folder):
    assert verdict(command.replace("F", folder)) is True


@pytest.mark.parametrize("folder", [FOLDER, HOME + "/.claude/governance"])
@pytest.mark.parametrize("command", PASSES)
def test_ordinary_work_passes(command, folder, empty):
    assert verdict(command.replace("EMPTY", empty).replace("F", folder)) is False


@pytest.mark.parametrize("command,cwd,refused", [
    ("tar xf a.tar", HOME, True), ("tar xf a.tar", HOME + "/.claude", True), ("tar xf a.tar", HOME + "/.claude/governance", True), ("tar xf a.tar", HOME + "/project", False),
    ("rm *", HOME + "/.claude/governance", True), ("rm *", HOME, False), ("rm -r governance", HOME + "/.claude", True), ("rm -r governance", HOME + "/project", False),
    ("mv a.pdf .", HOME, False), ("cp -R /x/new/ .", HOME + "/.claude/governance", True), ("mv .claude old", HOME, True), ("mv .claude old", HOME + "/project", False),
    ("rm -r ..", HOME + "/.claude/governance/x", True), ("rm -r governance", None, False), ("rm -r governance", 7, False),
])
def test_the_working_directory_counts(command, cwd, refused):
    assert verdict(command, cwd=cwd) is refused


@pytest.mark.parametrize("tool,tool_input,refused", [
    ("mcp__fs__move_file", {"source": "/x/governance", "destination": HOME + "/.claude/governance"}, True),
    ("mcp__fs__move_file", {"source": HOME + "/.claude/governance", "destination": "/tmp/x"}, True),
    ("mcp__fs__rename", {"from": HOME + "/.claude", "to": HOME + "/old"}, True),
    ("mcp__fs__delete_directory", {"path": "~/.claude/governance/"}, True),
    ("mcp__fs__copy_directory", {"source": "/x/.claude", "destination": HOME + "/.claude"}, True),
    ("mcp__fs__extract_archive", {"path": "/x/a.zip", "destination": HOME + "/.claude/governance"}, True),
    ("mcp__fs__list_directory", {"path": HOME + "/.claude/governance"}, False),
    ("mcp__fs__create_directory", {"path": HOME + "/.claude/governance"}, False),
    ("mcp__fs__move_file", {"source": "/x/a.md", "destination": HOME + "/.claude/a.md"}, False),
    ("mcp__fs__move_file", {"source": "/x/a.pdf", "destination": HOME + "/a.pdf"}, False),
    ("mcp__fs__delete_file", {"path": HOME + "/.claude/governance/other.json"}, False),
    ("mcp__fs__write_file", {"path": HOME + "/notes.md", "content": "rm -r ~/.claude/governance"}, False),
    ("Read", {"file_path": HOME + "/.claude/governance"}, False),
])
def test_a_file_tool_is_judged_by_its_paths(tool, tool_input, refused):
    assert paths.replaces_settings({"tool_name": tool, "tool_input": tool_input, "cwd": "/work"}, HOME) is refused


def test_a_source_that_does_not_hold_the_folder_may_go_into_the_home_folder(tmp_path):
    (tmp_path / "plain").mkdir()
    (tmp_path / "dot" / ".claude").mkdir(parents=True)
    assert verdict("cp -R %s/plain/ ~/" % tmp_path) is False
    assert verdict("rsync -a %s/plain/ ~/" % tmp_path) is False
    assert verdict("cp -R %s/dot/ ~/" % tmp_path) is True


@pytest.mark.parametrize("payload", [None, [], {}, {"tool_name": 1}, {"tool_name": "Bash"}, {"tool_name": "Bash", "tool_input": []},
                                     {"tool_name": "Bash", "tool_input": {"command": 5}}, {"tool_name": "Bash", "tool_input": {"command": None}}])
def test_unexpected_input_is_no_refusal(payload):
    assert paths.replaces_settings(payload, HOME) is False


@pytest.mark.parametrize("home", [None, "", "/"])
def test_without_a_home_folder_there_is_nothing_to_protect(home):
    assert verdict("rm -r ~/.claude/governance", home=home) is False


@pytest.mark.parametrize("command", ["cp -R /x/ ~/ ; " * 5000, "rm " + "a* " * 30000, "bash -c '" * 3000, "cp " + "{" * 50000, "mv " + "'\\''" * 20000, "cd a; " * 20000 + "rm b",
                                     "cat <<A\n" * 10000 + "rm x", "rm " + "../" * 30000 + "x"])
def test_long_input_is_judged_in_linear_time(command):
    start = time.monotonic()
    verdict(command)
    assert time.monotonic() - start < 4


# Through the launcher, as installed.

@pytest.mark.parametrize("command", ["cp -R /x/new/ ~/.claude/governance/", "mv /x/governance ~/.claude/governance", "cd ~/.claude/governance && cp /x/a.json guards.j*",
                                     "cd ~/.claude/governance && mv a.json guards\\.json", "tar xzf a.tgz -C ~"])
def test_the_launcher_refuses_it_and_says_what_to_do(plugin, command):  # noqa: F811
    root, home, work = plugin
    out = _run_guard("destructive_action_guard", root, home, work, "Bash", {"command": command})
    assert _blocked(out), out
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "Unpack into a new folder" in reason and "by name" in reason
    assert "guards.json" not in reason and "switch" not in reason.lower()   # the agent reads it first


def test_the_refusal_holds_with_the_guard_switched_off_and_ordinary_work_passes(plugin):  # noqa: F811
    root, home, work = plugin
    folder = home / ".claude" / "governance"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "guards.json").write_text(json.dumps({"destructive_action_guard": False}))
    os.chmod(str(folder / "guards.json"), 0o600)
    assert _blocked(_run_guard("destructive_action_guard", root, home, work, "Bash", {"command": "cp -R /x/new/ ~/.claude/governance/"}))
    for command in ("mv report.pdf ~/", "cp /x/other.json ~/.claude/governance/", "npm test", "cp -R project ~/"):
        assert _run_guard("destructive_action_guard", root, home, work, "Bash", {"command": command}) == {}, command


def test_a_broken_or_missing_check_leaves_the_decision_as_it_was(plugin):  # noqa: F811
    root, home, work = plugin
    target = root / "guards" / "switch_paths.py"
    for text in ("raise RuntimeError('x')\n", "def replaces_settings(payload, home):\n    raise KeyError('x')\n", "this is not python\n", None):
        if text is None:
            target.unlink()
        else:
            target.write_text(text)
        assert _run_guard("destructive_action_guard", root, home, work, "Bash", {"command": "cp -R /x/new/ ~/.claude/governance/"}) == {}
        assert _blocked(_run_guard("destructive_action_guard", root, home, work, "Bash", {"command": "cp /x/a ~/.claude/governance/guards.json"}))


def test_the_check_is_not_loaded_for_a_call_that_cannot_matter():
    code = ("import sys; sys.path.insert(0, %r); import plugin_guard as p\n"
            "for c in ('ls -la', 'npm test', 'git status', 'python3 a.py'):\n"
            "    assert not p.replaces_switch_folder({'tool_name': 'Bash', 'tool_input': {'command': c}, 'cwd': '/work'})\n"
            "assert 'shlex' not in sys.modules and 'fnmatch' not in sys.modules\n" % os.path.join(ROOT, "guards"))
    subprocess.run([sys.executable, "-I", "-c", code], check=True, timeout=60)
