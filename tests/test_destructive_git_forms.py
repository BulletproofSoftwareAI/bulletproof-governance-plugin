"""destructive_action_guard: git's global options, force-push forms and flag order (0.3.14).

The finding: `git -C /work/smoke-clone push --force origin HEAD:main` was not refused,
because every git pattern needed the subcommand straight after `git`. Each case runs the
guard as Claude Code does (a PreToolUse payload on stdin) and reads its decision. The
command strings live here, not on a shell command line, so running this suite does not
trip the guard installed on the machine that runs it.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "guards" / "destructive_action_guard.py"
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "PYTHONDONTWRITEBYTECODE": "1"}


def decide(cmd, python=sys.executable):
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})
    p = subprocess.run([python, str(GUARD)], input=payload, capture_output=True,
                       text=True, timeout=30, env=ENV)
    assert p.returncode == 0, p.stderr
    if not p.stdout.strip():
        return "allow", ""
    out = json.loads(p.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny", out
    return "deny", out["permissionDecisionReason"]


def _load():
    spec = importlib.util.spec_from_file_location("dag_0314", GUARD)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


G = _load()

FORCE = "git force-push"

# ---------------------------------------------------------------------------------------
# 1. Global options between git and the subcommand (positive cases)
# ---------------------------------------------------------------------------------------
GLOBAL_FORCE_PUSH = [
    ("the finding", "git -C /work/smoke-clone push --force origin HEAD:main"),
    ("-C, short -f", "git -C repo push -f origin main"),
    ("-c k=v", "git -c core.editor=true push --force origin main"),
    ("-c quoted value with a space", 'git -c "user.name=A B" push --force origin main'),
    ("--git-dir=", "git --git-dir=/srv/r/.git push --force origin main"),
    ("--git-dir <p>", "git --git-dir /srv/r/.git push --force origin main"),
    ("--work-tree=", "git --work-tree=/srv/w push --force origin main"),
    ("--work-tree <p>", "git --work-tree /srv/w push --force origin main"),
    ("--namespace=", "git --namespace=ns push --force origin main"),
    ("--namespace <n>", "git --namespace ns push --force origin main"),
    ("--no-pager", "git --no-pager push --force origin main"),
    ("--bare", "git --bare push --force origin main"),
    ("-C double-quoted path with spaces", 'git -C "/Users/alice/My Repo" push --force'),
    ("-C single-quoted path with spaces", "git -C '/Users/alice/My Repo' push --force"),
    ("-C backslash-escaped space", "git -C /Users/alice/My\\ Repo push --force"),
    ("/usr/bin/git", "/usr/bin/git -C repo push --force origin main"),
    ("env-prefixed", "env GIT_TRACE=1 git -C repo push --force origin main"),
    ("assignment-prefixed", "GIT_TRACE=1 git -C repo push --force origin main"),
    ("several global options", "git --no-pager -c a.b=c -C repo --git-dir=x push --force"),
    ("-C twice", "git -C a -C b push --force origin main"),
    ("backslash-newline", "git -C repo \\\n  push --force origin main"),
    ("-C $(...)", "git -C $(pwd) push --force origin main"),
    ("-C \"$(...)\"", 'git -C "$(pwd)" push --force origin main'),
    ("-C backticks", "git -C `pwd` push --force origin main"),
    ("quoted subcommand", 'git -C repo "push" --force origin main'),
    ("inside ssh's quoted command", "ssh host 'git -C /srv/r push --force origin main'"),
    ("escaped quotes in sh -c", 'sh -c "git -C \\"/a b\\" push --force origin main"'),
    ("chained after a safe git", "git -C a status && git -C b push --force origin main"),
    ("a command in -C's value", 'git -C "$(git -C r push --force origin main)" status'),
    # The read-only exemption read the first non-dash word as the subcommand, so a
    # directory named after a safe subcommand made the whole segment exempt.
    ("-C value named status", "git -C status push --force origin main"),
    ("--git-dir value named log", "git --git-dir log push --force origin main"),
    ("--work-tree value named diff", "git --work-tree diff push -f origin main"),
]


@pytest.mark.parametrize("name,cmd", GLOBAL_FORCE_PUSH, ids=[c[0] for c in GLOBAL_FORCE_PUSH])
def test_force_push_behind_global_options_is_refused(name, cmd):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and FORCE in reason, (cmd, reason)


GLOBAL_OTHER = [
    ("reset --hard", "git -C repo reset --hard origin/main", "git reset --hard"),
    ("clean -fdx", "git -C repo clean -fdx", "git clean"),
    ("branch -D", "git --git-dir=/srv/r/.git branch -D feature", "force-delete a git branch"),
    ("tag -d", "git -c x.y=z tag -d v1", "delete a git tag"),
    ("filter-branch", "git --no-pager -C repo filter-branch --tree-filter true", "history rewrite"),
    ("filter-repo", "git -C 'My Repo' filter-repo --path x", "history rewrite"),
]


@pytest.mark.parametrize("name,cmd,desc", GLOBAL_OTHER, ids=[c[0] for c in GLOBAL_OTHER])
def test_other_destructive_subcommands_behind_global_options_are_refused(name, cmd, desc):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and desc in reason, (cmd, reason)


STAGING = [
    "git -C repo add .",
    'git -C "/a b" add -A',
    "git --git-dir=x --work-tree=y add --all",
    "git -c core.x=1 add .",
    "/usr/bin/git -C repo add -A",
]


@pytest.mark.parametrize("cmd", STAGING)
def test_wildcard_staging_behind_global_options_is_refused(cmd):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and "indiscriminate staging" in reason, (cmd, reason)


# -c, --config-env and --exec-path can make a read-only subcommand run a program
# (core.pager, for one), so the segment loses the read-only exemption and the matchers
# read the whole command.
EXECUTES = [
    "git -c core.pager='rm -rf /Users/alice/Code' log",
    "git --config-env core.pager=P log --grep 'rm -rf /Users/alice/x'",
    "git --config-env=core.pager=P log --grep 'rm -rf /Users/alice/x'",
    "git --exec-path=/opt/x log --grep 'rm -rf /Users/alice/x'",
]


@pytest.mark.parametrize("cmd", EXECUTES)
def test_config_injecting_options_lose_the_read_only_exemption(cmd):
    assert decide(cmd)[0] == "deny", cmd


# ---------------------------------------------------------------------------------------
# Negative controls: these must still run without a prompt
# ---------------------------------------------------------------------------------------
ALLOWED = [
    ("lease behind -C", "git -C x push --force-with-lease origin main"),
    ("lease and if-includes", "git push --force-with-lease --force-if-includes origin main"),
    ("plain push behind -C", "git -C x push origin main"),
    ("plain push, refspec without +", "git push origin HEAD:main"),
    ("push --follow-tags", "git push --follow-tags origin main"),
    ("a branch name holding -f", "git push origin feature-fix"),
    ("commit prose behind -C",
     'git -C x commit -m "never git push --force; never rm -rf /Users/alice/x"'),
    ("commit prose behind a quoted -C", 'git -C "/a b" commit -m "git reset --hard is gone"'),
    ("log behind --no-pager", 'git --no-pager log --oneline | grep -i "delete" | head -5'),
    ("log behind -C, prose in --grep", "git -C x log --grep 'rm -rf /Users/alice/x'"),
    ("status behind -C", "git -C repo status --short"),
    ("explicit pathspec behind -C", "git -C repo add src/app.py"),
    ("branch -d (merged only)", "git branch -d feature"),
    ("branch --delete (merged only)", "git branch --delete feature"),
    ("branch -d behind -C", "git -C repo branch -d feature"),
    ("branch -d with --sort=-refname", "git branch --sort=-refname -d feature"),
    ("reset --soft", "git reset --soft HEAD~1"),
    ("reset -q of a path", "git reset -q HEAD src/app.py"),
    # Other scratch exemptions stay: only the force-push loses it.
    ("scratch reset --hard", "git -C /private/tmp/claude-501/clone reset --hard"),
    ("scratch clean", "git -C /private/tmp/claude-501/clone clean -fdx"),
]


@pytest.mark.parametrize("name,cmd", ALLOWED, ids=[c[0] for c in ALLOWED])
def test_negative_controls_still_run(name, cmd):
    verdict, reason = decide(cmd)
    assert verdict == "allow", (cmd, reason)


# ---------------------------------------------------------------------------------------
# (a) A force-push is not exempt because its local paths are scratch
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "git -C /private/tmp/claude-501/clone push --force origin main",
    "cd /private/tmp/claude-501/clone && git push -f origin main",
    "git --git-dir=/var/folders/xy/T/r/.git push origin +main",
])
def test_force_push_from_a_scratch_clone_is_refused(cmd):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and FORCE in reason, (cmd, reason)
    assert "remote (the pushed-to repository" in reason


# ---------------------------------------------------------------------------------------
# (b) Force-push by +refspec and --mirror
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "git push origin +HEAD:main",
    "git push origin +main",
    "git push origin '+refs/heads/*:refs/heads/*'",
    'git push origin "+main"',
    "git push origin main +release",
    "git push --mirror origin",
    "git -C r push origin +main",
    "git push -uf origin main",
])
def test_plus_refspec_mirror_and_flag_clusters_are_force_pushes(cmd):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and FORCE in reason, (cmd, reason)


# ---------------------------------------------------------------------------------------
# (e) The subcommand's flags in any order before the destructive one
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("cmd,desc", [
    ("git reset -q --hard", "git reset --hard"),
    ("git reset HEAD~1 --hard", "git reset --hard"),
    ("git -C r reset --quiet --hard origin/main", "git reset --hard"),
    ("git branch -f -D feature", "force-delete a git branch"),
    ("git branch --delete --force feature", "force-delete a git branch"),
    ("git branch --force --delete feature", "force-delete a git branch"),
    ("git branch -d -f feature", "force-delete a git branch"),
    ("git branch -f -d feature", "force-delete a git branch"),
    ("git branch -df feature", "force-delete a git branch"),
    ("git branch -d --force feature", "force-delete a git branch"),
    ("git branch -vD feature", "force-delete a git branch"),
    ("git clean -d -f", "git clean"),
    ("git clean -f -d -x", "git clean"),
    ("git clean -fdx", "git clean"),
])
def test_flags_in_any_order_are_read(cmd, desc):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and desc in reason, (cmd, reason)


# ---------------------------------------------------------------------------------------
# The rewrite itself, and its cost
# ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("cmd,want", [
    ("git -C /a push --force", ["git push --force"]),
    ('git -C "/a b" --no-pager -c k=v push -f', ["git push -f"]),
    ("git --git-dir=/x --work-tree /y reset --hard", ["git reset --hard"]),
    ('git -C x "push" -f', ["git push -f"]),
    ("git push --force", ["git push --force"]),
    ("echo no git here", ["echo no git here"]),
    ("git -C a status && git -C b push -f", ["git status & & git push -f"]),
    ("git -c alias.p='push --force' p origin", ["git push --force origin"]),
    ("git --no-pager git --no-pager push -f", ["git push -f"]),
    ("ssh h 'git -C /r push -f'", ["git push -f"]),
    ("echo hi # git -C r push -f", ["echo hi"]),
    ("git push origin main 2>&1 --force", ["git push origin main 2>_1 --force"]),
])
def test_git_invocations(cmd, want):
    """Each expected line is produced (the backstop and rereads may add more)."""
    got = G._git_invocations(cmd)
    assert all(w in got for w in want), got


@pytest.mark.parametrize("args,want", [
    (["-C", "status", "push"], ("push", False)),
    (["--git-dir", "log", "commit"], ("commit", False)),
    (["--git-dir=x", "status"], ("status", False)),
    (["-c", "core.pager=x", "log"], ("log", True)),
    (["--config-env=a=B", "log"], ("log", True)),
    (["--exec-path=/x", "log"], ("log", True)),
    (["-C"], ("", False)),
    (["-c", "user.name=x", "-c", "user.email=y", "commit"], ("commit", False)),
    (["--shallow-file", "log", "push"], ("push", False)),
])
def test_git_subcommand(args, want):
    assert G._git_subcommand(args) == want


HOSTILE = [
    ("git -C " * 20000, None),
    ("git -C git " * 20000, None),
    ('git -C "' * 20000, None),
    ("git -C '" * 20000, None),
    ("git -C $(" * 20000, None),
    ('"$(' * 20000, None),
    ("git -C \\\"" * 20000, None),
    ("git reset " * 30000, "allow"),
    ("git branch " * 30000, "allow"),
    ("git push " * 30000, "allow"),
    ("git clean " * 30000, "allow"),
    ("git --no-pager " * 20000 + "push --force", "deny"),
    ('"$(' * 5000 + "git -C r push --force origin main", "deny"),
    ("git -c alias.x=!$(" * 20000, None),
    ("git -c 'alias.x=" + "a" * 5000 + "' " * 50 + "x", None),
    ("# don't\n" * 20000 + "git -C r push --force origin main", "deny"),
    # No EOF line: the whole rest is heredoc data, as in the shell, so nothing runs.
    ("cat <<EOF\n" * 5000 + "git -C r push --force origin main", None),
]


@pytest.mark.parametrize("cmd,verdict", HOSTILE, ids=[str(i) for i in range(len(HOSTILE))])
def test_long_hostile_commands_are_decided_quickly(cmd, verdict):
    """The guard fails open on an exception and Claude Code lets a timed-out hook through,
    so both are checked: the readers run without raising, and the verdict comes in time."""
    G._git_invocations(cmd)
    G._git_hits(cmd)
    t0 = time.monotonic()
    got = decide(cmd)[0]
    assert time.monotonic() - t0 < 10, len(cmd)
    if verdict:
        assert got == verdict, cmd[:80]


SYSTEM_PY = "/usr/bin/python3"


@pytest.mark.skipif(not (os.path.exists(SYSTEM_PY) and shutil.which(SYSTEM_PY)),
                    reason="no /usr/bin/python3 on this host")
@pytest.mark.parametrize("cmd,verdict", [
    ("git -C /work/smoke-clone push --force origin HEAD:main", "deny"),
    ("git branch -d feature", "allow"),
    ('git -C x commit -m "never git push --force"', "allow"),
])
def test_the_hook_python_gives_the_same_answers(cmd, verdict):
    """The hooks can run under the macOS system Python (3.9); the guard must give the
    same answers there."""
    assert decide(cmd, python=SYSTEM_PY)[0] == verdict


# ---------------------------------------------------------------------------------------
# Review round 1
# ---------------------------------------------------------------------------------------
R1_DENY = [
    # 1. A newline ends a command: a line ending in the word git is not a git call that
    #    swallows the next line's git.
    ("comment line ending in git", "# sync with git\ngit -C /work/r push --force origin main", FORCE),
    ("git --version, then the push", "git --version\ngit -C r push --force origin main", FORCE),
    ("comment, then wildcard staging", "# stage with git\ngit -C r add .", "indiscriminate staging"),
    # 2. Nested $( ) and ${ } with blanks are one word.
    ("nested $( )", "git -C $(dirname $(pwd)) push --force origin main", FORCE),
    ("${ } holding a blank", "git -C ${D:-a b} push --force origin main", FORCE),
    ("quotes inside $( ) inside quotes", 'git -C "$(dirname "a b")" push --force origin main', FORCE),
    ("stray quote in a heredoc", "cat <<'EOF'\ngit -C it's\nEOF\ngit -C r push --force origin main", FORCE),
    # 3. -c values that define what runs.
    ("-c alias", "git -c alias.yolo='push --force' yolo origin main", FORCE),
    ("-c alias, force flag in the args", "git -c alias.p=push p --force origin main", FORCE),
    ("-c ! alias", "git -c alias.x='!rm -rf /Users/alice/Code' x", "rm -rf"),
    # LOW 7 (round 2): a ! alias holding a git call is read through the alias line, not
    # the original text (which has no `git push` with --force after it).
    ("-c ! alias holding git", "git -c alias.x='!git -C /w push --force' x", FORCE),
    ("-c remote push refspec", "git -c remote.origin.push=+HEAD:refs/heads/main push origin", FORCE),
    ("-c remote mirror", "git -c remote.origin.mirror=true push origin", FORCE),
    ("--config-env alias", "git --config-env=alias.p=ENVVAR p origin main", "--config-env"),
    ("--config-env push", "git --config-env remote.origin.push=ENVVAR push origin", "--config-env"),
    # 4. --shallow-file takes the next word.
    ("--shallow-file", "git --shallow-file /dev/null push --force origin main", FORCE),
    ("--shallow-file named log", "git --shallow-file log push --force origin main", FORCE),
    # 5. Quoted names and $IFS.
    ("quoted git", '"git" -C r push --force origin main', FORCE),
    ("backslash git", "\\git -C r push --force origin main", FORCE),
    ("ANSI-C quoted subcommand", "git -C r $'push' --force origin main", FORCE),
    ("$IFS blanks", "git${IFS}push${IFS}--force origin main", FORCE),
    # 7 (part). tag --delete.
    ("tag --delete", "git -C r tag --delete v1", "delete a git tag"),
    ("tag flags before -d", "git tag -l -d v1", "delete a git tag"),
]


@pytest.mark.parametrize("name,cmd,desc", R1_DENY, ids=[c[0] for c in R1_DENY])
def test_review_round_1_bypasses_are_refused(name, cmd, desc):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and desc in reason, (cmd, reason)


R1_ALLOW = [
    # 8. user.name / user.email cannot run anything: the commit stays exempt.
    ("-c user.name/email commit",
     'git -c user.name=x -c user.email=y commit -m "never git push --force"'),
    ("-c alias to a safe command", "git -c alias.st=status st"),
    ("-c remote push refspec without +",
     "git -c remote.origin.push=HEAD:refs/heads/main push origin"),
    ("two lines, no force", "git --version\ngit -C r push origin main"),
    ("tag -a with a message", 'git tag -a v1 -m "release"'),
]


@pytest.mark.parametrize("name,cmd", R1_ALLOW, ids=[c[0] for c in R1_ALLOW])
def test_review_round_1_controls_still_run(name, cmd):
    verdict, reason = decide(cmd)
    assert verdict == "allow", (cmd, reason)


# ---------------------------------------------------------------------------------------
# Review round 2 (Marc: round 3, 2026-11-24)
# ---------------------------------------------------------------------------------------
R2_DENY = [
    # HIGH: a quote opened where the shell sees plain text moved the subcommand away.
    ("comment with an apostrophe",
     "# don't touch main\ngit -C '/work/smoke-clone' push --force origin HEAD:main", FORCE),
    ("heredoc body with an apostrophe",
     "git commit -F - <<'EOF'\nDon't\nEOF\ngit -C '/w' push --force origin main", FORCE),
    ("backtick inside single quotes", "git -c 'x.y=`' push --force origin main", FORCE),
    ("paren inside double quotes", 'git -c "x.y=(" push --force origin main', FORCE),
    ("escaped quote outside quotes", 'git -c x.y=\\" push --force origin main', FORCE),
    ("escaped quote inside $'...'", "git -c $'x.y=\\'' push --force origin main", FORCE),
    ("read-only head before a comment",
     "echo hi # don't\ngit -C r push --force origin main\necho '", FORCE),
    ("read-only heredoc before the push",
     "cat <<EOF\ncat don't\nEOF\ngit -C r push --force origin main\necho '", FORCE),
    ("bash heredoc body", "bash <<'EOF'\ngit -C r push --force origin main\nEOF", FORCE),
    # MEDIUM: aliases resolved in a loop.
    ("alias starting with an option", "git -c alias.p='--no-pager push --force' p origin main", FORCE),
    ("alias chain", "git -c alias.a=b -c alias.b='push --force' a", FORCE),
    ("! alias with escaped blanks", "git -c alias.x=\\!git\\ -C\\ /w\\ push\\ --force x", FORCE),
    ("mirror through an alias", "git -c alias.p=push -c remote.origin.mirror=true p origin", FORCE),
    ("--config-env alias reached by an alias", "git --config-env=alias.q=E -c alias.p=q p", "configuration"),
    ("alias loop", "git -c alias.a=b -c alias.b=a a", "configuration"),
    # LOWs.
    ("tag after a quoted git tag", 'env MSG="old git tag" git -C r tag -d v1', "delete a git tag"),
    ("tag v1 -d", "git tag v1 -d", "delete a git tag"),
    ("tag --sort then -d", "git tag --sort=-x -d v1", "delete a git tag"),
    ("quoted --force", "git -C r push --for''ce origin main", FORCE),
    ('quoted -f', 'git -C r push -""f origin main', FORCE),
    ("escaped -f", "git -C r push -\\f origin main", FORCE),
    ("$9 before the subcommand", "git -C r $9push --force origin main", FORCE),
    ("-u cluster past the cap", "git -C r push -" + "u" * 80 + "f origin main", FORCE),
    ("padded subcommand", 'git -C r p' + '""' * 40 + 'ush --force origin main', FORCE),
    ("2>&1 before --force", "git -C r push origin main 2>&1 --force", FORCE),
    ("include.path", "git -c include.path=/tmp/x push origin main", "configuration"),
    ("includeIf path", "git -c includeIf.onbranch:main.path=/tmp/x push origin main", "configuration"),
    ("remote named git", "git -C r push git --force", FORCE),
]


@pytest.mark.parametrize("name,cmd,desc", R2_DENY, ids=[c[0] for c in R2_DENY])
def test_review_round_2_bypasses_are_refused(name, cmd, desc):
    verdict, reason = decide(cmd)
    assert verdict == "deny" and desc in reason, (cmd, reason)


R2_ALLOW = [
    ("comment naming a force push", "git status  # then git -C r push --force"),
    ("heredoc to cat naming a push", "cat > notes.md <<'EOF'\nrun git push origin main\nEOF"),
    ("apostrophe in a commit message", 'git -C r commit -m "don\'t force"'),
    ("redirect, plain push", "git -C r push origin main 2>&1 | tail -3"),
    ("-c user.name commit", 'git -c user.name=x commit -m "git -C r push --force"'),
]


@pytest.mark.parametrize("name,cmd", R2_ALLOW, ids=[c[0] for c in R2_ALLOW])
def test_review_round_2_controls_still_run(name, cmd):
    verdict, reason = decide(cmd)
    assert verdict == "allow", (cmd, reason)


# The stripped-quotes backstop (and the rereads) read quoted text as commands, so these
# two were refused. A command that only writes messages now has its message text skipped
# (destructive_action_guard._inert_view), so both run again. Pinned so a change is seen.
BACKSTOP_FALSE_POSITIVES = [
    # 1. Prose naming a global-option git command, in a command that is not exempt.
    ("prose in a tag message", 'git tag -a v1 -m "never git -C x push --force"'),
    # 2. Quoted text whose dashes read as flags once the quotes are gone.
    ("a -d inside a tag message", 'git tag -a v1 -m "fix the -d flag"'),
]


@pytest.mark.parametrize("name,cmd", BACKSTOP_FALSE_POSITIVES,
                         ids=[c[0] for c in BACKSTOP_FALSE_POSITIVES])
def test_backstop_false_positives_are_known(name, cmd):
    assert decide(cmd)[0] == "allow", cmd
    # The same prose outside a message-only command is still read.
    assert decide(cmd + " && sh -c true")[0] == "deny", cmd
