#!/usr/bin/env python3
"""Run one of the guards the plugin arms on install, unless its off switch is set.

hooks/hooks.json registers four guards through hooks/guard_run.sh, which runs this file
with the guard's name:

    destructive_action_guard   PreToolUse ""            (every tool, Monitor included)
    secret_output_guard        PreToolUse Bash|Monitor
    credential_write_guard     PreToolUse Write|Edit|MultiEdit|NotebookEdit + memory_store
    self_kill_guard            PreToolUse Bash          (Bash matchers see Monitor commands)

OFF SWITCHES. Each guard has its own key in ONE JSON config file, the first of these that
exists:

    1. guards.json beside this file (an administrator's file; root-owned in hardened mode)
    2. <your home>/.claude/governance/guards.json (yours)

    {"destructive_action_guard": false, "self_kill_guard": false}

A key set to false, 0, "off", "false", "no" or "0" switches that guard off; anything else,
or no key, leaves it on. The file is ignored (all guards stay on, with a note on stderr)
when it is a symlink, not a regular file, owned by anyone but you or root, group- or
world-writable, larger than 64 KiB, or not a JSON object. With a root-owned policy
directory (GOVERNANCE_POLICY_DIR set) only the administrator's file (1) is read.

NOTHING FROM THE ENVIRONMENT. A settings.json `env` block, a project's included, reaches
every hook process. So there is no environment variable for the switches, and "your home"
is the home directory the password database records for your user id: never $HOME and
never $CLAUDE_CONFIG_DIR, either of which a repository could point at a guards.json of its
own. For the same reason the destructive-action guard's session-wide environment override
(CLAUDE_CONFIRMED_DESTRUCTIVE) is not honoured for the copy armed here.

LIMIT, STATED PLAINLY: a file you own is a file the session can rewrite too. Hardened mode
(docs/HARDENED-MODE.md) closes that by installing an administrator's guards.json beside the
guards, root-owned; when it exists, yours is not read.

The guard runs in this process (runpy), with the same argv[0], __file__ and interpreter as
when it is run directly, so its own behaviour and failure posture are unchanged, apart
from the PLUGIN_ARMED flag it is given.
"""
import json
import os
import pwd
import runpy
import stat
import sys

GUARDS = (
    "destructive_action_guard",
    "secret_output_guard",
    "credential_write_guard",
    "self_kill_guard",
)
CONFIG_BASENAME = "guards.json"
CONFIG_MAX_BYTES = 64 * 1024
OFF_WORDS = frozenset({"off", "false", "no", "0"})
HERE = os.path.dirname(os.path.abspath(__file__))
# The account's home as the password database has it. Tests point a COPY of the plugin at
# a scratch home by editing this line; nothing at run time can change it.
USER_HOME = None


def _note(msg):
    try:
        sys.stderr.write("governance plugin_guard: %s\n" % msg)
    except Exception:
        pass


def _user_home():
    if USER_HOME:
        return USER_HOME
    try:
        return pwd.getpwuid(os.getuid()).pw_dir or None
    except (KeyError, OSError):
        return None   # a uid with no passwd entry: only the administrator's file applies


def config_paths():
    """The candidate config files, in the order they are tried."""
    paths = [os.path.join(HERE, CONFIG_BASENAME)]
    home = _user_home()
    if os.environ.get("GOVERNANCE_POLICY_DIR") is None and home:
        paths.append(os.path.join(home, ".claude", "governance", CONFIG_BASENAME))
    return paths


def read_config_file(path):
    """(JSON object, problem). (None, None) when the file does not exist. Never raises."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return None, None
    except OSError as e:
        return None, "cannot be opened (%s)" % type(e).__name__
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_uid not in (0, os.getuid()):
            return None, "owned by uid %d, not by you or root" % st.st_uid
        if st.st_mode & 0o022:
            return None, "group- or world-writable"
        if st.st_size > CONFIG_MAX_BYTES:
            return None, "larger than %d bytes" % CONFIG_MAX_BYTES
        data = os.read(fd, CONFIG_MAX_BYTES + 1)
    except OSError as e:
        return None, "cannot be read (%s)" % type(e).__name__
    finally:
        os.close(fd)
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, "not valid JSON"
    if not isinstance(obj, dict):
        return None, "not a JSON object"
    return obj, None


def load_config():
    """(settings, path or None). The first existing file wins; a refused one counts as
    found and yields no settings, so a broken admin file never falls back to the user's."""
    for path in config_paths():
        obj, problem = read_config_file(path)
        if problem is not None:
            _note("%s ignored: %s; every guard stays on" % (path, problem))
            return {}, path
        if obj is not None:
            return obj, path
    return {}, None


def is_off(value):
    if value is False:
        return True
    if type(value) is int:
        return value == 0
    if isinstance(value, str):
        return value.strip().lower() in OFF_WORDS
    return False


def guard_enabled(name):
    """False only when the config file in use switches this guard off. Never raises."""
    try:
        settings, _ = load_config()
        return not is_off(settings.get(name, True))
    except Exception as exc:  # noqa: BLE001 - a broken switch must leave the guard on
        _note("config not read (%s); %s stays on" % (type(exc).__name__, name))
        return True


def main(argv):
    name = argv[1] if len(argv) > 1 else ""
    if name not in GUARDS:
        _note("unknown guard name %r (passing)" % name)
        return 0
    if not guard_enabled(name):
        try:
            sys.stdin.read()  # drain, so the writer never sees a broken pipe
        except Exception:
            pass
        return 0
    path = os.path.join(HERE, name + ".py")
    if not os.path.isfile(path):
        _note("%s is missing (passing)" % path)
        return 0
    sys.argv = [path]
    # The guard's directory first, as when it is run directly (python -I leaves it out).
    sys.path.insert(0, HERE)
    try:
        runpy.run_path(path, init_globals={"PLUGIN_ARMED": True}, run_name="__main__")
    except Exception as exc:  # noqa: BLE001 - the guards fail open on their own errors too
        _note("%s raised %s (passing)" % (name, type(exc).__name__))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
