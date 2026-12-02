#!/bin/bash
set -euo pipefail
cd /
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/var/root
for v in $(/usr/bin/env | /usr/bin/sed -n 's/^\(PYTHON[A-Z_]*\)=.*/\1/p'); do unset "$v"; done
unset BASH_ENV ENV CDPATH GIT_DIR GIT_WORK_TREE GIT_CONFIG GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
umask 022
PY="/usr/bin/python3 -I"
# change-impact-ctl.sh: emergency control for the change-impact gate (spec §11.3, §11.5, §19.8).
# Installed root:wheel 0755 at /usr/local/governance-lib/change-impact-ctl.sh by the installer.
#
#   /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --status        any user
#   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow   gate logs only
#   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --live     gate enforces again
#   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --revert   remove the 3 hooks
#
# Gate hooks are identified by their generated form with any env -i allowlist (REVERTFILTER,
# byte-identical to build_settings_candidate.py), so --revert works after the host allowlist
# changes (adversarial F3). Every root write goes through SAFEIO.

GOV=/Users/alice/.claude/scripts/governance
LIB=/usr/local/governance-lib
SETTINGS="/Library/Application Support/ClaudeCode/managed-settings.json"
SENTINEL="$LIB/change-impact-gate.mode"
GATE_FILES="change_impact_gate.py impact_ledger.py change_impact_classifier.py change_impact_fingerprint.py change_impact_probe.py"

SAFEIO_PY='
# BEGIN SAFEIO
import errno
import fcntl
import os
import stat

SAFEIO_READ_CAP = 4 * 1024 * 1024
_TEST_HOOK_AFTER_REPLACE = None


class SafeIOError(Exception):
    pass


def open_dir_nofollow(path):
    """Open an absolute directory from /, one component at a time, never following a symlink."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise SafeIOError("not an absolute path: %r" % (path,))
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise SafeIOError("%s has . or .. components" % path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for p in parts:
            try:
                nfd = os.open(p, flags, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SafeIOError("%s: component %s is a symlink or not a directory" % (path, p))
                raise SafeIOError("%s: cannot open component %s: %s" % (path, p, exc.strerror))
            os.close(fd)
            fd = nfd
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_fd(fd, cap):
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise SafeIOError("larger than %d bytes" % cap)
        chunks.append(chunk)
    return b"".join(chunks)


def read_settings(path, uid=0, writable_ok=False):
    """Bytes of a regular file owned by uid: O_NOFOLLOW|O_NONBLOCK open, fstat, then a blocking read (R4-1)."""
    dfd = open_dir_nofollow(os.path.dirname(path))
    try:
        try:
            fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SafeIOError("%s is a symlink (refused)" % path)
            raise SafeIOError("cannot open %s: %s" % (path, exc.strerror))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SafeIOError("%s is not a regular file" % path)
            if st.st_uid != uid:
                raise SafeIOError("%s is owned by uid %d, expected %d" % (path, st.st_uid, uid))
            if not writable_ok and st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise SafeIOError("%s is group- or world-writable" % path)
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)
            return _read_fd(fd, SAFEIO_READ_CAP)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def _unlink_quiet(dfd, name):
    try:
        os.unlink(name, dir_fd=dfd)
    except OSError:
        pass


def _write_tmp(dfd, data, mode, uid, gid):
    name = ".ci-install." + os.urandom(8).hex()
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        _unlink_quiet(dfd, name)
        raise
    os.close(fd)
    return name


def _current(dfd, base):
    """None when absent, else (bytes, mode, uid, gid) of the regular file; anything else is refused."""
    try:
        st = os.stat(base, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise SafeIOError("destination %s is a symlink or not a regular file" % base)
    fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        return (_read_fd(fd, SAFEIO_READ_CAP), stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid)
    finally:
        os.close(fd)


def _verify(dfd, base, data, mode, uid):
    st = os.stat(base, dir_fd=dfd, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        return "not a regular file after the rename"
    if st.st_uid != uid:
        return "owned by uid %d after the rename, expected %d" % (st.st_uid, uid)
    if stat.S_IMODE(st.st_mode) != mode:
        return "mode %o after the rename, expected %o" % (stat.S_IMODE(st.st_mode), mode)
    fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        if _read_fd(fd, SAFEIO_READ_CAP + len(data)) != data:
            return "content differs after the rename"
    finally:
        os.close(fd)
    return None


def _place(dfd, base, data, mode, uid, gid, hook):
    name = _write_tmp(dfd, data, mode, uid, gid)
    try:
        os.replace(name, base, src_dir_fd=dfd, dst_dir_fd=dfd)
    except OSError:
        _unlink_quiet(dfd, name)
        raise
    if hook is not None:
        hook(dfd, base)
    return _verify(dfd, base, data, mode, uid)


def safe_install(data, dst, mode, uid=0, gid=0):
    """Write data to dst atomically (R4-NB steps 1-6); on a failed verify restore the previous file."""
    base = os.path.basename(dst)
    if not base or base in (".", ".."):
        raise SafeIOError("bad destination %r" % (dst,))
    dfd = open_dir_nofollow(os.path.dirname(dst))
    try:
        dst_dir = os.fstat(dfd)
        if dst_dir.st_uid != uid or dst_dir.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SafeIOError("%s is not owned by uid %d or is group/world-writable" % (os.path.dirname(dst), uid))
        prev = _current(dfd, base)
        try:
            err = _place(dfd, base, data, mode, uid, gid, _TEST_HOOK_AFTER_REPLACE)
        except OSError as exc:
            raise SafeIOError("%s: write failed: %s" % (dst, exc))
        if err is None:
            return None
        try:
            if prev is None:
                _unlink_quiet(dfd, base)
            else:
                again = _place(dfd, base, prev[0], prev[1], prev[2], prev[3], None)
                if again is not None:
                    raise SafeIOError(again)
        except (OSError, SafeIOError) as exc:
            raise SafeIOError("%s: %s; RESTORE FAILED: %s" % (dst, err, exc))
        raise SafeIOError("%s: %s (previous content restored)" % (dst, err))
    finally:
        os.close(dfd)


SAFEIO_TREE_DEPTH = 32


def _parent_fd(path, parent_uid):
    """(fd of the parent opened with O_NOFOLLOW from /, base name); the parent must be owned by
    parent_uid and not group/world-writable (CISO N1, review of 3d59a5b)."""
    base = os.path.basename(path) if isinstance(path, str) else ""
    if not base or base in (".", ".."):
        raise SafeIOError("bad path %r" % (path,))
    dfd = open_dir_nofollow(os.path.dirname(path))
    try:
        st = os.fstat(dfd)
        if st.st_uid != parent_uid or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SafeIOError("%s is not owned by uid %d or is group/world-writable" % (os.path.dirname(path), parent_uid))
    except BaseException:
        os.close(dfd)
        raise
    return dfd, base


def safe_unlink(path, parent_uid):
    """Remove a file or symlink by name under its fd-opened parent; absent is fine, a dir is refused."""
    dfd, base = _parent_fd(path, parent_uid)
    try:
        try:
            st = os.stat(base, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if stat.S_ISDIR(st.st_mode):
            raise SafeIOError("%s is a directory (refused)" % path)
        os.unlink(base, dir_fd=dfd)
        return True
    finally:
        os.close(dfd)


def sweep_tmp(dirpath, dir_uid):
    """Remove the .ci-install.* temp files a killed SAFEIO writer left in dirpath."""
    dfd = open_dir_nofollow(dirpath)
    try:
        if os.fstat(dfd).st_uid != dir_uid:
            raise SafeIOError("%s is not owned by uid %d" % (dirpath, dir_uid))
        n = 0
        for name in os.listdir(dfd):
            if name.startswith(".ci-install."):
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if not stat.S_ISDIR(st.st_mode):
                    os.unlink(name, dir_fd=dfd)
                    n += 1
        return n
    finally:
        os.close(dfd)


def _open_child_dir(dfd, name, path):
    try:
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise SafeIOError("%s is a symlink or not a directory" % path)
        raise SafeIOError("cannot open %s: %s" % (path, exc.strerror))


def safe_set_dir(path, uid, gid, mode, parent_uid, create=False):
    """fchown/fchmod a directory opened by fd under its fd-opened parent (mkdirat first if create)."""
    dfd, base = _parent_fd(path, parent_uid)
    try:
        if create:
            try:
                os.mkdir(base, 0o700, dir_fd=dfd)
            except FileExistsError:
                pass
        fd = _open_child_dir(dfd, base, path)
        try:
            os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)


def chown_files(dirpath, dir_uid, uid, gid, expected_owner, names):
    """CISO R1 (review of 3a9459f): chown ONLY the listed names in dirpath, never recursively.
    Each must be a regular file with exactly one link and owned by expected_owner, checked on
    the fd it is chowned through; anything else is skipped and reported. Returns the skips."""
    dfd = open_dir_nofollow(dirpath)
    skipped = []
    try:
        st = os.fstat(dfd)
        if st.st_uid != dir_uid or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SafeIOError("%s is not owned by uid %d or is group/world-writable" % (dirpath, dir_uid))
        for name in names:
            if not name or "/" in name or name in (".", ".."):
                skipped.append((name, "bad name"))
                continue
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            except FileNotFoundError:
                continue
            except OSError as exc:
                skipped.append((name, "symlink or unreadable (%s)" % exc.strerror))
                continue
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    skipped.append((name, "not a regular file"))
                elif fst.st_nlink != 1:
                    skipped.append((name, "has %d hard links" % fst.st_nlink))
                elif fst.st_uid != expected_owner:
                    skipped.append((name, "owned by uid %d, expected %d" % (fst.st_uid, expected_owner)))
                else:
                    os.fchown(fd, uid, gid)
            finally:
                os.close(fd)
    finally:
        os.close(dfd)
    return skipped
# END SAFEIO
'

REVERTFILTER_PY='
# BEGIN REVERTFILTER
VAL_ROLE = "revert"
# BEGIN VALIDATOR
import json
import sys

# Revision 5.3 (spec §19.12): each command is exactly what scripts/hook_env_wrap.py produces
# for a governance script on the TARGET host. The env -i allowlist is not baked in: host_env()
# copies it from the host own launcher-routed governance commands, so each governed
# workstation gets its own TMPDIR, PATH and baked settings env, and validate_transform() and
# harden-hook-env.sh --status accept the three entries. chr(39) is the single quote, and the
# interpreter path is assembled so the root-script raw-text -I scan only sees real calls.
VAL_Q = chr(39)
VAL_PY = "/usr/bin/" + "python3"
VAL_GOV = "/Users/alice/.claude/scripts/governance/"
VAL_GATE = VAL_GOV + "change_impact_gate.py"
VAL_RUNNER = "/usr/local/governance-lib/verified_run.py"
VAL_GUARD = "case \"$(/usr/bin/id -u)\" in 501) ;; *) exit 0 ;; esac; "
VAL_ENV_HEAD = "exec /usr/bin/env -i "
VAL_PASS = "${CLAUDE_PROJECT_DIR+\"CLAUDE_PROJECT_DIR=$CLAUDE_PROJECT_DIR\"}"
VAL_SH = " /bin/sh -c "
VAL_LAUNCH = VAL_PY + " -I " + VAL_RUNNER + " " + VAL_PY + " "
VAL_FIXED_KEYS = ("HOME=", "USER=", "LOGNAME=", "SHELL=", "LANG=", "TMPDIR=", "PATH=")
VAL_MATCHER_PRE = "Bash|Edit|Write|MultiEdit|NotebookEdit|CronCreate|CronDelete|RemoteTrigger|ScheduleWakeup|mcp__.*"
VAL_MODE_KEY = "CHANGE_IMPACT_GATE_MODE"
VAL_MARK = "change_impact_gate.py"
VAL_SPEC = {
    "PreToolUse": ("pre", VAL_MATCHER_PRE, 10),
    "Stop": ("stop", "", 30),
    "SessionStart": ("session-start", "", 10),
}


def gate_command(mode, fixed):
    """The exact hook command for one gate mode on a host whose fixed env -i words are `fixed` (§19.12)."""
    return (VAL_GUARD + VAL_ENV_HEAD + fixed + " " + VAL_PASS + VAL_SH + VAL_Q + VAL_LAUNCH + VAL_GATE
            + " --" + mode + VAL_Q)


def gate_block(event, fixed):
    mode, matcher, timeout = VAL_SPEC[event]
    h = {"type": "command", "command": gate_command(mode, fixed), "timeout": timeout}
    if event == "PreToolUse":
        # Fail CLOSED. With onFailure unset, a gate that crashes, cannot start or times out
        # lets the call through (Claude Code hooks reference). Stop and SessionStart stay
        # unset: a crashed Stop gate that blocked would trap the session.
        h["onFailure"] = "block"
    return {"matcher": matcher, "hooks": [h]}


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON key %r" % (k,))
        out[k] = v
    return out


def load_json_text(text):
    """Parse JSON, rejecting duplicate object keys (json.load would keep the last one)."""
    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def _mentions_gate(h):
    return VAL_MARK in json.dumps(h)


def _hook_items(settings):
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    if not isinstance(hooks, dict):
        return
    for ev, blocks in hooks.items():
        if not isinstance(blocks, list):
            continue
        for b in blocks:
            if not isinstance(b, dict) or not isinstance(b.get("hooks"), list):
                continue
            for h in b["hooks"]:
                if isinstance(h, dict):
                    yield ev, b, h


VAL_BAD_WORD_CHARS = ("$", "\"", "\\", "`", VAL_Q, ";", "&", "|", "<", ">", "(", ")", "\n", "\t")
VAL_NAME_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
# Adversarial N4 (review of 3d59a5b): names that change how a shell, the dynamic loader or an
# interpreter starts. A hook carrying one is never treated as the gate (nor as the host allowlist).
VAL_DENY_NAMES = ("ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "BASH_XTRACEFD",
                  "IFS", "CDPATH", "GLOBIGNORE", "DEVELOPER_DIR", "PERLLIB", "PERL5LIB", "PERL5OPT",
                  "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH")
VAL_DENY_PREFIXES = ("PYTHON", "DYLD_", "LD_", "BASH_FUNC", "MALLOC", "ZDOTDIR")


def env_words_error(words):
    """None when the env -i words are the plain host allowlist shape, else the reason.

    Every word is NAME=value with NAME in [A-Z_][A-Z0-9_]*, no shell metacharacter, no loader or
    startup name (VAL_DENY_NAMES, VAL_DENY_PREFIXES), no name twice; the first word is
    HOME=/Users/alice and every VAL_FIXED_KEYS name is present.
    """
    seen = []
    for w in words:
        name, eq, _ = w.partition("=")
        if (not eq or not name or name[0].isdigit() or any(ch not in VAL_NAME_CHARS for ch in name)
                or any(ch in w for ch in VAL_BAD_WORD_CHARS)):
            return "unsupported env -i word %r" % (w[:80],)
        if name in VAL_DENY_NAMES or name.startswith(VAL_DENY_PREFIXES):
            return "unsupported env -i word %r (loader or startup variable)" % (w[:80],)
        if name in seen:
            return "unsupported env -i word %r (duplicate name)" % (w[:80],)
        seen.append(name)
    for k in VAL_FIXED_KEYS:
        if k[:-1] not in seen:
            return "env -i allowlist lacks %s" % k
    if not words or words[0] != "HOME=/Users/alice":
        return "env -i allowlist does not start with HOME=/Users/alice"
    return None


def host_env(settings):
    """(fixed, None) or (None, reason): the fixed env -i words of the host hardened commands.

    Taken from every hook command in the hook_env_wrap form that runs a governance Python
    script through the launcher, ignoring hooks that mention the gate. They must all agree;
    passthrough words (${...}) are dropped; only plain NAME=value words are accepted.
    """
    found = []
    head = VAL_GUARD + VAL_ENV_HEAD
    for ev, b, h in _hook_items(settings):
        c = h.get("command")
        if not isinstance(c, str) or _mentions_gate(h) or not c.startswith(head):
            continue
        rest = c[len(head):]
        i = rest.find(VAL_SH + VAL_Q + VAL_LAUNCH + VAL_GOV)
        if i < 0:
            continue
        fixed = rest[:i].split(" ${", 1)[0]
        if fixed not in found:
            found.append(fixed)
    if not found:
        return None, "no hardened governance command to copy the env -i allowlist from"
    if len(found) != 1:
        return None, "hardened governance commands disagree on the env -i allowlist (%d variants)" % len(found)
    err = env_words_error(found[0].split(" "))
    if err:
        return None, err
    return found[0], None


def val_canon(settings):
    """({generated command: event}, None) for this host, or ({}, reason)."""
    fixed, err = host_env(settings)
    if fixed is None:
        return {}, err
    return dict((gate_command(VAL_SPEC[ev][0], fixed), ev) for ev in VAL_SPEC), None


def _is_gate_hook(h, canon):
    """True only for a hook whose command EQUALS one of the three generated commands (Gemini 4a-3)."""
    return isinstance(h, dict) and isinstance(h.get("command"), str) and h["command"] in canon


VAL_HEAD = VAL_GUARD + VAL_ENV_HEAD


def _gate_mode(h):
    """The mode of a hook in the generated gate form with ANY plain env -i allowlist, else None.

    Adversarial F3: when a harden re-run changes the host allowlist, the installed gate entries
    stop being exactly canonical. strip() and the revert filter still remove them by this
    identity: the uid guard, env -i, words in the host allowlist shape (env_words_error: no
    loader or startup names, adversarial N4), the passthrough, the launcher, the gate script and
    a known mode, with nothing before or after. Anything else that mentions the gate is left in
    place and reported by foreign_mentions().
    """
    c = h.get("command") if isinstance(h, dict) else None
    if not isinstance(c, str) or not c.startswith(VAL_HEAD):
        return None
    for ev in VAL_SPEC:
        mode = VAL_SPEC[ev][0]
        tail = " " + VAL_PASS + VAL_SH + VAL_Q + VAL_LAUNCH + VAL_GATE + " --" + mode + VAL_Q
        if not c.endswith(tail):
            continue
        if env_words_error(c[len(VAL_HEAD):len(c) - len(tail)].split(" ")):
            return None
        return mode
    return None


def foreign_mentions(settings, canon=None):
    """(event, command) for every hook that mentions the gate but is not in the generated gate form."""
    out = []
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    if not isinstance(hooks, dict):
        return out
    for ev, blocks in hooks.items():
        if not isinstance(blocks, list):
            continue
        for b in blocks:
            if not isinstance(b, dict) or not isinstance(b.get("hooks"), list):
                continue
            for h in b["hooks"]:
                if _mentions_gate(h) and _gate_mode(h) is None:
                    out.append((ev, str(h.get("command", "") if isinstance(h, dict) else h)))
    return out


def strip(settings):
    """Return a copy with every generated change-impact hook and the env key removed.

    Only hooks in the generated gate form (_gate_mode, any env -i allowlist) are removed; any
    other hook, including one that mentions change_impact_gate.py, is kept (and validate()
    fails on it).

    Blocks, event lists, the hooks object and the env object are dropped only when this
    removal emptied them, so stripping settings that never had the gate changes nothing.
    """
    d = json.loads(json.dumps(settings))
    if not isinstance(d, dict):
        return d
    hooks = d.get("hooks")
    if isinstance(hooks, dict) and hooks:
        for ev in list(hooks):
            blocks = hooks[ev]
            if not isinstance(blocks, list):
                continue
            kept = []
            for b in blocks:
                if isinstance(b, dict) and isinstance(b.get("hooks"), list) and b["hooks"]:
                    rest = [h for h in b["hooks"] if _gate_mode(h) is None]
                    if not rest:
                        continue
                    if len(rest) != len(b["hooks"]):
                        b = dict(b)
                        b["hooks"] = rest
                kept.append(b)
            if blocks and not kept:
                del hooks[ev]
            else:
                hooks[ev] = kept
        if not hooks:
            del d["hooks"]
    env = d.get("env")
    if isinstance(env, dict) and VAL_MODE_KEY in env:
        del env[VAL_MODE_KEY]
        if not env:
            del d["env"]
    return d


def normalise(settings):
    """Drop an empty env object, empty event lists and an empty hooks object.

    The validator applies this to both sides before comparing (Gemini 4a-2). The builder
    adds to an empty env or event list, and strip() then drops the container it emptied.
    Comparing the containers without this step would reject a correct candidate.
    """
    d = json.loads(json.dumps(settings))
    if not isinstance(d, dict):
        return d
    hooks = d.get("hooks")
    if isinstance(hooks, dict):
        for ev in [k for k, v in hooks.items() if v == []]:
            del hooks[ev]
        if not hooks:
            del d["hooks"]
    if d.get("env") == {}:
        del d["env"]
    return d


def validate(live, cand):
    """Return a list of reasons the candidate is unacceptable; empty means it passes."""
    errs = []
    if not isinstance(live, dict):
        return ["live settings are not a JSON object"]
    if not isinstance(cand, dict):
        return ["candidate is not a JSON object"]
    hooks = cand.get("hooks")
    if not isinstance(hooks, dict):
        return ["candidate has no hooks object"]
    fixed, err = host_env(live)
    if fixed is None:
        return ["live settings: " + err]
    canon = val_canon(live)[0]
    if host_env(cand)[0] != fixed:
        errs.append("candidate env -i allowlist differs from the host allowlist")
    for ev, cmd in foreign_mentions(cand):
        detail = " (lacks -I)" if " -I " not in cmd else ""
        errs.append("non-canonical hook mentions change_impact_gate.py under %s%s: %s" % (ev, detail, cmd[:200]))
    found = {}
    for ev, blocks in hooks.items():
        if not isinstance(blocks, list):
            continue
        for b in blocks:
            if not isinstance(b, dict) or not isinstance(b.get("hooks"), list):
                continue
            for h in b["hooks"]:
                if _is_gate_hook(h, canon):
                    found.setdefault(ev, []).append((b, h))
                elif _gate_mode(h) is not None:
                    errs.append("stale gate hook under %s (another env -i allowlist): %s" % (ev, h["command"][:200]))
    for ev in sorted(found):
        if ev not in VAL_SPEC:
            errs.append("change-impact hook registered under %s" % ev)
    for ev in VAL_SPEC:
        mode = VAL_SPEC[ev][0]
        items = found.get(ev, [])
        if len(items) != 1:
            errs.append("expected exactly one --%s entry under %s, found %d" % (mode, ev, len(items)))
            continue
        b, h = items[0]
        if h.get("command") != gate_command(mode, fixed):
            errs.append("--%s command under %s is the generated command of another mode" % (mode, ev))
        if b != gate_block(ev, fixed):
            errs.append("--%s block differs from the spec (matcher, timeout, type or extra hooks)" % mode)
    env = cand.get("env")
    if not isinstance(env, dict) or env.get(VAL_MODE_KEY) != "live":
        errs.append("env %s must be live" % VAL_MODE_KEY)
    if normalise(strip(live)) != normalise(strip(cand)):
        errs.append("candidate changes settings beyond the change-impact entries")
    return errs


def _validator_cli(argv):
    if len(argv) != 2:
        print("VALIDATOR FAIL: usage: <live.json> <candidate.json>")
        return 1
    docs = []
    for p in argv:
        try:
            with open(p, "rb") as fh:
                docs.append(load_json_text(fh.read().decode("utf-8")))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print("VALIDATOR FAIL: cannot read %s: %s" % (p, exc))
            return 1
    errs = validate(docs[0], docs[1])
    for e in errs:
        print("VALIDATOR FAIL: " + e)
    if errs:
        return 1
    print("VALIDATOR PASS")
    return 0


if __name__ == "__main__" and sys.argv[:1] == ["-c"] and globals().get("VAL_ROLE", "validate") == "validate":
    sys.exit(_validator_cli(sys.argv[1:]))
# END VALIDATOR


def _revert_cli(argv):
    """Print the settings with the generated change-impact hooks and env key removed (ctl --revert)."""
    def refuse(msg):
        sys.stderr.write("REVERTFILTER REFUSED: " + msg + "\n")
        return 1
    if len(argv) != 1:
        return refuse("usage: <settings.json>")
    try:
        with open(argv[0], "rb") as fh:
            doc = load_json_text(fh.read().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return refuse("cannot read %s: %s" % (argv[0], exc))
    if not isinstance(doc, dict):
        return refuse("settings are not a JSON object")
    foreign = foreign_mentions(doc)
    if foreign:
        return refuse("non-canonical hook mentions change_impact_gate.py under %s: %s" % (foreign[0][0],
                                                                                           foreign[0][1][:200]))
    out = strip(doc)
    text = json.dumps(out, indent=2, ensure_ascii=False)
    if VAL_MARK in text:
        return refuse("change_impact_gate.py still referenced after filtering")
    sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__" and sys.argv[:1] == ["-c"] and VAL_ROLE == "revert":
    sys.exit(_revert_cli(sys.argv[1:]))
# END REVERTFILTER
'

# Driver: copy a regular file owned by SRC_UID into a SAFEIO destination.
#   args: <src> <src_uid> <dst> <mode-octal> <uid> <gid>
SAFEOP_PY='
# BEGIN SAFEOP
import sys
# CISO N1 (review of 3d59a5b): fd-based remove / directory ownership for paths under the
# user-owned ~/.claude. args:
#   unlink <parent_uid> <path>...        sweep <dir_uid> <dir>
#   setdir <path> <uid> <gid> <mode-octal> <parent_uid> [create]
#   chownfiles <dir> <dir_uid> <uid> <gid> <expected_owner> <name>...   (never recursive)
try:
    op, a = sys.argv[1], sys.argv[2:]
    if op == "unlink" and len(a) >= 2:
        for p in a[1:]:
            safe_unlink(p, int(a[0]))
    elif op == "sweep" and len(a) == 2:
        sweep_tmp(a[1], int(a[0]))
    elif op == "setdir" and len(a) in (5, 6) and a[5:] in ([], ["create"]):
        safe_set_dir(a[0], int(a[1]), int(a[2]), int(a[3], 8), int(a[4]), create=a[5:] == ["create"])
    elif op == "chownfiles" and len(a) >= 5:
        for name, why in chown_files(a[0], int(a[1]), int(a[2]), int(a[3]), int(a[4]), a[5:]):
            sys.stdout.write("CHOWN SKIPPED %s: %s\n" % (name, why))
    else:
        raise SafeIOError("usage: unlink|sweep|setdir|chownfiles (got %r)" % (sys.argv[1:],))
except (SafeIOError, OSError, ValueError, IndexError) as exc:
    sys.stderr.write("SAFE OP REFUSED: %s\n" % exc)
    sys.exit(1)
# END SAFEOP
'

COPY_PY='
import sys
try:
    data = read_settings(sys.argv[1], uid=int(sys.argv[2]))
    if not data:
        raise SafeIOError("%s is empty" % sys.argv[1])
    safe_install(data, sys.argv[3], int(sys.argv[4], 8), uid=int(sys.argv[5]), gid=int(sys.argv[6]))
except SafeIOError as exc:
    sys.stderr.write("SAFEIO REFUSED: %s\n" % exc)
    sys.exit(1)
'

# Driver: write a short text into a SAFEIO destination (root:wheel). args: <text> <dst> <mode-octal>
WRITE_TEXT_PY='
import sys
try:
    safe_install((sys.argv[1] + "\n").encode("utf-8"), sys.argv[2], int(sys.argv[3], 8), uid=0, gid=0)
except SafeIOError as exc:
    sys.stderr.write("SAFEIO REFUSED: %s\n" % exc)
    sys.exit(1)
'

# Status: run before REVERTFILTER so its -c entry point stays off, then report.
STATUS_PRE='
import sys
sys.argv[0] = "status"
'
STATUS_PY='
import hashlib
import os
import stat
settings_path, sentinel, gov, lib = sys.argv[1:5]
mode = "MODE: live"
try:
    st = os.lstat(sentinel)
    trusted = stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    with open(sentinel, "rb") as fh:
        word = fh.read(64).decode("utf-8", "replace").strip().lower()
    if trusted and word == "shadow":
        mode = "MODE: shadow (sentinel present)"
    else:
        mode = "MODE: live (sentinel present but not trusted or not shadow)"
except FileNotFoundError:
    pass
print(mode)
try:
    doc = load_json_text(read_settings(settings_path, uid=0).decode("utf-8"))
    canon, why = val_canon(doc)
    hs = [h for blocks in (doc.get("hooks") or {}).values() for b in blocks for h in (b.get("hooks") or [])]
    n = sum(1 for h in hs if _gate_mode(h) is not None)
    stale = sum(1 for h in hs if _gate_mode(h) is not None and not _is_gate_hook(h, canon))
    print("HOOKS: %d/3 registered%s%s" % (n, "" if canon else " (" + why + ")",
                                          "; %d use another env -i allowlist (re-run the installer)" % stale
                                          if stale else ""))
except (SafeIOError, ValueError, AttributeError, TypeError) as exc:
    print("HOOKS: unreadable settings (%s)" % exc)
bad = []
for p in [os.path.join(gov, f) for f in ("change_impact_gate.py", "impact_ledger.py", "change_impact_classifier.py",
                                               "change_impact_fingerprint.py", "change_impact_probe.py")] \
        + [os.path.join(lib, "change-impact-ctl.sh"), settings_path, sentinel]:
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        continue
    if stat.S_ISREG(st.st_mode) and p != sentinel and p != settings_path:
        with open(p, "rb") as fh:
            print("%s  %s" % (hashlib.sha256(fh.read()).hexdigest(), p))
    if stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        bad.append(p)
print("OWNERS: ok" if not bad else "OWNERS: " + " ".join(bad))
import importlib.util
current, stale = 0, []
sys.pycache_prefix = os.path.join(lib, "pycache")
for m in ("change_impact_classifier", "impact_ledger", "change_impact_fingerprint", "change_impact_probe", "stop_chain",
          "text_masking"):
    src = os.path.join(gov, m + ".py")
    pyc = importlib.util.cache_from_source(src)
    try:
        st, sst = os.lstat(pyc), os.stat(src)
        with open(pyc, "rb") as fh:
            head = fh.read(16)
        ok = (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
              and head[:4] == importlib.util.MAGIC_NUMBER and int.from_bytes(head[4:8], "little") == 0
              and int.from_bytes(head[8:12], "little") == int(sst.st_mtime) & 0xFFFFFFFF
              and int.from_bytes(head[12:16], "little") == sst.st_size & 0xFFFFFFFF)
    except OSError:
        ok = False
    if ok:
        current += 1
    else:
        stale.append(m)
print("PYCACHE: %d/6 current in %s (root-owned, matches source)%s" % (current, sys.pycache_prefix, "; missing or stale: " + " ".join(stale) if stale else ""))
'

PATHCHECK_PY='
import os
import stat
import sys
bad = []
for p in sys.argv[1:]:
    if os.path.realpath(p) != p:
        bad.append("%s: realpath differs" % p)
        continue
    q = p
    while True:
        st = os.lstat(q)
        if stat.S_ISLNK(st.st_mode):
            bad.append("%s is a symlink" % q)
        if q == p and (st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            bad.append("%s is not root-owned or is group/world-writable" % q)
        if q == "/":
            break
        q = os.path.dirname(q)
for b in bad:
    print("PATHCHECK FAIL: " + b)
sys.exit(1 if bad else 0)
'

need_root() {
  [ "$(/usr/bin/id -u)" = "0" ] || { echo "$1 must run as root: sudo /bin/bash $LIB/change-impact-ctl.sh $1" >&2; exit 1; }
}

case "${1:-}" in
  --status|--shadow|--live|--revert)
    [ "$#" -le 1 ] || { echo "unexpected argument after $1: $2" >&2; exit 2; } ;;
esac

case "${1:-}" in
  --status)
    $PY -c "$STATUS_PRE$SAFEIO_PY$REVERTFILTER_PY$STATUS_PY" "$SETTINGS" "$SENTINEL" "$GOV" "$LIB"
    ;;
  --shadow)
    need_root --shadow
    $PY -c "$PATHCHECK_PY" "$LIB" || { echo "Refusing: $LIB is not root-owned or is writable by others." >&2; exit 1; }
    $PY -c "$SAFEIO_PY$WRITE_TEXT_PY" shadow "$SENTINEL" 644 || { echo "Could not write $SENTINEL." >&2; exit 1; }
    echo "MODE: shadow — the gate now logs only. Takes effect on the next tool call. Return with: sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --live"
    ;;
  --live)
    need_root --live
    /bin/rm -f "$SENTINEL"
    echo "MODE: live — the gate denies and blocks again from the next tool call."
    ;;
  --revert)
    need_root --revert
    $PY -c "$PATHCHECK_PY" "$GOV" "$LIB" "/Library/Application Support/ClaudeCode" || { echo "Refusing: path-integrity check failed." >&2; exit 1; }
    T=$(/usr/bin/mktemp -d /private/var/tmp/change-impact-revert.XXXXXX)
    /bin/chmod 700 "$T"
    trap '/bin/rm -rf "$T"' EXIT
    $PY -c "$SAFEIO_PY$COPY_PY" "$SETTINGS" 0 "$T/settings.json" 600 0 0 || { echo "Refusing: cannot read the managed settings safely." >&2; exit 1; }
    $PY -c "$REVERTFILTER_PY" "$T/settings.json" > "$T/filtered.json" || { echo "Refusing: the revert filter refused the managed settings (nothing changed)." >&2; exit 1; }
    $PY -c "$SAFEIO_PY$COPY_PY" "$T/filtered.json" 0 "$SETTINGS" 644 0 0 || { echo "Refusing: could not install the filtered settings (previous file restored)." >&2; exit 1; }
    # CISO N1 (review of 3d59a5b): unlinkat under the fd-opened root-owned $GOV, never rm by path.
    for F in $GATE_FILES; do
      $PY -c "$SAFEIO_PY$SAFEOP_PY" unlink 0 "$GOV/$F" || { echo "Could not remove $GOV/$F (the hooks are already removed)." >&2; exit 1; }
    done
    # The gate-owned pycs only; the V-7b cache and the stop_chain / text_masking pycs are shared.
    /bin/rm -f "$LIB/pycache$GOV/change_impact_classifier".*.pyc "$LIB/pycache$GOV/impact_ledger".*.pyc "$LIB/pycache$GOV/change_impact_fingerprint".*.pyc "$LIB/pycache$GOV/change_impact_probe".*.pyc
    /bin/rm -f "$SENTINEL"
    echo "REVERTED — change-impact hooks removed; ledgers and shadow logs kept under ~/.claude/state/."
    N=$(/usr/bin/grep -c change_impact_gate "$SETTINGS" || true)
    echo "VERIFY: change_impact_gate references in settings: $N"
    ;;
  *)
    echo "usage: /bin/bash $LIB/change-impact-ctl.sh --status | sudo /bin/bash $LIB/change-impact-ctl.sh --shadow|--live|--revert" >&2
    exit 2
    ;;
esac
