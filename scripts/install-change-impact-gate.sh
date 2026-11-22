#!/bin/bash
set -euo pipefail
cd /
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/var/root
for v in $(/usr/bin/env | /usr/bin/sed -n 's/^\(PYTHON[A-Z_]*\)=.*/\1/p'); do unset "$v"; done
unset BASH_ENV ENV CDPATH GIT_DIR GIT_WORK_TREE GIT_CONFIG GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
umask 022
PY="/usr/bin/python3 -I"
# install-change-impact-gate.sh: install the change-impact gate (spec §11.2, §16b, §18, §19).
#
#   sudo /bin/bash /usr/local/governance-lib/install-change-impact-gate.sh <REVIEWED_COMMIT> [--repo DIR] [--live]
#       Root. Runs ONLY from its frozen root-owned copy (§11.1 steps A-D). Stages the six
#       manifest files from verified git objects of the commit (read from DIR, default the
#       configured checkout REPO; on a second workstation a clone of the reviewed git bundle), builds the candidate
#       managed settings as alice, validates it as root, smoke-tests as alice, installs
#       with SAFEIO, precompiles into the V-7b cache, goes live and verifies. Any failure after
#       the first install write (or INT/TERM/HUP) restores the state this run started from;
#       timing checks only WARN. An emergency shadow stays set unless --live is given.
#   /bin/bash scripts/install-change-impact-gate.sh --check [--repo DIR] [--u-dir DIR] [--commit SHA] [--shared-dir DIR]
#       Non-root (refuses uid 0). Steps 1-6 against the working tree (or, with --commit, the
#       verified git objects of SHA), into its own temp dirs. Reads the live managed settings
#       read-only. Writes nothing outside its temp dirs. --shared-dir supplies stop_chain.py and
#       text_masking.py on a host that does not have them installed yet (the second workstation before its
#       V-7b upgrade); root mode never reads it and refuses such a host.
#
# Every Python step is $PY -c with a block from this file. No heredocs, no staged file is
# ever run by root. Revision 5.3 (§19.12): the launcher is the installed V-7b verified_run.py,
# which runs every hook with -X pycache_prefix=$LIB/pycache; the env -i allowlist is copied
# from the host's own hardened commands by the builder.
#
# Host constants (QA H-5): OWNER_UID=501 and the name alice are fixed (sudo -u alice,
# HOME=/Users/alice, the uid guard). Every host these scripts are configured for uses them; a host with another user
# needs these constants changed and the tests re-run.

REPO=/Users/alice/Code/plugins/governance-plugin
GOV=/Users/alice/.claude/scripts/governance
LIB=/usr/local/governance-lib
SETTINGS="/Library/Application Support/ClaudeCode/managed-settings.json"
SENTINEL="$LIB/change-impact-gate.mode"
BACKUP="$LIB/managed-settings.json.bak-change-impact"
RUNNER="$LIB/verified_run.py"
LAUNCHER_SHA256=30affcd75a50fed86389ea0f8fbe2767124ea495e9b974c76f7707ded4f562e1
# The V-7 launcher it replaces: accepted by --check only, reported PENDING.
LAUNCHER_PREV_SHA256=e1dc8b83b9420b18d4cdcda4476484a54d077c307315e9c2a997e788a7efe547
OWNER_UID=501
# The builder and smoke file names appear literally only in their R4-H1 invocations below,
# which the static tests require; everywhere else they go through these two names.
BSC=build_settings_candidate
SMK=smoke
MANIFEST="change_impact/change_impact_gate.py change_impact/impact_ledger.py change_impact/change_impact_classifier.py change_impact/change_impact_fingerprint.py change_impact/change_impact_probe.py change_impact/$BSC.py change_impact/$SMK.py scripts/change-impact-ctl.sh"
GATE_FILES="change_impact_gate.py impact_ledger.py change_impact_classifier.py change_impact_fingerprint.py change_impact_probe.py"
# CISO L1: sha256 of every manifest file at this commit, checked after staging, so the staged
# bytes do not rest on git SHA-1 alone. Generated with the installer (splice.py).
MANIFEST_SHA256="
change_impact/change_impact_gate.py b3b366f0fb18169cbe83d4e63377e8bc4768108787750e0ab30b93950c10f165
change_impact/impact_ledger.py 83c80d386db698bb823531222ce3759baa2211afff37433e15fcc93dc9976ee2
change_impact/change_impact_classifier.py 647807e4dadc235579f9b209780502ed4f5cb7904bd6e070a6c4e3a0e6d78a17
change_impact/change_impact_fingerprint.py 289cc8c69b7acbc9d596c1b1fe5c1e17ebaf65dfb654c2f13826c1c39992f18d
change_impact/change_impact_probe.py f6eff3e127a0c0c9be7d5d991bb3d72f7c7c4bd1735953f48caac00bab8841a8
change_impact/$BSC.py 215a8c2befa9d7554da9b79446940980c1d760b5c98de1c6d1280f92f8e6e4dc
change_impact/$SMK.py f85486d93b1a8e5738a02753ae5bba41737da0e1fae3feaba04f463562439dea
scripts/change-impact-ctl.sh cc352f67caec6a548b65f45d0caebc20a8a87ff7bd6551bcfd6ac5b27474c3b8
"
# CISO M1: the shared modules the gate imports, copied in step 6 from $GOV (or, for --check
# only, --shared-dir). The pins are the sha256 of this repo's shipped copies,
# guards/_vendor/stop_chain.py and guards/text_masking.py, which install-second-workstation-core-guards.sh
# installs into $GOV; any other bytes are refused.
SHARED_SHA256_stop_chain=cf5cdcead60096344135c97b1c4d4f0280ad25c33c84feee3a9f8e182189e9a4
SHARED_SHA256_text_masking=cb6ac4a2b9d579addf4a048e5e4688106dfbaa6de391709955224807ae52bc8d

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

OBJVERIFY_PY='
# BEGIN OBJVERIFY
import hashlib
import sys

OV_HEX = frozenset("0123456789abcdef")


def ov_refuse(msg):
    print("OBJVERIFY REFUSED: " + msg)
    sys.exit(1)


def ov_need(sha, kind):
    print("NEED %s %s" % (sha, kind))
    sys.exit(3)


def ov_is_sha(s):
    return isinstance(s, str) and len(s) == 40 and all(c in OV_HEX for c in s)


def ov_read(objdir, name):
    try:
        with open(objdir + "/obj." + name, "rb") as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def ov_check(kind, body, sha):
    got = hashlib.sha1(kind + b" %d\0" % len(body) + body).hexdigest()
    if got != sha:
        ov_refuse("%s object hash %s does not match %s" % (kind.decode(), got, sha))


def ov_entries(body):
    """[(mode, name, sha)] parsed from a raw tree body; malformed input is refused."""
    out = []
    pos = 0
    while pos < len(body):
        sp = body.find(b" ", pos)
        nul = body.find(b"\0", sp + 1) if sp >= 0 else -1
        if sp < 0 or nul < 0 or nul + 21 > len(body):
            ov_refuse("malformed tree entry at byte %d" % pos)
        out.append((body[pos:sp], body[sp + 1:nul], body[nul + 1:nul + 21].hex()))
        pos = nul + 21
    return out


def ov_main(argv):
    if len(argv) != 4:
        ov_refuse("usage: <objdir> <commit40> <repo-relative-path> <outfile>")
    objdir, commit, path, outfile = argv
    if not ov_is_sha(commit):
        ov_refuse("commit %r is not 40 lower-case hex characters" % (commit,))
    parts = path.split("/")
    if not path or any(p in ("", ".", "..") for p in parts):
        ov_refuse("bad repository path %r" % (path,))
    raw = ov_read(objdir, "commit")
    if raw is None:
        ov_need(commit, "commit")
    ov_check(b"commit", raw, commit)
    first = raw.split(b"\n", 1)[0]
    if not first.startswith(b"tree ") or not ov_is_sha(first[5:].decode("ascii", "replace")):
        ov_refuse("commit has no tree line")
    sha = first[5:].decode("ascii")
    mode = b"40000"
    for i, name in enumerate(parts):
        body = ov_read(objdir, sha)
        if body is None:
            ov_need(sha, "tree")
        ov_check(b"tree", body, sha)
        hit = [e for e in ov_entries(body) if e[1] == name.encode("utf-8")]
        if len(hit) != 1:
            ov_refuse("path component %r is missing from tree %s" % (name, sha))
        mode, _, sha = hit[0]
        last = i == len(parts) - 1
        if not last and mode != b"40000":
            ov_refuse("%r is not a directory (mode %s)" % (name, mode.decode()))
        if last and mode not in (b"100644", b"100755"):
            ov_refuse("%s has mode %s; only 100644 and 100755 are accepted (no symlink, gitlink or tree)"
                      % (path, mode.decode()))
    blob = ov_read(objdir, sha)
    if blob is None:
        ov_need(sha, "blob")
    ov_check(b"blob", blob, sha)
    try:
        with open(outfile, "xb") as fh:
            fh.write(blob)
    except OSError as exc:
        ov_refuse("cannot create %s: %s" % (outfile, exc))
    print("OBJVERIFY PASS %s %s %s" % (path, sha, mode.decode()))
    return 0


if __name__ == "__main__":
    sys.exit(ov_main(sys.argv[1:]))
# END OBJVERIFY
'

VALIDATOR_PY='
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
'

# Departure 10 via V-7b: byte-identical to scripts/governance_pycache.py (the shared step used
# by harden-hook-env.sh and install-second-workstation-core-guards.sh).
#   build <prefix> <prefix_uid> <src_uid> <root>...  |  verify <prefix> <src_uid> <file.py>...
PYCACHEBUILD_PY='
# BEGIN PYCACHEBUILD
import errno
import glob
import importlib.util
import os
import stat
import sys
import sysconfig
from importlib._bootstrap_external import _code_to_timestamp_pyc

PCB_SKIP_DIRS = frozenset({"__pycache__", "test", "tests", "idle_test", "backups"})
PCB_VENV_GLOB = "/usr/local/governance-venv/lib/python*/site-packages"
PCB_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
PCB_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
PCB_MAX_SOURCE = 8 * 1024 * 1024


class PcbRefused(Exception):
    pass


def pcb_untrusted(st, uid, kind):
    """None when st is a trusted kind (dir or file) owned by uid; else the reason.

    Trusted: the right type, owned by uid, not group/world-writable; a file also has one link
    (a hard link made elsewhere could change under us or expose a file that is not a source).
    """
    if kind == "dir" and not stat.S_ISDIR(st.st_mode):
        return "not a directory"
    if kind == "file" and not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if st.st_uid != uid:
        return "owned by uid %d, expected %d" % (st.st_uid, uid)
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return "group- or world-writable"
    if kind == "file" and st.st_nlink != 1:
        return "has %d hard links" % st.st_nlink
    return None


def pcb_open_abs_dir(path):
    """fd of an absolute directory opened from / one component at a time, never following a symlink."""
    if not path.startswith("/") or os.path.normpath(path) != path:
        raise PcbRefused("%s is not a normalised absolute path" % path)
    fd = os.open("/", PCB_DIR_FLAGS)
    try:
        for part in [p for p in path.split("/") if p]:
            try:
                nfd = os.open(part, PCB_DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                raise PcbRefused("%s: component %s: %s" % (path, part, exc.strerror))
            os.close(fd)
            fd = nfd
    except BaseException:
        os.close(fd)
        raise
    return fd


def pcb_read_fd(fd, size):
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > size:
            raise PcbRefused("changed size while being read")
        chunks.append(chunk)
    data = b"".join(chunks)
    if len(data) != size:
        raise PcbRefused("changed size while being read")
    return data


class PcbPrefix:
    """The bytecode cache, held open by fd; every write is relative to verified dir fds."""

    def __init__(self, prefix, uid):
        if os.path.realpath(prefix) != prefix:
            raise PcbRefused("%s is not a normalised real path" % prefix)
        self.uid = uid
        self.gid = 0 if uid == 0 else -1
        pfd = pcb_open_abs_dir(os.path.dirname(prefix))
        try:
            why = pcb_untrusted(os.fstat(pfd), uid, "dir")
            if why:
                raise PcbRefused("%s is %s" % (os.path.dirname(prefix), why))
            self.fd = self._child(pfd, os.path.basename(prefix))
        finally:
            os.close(pfd)
        self.last = ("", None)

    def _child(self, dfd, name):
        try:
            os.mkdir(name, 0o755, dir_fd=dfd)
        except FileExistsError:
            pass
        fd = os.open(name, PCB_DIR_FLAGS, dir_fd=dfd)
        why = pcb_untrusted(os.fstat(fd), self.uid, "dir")
        if why:
            os.close(fd)
            raise PcbRefused("cache dir %s is %s" % (name, why))
        return fd

    def dir_fd(self, logical_dir):
        """fd of <prefix><logical_dir>, created component by component (only the last one stays open)."""
        if self.last[1] is not None and self.last[0] == logical_dir:
            return self.last[1]
        if self.last[1] is not None:
            os.close(self.last[1])
            self.last = ("", None)
        fd = os.dup(self.fd)
        try:
            for part in [p for p in logical_dir.split("/") if p]:
                nfd = self._child(fd, part)
                os.close(fd)
                fd = nfd
        except BaseException:
            os.close(fd)
            raise
        self.last = (logical_dir, fd)
        return fd

    def current(self, dfd, name, st):
        try:
            fd = os.open(name, PCB_FILE_FLAGS, dir_fd=dfd)
        except OSError:
            return False
        try:
            head = os.read(fd, 16)
        finally:
            os.close(fd)
        return (len(head) == 16 and head[:4] == importlib.util.MAGIC_NUMBER
                and int.from_bytes(head[4:8], "little") == 0
                and int.from_bytes(head[8:12], "little") == int(st.st_mtime) & 0xFFFFFFFF
                and int.from_bytes(head[12:16], "little") == st.st_size & 0xFFFFFFFF)

    def write(self, dfd, name, data):
        tmp = ".pcb-" + os.urandom(8).hex()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            if os.geteuid() == 0:
                os.fchown(fd, self.uid, self.gid)
            os.fchmod(fd, 0o644)
        except BaseException:
            os.close(fd)
            os.unlink(tmp, dir_fd=dfd)
            raise
        os.close(fd)
        try:
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except OSError:
            os.unlink(tmp, dir_fd=dfd)
            raise

    def close(self):
        if self.last[1] is not None:
            os.close(self.last[1])
        os.close(self.fd)


def pcb_roots(root):
    if root == "@stdlib":
        return [sysconfig.get_paths()["stdlib"]]
    if root == "@venv":
        return sorted(glob.glob(PCB_VENV_GLOB))
    return [root]


def pcb_compile_one(pfx, dfd, logical, name, src_uid, counts):
    """Open name relative to the verified dir fd, check the SAME fd, compile the bytes read from it."""
    try:
        fd = os.open(name, PCB_FILE_FLAGS, dir_fd=dfd)
    except OSError:
        counts["not_owned"] += 1
        return
    try:
        st = os.fstat(fd)
        if pcb_untrusted(st, src_uid, "file") or st.st_size > PCB_MAX_SOURCE:
            counts["not_owned"] += 1
            return
        path = logical + "/" + name
        saved = sys.pycache_prefix
        sys.pycache_prefix = "/"
        try:
            pyc_rel = importlib.util.cache_from_source(path)
        finally:
            sys.pycache_prefix = saved
        pdir = pfx.dir_fd(os.path.dirname(pyc_rel))
        pname = os.path.basename(pyc_rel)
        if pfx.current(pdir, pname, st):
            counts["current"] += 1
            return
        try:
            code = compile(pcb_read_fd(fd, st.st_size), path, "exec", dont_inherit=True)
        except (SyntaxError, ValueError, UnicodeError, PcbRefused):
            counts["unparsable"] += 1
            return
        pfx.write(pdir, pname, bytes(_code_to_timestamp_pyc(code, int(st.st_mtime), st.st_size)))
        counts["compiled"] += 1
    finally:
        os.close(fd)


def pcb_walk(pfx, dfd, here, src_uid, prefix, counts):
    """Depth first from a verified dir fd; only the chain of open ancestors is held. Closes dfd."""
    try:
        try:
            names = sorted(e.name for e in os.scandir(dfd))
        except OSError:
            return
        subdirs = []
        for name in names:
            if name.endswith(".py"):
                pcb_compile_one(pfx, dfd, here, name, src_uid, counts)
            elif name not in PCB_SKIP_DIRS and here + "/" + name != prefix:
                subdirs.append(name)
        for name in subdirs:
            try:
                sub = os.open(name, PCB_DIR_FLAGS, dir_fd=dfd)
            except OSError:
                continue
            if pcb_untrusted(os.fstat(sub), src_uid, "dir"):
                counts["not_owned"] += 1
                os.close(sub)
                continue
            pcb_walk(pfx, sub, here + "/" + name, src_uid, prefix, counts)
    finally:
        os.close(dfd)


def pcb_fix_tree(prefix, prefix_uid):
    fixed = 0
    for dirpath, dirnames, filenames in os.walk(prefix):
        for name in dirnames + filenames:
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                os.unlink(p)
                fixed += 1
                continue
            if st.st_uid != prefix_uid or (prefix_uid == 0 and st.st_gid != 0):
                os.chown(p, prefix_uid, 0 if prefix_uid == 0 else -1, follow_symlinks=False)
                fixed += 1
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                os.chmod(p, stat.S_IMODE(st.st_mode) & ~0o022, follow_symlinks=False)
                fixed += 1
    return fixed


def pcb_build(prefix, prefix_uid, src_uid, roots):
    counts = {"compiled": 0, "current": 0, "not_owned": 0, "unparsable": 0}
    try:
        pfx = PcbPrefix(prefix, prefix_uid)
    except (PcbRefused, OSError) as exc:
        print("PYCACHE BUILD REFUSED: %s" % exc)
        return 1
    try:
        for root in roots:
            for r in pcb_roots(root):
                if r.endswith(".py"):
                    d, name = os.path.split(r)
                    try:
                        dfd = pcb_open_abs_dir(d)
                    except PcbRefused:
                        counts["not_owned"] += 1
                        continue
                    try:
                        pcb_compile_one(pfx, dfd, d, name, src_uid, counts)
                    finally:
                        os.close(dfd)
                    continue
                try:
                    rfd = pcb_open_abs_dir(r)
                except PcbRefused:
                    counts["not_owned"] += 1
                    continue
                why = pcb_untrusted(os.fstat(rfd), src_uid, "dir")
                if why:
                    print("PYCACHE ROOT SKIPPED: %s is %s" % (r, why))
                    os.close(rfd)
                    counts["not_owned"] += 1
                    continue
                pcb_walk(pfx, rfd, r, src_uid, prefix, counts)
    except (PcbRefused, OSError) as exc:
        print("PYCACHE BUILD REFUSED: %s" % exc)
        return 1
    finally:
        pfx.close()
    fixed = pcb_fix_tree(prefix, prefix_uid)
    st = os.lstat(prefix)
    if stat.S_ISLNK(st.st_mode) or pcb_untrusted(st, prefix_uid, "dir"):
        print("PYCACHE BUILD REFUSED: %s changed during the build" % prefix)
        return 1
    print("PYCACHE BUILD %s compiled=%d current=%d skipped_not_owned=%d unparsable=%d fixed=%d"
          % (prefix, counts["compiled"], counts["current"], counts["not_owned"], counts["unparsable"], fixed))
    return 0


def pcb_header_ok(src, pyc):
    try:
        with open(pyc, "rb") as fh:
            head = fh.read(16)
        st = os.stat(src)
    except OSError:
        return False
    return (len(head) == 16 and head[:4] == importlib.util.MAGIC_NUMBER
            and int.from_bytes(head[4:8], "little") == 0
            and int.from_bytes(head[8:12], "little") == int(st.st_mtime) & 0xFFFFFFFF
            and int.from_bytes(head[12:16], "little") == st.st_size & 0xFFFFFFFF)


def pcb_verify(prefix, src_uid, files):
    """Read-only report: each source has a current pyc under prefix owned by src_uid, not go-w."""
    sys.pycache_prefix = prefix
    bad = 0
    for src in files:
        pyc = importlib.util.cache_from_source(src)
        try:
            st = os.lstat(pyc)
            ok = (stat.S_ISREG(st.st_mode) and st.st_uid == src_uid
                  and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and pcb_header_ok(src, pyc))
        except OSError:
            ok = False
        print("%s pyc %s" % ("PASS" if ok else "FAIL", pyc))
        bad += 0 if ok else 1
    return 1 if bad else 0


def pcb_main(argv):
    try:
        if len(argv) >= 5 and argv[0] == "build":
            return pcb_build(argv[1], int(argv[2]), int(argv[3]), argv[4:])
        if len(argv) >= 4 and argv[0] == "verify":
            return pcb_verify(argv[1], int(argv[2]), argv[3:])
    except (OSError, ValueError) as exc:
        print("PYCACHE ERROR: %s" % exc)
        return 1
    print("usage: build <prefix> <prefix_uid> <src_uid> <root>... | verify <prefix> <src_uid> <file.py>...")
    return 2


if __name__ == "__main__":
    sys.exit(pcb_main(sys.argv[1:]))
# END PYCACHEBUILD
'

# Driver: copy a regular file owned by SRC_UID into a SAFEIO destination.
#   args: <src> <src_uid> <dst> <mode-octal> <uid> <gid> [writable_ok]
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
    data = read_settings(sys.argv[1], uid=int(sys.argv[2]), writable_ok=len(sys.argv) > 7)
    if not data:
        raise SafeIOError("%s is empty" % sys.argv[1])
    safe_install(data, sys.argv[3], int(sys.argv[4], 8), uid=int(sys.argv[5]), gid=int(sys.argv[6]))
except SafeIOError as exc:
    sys.stderr.write("SAFEIO REFUSED: %s\n" % exc)
    sys.exit(1)
'

# Driver (CISO M1): copy <dir>/<name> only if <dir> is owned by uid and not group/world-writable,
# the file (opened O_NOFOLLOW relative to that dir) is regular, owned by uid, has one link, and
# its sha256 equals the pin. args: <dir> <name> <uid> <sha256> <dst> <mode-octal> <uid> <gid>
COPY_PINNED_PY='
import hashlib
import sys
try:
    src_dir, name, uid, pin = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    where = src_dir + "/" + name
    dfd = open_dir_nofollow(src_dir)
    try:
        dst = os.fstat(dfd)
        if dst.st_uid != uid or dst.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SafeIOError("%s is not owned by uid %d or is group/world-writable" % (src_dir, uid))
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        except OSError as exc:
            raise SafeIOError("cannot open %s: %s" % (where, exc.strerror))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise SafeIOError("%s is not a regular file owned by uid %d, or is group/world-writable" % (where, uid))
            if st.st_nlink != 1:
                raise SafeIOError("%s has %d hard links" % (where, st.st_nlink))
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
            data = _read_fd(fd, SAFEIO_READ_CAP)
        finally:
            os.close(fd)
    finally:
        os.close(dfd)
    got = hashlib.sha256(data).hexdigest()
    if got != pin:
        raise SafeIOError("%s sha256 %s does not match the pin %s" % (where, got, pin))
    safe_install(data, sys.argv[5], int(sys.argv[6], 8), uid=int(sys.argv[7]), gid=int(sys.argv[8]))
except (SafeIOError, OSError, ValueError, IndexError) as exc:
    sys.stderr.write("SHARED COPY REFUSED: %s\n" % exc)
    sys.exit(1)
'

# Driver: stage manifest files from a working tree (--check only).
#   args: <repo> <rundir> <uid> <gid> <rel>...
STAGE_WT_PY='
import os
import sys
repo, rundir, uid, gid = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
for rel in sys.argv[5:]:
    src = os.path.join(repo, rel)
    try:
        data = read_settings(src, uid=uid, writable_ok=True)
        if not data:
            raise SafeIOError("%s is empty" % src)
        safe_install(data, os.path.join(rundir, os.path.basename(rel)), 0o644, uid=uid, gid=gid)
    except SafeIOError as exc:
        sys.stderr.write("STAGE REFUSED: %s\n" % exc)
        sys.exit(1)
'

# Path integrity (§11.2 step 2, §19.4). args: <kind>:<path>...
#   tree:  path and every ancestor are not symlinks; path itself root-owned, not g/o-writable
#   chain: every component root-owned and not g/o-writable
#   file:  regular, root-owned, not g/o-writable, every ancestor not a symlink
#   runner: like file, plus root:wheel mode 0755
PATHCHECK_PY='
import os
import stat
import sys
bad = []
def walk(p):
    out = []
    while True:
        out.append(p)
        if p == "/":
            return out
        p = os.path.dirname(p)
for spec in sys.argv[1:]:
    kind, _, p = spec.partition(":")
    if os.path.realpath(p) != p:
        bad.append("%s: realpath differs (%s)" % (p, os.path.realpath(p)))
        continue
    for i, q in enumerate(walk(p)):
        try:
            st = os.lstat(q)
        except OSError as exc:
            bad.append("%s: %s" % (q, exc.strerror))
            break
        if stat.S_ISLNK(st.st_mode):
            bad.append("%s is a symlink" % q)
            continue
        if i == 0 or kind == "chain":
            if st.st_uid != 0:
                bad.append("%s is not root-owned (uid %d)" % (q, st.st_uid))
            if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                bad.append("%s is group- or world-writable" % q)
        if i == 0 and kind in ("file", "runner") and not stat.S_ISREG(st.st_mode):
            bad.append("%s is not a regular file" % q)
        if i == 0 and kind in ("tree", "chain") and not stat.S_ISDIR(st.st_mode):
            bad.append("%s is not a directory" % q)
        if i == 0 and kind == "runner" and (st.st_gid != 0 or stat.S_IMODE(st.st_mode) != 0o755):
            bad.append("%s is not root:wheel 0755" % q)
for b in bad:
    print("PATHCHECK FAIL: " + b)
sys.exit(1 if bad else 0)
'

# VERIFY (a): installed files. args: <path>:<mode-octal>...
STATCHECK_PY='
import os
import stat
import sys
bad = 0
for spec in sys.argv[1:]:
    p, _, m = spec.rpartition(":")
    st = os.lstat(p)
    ok = stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_gid == 0 and stat.S_IMODE(st.st_mode) == int(m, 8)
    print("%s installed file %s (root:wheel %s)" % ("PASS" if ok else "FAIL", p, m))
    bad += 0 if ok else 1
sys.exit(1 if bad else 0)
'

MODE=
COMMIT=
UDIR=
SHARED_DIR=
GO_LIVE=0
need_arg() { [ "$#" -ge 2 ] || { echo "$1 needs a value" >&2; exit 2; }; }
case "${1:-}" in
  --check)
    [ "$(/usr/bin/id -u)" = "0" ] && { echo "--check refuses to run as root (uid 0); run it as alice, without sudo" >&2; exit 1; }
    [ "$(/usr/bin/id -u)" = "$OWNER_UID" ] || { echo "--check must run as alice (uid $OWNER_UID)" >&2; exit 1; }
    MODE=check
    # The C-2 header has already run `cd /`, so a relative $0 is resolved against OLDPWD, which that
    # cd set to the directory --check was started from. --check only; root mode below accepts
    # nothing but the literal frozen path and never reads OLDPWD.
    case "$0" in
      /*) SELF="$0" ;;
      *)
        [ -n "${OLDPWD:-}" ] && [ "${OLDPWD#/}" != "$OLDPWD" ] || { echo "--check: cannot resolve the relative script path $0; run it by its absolute path" >&2; exit 2; }
        SELF="$OLDPWD/$0" ;;
    esac
    [ -f "$SELF" ] || { echo "--check: script path $SELF does not exist; run it by its absolute path" >&2; exit 2; }
    REPO=$($PY -c "import os,sys;print(os.path.dirname(os.path.dirname(os.path.realpath(sys.argv[1]))))" "$SELF")
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --repo)
          need_arg "$@"
          [ -d "$2" ] || { echo "--repo needs an existing directory" >&2; exit 2; }
          REPO=$($PY -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "$2")
          shift 2 ;;
        --u-dir)
          need_arg "$@"
          UDIR="$2"
          shift 2 ;;
        --commit)
          need_arg "$@"
          COMMIT="$2"
          shift 2 ;;
        --shared-dir)
          need_arg "$@"
          [ -d "$2" ] || { echo "--shared-dir needs an existing directory" >&2; exit 2; }
          SHARED_DIR=$($PY -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "$2")
          shift 2 ;;
        *) echo "unknown --check option: $1" >&2; exit 2 ;;
      esac
    done
    ;;
  -*|"")
    echo "usage: sudo /bin/bash $LIB/install-change-impact-gate.sh <REVIEWED_COMMIT> [--repo DIR] [--live]  |  --check [--repo DIR] [--u-dir DIR] [--commit SHA] [--shared-dir DIR]" >&2
    exit 2 ;;
  *)
    [ "$(/usr/bin/id -u)" = "0" ] || { echo "Run the install with sudo (it must run as root). Use --check for the non-root dry run." >&2; exit 1; }
    # §11.1 C-1: root runs only the frozen, hash-checked copy, never the agent-writable repo copy.
    [ "$0" = "$LIB/install-change-impact-gate.sh" ] || { echo "Run the frozen copy: sudo /bin/bash $LIB/install-change-impact-gate.sh <REVIEWED_COMMIT> [--repo DIR] [--live]" >&2; exit 1; }
    MODE=install
    COMMIT="$1"
    shift
    # --repo only says where alice-run git reads objects from; every blob is hash-verified
    # against COMMIT by OBJVERIFY and its sha256 pin, so the directory itself is not trusted.
    # --live clears an emergency shadow sentinel; without it a re-run keeps shadow (F10).
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --repo)
          need_arg "$@"
          case "$2" in
            /*) ;;
            *) echo "--repo needs an absolute directory" >&2; exit 2 ;;
          esac
          [ -d "$2" ] || { echo "--repo needs an existing directory" >&2; exit 2; }
          REPO=$($PY -c "import os,sys;print(os.path.realpath(sys.argv[1]))" "$2")
          shift 2 ;;
        --live)
          GO_LIVE=1
          shift ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
      esac
    done
    ;;
esac
if [ -n "$COMMIT" ]; then
  case "$COMMIT" in
    *[!0-9a-f]*) echo "COMMIT must be 40 lower-case hex characters" >&2; exit 2 ;;
  esac
  [ "${#COMMIT}" -eq 40 ] || { echo "COMMIT must be 40 lower-case hex characters" >&2; exit 2; }
fi

G=(/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/git -C "$REPO" --no-replace-objects -c core.fsmonitor= -c core.hooksPath=/dev/null)

if [ "$MODE" = install ]; then
  OWN_UID=0
  OWN_GID=0
else
  OWN_UID=$(/usr/bin/id -u)
  OWN_GID=$(/usr/bin/id -g)
fi

refuse() { echo "INSTALL FAILED — reverted: $*" >&2; exit 1; }
CHANGED=0
RESTORING=0
DONE=0
S=
R=
U=
U_OWNED=0
# Adversarial F1: put back the state this run started from (settings from BACKUP, the previous
# gate files, ctl and sentinel from the $S snapshot); files that did not exist are removed.
# Adversarial N2 (review of 3d59a5b): previous files go back first, then the settings; files new
# in this run are removed only after the settings are back, so no registered hook loses its
# script. A failed settings restore STOPS here (rc 2) and leaves the new files in place.
# CISO N1: removals go through SAFEOP (unlinkat under an fd-opened parent), never rm by path.
restore_previous() {
  local rc=0 F
  for F in $GATE_FILES; do
    if [ -f "$S/prev.$F" ]; then
      $PY -c "$SAFEIO_PY$COPY_PY" "$S/prev.$F" "$OWN_UID" "$GOV/$F" 644 "$OWN_UID" "$OWN_GID" || rc=1
    fi
  done
  if [ -f "$S/prev.change-impact-ctl.sh" ]; then
    $PY -c "$SAFEIO_PY$COPY_PY" "$S/prev.change-impact-ctl.sh" "$OWN_UID" "$LIB/change-impact-ctl.sh" 755 "$OWN_UID" "$OWN_GID" || rc=1
  fi
  if [ -f "$S/prev.sentinel" ]; then
    $PY -c "$SAFEIO_PY$COPY_PY" "$S/prev.sentinel" "$OWN_UID" "$SENTINEL" 644 "$OWN_UID" "$OWN_GID" || rc=1
  fi
  # Adversarial N2 (review of 3a9459f): a previous file that could not be put back stops the
  # restore here, before the settings (rc 3); nothing new is removed.
  [ "$rc" = 0 ] || return 3
  $PY -c "$SAFEIO_PY$COPY_PY" "$BACKUP" "$OWN_UID" "$SETTINGS" 644 "$OWN_UID" "$OWN_GID" || return 2
  for F in $GATE_FILES; do
    [ -f "$S/prev.$F" ] || $PY -c "$SAFEIO_PY$SAFEOP_PY" unlink "$OWN_UID" "$GOV/$F" || rc=1
  done
  [ -f "$S/prev.change-impact-ctl.sh" ] || $PY -c "$SAFEIO_PY$SAFEOP_PY" unlink "$OWN_UID" "$LIB/change-impact-ctl.sh" || rc=1
  [ -f "$S/prev.sentinel" ] || $PY -c "$SAFEIO_PY$SAFEOP_PY" unlink "$OWN_UID" "$SENTINEL" || rc=1
  # Adversarial N1: temp files a killed SAFEIO writer may have left, in every dir this installer writes.
  for F in "$GOV" "$LIB" "$(/usr/bin/dirname "$SETTINGS")"; do
    $PY -c "$SAFEIO_PY$SAFEOP_PY" sweep "$OWN_UID" "$F" || rc=1
  done
  return "$rc"
}
# CISO N2 / adversarial N1: further INT/TERM/HUP are IGNORED while the restore runs.
fail() {
  trap '' INT TERM HUP
  RESTORING=1
  if [ "$CHANGED" = 1 ]; then
    local rrc=0
    restore_previous || rrc=$?
    if [ "$rrc" = 0 ]; then
      echo "RESTORED the state from before this run ($BACKUP and the previous gate files)." >&2
    elif [ "$rrc" = 2 ] || [ "$rrc" = 3 ]; then
      if [ "$rrc" = 2 ]; then
        echo "EMERGENCY: the managed settings could NOT be restored, so the restore STOPPED and the newly installed gate files were left in place for the hooks that are still registered." >&2
      else
        echo "EMERGENCY: a previous gate file could NOT be put back, so the restore STOPPED before the settings; the new settings and files stay installed together." >&2
      fi
      echo "EMERGENCY: 1) make the gate log-only now:  sudo /bin/bash $LIB/change-impact-ctl.sh --shadow" >&2
      echo "EMERGENCY: 2) then remove its hooks:       sudo /bin/bash $LIB/change-impact-ctl.sh --revert" >&2
      echo "EMERGENCY: the settings from before this run are in $BACKUP" >&2
    else
      echo "RESTORE INCOMPLETE: inspect with /bin/bash $LIB/change-impact-ctl.sh --status; the settings from before this run are in $BACKUP" >&2
    fi
    case "$rrc" in
      0) echo "INSTALL FAILED — previous state restored: $*" >&2 ;;
      2|3) echo "INSTALL FAILED — EMERGENCY, restore stopped (see above): $*" >&2 ;;
      *) echo "INSTALL FAILED — RESTORE INCOMPLETE (see above): $*" >&2 ;;
    esac
  else
    echo "INSTALL FAILED — nothing was changed: $*" >&2
  fi
  exit 1
}
cleanup() {
  [ -z "$R" ] || [ ! -d "$R/pycache" ] || /bin/chmod -R u+w "$R/pycache"
  [ -z "$S" ] || /bin/rm -rf "$S"
  [ -z "$R" ] || /bin/rm -rf "$R"
  if [ "$U_OWNED" = 1 ] && [ -n "$U" ] && [ "${U#/private/var/tmp/change-impact-u.}" != "$U" ]; then
    /usr/bin/sudo -u alice /bin/rm -rf "$U"
  fi
}
# Adversarial N3 / F2 residual: an exit after the first install write that did not go through
# fail() (a set -e exit) and did not reach DONE=1 still restores, with signals ignored.
on_exit() {
  local rc=$?
  if [ "$CHANGED" = 1 ] && [ "$DONE" != 1 ] && [ "$RESTORING" != 1 ]; then
    trap '' INT TERM HUP
    RESTORING=1
    if restore_previous; then
      echo "INSTALL FAILED (exit $rc before VERIFY completed) — previous state restored." >&2
    else
      echo "INSTALL FAILED (exit $rc before VERIFY completed) — RESTORE INCOMPLETE: sudo /bin/bash $LIB/change-impact-ctl.sh --shadow, then --revert; the settings from before this run are in $BACKUP" >&2
    fi
  fi
  cleanup
}
trap on_exit EXIT
trap 'fail "interrupted"' INT TERM HUP

# ---- Step 2: path integrity (read-only; identical in --check) ----
$PY -c "$PATHCHECK_PY" "tree:$GOV" "tree:$LIB" "chain:/Library/Application Support/ClaudeCode" "file:$SETTINGS" "runner:$RUNNER" || refuse "path-integrity check failed"

# ---- Launcher pin and V-7b cache (§19.3 ordering precondition, Revision 5.3) ----
got=$(/usr/bin/shasum -a 256 "$RUNNER" | /usr/bin/sed 's/ .*//')
if [ "$MODE" = check ] && [ "$got" = "$LAUNCHER_PREV_SHA256" ]; then
  echo "PENDING launcher $RUNNER is the V-7 launcher; the install needs the V-7b upgrade first"
else
  # The pin is sha256(scripts/verified_run.py) of the reviewed tree (repin-installers.py), and it is
  # compared with the launcher ALREADY INSTALLED on this host, which harden-hook-env.sh installs.
  [ "$got" = "$LAUNCHER_SHA256" ] || refuse "verified_run.py does not match LAUNCHER_SHA256 (unset or sha256 mismatch): the installed launcher $RUNNER has sha256 ${got:-none}, this installer pins ${LAUNCHER_SHA256:-nothing}, the sha256 of scripts/verified_run.py in the reviewed tree. Install that launcher first (harden-hook-env.sh --upgrade-v7b; on a second workstation, install-second-workstation-core-guards.sh --upgrade-v7b), then re-run."
  echo "PASS launcher $RUNNER sha256 $got"
fi
if $PY -c "$PATHCHECK_PY" "tree:$LIB/pycache"; then
  echo "PASS pycache dir $LIB/pycache"
elif [ "$MODE" = check ]; then
  echo "PENDING pycache dir $LIB/pycache is created by the V-7b upgrade"
else
  refuse "$LIB/pycache is missing or unsafe; run the V-7b launcher upgrade first"
fi
# The gate imports stop_chain (Stop walk) and text_masking from the root-owned governance dir.
SHARED_SRC="$GOV"
SHARED_UID=0
if $PY -c "$PATHCHECK_PY" "file:$GOV/stop_chain.py" "file:$GOV/text_masking.py"; then
  echo "PASS shared modules $GOV/stop_chain.py $GOV/text_masking.py"
elif [ "$MODE" = check ] && [ -n "$SHARED_DIR" ]; then
  echo "PENDING shared modules are not installed in $GOV; this dry run uses the copies in $SHARED_DIR"
  SHARED_SRC="$SHARED_DIR"
  SHARED_UID="$OWN_UID"
else
  refuse "stop_chain.py and text_masking.py must be root-owned in $GOV, or the Stop check fails open; on the second workstation run install-second-workstation-core-guards.sh --upgrade-v7b first"
fi

# ---- Step 3: stage ----
S=$(/usr/bin/mktemp -d /private/var/tmp/change-impact-stage.XXXXXX)
R=$(/usr/bin/mktemp -d /private/var/tmp/change-impact-run.XXXXXX)
/bin/chmod 700 "$S"
/bin/chmod 755 "$R"

if [ -n "$COMMIT" ]; then
  "${G[@]}" cat-file commit "$COMMIT" > "$S/obj.commit" || refuse "git cat-file commit $COMMIT failed"
  for REL in $MANIFEST; do
    N=0
    while :; do
      RC=0
      RES=$($PY -c "$OBJVERIFY_PY" "$S" "$COMMIT" "$REL" "$R/${REL##*/}") || RC=$?
      if [ "$RC" = 0 ]; then
        echo "$RES"
        break
      fi
      [ "$RC" = 3 ] || refuse "$RES"
      N=$((N + 1))
      [ "$N" -le 64 ] || refuse "OBJVERIFY: too many objects for $REL"
      NEED_SHA=$(echo "$RES" | /usr/bin/sed -nE 's/^NEED ([0-9a-f]{40}) (tree|blob)$/\1/p')
      NEED_KIND=$(echo "$RES" | /usr/bin/sed -nE 's/^NEED ([0-9a-f]{40}) (tree|blob)$/\2/p')
      [ -n "$NEED_SHA" ] && [ -n "$NEED_KIND" ] || refuse "OBJVERIFY: unexpected output: $RES"
      "${G[@]}" cat-file "$NEED_KIND" "$NEED_SHA" > "$S/obj.$NEED_SHA" || refuse "git cat-file $NEED_KIND $NEED_SHA failed"
    done
  done
  /bin/chmod 644 "$R"/*
else
  [ "$MODE" = check ] || refuse "no commit"
  $PY -c "$SAFEIO_PY$STAGE_WT_PY" "$REPO" "$R" "$OWN_UID" "$OWN_GID" $MANIFEST || refuse "staging refused (see the STAGE REFUSED line)"
fi
for REL in $MANIFEST; do
  want=$(echo "$MANIFEST_SHA256" | /usr/bin/awk -v r="$REL" '$1 == r {print $2}')
  got=$(/usr/bin/shasum -a 256 "$R/${REL##*/}" | /usr/bin/sed 's/ .*//')
  [ -n "$want" ] && [ "$got" = "$want" ] || refuse "MANIFEST PIN MISMATCH $REL (sha256 $got, pinned ${want:-none})"
done
echo "PASS manifest sha256 pins"
$PY -c "$SAFEIO_PY$COPY_PY" "$SETTINGS" 0 "$R/settings.live.json" 644 "$OWN_UID" "$OWN_GID" || refuse "cannot read the live managed settings safely"
$PY -c "$PATHCHECK_PY" "tree:$R" >/dev/null 2>&1 || [ "$MODE" = check ] || refuse "run dir $R is not root-owned"
echo "STAGED"
for F in $MANIFEST settings.live.json; do
  /usr/bin/shasum -a 256 "$R/${F##*/}"
done

# ---- Step 4: validate the staged copies ----
for F in $GATE_FILES "$BSC.py" "$SMK.py"; do
  $PY -c "import sys;compile(open(sys.argv[1],\"rb\").read(),sys.argv[1],\"exec\")" "$R/$F" || refuse "$F does not compile"
done
/bin/bash -n "$R/change-impact-ctl.sh" || refuse "change-impact-ctl.sh has a syntax error"

# ---- Step 5: build as alice, validate as root ----
# The redirect is done by root into the root-only $S on purpose: alice never writes there.
# shellcheck disable=SC2024
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/build_settings_candidate.py" --in "$R/settings.live.json" --out - > "$S/settings.candidate.json" || refuse "the candidate builder refused (see its message above)"
$PY -c "$VALIDATOR_PY" "$R/settings.live.json" "$S/settings.candidate.json" || refuse "candidate settings failed the VALIDATOR"
$PY -c "$SAFEIO_PY$COPY_PY" "$S/settings.candidate.json" "$OWN_UID" "$R/settings.candidate.json" 644 "$OWN_UID" "$OWN_GID" || refuse "cannot stage the candidate"

# ---- Step 6: pre-install smoke as alice from the run dir ----
for F in stop_chain.py text_masking.py; do
  PIN="$SHARED_SHA256_text_masking"
  [ "$F" != stop_chain.py ] || PIN="$SHARED_SHA256_stop_chain"
  $PY -c "$SAFEIO_PY$COPY_PINNED_PY" "$SHARED_SRC" "$F" "$SHARED_UID" "$PIN" "$R/$F" 644 "$OWN_UID" "$OWN_GID" || refuse "the shared module $F failed its checks (see the SHARED COPY REFUSED line)"
done
if [ -n "$UDIR" ]; then
  [ -d "$UDIR" ] && [ ! -L "$UDIR" ] && [ -O "$UDIR" ] || refuse "--u-dir must be an existing directory owned by you"
  U="$UDIR"
else
  U=$(/usr/bin/sudo -u alice /usr/bin/mktemp -d /private/var/tmp/change-impact-u.XXXXXX)
  U_OWNED=1
fi
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin CHANGE_IMPACT_TEST_HOME="$U" /usr/bin/python3 -I "$R/smoke.py" --gov "$R" --full --shared-from "$R" || refuse "pre-install smoke failed"

if [ "$MODE" = check ]; then
  # Departure 10 dry run on the staged copy (shared modules already staged above), compiled as
  # you into a cache inside the run dir, made read-only like the root cache, verified, then
  # probed with the launcher flags.
  $PY -c "$PYCACHEBUILD_PY" build "$R/pycache" "$OWN_UID" "$OWN_UID" "$R" || refuse "pyc dry run: build failed"
  /bin/chmod -R a-w "$R/pycache"
  $PY -c "$PYCACHEBUILD_PY" verify "$R/pycache" "$OWN_UID" "$R/change_impact_classifier.py" "$R/impact_ledger.py" "$R/change_impact_fingerprint.py" "$R/change_impact_probe.py" "$R/stop_chain.py" "$R/text_masking.py" || refuse "pyc dry run: verify failed"
  RC=0
  /usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/smoke.py" --pyc-probe "$R" --prefix "$R/pycache" || RC=$?
  case "$RC" in
    0) ;;
    3) echo "WARN pyc probe timing at load $(/usr/sbin/sysctl -n vm.loadavg) (advisory; the pyc is served)" ;;
    *) refuse "pyc dry run: the launcher flags do not read the precompiled pyc" ;;
  esac
  echo "CHECK PASSED: staged, validated and smoke-tested; nothing was installed."
  exit 0
fi

# ---- Step 7: snapshot the state this run starts from (adversarial F1, F9) ----
# BACKUP is rewritten on every run and is what restore_previous puts back on a failure.
$PY -c "$SAFEIO_PY$COPY_PY" "$R/settings.live.json" 0 "$BACKUP" 600 0 0 || refuse "cannot write $BACKUP"
for F in $GATE_FILES; do
  [ ! -e "$GOV/$F" ] || $PY -c "$SAFEIO_PY$COPY_PY" "$GOV/$F" 0 "$S/prev.$F" 600 0 0 || refuse "cannot snapshot $GOV/$F"
done
[ ! -e "$LIB/change-impact-ctl.sh" ] || $PY -c "$SAFEIO_PY$COPY_PY" "$LIB/change-impact-ctl.sh" 0 "$S/prev.change-impact-ctl.sh" 600 0 0 || refuse "cannot snapshot change-impact-ctl.sh"
SHADOW=0
if [ -e "$SENTINEL" ]; then
  $PY -c "$SAFEIO_PY$COPY_PY" "$SENTINEL" 0 "$S/prev.sentinel" 600 0 0 || refuse "cannot snapshot $SENTINEL"
  SHADOW=1
fi

# ---- Step 8: install via SAFEIO ----
CHANGED=1
trap 'fail "unexpected error at line $LINENO"' ERR
for F in $GATE_FILES; do
  $PY -c "$SAFEIO_PY$COPY_PY" "$R/$F" 0 "$GOV/$F" 644 0 0 || fail "installing $F"
done
$PY -c "$SAFEIO_PY$COPY_PY" "$R/change-impact-ctl.sh" 0 "$LIB/change-impact-ctl.sh" 755 0 0 || fail "installing change-impact-ctl.sh"
# Departure 10 (§19.12): precompile the root-owned governance dir into the V-7b cache before
# the hooks are registered, so the first call is warm.
$PY -c "$PYCACHEBUILD_PY" build "$LIB/pycache" 0 0 "$GOV" || fail "precompiling into $LIB/pycache"
$PY -c "$SAFEIO_PY$COPY_PY" "$R/settings.candidate.json" 0 "$SETTINGS" 644 0 0 || fail "installing the managed settings"

# ---- Step 9: go live, unless an emergency shadow is set and --live was not given (F10) ----
if [ "$SHADOW" = 1 ] && [ "$GO_LIVE" != 1 ]; then
  echo "NOTICE: the gate stays in shadow mode (an emergency --shadow is set). Go live with: sudo /bin/bash $LIB/change-impact-ctl.sh --live"
else
  /bin/rm -f "$SENTINEL" || fail "removing $SENTINEL"
fi

# ---- Step 10: VERIFY ----
echo "=== VERIFY ==="
$PY -c "$STATCHECK_PY" "$GOV/change_impact_gate.py:644" "$GOV/impact_ledger.py:644" "$GOV/change_impact_classifier.py:644" "$GOV/change_impact_fingerprint.py:644" "$GOV/change_impact_probe.py:644" "$LIB/change-impact-ctl.sh:755" "$SETTINGS:644" || fail "VERIFY (a) installed files"
for F in $GATE_FILES; do
  /usr/bin/cmp "$R/$F" "$GOV/$F" || fail "VERIFY (b) $F differs from the staged copy"
  echo "PASS bytes $GOV/$F"
done
/usr/bin/cmp "$R/change-impact-ctl.sh" "$LIB/change-impact-ctl.sh" || fail "VERIFY (b) change-impact-ctl.sh differs"
$PY -c "$VALIDATOR_PY" "$R/settings.live.json" "$SETTINGS" || fail "VERIFY (c) installed settings entries"
echo "PASS settings: three exact entries, nothing else changed"
$PY -c "$PYCACHEBUILD_PY" verify "$LIB/pycache" 0 "$GOV/change_impact_classifier.py" "$GOV/impact_ledger.py" "$GOV/change_impact_fingerprint.py" "$GOV/change_impact_probe.py" "$GOV/stop_chain.py" "$GOV/text_masking.py" || fail "VERIFY (f) precompiled pycs"
RC=0
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/smoke.py" --pyc-probe "$GOV" --prefix "$LIB/pycache" || RC=$?
case "$RC" in
  0) ;;
  3) echo "WARN pyc probe timing at load $(/usr/sbin/sysctl -n vm.loadavg) (advisory; the pyc is served)" ;;
  *) fail "VERIFY (f) pyc probe: the launcher flags do not read the precompiled pyc" ;;
esac
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/smoke.py" --gov "$GOV" --installed-subset --commands-from "$R/settings.candidate.json" || fail "VERIFY (d) installed-path smoke"
RC=0
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/smoke.py" --gov "$GOV" --latency 20 --commands-from "$R/settings.candidate.json" || RC=$?
case "$RC" in
  0) ;;
  3) echo "WARN latency over budget at load $(/usr/sbin/sysctl -n vm.loadavg) (advisory, not blocking)" ;;
  *) fail "VERIFY (e) the gate did not answer the benign payload correctly" ;;
esac
DONE=1
trap - INT TERM HUP ERR

echo "INSTALLED from $COMMIT. Emergency: sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow"
