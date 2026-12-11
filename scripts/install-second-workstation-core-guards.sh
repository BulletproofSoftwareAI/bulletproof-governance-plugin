#!/bin/sh
# Second workstation (a lean macOS host next to the primary one): install the
# self-contained "core" governance guards into root-owned MANAGED settings, in the
# clean-environment command form (see harden-hook-env.sh and docs/HARDENED-MODE.md).
#
# Why: on the second workstation, ~/.claude/settings.json is user-owned with a single
# hook (secret_output_guard.py, in a user-owned dir), so any Claude session
# could edit governance off. The second workstation stays lean (no memory stack), so only
# guards with no memory/Qdrant dependency are installed:
#   destructive_action_guard.py, credential_write_guard.py,
#   secret_output_guard.py (+ redact-secrets.py it pipes through),
#   disable_all_hooks_tripwire.py v2 (disableAllHooks / plugin / env tripwire).
# Every managed command is
#   case "$(/usr/bin/id -u)" in 501) ;; *) exit 0 ;; esac; exec /usr/bin/env -i
#   <audited allowlist> /bin/sh -c '<cmd>'
# so any other account (another uid) is unaffected and a project `env`
# block (BASH_FUNC_*, BASH_ENV, PYTHONPATH, ...) cannot reach the guards.
# Governance scripts run through the python -I launcher verified_run.py: the
# parent ~/.claude/scripts stays user-owned (a cron job writes there), so
# the launcher refuses (exit 2, blocking) if the governance dir is ever swapped.
# A managed "env" block pins SHELLOPTS, PS4, BASH_ENV, PYTHON*, DYLD_*, ... to "".
#
# Stage: copy the files below into ~/governance-staging (from the primary workstation).
# Run:      sudo /bin/sh ~/governance-staging/install-second-workstation-core-guards.sh
# Status:   /bin/sh install-second-workstation-core-guards.sh --status          (no sudo)
# Dry run:  /bin/sh install-second-workstation-core-guards.sh --dry-run <dir>   (no sudo; runs each hook 3x)
# Revert:   sudo /bin/sh install-second-workstation-core-guards.sh --revert
# V-7b:     /bin/sh install-second-workstation-core-guards.sh --check-v7b          (no sudo; dry run of the upgrade)
#           sudo /bin/sh <frozen copy> --upgrade-v7b                (installed host: launcher, cache, pin)

case "${WS2_GUARDS_CLEAN-}" in
    1) ;;
    *) exec /usr/bin/env -i WS2_GUARDS_CLEAN=1 PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root \
           LANG=en_US.UTF-8 /bin/sh "$0" "$@" ;;
esac
set -eu
cd /
PY="/usr/bin/python3 -I"

OWNER_UID=501
OWNER=alice
U=/Users/alice
STAGE_SRC="$U/governance-staging"
DRYSRC="$STAGE_SRC"
GOV="$U/.claude/scripts/governance"
LIB=/usr/local/governance-lib
SETTINGS="$U/.claude/settings.json"
LOCAL_SETTINGS="$U/.claude/settings.local.json"
MDIR="/Library/Application Support/ClaudeCode"
MANAGED="$MDIR/managed-settings.json"
BK="$LIB/backups"
R="$BK/second-workstation-pre-core-guards"
GUARDS="destructive_action_guard.py credential_write_guard.py secret_output_guard.py redact-secrets.py"
# Shared modules the change-impact gate imports (stop_chain: Stop walk, text_masking: quote
# masking). Without them the gate's Stop check fails open. Stage this repo's shipped copies,
# guards/_vendor/stop_chain.py and guards/text_masking.py: the stop_chain.py and
# text_masking.py pins below are their sha256 (cf5cdcead600..., 28b4ad259903...) and any
# other bytes are refused. Installed 0644 (imported, never run).
SHARED="stop_chain.py text_masking.py"

# file -> sha256. Guards: this repo's guards/ copies. The operator: verify
# these against the repo commit before running with sudo.
PINS="destructive_action_guard.py 7b0ad5c531c7cb1f7186df07869dd070c6b4f6ee2ac6a9905b5e8a83c06c31b3
credential_write_guard.py e66f7a07f3ccc9c0eecdedf1fd1e56e7167971381ca987c0be3ccbc1914f2ecd
secret_output_guard.py 7cc8fb10b9536a4a65207986e933bc7accbd3e0c12a589b53ebee7f1c06a89a3
redact-secrets.py 452073e9ad4fbf7c41c48fa721ed523f6080730735c9f106fd2bf9955ea8e7bb
disable_all_hooks_tripwire.py c94ee008c1497387f9105528a2f45263b90e8424a05337d2924f3969f5a7768d
verified_run.py 30affcd75a50fed86389ea0f8fbe2767124ea495e9b974c76f7707ded4f562e1
hook_env_wrap.py bf5dd10cd9b60e94e2df27164594843c170843abb5d2f1662924f0cf33cb32d7
governance_pycache.py c7e715231c1e24e8418ddaed256899b2c9e948589824a43e433c29c8cf550d0f
stop_chain.py cf5cdcead60096344135c97b1c4d4f0280ad25c33c84feee3a9f8e182189e9a4
text_masking.py cb6ac4a2b9d579addf4a048e5e4688106dfbaa6de391709955224807ae52bc8d"

status() {
    set +e
    echo "=== managed settings ==="
    if [ -f "$MANAGED" ]; then
        /bin/ls -l "$MANAGED"
        $PY - "$MANAGED" "$OWNER_UID" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
cmds = [x.get("command", "") for v in d.get("hooks", {}).values() for b in v for x in b.get("hooks", [])]
guard = 'case "$(/usr/bin/id -u)" in %s) ;; *) exit 0 ;; esac; exec /usr/bin/env -i ' % sys.argv[2]
print("managed hook commands: %d | clean-env form: %d | via launcher: %d | env pins: %d"
      % (len(cmds), sum(c.startswith(guard) for c in cmds),
         sum("/usr/local/governance-lib/verified_run.py" in c for c in cmds),
         sum(1 for v in (d.get("env") or {}).values() if v == "")))
print("managed env PYTHONPYCACHEPREFIX: %r" % (d.get("env") or {}).get("PYTHONPYCACHEPREFIX"))
PYEOF
    else
        echo "absent: $MANAGED"
    fi
    echo "=== user settings ==="
    for f in "$SETTINGS" "$LOCAL_SETTINGS"; do
        if [ -f "$f" ]; then
            /bin/ls -l "$f"
            $PY -c 'import json,sys;h=json.load(open(sys.argv[1])).get("hooks",{});print("  hook commands:",sum(len(b.get("hooks",[])) for v in h.values() for b in v))' "$f"
        else
            echo "absent: $f"
        fi
    done
    echo "=== governance files ==="
    /bin/ls -ld "$GOV" 2>&1
    for f in $GUARDS $SHARED; do /bin/ls -l "$GOV/$f" 2>&1; done
    /bin/ls -l "$LIB/disable_all_hooks_tripwire.py" "$LIB/verified_run.py" 2>&1
    /bin/ls -ld "$LIB/pycache" 2>&1
    set -e
}

# Old-form managed hooks for the second workstation (uid guard + plain command). hook_env_wrap
# then converts them, exactly as on the primary workstation.
build_old_form() { # out.json
    $PY - "$1" "$OWNER_UID" "$GOV" "$LIB" <<'PYEOF'
import json, sys
out, uid, gov, lib = sys.argv[1:5]
g = '[ "$(/usr/bin/id -u)" = "%s" ] || exit 0; ' % uid
def h(cmd): return {"type": "command", "command": g + cmd, "timeout": 10}
trip = "/usr/bin/python3 -I %s/disable_all_hooks_tripwire.py" % lib
py = "/usr/bin/python3 " + gov + "/"
managed = {"hooks": {
    "PreToolUse": [
        {"matcher": "*", "hooks": [h(trip)]},
        {"matcher": "", "hooks": [h(py + "destructive_action_guard.py")]},
        {"matcher": "Bash", "hooks": [h(py + "secret_output_guard.py")]},
        {"matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [h(py + "credential_write_guard.py")]},
    ],
    "SessionStart": [{"matcher": "", "hooks": [h(trip)]}],
}}
json.dump(managed, open(out, "w"), indent=2)
PYEOF
}

# V-7b (2026-10-05): stage the three pinned V-7b files and the two shared modules into $1,
# sha256-checked.
stage_v7b() {
    for f in verified_run.py hook_env_wrap.py governance_pycache.py $SHARED; do
        line=$(echo "$PINS" | /usr/bin/awk -v n="$f" '{k=$1; sub(".*/","",k); if (k==n) print}')
        src="$STAGE_SRC/$f"; sum=${line##* }
        { [ -n "$line" ] && [ -f "$src" ] && [ ! -L "$src" ]; } || { echo "Refusing: $f missing, unpinned or a symlink" >&2; exit 1; }
        /bin/cp "$src" "$1/$f"
        got=$(/usr/bin/shasum -a 256 "$1/$f" | /usr/bin/awk '{print $1}')
        [ "$got" = "$sum" ] || { echo "Refusing: $f sha256 $got != pinned $sum" >&2; exit 1; }
    done
}
# CISO H2 (review of a25efb8): every root write goes through SAFEIO (byte-identical to the
# change-impact installer): O_NOFOLLOW walk from /, the destination dir must be owned by
# <parent_uid> and not group/world-writable, random O_EXCL temp file, fchown/fchmod on the fd,
# rename, verify. cp/chown/chmod into a dir under the user-owned ~/.claude would follow a
# planted symlink.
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
# args: <src> <src_uid> <dst> <mode-octal> <uid> <gid> <parent_uid>
SAFE_COPY_PY='
import sys
try:
    src, src_uid, dst = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    mode, uid, gid, puid = int(sys.argv[4], 8), int(sys.argv[5]), int(sys.argv[6]), int(sys.argv[7])
    data = read_settings(src, uid=src_uid)
    if not data:
        raise SafeIOError("%s is empty" % src)
    base = os.path.basename(dst)
    if not base or base in (".", ".."):
        raise SafeIOError("bad destination %s" % dst)
    dfd = open_dir_nofollow(os.path.dirname(dst))
    try:
        st = os.fstat(dfd)
        if st.st_uid != puid or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise SafeIOError("%s is not owned by uid %d or is group/world-writable" % (os.path.dirname(dst), puid))
        _current(dfd, base)
        err = _place(dfd, base, data, mode, uid, gid, None)
        if err:
            raise SafeIOError("%s: %s" % (dst, err))
    finally:
        os.close(dfd)
except (SafeIOError, OSError, ValueError, IndexError) as exc:
    sys.stderr.write("SAFE COPY REFUSED: %s\n" % exc)
    sys.exit(1)
'
safe_copy() { # src src_uid dst mode uid gid parent_uid
    $PY -c "$SAFEIO_PY$SAFE_COPY_PY" "$@"
}
# CISO N1 (review of 3d59a5b): removes and directory ownership under the user-owned
# ~/.claude go by fd (SAFEOP, byte-identical to the change-impact installer), never by path.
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
safe_op() { # unlink|sweep|setdir|chownfiles ...
    $PY -c "$SAFEIO_PY$SAFEOP_PY" "$@"
}

# V-7b post-verify (CISO L2, adversarial F5): the installed launcher matches its pin, the managed
# file is byte-identical to the staged pin upgrade, the guard has a current root-owned pyc, and
# destructive_action_guard through the NEW launcher allows a benign command and denies the
# control. Any failure rolls back to the pre-v7b backups.
V7B_BENIGN='{"session_id":"v7b-post-verify","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/"}'
V7B_DENY='{"session_id":"v7b-post-verify","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git add -A"},"cwd":"/"}'
v7b_hook() { # payload
    printf '%s' "$1" | /usr/bin/sudo -u "$OWNER" /usr/bin/env -i HOME="$U" PATH=/usr/bin:/bin \
        /usr/bin/python3 -I "$LIB/verified_run.py" /usr/bin/python3 "$GOV/destructive_action_guard.py"
}
v7b_post_verify() { # stage dir
    want=$(echo "$PINS" | /usr/bin/awk '{k=$1; sub(".*/","",k); if (k=="verified_run.py") print $2}')
    got=$(/usr/bin/shasum -a 256 "$LIB/verified_run.py" | /usr/bin/awk '{print $1}')
    [ -n "$want" ] && [ "$got" = "$want" ] || { echo "POST-VERIFY FAIL: launcher sha256 $got is not the pin $want" >&2; return 1; }
    /usr/bin/cmp -s "$1/managed-new.json" "$MANAGED" || { echo "POST-VERIFY FAIL: managed settings differ from the staged pin upgrade" >&2; return 1; }
    $PY "$1/governance_pycache.py" verify "$LIB/pycache" 0 "$GOV/destructive_action_guard.py" || { echo "POST-VERIFY FAIL: no current root-owned pyc for the guard" >&2; return 1; }
    out=$(v7b_hook "$V7B_BENIGN") || { echo "POST-VERIFY FAIL: a benign hook through the new launcher exited non-zero" >&2; return 1; }
    [ -z "$out" ] || { echo "POST-VERIFY FAIL: a benign hook printed: $out" >&2; return 1; }
    out=$(v7b_hook "$V7B_DENY") || true
    case "$out" in
        *'"permissionDecision": "deny"'*) ;;
        *) echo "POST-VERIFY FAIL: the deny control was not denied through the new launcher" >&2; return 1 ;;
    esac
    echo "POST-VERIFY PASS: launcher pin, managed bytes, cache, benign hook allowed and deny control denied through the new launcher"
}
# No sudo: stage + verify the pins, pin-upgrade a COPY of the managed settings, build a
# read-only bytecode cache in a temp dir from the root-owned sources, then run every
# managed hook through the installed and the staged launcher (dryrun_v7b.py).
check_v7b() {
    # It runs dryrun_v7b.py from the staging dir: never as root.
    case "$(/usr/bin/id -u)" in 0) echo "Refusing: --check-v7b runs without sudo." >&2; exit 1 ;; esac
    T=$(/usr/bin/mktemp -d /private/var/tmp/v7b-check.XXXXXX)
    trap '/bin/chmod -R u+w "$T"; /bin/rm -rf "$T"' EXIT
    stage_v7b "$T"
    echo "pinned hashes: OK (verified_run.py, hook_env_wrap.py, governance_pycache.py, $SHARED)"
    for f in $SHARED; do
        if [ -f "$GOV/$f" ] && /usr/bin/cmp -s "$GOV/$f" "$T/$f"; then echo "shared module $f: installed, matches pin"
        else echo "shared module $f: will be installed by --upgrade-v7b"; fi
    done
    /bin/cp "$MANAGED" "$T/managed.json"
    $PY "$T/hook_env_wrap.py" --pin-upgrade "$T/managed.json" "$T/managed-new.json"
    $PY "$T/governance_pycache.py" build "$T/pycache" "$(/usr/bin/id -u)" 0 @stdlib "$LIB" @venv "$GOV"
    /bin/chmod -R a-w "$T/pycache"
    /usr/bin/env -i HOME="$U" USER="$OWNER" PATH=/usr/bin:/bin:/usr/sbin:/sbin LANG=en_US.UTF-8 \
        $PY "$DRYSRC/dryrun_v7b.py" "$T/managed.json" "$T/verified_run.py" "$T/pycache" --timing 5
}
v7b_rollback() { # reason
    trap '' INT TERM HUP
    echo "ROLLING BACK the V-7b upgrade: $1" >&2
    safe_copy "$BK/verified_run.py.pre-v7b.$ts" 0 "$LIB/verified_run.py" 755 0 0 0 \
        || echo "ROLLBACK INCOMPLETE: copy $BK/verified_run.py.pre-v7b.$ts to $LIB/verified_run.py by hand" >&2
    safe_copy "$BK/managed-settings.json.pre-v7b.$ts" 0 "$MANAGED" 644 0 0 0 \
        || echo "ROLLBACK INCOMPLETE: copy $BK/managed-settings.json.pre-v7b.$ts to $MANAGED by hand" >&2
    for f in $SHARED; do
        if [ -f "$BK/$f.pre-v7b.$ts" ]; then
            safe_copy "$BK/$f.pre-v7b.$ts" 0 "$GOV/$f" 644 0 0 0 || echo "ROLLBACK INCOMPLETE: $GOV/$f" >&2
        else
            safe_op unlink 0 "$GOV/$f" || echo "ROLLBACK INCOMPLETE: remove $GOV/$f" >&2
        fi
    done
    echo "ROLLED BACK: the previous launcher, managed settings and shared modules are back; $LIB/pycache stays (the old launcher ignores it)." >&2
    exit 1
}
# Root: shared modules and cache first (the old launcher ignores both), then the launcher, then
# the pin; then prove it, or roll back.
upgrade_v7b() {
    for p in "$GOV" "$LIB" "$MANAGED"; do [ ! -L "$p" ] || { echo "Refusing: $p is a symlink." >&2; exit 1; }; done
    STAGE=$(/usr/bin/mktemp -d /private/var/tmp/v7b-upgrade.XXXXXX); /bin/chmod 700 "$STAGE"
    trap '/bin/rm -rf "$STAGE"' EXIT
    stage_v7b "$STAGE"
    echo "pinned hashes: OK (verified_run.py, hook_env_wrap.py, governance_pycache.py, $SHARED)"
    $PY "$STAGE/hook_env_wrap.py" --pin-upgrade "$MANAGED" "$STAGE/managed-new.json" \
        || { echo "Refusing: managed settings are not in the expected hardened form (nothing changed)." >&2; exit 1; }
    /bin/mkdir -p "$BK"; /usr/sbin/chown -h root:wheel "$BK"; /bin/chmod -h 700 "$BK"
    ts=$(/bin/date +%Y%m%d-%H%M%S)
    safe_copy "$MANAGED" 0 "$BK/managed-settings.json.pre-v7b.$ts" 600 0 0 0 \
        || { echo "Refusing: cannot back up the managed settings (nothing changed)." >&2; exit 1; }
    safe_copy "$LIB/verified_run.py" 0 "$BK/verified_run.py.pre-v7b.$ts" 600 0 0 0 \
        || { echo "Refusing: cannot back up the launcher (nothing changed)." >&2; exit 1; }
    for f in $SHARED; do
        [ ! -f "$GOV/$f" ] || safe_copy "$GOV/$f" 0 "$BK/$f.pre-v7b.$ts" 600 0 0 0 \
            || { echo "Refusing: cannot back up $GOV/$f (nothing changed)." >&2; exit 1; }
    done
    # CISO N4 (review of 3d59a5b): from the first change until post-verify passes, a signal rolls back.
    trap 'v7b_rollback interrupted' INT TERM HUP
    for f in $SHARED; do safe_copy "$STAGE/$f" 0 "$GOV/$f" 644 0 0 0 || v7b_rollback "installing $f failed"; done
    $PY "$STAGE/governance_pycache.py" build "$LIB/pycache" 0 0 @stdlib "$LIB" @venv "$GOV" \
        || v7b_rollback "the bytecode cache build failed"
    safe_copy "$STAGE/verified_run.py" 0 "$LIB/verified_run.py" 755 0 0 0 || v7b_rollback "installing the launcher failed"
    safe_copy "$STAGE/managed-new.json" 0 "$MANAGED" 644 0 0 0 || v7b_rollback "installing the managed settings failed"
    v7b_post_verify "$STAGE" || v7b_rollback "post-verify failed"
    trap - INT TERM HUP
    echo "UPGRADED (V-7b): launcher pins the root-owned bytecode cache $LIB/pycache; managed env pins PYTHONPYCACHEPREFIX; shared modules installed."
    echo "Backups: $BK/managed-settings.json.pre-v7b.$ts and $BK/verified_run.py.pre-v7b.$ts"
}

# Adversarial F8: no mode takes extra operands (the second-workstation installer's --upgrade-v7b has no SRCDIR).
case "${1:-}" in
    --status|--revert|--check-v7b|--upgrade-v7b|"") [ "$#" -le 1 ] || { echo "unexpected argument after ${1:-the install}: $2" >&2; exit 2; } ;;
    --dry-run) [ "$#" -le 2 ] || { echo "unexpected argument after $1 $2: $3" >&2; exit 2; } ;;
esac

case "${1:-}" in
    --status) status; exit 0 ;;
    --check-v7b) check_v7b; exit 0 ;;
    --dry-run)
        [ -n "${2:-}" ] || { echo "usage: --dry-run <out-dir>" >&2; exit 1; }
        /bin/mkdir -p "$2"
        build_old_form "$2/managed-old-form.json"
        exec /usr/bin/env -i HOME="$U" USER="$OWNER" PATH=/usr/bin:/bin:/usr/sbin:/sbin LANG=en_US.UTF-8 \
            $PY "$STAGE_SRC/dryrun_hook_env.py" "$2/managed-old-form.json" "$2" --map-missing "$STAGE_SRC" ;;
    ""|--revert|--upgrade-v7b) ;;
    *) echo "unknown option: $1 (use --status, --dry-run <dir>, --check-v7b, --revert, --upgrade-v7b)" >&2; exit 1 ;;
esac

case "$(/usr/bin/id -u)" in 0) ;; *) echo "Run with sudo (or use --status / --dry-run, which need no sudo)." >&2; exit 1 ;; esac

if [ "${1:-}" = "--revert" ]; then
    # CISO S1 (review of 1a48a56): this hands $GOV back to alice, which would expose the gate's root-owned files.
    if [ -f "$MANAGED" ] && /usr/bin/grep -q change_impact_gate.py "$MANAGED"; then echo "Refusing: the change-impact gate is installed. Revert it first: sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --revert" >&2; exit 1; fi
    [ -d "$R" ] || { echo "No backup at $R." >&2; exit 1; }
    /bin/rm -f "$MANAGED" "$LIB/disable_all_hooks_tripwire.py" "$LIB/verified_run.py"
    safe_copy "$R/settings.json" 0 "$SETTINGS" 644 "$OWNER_UID" 20 "$OWNER_UID"
    if [ -f "$R/settings.local.json" ]; then
        safe_copy "$R/settings.local.json" 0 "$LOCAL_SETTINGS" 644 "$OWNER_UID" 20 "$OWNER_UID"
    fi
    # Adversarial F7: what existed before the install comes back; what the install added goes.
    for f in $GUARDS $SHARED; do
        mode=644
        case " $GUARDS " in *" $f "*) mode=755 ;; esac
        if [ -f "$R/gov/$f" ]; then
            safe_copy "$R/gov/$f" 0 "$GOV/$f" "$mode" 0 0 0
        else
            safe_op unlink 0 "$GOV/$f"
        fi
    done
    # CISO R1 (review of 3a9459f): hand back only the files this script placed (one link, root-owned,
    # checked on the fd), then the directory itself; never a recursive chown under ~/.claude.
    safe_op chownfiles "$GOV" 0 "$OWNER_UID" 20 0 $GUARDS $SHARED
    safe_op setdir "$GOV" "$OWNER_UID" 20 755 "$OWNER_UID"
    echo "REVERTED to the pre-install state."; status; exit 0
fi

if [ "${1:-}" = "--upgrade-v7b" ]; then
    upgrade_v7b; status; exit 0
fi

# ---------- install ----------
for p in "$SETTINGS" "$LOCAL_SETTINGS" "$GOV"; do
    [ ! -L "$p" ] || { echo "Refusing: $p is a symlink." >&2; exit 1; }
done
[ ! -e "$MANAGED" ] || { echo "Refusing: $MANAGED already exists. Inspect it first (--status)." >&2; exit 1; }

STAGE=$(/usr/bin/mktemp -d /private/var/tmp/ws2-guards.XXXXXX)
/bin/chmod 700 "$STAGE"
trap '/bin/rm -rf "$STAGE"' EXIT
n=0
while read -r f sum; do
    [ -n "$f" ] || continue
    [ -f "$STAGE_SRC/$f" ] && [ ! -L "$STAGE_SRC/$f" ] || { echo "Refusing: missing or symlinked $STAGE_SRC/$f" >&2; exit 1; }
    /bin/cp "$STAGE_SRC/$f" "$STAGE/$f"
    got=$(/usr/bin/shasum -a 256 "$STAGE/$f" | /usr/bin/awk '{print $1}')
    [ "$got" = "$sum" ] || { echo "Refusing: $f sha256 $got != pinned $sum" >&2; exit 1; }
    $PY -c 'import sys;compile(open(sys.argv[1]).read(),sys.argv[1],"exec")' "$STAGE/$f"
    n=$((n + 1))
done <<EOF
$PINS
EOF
[ "$n" = 10 ] || { echo "Refusing: expected 10 pinned files, staged $n" >&2; exit 1; }
echo "pinned hashes: OK ($n files)"

TMPD=$(/usr/bin/sudo -u "$OWNER" /usr/bin/getconf DARWIN_USER_TEMP_DIR)
case "$TMPD" in /var/folders/*/T/) ;; *) echo "Refusing: unexpected TMPDIR for $OWNER: $TMPD" >&2; exit 1 ;; esac

# Backup
/bin/mkdir -p "$R/gov"; /usr/sbin/chown -h -R root:wheel "$LIB"; /bin/chmod -h 755 "$LIB"; /bin/chmod -h 700 "$BK"
/bin/chmod -R go-rwx "$R"
[ -f "$R/settings.json" ] || safe_copy "$SETTINGS" "$OWNER_UID" "$R/settings.json" 600 0 0 0
if [ -f "$LOCAL_SETTINGS" ] && [ ! -f "$R/settings.local.json" ]; then
    safe_copy "$LOCAL_SETTINGS" "$OWNER_UID" "$R/settings.local.json" 600 0 0 0
fi
# Adversarial F7: back up every governance file the install will replace, shared modules too.
for f in $GUARDS $SHARED; do
    if [ -f "$GOV/$f" ] && [ ! -f "$R/gov/$f" ]; then safe_copy "$GOV/$f" "$OWNER_UID" "$R/gov/$f" 600 0 0 0; fi
done

# Build managed (old form -> clean-env form, validated) and new user settings, as root.
build_old_form "$STAGE/managed-old-form.json"
safe_copy "$SETTINGS" "$OWNER_UID" "$STAGE/user.json" 600 0 0 0
$PY "$STAGE/hook_env_wrap.py" "$STAGE/managed-old-form.json" "$STAGE/managed.json" "$OWNER_UID" "$U" "$OWNER" "$TMPD" "$STAGE/user.json"
$PY - "$STAGE/user.json" "$STAGE/user-new.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
o = dict(d)
d.pop("hooks", None)
json.dump(d, open(sys.argv[2], "w"), indent=2)
n = json.load(open(sys.argv[2]))
o.pop("hooks", None)
assert o == n, "non-hook user settings changed"
print("validation: OK (only the hooks block removed from user settings; kept keys: %s)" % sorted(n))
PYEOF

# Governance files root-owned; launcher + tripwire before managed settings (no lockout window).
# The dir becomes root-owned first, so SAFEIO accepts it as a destination (fchown/fchmod on an
# O_NOFOLLOW fd under the fd-opened parent, CISO N1).
safe_op setdir "$GOV" 0 0 755 "$OWNER_UID" create
for f in $GUARDS; do safe_copy "$STAGE/$f" 0 "$GOV/$f" 755 0 0 0; done
for f in $SHARED; do safe_copy "$STAGE/$f" 0 "$GOV/$f" 644 0 0 0; done
safe_copy "$STAGE/verified_run.py" 0 "$LIB/verified_run.py" 755 0 0 0
safe_copy "$STAGE/disable_all_hooks_tripwire.py" 0 "$LIB/disable_all_hooks_tripwire.py" 755 0 0 0
/bin/mkdir -p "$MDIR"; /usr/sbin/chown -h root:wheel "$MDIR"; /bin/chmod -h 755 "$MDIR"
# V-7b: root-owned bytecode cache before the hooks start using the launcher.
$PY "$STAGE/governance_pycache.py" build "$LIB/pycache" 0 0 @stdlib "$LIB" @venv "$GOV"
safe_copy "$STAGE/managed.json" 0 "$MANAGED" 644 0 0 0
# User settings: hooks removed, root-owned (as on the primary workstation). settings.local.json root-owned too.
# ~/.claude is user-owned: the parent check uses OWNER_UID.
safe_copy "$STAGE/user-new.json" 0 "$SETTINGS" 644 0 0 "$OWNER_UID"
if [ -f "$LOCAL_SETTINGS" ]; then
    safe_copy "$LOCAL_SETTINGS" "$OWNER_UID" "$LOCAL_SETTINGS" 644 0 0 "$OWNER_UID"
fi

echo "INSTALLED. Restart any Claude Code session on the second workstation."
echo "Revert any time with: sudo /bin/sh $0 --revert"
status
