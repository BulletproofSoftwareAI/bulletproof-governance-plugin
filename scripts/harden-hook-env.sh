#!/bin/sh
# Give EVERY managed hook command a clean environment, and pin the
# environment keys that can subvert the outer /bin/sh. Supersedes
# harden-managed-hook-paths.sh (never installed; it kept a hijackable guard and
# a #!/bin/bash launcher that sources $BASH_ENV).
#
# OPERATOR-HOST ONLY. The pin list below includes two operator-host
# user scripts ($USCRIPTS/memory-first-gate.sh, $USCRIPTS/block_manual_memory_writes.sh),
# which this repo does not ship, and the install refuses unless $GOV/completion_claim_gate.py
# already has one of eleven reviewed hashes (GATE_BASE_SHA, GATE_PATCHED_SHA, GATE_SUPERSEDED_SHA
# and the eight GATE_PRIOR_PATCHED_SHAS). On any other host it refuses before it changes
# anything (docs/HARDENED-MODE.md). --status runs anywhere.
#
# Why:
#  - A project .claude/settings.json "env" block reaches every hook process,
#    plugin hook and MCP server (a PYTHONPATH sitecustomize runs in each Python
#    one; BASH_ENV is sourced by each bash one).
#  - `BASH_FUNC_[%%=() { return 1; }` hijacks the managed prefix
#    `[ "$(/usr/bin/id -u)" = "501" ] || exit 0;`, skipping every hook.
#  - SHELLOPTS=noexec makes /bin/sh run nothing; SHELLOPTS=xtrace + PS4 runs
#    code before any prefix; DEVELOPER_DIR + fake xcrun hijacks /usr/bin/python3.
#
# What it does (all as root, from sha256-pinned staged copies):
#  1. installs tripwire v2 and the python -I launcher into /usr/local/governance-lib
#  2. moves memory-first-gate.sh and block_manual_memory_writes.sh into the
#     root-owned governance dir (they were editable in ~/.claude/scripts)
#  3. rewrites all managed commands to
#       case "$(/usr/bin/id -u)" in 501) ;; *) exit 0 ;; esac; exec /usr/bin/env -i
#       <audited allowlist> /bin/sh -c '<original, governance via launcher>'
#     and adds a managed "env" block pinning SHELLOPTS, PS4, BASH_ENV,
#     PYTHON*, DYLD_*, NODE_OPTIONS, DEVELOPER_DIR, ... to "" (managed wins
#     per key, so this also protects plugin hooks, MCP servers and Bash);
#  4. proves with a reverse transform that ONLY that wrapping and the pins changed.
#
# Run:      sudo /bin/sh /Users/alice/Code/plugins/governance-plugin/scripts/harden-hook-env.sh
# Status:   /bin/sh harden-hook-env.sh --status            (no sudo)
# V-7b:     /bin/sh harden-hook-env.sh --check-v7b [SRCDIR]       (no sudo; dry run of the upgrade below)
#           sudo /bin/sh <frozen copy> --upgrade-v7b [SRCDIR]     (already-hardened host: launcher, cache, pin)
#           SRCDIR (absolute, not a symlink) holds the V-7b files, default $SRCDIR below; e.g. the
#           reviewed worktree while the main checkout is on another branch. Only pinned bytes pass.
# Dry run:  /bin/sh harden-hook-env.sh --dry-run <dir>     (no sudo; converts a COPY, runs every hook 3x)
# Revert:   sudo /bin/sh harden-hook-env.sh --revert       (restores managed settings from backup)

# C-2 hardened header: re-exec in a clean environment before anything else.
# `case` and `exec` resist BASH_FUNC_* hijacks; absolute paths resist PATH.
case "${HARDEN_HOOK_ENV_CLEAN-}" in
    1) ;;
    *) exec /usr/bin/env -i HARDEN_HOOK_ENV_CLEAN=1 PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root \
           LANG=en_US.UTF-8 /bin/sh "$0" "$@" ;;
esac
set -eu
cd /
PY="/usr/bin/python3 -I"

OWNER_UID=501
OWNER=alice
U=/Users/alice
SRCDIR="$U/Code/plugins/governance-plugin/scripts"
DRYSRC="$SRCDIR"
USCRIPTS="$U/.claude/scripts"
GOV="$USCRIPTS/governance"
LIB=/usr/local/governance-lib
LAUNCHER="$LIB/verified_run.py"
TRIPWIRE="$LIB/disable_all_hooks_tripwire.py"
USER_SETTINGS="$U/.claude/settings.json"
MANAGED="/Library/Application Support/ClaudeCode/managed-settings.json"
BK="$LIB/backups"
BACKUP="$BK/managed-settings.json.pre-hook-env"

# source path -> sha256 (written by scripts/repin-installers.py). The operator: verify
# these against the repo commit before running with sudo.
PINS="$SRCDIR/disable_all_hooks_tripwire.py 8328aef67e5f94c7418b15f0688d956c1c313b6448fc88cf05600d60958e08cd
$SRCDIR/verified_run.py d7933f375b8738dfb25b305e2e891f11a899fa016203db857e435c7720d406bd
$SRCDIR/hook_env_wrap.py beb3982a0dca3485d686b06d32e3b1d8351fa1e727fda901c8c2b026bae4e8ba
$SRCDIR/governance_pycache.py c7e715231c1e24e8418ddaed256899b2c9e948589824a43e433c29c8cf550d0f
$USCRIPTS/memory-first-gate.sh cd6b4eaa69209e0e1c3d16328f861d6a90f01811b43ac2159a4fc906687be72d
$USCRIPTS/block_manual_memory_writes.sh bd29f5211d773b862d44446f1c0e682ebfe1ef47494121f1fccbec4e55d42a28
$SRCDIR/vendor/completion_claim_gate.py 0de70f3acc33a4e1ceba30c2bc6c3e5002d5c99a272822ed2099d381decf912c
$SRCDIR/vendor/harness/emit.py 8f0c77b4435a71c842302208b91fc4beccaee58faa71abdaea07ee08e7e1710e
$SRCDIR/vendor/harness/gates.py 935c781ac246809ca47cb5bd29718cca9cd811ffe1c9d3826cce031724708be4
$SRCDIR/vendor/notify_shim.py decafcf652e5febeb6ec7aa50673a8f3efd78341b9dc516c289276e4683bcf28"
# [emit.py] completion_claim_gate.py is replaced by the vendored patch only
# when the live gate is exactly the reviewed base (or already the patch, or a prior patch).
GATE="$GOV/completion_claim_gate.py"
GATE_BASE_SHA=33f682fc200bff9848b41c71369bee44b05ec2310a4cfa4bc08a6430019a12d4
GATE_PATCHED_SHA=0de70f3acc33a4e1ceba30c2bc6c3e5002d5c99a272822ed2099d381decf912c
GATE_BACKUP="$BK/completion_claim_gate.py.pre-vendor"
# A later reviewed installer (not shipped in this repo) may replace the patch
# above with its own gate. That gate keeps the vendored emit.py import but needs its own
# stop_chain.py, so it is not vendored here. It counts as already patched: --status
# reports it, install keeps it, and --revert leaves it alone, because restoring the
# pre-vendor backup would also strip that installer's fixes. Roll it back with the
# installer that installed it.
GATE_SUPERSEDED_SHA=f9749a65d1c2688050cf37e8dbd090a8a84fc2d2ed040d076ef996d08323ded7
# Earlier reviewed versions of the vendored patch, oldest first. ed8c121e refuses to follow
# a redirect and judges userinfo in the URL's authority, but only in the NFKC form of the
# URL, so a compatibility character that becomes '/', '?' or '#' there hides a password
# urllib and httpx still read; the current patch reads the raw URL and its NFKC form and
# refuses a non-ASCII authority. f9e3eba9 refuses redirects and credentialed URLs too,
# but takes an '@' anywhere in the URL (path and query too) for userinfo. 8ce31b0f
# refuses such a URL by the same anywhere rule and turns an unbuildable URL into a
# verifier ERROR, but follows redirects; the five before it do none of this.
# Apart from that they differ from the current GATE_PATCHED_SHA only in comments,
# docstrings and at most two runtime strings: 09c99718 and 6d4a4a77 carry the earlier
# verifier-prompt attribution line and the earlier verifier-unavailable "Check with:"
# advice, 99f6bfdb only the earlier advice, and 3373a3a6, 2c233db0, 8ce31b0f, f9e3eba9 and
# ed8c121e neither.
# A host that installed one counts as patched: --status reports it, install replaces it
# with the current patch and keeps the pre-vendor backup, and --revert restores that backup.
GATE_PRIOR_PATCHED_SHAS="09c9971872040ea746908242107c70fd49adf31052e97c0ac87ad51b4032cab2 6d4a4a778e8c99045c8e7598de4eb173133c7a600b21993057dab0b8330ac82c 99f6bfdb4d7822cb2a6b2b924f1fc81070fc66e4241ec89a4e3608b09424c39e 3373a3a69fce0562c42fc2af887747c5e26dc39504c14eba11de498ce3c3aaa1 2c233db0cbb8dd3bf7d6834212c49fe8933f339a137fc2b9342bd7c8db711983 8ce31b0f3d47e1d8ae66fb6f9fa0cf43e9d28bcb71a2c2f6254da97cf3152f91 f9e3eba9258b109f0eb0ab264181d0474e92e2b89486b8c49d43f5825f4c764a ed8c121eeabe6f272727a8485e724cd240c8490d35562ed8eceb29eec04d4e25"

# $1 = a sha256. True only for an exact match with one of GATE_PRIOR_PATCHED_SHAS.
gate_is_prior_patch() {
    for s in $GATE_PRIOR_PATCHED_SHAS; do
        [ "$1" = "$s" ] && return 0
    done
    return 1
}

# Restore the pre-vendor gate only when the live gate is a patch this script installed.
revert_gate() {
    [ -f "$GATE_BACKUP" ] || return 0
    gate_now=$(/usr/bin/shasum -a 256 "$GATE" | /usr/bin/awk '{print $1}')
    if [ "$gate_now" != "$GATE_PATCHED_SHA" ] && ! gate_is_prior_patch "$gate_now"; then
        echo "LEFT IN PLACE: $GATE sha256 $gate_now is not the patch this script installed. A later installer owns it; roll it back with the installer that installed it."
        return 0
    fi
    safe_copy "$GATE_BACKUP" 0 "$GATE" 644 0 0 0 || { echo "Could not restore $GATE from $GATE_BACKUP." >&2; return 1; }
    echo "REVERTED: completion_claim_gate.py restored from $GATE_BACKUP."
}

# $1 = live gate sha256, already checked to be the base, the patch, a prior patch or the
# superseding gate.
install_gate() {
    if [ "$1" = "$GATE_SUPERSEDED_SHA" ]; then
        echo "KEPT: $GATE is the superseding gate (GATE_SUPERSEDED_SHA), which replaces the vendored patch."
        return 0
    fi
    [ -f "$GATE_BACKUP" ] || safe_copy "$GATE" 0 "$GATE_BACKUP" 600 0 0 0
    safe_copy "$STAGE/completion_claim_gate.py" 0 "$GATE" 644 0 0 0
}

status() {
    set +e
    echo "=== installed files (sha256 vs pins) ==="
    for f in "$TRIPWIRE" "$LAUNCHER" "$GOV/memory-first-gate.sh" "$GOV/block_manual_memory_writes.sh" \
             "$GATE" "$GOV/_vendor/harness/emit.py" "$GOV/_vendor/harness/gates.py" "$GOV/_vendor/notify_shim.py"; do
        if [ -f "$f" ]; then
            sum=$(/usr/bin/shasum -a 256 "$f" 2>/dev/null | /usr/bin/awk '{print $1}')
            want=$(echo "$PINS" | /usr/bin/awk -v n="${f##*/}" '{k=$1; sub(".*/","",k); if (k==n) print $2}')
            case "$sum" in "$want") m="matches pin" ;; *) m="DIFFERS from pin" ;; esac
            [ "$f" = "$GATE" ] && [ "$sum" = "$GATE_SUPERSEDED_SHA" ] && m="superseded by a later installer's gate, accepted"
            [ "$f" = "$GATE" ] && gate_is_prior_patch "$sum" && m="a prior reviewed patch, accepted; re-run the install to update it"
            echo "$(/bin/ls -l "$f" 2>/dev/null | /usr/bin/awk '{print $1, $3":"$4}') $f  ($m)"
        else
            echo "absent: $f"
        fi
    done
    echo "=== managed settings ==="
    if [ -f "$MANAGED" ]; then
        $PY - "$MANAGED" "$LAUNCHER" "$OWNER_UID" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
cmds = [x.get("command", "") for v in d.get("hooks", {}).values() for b in v for x in b.get("hooks", [])]
guard = 'case "$(/usr/bin/id -u)" in %s) ;; *) exit 0 ;; esac; exec /usr/bin/env -i ' % sys.argv[3]
old = '[ "$(/usr/bin/id -u)" = "%s" ] || exit 0; ' % sys.argv[3]
gov = [c for c in cmds if "/.claude/scripts/governance/" in c]
env = d.get("env") or {}
print("commands: %d | clean-env form: %d | old [ guard: %d | other: %d"
      % (len(cmds), sum(c.startswith(guard) for c in cmds), sum(c.startswith(old) for c in cmds),
         sum(not c.startswith(guard) and not c.startswith(old) for c in cmds)))
print("governance commands: %d | via launcher: %d" % (len(gov), sum(sys.argv[2] in c for c in gov)))
print("managed env keys pinned empty: %d" % sum(1 for v in env.values() if v == ""))
print("managed env PYTHONPYCACHEPREFIX: %r (V-7b expects /usr/local/governance-lib/pycache)" % env.get("PYTHONPYCACHEPREFIX"))
PYEOF
    else
        echo "absent: $MANAGED"
    fi
    echo "=== V-7b bytecode cache ==="
    /bin/ls -ld "$LIB/pycache" 2>/dev/null || echo "absent: $LIB/pycache"
    echo "=== backup ==="
    /bin/ls -l "$BACKUP" 2>/dev/null || echo "none (or not readable without sudo)"
    set -e
}

# V-7b source dir: $1 if given (absolute, a real directory), else $SRCDIR. Not trusted: every
# file is copied into a private stage and refused unless its sha256 equals the pin.
V7B_SRC="$SRCDIR"
set_v7b_src() {
    [ -n "$1" ] || return 0
    case "$1" in
        /*) ;;
        *) echo "Refusing: the V-7b source $1 must be an absolute directory (not a symlink)" >&2; exit 1 ;;
    esac
    { [ -d "$1" ] && [ ! -L "$1" ]; } || { echo "Refusing: the V-7b source $1 must be an absolute directory (not a symlink)" >&2; exit 1; }
    V7B_SRC="$1"
    DRYSRC="$1"
}
# V-7b (2026-10-05): stage the three pinned V-7b files into $1, sha256-checked.
stage_v7b() {
    for f in verified_run.py hook_env_wrap.py governance_pycache.py; do
        line=$(echo "$PINS" | /usr/bin/awk -v n="$f" '{k=$1; sub(".*/","",k); if (k==n) print}')
        src="$V7B_SRC/$f"; sum=${line##* }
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
    # It runs dryrun_v7b.py from the source dir: never as root.
    case "$(/usr/bin/id -u)" in 0) echo "Refusing: --check-v7b runs without sudo." >&2; exit 1 ;; esac
    T=$(/usr/bin/mktemp -d /private/var/tmp/v7b-check.XXXXXX)
    trap '/bin/chmod -R u+w "$T"; /bin/rm -rf "$T"' EXIT
    stage_v7b "$T"
    echo "pinned hashes: OK (verified_run.py, hook_env_wrap.py, governance_pycache.py)"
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
    echo "ROLLED BACK: the previous launcher and managed settings are back; $LIB/pycache stays (the old launcher ignores it)." >&2
    exit 1
}
# Root: cache first (the old launcher ignores it), then the launcher, then the pin; then prove it.
upgrade_v7b() {
    for p in "$GOV" "$LIB" "$MANAGED"; do [ ! -L "$p" ] || { echo "Refusing: $p is a symlink." >&2; exit 1; }; done
    STAGE=$(/usr/bin/mktemp -d /private/var/tmp/v7b-upgrade.XXXXXX); /bin/chmod 700 "$STAGE"
    trap '/bin/rm -rf "$STAGE"' EXIT
    stage_v7b "$STAGE"
    echo "pinned hashes: OK (verified_run.py, hook_env_wrap.py, governance_pycache.py)"
    $PY "$STAGE/hook_env_wrap.py" --pin-upgrade "$MANAGED" "$STAGE/managed-new.json" \
        || { echo "Refusing: managed settings are not in the expected hardened form (nothing changed)." >&2; exit 1; }
    /bin/mkdir -p "$BK"; /usr/sbin/chown -h root:wheel "$BK"; /bin/chmod -h 700 "$BK"
    ts=$(/bin/date +%Y%m%d-%H%M%S)
    safe_copy "$MANAGED" 0 "$BK/managed-settings.json.pre-v7b.$ts" 600 0 0 0 \
        || { echo "Refusing: cannot back up the managed settings (nothing changed)." >&2; exit 1; }
    safe_copy "$LIB/verified_run.py" 0 "$BK/verified_run.py.pre-v7b.$ts" 600 0 0 0 \
        || { echo "Refusing: cannot back up the launcher (nothing changed)." >&2; exit 1; }
    # CISO N4 (review of 3d59a5b): from the first change until post-verify passes, a signal rolls back.
    trap 'v7b_rollback interrupted' INT TERM HUP
    $PY "$STAGE/governance_pycache.py" build "$LIB/pycache" 0 0 @stdlib "$LIB" @venv "$GOV" \
        || v7b_rollback "the bytecode cache build failed"
    safe_copy "$STAGE/verified_run.py" 0 "$LIB/verified_run.py" 755 0 0 0 || v7b_rollback "installing the launcher failed"
    safe_copy "$STAGE/managed-new.json" 0 "$MANAGED" 644 0 0 0 || v7b_rollback "installing the managed settings failed"
    v7b_post_verify "$STAGE" || v7b_rollback "post-verify failed"
    trap - INT TERM HUP
    echo "UPGRADED (V-7b): launcher pins the root-owned bytecode cache $LIB/pycache; managed env pins PYTHONPYCACHEPREFIX."
    echo "Backups: $BK/managed-settings.json.pre-v7b.$ts and $BK/verified_run.py.pre-v7b.$ts"
}

# Adversarial F8: no mode takes extra operands.
case "${1:-}" in
    --status|--revert|"") [ "$#" -le 1 ] || { echo "unexpected argument after ${1:-the install}: $2" >&2; exit 2; } ;;
    --check-v7b|--upgrade-v7b|--dry-run) [ "$#" -le 2 ] || { echo "unexpected argument after $1 $2: $3" >&2; exit 2; } ;;
esac

case "${1:-}" in
    --status) status; exit 0 ;;
    --check-v7b) set_v7b_src "${2:-}"; check_v7b; exit 0 ;;
    --dry-run)
        [ -n "${2:-}" ] || { echo "usage: --dry-run <out-dir>" >&2; exit 1; }
        /bin/mkdir -p "$2"
        /bin/cp "$MANAGED" "$2/live-copy.json"
        exec /usr/bin/env -i HOME="$U" USER="$OWNER" PATH=/usr/bin:/bin:/usr/sbin:/sbin LANG=en_US.UTF-8 \
            $PY "$SRCDIR/dryrun_hook_env.py" "$2/live-copy.json" "$2" ;;
    ""|--revert|--upgrade-v7b) ;;
    *) echo "unknown option: $1 (use --status, --dry-run <dir>, --check-v7b, --revert, --upgrade-v7b)" >&2; exit 1 ;;
esac

case "$(/usr/bin/id -u)" in 0) ;; *) echo "Run with sudo (or use --status / --dry-run, which need no sudo)." >&2; exit 1 ;; esac
[ -f "$MANAGED" ] && [ ! -L "$MANAGED" ] || { echo "Refusing: $MANAGED missing or a symlink." >&2; exit 1; }

if [ "${1:-}" = "--revert" ]; then
    [ -f "$BACKUP" ] || { echo "No backup at $BACKUP." >&2; exit 1; }
    $PY -c 'import json,sys;json.load(open(sys.argv[1]))' "$BACKUP"
    # Adversarial F11: say plainly what this takes away.
    echo "NOTE: this restores the managed settings from before hardening ($BACKUP). It also removes the change-impact gate hooks and the V-7b PYTHONPYCACHEPREFIX pin; the gate files, the launcher and $LIB/pycache stay installed. To get them back: re-run this script, then --upgrade-v7b, then the change-impact installer."
    safe_copy "$BACKUP" 0 "$MANAGED" 644 0 0 0 || { echo "Refusing: could not restore $MANAGED (unchanged)." >&2; exit 1; }
    revert_gate || exit 1
    echo "REVERTED: managed settings restored from $BACKUP (this also removes the change-impact gate hooks and the V-7b PYTHONPYCACHEPREFIX pin)."
    echo "Tripwire v2, the launcher and the relocated gates stay installed (compatible with the old form)."
    status; exit 0
fi

if [ "${1:-}" = "--upgrade-v7b" ]; then
    set_v7b_src "${2:-}"
    upgrade_v7b; status; exit 0
fi

# ---------- install ----------
for p in "$GOV" "$USER_SETTINGS"; do
    [ ! -L "$p" ] || { echo "Refusing: $p is a symlink." >&2; exit 1; }
    case "$(/usr/bin/stat -f %u "$p")" in 0) ;; *) echo "Refusing: $p is not root-owned." >&2; exit 1 ;; esac
done
$PY - "$MANAGED" "$OWNER_UID" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
cmds = [x.get("command", "") for v in d.get("hooks", {}).values() for b in v for x in b.get("hooks", [])]
old = '[ "$(/usr/bin/id -u)" = "%s" ] || exit 0; ' % sys.argv[2]
bad = [c[:70] for c in cmds if not c.startswith(old)]
if bad:
    sys.exit("Refusing: %d managed commands are not in the old uid-guard form (already converted? "
             "run --revert first). First: %r" % (len(bad), bad[0]))
print("pre-check: %d commands, all in the old uid-guard form" % len(cmds))
PYEOF

STAGE=$(/usr/bin/mktemp -d /private/var/tmp/hook-env.XXXXXX)
/bin/chmod 700 "$STAGE"
trap '/bin/rm -rf "$STAGE"' EXIT
n=0
while read -r src sum; do
    [ -n "$src" ] || continue
    [ -f "$src" ] && [ ! -L "$src" ] || { echo "Refusing: $src missing or a symlink" >&2; exit 1; }
    /bin/cp "$src" "$STAGE/${src##*/}"
    got=$(/usr/bin/shasum -a 256 "$STAGE/${src##*/}" | /usr/bin/awk '{print $1}')
    [ "$got" = "$sum" ] || { echo "Refusing: ${src##*/} sha256 $got != pinned $sum" >&2; exit 1; }
    case "$src" in
        *.py) $PY -c 'import sys;compile(open(sys.argv[1]).read(),sys.argv[1],"exec")' "$STAGE/${src##*/}" ;;
        *.sh) /bin/bash -n "$STAGE/${src##*/}" ;;
    esac
    n=$((n + 1))
done <<EOF
$PINS
EOF
[ "$n" = 10 ] || { echo "Refusing: expected 10 pinned files, staged $n" >&2; exit 1; }
gate_now=$(/usr/bin/shasum -a 256 "$GATE" | /usr/bin/awk '{print $1}')
case "$gate_now" in
    "$GATE_BASE_SHA"|"$GATE_PATCHED_SHA"|"$GATE_SUPERSEDED_SHA") ;;
    *) gate_is_prior_patch "$gate_now" || { echo "Refusing: $GATE sha256 $gate_now is neither the reviewed base nor the patch; re-review the vendored gate." >&2; exit 1; } ;;
esac
echo "pinned hashes: OK ($n files)"

TMPD=$(/usr/bin/sudo -u "$OWNER" /usr/bin/getconf DARWIN_USER_TEMP_DIR)
case "$TMPD" in /var/folders/*/T/) ;; *) echo "Refusing: unexpected TMPDIR for $OWNER: $TMPD" >&2; exit 1 ;; esac

# Build + validate (hook_env_wrap validates the reverse transform itself and
# refuses to bake any user-settings env key the tripwire would deny).
$PY "$STAGE/hook_env_wrap.py" "$MANAGED" "$STAGE/managed-new.json" "$OWNER_UID" "$U" "$OWNER" "$TMPD" "$USER_SETTINGS"

# Independent re-check from the staged copy (separate process, fresh import).
$PY - "$STAGE" "$MANAGED" "$STAGE/managed-new.json" "$OWNER_UID" "$U" "$OWNER" "$TMPD" "$USER_SETTINGS" <<'PYEOF'
import json, sys
stage, old_p, new_p, uid, home, user, tmpd, us = sys.argv[1:9]
sys.path.insert(0, stage)
import hook_env_wrap as W
old, new = json.load(open(old_p)), json.load(open(new_p))
prof = W.Profile(uid, home, user, tmpd, (json.load(open(us)) or {}).get("env") or {})
W.validate_transform(old, new, prof)
assert len(W.commands(new)) == len(W.commands(old))
print("independent validation: OK (%d commands; only wrapping + %d env pins changed)"
      % (len(W.commands(new)), len(W.ENV_PINS)))
PYEOF

/bin/mkdir -p "$BK"; /usr/sbin/chown -h root:wheel "$BK"; /bin/chmod -h 700 "$BK"
[ -f "$BACKUP" ] || safe_copy "$MANAGED" 0 "$BACKUP" 600 0 0 0
safe_copy "$MANAGED" 0 "$BK/managed-settings.json.$(/bin/date +%Y%m%d-%H%M%S)" 600 0 0 0

# Launcher, tripwire and gates first, managed settings last: no lockout window.
safe_copy "$STAGE/verified_run.py" 0 "$LAUNCHER" 755 0 0 0
safe_copy "$STAGE/disable_all_hooks_tripwire.py" 0 "$TRIPWIRE" 755 0 0 0
safe_copy "$STAGE/memory-first-gate.sh" 0 "$GOV/memory-first-gate.sh" 755 0 0 0
safe_copy "$STAGE/block_manual_memory_writes.sh" 0 "$GOV/block_manual_memory_writes.sh" 755 0 0 0
# [emit.py] vendored harness + notifier, then the patched gate (original backed up once).
safe_op setdir "$GOV/_vendor" 0 0 755 0 create
safe_op setdir "$GOV/_vendor/harness" 0 0 755 0 create
safe_copy "$STAGE/emit.py" 0 "$GOV/_vendor/harness/emit.py" 644 0 0 0
safe_copy "$STAGE/gates.py" 0 "$GOV/_vendor/harness/gates.py" 644 0 0 0
safe_copy "$STAGE/notify_shim.py" 0 "$GOV/_vendor/notify_shim.py" 755 0 0 0
install_gate "$gate_now"
# V-7b: root-owned bytecode cache before the hooks start using the launcher.
$PY "$STAGE/governance_pycache.py" build "$LIB/pycache" 0 0 @stdlib "$LIB" @venv "$GOV"
safe_copy "$STAGE/managed-new.json" 0 "$MANAGED" 644 0 0 0
echo "INSTALLED. Restart open Claude Code sessions so they read the managed env block."
echo "Revert any time with: sudo /bin/sh $0 --revert"
status
