#!/usr/bin/python3 -I
"""V-7b: build and verify the root-owned governance bytecode cache.

verified_run.py runs every governance hook with PYTHONPYCACHEPREFIX and
`-X pycache_prefix=/usr/local/governance-lib/pycache`, so hooks never read bytecode
from the user-writable Apple default ($HOME/Library/Caches/com.apple.python).
Python cannot write that root-owned prefix as alice, so root fills it here.
A pyc that goes stale (its source changed) is simply ignored by the import
system and only costs latency.

Shared by harden-hook-env.sh and install-second-workstation-core-guards.sh (run as root from a
sha256-pinned staged copy) and by install-change-impact-gate.sh /
upgrade-governance-launcher.sh (the block below, embedded byte-identically and run
as `$PY -c`).

  build  <prefix> <prefix_uid> <src_uid> <root>...
  verify <prefix> <src_uid> <file.py>...

A <root> is a directory (walked without following symlinks), a .py file, or one of
  @stdlib  the interpreter's own stdlib dir (sysconfig), without test dirs
  @venv    /usr/local/governance-venv/lib/python*/site-packages when present
Only regular files owned by <src_uid>, not group/world-writable and with one link are compiled
(never agent-writable code). CISO H1: every directory and file is opened with O_NOFOLLOW relative
to an already verified directory fd, checked with fstat on that same fd, and compiled from the
bytes read from it; the pyc is written by fd into the prefix (temp file + rename). No path is
re-resolved after its check.
The prefix's parent must be owned by <prefix_uid> and not group/world-writable;
afterwards everything under the prefix is <prefix_uid> (group wheel when 0), go-w.
Python 3.9 stdlib only.
"""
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
