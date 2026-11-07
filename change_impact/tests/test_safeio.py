"""T15 / R4-T4: the SAFEIO block (spec §16b R4-NB, §18 R4-1, §19.5 item 2).

The SAFEIO block is extracted from the installer, and from the ctl when it exists. It
is run in a fresh `/usr/bin/python3 -I -c` process together with a small driver, as the
current user, inside a temp tree. The uid/gid parameters are set to the current user,
which is the "uid check injected to accept the current uid" of R4-NB.

Driver output protocol: one line, `OK <json>`, `REFUSED <msg>` (SafeIOError) or
`ERROR <type>: <msg>` (anything else, which counts as a failure).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from typing import List, Tuple

from _harness import PY, check, eq, main
import _root_scripts as RS


def _blocks() -> List[Tuple[str, str]]:
    """[(where, block)] for BOTH root scripts; a missing ctl fails, it is never dropped (Gemini 4a-5)."""
    return [("installer", RS.extract_block(RS.require(RS.INSTALLER), "SAFEIO", "installer")),
            ("ctl", RS.extract_block(RS.require(RS.CTL), "SAFEIO", "ctl"))]


DRIVER = r'''
import json as _j, os as _o, sys as _s
_args = _j.loads(_s.argv[1])
def _emit(kind, payload):
    _s.stdout.write("%s %s\n" % (kind, payload)); _s.stdout.flush()
try:
    _res = _case(**_args)
    _emit("OK", _j.dumps(_res))
except SafeIOError as _e:
    _emit("REFUSED", str(_e).replace("\n", " "))
except BaseException as _e:
    _emit("ERROR", "%s: %s" % (type(_e).__name__, str(_e).replace("\n", " ")))
'''


def _run(block: str, case_src: str, args: dict, timeout: float = 10.0):
    code = block + "\n" + case_src + "\n" + DRIVER
    try:
        r = subprocess.run([PY, "-I", "-c", code, json.dumps(args)], capture_output=True, text=True,
                           timeout=timeout, cwd="/")
    except subprocess.TimeoutExpired:
        raise AssertionError("SAFEIO call did not return within %.0fs (blocked)" % timeout)
    lines = [l for l in r.stdout.splitlines() if l.startswith(("OK ", "REFUSED ", "ERROR "))]
    check(len(lines) == 1, "driver protocol broken: rc=%s stdout=%r stderr=%r" % (r.returncode, r.stdout[-300:],
                                                                                    r.stderr[-500:]))
    kind, _, payload = lines[0].partition(" ")
    return kind, payload


def _ids():
    return {"uid": os.getuid(), "gid": os.getgid()}


INSTALL = '''
def _case(data, dst, mode, uid, gid):
    safe_install(data.encode("latin-1"), dst, mode, uid=uid, gid=gid)
    return True
'''

READ = '''
def _case(path, uid):
    return read_settings(path, uid=uid).decode("latin-1")
'''

SWAP = '''
def _case(data, dst, mode, uid, gid):
    import os as _os
    g = globals()
    def _swap(dfd, base):
        g["_TEST_HOOK_AFTER_REPLACE"] = None
        tmp = ".ci-test-swap"
        fd = _os.open(tmp, _os.O_WRONLY | _os.O_CREAT | _os.O_EXCL, 0o644, dir_fd=dfd)
        _os.write(fd, b"EVIL")
        _os.close(fd)
        _os.replace(tmp, base, src_dir_fd=dfd, dst_dir_fd=dfd)
    g["_TEST_HOOK_AFTER_REPLACE"] = _swap
    safe_install(data.encode("latin-1"), dst, mode, uid=uid, gid=gid)
    return True
'''


def _tmp() -> str:
    return os.path.realpath(tempfile.mkdtemp(prefix="ci-safeio-"))


def _read(p: str) -> bytes:
    with open(p, "rb") as fh:
        return fh.read()


def _each(fn):
    for where, block in _blocks():
        d = _tmp()
        try:
            fn(where, block, d)
        finally:
            shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# R4-NB cases 1-5
# ---------------------------------------------------------------------------


def case_nb1_destination_symlink_refused():
    def t(where, block, d):
        target = os.path.join(d, "target")
        with open(target, "wb") as fh:
            fh.write(b"TARGET")
        dst = os.path.join(d, "dst")
        os.symlink(target, dst)
        kind, msg = _run(block, INSTALL, dict(data="NEW", dst=dst, mode=0o644, **_ids()))
        eq(kind, "REFUSED", "%s: a symlinked destination must be refused (%s)" % (where, msg))
        eq(_read(target), b"TARGET", "%s: symlink target untouched" % where)
        check(os.path.islink(dst) and os.readlink(dst) == target, "%s: the symlink itself is untouched" % where)
    _each(t)


def case_nb2_parent_symlink_refused():
    def t(where, block, d):
        real = os.path.join(d, "real")
        os.mkdir(real)
        os.symlink(real, os.path.join(d, "linkdir"))
        dst = os.path.join(d, "linkdir", "f")
        kind, msg = _run(block, INSTALL, dict(data="NEW", dst=dst, mode=0o644, **_ids()))
        eq(kind, "REFUSED", "%s: a symlinked parent must be refused (%s)" % (where, msg))
        check(not os.path.lexists(os.path.join(real, "f")), "%s: nothing written through the link" % where)
        eq([n for n in os.listdir(real)], [], "%s: no temp files left behind" % where)
    _each(t)


def case_nb3_swap_detected_and_restored():
    def t(where, block, d):
        dst = os.path.join(d, "settings.json")
        with open(dst, "wb") as fh:
            fh.write(b"ORIG")
        kind, msg = _run(block, SWAP, dict(data="NEW", dst=dst, mode=0o644, **_ids()))
        eq(kind, "REFUSED", "%s: a swap between write and verify must be detected (%s)" % (where, msg))
        st = os.lstat(dst)
        check(stat.S_ISREG(st.st_mode), "%s: destination is a regular file after restore" % where)
        eq(_read(dst), b"ORIG", "%s: original content restored" % where)
        left = [n for n in os.listdir(d) if n != "settings.json"]
        eq(left, [], "%s: no temp files left behind" % where)
    _each(t)


def case_nb4_settings_symlink_read_refused():
    def t(where, block, d):
        real = os.path.join(d, "real.json")
        with open(real, "w") as fh:
            fh.write("{}")
        link = os.path.join(d, "managed-settings.json")
        os.symlink(real, link)
        kind, msg = _run(block, READ, dict(path=link, uid=os.getuid()))
        eq(kind, "REFUSED", "%s: reading a symlinked settings path must be refused (%s)" % (where, msg))
    _each(t)


def case_nb5_fifo_refused_within_2s():
    """R4-1: open() blocks on a FIFO unless O_NONBLOCK is set (M-R41 must time out here)."""
    def t(where, block, d):
        fifo = os.path.join(d, "managed-settings.json")
        os.mkfifo(fifo)
        kind, msg = _run(block, READ, dict(path=fifo, uid=os.getuid()), timeout=2.0)
        eq(kind, "REFUSED", "%s: a FIFO at the settings path must be refused (%s)" % (where, msg))
    _each(t)


# ---------------------------------------------------------------------------
# Further behaviour pinned by §11.2 step 8 and §19.5
# ---------------------------------------------------------------------------


def case_read_owner_mismatch_refused():
    def t(where, block, d):
        p = os.path.join(d, "s.json")
        with open(p, "w") as fh:
            fh.write("{}")
        kind, msg = _run(block, READ, dict(path=p, uid=os.getuid() + 1))
        eq(kind, "REFUSED", "%s: a settings file not owned by the expected uid must be refused (%s)" % (where, msg))
    _each(t)


def case_read_happy_path():
    def t(where, block, d):
        p = os.path.join(d, "s.json")
        with open(p, "w") as fh:
            fh.write('{"hooks": {}}')
        kind, payload = _run(block, READ, dict(path=p, uid=os.getuid()))
        eq(kind, "OK", "%s: %s" % (where, payload))
        eq(json.loads(payload), '{"hooks": {}}', "%s: bytes read" % where)
    _each(t)


def case_read_directory_refused():
    def t(where, block, d):
        kind, msg = _run(block, READ, dict(path=d, uid=os.getuid()))
        eq(kind, "REFUSED", "%s: a directory is not a regular file (%s)" % (where, msg))
    _each(t)


def case_install_creates_and_replaces():
    def t(where, block, d):
        dst = os.path.join(d, "out.json")
        kind, msg = _run(block, INSTALL, dict(data="FIRST", dst=dst, mode=0o640, **_ids()))
        eq(kind, "OK", "%s create: %s" % (where, msg))
        eq(_read(dst), b"FIRST", "%s: content" % where)
        eq(stat.S_IMODE(os.lstat(dst).st_mode), 0o640, "%s: mode" % where)
        kind, msg = _run(block, INSTALL, dict(data="SECOND", dst=dst, mode=0o600, **_ids()))
        eq(kind, "OK", "%s replace: %s" % (where, msg))
        eq(_read(dst), b"SECOND", "%s: replaced content" % where)
        eq(stat.S_IMODE(os.lstat(dst).st_mode), 0o600, "%s: replaced mode" % where)
        eq(sorted(os.listdir(d)), ["out.json"], "%s: no .ci-install.* temp left" % where)
    _each(t)


def case_install_directory_destination_refused():
    def t(where, block, d):
        dst = os.path.join(d, "adir")
        os.mkdir(dst)
        kind, msg = _run(block, INSTALL, dict(data="X", dst=dst, mode=0o644, **_ids()))
        eq(kind, "REFUSED", "%s: a directory destination must be refused (%s)" % (where, msg))
        check(os.path.isdir(dst), "%s: directory untouched" % where)
    _each(t)


def case_static_flags():
    """Static backstop for M-NB-a/M-NB-c/M-R41 (the dynamic cases above are the primary kill)."""
    for where, block in _blocks():
        for needle, why in (("O_NOFOLLOW", "M-NB-a"), ("O_NONBLOCK", "R4-1"), ("F_SETFL", "R4-1 clears O_NONBLOCK"),
                            ("O_EXCL", "M-NB-c"), ("O_CREAT", "temp open"), ("O_DIRECTORY", "open_dir_nofollow"),
                            (".ci-install.", "temp name"), ("fsync", "durability"), ("fchown", "owner"),
                            ("fchmod", "mode"), ("_TEST_HOOK_AFTER_REPLACE", "R4-NB case 3 seam")):
            check(needle in block, "%s SAFEIO lacks %s (%s)" % (where, needle, why))
        check(re.search(r"os\.replace\([^)]*src_dir_fd", block) is not None,
              "%s SAFEIO must os.replace relative to the dir fd" % where)
        check(re.search(r"(?m)^class SafeIOError\(Exception\)", block) is not None, "%s: SafeIOError" % where)
        for fn in ("open_dir_nofollow", "read_settings", "safe_install"):
            check(re.search(r"(?m)^def %s\(" % fn, block) is not None, "%s: def %s missing" % (where, fn))
        check("'" not in block, "%s SAFEIO contains a single quote (it is embedded in $PY -c '...')" % where)


CASES = [
    ("nb1_destination_symlink_refused", case_nb1_destination_symlink_refused),
    ("nb2_parent_symlink_refused", case_nb2_parent_symlink_refused),
    ("nb3_swap_detected_and_restored", case_nb3_swap_detected_and_restored),
    ("nb4_settings_symlink_read_refused", case_nb4_settings_symlink_read_refused),
    ("nb5_fifo_refused_within_2s", case_nb5_fifo_refused_within_2s),
    ("read_owner_mismatch_refused", case_read_owner_mismatch_refused),
    ("read_happy_path", case_read_happy_path),
    ("read_directory_refused", case_read_directory_refused),
    ("install_creates_and_replaces", case_install_creates_and_replaces),
    ("install_directory_destination_refused", case_install_directory_destination_refused),
    ("static_flags", case_static_flags),
]

if __name__ == "__main__":
    main("test_safeio", CASES)
