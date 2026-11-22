"""Stub binaries for change_impact_probe (spec §20.3): launchctl, crontab, docker and
socketfilterfw scripts that print state files kept next to them. Tests point
CHANGE_IMPACT_TEST_PROBE_DIR at the stub dir and change the state files to simulate
a change made in any way (the probes run with a fixed env, so the stubs find their
state through their own location, never through an environment variable)."""
from __future__ import annotations

import os
import tempfile

STUB = """#!/bin/sh
d=$(dirname "$0")
n=$(basename "$0")
key="$n.$1"
[ -f "$d/$key.out" ] || key="$n"
[ -f "$d/$key.sleep" ] && sleep "$(cat "$d/$key.sleep")"
[ -f "$d/$key.out" ] && cat "$d/$key.out"
[ -f "$d/$key.err" ] && cat "$d/$key.err" >&2
rc=0
[ -f "$d/$key.rc" ] && rc=$(cat "$d/$key.rc")
exit "$rc"
"""
NAMES = ("launchctl", "crontab", "docker", "socketfilterfw")
LIST_HEAD = "PID\tStatus\tLabel\n"
DOCKER_ID = "%02x" * 32


def make(root=None) -> str:
    d = tempfile.mkdtemp(prefix="ci-probe-", dir=root)
    for n in NAMES:
        p = os.path.join(d, n)
        with open(p, "w") as fh:
            fh.write(STUB)
        os.chmod(p, 0o755)
    set_launchd(d, ["com.alice.job", "com.apple.Finder"])
    set_disabled(d, {"com.alice.off": True})
    set_crontab(d, "0 3 * * * /Users/alice/bin/backup\n")
    set_docker(d, [])
    set_alf(d, "Firewall is enabled. (State = 1)\n")
    return d


def _w(d, name, text):
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)


def _rm(d, name):
    try:
        os.unlink(os.path.join(d, name))
    except FileNotFoundError:
        pass


def set_launchd(d, labels):
    _w(d, "launchctl.list.out", LIST_HEAD + "".join("-\t0\t%s\n" % lb for lb in labels))


def set_disabled(d, flags):
    body = "".join('\t\t"%s" => %s\n' % (lb, "disabled" if v else "enabled") for lb, v in flags.items())
    _w(d, "launchctl.print-disabled.out", "\n\tdisabled services = {\n" + body + "\t}\n")


def set_crontab(d, text):
    _rm(d, "crontab.-l.rc")
    _rm(d, "crontab.-l.err")
    if text is None:
        _w(d, "crontab.-l.out", "")
        _w(d, "crontab.-l.err", "crontab: no crontab for alice\n")
        _w(d, "crontab.-l.rc", "1")
    else:
        _w(d, "crontab.-l.out", text)


def set_docker(d, containers):
    """containers: [(n, name, policy, status)]; n makes the 64-hex id."""
    _rm(d, "docker.ps.rc")
    _rm(d, "docker.ps.err")
    _rm(d, "docker.inspect.rc")
    _rm(d, "docker.inspect.err")
    _w(d, "docker.ps.out", "".join(DOCKER_ID % ((c[0],) * 32) + "\n" for c in containers))
    _w(d, "docker.inspect.out", "".join("%s|/%s|%s|%s\n" % (DOCKER_ID % ((n,) * 32), name, pol, st)
                                        for n, name, pol, st in containers))


def docker_down(d):
    _w(d, "docker.ps.out", "")
    _w(d, "docker.ps.err", "Cannot connect to the Docker daemon\n")
    _w(d, "docker.ps.rc", "1")


def set_sleep(d, key, seconds):
    _w(d, key + ".sleep", str(seconds))


def docker_inspect_one_gone(d):
    """inspect exits 1 with "No such object" for one id, printing the others."""
    _w(d, "docker.inspect.err", "Error: No such object: %s\n" % ("ee" * 32))
    _w(d, "docker.inspect.rc", "1")


def set_alf(d, text):
    for flag in ("--getglobalstate", "--getblockall", "--getstealthmode"):
        _w(d, "socketfilterfw.%s.out" % flag, text)
