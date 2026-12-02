"""Read-only state probes for the actual-change check (spec §20.3, W5-L2X).

This is the only runtime module of the gate that may run a program. It runs
only the argv lists in PROBES: absolute binaries, literal arguments, no shell,
a fixed small environment and a short timeout. Every other runtime module keeps
the §16 L-2 rule (no subprocess, no exec), and test_probe_static.py enforces
this module's limits from its AST.

run() never raises: a missing binary, a timeout, oversized output or any error
returns None, and the caller treats that source as unavailable.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import time

# The docker CLI is not in one fixed place on macOS; the first existing file wins.
DOCKER_CANDIDATES = ("/usr/local/bin/docker", "/opt/homebrew/bin/docker",
                     "/Applications/Docker.app/Contents/Resources/bin/docker", "/usr/bin/docker")
DOCKER_FMT = "{{.Id}}|{{.Name}}|{{.HostConfig.RestartPolicy.Name}}|{{.State.Status}}"
SFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"

# Placeholders: "<uid>" becomes os.getuid() as an integer, "<docker>" the docker CLI,
# "<ids>" the validated container ids. No other value ever reaches an argv.
PROBES = {
    "launchd-list": ["/bin/launchctl", "list"],
    "launchd-disabled": ["/bin/launchctl", "print-disabled", "gui/<uid>"],
    "crontab": ["/usr/bin/crontab", "-l"],
    "docker-ids": ["<docker>", "ps", "-aq", "--no-trunc"],
    "docker-inspect": ["<docker>", "inspect", "--format", DOCKER_FMT, "<ids>"],
    "alf-global": [SFW, "--getglobalstate"],
    "alf-block": [SFW, "--getblockall"],
    "alf-stealth": [SFW, "--getstealthmode"],
}
TIMEOUTS = {"docker-ids": 3.0, "docker-inspect": 3.0}
DEFAULT_TIMEOUT = 2.0
MAX_OUTPUT = 4 * 1024 * 1024
MAX_IDS = 500
TEST_PROBE_VAR = "CHANGE_IMPACT_TEST_PROBE_DIR"
MIN_TIMEOUT = 0.05
# Docker is pinned to a local unix socket and an empty config dir, so neither a selected
# remote context (ssh:// or tcp://) nor a credential helper is ever used (review W5 M2).
DOCKER_SOCKETS = ("~/.docker/run/docker.sock", "/var/run/docker.sock")
DOCKER_CONFIG_DIR = "/var/empty"
_ID_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


def _docker() -> str:
    for p in DOCKER_CANDIDATES:
        if os.path.isfile(p):
            return p
    return DOCKER_CANDIDATES[0]


def _binary(path: str, test_mode: bool) -> str:
    """The binary to run. Only in test mode may the test variable redirect it to a stub dir."""
    if test_mode:
        d = os.environ.get(TEST_PROBE_VAR) or ""
        if d.startswith("/") and os.path.isdir(d):
            return os.path.join(d, os.path.basename(path))
        return ""   # a test run never runs the real binaries: the source is unavailable
    return path


def argv_for(name: str, test_mode: bool, ids=None):
    """The argv for one probe, or None when it cannot be built (unknown name, bad ids)."""
    tmpl = PROBES.get(name)
    if tmpl is None:
        return None
    out = []
    for part in tmpl:
        if part == "<docker>":
            out.append(_binary(_docker(), test_mode))
        elif part == "<ids>":
            ids = list(ids or [])
            if not ids or len(ids) > MAX_IDS or not all(isinstance(i, str) and _ID_RE.match(i) for i in ids):
                return None
            out.extend(ids)
        elif part == "gui/<uid>":
            out.append("gui/%d" % os.getuid())
        elif out:
            out.append(part)
        else:
            out.append(_binary(part, test_mode))
    return out


def docker_socket(home: str, test_mode: bool):
    """The local docker socket to use, or None. In test mode the stub needs none."""
    if test_mode:
        return "/var/run/docker.sock"
    for p in DOCKER_SOCKETS:
        p = home + p[1:] if p.startswith("~/") else p
        try:
            if stat.S_ISSOCK(os.stat(p).st_mode):
                return p
        except OSError:
            continue
    return None


def probe_env(name: str, home: str, test_mode: bool):
    """The fixed environment of one probe, or None when the probe must not run."""
    env = {"PATH": SAFE_PATH, "HOME": home, "LANG": "C"}
    if name.startswith("docker-"):
        sock = docker_socket(home, test_mode)
        if sock is None:
            return None
        env["DOCKER_HOST"] = "unix://" + sock
        env["DOCKER_CONFIG"] = DOCKER_CONFIG_DIR
    return env


def run(name: str, home: str, test_mode: bool, ids=None, deadline=None):
    """(returncode, stdout, stderr) of one probe, or None when unavailable. Never raises.
    ``deadline`` (time.monotonic()) bounds every probe of one fingerprint together (W5 M1)."""
    try:
        argv = argv_for(name, test_mode, ids)
        env = probe_env(name, home, test_mode)
        if argv is None or env is None or not os.path.isfile(argv[0]):
            return None
        limit = TIMEOUTS.get(name, DEFAULT_TIMEOUT)
        if deadline is not None:
            limit = min(limit, deadline - time.monotonic())
            if limit < MIN_TIMEOUT:
                return None
        r = subprocess.run(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True, close_fds=True,
                           cwd="/", timeout=limit, env=env)
        if len(r.stdout) > MAX_OUTPUT or len(r.stderr) > MAX_OUTPUT:
            return None
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - a probe never raises; the source is unavailable
        return None
