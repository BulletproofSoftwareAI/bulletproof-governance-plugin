#!/usr/bin/env python3
"""W5-T2 (spec §20.3, W5-L2X): the one exception to §16 L-2 stays narrow.
change_impact_probe.py is the only runtime module that may run a program, it runs
only the fixed PROBES argv lists, through one subprocess.run call with no shell,
a timeout and a fixed environment; every other runtime module is still scanned.

Run: /usr/bin/python3 tests/test_probe_static.py
"""
from __future__ import annotations

import ast
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, check, eq, run_cases  # noqa: E402

sys.path.insert(0, GOV_DIR)

PROBE = os.path.join(GOV_DIR, "change_impact_probe.py")
ALLOWED_HEADS = {"/bin/launchctl", "/usr/bin/crontab", "<docker>",
                 "/usr/libexec/ApplicationFirewall/socketfilterfw"}
ALLOWED_DOCKER = {"/usr/local/bin/docker", "/opt/homebrew/bin/docker",
                  "/Applications/Docker.app/Contents/Resources/bin/docker", "/usr/bin/docker"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_OS = ("system", "popen", "exec", "spawn", "fork", "posix_spawn")


def tree():
    with open(PROBE, "rb") as fh:
        return ast.parse(fh.read(), PROBE)


def _lit(node, known):
    """literal_eval that also resolves a bare name bound earlier to a literal string."""
    if isinstance(node, ast.Name):
        if isinstance(known.get(node.id), str):
            return known[node.id]
        raise ValueError(node.id)
    if isinstance(node, ast.Dict):
        return {_lit(k, known): _lit(v, known) for k, v in zip(node.keys, node.values)}
    if isinstance(node, (ast.List, ast.Tuple)):
        vals = [_lit(e, known) for e in node.elts]
        return vals if isinstance(node, ast.List) else tuple(vals)
    return ast.literal_eval(node)


def consts(t):
    out = {}
    for n in t.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            try:
                out[n.targets[0].id] = _lit(n.value, out)
            except ValueError:
                pass
    return out


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def case_exactly_one_subprocess_call():
    calls = [n for n in ast.walk(tree()) if isinstance(n, ast.Call) and _dotted(n.func).startswith("subprocess.")]
    eq([_dotted(c.func) for c in calls], ["subprocess.run"], "one subprocess.run, nothing else")


def case_subprocess_only_through_run_and_devnull():
    t = tree()
    attrs = sorted({_dotted(n) for n in ast.walk(t) if isinstance(n, ast.Attribute)
                    and _dotted(n).startswith("subprocess.")})
    eq(attrs, ["subprocess.DEVNULL", "subprocess.run"], "subprocess attributes used")
    froms = [n.module for n in ast.walk(t) if isinstance(n, ast.ImportFrom) and n.module == "subprocess"]
    eq(froms, [], "no 'from subprocess import ...'")
    names = [n.id for n in ast.walk(t) if isinstance(n, ast.Name) and n.id == "subprocess"]
    gets = [n for n in ast.walk(t) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and n.func.id in ("getattr", "vars", "globals") and any(isinstance(a, ast.Name) and a.id == "subprocess"
                                                                   for a in n.args)]
    eq(gets, [], "no getattr(subprocess, ...)")
    eq(len(names), 2, "subprocess is named only in subprocess.run and subprocess.DEVNULL")


def case_the_call_keywords():
    call = next(n for n in ast.walk(tree()) if isinstance(n, ast.Call) and _dotted(n.func) == "subprocess.run")
    kw = {k.arg: k.value for k in call.keywords}
    check(None not in kw, "no **kwargs")
    check("shell" in kw and isinstance(kw["shell"], ast.Constant) and kw["shell"].value is False,
          "shell=False written out")
    for name in ("timeout", "env", "stdin", "close_fds", "cwd"):
        check(name in kw, "keyword %s" % name)
    check(not (isinstance(kw["timeout"], ast.Constant) and kw["timeout"].value is None), "timeout is not None")
    check(isinstance(kw["cwd"], ast.Constant) and kw["cwd"].value == "/", "cwd='/'")
    check(isinstance(kw["close_fds"], ast.Constant) and kw["close_fds"].value is True, "close_fds=True")
    check(_dotted(kw["stdin"]) == "subprocess.DEVNULL", "stdin=DEVNULL")
    check(isinstance(kw["env"], ast.Name) and kw["env"].id == "env", "env comes from probe_env()")
    eq(len(call.args), 1, "argv only, positionally")


def case_probe_env_is_fixed_and_docker_stays_local():
    import change_impact_probe as P
    eq(sorted(P.probe_env("crontab", "/h", True)), ["HOME", "LANG", "PATH"], "plain probes")
    env = P.probe_env("docker-ids", "/h", True)
    eq(sorted(env), ["DOCKER_CONFIG", "DOCKER_HOST", "HOME", "LANG", "PATH"], "docker probes")
    check(env["DOCKER_HOST"].startswith("unix:///"), "docker is pinned to a local unix socket: %r" % env)
    eq(env["DOCKER_CONFIG"], "/var/empty", "no context or credential helper from ~/.docker")
    eq(P.probe_env("docker-ids", "/nonexistent-home", False) is None
       or P.probe_env("docker-ids", "/nonexistent-home", False)["DOCKER_HOST"].startswith("unix:///"), True,
       "installed mode: a unix socket or no docker probe at all")


def case_probes_table_is_literal_and_allowlisted():
    t = tree()
    c = consts(t)
    probes = c.get("PROBES")
    check(isinstance(probes, dict) and probes, "PROBES is a literal dict (names resolve to literal constants)")
    for name, argv in probes.items():
        check(isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv), "%s: list of str" % name)
        check(argv[0] in ALLOWED_HEADS, "%s: head %r is allowlisted" % (name, argv[0]))
        check(not any(a in ("-c", "sh", "bash", "/bin/sh") for a in argv), "%s: no shell words" % name)
    eq(set(c.get("DOCKER_CANDIDATES") or ()), ALLOWED_DOCKER, "docker candidates")
    eq(c.get("SAFE_PATH"), "/usr/bin:/bin:/usr/sbin:/sbin", "")


def case_no_other_exec_forms():
    bad = []
    for n in ast.walk(tree()):
        if isinstance(n, ast.Call):
            d = _dotted(n.func)
            if d in FORBIDDEN_CALLS or (d.startswith("os.") and d[3:].startswith(FORBIDDEN_OS)):
                bad.append(d)
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""]
            for m in mods:
                if m.split(".")[0] in ("socket", "ssl", "urllib", "http", "asyncio", "pty", "ctypes", "importlib",
                                       "multiprocessing", "requests", "smtplib"):
                    bad.append("import " + m)
    eq(bad, [], "forbidden calls or imports in the probe")


def case_every_other_runtime_module_keeps_l2():
    import test_py39 as T
    eq(sorted(T.RUNTIME), sorted(["change_impact_classifier.py", "impact_ledger.py", "change_impact_gate.py",
                                  "change_impact_fingerprint.py"]),
       "the L-2 scan covers every runtime module but the probe")
    for name in T.RUNTIME:
        eq(T._forbidden_in(os.path.join(GOV_DIR, name)), [], name)


def case_only_the_probe_imports_subprocess():
    importers = []
    for name in sorted(os.listdir(GOV_DIR)):
        if not name.endswith(".py") or name in ("smoke.py", "shadow_replay.py", "build_settings_candidate.py"):
            continue
        with open(os.path.join(GOV_DIR, name), "rb") as fh:
            t = ast.parse(fh.read(), name)
        for n in ast.walk(t):
            if isinstance(n, ast.Import) and any(a.name == "subprocess" for a in n.names):
                importers.append(name)
            if isinstance(n, ast.ImportFrom) and n.module == "subprocess":
                importers.append(name)
    eq(sorted(set(importers)), ["change_impact_probe.py"], "runtime modules importing subprocess")


CASES = [(n[5:], f) for n, f in sorted(globals().items()) if n.startswith("case_") and callable(f)]

if __name__ == "__main__":
    sys.exit(run_cases("test_probe_static", CASES))
