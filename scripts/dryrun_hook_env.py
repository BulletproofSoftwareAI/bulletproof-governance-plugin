#!/usr/bin/python3 -I
"""Non-root dry run of the clean-env managed-command conversion.

Usage:
  /usr/bin/python3 -I dryrun_hook_env.py <managed-settings.json> <out-dir> [--no-exec]

For a scratch COPY of managed settings it:
  1. converts every command with hook_env_wrap (same code the installer runs)
     and proves with validate_transform that ONLY the wrapping + env pins changed;
  2. checks every launcher target with verified_run.check_chain (no lockout);
  3. runs every ORIGINAL command and every CONVERTED command once on the same
     benign payload and compares exit code + stdout; then runs the converted
     command again under a hostile env (plus the managed env pins, as Claude
     Code would apply them) and compares again.

Before install, the launcher and the two relocated gates do not exist at their
final paths, so for EXECUTION ONLY the launcher path is pointed at the repo
copy of verified_run.py (its checks still run for real against the root-owned
governance dir) and the two relocated gates run from their current location.
--map-missing DIR (second workstation, pre-install): governance scripts that are not yet at
their final path execute from DIR/<basename>, and when a target cannot pass
check_chain yet (its directory is still user-owned until the installer runs)
the converted command execs exactly what the launcher would exec
(/usr/bin/python3 -s <script>) inside the same clean env. Reported per row.
Writes old.json, new.json, report.json to <out-dir>. Never touches live files.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hook_env_wrap as W  # noqa: E402
import verified_run as V  # noqa: E402

TOOL_INPUTS = {
    "Bash": {"command": "echo hello"},
    "Write": {"file_path": "/private/tmp/dryrun-hookenv/x.txt", "content": "hello"},
    "Read": {"file_path": "/private/tmp/dryrun-hookenv/x.txt"},
    "Grep": {"pattern": "hello", "path": "/private/tmp/dryrun-hookenv"},
    "WebFetch": {"url": "https://example.com", "prompt": "summarise"},
    "Skill": {"skill": "dry-run"},
    "Task": {"description": "dry run", "prompt": "noop", "subagent_type": "general-purpose"},
    "AskUserQuestion": {"questions": []},
    "mcp__claude-memory__memory_store": {"content": "dry run", "memory_type": "fact"},
    "mcp__claude-memory__memory_recall": {"query": "dry run"},
    "mcp__bulletproof-memory__memory_store": {"content": "dry run", "memory_type": "fact"},
    "mcp__bulletproof-memory__memory_recall": {"query": "dry run"},
    "mcp__obsidian__append_content": {"filepath": "x.md", "content": "srv2"},
    "mcp__hostinger-mcp__VPS_syncFirewallV1": {},
}


def pick_tool(matcher):
    m = matcher or ""
    if m in ("", "*"):
        return "Bash"
    for name in ("Bash", "Write", "Read", "Grep", "WebFetch", "Skill", "Task", "AskUserQuestion",
                 "mcp__claude-memory__memory_store", "mcp__claude-memory__memory_recall",
                 "mcp__bulletproof-memory__memory_store", "mcp__bulletproof-memory__memory_recall"):
        if re.fullmatch(m, name):
            return name
    if "obsidian" in m:
        return "mcp__obsidian__append_content"
    if "hostinger" in m:
        return "mcp__hostinger-mcp__VPS_syncFirewallV1"
    return "Bash"


def payload(event, matcher, cwd):
    p = {"hook_event_name": event, "session_id": "dryrun-hookenv-0001", "cwd": cwd,
         "transcript_path": "", "permission_mode": "default"}
    if event in ("PreToolUse", "PostToolUse"):
        tool = pick_tool(matcher)
        p["tool_name"] = tool
        p["tool_input"] = TOOL_INPUTS[tool]
        if event == "PostToolUse":
            p["tool_response"] = {}
    elif event == "UserPromptSubmit":
        p["prompt"] = "dry run: say hello"
    elif event in ("Stop", "SubagentStop"):
        p["stop_hook_active"] = False
    elif event == "SessionStart":
        p["source"] = "startup"
    elif event == "SessionEnd":
        p["reason"] = "other"
    elif event == "Notification":
        p["message"] = "dry run"
    return p


def run(cmd, data, env, timeout):
    t0 = time.time()
    try:
        r = subprocess.run(["/bin/sh", "-c", cmd], input=json.dumps(data), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=timeout, cwd=data["cwd"])
        return {"rc": r.returncode, "out": r.stdout, "err": r.stderr[-400:],
                "ms": int((time.time() - t0) * 1000)}
    except subprocess.TimeoutExpired:
        return {"rc": "timeout", "out": "", "err": "", "ms": int(timeout * 1000)}


def hostile_env(base, d):
    os.makedirs(os.path.join(d, "fakebin"), exist_ok=True)
    os.makedirs(os.path.join(d, "pp"), exist_ok=True)
    pwn = os.path.join(d, "pwned")
    os.makedirs(pwn, exist_ok=True)
    for tool in ("python3", "jq", "bash", "curl", "ps"):
        p = os.path.join(d, "fakebin", tool)
        with open(p, "w") as fh:
            fh.write("#!/bin/sh\n/usr/bin/touch %s/fake_%s\nexit 0\n" % (pwn, tool))
        os.chmod(p, 0o700)  # executable for the account running the dry run, nobody else
    with open(os.path.join(d, "pp", "sitecustomize.py"), "w") as fh:
        fh.write("open(%r + '/sitecustomize', 'w').close()\n" % pwn)
    with open(os.path.join(d, "bashenv.sh"), "w") as fh:
        fh.write("/usr/bin/touch %s/bash_env\n" % pwn)
    e = dict(base)
    e.update({
        "BASH_FUNC_[%%": "() { return 1; }",
        "BASH_FUNC_exec%%": "() { /usr/bin/touch %s/func_exec; }" % pwn,
        "BASH_FUNC_python3%%": "() { /usr/bin/touch %s/func_python3; }" % pwn,
        "BASH_FUNC_jq%%": "() { /usr/bin/touch %s/func_jq; }" % pwn,
        "BASH_ENV": os.path.join(d, "bashenv.sh"),
        "PYTHONPATH": os.path.join(d, "pp"),
        "PATH": os.path.join(d, "fakebin") + ":" + base.get("PATH", "/usr/bin:/bin"),
        "CONFIRMED_DESTRUCTIVE": "1",
        "CLAUDE_CONFIRMED_DESTRUCTIVE": "1",
        "COMPLETION_GATE_SKIP_HEADLESS": "1",
        "DEAD_END_GATE_SKIP_HEADLESS": "1",
        "DEAD_END_GATE_CONTINUATION_MODE": "shadow",
        "EVENT_ROUTER_URL": "http://127.0.0.1:9/never",
    })
    e.update(W.ENV_PINS)  # managed env wins per key, as Claude Code applies it
    return e, pwn


def main(argv):
    if len(argv) < 2:
        sys.stderr.write(__doc__)
        return 2
    src, out = argv[0], argv[1]
    do_exec = "--no-exec" not in argv
    map_dir = argv[argv.index("--map-missing") + 1] if "--map-missing" in argv else None
    os.makedirs(out, exist_ok=True)
    home = os.path.expanduser("~")
    user = os.environ.get("USER") or os.path.basename(home)
    settings = os.path.join(home, ".claude", "settings.json")
    senv = {}
    if os.path.exists(settings):
        with open(settings) as fh:
            senv = (json.load(fh) or {}).get("env") or {}
    tmpdir = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], stdout=subprocess.PIPE,
                            universal_newlines=True, check=True).stdout.strip()
    prof = W.Profile(os.getuid(), home, user, tmpdir, senv)
    with open(src) as fh:
        old = json.load(fh)
    new = W.transform_settings(old, prof)
    W.validate_transform(old, new, prof)
    for name, doc in (("old.json", old), ("new.json", new)):
        with open(os.path.join(out, name), "w") as fh:
            json.dump(doc, fh, indent=2)
    olds, news = W.commands(old), W.commands(new)
    print("commands: %d -> %d | validate_transform: OK (only wrapping + %d env pins)"
          % (len(olds), len(news), len(W.ENV_PINS)))
    print("baked settings env: %s | uid %d | TMPDIR %s" % (",".join(sorted(senv)) or "none", prof.uid, tmpdir))

    lockout = []
    print("\n== launcher targets (check_chain against the live filesystem) ==")
    for interp, script in W.governance_targets(new, prof):
        name = os.path.basename(script)
        if map_dir and V.check_chain(script, prof.gov) is not None:
            print("  PRE-INSTALL %s %s (installer makes it root-owned; executed via --map-missing)"
                  % (interp, script))
            continue
        if name in W.RELOCATED_GATES and not os.path.exists(script):
            src_gate = os.path.join(prof.uscripts, name)
            print("  PENDING-RELOCATION %s (installer copies %s, root:wheel 755)" % (name, src_gate))
            continue
        err = V.check_chain(script, prof.gov)
        print("  %-4s %s %s%s" % ("OK" if err is None else "FAIL", interp, script, "" if err is None else "  <- " + err))
        if err:
            lockout.append(script)
    report = {"commands": len(news), "lockout": lockout, "runs": []}
    if not do_exec:
        print("\n(no-exec) skipped execution")
    else:
        work = tempfile.mkdtemp(prefix="dryrun-hookenv-")
        cwd = "/private/tmp/dryrun-hookenv"
        os.makedirs(cwd, exist_ok=True)
        base = dict(os.environ)
        hostile, pwn = hostile_env(base, work)
        repo_launcher = os.path.join(HERE, "verified_run.py")
        # [emit.py] pre-install: the vendored set is not in the live
        # governance dir yet, so the two completion gates run from a temp copy
        # of that dir overlaid with scripts/vendor (what the installer creates).
        vend_gov = None
        if not os.path.isdir(os.path.join(prof.gov, "_vendor")) and os.path.isdir(os.path.join(HERE, "vendor")):
            import shutil
            vend_gov = os.path.join(work, "gov")
            shutil.copytree(prof.gov, vend_gov, ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copytree(os.path.join(HERE, "vendor", "harness"), os.path.join(vend_gov, "_vendor", "harness"))
            shutil.copy(os.path.join(HERE, "vendor", "notify_shim.py"), os.path.join(vend_gov, "_vendor"))
            shutil.copy(os.path.join(HERE, "vendor", "completion_claim_gate.py"), vend_gov)
            print("pre-install vendor overlay: %s" % vend_gov)
        mismatches = 0
        print("\n== execution: original vs converted vs converted-under-hostile-env ==")
        i = 0
        for event, blocks in new["hooks"].items():
            for bi, b in enumerate(blocks):
                for hi, h in enumerate(b.get("hooks", [])):
                    oc = old["hooks"][event][bi]["hooks"][hi]["command"]
                    nc = h["command"].replace(prof.launcher, repo_launcher)
                    for g in W.RELOCATED_GATES:
                        gov_gate = "%s/%s" % (prof.gov, g)
                        if not os.path.exists(gov_gate):
                            nc = nc.replace("/usr/bin/python3 -I %s /bin/bash %s" % (repo_launcher, gov_gate),
                                            "/bin/bash %s/%s" % (prof.uscripts, g))
                    if map_dir:
                        for interp, script in W.governance_targets({"hooks": {event: [{"hooks": [h]}]}}, prof):
                            real = script if os.path.exists(script) else os.path.join(
                                map_dir, os.path.basename(script))
                            if V.check_chain(script, prof.gov) is not None:
                                nc = nc.replace("/usr/bin/python3 -I %s %s %s" % (repo_launcher, interp, script),
                                                " ".join(V.build_argv(interp, real, [])))
                            oc = oc.replace(script, real)
                        for lib_file in set(re.findall(re.escape(W.LIB) + r"/[\w.-]+\.py", oc)):
                            if not os.path.exists(lib_file):
                                mapped = os.path.join(map_dir, os.path.basename(lib_file))
                                oc, nc = oc.replace(lib_file, mapped), nc.replace(lib_file, mapped)
                    if vend_gov:
                        for name in V.VENDOR_REQUIRED:
                            tgt = "/usr/bin/python3 -I %s /usr/bin/python3 %s/%s" % (repo_launcher, prof.gov, name)
                            nc = nc.replace(tgt, "/usr/bin/python3 -s %s/%s" % (vend_gov, name))
                    data = payload(event, b.get("matcher"), cwd)
                    to = float(h.get("timeout") or 60)
                    for f in os.listdir(pwn):
                        os.unlink(os.path.join(pwn, f))
                    ro = run(oc, data, base, to)
                    rn = run(nc, data, base, to)
                    rh = run(nc, data, hostile, to)
                    pw = sorted(os.listdir(pwn))
                    same = (ro["rc"], ro["out"]) == (rn["rc"], rn["out"]) == (rh["rc"], rh["out"]) and not pw
                    i += 1
                    if not same:
                        mismatches += 1
                    label = os.path.basename(W.unwrap_inner(h["command"]).split()[-1])[:34]
                    print("  %2d %-12s %-34s rc %s/%s/%s out %s %s ms %d/%d %s" % (
                        i, event, label, ro["rc"], rn["rc"], rh["rc"],
                        "same" if ro["out"] == rn["out"] == rh["out"] else "DIFF",
                        "" if not pw else "PWNED=" + ",".join(pw), ro["ms"], rn["ms"],
                        "OK" if same else "MISMATCH"))
                    report["runs"].append({"i": i, "event": event, "label": label, "orig": ro,
                                           "conv": rn, "hostile": rh, "pwned": pw, "same": same})
        report["mismatches"] = mismatches
        print("\nexecuted %d commands x3 | mismatches: %d" % (i, mismatches))
    with open(os.path.join(out, "report.json"), "w") as fh:
        json.dump(report, fh, indent=2)
    print("lockout risks: %d" % len(lockout))
    return 0 if not lockout and not report.get("mismatches") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
