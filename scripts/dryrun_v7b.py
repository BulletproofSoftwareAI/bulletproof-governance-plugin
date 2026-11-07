#!/usr/bin/python3 -I
"""Non-root dry run of the V-7b launcher upgrade on an already-hardened host.

Usage:
  /usr/bin/python3 -I dryrun_v7b.py <managed-settings copy> <staged verified_run.py> <warm prefix> [--timing N]

1. Every managed hook command runs once on the same benign payload (dryrun_hook_env's
   payloads) through the INSTALLED launcher and once with the launcher path swapped for a
   copy of the STAGED V-7b launcher; exit code and stdout must match. The staged copy's
   checks run for real against the root-owned governance dir. Commands that do not use
   the launcher run once and are reported as unchanged.
2. --timing N: the median wall time of N runs of three representative hooks
   (PreToolUse/Bash destructive_action_guard, Stop dead_end_gate and SessionStart, if
   present) for: the installed launcher, V-7b with its real prefix
   (/usr/local/governance-lib/pycache; cold until root builds it) and V-7b with the warm
   <warm prefix> (built by governance_pycache.py, made read-only like the root dir).
Never touches live files: launcher copies and output live in a temp dir.
"""
import json
import os
import shutil
import statistics
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dryrun_hook_env as D  # noqa: E402
import verified_run as V  # noqa: E402

INSTALLED = "/usr/local/governance-lib/verified_run.py"


def hooks(doc):
    for event, blocks in (doc.get("hooks") or {}).items():
        for b in blocks:
            for h in b.get("hooks", []):
                if isinstance(h.get("command"), str):
                    yield event, b.get("matcher", ""), h["command"]


def launcher_copy(staged, prefix, d, name):
    with open(staged) as fh:
        text = fh.read()
    old = 'PYCACHE_PREFIX = "%s"' % V.PYCACHE_PREFIX
    if text.count(old) != 1:
        raise SystemExit("staged launcher has no PYCACHE_PREFIX constant; not a V-7b launcher")
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        fh.write(text.replace(old, 'PYCACHE_PREFIX = "%s"' % prefix))
    return p


def main(argv):
    if len(argv) < 3:
        sys.stderr.write(__doc__)
        return 2
    managed, staged, warm = argv[0], argv[1], argv[2]
    timing = int(argv[argv.index("--timing") + 1]) if "--timing" in argv else 0
    doc = json.load(open(managed))
    d = tempfile.mkdtemp(prefix="dryrun-v7b-")
    try:
        base = {"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")}
        new_real = launcher_copy(staged, V.PYCACHE_PREFIX, d, "verified_run_real.py")
        new_warm = launcher_copy(staged, warm, d, "verified_run_warm.py")
        same = diff = plain = noisy = 0
        rows = []
        for event, matcher, cmd in hooks(doc):
            data = D.payload(event, matcher, "/private/tmp")
            if INSTALLED not in cmd:
                plain += 1
                continue
            a = D.run(cmd, data, base, 60)
            b = D.run(cmd.replace(INSTALLED, new_real), data, base, 60)
            ok = (a["rc"], a["out"]) == (b["rc"], b["out"])
            if not ok and a["rc"] == b["rc"]:
                a2 = D.run(cmd, data, base, 60)
                if (a2["rc"], a2["out"]) != (a["rc"], a["out"]):
                    noisy += 1  # the installed launcher disagrees with itself: output is not deterministic
                    print("NONDETERMINISTIC %s %s: same rc %s, output varies run to run on the installed launcher"
                          % (event, matcher, a["rc"]))
                    rows.append({"event": event, "matcher": matcher, "ok": "nondeterministic", "cmd": cmd[-140:]})
                    continue
            same += ok
            diff += not ok
            rows.append({"event": event, "matcher": matcher, "ok": ok, "old": a, "new": b, "cmd": cmd[-140:]})
            if not ok:
                print("DIFF %s %s: old rc=%s new rc=%s new err=%r" % (event, matcher, a["rc"], b["rc"], b["err"][-200:]))
        print("V-7b DRY RUN: %d launcher commands identical, %d differ, %d nondeterministic (same rc), "
              "%d without the launcher (unchanged)" % (same, diff, noisy, plain))
        if timing:
            picks = []
            for want in (("PreToolUse", "destructive_action_guard.py"), ("Stop", "dead_end_gate.py"),
                         ("SessionStart", None)):
                for event, matcher, cmd in hooks(doc):
                    if event == want[0] and INSTALLED in cmd and (want[1] is None or want[1] in cmd):
                        picks.append((event, matcher, cmd))
                        break
            for event, matcher, cmd in picks:
                data = D.payload(event, matcher, "/private/tmp")
                res = {}
                for label, launcher in (("installed", INSTALLED), ("v7b_cold", new_real), ("v7b_warm", new_warm)):
                    c = cmd.replace(INSTALLED, launcher)
                    D.run(c, data, base, 60)  # one warm-up run
                    res[label] = statistics.median(D.run(c, data, base, 60)["ms"] for _ in range(timing))
                name = cmd.rsplit("/", 1)[-1].rstrip("'")
                print("LATENCY %s %s median_ms installed=%d v7b_cold=%d v7b_warm=%d (n=%d)"
                      % (event, name, res["installed"], res["v7b_cold"], res["v7b_warm"], timing))
        with open(os.path.join(d, "report.json"), "w") as fh:
            json.dump(rows, fh)
        return 0 if diff == 0 else 1
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
