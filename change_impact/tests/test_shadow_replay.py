"""T12 shadow_replay.py (spec §9.2 + R3-T9 + R4-T3).

The replay runs as a subprocess under /usr/bin/python3 -I against a synthetic
projects dir. The synthetic transcripts carry a fake secret, so every case also
proves it never reaches stdout or the output files."""
from __future__ import annotations

import csv
import json
import os
import stat
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, PY, check, eq, run_cases  # noqa: E402
import _gate_helpers as G  # noqa: E402

sys.path.insert(0, GOV_DIR)
import shadow_replay as R  # noqa: E402

REPLAY = os.path.join(GOV_DIR, "shadow_replay.py")
FAKE_SECRET = "sk" + "-live-" + "Q7f3Zr9KpL2mXw8VbN4cT6yH1jD5sA0e"
S1 = "aaaaaaaa-1111-4111-8111-111111111111"
S2 = "bbbbbbbb-2222-4222-8222-222222222222"
S3 = "cccccccc-3333-4333-8333-333333333333"


def tu(name, inp, i):
    return {"type": "tool_use", "id": "toolu_%04d" % i, "name": name, "input": inp}


def assistant(sid, blocks, cwd="/Users/alice/Code/x", sidechain=False):
    return {"type": "assistant", "sessionId": sid, "cwd": cwd, "isSidechain": sidechain,
            "timestamp": "2026-10-04T10:00:00.000Z", "message": {"role": "assistant", "content": blocks}}


def write_jsonl(path, entries, mtime=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        for e in entries:
            fh.write(json.dumps(e) + "\n")
        fh.write("not json at all\n")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def corpus():
    """S1: a HIGH, a TAMPER, read-only calls, an Edit, a Read (not eligible).
    S2 (subagent file): an S:* Write, an MCP call, a BROAD call.
    S3: an old file (outside --days) holding a HIGH that must not count."""
    root = G.tmpdir("ci-replay-proj-")
    proj = os.path.join(root, "-Users-alice-Code-x")
    i = 0
    s1 = []
    for cmd in ("git status", "ls -la", "systemctl stop nginx", "echo {} > ~/.claude/state/impact-ledgers/x.json",
                "curl -s -H 'Authorization: Bearer %s' http://localhost:3100/api/health" % FAKE_SECRET,
                "docker restart web", "grep -rn useradd . > out.txt"):
        i += 1
        s1.append(assistant(S1, [{"type": "text", "text": "running"}, tu("Bash", {"command": cmd}, i)]))
    i += 1
    s1.append(assistant(S1, [tu("Edit", {"file_path": "/Users/alice/Code/x/.env", "old_string": "a",
                                          "new_string": "b"}, i)]))
    i += 1
    s1.append(assistant(S1, [tu("Read", {"file_path": "/etc/hosts"}, i)]))
    s1.append({"type": "user", "sessionId": S1, "message": {"role": "user", "content": "srv2"}})
    write_jsonl(os.path.join(proj, S1 + ".jsonl"), s1)
    s2 = []
    i += 1
    s2.append(assistant(S2, [tu("Write", {"file_path": "/Users/alice/Code/x/fix.sh",
                                           "content": "#!/bin/bash\nlaunchctl bootout gui/501/com.x.y\n"}, i)],
                        sidechain=True))
    i += 1
    s2.append(assistant(S2, [tu("mcp__github__list_issues", {"repo": "o/r"}, i)], sidechain=True))
    i += 1
    s2.append(assistant(S2, [tu("Bash", {"command": "chmod +x scripts/build.sh"}, i)], sidechain=True))
    write_jsonl(os.path.join(proj, S1, "subagents", "agent-abc.jsonl"), s2)
    old = time.time() - 40 * 86400
    write_jsonl(os.path.join(proj, S3 + ".jsonl"),
                [assistant(S3, [tu("Bash", {"command": "launchctl bootout gui/501/com.old"}, 99)])], mtime=old)
    return root


def run_replay(args, timeout=120):
    return subprocess.run([PY, "-I", REPLAY] + args, capture_output=True, text=True, timeout=timeout,
                          env={"PATH": "/usr/bin:/bin"}, cwd="/")


def replay(root, extra=()):
    out = os.path.join(G.tmpdir("ci-replay-out-"), "out")
    r = run_replay(["--out", out, "--projects-dir", root, "--days", "30"] + list(extra))
    eq(r.returncode, 0, "rc (stderr %s)" % r.stderr[-400:])
    with open(os.path.join(out, "report.json")) as fh:
        rep = json.load(fh)
    return out, rep, r


def labels(out):
    with open(os.path.join(out, "labels.csv")) as fh:
        return list(csv.DictReader(fh))


def all_output_text(out, r):
    parts = [r.stdout, r.stderr]
    for name in os.listdir(out):
        with open(os.path.join(out, name)) as fh:
            parts.append(fh.read())
    return "\n".join(parts)


def snapshot(root):
    snap = {}
    for dp, _dn, fn in os.walk(root):
        for f in fn:
            p = os.path.join(dp, f)
            st = os.lstat(p)
            snap[p] = (st.st_size, st.st_mtime_ns)
    return snap


# ---------------------------------------------------------------------------

def case_totals_and_window():
    root = corpus()
    _out, rep, _r = replay(root)
    t = rep["totals"]
    eq(t["files"], 2, "files in window (old file excluded, subagent included)")
    eq(t["sessions"], 2, "sessions")
    eq(t["tool_uses_by_tool"].get("Bash"), 8, "Bash tool_uses")
    eq(t["tool_uses_by_tool"].get("Read"), 1, "Read counted")
    eq(t["eligible_calls"], 11, "eligible = Bash/Edit/Write/MultiEdit/NotebookEdit/mcp")
    eq(t["classify_errors"], 0, "errors")
    check(t["bad_lines"] >= 2, "unparsable lines counted")
    check("p50_us" in rep["latency"] and "p95_us" in rep["latency"], "latency keys")


def case_per_trigger_and_classes():
    root = corpus()
    _out, rep, _r = replay(root)
    tr = rep["triggers"]
    for tid, level in (("H-SYSTEMCTL", "high"), ("TAMPER", "tamper"), ("S:H-LAUNCHCTL", "high"),
                       ("B-DOCKER", "broad"), ("B-PERMS", "broad"), ("H-FILE-DOTENV", "high")):
        check(tid in tr, "%s reported: %s" % (tid, sorted(tr)))
        eq(tr[tid]["level"], level, tid + " level")
    eq(tr["H-SYSTEMCTL"]["hits"], 1, "hits")
    eq(tr["H-SYSTEMCTL"]["sessions"], 1, "sessions")
    eq(tr["H-SYSTEMCTL"]["pct_sessions"], 50.0, "% sessions")
    check(abs(tr["H-SYSTEMCTL"]["pct_eligible"] - 100.0 / 11) < 0.01, "% eligible")
    check("systemd" in tr["H-SYSTEMCTL"]["top_targets"], "top targets by kind")
    for v in tr["H-SYSTEMCTL"]["top_targets"]["systemd"]:
        eq(len(v["sha12"]), 12, "targets hashed")
    s = tr["H-SYSTEMCTL"]["samples"][0]
    eq(len(s["sha12"]), 12, "sample sha12")
    check(len(s["head"]) <= 120 and "systemctl stop nginx" in s["head"], s["head"])
    eq(sorted(rep["tamper_classes"]), ["TAMPER"], "tamper per class")
    eq(rep["tamper_classes"]["TAMPER"]["hits"], 1, "tamper hits")
    eq(rep["unclassifiable_classes"], {}, "no H-UNCLASSIFIABLE")
    eq(rep["fast_path"]["disagreements"], 0, "fast path agrees with classify()")
    check(rep["fast_path"]["accepted"] >= 2, "fast path exercised")


def case_mcp_and_unclassifiable_classes_reported():
    root = G.tmpdir("ci-replay-proj-")
    big = "launchctl bootout x " + "a" * (300 * 1024)
    write_jsonl(os.path.join(root, "-p", S1 + ".jsonl"), [
        assistant(S1, [tu("Bash", {"command": big}, 1)]),
        assistant(S1, [tu("mcp__c2-ssh__run_command", {"command": "systemctl stop nginx"}, 2)]),
    ])
    _out, rep, _r = replay(root)
    eq(sorted(rep["unclassifiable_classes"]), ["launchd"], "per-class H-UNCLASSIFIABLE")
    eq(rep["unclassifiable_classes"]["launchd"]["hits"], 1, "count")
    check(any(t.startswith("M:") for t in rep["triggers"]), "M:* reported: %s" % sorted(rep["triggers"]))


def case_labels_csv_sampling():
    root = corpus()
    out, _rep, _r = replay(root)
    rows = labels(out)
    with open(os.path.join(out, "labels.csv")) as fh:
        eq(fh.readline().strip(), "trigger_id,sha12,head,label", "header")
    ids = sorted({r["trigger_id"] for r in rows})
    for need in ("H-SYSTEMCTL", "TAMPER", "S:H-LAUNCHCTL", "H-FILE-DOTENV"):
        check(need in ids, "%s sampled: %s" % (need, ids))
    check(not any(i.startswith("B-") for i in ids), "BROAD not sampled")
    check(all(r["label"] == "" for r in rows), "labels empty")
    out2, _rep2, _r2 = replay(root)
    eq(labels(out2), rows, "seeded: identical sample")


def case_sampling_caps_at_30_and_keeps_every_tamper():
    root = G.tmpdir("ci-replay-proj-")
    entries = []
    for i in range(45):
        entries.append(assistant(S1, [tu("Bash", {"command": "systemctl stop svc%d" % i}, i)]))
    for i in range(35):
        entries.append(assistant(S1, [tu("Bash", {"command": "echo %d > ~/.claude/state/impact-ledgers/x.json" % i},
                                          100 + i)]))
    write_jsonl(os.path.join(root, "-p", S1 + ".jsonl"), entries)
    out, rep, _r = replay(root)
    rows = labels(out)
    eq(sum(1 for r in rows if r["trigger_id"] == "H-SYSTEMCTL"), 30, "HIGH capped at 30")
    eq(sum(1 for r in rows if r["trigger_id"] == "TAMPER"), 35, "every TAMPER hit")
    eq(rep["triggers"]["H-SYSTEMCTL"]["hits"], 45, "all hits counted")


def case_score_rates_and_thresholds():
    root = G.tmpdir("ci-replay-proj-")
    entries = [assistant(S1, [tu("Bash", {"command": "systemctl stop svc%d" % i}, i)]) for i in range(10)]
    entries.append(assistant(S1, [tu("Bash", {"command": "echo 1 > ~/.claude/state/impact-ledgers/x.json"}, 50)]))
    write_jsonl(os.path.join(root, "-p", S1 + ".jsonl"), entries)
    out, _rep, _r = replay(root)
    rows = labels(out)
    lab = os.path.join(G.tmpdir("ci-replay-lab-"), "labels.csv")
    n = 0
    with open(lab, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["trigger_id", "sha12", "head", "label"])
        w.writeheader()
        for r in rows:
            if r["trigger_id"] == "H-SYSTEMCTL":
                n += 1
                r["label"] = "fp" if n == 1 else ("unsure" if n == 2 else "tp")
            else:
                r["label"] = "tp"
            w.writerow(r)
    out2, rep, r = replay(root, ["--score", lab])
    sc = rep["score"]["H-SYSTEMCTL"]
    eq((sc["tp"], sc["fp"], sc["unsure"], sc["labelled"]), (8, 1, 1, 10), "counts")
    eq(sc["fp_rate"], 0.2, "unsure counts as FP")
    eq(sc["pass"], False, "FP 20% > 10% fails")
    eq(rep["score"]["TAMPER"]["fp_rate"], 0.0, "tamper 0 FP")
    eq(rep["thresholds"]["per_trigger_fp"]["failed"], ["H-SYSTEMCTL"], "failing classes")
    eq(rep["thresholds"]["tamper_zero_fp"], True, "tamper gate")
    eq(rep["thresholds"]["unclassifiable_zero"], True, "unclassifiable gate")
    check("aggregate" in rep["thresholds"], "aggregate reported")
    with open(os.path.join(out2, "report.md")) as fh:
        md = fh.read()
    check("FP rate" in md and "H-SYSTEMCTL" in md, "report.md carries the score")


def case_fp_waiver_constant():
    # Departure 11 (2026-10-05): exactly these four classes are waived
    eq(sorted(R.FP_WAIVED), ["H-CRONTAB", "H-FILE-DOTENV", "H-FILE-SSH", "S:H-FILE-SSH"], "waiver list")


def case_fp_waiver_reported():
    root = G.tmpdir("ci-replay-proj-")
    entries = [assistant(S1, [tu("Bash", {"command": "echo k%d >> ~/.ssh/authorized_keys" % i}, i)]) for i in range(5)]
    entries += [assistant(S1, [tu("Bash", {"command": "systemctl stop svc%d" % i}, 20 + i)]) for i in range(5)]
    write_jsonl(os.path.join(root, "-p", S1 + ".jsonl"), entries)
    out, _rep, _r = replay(root)
    lab = os.path.join(G.tmpdir("ci-replay-lab-"), "labels.csv")
    with open(lab, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["trigger_id", "sha12", "head", "label"])
        w.writeheader()
        first = set()
        for r in labels(out):
            r["label"] = "fp" if r["trigger_id"] not in first else "tp"   # one FP per class: 20%
            first.add(r["trigger_id"])
            w.writerow(r)
    out2, rep, _r = replay(root, ["--score", lab])
    eq(rep["score"]["H-FILE-SSH"]["pass"], "waived", "waived class is not a failure")
    eq(rep["score"]["H-SYSTEMCTL"]["pass"], False, "other classes still fail")
    pf = rep["thresholds"]["per_trigger_fp"]
    eq((pf["failed"], pf["waived"]), (["H-SYSTEMCTL"], ["H-FILE-SSH"]), "failed vs waived")
    with open(os.path.join(out2, "report.md")) as fh:
        md = fh.read()
    check("waived (departure 11)" in md and "| H-FILE-SSH |" in md, "report names the waiver")
    check("FAIL (failed: H-SYSTEMCTL; waived (departure 11): H-FILE-SSH)" in md, "threshold line")


def case_departure14_constant():
    # Departure 14 (2026-10-05): r26 numbers accepted, pinned as ceilings
    eq(R.DEPARTURE_14, {"per_200_ceiling": 1.177,
                        "fp_ceiling": {"H-CONFIG-MVRM": 0.1334, "H-SYSTEMCTL": 0.182, "H-DOCKER": 0.40}},
       "departure 14 constant (H-DOCKER under Departures 12/13)")


def _d14_report(per_class, high_calls, eligible=57280):
    trig = {tid: {"level": "high", "hits": n, "distinct_inputs": n} for tid, (n, _fp) in per_class.items()}
    labels = {}
    for tid, (n, fp) in per_class.items():
        for i in range(n):
            labels[(tid, "%s%03d" % (tid, i))] = "fp" if i < fp else "tp"
    rep = {"triggers": trig, "totals": {"sessions": 100, "sessions_with_high": 1, "high_calls": high_calls,
                                        "eligible_calls": eligible},
           "unclassifiable_classes": [], "fast_path": {"disagreements": 0}, "tamper_classes": []}
    return rep, labels


def case_departure14_accepts_r26_and_fails_regressions():
    rep, labels = _d14_report({"H-CONFIG-MVRM": (29, 3), "H-SYSTEMCTL": (11, 2), "H-PERMS": (30, 1)}, 337)
    sc = R.score(rep, labels)
    eq((sc["H-CONFIG-MVRM"]["pass"], sc["H-SYSTEMCTL"]["pass"], sc["H-PERMS"]["pass"]),
       ("accepted", "accepted", True), "r26 rates accepted")
    th = R.thresholds(rep, sc)
    eq(th["aggregate"]["rate_pass"], "accepted", "1.1767 per 200 accepted")
    eq((th["per_trigger_fp"]["failed"], th["per_trigger_fp"]["accepted"]), ([], ["H-CONFIG-MVRM", "H-SYSTEMCTL"]),
       "accepted list")
    # a future regression above the accepted numbers still fails
    # r28 (2026-10-05): H-CONFIG-MVRM 4/30 = 13.3% is accepted; 4/29 = 13.8% is not
    rep, labels = _d14_report({"H-CONFIG-MVRM": (30, 4)}, 338)
    eq(R.score(rep, labels)["H-CONFIG-MVRM"]["pass"], "accepted", "4/30 accepted")
    rep, labels = _d14_report({"H-CONFIG-MVRM": (29, 4), "H-SYSTEMCTL": (11, 3), "H-DOCKER": (5, 3)}, 338)
    sc = R.score(rep, labels)
    eq((sc["H-CONFIG-MVRM"]["pass"], sc["H-SYSTEMCTL"]["pass"], sc["H-DOCKER"]["pass"]), (False, False, False),
       "above the ceilings fails")
    eq(R.thresholds(rep, sc)["aggregate"]["rate_pass"], "accepted", "1.180 per 200 is within Departure 15")
    rep, labels = _d14_report({"H-PERMS": (30, 0)}, 280)
    eq(R.thresholds(rep, R.score(rep, labels))["aggregate"]["rate_pass"], True, "under 1.0 is a plain PASS")


def case_departure14_reported():
    rep, labels = _d14_report({"H-CONFIG-MVRM": (29, 3), "H-SYSTEMCTL": (11, 2)}, 337)
    sc = R.score(rep, labels)
    th = R.thresholds(rep, sc)
    agg = R.aggregate_line(th["aggregate"])
    check("accepted (departure 14)" in agg and "1.177" in agg, "aggregate line names departure 14")
    eq(R.pass_cell(sc["H-SYSTEMCTL"]["pass"]), "accepted (departure 14)", "table cell")
    line = R.per_trigger_line(th["per_trigger_fp"])
    check("PASS" in line and "accepted (departure 14): H-CONFIG-MVRM, H-SYSTEMCTL" in line, "per-class line")


def case_departure15_constant():
    # Departure 15 (2026-10-05): the r29 numbers after B3R3, as ceilings
    eq(R.DEPARTURE_15, {"per_200_ceiling": 1.422,
                        "unclassifiable_ceiling": {"decode-to-interpreter": 66, "param-expansion-op": 4,
                                                   "ansi-c-quote": 3, "locale-quote": 0, "brace-expansion": 0,
                                                   "oversize-unnormalised": 0}}, "departure 15 constant")


def _d15_report(unclass, high_calls=1422, eligible=200000, unlabelled_fp=True):
    n = sum(unclass.values())
    rep = {"triggers": {"H-UNCLASSIFIABLE": {"level": "high", "hits": n, "distinct_inputs": n}} if n else {},
           "totals": {"sessions": 100, "sessions_with_high": 1, "high_calls": high_calls, "eligible_calls": eligible},
           "unclassifiable_classes": {k: {"hits": v} for k, v in unclass.items()},
           "fast_path": {"disagreements": 0}, "tamper_classes": []}
    labels = {("H-UNCLASSIFIABLE", "u%04d" % i): "fp" for i in range(n)}
    return rep, labels


# the ceilings: r29 counts, decode-to-interpreter 65 -> 66 by Departure 15b (r30 hit 73247e)
R29 = {"decode-to-interpreter": 66, "param-expansion-op": 4, "ansi-c-quote": 3}


def case_departure15_accepts_at_limit_fails_above():
    rep, labels = _d15_report(R29)
    sc = R.score(rep, labels)
    th = R.thresholds(rep, sc)
    eq(th["aggregate"]["rate_pass"], "accepted", "1.422 per 200 at the ceiling")
    eq(th["unclassifiable_zero"], "accepted", "the r29 opaque classes at their counts")
    eq(sc["H-UNCLASSIFIABLE"]["pass"], "accepted15", "H-UNCLASSIFIABLE FP rate accepted with its classes")
    eq(th["per_trigger_fp"]["failed"], [], "nothing fails at r29")
    # one more HIGH call, one more hit per class, or any other class fails
    rep, labels = _d15_report(R29, high_calls=1424)
    eq(R.thresholds(rep, R.score(rep, labels))["aggregate"]["rate_pass"], False, "1.424 per 200 fails")
    for k in list(R29) + ["locale-quote", "brace-expansion", "oversize-unnormalised"]:
        u = dict(R29)
        u[k] = u.get(k, 0) + 1
        rep, labels = _d15_report(u)
        sc = R.score(rep, labels)
        eq(R.thresholds(rep, sc)["unclassifiable_zero"], False, "%s above its ceiling" % k)
        eq(sc["H-UNCLASSIFIABLE"]["pass"], False, "%s above its ceiling fails the FP row" % k)
    for generic in ("too-large", "unbalanced", "more-than-500-path-tokens"):
        rep, labels = _d15_report({generic: 1})
        eq(R.thresholds(rep, R.score(rep, labels))["unclassifiable_zero"], False, "generic %s must stay 0" % generic)
    rep, labels = _d15_report({})
    eq(R.thresholds(rep, R.score(rep, labels))["unclassifiable_zero"], True, "none is a plain PASS")


def case_departure15_reported():
    rep, labels = _d15_report(R29)
    sc = R.score(rep, labels)
    th = R.thresholds(rep, sc)
    agg = R.aggregate_line(th["aggregate"])
    check("accepted (departure 15)" in agg and "1.422" in agg, "aggregate line: %s" % agg)
    ul = R.unclassifiable_line(th["unclassifiable_zero"], rep["unclassifiable_classes"])
    check("accepted (departure 15)" in ul and "decode-to-interpreter 66/66" in ul, "unclassifiable line: %s" % ul)
    eq(R.pass_cell(sc["H-UNCLASSIFIABLE"]["pass"]), "accepted (departure 15)", "table cell")
    line = R.per_trigger_line(th["per_trigger_fp"])
    check("PASS" in line and "accepted (departure 15): H-UNCLASSIFIABLE" in line, "per-class line: %s" % line)


def case_score_rejects_unknown_label():
    root = corpus()
    out, _rep, _r = replay(root)
    lab = os.path.join(G.tmpdir("ci-replay-lab-"), "labels.csv")
    with open(lab, "w") as fh:
        fh.write("trigger_id,sha12,head,label\nH-SYSTEMCTL,abcdefabcdef,x,maybe\n")
    r = run_replay(["--out", out, "--projects-dir", root, "--score", lab])
    eq(r.returncode, 2, "bad label is a usage error")


def case_out_dir_and_file_modes():
    root = corpus()
    out, _rep, _r = replay(root)
    eq(stat.S_IMODE(os.stat(out).st_mode), 0o700, "out dir 0700")
    for name in ("report.json", "report.md", "labels.csv"):
        eq(stat.S_IMODE(os.stat(os.path.join(out, name)).st_mode), 0o600, name + " 0600")
    pre = os.path.join(G.tmpdir("ci-replay-out-"), "loose")
    os.makedirs(pre, mode=0o755)
    os.chmod(pre, 0o755)
    run_replay(["--out", pre, "--projects-dir", root])
    eq(stat.S_IMODE(os.stat(pre).st_mode), 0o700, "existing dir tightened to 0700")


def case_out_dir_symlink_refused():
    root = corpus()
    base = G.tmpdir("ci-replay-out-")
    real = os.path.join(base, "real")
    os.makedirs(real)
    link = os.path.join(base, "link")
    os.symlink(real, link)
    r = run_replay(["--out", link, "--projects-dir", root])
    eq(r.returncode, 2, "symlinked --out refused")
    eq(os.listdir(real), [], "nothing written through the link")


def case_out_inside_projects_refused():
    root = corpus()
    r = run_replay(["--out", os.path.join(root, "rep"), "--projects-dir", root])
    eq(r.returncode, 2, "--out under the projects dir refused (read-only corpus)")
    check(not os.path.exists(os.path.join(root, "rep")), "nothing created")


def case_projects_dir_untouched():
    root = corpus()
    before = snapshot(root)
    replay(root)
    eq(snapshot(root), before, "projects dir byte-for-byte untouched")


def case_no_secret_or_raw_text_leaks():
    root = corpus()
    out, _rep, r = replay(root)
    text = all_output_text(out, r)
    check(FAKE_SECRET not in text, "fake secret leaked")
    check("running" not in r.stdout, "no transcript text on stdout")
    check("systemctl" not in r.stdout, "no command text on stdout")


def case_large_file_skipped():
    root = corpus()
    p = os.path.join(root, "-big", S2 + ".jsonl")
    os.makedirs(os.path.dirname(p))
    with open(p, "w") as fh:
        fh.write(json.dumps(assistant(S2, [tu("Bash", {"command": "systemctl stop big"}, 1)])) + "\n")
        fh.truncate(51 * 1024 * 1024)
    _out, rep, _r = replay(root)
    eq(rep["totals"]["skipped_large"], 1, "file > 50 MiB skipped")
    check("H-SYSTEMCTL" in rep["triggers"] and rep["triggers"]["H-SYSTEMCTL"]["hits"] == 1, "big file not read")


def case_readonly_redirect_metric():
    root = corpus()
    _out, rep, _r = replay(root)
    check("readonly_redirect_high" in rep, "metric present")
    eq(rep["readonly_redirect_high"]["calls"], 0, "grep … > out.txt is not HIGH")


def case_redirect_class_measurement():
    """T13 (M-P-SR-readonly_modulo_redirects-F, M-P-SR-redirect_class_fp-F): the
    Builder-1c class is a read-only command with output redirects that fires
    HIGH/TAMPER for a reason other than its redirect targets."""
    eq(R.readonly_modulo_redirects("grep x notes.txt > out.txt"), True, "read-only once the redirect is gone")
    eq(R.readonly_modulo_redirects("grep x notes.txt"), False, "no redirect at all")
    eq(R.readonly_modulo_redirects("rm -f a > out.txt"), False, "rm is not read-only")
    cwd = "/Users/alice/Code/x"
    other = [R.C.Hit("high", "H-CRONTAB", "x", ["cron:local:self"])]
    eq(R.redirect_class_fp("grep 'crontab -r' notes.txt > out.txt", cwd, other), True,
       "HIGH from the scanned arguments, not the redirect target: the class")
    own = [R.C.Hit("high", "H-FILE-SSH", "x", ["file:local:/users/alice/.ssh/authorized_keys"])]
    eq(R.redirect_class_fp("grep x notes.txt > ~/.ssh/authorized_keys", cwd, own), False,
       "HIGH from the redirect target itself is not the class")
    eq(R.redirect_class_fp("rm -f a > out.txt", cwd, other), False, "not read-only modulo redirects")
    eq(R.redirect_class_fp("grep x notes.txt > out.txt", cwd, [R.C.Hit("broad", "B-MV-RM", "x", ["f"])]), False,
       "BROAD hits never count")


def case_review_text_helpers():
    """T13: the review text a labeller sees (raw_head, content_lines) and the
    latency quantile."""
    eq(R.raw_head("Bash", {"command": "ls -la"}), "ls -la", "Bash: the command")
    for t in ("Edit", "Write", "MultiEdit"):
        eq(R.raw_head(t, {"file_path": "/w/a.conf", "content": "x"}), t + " /w/a.conf", t + ": tool and path")
    eq(R.raw_head("NotebookEdit", {"notebook_path": "/w/n.ipynb"}), "NotebookEdit /w/n.ipynb", "notebook")
    eq(R.raw_head("mcp__s__t", {"b": 1, "a": 2}), 'mcp__s__t {"a": 2, "b": 1}', "other tools: sorted JSON")
    hit = [R.C.Hit("high", "S:H-X", "x", ["file:local:/w/smoke-a.conf", "file:local:/w/ab"])]
    body = "x\nuse smoke-a.conf here\nab only\ny"
    eq(R.content_lines("Bash", {"command": body, "content": body}, hit), "", "not a file tool")
    for t in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        eq(R.content_lines(t, {"content": body}, hit), "use smoke-a.conf here",
           t + ": the line naming a hit target's last component (a 2-char tail is ignored)")
    eq(R.content_lines("Write", {"content": "x\nsystemctl stop a\ny"}, []), "systemctl stop a", "keyword line")
    eq(R.content_lines("MultiEdit", {"edits": ["junk", {"new_string": 5},
                                                {"new_string": "x\nkill smoke-a.conf"}]}, hit),
       "kill smoke-a.conf", "MultiEdit edits: only dicts with a string new_string")
    many = "\n".join("kill %d" % i for i in range(6))
    eq(R.content_lines("Write", {"content": many}, []), "kill 0 | kill 1 | kill 2 | kill 3", "at most 4 lines")
    eq(R.quantile([], 0.5), 0, "empty")
    eq(R.quantile([5, 1, 3], 0.5), 3, "median")
    eq(R.quantile([5, 1, 3], 0.95), 5, "p95")


def case_replay_level_accounting():
    """T13: high_calls / tamper_calls and the read-only-redirect metric count by
    hit level (in-process replay with a fixed classifier answer per command)."""
    root = G.tmpdir("ci-replay-acct-")
    cmds = {"grep 'crontab -r' notes.txt > out.txt": [R.C.Hit("high", "H-CRONTAB", "x", ["cron:local:self"]),
                                                      R.C.Hit("broad", "B-MV-RM", "x", ["file:local:/w/a"])],
            "echo tamper": [R.C.Hit("tamper", "TAMPER", "x", ["file:local:/w/t"])],
            "echo broad": [R.C.Hit("broad", "B-MV-RM", "x", ["file:local:/w/b"])],
            "echo none": []}
    entries = [assistant(S1, [tu("Bash", {"command": c}, i)]) for i, c in enumerate(cmds)]
    write_jsonl(os.path.join(root, "-w", S1 + ".jsonl"), entries)
    orig = R.C.classify_with_status
    R.C.classify_with_status = lambda tool, inp, cwd: (list(cmds.get(inp.get("command"), [])), None)
    try:
        rep, _cand = R.replay(root, 30)
    finally:
        R.C.classify_with_status = orig
    t = rep["totals"]
    eq((t["high_calls"], t["tamper_calls"]), (1, 1), "calls by level")
    eq((t["sessions_with_high"], t["sessions_with_tamper"]), (1, 1), "sessions by level")
    eq(rep["readonly_redirect_high"]["calls"], 1, "the grep redirect call is in the class")
    eq(rep["readonly_redirect_high"]["by_trigger"], {"H-CRONTAB": 1}, "only its HIGH/TAMPER triggers count")


CASES = [
    ("review_text_helpers", case_review_text_helpers),
    ("replay_level_accounting", case_replay_level_accounting),
    ("redirect_class_measurement", case_redirect_class_measurement),
    ("totals_and_window", case_totals_and_window),
    ("per_trigger_and_classes", case_per_trigger_and_classes),
    ("mcp_and_unclassifiable_classes_reported", case_mcp_and_unclassifiable_classes_reported),
    ("labels_csv_sampling", case_labels_csv_sampling),
    ("sampling_caps_at_30_and_keeps_every_tamper", case_sampling_caps_at_30_and_keeps_every_tamper),
    ("score_rates_and_thresholds", case_score_rates_and_thresholds),
    ("fp_waiver_constant", case_fp_waiver_constant),
    ("fp_waiver_reported", case_fp_waiver_reported),
    ("departure14_constant", case_departure14_constant),
    ("departure14_accepts_r26_and_fails_regressions", case_departure14_accepts_r26_and_fails_regressions),
    ("departure14_reported", case_departure14_reported),
    ("departure15_constant", case_departure15_constant),
    ("departure15_accepts_at_limit_fails_above", case_departure15_accepts_at_limit_fails_above),
    ("departure15_reported", case_departure15_reported),
    ("score_rejects_unknown_label", case_score_rejects_unknown_label),
    ("out_dir_and_file_modes", case_out_dir_and_file_modes),
    ("out_dir_symlink_refused", case_out_dir_symlink_refused),
    ("out_inside_projects_refused", case_out_inside_projects_refused),
    ("projects_dir_untouched", case_projects_dir_untouched),
    ("no_secret_or_raw_text_leaks", case_no_secret_or_raw_text_leaks),
    ("large_file_skipped", case_large_file_skipped),
    ("readonly_redirect_metric", case_readonly_redirect_metric),
]

if __name__ == "__main__":
    try:
        rc = run_cases("test_shadow_replay", CASES)
    finally:
        G.cleanup()
    sys.exit(rc)
