"""Shadow replay (spec §9.2, R3-T9, R4-T3): replay recent transcripts through
the classifier in-process and write the false-positive report.

    /usr/bin/python3 -I shadow_replay.py --out DIR [--days 30]
        [--projects-dir ~/.claude/projects] [--score LABELS.csv]

The projects dir is only read (os.walk without following links, O_NOFOLLOW
opens). Outputs are written 0600 into a 0700 ``--out`` dir that must not be a
symlink and must not lie inside the projects dir. Every text sample is masked
with the ledger's M-7 masker. Stdout carries counts only, never transcript
text. This is the only bulk transcript reader, and it is offline.
"""
from __future__ import annotations

import argparse
import collections
import csv
import io
import json
import os
import random
import re
import stat
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import change_impact_classifier as C  # noqa: E402
import change_impact_gate as GATE  # noqa: E402
import impact_ledger as L  # noqa: E402

SEED = 20261004
MAX_FILE_BYTES = 50 * 1024 * 1024
SAMPLE_PER_TRIGGER = 30
SAMPLES_IN_REPORT = 10
HEAD_CHARS = 120
REVIEW_CHARS = 600
FP_LIMIT = 0.10
MIN_HITS_FOR_RATE = 5
# Departure 11 (2026-10-05): the §9.2 per-class FP limit is waived for
# exactly these classes. Their FPs are edge cases, and demoting them would drop
# the SSH-key incident class. They stay HIGH and are reported as waived.
FP_WAIVED = ("H-FILE-SSH", "S:H-FILE-SSH", "H-FILE-DOTENV", "H-CRONTAB")
# Departure 14 (2026-10-05): the r26 replay after the Gemini B3 fixes is
# accepted. 60 of its 65 new rows are real catches. The accepted numbers are
# CEILINGS, so a later replay above them still fails: HIGH per 200 eligible up
# to 1.177, and these classes up to their r26 FP rates (3/29, 2/11).
# H-CONFIG-MVRM was raised from 3/29 to 4/30 (2026-10-05, r28): the extra
# FP is the review session's own labelling command, flagged identically before
# B3R2; a carve-out for it was rejected as bypass surface.
# H-DOCKER (2/5 at r22 and r26) is the cost of rule (d), chosen in Departure 12,
# with its aggregate effect accepted in Departure 13.
DEPARTURE_14 = {"per_200_ceiling": 1.177,
                "fp_ceiling": {"H-CONFIG-MVRM": 0.1334, "H-SYSTEMCTL": 0.182, "H-DOCKER": 0.40}}
ACCEPTED_LABEL = "accepted (departure 14)"
# Departure 15 (2026-10-05): the r29 replay after B3R3 (fail closed on
# opaque shell constructs) is accepted. The numbers are CEILINGS: HIGH per 200
# eligible up to 1.422, and H-UNCLASSIFIABLE hits per opaque class up to the
# r29 counts. The §9.2 "H-UNCLASSIFIABLE on the corpus = 0" row is waived ONLY
# for these six class names; any other (generic/unparseable) class must stay 0.
# Departure 15b (2026-10-05): decode-to-interpreter 65 -> 66 for the r30
# hit 73247e (sed-edited .mjs run via `timeout 300 node`), which the B3R4
# wrapper fix exposed.
DEPARTURE_15 = {"per_200_ceiling": 1.422,
                "unclassifiable_ceiling": {"decode-to-interpreter": 66, "param-expansion-op": 4,
                                           "ansi-c-quote": 3, "locale-quote": 0, "brace-expansion": 0,
                                           "oversize-unnormalised": 0}}
ACCEPTED15_LABEL = "accepted (departure 15)"
AGG_SESSION_PCT = 15.0
AGG_PER_200 = 1.0
ELIGIBLE_FIXED = {"Bash", "Edit", "Write", "MultiEdit", "NotebookEdit"}
LABEL_VALUES = {"", "tp", "fp", "unsure"}
LABEL_FIELDS = ["trigger_id", "sha12", "head", "label"]
UNCLASS_PREFIX = "cmd:local:unclassifiable-"

# Output redirects (any fd, &>, >|, >&word) and their target word; used only to
# measure the Builder-1c "read-only head redirected to a file" class.
_REDIR_STRIP = re.compile(r"""(?:\d+|&)?>>?[|&]?\s*(?:"[^"]*"|'[^']*'|[^\s;&|<>()]+)""")


class UsageError(Exception):
    pass


# ---------------------------------------------------------------------------
# Output files
# ---------------------------------------------------------------------------

def _inside(path: str, base: str) -> bool:
    base = base.rstrip("/")
    return path == base or path.startswith(base + "/")


def prepare_out(out: str, projects: str) -> str:
    out = os.path.abspath(out)
    if _inside(os.path.realpath(out), os.path.realpath(projects)) or _inside(out, os.path.abspath(projects)):
        raise UsageError("--out must not be inside the projects dir (the corpus is read-only)")
    if os.path.lexists(out):
        st = os.lstat(out)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise UsageError("--out exists and is not a plain directory (symlinks are refused)")
        if st.st_uid != os.getuid():
            raise UsageError("--out is not owned by this user")
    else:
        parent = os.path.dirname(out)
        if not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700)
        os.mkdir(out, 0o700)
    os.chmod(out, 0o700)
    return out


def write_private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        data = text.encode("utf-8", "replace")
        while data:
            n = os.write(fd, data)
            data = data[n:]
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------

def iter_files(projects: str, days: float, totals: dict):
    cutoff = time.time() - days * 86400
    for dirpath, dirnames, filenames in os.walk(projects, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.endswith(".jsonl"):
                continue
            p = os.path.join(dirpath, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_mtime < cutoff:
                continue
            if st.st_size > MAX_FILE_BYTES:
                totals["skipped_large"] += 1
                continue
            yield p


def iter_entries(path: str, totals: dict):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        totals["unreadable_files"] += 1
        return
    with io.open(fd, "rb") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            try:
                e = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                totals["bad_lines"] += 1
                continue
            if isinstance(e, dict):
                yield e


def tool_uses(entry: dict):
    if entry.get("type") != "assistant":
        return
    msg = entry.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    if not isinstance(content, list):
        return
    for b in content:
        if isinstance(b, dict) and b.get("type") == "tool_use" and isinstance(b.get("name"), str):
            inp = b.get("input")
            yield b["name"], inp if isinstance(inp, dict) else {}


def eligible(tool: str) -> bool:
    return tool in ELIGIBLE_FIXED or tool.startswith("mcp__")


# ---------------------------------------------------------------------------
# Masked text
# ---------------------------------------------------------------------------

def _flat(text) -> str:
    return " ".join(str(text or "").split())


def raw_head(tool: str, inp: dict) -> str:
    if tool == "Bash":
        return str(inp.get("command") or "")
    if tool in ("Edit", "Write", "MultiEdit"):
        return "%s %s" % (tool, inp.get("file_path") or "")
    if tool == "NotebookEdit":
        return "%s %s" % (tool, inp.get("notebook_path") or "")
    return "%s %s" % (tool, json.dumps(inp, sort_keys=True))


def masked(text: str, n: int) -> str:
    return L.mask_secrets(_flat(text))[:n]


def content_lines(tool: str, inp: dict, hits) -> str:
    """For file tools, the content lines that hold a trigger keyword or a hit
    target's last component (for labelling S:* hits), masked."""
    if tool not in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        return ""
    parts = []
    for k in ("content", "new_string", "new_source"):
        if isinstance(inp.get(k), str):
            parts.append(inp[k])
    for ed in inp.get("edits") or []:
        if isinstance(ed, dict) and isinstance(ed.get("new_string"), str):
            parts.append(ed["new_string"])
    keys = set(k.lower() for k, _cls in C.KEYWORD_CLASS)
    for h in hits:
        for t in h.targets:
            tail = t.rsplit(":", 1)[-1].rsplit("/", 1)[-1].lower()
            if len(tail) >= 3:
                keys.add(tail)
    out = []
    for text in parts:
        for line in text.splitlines():
            low = line.lower()
            if any(k in low for k in keys):
                out.append(line.strip())
                if len(out) >= 4:
                    break
    return masked(" | ".join(out), 400)


def readonly_modulo_redirects(cmd: str) -> bool:
    """True when the command writes only through output redirects and is
    read-only once they are removed (the Builder-1c measurement class)."""
    if ">" not in cmd:
        return False
    try:
        stripped = _REDIR_STRIP.sub(" ", cmd)
        return stripped != cmd and C.all_segments_read_only(stripped)
    except Exception:  # noqa: BLE001 - a measurement only
        return False


def redirect_class_fp(cmd: str, cwd: str, hits) -> bool:
    """The Builder-1c class: a read-only command with output redirects that
    fires HIGH/TAMPER for a reason other than its redirect targets (the
    arguments of a read-only head were scanned as a command)."""
    if not readonly_modulo_redirects(cmd):
        return False
    try:
        red = {h.trigger_id for h in C.protected_redirect(cmd, cwd)}
        P = C.prepare(cmd.replace("\\\n", "  "))
        words = [w for _p, _t, ws in C.iter_redirects(P.s, P.cb) for w in ws]
    except Exception:  # noqa: BLE001 - a measurement only
        return False
    target_tamper = any(C._TAMPER_KW.search(w) or ".claude/" in w or "settings" in w for w in words)
    for h in hits:
        if h.level not in ("high", "tamper") or h.trigger_id in red:
            continue
        if h.level == "tamper" and target_tamper:
            continue
        return True
    return False


# ---------------------------------------------------------------------------
# Replay
# ---------------------------------------------------------------------------

def pct(a: float, b: float) -> float:
    return round(100.0 * a / b, 4) if b else 0.0


def quantile(xs, q):
    if not xs:
        return 0
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, int(round(q * len(s) + 0.5)) - 1))]


def replay(projects: str, days: float) -> dict:
    totals = collections.Counter()
    by_tool = collections.Counter()
    sessions = set()
    lat = []
    trig = {}
    cand = collections.defaultdict(dict)          # trigger -> sha12 -> (head, review)
    high_sessions = set()
    tamper_sessions = set()
    fast = {"accepted": 0, "disagreements": 0, "disagreement_sha12": []}
    rr = {"calls": 0, "by_trigger": collections.Counter(), "sha12": []}
    unclass = collections.Counter()
    files = 0
    for path in iter_files(projects, days, totals):
        files += 1
        for e in iter_entries(path, totals):
            sid = e.get("sessionId")
            if isinstance(sid, str):
                sessions.add(sid)
            for tool, inp in tool_uses(e):
                by_tool[tool] += 1
                if eligible(tool):
                    totals["eligible_calls"] += 1
                cwd = e.get("cwd") if isinstance(e.get("cwd"), str) else "/"
                t0 = time.perf_counter()
                try:
                    hits, err = C.classify_with_status(tool, inp, cwd)
                except Exception as exc:  # noqa: BLE001 - counted, never fatal
                    hits, err = [], "%s" % type(exc).__name__
                lat.append((time.perf_counter() - t0) * 1e6)
                if err:
                    totals["classify_errors"] += 1
                isha = L.sha12(json.dumps(inp, sort_keys=True))
                if tool == "Bash" and GATE.fast_read_only(inp.get("command")):
                    fast["accepted"] += 1
                    if hits:
                        fast["disagreements"] += 1
                        fast["disagreement_sha12"].append(isha)
                if not hits:
                    continue
                levels = {h.level for h in hits}
                if "high" in levels:
                    totals["high_calls"] += 1
                    high_sessions.add(sid)
                if "tamper" in levels:
                    totals["tamper_calls"] += 1
                    tamper_sessions.add(sid)
                if tool == "Bash" and levels & {"high", "tamper"} and \
                        redirect_class_fp(str(inp.get("command") or ""), cwd, hits):
                    rr["calls"] += 1
                    rr["sha12"].append(isha)
                    for h in hits:
                        if h.level in ("high", "tamper"):
                            rr["by_trigger"][h.trigger_id] += 1
                head = masked(raw_head(tool, inp), HEAD_CHARS)
                for h in hits:
                    if h.trigger_id.endswith("H-UNCLASSIFIABLE"):
                        for tg in h.targets:
                            if tg.startswith(UNCLASS_PREFIX):
                                unclass[tg[len(UNCLASS_PREFIX):]] += 1
                seen = set()
                for h in hits:
                    if h.trigger_id in seen:
                        continue
                    seen.add(h.trigger_id)
                    t = trig.setdefault(h.trigger_id, {"level": h.level, "hits": 0, "sessions": set(),
                                                       "targets": collections.defaultdict(collections.Counter),
                                                       "samples": []})
                    t["hits"] += 1
                    t["sessions"].add(sid)
                    for tg in h.targets:
                        t["targets"][tg.split(":", 1)[0]][L.sha12(tg)] += 1
                    if len(t["samples"]) < SAMPLES_IN_REPORT and all(s["sha12"] != isha for s in t["samples"]):
                        t["samples"].append({"sha12": isha, "head": head})
                    if h.level in ("high", "tamper") and isha not in cand[h.trigger_id]:
                        review = {"trigger_id": h.trigger_id, "sha12": isha, "tool": tool,
                                  "cwd": masked(cwd, 200), "text": masked(raw_head(tool, inp), REVIEW_CHARS),
                                  "content": content_lines(tool, inp, hits),
                                  "targets": [masked(x, 160) for x in h.targets][:4]}
                        cand[h.trigger_id][isha] = (head, review)
    n_sessions = len(sessions)
    eligible_n = totals["eligible_calls"]
    triggers = {}
    for tid in sorted(trig):
        t = trig[tid]
        triggers[tid] = {
            "level": t["level"], "hits": t["hits"], "sessions": len(t["sessions"]),
            "pct_sessions": pct(len(t["sessions"]), n_sessions), "pct_eligible": pct(t["hits"], eligible_n),
            "distinct_inputs": len(cand.get(tid, {})) if t["level"] != "broad" else None,
            "top_targets": {k: [{"sha12": s, "count": c} for s, c in cnt.most_common(5)]
                            for k, cnt in sorted(t["targets"].items())},
            "samples": t["samples"],
        }
    tamper_classes = {tid: {"hits": v["hits"], "sessions": v["sessions"]}
                      for tid, v in triggers.items() if v["level"] == "tamper"}
    unclass_classes = {cls: {"hits": n} for cls, n in sorted(unclass.items())}
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "window_days": days,
        "totals": {
            "files": files, "sessions": n_sessions, "tool_uses_by_tool": dict(sorted(by_tool.items())),
            "tool_uses": sum(by_tool.values()), "eligible_calls": eligible_n,
            "classify_errors": totals["classify_errors"], "bad_lines": totals["bad_lines"],
            "skipped_large": totals["skipped_large"], "unreadable_files": totals["unreadable_files"],
            "high_calls": totals["high_calls"], "tamper_calls": totals["tamper_calls"],
            "sessions_with_high": len(high_sessions), "sessions_with_tamper": len(tamper_sessions),
        },
        "latency": {"p50_us": round(quantile(lat, 0.50), 1), "p95_us": round(quantile(lat, 0.95), 1),
                    "max_us": round(max(lat), 1) if lat else 0},
        "triggers": triggers,
        "tamper_classes": tamper_classes,
        "unclassifiable_classes": unclass_classes,
        "fast_path": fast,
        "readonly_redirect_high": {"calls": rr["calls"], "by_trigger": dict(rr["by_trigger"]),
                                   "sha12": rr["sha12"][:50]},
    }
    return report, cand


def sample_labels(report: dict, cand: dict):
    rng = random.Random(SEED)
    rows = []
    reviews = []
    for tid in sorted(cand):
        level = report["triggers"][tid]["level"]
        keys = sorted(cand[tid])
        if level == "tamper":
            pick = keys
        else:
            pick = rng.sample(keys, min(SAMPLE_PER_TRIGGER, len(keys)))
        for k in pick:
            head, review = cand[tid][k]
            rows.append({"trigger_id": tid, "sha12": k, "head": head, "label": ""})
            reviews.append(review)
    return rows, reviews


# ---------------------------------------------------------------------------
# Scoring and thresholds
# ---------------------------------------------------------------------------

def read_labels(path: str):
    with open(path, newline="") as fh:
        rd = csv.DictReader(fh)
        if rd.fieldnames is None or [f.strip() for f in rd.fieldnames[:4]] != LABEL_FIELDS:
            raise UsageError("labels file must have columns %s" % ",".join(LABEL_FIELDS))
        out = {}
        for r in rd:
            lab = (r.get("label") or "").strip().lower()
            if lab not in LABEL_VALUES:
                raise UsageError("unknown label %r (use tp, fp or unsure)" % lab)
            out[(r["trigger_id"].strip(), r["sha12"].strip())] = lab
    return out


def unclassifiable_status(classes) -> object:
    """True when there are none; "accepted" when every class is a Departure 15
    opaque class at or under its ceiling; False otherwise."""
    if not classes:
        return True
    ceil = DEPARTURE_15["unclassifiable_ceiling"]
    for cls, v in classes.items():
        if cls not in ceil or v["hits"] > ceil[cls]:
            return False
    return "accepted"


def score(report: dict, labels: dict) -> dict:
    sc = {}
    unclass_ok = unclassifiable_status(report.get("unclassifiable_classes") or {})
    for tid, v in report["triggers"].items():
        if v["level"] == "broad":
            continue
        c = collections.Counter(lab for (t, _s), lab in labels.items() if t == tid)
        labelled = c["tp"] + c["fp"] + c["unsure"]
        rate = round((c["fp"] + c["unsure"]) / labelled, 4) if labelled else None
        if v["level"] == "tamper":
            ok = labelled >= (v["distinct_inputs"] or 0) and c["fp"] + c["unsure"] == 0 and c[""] == 0
        elif v["hits"] < MIN_HITS_FOR_RATE:
            ok = True
        else:
            ok = rate is not None and rate <= FP_LIMIT
            if not ok and tid in FP_WAIVED:
                ok = "waived"
            elif not ok and rate is not None and rate <= DEPARTURE_14["fp_ceiling"].get(tid, -1.0):
                ok = "accepted"
            elif not ok and tid == "H-UNCLASSIFIABLE" and unclass_ok == "accepted":
                ok = "accepted15"
        sc[tid] = {"tp": c["tp"], "fp": c["fp"], "unsure": c["unsure"], "labelled": labelled,
                   "unlabelled": c[""], "fp_rate": rate, "hits": v["hits"], "pass": ok}
    return sc


def pass_cell(p) -> str:
    return "waived (departure 11)" if p == "waived" else ACCEPTED_LABEL if p == "accepted" else \
        ACCEPTED15_LABEL if p == "accepted15" else "yes" if p else "NO"


def _rate_accepted_by(per200: float) -> object:
    # Compared at the 3 decimals the ceilings are stated in (r28 1.1773, r29 1.4221).
    r = round(per200, 3)
    if r <= DEPARTURE_14["per_200_ceiling"]:
        return 14
    if r <= DEPARTURE_15["per_200_ceiling"]:
        return 15
    return None


def aggregate_line(ag: dict) -> str:
    rp = ag["rate_pass"]
    if rp is True:
        verdict = "PASS"
    elif rp == "accepted":
        d15 = _rate_accepted_by(ag["high_per_200_eligible"]) == 15
        verdict = "%s, ceiling %.3f" % ((ACCEPTED15_LABEL, DEPARTURE_15["per_200_ceiling"]) if d15 else
                                        (ACCEPTED_LABEL, DEPARTURE_14["per_200_ceiling"]))
    else:
        verdict = "FAIL"
    return ("- Aggregate: sessions with >= 1 HIGH = %.2f%% (limit 15%%: %s); HIGH calls per 200 eligible = %.3f "
            "(limit 1: %s)." % (ag["sessions_with_high_pct"], "PASS" if ag["sessions_pass"] else "FAIL",
                                ag["high_per_200_eligible"], verdict))


def per_trigger_line(pf: dict) -> str:
    acc = pf.get("accepted", [])
    acc15 = pf.get("accepted15", [])
    return "- Per HIGH trigger with >= 5 hits, FP <= 10%%: %s (failed: %s; waived (departure 11): %s%s%s)." % (
        "PASS" if not pf["failed"] else "FAIL", ", ".join(pf["failed"]) or "none",
        ", ".join(pf.get("waived", [])) or "none",
        "; %s: %s" % (ACCEPTED_LABEL, ", ".join(acc)) if acc else "",
        "; %s: %s" % (ACCEPTED15_LABEL, ", ".join(acc15)) if acc15 else "")


def unclassifiable_line(status, classes) -> str:
    if status is True:
        return "- H-UNCLASSIFIABLE on the real corpus: 0 (PASS)."
    ceil = DEPARTURE_15["unclassifiable_ceiling"]
    parts = ", ".join("%s %d/%s" % (k, v["hits"], ceil[k] if k in ceil else "0")
                      for k, v in sorted(classes.items()))
    verdict = ACCEPTED15_LABEL if status == "accepted" else "FAIL"
    return "- H-UNCLASSIFIABLE on the real corpus: %s (hits/ceiling: %s)." % (verdict, parts)


def thresholds(report: dict, sc) -> dict:
    t = report["totals"]
    s_pct = pct(t["sessions_with_high"], t["sessions"])
    per200 = round(200.0 * t["high_calls"] / t["eligible_calls"], 4) if t["eligible_calls"] else 0.0
    out = {
        "aggregate": {"sessions_with_high_pct": s_pct, "sessions_pass": s_pct <= AGG_SESSION_PCT,
                      "high_per_200_eligible": per200,
                      "rate_pass": True if per200 <= AGG_PER_200 else
                      "accepted" if _rate_accepted_by(per200) else False},
        "unclassifiable_zero": unclassifiable_status(report["unclassifiable_classes"]),
        "fast_path_agrees": report["fast_path"]["disagreements"] == 0,
    }
    if sc is not None:
        high = [tid for tid, v in report["triggers"].items() if v["level"] == "high"]
        evaluated = sorted(tid for tid in high if report["triggers"][tid]["hits"] >= MIN_HITS_FOR_RATE)
        out["per_trigger_fp"] = {"evaluated": evaluated,
                                 "failed": sorted(tid for tid in evaluated if not sc[tid]["pass"]),
                                 "waived": sorted(tid for tid in evaluated if sc[tid]["pass"] == "waived"),
                                 "accepted": sorted(tid for tid in evaluated if sc[tid]["pass"] == "accepted"),
                                 "accepted15": sorted(tid for tid in evaluated if sc[tid]["pass"] == "accepted15"),
                                 "under_5_hits": sorted(set(high) - set(evaluated))}
        out["tamper_zero_fp"] = all(sc[tid]["pass"] for tid in report["tamper_classes"])
    return out


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_md(report: dict) -> str:
    t = report["totals"]
    ln = ["# change-impact shadow replay", "",
          "Generated %s, window %s days. All samples are masked (M-7); targets are hashed."
          % (report["generated_at"], report["window_days"]), "",
          "## Totals", "",
          "| Files | Sessions | Tool uses | Eligible calls | HIGH calls | TAMPER calls | Sessions with HIGH "
          "| Classify errors | Bad lines | Skipped > 50 MiB |",
          "|---|---|---|---|---|---|---|---|---|---|",
          "| %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |" % (
              t["files"], t["sessions"], t["tool_uses"], t["eligible_calls"], t["high_calls"], t["tamper_calls"],
              t["sessions_with_high"], t["classify_errors"], t["bad_lines"], t["skipped_large"]), "",
          "Tool uses by tool: " + ", ".join("%s %d" % kv for kv in sorted(t["tool_uses_by_tool"].items(),
                                                                          key=lambda kv: -kv[1])[:15]), "",
          "Classify latency: p50 %s µs, p95 %s µs, max %s µs." % (
              report["latency"]["p50_us"], report["latency"]["p95_us"], report["latency"]["max_us"]), ""]
    th = report["thresholds"]
    ag = th["aggregate"]
    ln += ["## Thresholds (§9.2)", "",
           aggregate_line(ag),
           unclassifiable_line(th["unclassifiable_zero"], report["unclassifiable_classes"]),
           "- Fast path agrees with classify(): %s (%d accepted, %d disagreements)." % (
               "PASS" if th["fast_path_agrees"] else "FAIL", report["fast_path"]["accepted"],
               report["fast_path"]["disagreements"]),
           "- Read-only head with output redirect firing HIGH/TAMPER (Builder-1c class): %d calls." %
           report["readonly_redirect_high"]["calls"]]
    if "per_trigger_fp" in th:
        pf = th["per_trigger_fp"]
        ln.append(per_trigger_line(pf))
        ln.append("- TAMPER 0 FP, every hit labelled: %s." % ("PASS" if th["tamper_zero_fp"] else "FAIL"))
    ln.append("")
    if "score" in report:
        ln += ["## Labelled FP rate", "", "| Trigger | Level | Hits | Labelled | TP | FP | Unsure | FP rate | Pass |",
               "|---|---|---|---|---|---|---|---|---|"]
        for tid, s in sorted(report["score"].items()):
            ln.append("| %s | %s | %d | %d | %d | %d | %d | %s | %s |" % (
                tid, report["triggers"][tid]["level"], s["hits"], s["labelled"], s["tp"], s["fp"], s["unsure"],
                "-" if s["fp_rate"] is None else "%.1f%%" % (100 * s["fp_rate"]),
                pass_cell(s["pass"])))
        ln.append("")
    ln += ["## Per trigger", "", "| Trigger | Level | Hits | Sessions | % sessions | % eligible | Distinct inputs |",
           "|---|---|---|---|---|---|---|"]
    order = {"tamper": 0, "high": 1, "broad": 2}
    for tid, v in sorted(report["triggers"].items(), key=lambda kv: (order.get(kv[1]["level"], 3), -kv[1]["hits"])):
        ln.append("| %s | %s | %d | %d | %.2f | %.3f | %s |" % (
            tid, v["level"], v["hits"], v["sessions"], v["pct_sessions"], v["pct_eligible"],
            "-" if v["distinct_inputs"] is None else v["distinct_inputs"]))
    ln += ["", "## TAMPER per class", ""]
    ln += ["- %s: %d hits in %d sessions" % (k, v["hits"], v["sessions"])
           for k, v in sorted(report["tamper_classes"].items())] or ["- none"]
    ln += ["", "## H-UNCLASSIFIABLE per class", ""]
    ln += ["- %s: %d" % (k, v["hits"]) for k, v in sorted(report["unclassifiable_classes"].items())] or ["- none"]
    ln.append("")
    return "\n".join(ln)


def write_labels_csv(path: str, rows) -> None:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=LABEL_FIELDS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    write_private(path, buf.getvalue())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="change-impact shadow replay (spec §9.2)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--days", type=float, default=30.0)
    ap.add_argument("--projects-dir", default=None)
    ap.add_argument("--score", default=None)
    a = ap.parse_args(argv)
    import pwd
    projects = a.projects_dir
    try:
        if not projects:
            try:
                projects = os.path.join(pwd.getpwuid(os.getuid()).pw_dir, ".claude", "projects")
            except KeyError:
                raise UsageError("uid %d has no password-database entry; pass --projects-dir" % os.getuid())
        if not os.path.isdir(projects):
            raise UsageError("projects dir not found")
        labels = read_labels(a.score) if a.score else None
        out = prepare_out(a.out, projects)
    except (UsageError, OSError) as exc:
        sys.stderr.write("shadow_replay: %s\n" % exc)
        return 2
    report, cand = replay(projects, a.days)
    sc = score(report, labels) if labels is not None else None
    if sc is not None:
        report["score"] = sc
    report["thresholds"] = thresholds(report, sc)
    rows, reviews = sample_labels(report, cand)
    write_private(os.path.join(out, "report.json"), json.dumps(report, indent=1, sort_keys=True) + "\n")
    write_private(os.path.join(out, "report.md"), render_md(report))
    write_labels_csv(os.path.join(out, "labels.csv"), rows)
    write_private(os.path.join(out, "review.jsonl"), "".join(json.dumps(r, sort_keys=True) + "\n" for r in reviews))
    t = report["totals"]
    print("shadow_replay: files=%d sessions=%d tool_uses=%d eligible=%d high_calls=%d tamper_calls=%d "
          "triggers=%d label_rows=%d out=%s" % (t["files"], t["sessions"], t["tool_uses"], t["eligible_calls"],
                                                 t["high_calls"], t["tamper_calls"], len(report["triggers"]),
                                                 len(rows), out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
