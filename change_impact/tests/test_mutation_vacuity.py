"""T13: mutation-vacuity proof for the change-impact gate (spec §10.1, §16 R3-T10, §16b R4-T6).

Two proofs, per the ``mutation-test-vacuity-proof`` skill:

* SURVIVAL. Every mutant makes at least one baseline-green case fail. A mutant that
  no case kills is a DEFECT and the run exits 1.
* NECESSITY. Computed from the kill matrix (mutant -> failing case IDs), which is
  recorded once per mutant run; cases are never re-run one by one. A case that no
  mutant kills is VACUOUS (exit 1). A case all of whose kills are also made by some
  other case is REDUNDANT (allowed, reported). A case that is the only killer of at
  least one mutant is NECESSARY.

Mutants are derived at run time from the real modules:

* data   in-process monkeypatches of the classifier's catalogue structures, applied in
         a worker process after the in-process suites are imported (caches reset);
* logic  source transforms of a temp copy of change_impact/; each substitution must
         match its file exactly once or the harness fails; the suites run as
         subprocesses with GOV_DIR pointing at the mutated copy;
* shell  source transforms of temp copies of the root scripts, judged by the T15
         suites (CI_SCRIPTS_DIR) and ``install-change-impact-gate.sh --check``. A
         shell mutant whose script does not exist yet is BLOCKED, never "killed".

Case IDs are ``<suite>::<case>``, the names each suite's CASES list gives them.
Latency cases (test_perf, test_fuzz and a few named ones) are load-sensitive: test_perf
runs only for timing-tagged mutants, serially after the parallel phase, and any kill of
a latency case seen under parallel load is confirmed by a serial re-run before it
enters the matrix.

Usage:
    /usr/bin/python3 tests/test_mutation_vacuity.py --out DIR [--jobs N] [--fresh] [--only ID,ID] [--list]

Writes DIR/matrix.json and DIR/summary.md. Exit 0 only when survival and necessity
both pass and every substitution matched exactly once.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import datetime
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Set, Tuple

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
SOURCE_DIR = os.path.dirname(TESTS_DIR)
REPO_ROOT = os.path.dirname(SOURCE_DIR)
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
PY = "/usr/bin/python3"
SELF = os.path.basename(__file__)
BASELINE = "BASELINE"

# Suites run for logic and shell mutants (every suite but test_perf and this file).
T15_SUITES = ("test_root_scripts", "test_safeio", "test_objverify", "test_emergency_docs")
# Suites that call the classifier in-process: the data mutants' monkeypatch reaches them.
DATA_SUITES = ("test_classifier", "test_bypass_b3", "test_bypass_b3r2", "test_bypass_b3r3", "test_bypass_b3r4",
               "test_bypass_classes", "test_replay_narrowing", "test_shadow_replay")
# Suites whose latency cases (TIMING_CASES) run only for timing-tagged mutants, serially,
# with nothing else running; their other cases run in the parallel phase like any case.
SERIAL_SUITES = ("test_perf",)
# Cases whose assertion is a latency budget or a wall-clock bound: a failure seen under
# parallel load is re-run serially before it counts as a kill.
TIMING_CASES = {
    "test_fuzz": re.compile(r".*"),
    "test_bypass_classes": re.compile(r"^bound"),
    "test_bypass_b3r2": re.compile(r"^normaliser_is_linear_and_bounded$"),
    "test_gate_session_start": re.compile(r"^listing_work_under_60ms"),
    "test_gate_pre": re.compile(r"fifo|lock|timeout|hang", re.I),
    "test_ledger": re.compile(r"fifo|lock|timeout|contention|hang", re.I),
    "test_perf": re.compile(r"p95|budget"),
}
SUITE_TIMEOUT = 300
# The sandbox canary: the test-mode predicates forced off (the fixture-ledger leak
# test_test_isolation.py describes),
# run against every suite that writes ledgers or shadow rows.
CANARY = ("M-P-LD-compute_test_mode-F", "M-P-GT-compute_test_mode-F")
CANARY_SUITES = ("test_ledger", "test_gate_pre", "test_gate_stop", "test_gate_session_start", "test_test_isolation",
                 "test_remediation_b2", "test_remediation_r2")
CASE_TIMEOUT = 120      # one latency case run alone after its suite timed out
COPY_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", "conductor-state.json", "*.tmp.*")


def all_suites() -> List[str]:
    names = sorted(n[:-3] for n in os.listdir(TESTS_DIR) if n.startswith("test_") and n.endswith(".py"))
    return [n for n in names if n != SELF[:-3]]


def parallel_suites() -> List[str]:
    return all_suites()


# Which suites can observe a mutated file. A suite observes a module it names
# (directly, or through a helper module it imports) and everything that module
# imports; test_py39 scans every *.py and the harness runs every suite.
_STEMS = {"change_impact_classifier.py": "change_impact_classifier", "change_impact_gate.py": "change_impact_gate",
          "impact_ledger.py": "impact_ledger", "build_settings_candidate.py": "build_settings_candidate",
          "change_impact_fingerprint.py": "change_impact_fingerprint", "change_impact_probe.py": "change_impact_probe",
          "shadow_replay.py": "shadow_replay", "docs/spec.md": "spec.md", "tests/_root_scripts.py": "_root_scripts"}
_IMPORTS = {"change_impact_gate": {"change_impact_classifier", "impact_ledger", "change_impact_fingerprint"},
            "change_impact_fingerprint": {"change_impact_probe"},
            "shadow_replay": {"change_impact_classifier", "change_impact_gate", "impact_ledger"}}
_HELPERS = ("_gate_helpers", "_root_scripts")
_ALWAYS = ("test_py39",)
_REFS: Dict[str, Set[str]] = {}


# test_root_scripts stages the modules from the git commit (OBJVERIFY), never from
# the working tree, so a classifier/gate/ledger/replay mutant cannot reach it; its
# own subjects are the builder, its helper module and the spec, so classifier, gate
# and ledger mutants do not kill it. It is the
# slowest suite (about 30 s), so this matters for the wall time.
_SUITE_REFS_OVERRIDE = {"test_root_scripts": {"build_settings_candidate", "_root_scripts", "spec.md"}}


def suite_refs(suite: str) -> Set[str]:
    if suite in _SUITE_REFS_OVERRIDE:
        return _SUITE_REFS_OVERRIDE[suite]
    if suite not in _REFS:
        text = _read(os.path.join(TESTS_DIR, suite + ".py"))
        for h in _HELPERS:
            if h in text:
                text += _read(os.path.join(TESTS_DIR, h + ".py"))
        refs = {stem for stem in _STEMS.values() if stem in text}
        while True:
            more = set().union(*(_IMPORTS.get(r, set()) for r in refs)) - refs
            if not more:
                break
            refs |= more
        _REFS[suite] = refs
    return _REFS[suite]


def relevant_suites(m: "Mutant", suites: List[str]) -> List[str]:
    """The suites a logic mutant can reach; any file outside _STEMS (the test
    harness, a test helper) reaches every suite."""
    if m.group != "logic":
        return suites
    rels = {s.rel for s in m.subs}
    if not rels <= set(_STEMS):
        return suites
    stems = {_STEMS[r] for r in rels}
    return [s for s in suites if s in _ALWAYS or suite_refs(s) & stems]


def is_timing_case(cid: str) -> bool:
    suite, _, case = cid.partition("::")
    rx = TIMING_CASES.get(suite)
    return bool(rx and rx.search(case))


# ---------------------------------------------------------------------------
# Mutant model
# ---------------------------------------------------------------------------

class HarnessError(Exception):
    """A substitution did not match exactly once, or a mutant is malformed."""


class Sub:
    """One substitution in a file. ``rel`` is relative to change_impact/ for logic
    mutants and to the repo root for shell mutants. ``regex`` subs use re.subn."""

    def __init__(self, rel: str, old: str, new: str, regex: bool = False):
        self.rel, self.old, self.new, self.regex = rel, old, new, regex

    def apply(self, text: str, where: str) -> Optional[str]:
        if self.old is None:
            return None              # the file is deleted from the copy
        if self.regex:
            out, n = re.subn(self.old, self.new, text, flags=re.M)
        else:
            n = text.count(self.old)
            out = text.replace(self.old, self.new) if n == 1 else text
        if n != 1:
            raise HarnessError("%s: substitution in %s matched %d times, expected exactly once: %r"
                               % (where, self.rel, n, self.old[:160]))
        return out


class Mutant:
    def __init__(self, mid: str, group: str, desc: str, ref: str, subs=None, patch: Optional[Callable] = None,
                 timing: bool = False):
        self.id, self.group, self.desc, self.ref = mid, group, desc, ref
        self.subs: List[Sub] = list(subs or [])
        self.patch = patch
        self.timing = timing


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _func_header(rel: str, qualname: str) -> Tuple[str, str]:
    """(header text up to the first body statement, body indentation) of a function
    in change_impact/<rel>, from its AST. ``qualname`` may be ``Class.method``."""
    text = _read(os.path.join(SOURCE_DIR, rel))
    tree = ast.parse(text)
    parts = qualname.split(".")
    scope = tree.body
    node = None
    for i, part in enumerate(parts):
        node = next((n for n in scope if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == part), None)
        if node is None:
            raise HarnessError("%s: no %s" % (rel, qualname))
        scope = node.body
    if not isinstance(node, ast.FunctionDef):
        raise HarnessError("%s: %s is not a function" % (rel, qualname))
    lines = text.splitlines(True)
    header = "".join(lines[node.lineno - 1:node.body[0].lineno - 1])
    return header, " " * node.body[0].col_offset


def prepend(rel: str, qualname: str, stmt: str) -> Sub:
    """Insert ``stmt`` as the first statement of the function body."""
    header, ind = _func_header(rel, qualname)
    body = "".join(ind + ln + "\n" for ln in stmt.split("\n"))
    return Sub(rel, header, header + body)


def stub(rel: str, qualname: str, expr: str) -> Sub:
    """The function returns ``expr`` at once."""
    return prepend(rel, qualname, "return " + expr)


SR = "shadow_replay.py"
RS = "tests/_root_scripts.py"
CL = "change_impact_classifier.py"
GT = "change_impact_gate.py"
LD = "impact_ledger.py"
FP = "change_impact_fingerprint.py"
PR = "change_impact_probe.py"
BC = "build_settings_candidate.py"
SPEC = "docs/spec.md"
HN = "tests/_harness.py"
INST = "scripts/install-change-impact-gate.sh"
CTLS = "scripts/change-impact-ctl.sh"


def predicate_mutants(hand: List[Mutant]) -> List[Mutant]:
    """Operator mutants derived from the source: every function annotated
    ``-> bool`` (module level or a class method) answers True at once, then
    False at once. A pair identical to a hand mutant is not generated twice."""
    seen = {(s.rel, s.old, s.new) for m in hand for s in m.subs}
    dead = set(unreferenced_predicates())
    out = []
    for rel, tag in ((CL, "CL"), (GT, "GT"), (LD, "LD"), (SR, "SR"), (BC, "BC")):
        tree = ast.parse(_read(os.path.join(SOURCE_DIR, rel)))
        names = []
        for n in tree.body:
            if isinstance(n, ast.FunctionDef):
                names.append((n.name, n))
            elif isinstance(n, ast.ClassDef):
                names += [(n.name + "." + f.name, f) for f in n.body if isinstance(f, ast.FunctionDef)]
        for qual, fn in names:
            if "%s:%s" % (rel, qual) in dead:
                continue        # no code calls it: a stub cannot change behaviour (reported in the matrix)
            r = fn.returns
            if not (isinstance(r, ast.Name) and r.id == "bool"
                    or isinstance(r, ast.Constant) and r.value == "bool"):
                continue
            body = [b for b in fn.body if not (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant)
                                                and isinstance(b.value.value, str))]
            const = (body[0].value.value if len(body) == 1 and isinstance(body[0], ast.Return)
                     and isinstance(body[0].value, ast.Constant) else None)
            for val in ("True", "False"):
                if const is not None and repr(const) == val:
                    continue        # the stub would be the function itself (an identity mutant)
                sub = stub(rel, qual, val)
                if (sub.rel, sub.old, sub.new) in seen:
                    continue
                out.append(Mutant("M-P-%s-%s-%s" % (tag, qual, val[0]), "logic",
                                  "%s returns %s" % (qual, val), "T13 predicate operator", [sub]))
    return out


PREDICATE_RELS = (CL, GT, LD, SR, BC)


def unreferenced_predicates() -> List[str]:
    """``rel:qualname`` of the module functions annotated ``-> bool`` that no module
    and no suite calls (the name occurs once, at its def): dead code, so the
    predicate operator skips them. Reported in the matrix."""
    texts = [_read(os.path.join(SOURCE_DIR, r)) for r in PREDICATE_RELS]
    for f in sorted(os.listdir(TESTS_DIR)):
        if f.endswith(".py") and f != SELF:
            texts.append(_read(os.path.join(TESTS_DIR, f)))
    out = []
    for rel in PREDICATE_RELS:
        for n in ast.parse(_read(os.path.join(SOURCE_DIR, rel))).body:
            if not isinstance(n, ast.FunctionDef):
                continue
            r = n.returns
            if not (isinstance(r, ast.Name) and r.id == "bool"):
                continue
            pat = re.compile(r"\b%s\b" % re.escape(n.name))
            if sum(len(pat.findall(t)) for t in texts) < 2:
                out.append("%s:%s" % (rel, n.name))
    return sorted(out)


# Classifier helpers with their own unit tests (§2.3 homes and paths, §2.5 hosts and
# scan text): their conditions are negated one at a time.
NEG_FUNCS = ("canonical_host", "default_remote_user", "resolve_path", "classify_resolved", "build_scan_text",
             "ssh_contexts", "host_at", "overall_level", "keyword_class", "is_scratch", "path_class")


# Ledger validation, masking and loading; the gate's entry points, modes, masking
# and the Stop key (each has unit or end-to-end cases of its own).
NEG_FUNCS_LD = ("validate_entry", "_validate_dep", "_text_problem", "validate_pattern", "mask_secrets", "mask_obj",
                "norm", "read_nofollow", "load", "ledger_key", "_check_dir", "resolve_home")
NEG_FUNCS_GT = ("main", "_read_stdin", "make_context", "resolve_mode", "_mask", "fast_ledger_key",
                "run_session_start", "session_start_text", "stop_reason", "_import_classifier")


def negation_mutants(rels: Tuple[str, ...], funcs: Tuple[str, ...] = ()) -> List[Mutant]:
    """Operator mutants derived from the source: the condition of every ``if`` /
    ``elif`` in ``rels`` is negated, one at a time. The substitution carries the
    lines the condition spans, widened upward until it is unique in the file."""
    out = []
    for rel in rels:
        text = _read(os.path.join(SOURCE_DIR, rel))
        lines = text.splitlines(True)
        starts = [0]
        for ln in lines:
            starts.append(starts[-1] + len(ln))
        tag = {CL: "CL", GT: "GT", LD: "LD", SR: "SR", BC: "BC", RS: "RS", HN: "HN"}[rel]
        roots = [ast.parse(text)]
        if funcs:
            roots = [n for n in roots[0].body if isinstance(n, ast.FunctionDef) and n.name in funcs]
            if len(roots) != len(funcs):
                raise HarnessError("negation targets missing from %s: %s" % (
                    rel, sorted(set(funcs) - {n.name for n in roots})))
        for node in (x for r in roots for x in ast.walk(r)):
            if not isinstance(node, ast.If):
                continue
            t = node.test
            s = starts[t.lineno - 1] + len(lines[t.lineno - 1].encode("utf-8")[:t.col_offset].decode("utf-8"))
            e = starts[t.end_lineno - 1] + len(lines[t.end_lineno - 1].encode("utf-8")[:t.end_col_offset]
                                               .decode("utf-8"))
            first, last = t.lineno - 1, t.end_lineno
            while True:
                lo, hi = starts[first], starts[last]
                old = text[lo:hi]
                if text.count(old) == 1 or first == 0:
                    break
                first -= 1
            new = text[lo:s] + "not (" + text[s:e] + ")" + text[e:hi]
            mid = "M-NEG-%s-%d" % (tag, t.lineno)
            if any(x.id == mid for x in out):
                mid += "c%d" % t.col_offset
            out.append(Mutant(mid, "logic",
                              "%s:%d condition negated: %s" % (rel, t.lineno, " ".join(text[s:e].split())[:70]),
                              "T13 negation operator", [Sub(rel, old, new)]))
    return out


def logic_mutants() -> List[Mutant]:
    M = []

    def add(mid, desc, ref, *subs, timing=False):
        M.append(Mutant(mid, "logic", desc, ref, subs, timing=timing))

    # --- §10.1 ---------------------------------------------------------------
    add("M-L1", "is_standalone_ledger_cli returns False", "§10.1", stub(CL, "is_standalone_ledger_cli", "False"))
    add("M-L2", "coverage fnmatchcase -> True", "§10.1",
        Sub(LD, "fnmatch.fnmatchcase(t, p.lower()) for p in pats):", "True for p in pats):"))
    add("M-L3", "coverage -> False", "§10.1", stub(LD, "entry_covers", "False"))
    add("M-L4", "pattern validator literal-prefix check -> pass", "§10.1",
        Sub(LD, "if sum(1 for ch in prefix if ch.isalnum()) < 3:", "if False:"))
    add("M-L5", "TTL comparison flipped", "§10.1",
        Sub(LD, "    if created is None or (now - created).total_seconds() > TTL_SECONDS:\n        return False\n"
                "    pats = e.get(\"targets\")",
            "    if created is None or (now - created).total_seconds() < TTL_SECONDS:\n        return False\n"
            "    pats = e.get(\"targets\")"))
    add("M-L6", "own_block_in_chain result ignored", "§10.1",
        Sub(GT, "own = own_block_in_chain(tx.chain if tx is not None else [], OWN_SIGNATURES)", "own = False"))
    add("M-L7", "genuine-the operator filter keeps isMeta entries", "§10.1",
        Sub(GT, "if entry.get(\"isMeta\") or entry.get(\"isCompactSummary\"):", "if entry.get(\"isCompactSummary\"):"))
    add("M-L8", "AskUserQuestion matching uses the question text", "§10.1",
        Sub(GT, "return [v for v in tur[\"answers\"].values() if isinstance(v, str)]",
            "return [k for k in tur[\"answers\"].keys() if isinstance(k, str)]"),
        Sub(GT, "return [m.group(2) for m in _ASK_PAIR.finditer(text)]",
            "return [m.group(1) for m in _ASK_PAIR.finditer(text)]"))
    add("M-L9", "data-heredoc masking applied to code heredocs", "§10.1",
        Sub(CL, "        if owner not in DATA_HEREDOC_HEADS and not _git_message_heredoc(c, segs, seg_words_cache, d):\n"
                "            continue\n", ""))
    add("M-L10", "protected_redirect disabled (_redirect_hits -> [])", "§10.1", stub(CL, "_redirect_hits", "[]"))
    add("M-L11", "cp/install destination rule -> any argument", "§10.1",
        Sub(CL, "                cands = [(dest, None, None)]", "                cands = [(a, None, None) for a in args]"))
    add("M-L12", "MCP verb selection reverted to the first token", "§10.1",
        stub(CL, "mcp_verb", "toks[0] if toks else None"))
    add("M-L13", "MCP read-verb precedence removed (any HIGH token anywhere wins)", "§10.1",
        prepend(CL, "mcp_verb", "for t in toks:\n    if t in HIGH_VERBS:\n        return t"))
    add("M-L14", "H-HTTP rule (c) scans the whole segment, URL included", "§10.1",
        Sub(CL, "STATUS_RE.search(b.replace('\\\\\"', '\"')) for b in r.bodies if b and not b.startswith(\"@\"))",
            "STATUS_RE.search(b.replace('\\\\\"', '\"')) for b in r.bodies + [\" \".join(toks)] if b and not "
            "b.startswith(\"@\"))"))
    add("M-L15", "H-CONFIG-MVRM verb set includes sed -i", "§10.1",
        Sub(CL, "                if verb in MVRM_VERBS:\n", "                if verb in MVRM_VERBS or verb == \"sed\":\n"))
    add("M-L16", "remote home resolution uses the local home", "§10.1", stub(CL, "remote_home", "HOME_DIR"))
    add("M-L17", "deny template emits only the first --target", "§10.1",
        Sub(GT, "target_args = \" \".join(\"--target \" + shlex.quote(t) for t in targets)",
            "target_args = \" \".join(\"--target \" + shlex.quote(t) for t in targets[:1])"))
    add("M-L18", "SessionStart listing ignores the 20-line cap", "§10.1",
        Sub(GT, "shown = min(len(lines), SS_MAX_LINES)", "shown = len(lines)"))
    add("M-L19", "H-SERVICE regex widened to (stop|restart)", "§10.1",
        Sub(CL, "r\"\\bservice\" + SEP + r\"(?!-)([A-Za-z0-9@._-]+)\" + SEP + r\"stop\\b\",",
            "r\"\\bservice\" + SEP + r\"(?!-)([A-Za-z0-9@._-]+)\" + SEP + r\"(stop|restart)\\b\","))
    add("M-L20", "H-SERVICE regex: stop removed", "§10.1",
        Sub(CL, "r\"\\bservice\" + SEP + r\"(?!-)([A-Za-z0-9@._-]+)\" + SEP + r\"stop\\b\",",
            "r\"\\bservice\" + SEP + r\"(?!-)([A-Za-z0-9@._-]+)\" + SEP + r\"(?!)\","))

    # --- §16 (R3-T10) -----------------------------------------------------------
    add("M-H3a", "gate home read from $HOME", "§16 H-3",
        prepend(GT, "_pw_home", "import pwd\nreturn os.environ.get(\"HOME\") or pwd.getpwuid(os.getuid()).pw_dir"))
    add("M-H3b", "st_uid check on the settings file dropped", "§16 H-3",
        Sub(GT, "if require_root and (st.st_uid != root_uid or st.st_mode & 0o022):",
            "if require_root and (st.st_mode & 0o022):"))
    add("M-H3c", "test mode always on (R4-H3 redefinition)", "§16 H-3, §16b R4-H3",
        stub(GT, "compute_test_mode", "True"))
    add("M-H4a", "governance-surface ancestor match reduced to equality", "§16 H-4",
        Sub(CL, "if p == m or m.startswith(p + \"/\") or (p == \"/\" and m.startswith(\"/\")):", "if p == m:"))
    add("M-H4b", "a ledger entry may cover TAMPER", "§16 H-4",
        Sub(GT, "    if level == \"tamper\":\n        if mode == \"shadow\":", "    if False:\n        if mode == \"shadow\":"))
    add("M-H4c", "disableAllHooks content rule (Edit/Write) dropped", "§16 H-4",
        Sub(CL, "elif (SETTINGS_ANY_RE.search(path) or SETTINGS_ANY_RE.search(real)) and any(",
            "elif False and any("))
    add("M-H4c-bash", "disableAllHooks rule for Bash dropped", "§16 H-4",
        Sub(CL, "    if DISABLE_ALL_HOOKS in P.c:\n        target = None", "    if False:\n        target = None"))
    add("M-H5a", "script content scan disabled", "§16 H-5",
        Sub(CL, "    hits.extend(_script_content_hits(tool, path, contents))", "    hits.extend([])"))
    add("M-H5b", "scratch exemption applied to scripts", "§16 H-5",
        prepend(CL, "_script_content_hits", "if is_scratch(_realpath(path)):\n    return []"))
    add("M-H5c", "shebang check removed (is_script_shaped)", "§16 H-5",
        Sub(CL, "if script_shaped_name(path) or content.startswith(\"#!\"):", "if script_shaped_name(path):"))
    add("M-H5c-doc", "shebang check removed (data heredoc bodies)", "§16 H-5",
        Sub(CL, "shaped = body.lstrip(\"\\n\").startswith(\"#!\") or any(", "shaped = False or any("))
    add("M-H6a", "evidence pairing replaced by any tool_result", "§16 H-6",
        Sub(GT, "roles = self.pending.pop(tid, None) if isinstance(tid, str) else None",
            "roles = (self.pending.pop(tid, None) if isinstance(tid, str) else None) or "
            "[(\"v\", k, None) for k in self.verify_keys]"))
    add("M-H6b", "tool_use-input rejection dropped", "§16 H-6",
        Sub(GT, "elif all(any(_before(i, r) for i in tx.ev_inputs.get(ev) or []) for r, _reads in hits):",
            "elif False:"))
    add("M-H6c", "trivial-command check dropped (CLI and Stop)", "§16 H-6", stub(LD, "is_trivial_verify", "False"))
    add("M-H6d", "verify-command equality replaced by substring", "§16 H-6",
        Sub(GT, "L.command_equals(cmd, rec)", "L.command_contains(cmd, rec)"))
    add("M-H7a", "unverifiable transcript passes", "§16 H-7",
        Sub(GT, "            if tx.unreadable:\n                unverifiable = unverifiable_items(lg, tx.unreadable, applied)",
            "            if tx.unreadable:\n                unverifiable = []"))
    add("M-H7b", "stamp-based loop guard removed", "§16 H-7",
        Sub(GT, "own = (lg is None) or _recent((lg or {}).get(\"last_stop_block_at\"), STAMP_GUARD_SECONDS)",
            "own = False"))
    add("M-H8a", "unbounded option and gap regexes restored", "§16 H-8",
        Sub(CL, "OPTS = r\"(?:%s%s){0,12}\" % (OPT, SEP)", "OPTS = r\"(?:-\\S+%s)*\" % SEP"),
        Sub(CL, "LOPTS = r\"(?:-[^\\s'\\\",\\[\\]]+%s){0,12}\" % SEP", "LOPTS = r\"(?:--?\\S+%s)*\" % SEP"),
        Sub(CL, "GAP = r\"[^\\n;&|]{0,400}?\"", "GAP = r\"[^\\n;&|]*?\""), timing=True)
    # CH-7a1abef STRIDE-D-001: the exponential ssh lead and the quadratic sed w-file scan restored.
    add("M-REDOS-SSH", "the backtracking ssh run-payload regex restored", "§16 H-8",
        Sub(CL, "    return bool(_SH_EVAL_LEAD.search(c, lo, hi)) or _ssh_lead(c, lo, hi)",
            "    return bool(re.compile(r\"(?:(?:^|[\\s;&|(/])(?:(?:ba|z|da|k)?sh(?:[ \\t]+-[^\\sc]\\S*)*[ \\t]+-c|eval)"
            "|(?:^|[\\s;&|(])ssh(?:[ \\t]+-\\S+(?:[ \\t]+\\S+)?)*[ \\t]+\\S+)[ \\t]+$\").search(c, lo, hi))"),
        timing=True)
    add("M-REDOS-SED", "the quadratic sed w-file regex restored", "§16 H-8",
        Sub(CL, "_SED_WFILE = re.compile(r\"(?:^|(?<![ \\t])[ \\t]|(?![ \\t])\\s|[;{}!$\\d]|/[gpiImMe0-9]*)",
            "_SED_WFILE = re.compile(r\"(?:^|[\\s;{}!$\\d]|/[gpiImMe0-9]*)"), timing=True)
    add("M-REDOS-SEDWE", "the quadratic sed e/w regex restored", "§16 H-8",
        Sub(CL, "_SED_WE = re.compile(r\"(?:^|(?<![ \\t])[ \\t]|(?![ \\t])\\s|[;{}!$\\d]|/[gpiImMe0-9]*)",
            "_SED_WE = re.compile(r\"(?:^|[\\s;{}!$\\d]|/[gpiImMe0-9]*)"), timing=True)
    # The ssh lead's word rules, each guarded by the differential case in test_fuzz.
    add("M-SSH-OPT1", "a one-character `-` counts as an ssh option", "§16 H-8",
        Sub(CL, "if reach[i] and words[i].startswith(\"-\") and len(words[i]) > 1",
            "if reach[i] and words[i].startswith(\"-\")"))
    add("M-SSH-NOARG", "an ssh option may not take an argument", "§16 H-8",
        Sub(CL, "                if i + 2 < len(words):\n                    reach[i + 2] = True\n", ""))
    add("M-SSH-BOUND", "the ssh separator may lie before the window", "§16 H-8",
        Sub(CL, "        if s > 0 and s - 1 < lo:\n            continue\n", ""))
    add("M-SSH-NL", "the old `$`-before-a-final-newline rule is dropped", "§16 H-8",
        Sub(CL, "    if hi > lo and c[hi - 1] == \"\\n\":\n        hi -= 1\n", ""))
    add("M-SEDWE-SENTINEL", "the windowed sed e/w search lets the lookbehind see before the window", "§16 H-8",
        Sub(CL, "    return bool(_SED_WE.search(\"\\x00\" + c[lo:hi]))", "    return bool(_SED_WE.search(c, lo, hi))"))
    add("M-H8b", "keyword fail-closed replaced by fail-open (classifier)", "§16 H-8",
        Sub(CL, "        if cls:\n            return [unclassifiable_hit(cls)], None\n",
            "        if False:\n            return [unclassifiable_hit(cls)], None\n"))
    add("M-H8b-gate", "keyword fail-closed replaced by fail-open (gate _classify)", "§16 H-8",
        Sub(GT, "        if cls:\n            return [C.unclassifiable_hit(cls)], None\n",
            "        if False:\n            return [C.unclassifiable_hit(cls)], None\n"))
    add("M-H8c", "shlex fallback removed (tokenize raises)", "§16 H-8",
        Sub(CL, "        return _shlex_split(text)\n    except Exception:  # noqa: BLE001\n",
            "        return _shlex_split(text)\n    except KeyboardInterrupt:  # noqa: BLE001\n"))
    add("M-M1a", "O_NOFOLLOW dropped from the ledger read", "§16 M-1",
        Sub(LD, "fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)\n    except FileNotFoundError:",
            "fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)\n    except FileNotFoundError:"))
    add("M-M1b", "SessionStart denial cross-check removed", "§16 M-1",
        Sub(GT, "        if not followed:\n            tag = ", "        if False:\n            tag = "))
    add("M-M1c", "~/.claude glob rule removed", "§16 M-1", stub(CL, "_claude_glob_reaches", "False"))
    add("M-M2", "scratch check uses normpath", "§16 M-2",
        Sub(CL, "    if is_scratch(real):\n        return None\n    cn, cr", "    if is_scratch(norm):\n        return None\n    cn, cr"))
    add("M-M3a", "compact summaries count as the operator's words", "§16 M-3",
        Sub(GT, "if entry.get(\"isMeta\") or entry.get(\"isCompactSummary\"):", "if entry.get(\"isMeta\"):"))
    add("M-M3b", "quote-newer-than-dependent rule dropped", "§16 M-3",
        Sub(GT, "if created is None or not any(t > created for t in times):", "if not times:"))
    add("M-M4a", "MCP command-argument classification dropped", "§16 M-4",
        Sub(CL, "    hits = _mcp_command_hits(server, inp)\n", "    hits = []\n"))
    add("M-M4b", "no-verb INFRA MCP tools ignored", "§16 M-4",
        Sub(CL, "    if verb is None:\n        if infra:\n", "    if verb is None:\n        if False:\n"))
    add("M-M5", "carried_forward checkbox requirement dropped", "§16 M-5",
        Sub(LD, "    if strict:\n        if not unticked:\n", "    if strict:\n        if False:\n"))
    add("M-M6", "last_stop_check comparison dropped", "§16 M-6",
        Sub(GT, "if latest is not None and (stamp is None or latest > stamp):",
            "if latest is not None and stamp is None:"))
    add("M-M7", "masking removed from the deny reason", "§16 M-7",
        Sub(GT, "        lines.append(\"Target:  %s\" % _mask(t))", "        lines.append(\"Target:  %s\" % t)"),
        Sub(GT, "    lines.append(\"Input:   %s\" % detail_head(tool, inp))",
            "    lines.append(\"Input:   %s\" % \" \".join(str(inp.get(\"command\") or inp.get(\"file_path\") or \"\").split()))"))
    add("M-L1a", "search-type check dropped (validate_entry)", "§16 L-1",
        Sub(LD, "            if not any(is_search_command(c) for c in cmds if isinstance(c, str)):\n",
            "            if False:\n"))
    add("M-L1b", "abandonment shadow cross-check dropped", "§16 L-1",
        Sub(LD, "refusal = None if probs else _abandon_applied_rows(a.session, e)", "refusal = None"))
    add("M-R3L2", "import subprocess in a runtime module (§16 'M-L2')", "§16 L-2",
        Sub(CL, "\nimport shlex\n", "\nimport shlex\nimport subprocess  # noqa: F401\n"))
    add("M-R3L3", "sentinel parent-dir check dropped (§16 'M-L3')", "§16 L-3",
        Sub(GT, "if check_parent and require_root:", "if False:"))
    add("M-N1", "curl attached forms not parsed", "§16 N-1",
        Sub(CL, "r.method = val if eq else (nxt or \"\")", "r.method = nxt or \"\""),
        Sub(CL, "body = val if eq else (nxt or \"\")", "body = nxt or \"\""),
        Sub(CL, "v = t[2:].lstrip(\"=\")", "v = \"\""),
        Sub(CL, "                v = t[2:]\n                if v.startswith(\"=\"):", "                v = \"\"\n                if v.startswith(\"=\"):"))

    # --- §16b / §18 / §19 on code that exists ------------------------------------
    add("M-NC-b", "validator imports build_settings_candidate", "§16b R4-NC",
        Sub(BC, "# BEGIN VALIDATOR\nimport json\nimport sys\n",
            "# BEGIN VALIDATOR\nimport json\nimport sys\ntry:\n    import build_settings_candidate  # noqa: F401\n"
            "except ImportError:\n    pass\n"))
    add("M-NC-c", "validator deep-equal check removed", "§16b R4-NC (replaces M-C1)",
        Sub(BC, "    if normalise(strip(live)) != normalise(strip(cand)):\n", "    if False:\n"))
    add("M-NE", "TAMPER widened to any .claude/state token", "§16b R4-NE",
        prepend(CL, "_claude_glob_reaches", "if \".claude/state\" in tok:\n    return True"))
    add("M-NF-a", "per-input sha target restored for H-UNCLASSIFIABLE", "§16b R4-NF",
        Sub(CL, "        if cls:\n            return [unclassifiable_hit(cls)], None\n",
            "        if cls:\n            return [Hit(\"high\", \"H-UNCLASSIFIABLE\", LABELS[\"H-UNCLASSIFIABLE\"], "
            "[\"cmd:local:unclassifiable:\" + sha12(_raw_text(tool_name, tool_input))])], None\n"))
    add("M-NF-b", "substring keyword matching restored", "§16b R4-NF",
        Sub(CL, "if probe in hay and _kw_rx(kw).search(raw):", "if probe in hay:"))
    add("M-NF-c", "content cap applied to all content", "§16b R4-NF",
        Sub(CL, "        if len(content) > CONTENT_CAP:\n            if shaped:\n",
            "        if len(content) > CONTENT_CAP:\n            if True:\n"))
    add("M-NG", ".py file-API clause removed", "§16b R4-NG",
        Sub(CL, "        if script_api_used(content) and _py_protected_literal(content, os.path.dirname(path) or \"/\"):",
            "        if False:"))
    add("M-NH", "governance-surface matching changed to substring", "§16b R4-NH",
        Sub(CL, "if p == m or m.startswith(p + \"/\") or (p == \"/\" and m.startswith(\"/\")):",
            "if p == m or m in p or p in m or (p == \"/\" and m.startswith(\"/\")):"))
    add("M-R42", "test mode checks only the realpath", "§18 R4-2",
        Sub(GT, "for p in (a, r) for b in (installed, installed_real))", "for p in (r,) for b in (installed, installed_real))"))
    add("M-R5a", "candidate command's runner path changed", "§19.6",
        Sub(BC, "VAL_RUNNER = \"/usr/local/governance-lib/verified_run.py\"",
            "VAL_RUNNER = \"/usr/local/governance-lib/verified_run_x.py\""))
    add("M-A1", "spec §11.5 step 2 points at the repo's scripts/change-impact-ctl.sh", "§16b R4-A1",
        Sub(SPEC, "2. In Terminal.app, run:\n   ```\n   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow",
            "2. In Terminal.app, run:\n   ```\n   sudo /bin/bash scripts/change-impact-ctl.sh --shadow"))
    add("M-NI-spec", "spec §11.5 step 7 sentinel written to a non-root-owned dir", "§18 N-I-M",
        Sub(SPEC, "/bin/echo shadow > /usr/local/governance-lib/change-impact-gate.mode'",
            "/bin/echo shadow > /Users/Shared/change-impact-gate.mode'"))

    # --- B3 normalisation layer ---------------------------------------------------
    add("M-B3-OPAQUE", "_opaque_classes returns [] (no opaque H-UNCLASSIFIABLE classes)", "B3R3",
        stub(CL, "_opaque_classes", "[]"))
    add("M-B3-OVERSIZE", "oversize-unnormalised class dropped", "B3R3",
        Sub(CL, "return [\"oversize-unnormalised\"] if any(ch in c for ch in \"'\\\"\\\\${\") else []", "return []"))
    add("M-B3-JOIN", "_join_continuations is the identity", "B3R3/B3R4", stub(CL, "_join_continuations", "c"))
    add("M-B3-UNWRAP", "_n_unwrap keeps the outer quotes", "B3R3", stub(CL, "_n_unwrap", "a"))
    add("M-B3-WRAPDROP", "builtin/command/exec/nohup/time wrappers not dropped", "B3R4",
        Sub(CL, "            if v in _N_DROP:\n", "            if False:\n"))
    add("M-B3-SKIPOPT", "sudo/xargs/nice/timeout... wrapper options not skipped", "B3R4",
        Sub(CL, "            if h in _N_SKIPOPT:\n", "            if False:\n"))
    add("M-B3-DECODE", "_decode_to_interpreter returns False", "B3R3/B3R4", stub(CL, "_decode_to_interpreter", "False"))
    add("M-B3-INERT-T", "_in_inert_assignment returns True", "B3R2", stub(CL, "_in_inert_assignment", "True"))
    add("M-B3-INERT-F", "_in_inert_assignment returns False", "B3R2", stub(CL, "_in_inert_assignment", "False"))
    add("M-B3-READINGS", "_extra_readings returns []", "B3-5/B3R2", stub(CL, "_extra_readings", "[]"))
    add("M-B3-NORM", "_shell_normalise returns None", "B3R2", stub(CL, "_shell_normalise", "None"))
    add("M-B3-VARS", "_var_variants returns []", "B3-5", stub(CL, "_var_variants", "[]"))
    add("M-B3-PIPED", "_piped_code returns []", "B3R2", stub(CL, "_piped_code", "[]"))
    add("M-B3-PAYLOAD", "_payload_inners returns []", "B3R3", stub(CL, "_payload_inners", "[]"))
    add("M-B3-COLD", "cold_reset is a no-op", "B3R4", stub(CL, "cold_reset", "None"), timing=True)
    add("M-B3-MEMO", "per-call memos not cleared on classify entry", "B3R4",
        Sub(CL, "    _WORDS_AT_CACHE[0] = None\n    _REALPATH_MEMO.clear()\n    _RESOLVED_MEMO.clear()\n"
                "    _N_PARSED.clear()\n    _TOKENIZE_MEMO.clear()\n    try:\n", "    try:\n"))

    # --- latency faults (judge the latency cases) ---------------------------------
    # test_perf scales its subprocess budgets (80 ms plain -I) by the load average,
    # up to x8 (_harness.MAX_LOAD_SCALE): a fault must exceed 8 x 80 ms to be
    # detectable whatever the load, so the --pre/--stop faults sleep 700 ms.
    add("M-T-PRE", "--pre sleeps 700 ms", "§10 test_perf", prepend(GT, "run_pre", "import time\ntime.sleep(0.7)"),
        timing=True)
    add("M-T-STOP", "--stop sleeps 700 ms", "§10 test_perf", prepend(GT, "run_stop", "import time\ntime.sleep(0.7)"),
        timing=True)
    # Same rule for SessionStart (125 ms plain -I, x8 = 1 s) and in-process classify (2 ms, x8 = 16 ms).
    add("M-T-SS", "session-start listing sleeps 1.1 s", "§10 test_perf",
        prepend(GT, "session_start_text", "import time\ntime.sleep(1.1)"), timing=True)
    add("M-T-CLASSIFY", "classify() sleeps 20 ms", "§10 test_perf",
        prepend(CL, "classify_with_status", "import time\ntime.sleep(0.02)"), timing=True)
    add("M-T-SIZE", "classify() is slow (0.2 s) on any input over 8 KiB", "§16 H-8 latency bound",
        prepend(CL, "classify_with_status",
                "import time\nif len(str(tool_input)) > 8192:\n    time.sleep(0.2)"), timing=True)
    # REQ-016 / REQ-017 (test_py39): the runtime contract of the module files
    add("M-PY-MISSING", "impact_ledger.py absent from the runtime dir", "REQ-016", Sub(LD, None, None))
    add("M-PY-310", "a Python 3.10-only statement in the classifier", "REQ-016",
        prepend(CL, "cold_reset", "match 1:\n    case _:\n        pass"))
    add("M-PY-FUTURE", "build_settings_candidate.py drops its __future__ import", "REQ-017",
        Sub(BC, "from __future__ import annotations\n", "\n"))
    add("M-PY-STDERR", "importing the classifier writes to stderr", "REQ-016",
        Sub(CL, "\ndef classify_with_status(", "\nimport sys as _s\n_s.stderr.write('import noise\\n')\n\n"
                                                "def classify_with_status("))
    for cap in ("BASH_CAP", "CONTENT_CAP", "MCP_CAP"):
        add("M-CAP-%s" % cap, "%s halved" % cap, "§16 H-8 caps",
            Sub(CL, r"^(%s = )(.+)$" % cap, r"\1(\2) // 2", regex=True))
    add("M-CL-TOOLGATE", "tools other than Bash/file/MCP/schedule tools are classified too", "§2.4",
        Sub(CL, "    if tool_name not in FILE_TOOLS and tool_name != \"Bash\" and not tool_name.startswith(\"mcp__\") \\\n"
                "            and tool_name not in SCHED_TOOLS:\n        return [], None\n", ""))
    # catalogue constants outside the classifier
    add("M-LD-KINDS", "a target kind (cmd) dropped from KINDS", "§3 target kinds",
        Sub(LD, '"pm2", "process", "tool", "cmd")', '"pm2", "process", "tool")'))
    add("M-SR-D14", "Departure 14 HIGH-per-200 ceiling raised", "Departure 14",
        Sub(SR, 'DEPARTURE_14 = {"per_200_ceiling": 1.177,', 'DEPARTURE_14 = {"per_200_ceiling": 1.3,'))
    add("M-SR-D15", "Departure 15 decode-to-interpreter ceiling raised", "Departure 15b",
        Sub(SR, '"decode-to-interpreter": 66,', '"decode-to-interpreter": 70,'))
    add("M-SR-WAIVED", "H-CRONTAB dropped from the FP waiver", "§9.2 waiver",
        Sub(SR, 'FP_WAIVED = ("H-FILE-SSH", "S:H-FILE-SSH", "H-FILE-DOTENV", "H-CRONTAB")',
            'FP_WAIVED = ("H-FILE-SSH", "S:H-FILE-SSH", "H-FILE-DOTENV")'))
    # §10 test_perf contract of the classifier's record type and import cost
    add("M-HIT-HASH", "Hit records become hashable", "§10 Hit semantics",
        Sub(CL, "    cls.__hash__ = None\n", "    cls.__hash__ = object.__hash__\n"))
    add("M-PERF-IMPORT", "importing the classifier pulls in ast", "§10 import cost",
        Sub(CL, "\ndef classify_with_status(", "\nimport ast as _t13_ast  # noqa: F401\n\n\ndef classify_with_status("))
    add("M-GT-NOPYC", "the gate turns off bytecode writing (the pycache prefix stays empty)", "Departure 10",
        Sub(GT, "import json\nimport os\nimport sys\n", "import sys\nsys.dont_write_bytecode = True\nimport json\nimport os\n"))
    # §11.0 / §11.5 emergency documentation (test_emergency_docs)
    add("M-GT-CTL", "the gate names a different ctl path than §11.0", "§11.0",
        Sub(GT, 'CTL = "/usr/local/governance-lib/change-impact-ctl.sh"',
            'CTL = "/usr/local/governance-lib/change_impact_ctl.sh"'))
    add("M-SPEC-QUOTE", "§11.5 step 2's command has an unbalanced quote", "§11.5",
        Sub(SPEC, "   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow\n",
            "   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow'\n"))
    add("M-ED-ORACLE", "the emergency-doc checker accepts every command", "§16b R4-A1 (test oracle)",
        prepend("tests/test_emergency_docs.py", "check_command", "return [], []"))
    add("M-X-RAISE", "an internal error escapes classify() instead of failing closed / open", "§16 H-8",
        Sub(CL, "    except Exception as exc:  # noqa: BLE001 - fail closed with a HIGH keyword, or a Bash parser bound\n",
            "    except Exception as exc:  # noqa: BLE001 - fail closed with a HIGH keyword, or a Bash parser bound\n"
                "        raise\n"))

    # --- the test harness's own rule (Gemini 4a-5) -----------------------------------
    # M-HS1 (Gemini 4a-5, a harness skip rule) is retired with the rest of tests/_harness.py:
    # the target scope is the classifier, gate, ledger and installer.
    # §16 M-7: every human-facing output is masked (the gate's own _mask and the ledger's).
    add("M-GT-NOMASK", "the gate's _mask returns its input unmasked", "§16 M-7",
        stub(GT, "_mask", "str(text or \"\")"))
    add("M-LD-NOMASK", "mask_secrets returns its input unmasked", "§16 M-7",
        stub(LD, "mask_secrets", "\"\" if text is None else str(text)"))

    # --- [LIVE-closed-entry] -----------------------------------------------------------------
    add("M-LIVE-PROV", "update accepts agent-written evidence (no update-time provenance check)",
        "LIVE-closed-entry (1)", stub(LD, "_provenance_problem", "None"))
    add("M-LIVE-REEVID", "a closed entry's dependent cannot be re-evidenced with just --verify-cmd/--evidence",
        "LIVE-closed-entry (2)",
        Sub(LD, "    reevidence = a.dep is not None and not (a.state or a.action) and bool(a.verify_cmd) "
                "and bool(a.evidence)\n", "    reevidence = False\n"))
    add("M-LIVE-REVERIFY", "a closed entry refuses every re-verify", "LIVE-closed-entry (2)",
        Sub(LD, "        reverify = ((a.state == \"verified\" or reevidence) and a.dep is not None\n",
            "        reverify = False and ((a.state == \"verified\" or reevidence) and a.dep is not None\n"))
    add("M-LIVE-SUPCLOSED", "close --superseded-by refused on a closed entry", "LIVE-closed-entry (2)",
        Sub(LD, 'and e.get("status") in ("closed", "abandoned")', 'and e.get("status") in ("abandoned",)'))
    add("M-LIVE-SUPABANDON", "close --superseded-by refused on an abandoned entry (ABANDONED_APPLIED dead end)",
        "LIVE-closed-entry (3)",
        Sub(LD, 'and e.get("status") in ("closed", "abandoned")', 'and e.get("status") in ("closed",)'))
    add("M-LIVE-ABANDON-STAYS", "a superseded abandoned entry stays abandoned", "LIVE-closed-entry (3)",
        Sub(LD, '    if e.get("status") == "abandoned":\n        e["status"] = "closed"\n',
            '    if e.get("status") == "abandoned":\n        pass\n'))
    add("M-LIVE-SUPDEPS", "a successor need not list the superseded entry's dependents", "LIVE-closed-entry (2)",
        Sub(LD, "    if lost:\n        probs.append(\"%s does not list", "    if False:\n        probs.append(\"%s does not list"))
    add("M-LIVE-DEPSBY", "a superseded entry's own dependents are skipped (evidence laundering)",
        "REVIEW-364e4b0 H1",
        Sub(GT, "    out = []\n    for e in (lg or {}).get(\"entries\") or []:\n"
                "        if not isinstance(e, dict) or e.get(\"status\") == \"abandoned\" or L.validate_entry(e, check_notes=False):\n"
                "            continue\n        eid = e.get(\"id\") or \"E?\"\n        for d in e.get(\"dependents\") or []:\n"
                "            if not isinstance(d, dict):\n",
            "    out = []\n    for e in (lg or {}).get(\"entries\") or []:\n"
                "        if not isinstance(e, dict) or e.get(\"status\") == \"abandoned\" or L.validate_entry(e, check_notes=False):\n"
                "            continue\n        eid = e.get(\"id\") or \"E?\"\n        for d in ([] if e.get(\"_search_by\") else e.get(\"dependents\") or []):\n"
                "            if not isinstance(d, dict):\n"))
    add("M-LIVE-REPAIR", "no repair is known for any Stop reason", "LIVE-closed-entry (3)",
        stub(GT, "repair_for", "\"\""))
    add("M-LIVE-REPAIR-PRINT", "the Stop block omits the per-item repair", "LIVE-closed-entry (4)",
        Sub(GT, "        fix = repair_for(it[3], it[0], it[1], q)\n", "        fix = \"\"\n"))

    # --- [CISO-8d1dd00] kill probes and the pidfile bound -------------------------------------
    add("M-CISO-PKILL-LIST", "pkill -l / -L count as probes again (B1)", "CISO-8d1dd00 B1",
        Sub(CL, '_PKILL_PROBE = re.compile(r"[ \\t]+(?:-0|-SIG0)(?!\\S)")',
            '_PKILL_PROBE = re.compile(r"[ \\t]+(?:-0|-SIG0|-l|-L)(?!\\S)")'))
    add("M-CISO-KILL-ANYWORD", "a probe flag anywhere before $( counts for kill (R1)", "CISO-8d1dd00 R1",
        Sub(CL, "_KILL_PROBE.match(s, head + 4) is not None", "_KILL_PROBE.search(s, head + 4, end) is not None"))
    add("M-CISO-PKILL-ANYWORD", "a probe flag anywhere before the name counts for pkill (R1)", "CISO-8d1dd00 R1",
        Sub(CL, "        return _PKILL_PROBE.match(s, head + 5) is not None\n",
            "        return _PKILL_PROBE.search(s, head + 5, end) is not None\n"))
    add("M-CISO-KILLALL-LIST", "killall -l is not a probe", "CISO-8d1dd00 B1",
        Sub(CL, "                or _KILLALL_LIST.search(s, head + 7, end) is not None)",
            "                or False)"))
    add("M-CISO-CAP", "every pidfile token keeps the scratch exemption (no cap)", "CISO-8d1dd00 perf",
        Sub(CL, "        k = (tok, host, n < _PIDFILE_CAP)", "        k = (tok, host, True)"))
    add("M-CISO-BUDGET", "no scan budget for kill $( bodies", "CISO-8d1dd00 perf",
        Sub(CL, "_KILL_SCAN_BUDGET = 16384\n", "_KILL_SCAN_BUDGET = 16384 * 1024\n"))

    # --- (AT) awk comparisons, (AU) variable write targets (FP-A/FP-B) ------------------------
    add("M-AT-OFF", "no awk comparison is hidden from the scan text", "AT",
        stub(CL, "_awk_compare_offsets", "None"))
    add("M-AT-PRINT", "a print/printf output redirect is hidden like a comparison", "AT",
        Sub(CL, '        if ch == ">" and not in_print:\n', '        if ch == ">":\n'))
    add("M-AT-SHELL", "an awk program that runs a shell is tokenised and masked too", "AT",
        Sub(CL, "    if len(prog) > MAX_AWK_PROGRAM or _AWK_RUNS_SHELL.search(prog):\n",
            "    if len(prog) > MAX_AWK_PROGRAM:\n"))
    add("M-AT-REGEX", "an awk regex literal is not tokenised (a quote in it opens a string)", "AT",
        Sub(CL, "        if ch == '\"' or (ch == \"/\" and prev not in _AWK_OPERAND_END):\n",
            "        if ch == '\"':\n"))
    add("M-AU-OFF", "variable write targets resolve as literal cwd-relative text again", "AU",
        stub(CL, "_var_target_cands", "None"))
    add("M-AU-CWD", "an unresolved variable target is prefixed with the cwd", "AU",
        Sub(CL, 'resolve_path("/" + cand, host, user, self.cwd)', "resolve_path(cand, host, user, self.cwd)"))
    add("M-AU-FIRST", "only the first value a variable is given counts", "AU",
        Sub(CL, "        vals = values[:k] or [None]\n", "        vals = values[:min(k, 1)] or [None]\n"))
    add("M-AU-ANYPOS", "an assignment after the target counts", "AU",
        Sub(CL, "        k = bisect.bisect_left(firsts, pos)\n", "        k = len(firsts)\n"))
    add("M-AU-CAP", "no fail-closed cap on variable readings (silently truncated)", "AU",
        Sub(CL, "        if len(cands) * len(vals) > MAX_VAR_TARGETS:\n            raise Unclassifiable(",
            "        if len(cands) * len(vals) > MAX_VAR_TARGETS:\n            vals = vals[:1]\n        if False:\n"
                "            raise Unclassifiable("))
    add("M-AU-SQ", "a single-quoted redirect target ('$N') is read as a variable", "AU",
        Sub(CL, "            sq = om is not None and P.cb.startswith(\"'\", om.end())", "            sq = False"))

    # --- FP backlog: FP-1 to FP-4a ----------------------------------------------------------
    add("M-FP4A-OFF", "every $' match in a substitution word is ANSI-C again", "FP-4a",
        Sub(CL, "        real = _ansi_starts(tok) if found else None\n", "        real = None\n"))
    add("M-FP4A-SQ", "the quote walk does not skip single-quoted text", "FP-4a",
        Sub(CL, "        if ch == \"'\":\n            j = tok.find(\"'\", i + 1)\n",
            "        if False:\n            j = tok.find(\"'\", i + 1)\n"))
    add("M-FP4A-COMMENT", "a comment inside a substitution does not stop the quote walk", "FP-4a",
        Sub(CL, "        elif (ch == \"#\" and (i == 0 or tok[i - 1] in \" \\t\\n;&|(\")) or tok.startswith(\"<<\", i):\n"
                "            return None\n", ""))
    add("M-FP2-OFF", "a quote nested in a payload counts as command position again", "FP-2",
        Sub(CL, "                if ws > 0 and P.s[ws - 1] in \"'\\\"\" and _in_quotes(P, ws - 1):\n",
            "                if False:\n"))
    add("M-FP2-ANYQ", "every opening quote is judged from its own quote (the payload quote too)", "FP-2",
        Sub(CL, "                if ws > 0 and P.s[ws - 1] in \"'\\\"\" and _in_quotes(P, ws - 1):\n",
            "                if ws > 0 and P.s[ws - 1] in \"'\\\"\":\n"))
    add("M-FP1-TSX", "tsx / ts-node code is not node code", "FP-1",
        Sub(CL, "        if h in _TS_NODE_HEADS:\n            h = \"node\"\n", ""))
    add("M-FP1-RUNNER", "npx / pnpm exec / yarn dlx ... are not unwrapped to the runner", "FP-1",
        Sub(CL, "        if h in _PKG_RUNNERS or (h in (\"pnpm\", \"yarn\")",
            "        if False and h in _PKG_RUNNERS or False and (h in (\"pnpm\", \"yarn\")"))
    add("M-FP1-KW", "an inline-code head after `{` / `then` is not found", "FP-1",
        Sub(CL, " or P.cb[ws[k][0]:ws[k][1]] in _SH_KEYWORDS):\n            k += 1\n        if k >= len(ws):\n"
                "            continue\n        h = os.path.basename(P.cb[ws[k][0]:ws[k][1]])\n        # FP-1: npx",
            "):\n            k += 1\n        if k >= len(ws):\n"
                "            continue\n        h = os.path.basename(P.cb[ws[k][0]:ws[k][1]])\n        # FP-1: npx"))
    add("M-FP1-VAR", "a variable used only as JS code is not judged as that code", "FP-1",
        Sub(CL, "            starts = {x: y for x, y in _quote_spans(P)} if uses else {}\n",
            "            starts = {}\n"))
    add("M-FP1-ONLYREF", "a code variable also referenced elsewhere is still judged as JS", "FP-1",
        Sub(CL, "                if len(re.findall(r\"\\$\\{?\" + re.escape(name) + r\"\\b\", P.c)) != n:\n",
            "                if False:\n"))
    add("M-FP1-SHELLOUT", "a code variable that shells out is inert JS too", "FP-1",
        Sub(CL, "                    if b is not None and not _JS_SHELL_OUT.search(P.c, a, b):\n",
            "                    if b is not None:\n"))
    add("M-FP3-OFF", "a path match inside a word is resolved as an absolute path again", "FP-3",
        Sub(CL, "                if w0 < pm.start():\n                    full = text[w0:pm.end()]\n",
            "                if False:\n                    full = text[w0:pm.end()]\n"))
    add("M-FP3-NOLIT", "a literal word also keeps the inside-the-word reading", "FP-3",
        Sub(CL, "                    cands = [full] if _LITERAL_PATH_WORD.match(full) else [full, pm.group(0)]\n",
            "                    cands = [full, pm.group(0)]\n"))
    add("M-FP3-NOOLD", "a word with an expansion drops the inside-the-word reading", "FP-3",
        Sub(CL, "                    cands = [full] if _LITERAL_PATH_WORD.match(full) else [full, pm.group(0)]\n",
            "                    cands = [full]\n"))
    # FP-3 script scope: a script write API makes candidates of what the script can write to
    add("M-FP3S-OFF", "a script write API never narrows the scope (whole command again)", "FP-3",
        stub(CL, "_script_write_scope", "None"))
    add("M-FP3S-OPENTEXT", "an open target does not count read-only arguments", "FP-3",
        Sub(CL, "            text = P.s if keep is not None else P.cb\n", "            text = P.s\n"))
    add("M-FP3S-SEG", "the script's own segment (argv, env prefix) is dropped", "FP-3",
        Sub(CL, "    keep = {bisect.bisect_right(starts, a) - 1 for a, _b in code_ranges} | \\\n"
                "        {d.seg for d in P.docs if d not in P.data_docs}\n", "    keep = set()\n"))
    add("M-FP3S-LINK", "an ln / cd segment is dropped too", "FP-3",
        Sub(CL, '_SCOPE_KEEP_HEADS = {"ln", "link", "cd", "pushd", "mount", "bindfs"}', "_SCOPE_KEEP_HEADS = set()"))
    add("M-FP3S-INPUT", "argv / env / stdin / chdir / exec names do not open the scope", "FP-3",
        Sub(CL, "    if any(k == \"N\" and _PY_INPUT_NAMES.search(body[a:b]) for k, a, b in toks):\n"
                "        return False\n", ""))
    add("M-FP3S-EXPAND", "a shell-expanded body ($ ` \\) is read as python", "FP-3",
        Sub(CL, "(expanded and re.search(r\"[$`\\\\]\", body))", "(False)"))
    add("M-FP3S-RECV", "a method's receiver is not part of the target", "FP-3",
        Sub(CL, "        if dot is not None:\n            s0 = ", "        if False:\n            s0 = "))
    add("M-FP3S-ARGS", "a call's arguments are not part of the target", "FP-3",
        Sub(CL, "        idxs = list(range(p + 1, closer[p]))\n", "        idxs = []\n"))
    add("M-FP3S-INSTR", "a write API inside a string literal is skipped", "FP-3",
        Sub(CL, "            return False                 # inside a string or a comment\n", "            continue\n"))
    add("M-FP3S-STDINPROG", "a heredoc is python code whatever the python command line", "FP-3",
        stub(CL, "_py_stdin_program", "True"))
    add("M-FP3S-FSTR", "an f-string is a literal", "FP-3",
        Sub(CL, "            out.append((\"F\" if \"f\" in m.group(1).lower() else \"S\", i, j))\n",
            "            out.append((\"S\", i, j))\n"))
    add("M-FP3S-WALRUS", "p := x does not bind p", "FP-3",
        Sub(CL, "            elif w == \":=\" and i > 0:\n                bad.add(x[i - 1])\n", ""))
    add("M-FP3S-FORAS", "for p in / as p do not bind p", "FP-3",
        Sub(CL, "            elif w in (\"for\", \"as\"):\n", "            elif False:\n"))
    add("M-FP3S-LHS", "a name on the left of another assignment is still literal-bound", "FP-3",
        Sub(CL, "                bad.update(w for i, w in enumerate(x[:last]) if toks[st[i]][0] == \"N\")\n",
            "                pass\n"))
    add("M-FP3S-KW", "import / def / del ... do not bind names", "FP-3",
        Sub(CL, "            bad.update(w for w in names if not (pathlib_import and w in _PY_PATH_CTORS))\n",
            "            pass\n"))
    add("M-FP3S-PATHLIB", "from pathlib import Path rebinds Path", "FP-3",
        Sub(CL, "            pathlib_import = names[:1] == [\"import\"]", "            pathlib_import = False and names[:1] == [\"import\"]"))
    add("M-FP3S-CTORBAD", "a rebound Path is still a pathlib constructor", "FP-3",
        Sub(CL, "(w in _PY_PATH_CTORS and w not in bad)", "(w in _PY_PATH_CTORS)"))
    add("M-FP3S-RHS", "p = <any expression> binds p to a literal", "FP-3",
        Sub(CL, "        if not _py_closed(t, toks, rhs, set(), bad):\n            bad.add(w)\n", ""))
    add("M-FP3S-RUNS", "a script the command writes and then runs does not open the scope", "FP-3",
        Sub(CL, "    if run_names and any(", "    if False and any("))
    add("M-FP3S-KWARG", "a keyword-argument name is not allowed in a target", "FP-3",
        Sub(CL, "(k + 1 < len(toks) and t[toks[k + 1][1]:toks[k + 1][2]] == \"=\")", "False"))
    add("M-FP3S-SQ", "a spliced single-quoted -c word is read as python", "FP-3",
        Sub(CL, "and \"'\" not in P.c[a:b]:\n", ":\n"))
    add("M-FP3S-DQ", "a spliced double-quoted -c word is read as python", "FP-3",
        Sub(CL, "elif q == '\"' and '\"' not in P.c[a:b]:\n", "elif q == '\"':\n"))

    # --- Revision 6 / W5: the actual-change check (#1) and the probe exception (L-2X) -------------
    add("M-W5-1a", "the Stop actual-change check is skipped", "§20.10", stub(GT, "_fingerprint_check", "[]"))
    add("M-W5-1b", "every actual change counts as covered", "§20.10",
        stub(LD, "change_covering_entry", "{\"id\": \"E0\"}"))
    add("M-W5-1c", "closed entries do not cover an actual change", "§20.10",
        Sub(LD, 'e.get("status") not in ("open", "closed")', 'e.get("status") not in ("open",)'))
    add("M-W5-1d", "the acknowledged state is ignored", "§20.10",
        Sub(FP, 'if isinstance(a, dict) and isinstance(a.get("state"), str):\n            before = a["state"]',
            'if False:\n            before = a["state"]'))
    add("M-W5-1e", "a BROAD call takes the baseline too", "§20.10",
        Sub(GT, '    if level == "broad":\n        log_row(row, "broad_logged")\n        return\n    _fingerprint_point(',
            '    if level == "broad":\n        _fingerprint_point(key, payload, all_targets, row)\n'
            '        log_row(row, "broad_logged")\n        return\n    _fingerprint_point('))
    add("M-W5-1f", "the settings permissions key is kept", "§20.10",
        Sub(FP, '    obj.pop("permissions", None)\n', '    pass\n'))
    add("M-W5-1g", "an expired entry covers an actual change", "§20.6",
        Sub(LD, "not in (\"open\", \"closed\"):\n            continue\n        created = parse_iso(e.get(\"created_at\"))\n"
                "        if created is None or (now - created).total_seconds() > TTL_SECONDS:\n",
            "not in (\"open\", \"closed\"):\n            continue\n        created = parse_iso(e.get(\"created_at\"))\n"
            "        if created is None:\n"))
    add("M-W5-1h", "docker change rule reversed", "§20.4",
        Sub(FP, 'return b_state == "running" and a_state != "running"',
            'return a_state == "running" and b_state != "running"'))
    add("M-W5-1i", "macOS-managed launchd labels are fingerprinted", "§20.4",
        stub(FP, "_launchd_skip", "False"))
    add("M-W5-1j", "SessionStart keeps a denial the check cleared", "§20.7",
        Sub(GT, 'if fp_state == "clean":\n                continue', 'if False:\n                continue'))
    add("M-W5-1k", "a source lost after the baseline is not a change", "§20.4",
        Sub(FP, '                out.append((t, "ok", "unavailable"))', '                pass'))
    add("M-W5-1l", "an actual-change check error passes", "§20.6",
        Sub(GT, '        items.append(("actual-change", None, None, FP_ERROR + " (" + exc.__class__.__name__ + ")"))',
            '        pass'))
    add("M-W5-1m", "an unreadable record passes", "§20.6",
        Sub(GT, '                items.append(("actual-change", None, None, FP_UNREADABLE + ": " + str(err)))',
            '                pass'))
    add("M-W5-1n", "Stop fast path ignores the record", "§20.6",
        Sub(GT, "if not os.path.lexists(path) and not os.path.lexists(_fp_record_path(key)):",
            "if not os.path.lexists(path):"))
    add("M-W5-L2Xa", "probe runs with shell=True", "§20.3", Sub(PR, "shell=False", "shell=True"))
    add("M-W5-L2Xb", "probe table gains a shell", "§20.3",
        Sub(PR, '    "crontab": ["/usr/bin/crontab", "-l"],\n',
            '    "crontab": ["/usr/bin/crontab", "-l"],\n    "x": ["/bin/sh", "-c", "x"],\n'))
    add("M-W5-L2Xc", "probe gains a second subprocess call", "§20.3",
        Sub(PR, "    except Exception:  # noqa: BLE001 - a probe never raises",
            "        subprocess.call(argv)\n    except Exception:  # noqa: BLE001 - a probe never raises"))
    add("M-W5-L2Xd", "the test-probe dir is honoured outside test mode", "§20.3",
        Sub(PR, "    if test_mode:\n        d = os.environ.get(TEST_PROBE_VAR)", "    if True:\n        d = os.environ.get(TEST_PROBE_VAR)"))
    add("M-W5-L2Xe", "test mode without the stub dir runs the real binary", "§20.3",
        Sub(PR, '        return ""   # a test run never runs the real binaries', '        return path'))
    # --- §20.2 W5-6: the wider catalogue. Each family's verb test inverted (killed by
    # its positive controls); the per-family --dry-run=<x> drop removed. ---------------
    add("M-W5-6a", "H-CLOUD-CLI verb test inverted", "§20.2 W5-6",
        Sub(CL, "            if cloud_n is None:\n", "            if not (cloud_n is None):\n"))
    add("M-W5-6b", "H-KUBECTL verb test inverted", "§20.2 W5-6",
        Sub(CL, "        if not (verb in _KUBECTL_VERBS or zero):\n", "        if verb in _KUBECTL_VERBS or zero:\n"))
    add("M-W5-6c", "H-HELM verb test inverted", "§20.2 W5-6",
        Sub(CL, "        if not pos or pos[0] not in _HELM_VERBS:\n", "        if not pos or pos[0] in _HELM_VERBS:\n"))
    add("M-W5-6d", "H-TERRAFORM verb test inverted", "§20.2 W5-6",
        Sub(CL, "            if not destroys:\n", "            if destroys:\n"))
    add("M-W5-6e", "H-WRANGLER verb test inverted", "§20.2 W5-6",
        Sub(CL, "        if k is None:\n            continue\n        host, _u = _host_user(P, m.start())\n"
                "        out.append(_mk(\"H-WRANGLER\"",
            "        if not (k is None):\n            continue\n        host, _u = _host_user(P, m.start())\n"
            "        out.append(_mk(\"H-WRANGLER\""))
    add("M-W5-6f", "H-REDIS-FLUSH verb test (piped chain) inverted", "§20.2 W5-6",
        Sub(CL, "        if not flushes:\n", "        if flushes:\n"))
    add("M-W5-6g", "H-MONGO-DROP verb test (shell text) inverted", "§20.2 W5-6",
        Sub(CL, "        if not _MONGO_DROP.search(_w5_pipeline_text(P, m.start(), True, True)):\n",
            "        if _MONGO_DROP.search(_w5_pipeline_text(P, m.start(), True, True)):\n"))
    add("M-W5-6h", "H-NPM-UNPUBLISH verb test inverted", "§20.2 W5-6",
        Sub(CL, "    if \"unpublish\" not in P.low:\n", "    if \"unpublish\" in P.low:\n"))
    add("M-W5-6i", "H-VAULT-DELETE verb test inverted", "§20.2 W5-6",
        Sub(CL, "            if not vlen:\n", "            if vlen:\n"))
    add("M-W5-6j", "H-GIT-PUSH-DELETE verb test inverted", "§20.2 W5-6",
        Sub(CL, "        if not gone:\n", "        if gone:\n"))
    add("M-W5-6k", "the per-family --dry-run=<x> drop removed", "§20.2 W5-6",
        Sub(CL, "    if any(w.startswith(\"--dry-run=\") for w in words):\n        return None\n",
            "    if False:\n        return None\n"))
    return M


def shell_mutants() -> List[Mutant]:
    """Anchors follow the spec text (§11.2, §16b, §18, §19.5). The scripts do not exist
    until T15 lands; a mutant whose file is missing is BLOCKED. Once a script exists,
    an anchor that does not match exactly once fails the harness, so it is updated
    with the script, never silently skipped."""
    M = []

    def add(mid, desc, ref, *subs):
        M.append(Mutant(mid, "shell", desc, ref, subs))

    both = (INST, CTLS)
    add("M-C2", "`cd /` removed from the installer header", "§16 C-2", Sub(INST, r"^cd /\n", "", regex=True))
    add("M-C2-ctl", "`cd /` removed from the ctl header", "§16 C-2", Sub(CTLS, r"^cd /\n", "", regex=True))
    add("M-H2", "staging reads the worktree file through symlinks (realpath)", "§16 H-2",
        Sub(INST, "    src = os.path.join(repo, rel)\n", "    src = os.path.realpath(os.path.join(repo, rel))\n"))
    add("M-NA", "step 6: root copies the staged modules into $U", "§16b R4-NA",
        Sub(INST, "  U_OWNED=1\nfi\n", "  U_OWNED=1\nfi\n/bin/cp \"$R\"/*.py \"$U\"/\n"))
    # SAFEIO is byte-identical in both scripts (a test compares them), so each SAFEIO
    # mutant changes both copies: only a behavioural case can kill it.
    add("M-NB-a", "O_NOFOLLOW removed from the SAFEIO settings read", "§16b R4-NB",
        *[Sub(f, 'fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)', 'fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NONBLOCK, dir_fd=dfd)') for f in both])
    add("M-NB-b", "SAFEIO post-rename verify removed", "§16b R4-NB",
        *[Sub(f, r"^(\s*)(if .*!= *data.*:)$", r"\1if False:", regex=True) for f in both])
    add("M-NB-c", "O_EXCL removed from the SAFEIO temp open", "§16b R4-NB",
        *[Sub(f, "os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW",
              "os.open(name, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW") for f in both])
    add("M-R41", "O_NONBLOCK dropped from the SAFEIO settings read", "§18 R4-1",
        *[Sub(f, 'fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)', 'fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dfd)') for f in both])
    add("M-NC-a", "candidate build run as root", "§16b R4-NC",
        Sub(INST, r"^(.*)/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin "
                  r"(/usr/bin/python3 -I [^\n]*build_settings_candidate\.py[^\n]*)$", r"\1\2", regex=True))
    add("M-ND-a", "OBJVERIFY commit-hash check skipped", "§16b R4-ND",
        Sub(INST, 'ov_check(b"commit", raw, commit)', "pass"))
    add("M-ND-b", "OBJVERIFY tree check skipped", "§16b R4-ND",
        Sub(INST, 'ov_check(b"tree", body, sha)', "pass"))
    add("M-ND-c", "OBJVERIFY blob check skipped", "§16b R4-ND",
        Sub(INST, 'ov_check(b"blob", blob, sha)', "pass"))
    add("M-R43", "OBJVERIFY tree-entry mode pinning removed", "§18 R4-3",
        Sub(INST, 'if last and mode not in (b"100644", b"100755"):', "if False:"))
    add("M-H1", "step 10(d) smoke without the sudo/env -i prefix", "§16b R4-H1",
        Sub(INST, r"^(.*)/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin "
                  r"(/usr/bin/python3 -I \"\$R/smoke\.py\" --gov [^\n]*--installed-subset[^\n]*)$", r"\1\2", regex=True))
    add("M-NI", "step 10(d) smoke run from $U instead of $R", "§18 N-I-M",
        Sub(INST, r"\"\$R/smoke\.py\" --gov ([^\n]*)--installed-subset", r'"$U/smoke.py" --gov \1--installed-subset',
            regex=True))
    return M


# ---------------------------------------------------------------------------
# Data mutants (in-process monkeypatches; derived from the live module)
# ---------------------------------------------------------------------------

NEVER = r"(?!)"


def _demote_fn(C, fn):
    def wrapped(P, R):
        out = []
        for h, pos in fn(P, R):
            if h.level in ("high", "tamper"):
                h = C.Hit("broad", h.trigger_id, h.label, list(h.targets))
            out.append((h, pos))
        return out
    return wrapped


def _drop_family(lst, name):
    lst[:] = [(n, f) for n, f in lst if n != name]


def _demote_family(C, lst, name):
    lst[:] = [(n, _demote_fn(C, f) if n == name else f) for n, f in lst]


def _remove_path_class(C, tid):
    C.HIGH_PATH_CLASSES[:] = [(t, p) for t, p in C.HIGH_PATH_CLASSES if t != tid]


def _demote_path_class(C, tid):
    pats = next(p for t, p in C.HIGH_PATH_CLASSES if t == tid)
    _remove_path_class(C, tid)
    C.BROAD_PATH_PATTERNS.extend(pats)


def _mcp_filter(C, tid, demote):
    orig = C._classify_mcp

    def wrapped(tool_name, inp):
        out = []
        for h in orig(tool_name, inp):
            if h.trigger_id == tid:
                if not demote:
                    continue
                h = C.Hit("broad", h.trigger_id, h.label, list(h.targets))
            out.append(h)
        return out
    C._classify_mcp = wrapped


def data_mutants(C) -> List[Mutant]:
    M = []

    def add(mid, desc, ref, patch):
        M.append(Mutant(mid, "data", desc, ref, patch=patch))

    for name, _fn in list(C.HIGH_FAMILIES):
        add("M-D1-FAM-%s" % name, "delete HIGH family %s" % name, "§10.1 M-D1",
            lambda C, n=name: _drop_family(C.HIGH_FAMILIES, n))
        add("M-D2-FAM-%s" % name, "demote HIGH family %s to BROAD" % name, "§10.1 M-D2",
            lambda C, n=name: _demote_family(C, C.HIGH_FAMILIES, n))
    for name, _fn in list(C.BROAD_FAMILIES):
        add("M-D1-BFAM-%s" % name, "delete BROAD family %s" % name, "§10.1 M-D1",
            lambda C, n=name: _drop_family(C.BROAD_FAMILIES, n))
    for tid, _pats in list(C.HIGH_PATH_CLASSES):
        add("M-D1-PATH-%s" % tid, "delete path class %s" % tid, "§10.1 M-D1",
            lambda C, t=tid: _remove_path_class(C, t))
        add("M-D2-PATH-%s" % tid, "demote path class %s to BROAD" % tid, "§10.1 M-D2",
            lambda C, t=tid: _demote_path_class(C, t))
    add("M-D1-PATH-B-FILE-CONFIG", "delete the BROAD path table", "§10.1 M-D1",
        lambda C: C.BROAD_PATH_PATTERNS.__setitem__(slice(None), [NEVER]))
    for key in sorted(C.BASH_REGEX):
        add("M-D1-RX-%s" % key, "catalogue regex %s never matches" % key, "§10.1 M-D1",
            lambda C, k=key: C.BASH_REGEX.__setitem__(k, NEVER))
    for tid in ("H-MCP-INFRA", "B-MCP-MUTATE", "B-MCP-UNKNOWN"):
        add("M-D1-MCP-%s" % tid, "delete MCP rule %s" % tid, "§10.1 M-D1", lambda C, t=tid: _mcp_filter(C, t, False))
    add("M-D2-MCP-H-MCP-INFRA", "demote H-MCP-INFRA to BROAD", "§10.1 M-D2",
        lambda C: _mcp_filter(C, "H-MCP-INFRA", True))
    add("M-D1-SCHED", "delete the B-SCHED-TOOL rule", "§10.1 M-D1", lambda C: C.SCHED_TOOLS.clear())
    add("M-D3", "empty the read-only heads", "§10.1 M-D3", lambda C: C.READ_ONLY_HEADS.clear())

    def no_scratch(C):
        C.SCRATCH_PREFIXES[:] = []
        C.SCRATCH_PARTS[:] = []
    add("M-D4", "disable the scratch exemption", "§10.1 M-D4", no_scratch)
    add("M-D5", "remove the excluded-MCP list", "§10.1 M-D5", lambda C: C.EXCLUDED_MCP_SERVERS.__setitem__(
        slice(None), []))
    add("M-D6", "host attribution always local (no ssh context)", "§10.1 M-D6",
        lambda C: setattr(C, "_ctx_at", lambda ctxs, pos: None))
    for key in sorted(C.HINTS):
        add("M-D7-%s" % key, "delete HINTS[%s]" % key, "§10.1 M-D7", lambda C, k=key: C.HINTS.pop(k))

    # --- T13 extensions: over-trigger and table mutants, derived from the module ---
    # D8: one word alternation of a catalogue regex widened to any word (the M-L19
    # defect, generalised); D8L: one lookaround guard dropped; D8C: one letter class
    # (an option-letter set) widened to every letter. One site per mutant.
    for key in sorted(C.BASH_REGEX):
        src = C.BASH_REGEX[key]
        for i, (variant, what) in enumerate(_regex_variants(src, _ALTERNATION, "alt")):
            add("M-D8-RX-%s-%d" % (key, i), "catalogue regex %s: word alternation %d (%s) widened to any word"
                % (key, i, what[:40]), "T13", lambda C, k=key, w=variant: C.BASH_REGEX.__setitem__(k, w))
        for i, (variant, what) in enumerate(_regex_variants(src, _LOOKAROUND, "drop")):
            add("M-D8L-RX-%s-%d" % (key, i), "catalogue regex %s: lookaround %d (%s) dropped" % (key, i, what[:40]),
                "T13", lambda C, k=key, w=variant: C.BASH_REGEX.__setitem__(k, w))
        for i, (variant, what) in enumerate(_regex_variants(src, _LETTER_CLASS, "letters")):
            add("M-D8C-RX-%s-%d" % (key, i), "catalogue regex %s: letter class %d (%s) widened to [A-Za-z]"
                % (key, i, what[:40]), "T13", lambda C, k=key, w=variant: C.BASH_REGEX.__setitem__(k, w))
    # D15: a trigger loses its label (every trigger must have one, §2.2).
    add("M-D15-LABEL", "the last LABELS entry deleted", "§2.2 labels",
        lambda C: C.LABELS.pop(sorted(C.LABELS)[-1]))
    # D9: each BROAD trigger promoted to HIGH (the inverse of M-D2).
    for tid in sorted(k for k in C.LABELS if k.startswith("B-")):
        add("M-D9-%s" % tid, "BROAD trigger %s promoted to HIGH" % tid, "T13", lambda C, t=tid: _promote(C, t))
    # D10: each catalogue table (verbs, heads, flags, exemptions) emptied.
    for name in TABLES:
        if name not in vars(C):
            raise HarnessError("catalogue table %s no longer exists in the classifier" % name)
        if name in unreferenced_names():
            continue
        add("M-D10-%s" % name, "catalogue table %s emptied" % name, "T13", lambda C, n=name: _empty(C, n))
    # D11: each catalogue regex outside BASH_REGEX never matches.
    for name in REGEXES:
        if not hasattr(vars(C).get(name), "search"):
            raise HarnessError("catalogue regex %s no longer exists in the classifier" % name)
        if name in unreferenced_names():
            continue
        add("M-D11-%s" % name, "regex %s never matches" % name, "T13",
            lambda C, n=name: setattr(C, n, re.compile(NEVER)))
    # D12: one entry at a time from the per-entry tables.
    for k in sorted(C.HOST_ALIASES):
        add("M-D12-ALIAS-%s" % k, "host alias %s deleted" % k, "T13", lambda C, k=k: C.HOST_ALIASES.pop(k))
    for kw, _cls in list(C.KEYWORD_CLASS):
        add("M-D12-KW-%s" % kw, "keyword %s deleted from KEYWORD_CLASS" % kw, "T13",
            lambda C, kw=kw: C.KEYWORD_CLASS.__setitem__(slice(None), [x for x in C.KEYWORD_CLASS if x[0] != kw]))
    for i, pat in enumerate(list(C.BROAD_PATH_PATTERNS)):
        add("M-D12-BPAT-%d" % i, "BROAD path pattern %r deleted" % pat, "T13",
            lambda C, p=pat: C.BROAD_PATH_PATTERNS.remove(p))
    for lst in ("SCRATCH_PREFIXES", "SCRATCH_PARTS"):
        for e in list(getattr(C, lst)):
            add("M-D12-%s-%s" % (lst, e.strip("/").replace("/", "_")), "scratch entry %r deleted" % e, "T13",
                lambda C, lst=lst, e=e: getattr(C, lst).remove(e))
    for tid, pats in list(C.HIGH_PATH_CLASSES):
        for i, pat in enumerate(pats):
            add("M-D12-HPAT-%s-%d" % (tid, i), "%s path pattern %r deleted" % (tid, pat), "T13",
                lambda C, t=tid, p=pat: _drop_high_pattern(C, t, p))
    return M


# Equivalent mutants: no input distinguishes them from the real code in a way the
# spec decides, so no real test can kill them. Each carries its reason; a listed
# mutant that IS killed fails the run (the reason is stale).
EQUIVALENT: Dict[str, str] = {
    # --- no observable difference --------------------------------------------------
    "M-CL-TOOLGATE": "the early return for tools outside Bash/file/MCP/schedule tools is an optimisation: "
                     "without it the call reaches _classify_other, which returns [] for those same tools "
                     "(only the per-call memos are cleared and the cwd normalised, neither observable)",
    "M-NEG-CL-397": "_RESOLVED_MEMO is a per-call cache (cleared on every classify entry); never storing "
                    "into it changes speed only, never a result",
    # --- redundant paths: another rule decides every input the same way. Evidence: 0
    # differences on the 3,730 harvested and 7,965 spec-corpus inputs and on 5,000
    # fuzzed inputs per mutant, plus the hand-written probes named --------------------
    "M-D11-_ASSIGN_ANY": "the assignment branch (VAR=<.claude glob>; ... $VAR) is reached only after the token "
                         "scan of the same segment, which already finds the glob or ledger path in the value",
    "M-D11-_GIT_RMMV": "git rm/mv paths are also write-verb sites of the generic rm/mv scan; probes git rm "
                       "--cached, git mv, git -C <dir> rm on config, ssh and dotfile paths classify the same",
    "M-D11-_TAMPER_KW": "every use is OR-ed with a '.claude/' or TAMPER_PATH_RE test, and relative redirect "
                        "targets are resolved against the cwd by protected_redirect; probes > impact-ledgers/x.json "
                        "and > change-impact-shadow/x.jsonl from ~/.claude/state classify the same",
    "M-P-CL-_harmless_target-F": "a segment with a sink or scratch redirect is then 'writing', but its redirect "
                                 "targets are judged again by _benign_redirect_target and protected_redirect, "
                                 "which keep sinks and scratch paths harmless",
    "M-D8-RX-PY-GOV-API-0": "a gov-surface path literal in Python run by the command is TAMPER-GOVSURFACE "
                            "through the gov-surface literal scan whichever os.* call takes it; the widened call "
                            "name never decides (probes: os.stat/chdir/listdir/access/makedirs on gov paths). "
                            "run11 saw one unconfirmed wall-clock kill (bound_long_walk under load); timing kills "
                            "of data mutants are now re-run serially",
}

# Catalogue tables that are consulted at call time (verbs, heads, flags, exemptions).
TABLES = ("LINUX_FLEET", "FILE_TOOLS", "PY_EXEC_CALLS", "PY_GOV_CALLS", "PY_PATH_METHODS", "PY_GOV_METHODS",
          "PY_OPEN_CALLS", "DATA_HEREDOC_HEADS", "CODE_EXEC_HEADS", "SAFE_GIT_SUBCOMMANDS", "NAME_AS_DATA_HEADS",
          "HEAD_WRAPPERS", "GIT_MESSAGE_SUBCOMMANDS", "GIT_REMOTE_MUTATING", "FIND_WRITE_OPTS", "SINK_TARGETS",
          "PLUTIL_MUTATE", "LEDGER_SUBCOMMANDS", "LEDGER_INTERPRETERS", "CASE_SENSITIVE_KEYWORDS",
          "_CONTAINER_HEADS", "_LEDGER_MUT_ANY", "_LEDGER_MUT_DEST", "_CMDPOS_WRAPPERS", "_ARG_DATA_HEADS",
          "_N_SKIPOPT", "_N_PAYLOAD_HEADS", "_DEC_ALWAYS", "_DAEMON_SUBCOMMANDS", "CRONTAB_NONMUTATING_FLAGS",
          "CSF_SAFE", "ACCOUNT_DATA_HEADS", "HTTP_METHODS", "CURL_LONG_DATA",
          "MVRM_VERBS", "ANY_ARG_VERBS", "DEST_VERBS", "INLINE_CODE_FLAGS", "_COPY_HEADS",
          "SCRIPT_SUFFIXES", "SCRIPT_BASENAMES", "READ_VERBS", "HIGH_VERBS", "BROAD_VERBS", "GITHUB_HIGH_VERBS",
          "INFRA_MCP_SERVERS", "MCP_ID_KEYS", "MCP_HOST_ID_KEYS", "COMMAND_ARG_KEYS", "SHELL_STDIN_FLAGS",
          "_VAR_DATA_HEADS", "ACCOUNT_NEEDLES", "_PROTECTED_DIRS_LOCAL", "_PY_IMPORT_CALLS", "_PY_GLOB_CALLS",
          "_CODE_LIB_LITS", "_INERT_KW", "LINUX_HOMES", "WORKSTATION_HOMES", "ALIAS_DEFAULT_USER")
# Module-level regexes that carry a catalogue or narrowing decision.
REGEXES = ("TAMPER_PATH_RE", "DOTENV_EXCLUDE_RE", "SETTINGS_ANY_RE", "_MESH_RE", "STATUS_RE", "ACTION_PATH_RE",
           "_CERT_EXPORT_NAME", "_COMPOSE_CONTAINER", "_RESTART_POLICY", "_ISSUE_PATH", "_LOOPBACK",
           "_MCP_SESSION_HDR", "PY_EXEC_RE", "_PY_FILE_HINT", "_DAH_KEY_TEXT", "_DAH_JSON_TRUE", "_STATE_GLOB",
           "_CLAUDE_COMPONENT_GLOB", "_GOV_VERB_LIT", "_TAMPER_KW", "_TAMPER_KW_STRONG", "_LEDGER_LOAD",
           "_LEDGER_WORD", "_PKILL_FULL", "_UNIT_SUFFIX", "_CRONTAB_LIT", "_CSF_LIT", "_PERMS_LIT", "_HTTP_LIT",
           "_GH_API", "_WRITE_VERB_LIT", "_GIT_RMMV", "_RO_WRITER_LIT", "_SED_WE", "_AWK_WRITE",
           "_MVRM_LIT", "_CODE_HEAD_LIT", "_SSHCOPYID_LIT", "_FN_RUNS_ARGS", "_PROSE_PUNCT", "_JS_SHELL_OUT",
           "_DEC_IN_SUBST", "_RUN_NOEXEC", "_OPQ_BRACE", "_OPQ_PARAM_OP", "_ANSI_ANY", "_HELP_RE", "_SSH_LIT",
           "_DAEMON_RX", "_PGREP_RX", "_KILL_WORD", "_USERS_PATH", "_SYMBOLIC_MODE", "_REMOTE_SPEC",
           "_PATH_TOKEN_RE", "_INTERP_SCRIPT_ARG", "_ECHO_STR_OPEN", "_VERSION_TOK", "_FOR_LIST", "_VAR_LIST",
           "_SH_EVAL_LEAD", "_SSH_HEAD", "_SSH_TAIL", "_ASSIGN_ANY", "_FIND_PATTERN_OPT", "_PY_RUNS_SHELL", "_REMOTE_PY_DOC",
           "_HEREDOC_OPEN_Q", "_QUALIFIED_HEAD", "_SEG_REDIR_TGT", "_CAT_HEREDOC_SUB", "_UNIT_NAME_CTX",
           "_PKILL_CLIENT_REST", "_DOCKER_MAKES", "_COMPOSE_PROJ", "_RUN_ARG", "_RUN_CMDPOS", "_CD_AT",
           "_ASSIGN_AT", "_VAR_TOK", "_KILL_PROBE", "_PIDFILE_TOK", "_PKILL_PROBE", "_KILLALL_LIST")

_LOOKAROUND = re.compile(r"\(\?<?[!=](?:[^()\\]|\\.)*\)")
_ALTERNATION = re.compile(r"\((\?:)?([A-Za-z][A-Za-z0-9-]*(?:\|[A-Za-z][A-Za-z0-9-]*)+)\)")


def unreferenced_names() -> List[str]:
    """TABLES / REGEXES names the classifier defines but never reads (dead code:
    a mutant of one cannot change behaviour). Reported in the matrix, not mutated."""
    if not _UNREF_MEMO:     # computed once per process: data_mutants() asks per name
        src = _read(os.path.join(SOURCE_DIR, CL))
        _UNREF_MEMO.append(sorted(n for n in TABLES + REGEXES
                                  if len(re.findall(r"\b%s\b" % re.escape(n), src)) < 2))
    return list(_UNREF_MEMO[0])


_UNREF_MEMO: List[List[str]] = []


def _compiles(src: str) -> bool:
    try:
        re.compile(src)
        return True
    except re.error:
        return False


_LETTER_CLASS = re.compile(r"\[([A-Za-z]{2,})\]")


def _regex_variants(src: str, rx, how: str):
    """[(variant, matched text)]: one site of ``rx`` in ``src`` changed per variant,
    keeping only variants that compile and differ from ``src``."""
    out = []
    for m in rx.finditer(src):
        if how == "alt":
            new = "(" + (m.group(1) or "") + r"[A-Za-z][\w-]*)"
        elif how == "drop":
            new = ""
        else:
            new = "[A-Za-z]"
        v = src[:m.start()] + new + src[m.end():]
        if v != src and _compiles(v):
            out.append((v, m.group(0)))
    return out


def _widen_alternation(src: str) -> Optional[str]:
    last = None
    for m in _ALTERNATION.finditer(src):
        last = m
    if last is None:
        return None
    return src[:last.start()] + "(" + (last.group(1) or "") + r"[A-Za-z][\w-]*)" + src[last.end():]


def _promote(C, tid):
    orig = C.classify_with_status

    def wrapped(tool_name, tool_input, cwd):
        hits, err = orig(tool_name, tool_input, cwd)
        return [C.Hit("high", h.trigger_id, h.label, list(h.targets)) if h.trigger_id == tid else h
                for h in hits], err
    C.classify_with_status = wrapped


def _empty(C, name):
    v = getattr(C, name)
    if isinstance(v, (set, dict, list)):
        v.clear()
    else:
        setattr(C, name, type(v)())


def _drop_high_pattern(C, tid, pat):
    C.HIGH_PATH_CLASSES[:] = [(t, [p for p in ps if not (t == tid and p == pat)] or [NEVER])
                              for t, ps in C.HIGH_PATH_CLASSES]


def worker_data(mid: str, out_dir: str) -> int:
    """Child process: import the in-process suites, patch the module, run the cases."""
    sys.path.insert(0, TESTS_DIR)
    os.environ.pop("GOV_DIR", None)
    import _harness as H
    import change_impact_classifier as C
    mods = {}
    for name in DATA_SUITES:
        with contextlib.redirect_stdout(io.StringIO()):
            mods[name] = importlib.import_module(name)
    if mid != BASELINE:
        m = next((x for x in data_mutants(C) if x.id == mid), None)
        if m is None:
            sys.stderr.write("unknown data mutant %s\n" % mid)
            return 2
        m.patch(C)
    C.cold_reset()
    for name, mod in mods.items():
        os.environ["CI_RESULTS_JSON"] = os.path.join(out_dir, name + ".json")
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                H.run_cases(name, mod.CASES)
            except BaseException as exc:  # noqa: BLE001 - a suite that dies is recorded as an error
                with open(os.path.join(out_dir, name + ".error"), "w") as fh:
                    fh.write("%s: %s" % (type(exc).__name__, exc))
    if "_gate_helpers" in sys.modules:
        sys.modules["_gate_helpers"].cleanup()
    return 0


# ---------------------------------------------------------------------------
# Runners
# ---------------------------------------------------------------------------

class SuiteRun:
    def __init__(self, suite: str):
        self.suite = suite
        self.results: Dict[str, bool] = {}
        self.error: Optional[str] = None     # "timeout", "crash: ..." or None
        self.seconds = 0.0


def _env(gov_dir: str, results: str, scripts_dir: str, home: str) -> dict:
    """Every suite runs with HOME set to a fresh per-run temp dir (never the real home)."""
    tmpdir = os.path.join(os.path.dirname(home), "tmp")
    os.makedirs(tmpdir, mode=0o700, exist_ok=True)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home, "TMPDIR": tmpdir,
           "GOV_DIR": gov_dir, "CI_RESULTS_JSON": results, "CI_SCRIPTS_DIR": scripts_dir,
           "PYTHONDONTWRITEBYTECODE": "1", "LANG": "en_US.UTF-8"}
    return env


def _temp_home(parent: str) -> str:
    """<parent>/home. Its .claude is a shared, no-checkout clone of the real ~/.claude
    repo, so a suite can read pinned git objects from it (the T15 shared-module pin)
    while nothing it writes reaches the real home."""
    h = os.path.join(parent, "home")
    os.makedirs(h, mode=0o700, exist_ok=True)
    dot = os.path.join(h, ".claude")
    real = os.path.join(REAL_HOME, ".claude")
    if not os.path.exists(dot) and os.path.isdir(os.path.join(real, ".git")):
        subprocess.run(["/usr/bin/git", "clone", "-q", "--shared", "--no-checkout", real, dot], capture_output=True,
                       timeout=120, env={"PATH": "/usr/bin:/bin", "HOME": h, "GIT_CONFIG_NOSYSTEM": "1"})
    return h


# ---------------------------------------------------------------------------
# Sandbox: the real ~/.claude/state must not change because of a test or mutant
# ---------------------------------------------------------------------------
# Mutants stub test-mode predicates, so a suite subprocess may resolve the real
# pw home. Every run gets a temp HOME and the T18 isolation guard refuses a
# mismatched CHANGE_IMPACT_TEST_HOME; on top of both, the harness snapshots the
# real impact-ledgers and change-impact-shadow dirs before the run and after
# every mutant. Live sessions write to the same dirs meanwhile, so the check is
# append-aware: a changed file counts only through the bytes added during the
# run, and only when its name or those bytes carry a test or mutant identity
# (fixture session ids harvested from the suites, temp-dir prefixes). Any hit
# aborts the run with exit 1 and names the mutants that were in flight.

def _pw_home() -> str:
    try:
        return __import__("pwd").getpwuid(os.getuid()).pw_dir
    except KeyError:
        return "/nonexistent"  # no passwd entry: the home the gate and ledger fall back to


REAL_HOME = _pw_home()
REAL_STATE = [os.path.join(REAL_HOME, ".claude", "state", d) for d in ("impact-ledgers", "change-impact-shadow")]
# Not "change-impact-smoke-": the installer's step-10 smoke (smoke.py --installed-subset)
# writes rows under that session prefix into the REAL shadow log by design, so a
# live install during a run is not a leak.
# No suite runs the installed-subset smoke; --check and --full use a test home.
SANDBOX_MARKERS = ("isolation-probe-", "agent-session-x", "other-session", "smoke-session",
                   "smoke-stop", "t13-probe-", "ci-mut-", "ci-data-", "ci-res-", "ci-iso-", "change-impact-isolated")
_UUID_LIT = re.compile(r"""["']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']""")


# Suites whose subject is tests/_harness.py (the runner, its skip rule and load
# scaling). The harness is outside the mutation target scope, so no mutant can
# kill their cases: they are not judged for
# necessity. They still run in run_all.sh and in every mutant run.
NECESSITY_OUT_OF_SCOPE = {
    "test_harness_skip": "tests the runner's skip rule (tests/_harness.py)",
    "test_timing_load": "tests the runner's load scaling (tests/_harness.py)",
}


# Cases that cannot run under the write barrier: the installer's --check builds the
# settings candidate through `/usr/bin/sudo -u alice`, and a sandboxed process may
# not exec a setuid binary ("Operation not permitted"). They fail at baseline, so they
# are outside both proofs; run_all.sh runs them unsandboxed.
SANDBOX_INCOMPATIBLE = {
    "test_root_scripts::" + c: "runs the installer --check, which execs /usr/bin/sudo (refused under sandbox-exec)"
    for c in ("check_mode_full_run", "check_by_relative_path", "check_with_shared_dir", "check_from_bundle_clone")}


class SandboxBreach(Exception):
    pass


# OS-level write barrier. Snapshots only DETECT a leak, and detection is not enough:
# a mutant such as M-NEG-LD-108 (negates resolve_home's test-mode branch), run with a
# test_test_isolation case that runs the ledger CLI without CHANGE_IMPACT_TEST_HOME,
# would write isolation-probe-<pid>.json into the real impact-ledgers. Every suite,
# data worker and installer --check therefore runs under
# sandbox-exec with file writes under the real ~/.claude denied, so a mutant that
# resolves the real home gets EPERM (and is killed) instead of writing there.
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_SBX_PROFILE: List[str] = []


def sandboxed(argv: List[str]) -> List[str]:
    if not _SBX_PROFILE:
        if not os.access(SANDBOX_EXEC, os.X_OK):
            raise HarnessError("%s is required: mutant runs are never allowed to write the real ~/.claude"
                               % SANDBOX_EXEC)
        fd, p = tempfile.mkstemp(prefix="ci-sbx-", suffix=".sb")
        with os.fdopen(fd, "w") as fh:
            fh.write('(version 1)\n(allow default)\n(deny file-write* (subpath "%s"))\n'
                     % os.path.realpath(os.path.join(REAL_HOME, ".claude")).replace('"', ""))
        _SBX_PROFILE.append(p)
    return [SANDBOX_EXEC, "-f", _SBX_PROFILE[0]] + list(argv)


def sandbox_exec_self_test() -> None:
    """The barrier must deny a write under the real ~/.claude/state and allow one in a temp dir."""
    probe = os.path.join(REAL_HOME, ".claude", "state", "t13-sbx-probe-%d" % os.getpid())
    d = tempfile.mkdtemp(prefix="ci-sbx-")
    try:
        code = ("import sys\nfor p, want in ((sys.argv[1], False), (sys.argv[2], True)):\n"
                "    try:\n        open(p, 'w').close(); ok = True\n    except OSError:\n        ok = False\n"
                "    assert ok == want, (p, ok)\nprint('ok')\n")
        r = subprocess.run(sandboxed([PY, "-I", "-c", code, probe, os.path.join(d, "x")]), capture_output=True,
                           text=True, timeout=60)
        if r.stdout.strip() != "ok" or os.path.exists(probe):
            raise HarnessError("sandbox-exec self-test failed: %r %r" % (r.stdout[-200:], r.stderr[-300:]))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def fixture_markers() -> Tuple[str, ...]:
    """SANDBOX_MARKERS plus every literal UUID in the suites and helpers (fixture session ids)."""
    ids = set()
    for n in os.listdir(TESTS_DIR):
        if n.endswith(".py"):
            ids.update(_UUID_LIT.findall(_read(os.path.join(TESTS_DIR, n))))
    return SANDBOX_MARKERS + tuple(sorted(ids))


def state_snapshot(dirs: List[str]) -> Dict[str, bytes]:
    out = {}
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for name in os.listdir(d):
            p = os.path.join(d, name)
            if os.path.isfile(p) and not os.path.islink(p):
                with open(p, "rb") as fh:
                    out[p] = fh.read()
    return out


def state_leaks(before: Dict[str, bytes], after: Dict[str, bytes], markers: Tuple[str, ...]) -> List[str]:
    bad = []
    for p, data in after.items():
        old = before.get(p)
        if old == data:
            continue
        if any(m in os.path.basename(p) for m in markers):
            bad.append(p)
            continue
        new = data[len(old):] if old is not None and data.startswith(old) else data
        if any(m.encode() in new for m in markers):
            bad.append(p)
    return sorted(bad)


class Sandbox:
    def __init__(self, dirs: List[str] = None):
        self.dirs = dirs or REAL_STATE
        self.markers = fixture_markers()
        self.before = state_snapshot(self.dirs)
        self.checks = 0

    def check(self, where: str) -> None:
        self.checks += 1
        bad = state_leaks(self.before, state_snapshot(self.dirs), self.markers)
        if bad:
            raise SandboxBreach("%s: test or mutant state written into the real ~/.claude/state: %s"
                                % (where, ", ".join(bad)))


def sandbox_self_test() -> None:
    """Positive and negative controls for the leak check, on a throwaway state dir."""
    d = tempfile.mkdtemp(prefix="ci-sbx-")
    try:
        led, sh = os.path.join(d, "impact-ledgers"), os.path.join(d, "change-impact-shadow")
        os.makedirs(led)
        os.makedirs(sh)
        log = os.path.join(sh, "2026-01-01.jsonl")
        with open(log, "w") as fh:
            fh.write('{"session_id": "live-1", "note": "ci-mut-old row written before the run"}\n')
        sb = Sandbox([led, sh])
        with open(log, "a") as fh:
            fh.write('{"session_id": "live-2"}\n')
        sb.check("self-test: a live append")                      # must pass
        with open(log, "a") as fh:
            fh.write('{"session_id": "t13-probe-x"}\n')
        try:
            sb.check("self-test: a test row appended")
        except SandboxBreach:
            pass
        else:
            raise HarnessError("sandbox self-test: an appended test row was not detected")
        sb2 = Sandbox([led, sh])
        with open(os.path.join(led, "11111111-2222-4333-8444-555555555555.json"), "w") as fh:
            fh.write("{}")
        try:
            sb2.check("self-test: a fixture ledger created")
        except SandboxBreach:
            return
        raise HarnessError("sandbox self-test: a fixture ledger file was not detected")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def run_suite(tree: str, suite: str, scripts_dir: str, case_filter: Optional[List[str]] = None,
              case_skip: Optional[List[str]] = None, timeout: int = SUITE_TIMEOUT) -> SuiteRun:
    """Run one suite of the copy at ``tree`` (its tests/ dir) as a subprocess."""
    sr = SuiteRun(suite)
    fd, res = tempfile.mkstemp(prefix="ci-res-", suffix=".json")
    os.close(fd)
    os.unlink(res)
    env = _env(os.path.join(tree, "change_impact"), res, scripts_dir, _temp_home(tree))
    if case_filter:
        env["CI_CASE_FILTER"] = ",".join(case_filter)
    if case_skip:
        env["CI_CASE_SKIP"] = ",".join(case_skip)
    t0 = time.time()
    try:
        p = subprocess.run(sandboxed([PY, suite + ".py"]), cwd=os.path.join(tree, "change_impact", "tests"), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        if os.path.exists(res):
            with open(res) as fh:
                sr.results = json.load(fh)
        else:
            sr.error = "crash (exit %d): %s" % (p.returncode, (p.stdout or "")[-400:].strip())
    except subprocess.TimeoutExpired:
        sr.error = "timeout after %ds" % timeout
    finally:
        sr.seconds = time.time() - t0
        if os.path.exists(res):
            os.unlink(res)
    return sr


def run_data(mid: str) -> List[SuiteRun]:
    d = tempfile.mkdtemp(prefix="ci-data-")
    try:
        t0 = time.time()
        p = subprocess.run(sandboxed([PY, os.path.join(TESTS_DIR, SELF), "--worker-data", mid, "--worker-out", d]),
                           cwd=TESTS_DIR, env=_env(SOURCE_DIR, "", SCRIPTS_DIR, _temp_home(d)), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True, timeout=SUITE_TIMEOUT)
        out = []
        for name in DATA_SUITES:
            sr = SuiteRun(name)
            sr.seconds = time.time() - t0
            j = os.path.join(d, name + ".json")
            e = os.path.join(d, name + ".error")
            if os.path.exists(j):
                with open(j) as fh:
                    sr.results = json.load(fh)
            elif os.path.exists(e):
                sr.error = "crash: " + _read(e)[:400]
            else:
                sr.error = "crash (exit %d): %s" % (p.returncode, (p.stdout or "")[-400:].strip())
            out.append(sr)
        return out
    except subprocess.TimeoutExpired:
        out = []
        for name in DATA_SUITES:
            sr = SuiteRun(name)
            sr.error = "timeout after %ds" % SUITE_TIMEOUT
            out.append(sr)
        return out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def make_tree(m: Optional[Mutant]) -> Tuple[str, str]:
    """A temp copy of the repo: a shared git clone of HEAD (the T15 suites bundle and
    verify it), with change_impact/ and scripts/ replaced by copies of the working
    tree, then the mutant applied. Returns (tmp, scripts_dir)."""
    tmp = tempfile.mkdtemp(prefix="ci-mut-")
    r = subprocess.run(["/usr/bin/git", "clone", "-q", "--shared", REPO_ROOT, tmp], capture_output=True, text=True,
                       timeout=120, env={"PATH": "/usr/bin:/bin", "HOME": tmp, "GIT_CONFIG_NOSYSTEM": "1"})
    if r.returncode != 0:
        raise HarnessError("git clone of %s failed: %s" % (REPO_ROOT, r.stderr[-300:]))
    for d, src in (("change_impact", SOURCE_DIR), ("scripts", SCRIPTS_DIR)):
        shutil.rmtree(os.path.join(tmp, d), ignore_errors=True)
        shutil.copytree(src, os.path.join(tmp, d), ignore=COPY_IGNORE)
    scripts_dir = os.path.join(tmp, "scripts")
    if m is not None:
        for s in m.subs:
            base = tmp if m.group == "shell" else os.path.join(tmp, "change_impact")
            p = os.path.join(base, s.rel)
            new = s.apply(_read(p), m.id)
            if new is None:
                os.unlink(p)
                continue
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(new)
    return tmp, scripts_dir


def validate_mutants(mutants: List[Mutant]) -> Tuple[List[str], Dict[str, str]]:
    """Every substitution must match exactly once (applied cumulatively, per file).
    Returns (errors, blocked: mutant id -> missing file)."""
    errors, blocked = [], {}
    for m in mutants:
        if m.group == "data":
            continue
        texts: Dict[str, str] = {}
        for s in m.subs:
            base = REPO_ROOT if m.group == "shell" else SOURCE_DIR
            p = os.path.join(base, s.rel)
            if not os.path.isfile(p):
                if m.group == "shell":
                    blocked[m.id] = s.rel
                    break
                errors.append("%s: %s does not exist" % (m.id, s.rel))
                break
            try:
                texts[s.rel] = s.apply(texts.get(s.rel) if s.rel in texts else _read(p), m.id)
            except HarnessError as exc:
                errors.append(str(exc))
                break
    return errors, blocked


def installer_check_case(scripts_dir: str) -> Dict[str, bool]:
    """The `--check` verdict of a (mutated) installer copy, as one case."""
    inst = os.path.join(scripts_dir, "install-change-impact-gate.sh")
    if not os.path.isfile(inst):
        return {}
    try:
        p = subprocess.run(sandboxed(["/bin/bash", inst, "--check", "--repo", REPO_ROOT]), capture_output=True, text=True,
                           timeout=SUITE_TIMEOUT, cwd="/", env={"PATH": "/usr/bin:/bin", "HOME": os.environ.get(
                               "HOME", "/Users/alice")})
        return {"installer::check": p.returncode == 0}
    except subprocess.TimeoutExpired:
        return {"installer::check": False}


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

class Outcome:
    def __init__(self, m: Mutant):
        self.m = m
        self.runs: List[SuiteRun] = []
        self.extra: Dict[str, bool] = {}


# Resume cache (in --out/cache): one file per (mutant, suite) result, keyed by a
# hash of everything that result depends on: the mutant, the module tree minus
# the suites, the suite's own file and the skipped cases. Editing one suite
# re-runs only that suite; editing a module or a helper re-runs everything.
# Results with a suite error (timeout, crash) are never cached.
CACHE_DIR: Optional[str] = None
CACHE_VERSION = "3"     # 2: a shared git clone with a temp HOME and TMPDIR; 3: under the sandbox-exec barrier
_TREE_HASH: List[str] = []


def _tree_hash() -> str:
    if not _TREE_HASH:
        h = hashlib.sha256()
        for root, dirs, files in os.walk(SOURCE_DIR):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for f in sorted(files):
                rel = os.path.relpath(os.path.join(root, f), SOURCE_DIR)
                if f == "conductor-state.json" or f.endswith(".pyc") or \
                        (os.path.dirname(rel) == "tests" and f.startswith("test_")):
                    continue
                h.update(rel.encode() + b"\0")
                with open(os.path.join(root, f), "rb") as fh:
                    h.update(hashlib.sha256(fh.read()).digest())
        for f in sorted(os.listdir(SCRIPTS_DIR)) if os.path.isdir(SCRIPTS_DIR) else []:
            p = os.path.join(SCRIPTS_DIR, f)
            if os.path.isfile(p):
                h.update(f.encode() + b"\0")
                with open(p, "rb") as fh:
                    h.update(hashlib.sha256(fh.read()).digest())
        _TREE_HASH.append(h.hexdigest())
    return _TREE_HASH[0]


def _cache_key(m: Optional[Mutant], suites, skip) -> str:
    h = hashlib.sha256(CACHE_VERSION.encode())
    h.update(_tree_hash().encode())
    if m is not None:
        h.update(json.dumps([m.id, m.group, [(s.rel, s.old, s.new, s.regex) for s in m.subs]]).encode())
    for s in suites:
        h.update(s.encode() + b"\0")
        with open(os.path.join(TESTS_DIR, s + ".py"), "rb") as fh:
            h.update(hashlib.sha256(fh.read()).digest())
    h.update(json.dumps(sorted(skip or [])).encode())
    return h.hexdigest()


def _cache_get(key: str) -> Optional[List[SuiteRun]]:
    if not CACHE_DIR:
        return None
    p = os.path.join(CACHE_DIR, key + ".json")
    if not os.path.exists(p):
        return None
    out = []
    with open(p) as fh:
        for d in json.load(fh):
            sr = SuiteRun(d["suite"])
            sr.results, sr.seconds = d["results"], d["seconds"]
            out.append(sr)
    return out


def _cache_put(key: str, runs: List[SuiteRun]) -> None:
    if not CACHE_DIR or any(sr.error for sr in runs):
        return
    p = os.path.join(CACHE_DIR, key + ".json")
    tmp = p + ".part.%d.%d" % (os.getpid(), threading.get_ident())
    with open(tmp, "w") as fh:
        json.dump([{"suite": sr.suite, "results": sr.results, "seconds": sr.seconds} for sr in runs], fh)
    os.replace(tmp, p)


def _execute(m: Optional[Mutant], suites: List[str], skips: Optional[Dict[str, List[str]]] = None) -> Outcome:
    o = Outcome(m if m is not None else Mutant(BASELINE, "baseline", "unmutated", ""))
    if m is not None and m.group == "data":
        key = _cache_key(m, DATA_SUITES + (SELF[:-3],), None)   # data patches live in this file
        o.runs = _cache_get(key) or []
        if not o.runs:
            o.runs = run_data(m.id)
            _cache_put(key, o.runs)
        return o
    todo = []
    for s in suites:
        skip = (skips or {}).get(s)
        key = _cache_key(m, [s], skip)
        hit = _cache_get(key)
        if hit is not None:
            o.runs += hit
        else:
            todo.append((s, skip, key))
    if not todo and not (m is not None and m.group == "shell"):
        return o
    tmp, scripts_dir = make_tree(m)
    try:
        for s, skip, key in todo:
            sr = run_suite(tmp, s, scripts_dir, case_skip=skip)
            _cache_put(key, [sr])
            o.runs.append(sr)
        if m is not None and m.group == "shell":
            o.extra = installer_check_case(scripts_dir)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return o


def _results(o: Outcome) -> Tuple[Dict[str, bool], Dict[str, str]]:
    res: Dict[str, bool] = {}
    errs: Dict[str, str] = {}
    for sr in o.runs:
        res.update(sr.results)
        if sr.error:
            errs[sr.suite] = sr.error
    res.update(o.extra)
    return res, errs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", help="output dir for matrix.json and summary.md (default: a new temp dir)")
    ap.add_argument("--jobs", type=int, default=max(2, (os.cpu_count() or 4) // 2),
                    help="parallel mutant runs (default: half the CPUs, at least 2)")
    ap.add_argument("--fresh", action="store_true", help="ignore the resume cache in --out")
    ap.add_argument("--canary-only", action="store_true", help="run the sandbox self-test and canary, then stop")
    ap.add_argument("--only", default="", help="comma-separated mutant ids (debugging; necessity is then partial)")
    ap.add_argument("--list", action="store_true", help="validate and list the mutants, run nothing")
    ap.add_argument("--suites", default="", help="comma-separated suites (debugging; necessity is then partial)")
    ap.add_argument("--worker-data", help=argparse.SUPPRESS)
    ap.add_argument("--worker-out", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.worker_data:
        return worker_data(a.worker_data, a.worker_out)

    t_start = time.time()
    sys.path.insert(0, SOURCE_DIR)
    with contextlib.redirect_stdout(io.StringIO()):
        import change_impact_classifier as C
    hand = logic_mutants()
    # Target scope: classifier, gate, ledger, installer and their
    # helpers; tests/_harness.py (the test runner itself) is not mutated.
    mutants = (data_mutants(C) + hand + predicate_mutants(hand) + negation_mutants((BC, RS))
               + negation_mutants((CL,), NEG_FUNCS) + negation_mutants((LD,), NEG_FUNCS_LD)
               + negation_mutants((GT,), NEG_FUNCS_GT) + negation_mutants((SR,)) + shell_mutants())
    every = list(mutants)
    ids = [m.id for m in mutants]
    dup = sorted({i for i in ids if ids.count(i) > 1})
    errors, blocked = validate_mutants(mutants)
    if dup:
        errors.append("duplicate mutant ids: %s" % ", ".join(dup))
    if a.only:
        want = set(x.strip() for x in a.only.split(",") if x.strip())
        unknown = want - set(ids)
        if unknown:
            errors.append("unknown --only ids: %s" % ", ".join(sorted(unknown)))
        mutants = [m for m in mutants if m.id in want]
    counts = {g: sum(1 for m in mutants if m.group == g) for g in ("data", "logic", "shell")}
    print("MUTANTS data=%d logic=%d shell=%d (blocked=%d)" % (counts["data"], counts["logic"], counts["shell"],
                                                             sum(1 for m in mutants if m.id in blocked)))
    if errors:
        for e in errors:
            print("HARNESS ERROR " + e)
        print("RESULT test_mutation_vacuity passed=0 failed=%d skipped=0" % len(errors))
        return 1
    if a.list:
        for m in mutants:
            print("%-34s %-6s %s%s" % (m.id, m.group, m.desc, "  [BLOCKED: %s absent]" % blocked[m.id]
                                        if m.id in blocked else ""))
        return 0
    out_dir = a.out or tempfile.mkdtemp(prefix="ci-mutation-")
    os.makedirs(out_dir, exist_ok=True)
    os.chmod(out_dir, 0o700)
    global CACHE_DIR
    CACHE_DIR = None if a.fresh else os.path.join(out_dir, "cache")
    if CACHE_DIR:
        os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)

    # Sandbox: self-test, snapshot, then the canary (the test-mode predicates forced
    # off, against the suites that write ledgers and shadow rows) before anything else.
    sandbox_self_test()
    sandbox_exec_self_test()
    sandbox = Sandbox()
    canary = [m for m in every if m.id in CANARY]
    if len(canary) != len(CANARY):
        print("HARNESS ERROR canary mutants missing: %s" % sorted(set(CANARY) - {m.id for m in every}))
        return 1
    print("CANARY %s on %s ..." % (",".join(CANARY), ",".join(CANARY_SUITES)), flush=True)
    for m in canary:
        tmp, sd = make_tree(m)
        try:
            for s in CANARY_SUITES:
                run_suite(tmp, s, sd)
                try:
                    sandbox.check("canary %s / %s" % (m.id, s))
                except SandboxBreach as exc:
                    print("SANDBOX BREACH " + str(exc))
                    print("RESULT test_mutation_vacuity passed=0 failed=1 skipped=0")
                    return 1
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    print("CANARY ok: real state unchanged (%d checks)" % sandbox.checks, flush=True)
    if a.canary_only:
        return 0

    psuites = parallel_suites()
    if a.suites:
        psuites = [s for s in psuites if s in set(x.strip() for x in a.suites.split(","))]
    runnable = [m for m in mutants if m.id not in blocked]

    # Phase 0: baseline (unmutated copy, every suite) and the data baseline.
    print("PHASE 0 baseline ...", flush=True)
    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        fut_logic = ex.submit(_execute, None, psuites)
        fut_data = ex.submit(run_data, BASELINE) if not a.suites or set(DATA_SUITES) & set(psuites) else None
        base = fut_logic.result()
        base_data = fut_data.result() if fut_data is not None else []
    try:
        sandbox.check("baseline")
    except SandboxBreach as exc:
        print("SANDBOX BREACH " + str(exc))
        print("RESULT test_mutation_vacuity passed=0 failed=1 skipped=0")
        return 1
    base_res, base_err = _results(base)
    data_base_res = {}
    for sr in base_data:
        data_base_res.update(sr.results)
        if sr.error:
            base_err["data:" + sr.suite] = sr.error
    # A latency case that failed at baseline gets one serial retry.
    for cid in [c for c, ok in base_res.items() if not ok and is_timing_case(c)]:
        suite, _, case = cid.partition("::")
        tmp, sd = make_tree(None)
        try:
            base_res.update(run_suite(tmp, suite, sd, [case]).results)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    green = {c for c, ok in base_res.items() if ok}
    red = sorted(c for c, ok in base_res.items() if not ok)
    data_green = {c for c, ok in data_base_res.items() if ok}
    print("BASELINE green=%d red=%d (data in-process green=%d) suite errors=%d" % (
        len(green), len(red), len(data_green), len(base_err)), flush=True)
    if base_err:
        for k, v in base_err.items():
            print("BASELINE SUITE ERROR %s: %s" % (k, v))
    red_reasons = {c: SANDBOX_INCOMPATIBLE.get(c, "failed at baseline") for c in red}
    for c in red:
        print("BASELINE RED %s: %s" % (c, red_reasons[c]))

    # Phase 1: every runnable mutant, in parallel (one thread per mutant; each runs subprocesses).
    # Latency cases of the serial suites: skipped under load, run serially in phase 2.
    latency = {s: sorted(c.split("::", 1)[1] for c in base_res if c.startswith(s + "::") and is_timing_case(c))
               for s in SERIAL_SUITES}
    print("PHASE 1 %d mutants on %d jobs ..." % (len(runnable), a.jobs), flush=True)
    outcomes: Dict[str, Outcome] = {}
    order = sorted(runnable, key=lambda m: 0 if m.group != "data" else 1)
    breach = None
    with ThreadPoolExecutor(max_workers=a.jobs) as ex:
        futs = {ex.submit(_execute, m, relevant_suites(m, psuites) if m.group != "shell" else list(T15_SUITES),
                          latency): m
                for m in order}
        done = 0
        for f in as_completed(futs):
            m = futs[f]
            outcomes[m.id] = f.result()
            done += 1
            try:
                sandbox.check("after %s" % m.id)
            except SandboxBreach as exc:
                flight = sorted(futs[g].id for g in futs if g.running() or g is f)
                breach = "%s (in flight: %s)" % (exc, ", ".join(flight))
                for g in futs:
                    g.cancel()
                break
            if done % 20 == 0:
                print("  %d/%d done (%.0fs)" % (done, len(order), time.time() - t_start), flush=True)
    if breach:
        print("SANDBOX BREACH " + breach)
        print("RESULT test_mutation_vacuity passed=0 failed=1 skipped=0")
        return 1

    # Phase 2 (serial): test_perf for timing mutants; confirm latency kills seen under load.
    print("PHASE 2 serial timing phase ...", flush=True)
    kills: Dict[str, Set[str]] = {}
    suite_err: Dict[str, Dict[str, str]] = {}
    confirmed_drops: Dict[str, List[str]] = {}
    for m in runnable:
        o = outcomes[m.id]
        res, errs = _results(o)
        ref = data_green if m.group == "data" else green
        if m.timing:
            tmp, sd = make_tree(m)
            try:
                for s in SERIAL_SUITES:
                    sr = run_suite(tmp, s, sd, case_filter=latency[s])
                    res.update(sr.results)
                    if sr.error:
                        errs[s] = sr.error
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        failed = {c for c, ok in res.items() if not ok and c in ref}
        # A crashed suite fails every one of its baseline-green cases.
        for suite, err in errs.items():
            if err.startswith("crash"):
                failed |= {c for c in ref if c.startswith(suite + "::") and c not in res}
        # A suite that finished but did not report a baseline-green case it was asked
        # to run (not in its skip list) lost that case: it failed (the runner's case
        # filter or skip logic is broken, so the case never ran).
        for sr in o.runs:
            if sr.error:
                continue
            asked_skip = set(latency.get(sr.suite, ())) if m.group != "data" else set()
            failed |= {c for c in ref if c.startswith(sr.suite + "::") and c not in res
                       and c.split("::", 1)[1] not in asked_skip}
        # Confirm latency kills (only those seen in the parallel phase) with a serial re-run.
        to_confirm: Dict[str, List[str]] = {}
        for c in failed:
            s = c.split("::", 1)[0]
            if is_timing_case(c) and s not in SERIAL_SUITES:
                to_confirm.setdefault(s, []).append(c.split("::", 1)[1])
        if to_confirm and m.group == "data":
            # run11: a data mutant was "killed" by a wall-clock bound case under load.
            # Its suites run in one worker, so the whole worker is re-run serially.
            again: Dict[str, bool] = {}
            for sr in run_data(m.id):
                again.update(sr.results)
            for s, cases in to_confirm.items():
                for c in cases:
                    cid = s + "::" + c
                    if again.get(cid, False) is True:
                        failed.discard(cid)
                        confirmed_drops.setdefault(m.id, []).append(cid)
        if to_confirm and m.group != "data":
            tmp, sd = make_tree(m)
            try:
                for s, cases in to_confirm.items():
                    sr = run_suite(tmp, s, sd, cases)
                    for c in cases:
                        cid = s + "::" + c
                        if sr.results.get(cid, False) is True:
                            failed.discard(cid)
                            confirmed_drops.setdefault(m.id, []).append(cid)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        kills[m.id] = failed
        timeouts = {s: e for s, e in errs.items() if e.startswith("timeout")}
        if timeouts and m.group != "data":
            # Attribute a timed-out suite: its non-latency cases in one run, then each
            # latency case alone; a latency case that does not finish in CASE_TIMEOUT
            # has blown its budget, so it failed.
            tmp, sd = make_tree(m)
            try:
                for s in list(timeouts):
                    lat = sorted(c.split("::", 1)[1] for c in ref if c.startswith(s + "::") and is_timing_case(c))
                    sr = run_suite(tmp, s, sd, case_skip=lat or None)
                    if sr.error and sr.error.startswith("timeout"):
                        continue
                    failed |= {c for c, ok in sr.results.items() if not ok and c in ref}
                    for c in lat:
                        one = run_suite(tmp, s, sd, case_filter=[c], timeout=CASE_TIMEOUT)
                        if one.error or one.results.get(s + "::" + c) is False:
                            failed.add(s + "::" + c)
                    timeouts.pop(s)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            kills[m.id] = failed
        if timeouts:
            suite_err[m.id] = timeouts
            if not failed:
                kills[m.id] = {"%s::<suite timeout>" % s for s in timeouts}

    # Survival and necessity. A listed equivalent mutant that survives is not a defect;
    # one that is killed means its written reason is stale, which fails the run.
    survivors = sorted(m.id for m in runnable if not kills[m.id] and m.id not in EQUIVALENT)
    equivalent = sorted(m.id for m in runnable if not kills[m.id] and m.id in EQUIVALENT)
    stale_equiv = sorted(m.id for m in runnable if kills[m.id] and m.id in EQUIVALENT)
    unknown_equiv = sorted(set(EQUIVALENT) - {m.id for m in mutants})
    universe = sorted(c for c in green | data_green if c.split("::", 1)[0] not in NECESSITY_OUT_OF_SCOPE)
    killers: Dict[str, Set[str]] = {c: set() for c in universe}
    for mid, ks in kills.items():
        for c in ks:
            if c in killers:
                killers[c].add(mid)
    case_class: Dict[str, str] = {}
    sole_of: Dict[str, List[str]] = {}
    for c in universe:
        ms = killers[c]
        if not ms:
            case_class[c] = "VACUOUS"
            continue
        sole = sorted(mid for mid in ms if kills[mid] == {c})
        sole_of[c] = sole
        case_class[c] = "NECESSARY" if sole else "REDUNDANT"
    vacuous = [c for c in universe if case_class[c] == "VACUOUS"]
    partial = bool(a.only or a.suites)
    survival_rc = 1 if (survivors or (stale_equiv and not partial) or (unknown_equiv and not partial)) else 0
    necessity_rc = 1 if (vacuous and not partial) else 0
    try:
        sandbox.check("end of run")
    except SandboxBreach as exc:
        print("SANDBOX BREACH " + str(exc))
        print("RESULT test_mutation_vacuity passed=0 failed=1 skipped=0")
        return 1
    print("SANDBOX real ~/.claude/state unchanged by the run (%d checks, %d markers)"
          % (sandbox.checks, len(sandbox.markers)), flush=True)
    wall = time.time() - t_start

    matrix = {
        "schema": "change-impact-mutation-matrix/v1",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "head": _git_head(),
        "jobs": a.jobs,
        "wall_seconds": round(wall, 1),
        "partial_run": partial,
        "sandbox": {"real_state_dirs": REAL_STATE, "checks": sandbox.checks, "unchanged": True},
        "baseline": {"green": len(green), "data_green": len(data_green), "red_excluded": red, "red_reasons": red_reasons,
                     "necessity_out_of_scope": NECESSITY_OUT_OF_SCOPE,
                     "suite_errors": base_err},
        "mutants": {
            m.id: {"group": m.group, "desc": m.desc, "ref": m.ref, "timing": m.timing,
                   "status": ("BLOCKED" if m.id in blocked else ("SURVIVED" if m.id in survivors else
                                                                  ("EQUIVALENT" if m.id in equivalent else "killed"))),
                   "equivalent_reason": EQUIVALENT.get(m.id),
                   "blocked_missing": blocked.get(m.id),
                   "kills": sorted(kills.get(m.id, ())),
                   "suite_errors": suite_err.get(m.id, {}),
                   "latency_kills_not_confirmed": sorted(confirmed_drops.get(m.id, []))}
            for m in mutants},
        "cases": {c: {"class": case_class[c], "killed_by": sorted(killers[c]), "sole_killer_of": sole_of.get(c, [])}
                  for c in universe},
        "survival": {"exit": survival_rc, "survivors": survivors, "equivalent": {e: EQUIVALENT[e] for e in equivalent},
                     "equivalent_but_killed": stale_equiv, "equivalent_unknown_ids": unknown_equiv},
        "unreferenced_catalogue_names": unreferenced_names(),
        "unreferenced_predicates": unreferenced_predicates(),
        "necessity": {"exit": necessity_rc, "vacuous": vacuous,
                      "redundant": sum(1 for c in universe if case_class[c] == "REDUNDANT"),
                      "necessary": sum(1 for c in universe if case_class[c] == "NECESSARY")},
    }
    with open(os.path.join(out_dir, "matrix.json"), "w") as fh:
        json.dump(matrix, fh, indent=1, sort_keys=True)
    os.chmod(os.path.join(out_dir, "matrix.json"), 0o600)
    summary = render_summary(matrix, mutants, blocked)
    with open(os.path.join(out_dir, "summary.md"), "w") as fh:
        fh.write(summary)
    os.chmod(os.path.join(out_dir, "summary.md"), 0o600)

    print("SURVIVAL exit=%d survivors=%d%s" % (survival_rc, len(survivors),
                                              (": " + ", ".join(survivors)) if survivors else ""))
    print("EQUIVALENT %d (written reasons in matrix.json)%s" % (
        len(equivalent), "; listed but KILLED (stale reason): " + ", ".join(stale_equiv) if stale_equiv else ""))
    if unknown_equiv and not partial:
        print("EQUIVALENT ids that are not mutants: " + ", ".join(unknown_equiv))
    print("NECESSITY exit=%d vacuous=%d redundant=%d necessary=%d%s" % (
        necessity_rc, len(vacuous), matrix["necessity"]["redundant"], matrix["necessity"]["necessary"],
        " (partial run: necessity not judged)" if partial else ""))
    for c in vacuous[:200]:
        print("VACUOUS " + c)
    if blocked:
        print("BLOCKED %d shell mutants (script absent): %s" % (len(blocked), ", ".join(sorted(blocked))))
    print("MATRIX %s" % os.path.join(out_dir, "matrix.json"))
    print("WALL %.1fs" % wall)
    failed_n = len(survivors) + (len(vacuous) if not partial else 0)
    print("RESULT test_mutation_vacuity passed=%d failed=%d skipped=0" % (len(runnable) - len(survivors), failed_n))
    return 1 if (survival_rc or necessity_rc) else 0


def _git_head() -> str:
    try:
        return subprocess.run(["/usr/bin/git", "-C", REPO_ROOT, "rev-parse", "--short", "HEAD"], capture_output=True,
                              text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "?"


def render_summary(mx: dict, mutants: List[Mutant], blocked: Dict[str, str]) -> str:
    L = ["# Change-impact mutation-vacuity run", "",
         "- Generated: %s at HEAD `%s`, %d jobs, wall %.1f s" % (mx["generated_at"], mx["head"], mx["jobs"],
                                                               mx["wall_seconds"]),
         "- Baseline green cases: %d (data in-process: %d); excluded baseline-red: %d" % (
             mx["baseline"]["green"], mx["baseline"]["data_green"], len(mx["baseline"]["red_excluded"])),
         "- **SURVIVAL exit %d** — survivors: %s" % (mx["survival"]["exit"],
                                                    ", ".join(mx["survival"]["survivors"]) or "none"),
         "- **NECESSITY exit %d** — vacuous %d, redundant %d, necessary %d" % (
             mx["necessity"]["exit"], len(mx["necessity"]["vacuous"]), mx["necessity"]["redundant"],
             mx["necessity"]["necessary"]), ""]
    by_group: Dict[str, int] = {}
    for m in mutants:
        by_group[m.group] = by_group.get(m.group, 0) + 1
    L.append("Mutants: " + ", ".join("%s %d" % (g, n) for g, n in sorted(by_group.items())) +
             " (blocked %d)" % len(blocked))
    L += ["", "## Mutants", "", "| Mutant | Group | Status | Kills | Description |", "|---|---|---|---|---|"]
    for m in mutants:
        e = mx["mutants"][m.id]
        L.append("| %s | %s | %s | %d | %s |" % (m.id, m.group, e["status"], len(e["kills"]),
                                               m.desc.replace("|", "\\|")))
    if mx["necessity"]["vacuous"]:
        L += ["", "## Vacuous cases", ""] + ["- `%s`" % c for c in mx["necessity"]["vacuous"]]
    if mx["baseline"]["red_excluded"]:
        L += ["", "## Baseline-red cases (excluded; T15 pending)", ""] + \
            ["- `%s`" % c for c in mx["baseline"]["red_excluded"]]
    if blocked:
        L += ["", "## Blocked shell mutants", ""] + ["- %s: `%s` does not exist yet" % (k, v)
                                                     for k, v in sorted(blocked.items())]
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    sys.exit(main())
