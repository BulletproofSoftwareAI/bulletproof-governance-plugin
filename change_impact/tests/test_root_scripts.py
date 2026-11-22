"""T15 / R4-T4: static and dynamic checks of the two root scripts.

Spec: §11.0 (C-2 header, absolute binaries, -I, no `python3 -`), §16 C-1/H-2, §16b R4-NA,
R4-NC, R4-H1, R4-NB (SAFEIO byte-compare), §18 R4-3 and N-I-M, §19 (managed settings,
launcher pin, shared VALIDATOR, test interface §19.5).

The installer and ctl do not exist yet. Cases that need them fail with
"installer/ctl not implemented: …". The `scanner_*` cases run every static checker on
synthetic good and bad scripts, so each checker is shown to work before the real
scripts exist.
"""
from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import List

from _harness import PY, SOURCE_DIR, check, eq, main
import _host as H
import _root_scripts as RS

SMOKE_NAMES = ["read_tool", "benign_bash", "high_deny", "ledger_cli_passes_gate", "ledger_add", "retry_allowed",
               "stop_block", "stop_once", "session_start_lists", "session_start_quiet", "multi_target_deny"]


# ---------------------------------------------------------------------------
# Static checkers: each returns a list of violations (empty = pass)
# ---------------------------------------------------------------------------


def chk_header(text: str) -> List[str]:
    lines = text.split("\n")
    out = []
    for i, want in enumerate(RS.HEADER):
        got = lines[i] if i < len(lines) else "<eof>"
        if got != want:
            out.append("header line %d: expected %r, got %r" % (i + 1, want, got))
    return out


def chk_absolute(text: str) -> List[str]:
    view, _ = RS.shell_view(text, blank_dq=True)
    fns = set(RS.defined_functions(view))
    out = []
    for ln, seg in RS.segments(view):
        w = RS.first_word(seg)
        if re.match(r"^[a-z][a-z0-9_.+-]*$", w) and w not in RS.BUILTINS and w not in fns:
            out.append("line %d: bare command word %r (use an absolute path)" % (ln, w))
        if w in ("eval", "source", ".", "command", "builtin"):
            out.append("line %d: %r is not allowed in a root script" % (ln, w))
    if re.search(r"(?m)^[^#\n]*<<(?!<)", view):
        out.append("heredoc found (Python is always $PY -c '...' or $PY <staged file>; no heredocs)")
    return out


def chk_python_isolated(text: str) -> List[str]:
    out = []
    for m in re.finditer(r"/usr/bin/python3(?![\w.])", text):
        rest = text[m.end():m.end() + 4]
        if not re.match(r"\s+-I\b", rest):
            ln = text.count("\n", 0, m.start()) + 1
            out.append("line %d: /usr/bin/python3 without -I" % ln)
    view, _ = RS.shell_view(text)
    for ln, seg in RS.segments(view):
        if re.search(r"(?<![/\w])python3?\b", seg) and "/usr/bin/python3" not in seg:
            out.append("line %d: python invoked without the absolute /usr/bin/python3 path" % ln)
    if 'PY="/usr/bin/python3 -I"' not in text:
        out.append('PY="/usr/bin/python3 -I" not defined')
    return out


def chk_no_python_stdin(text: str) -> List[str]:
    out = []
    view, _ = RS.shell_view(text)
    for ln, line in enumerate(view.split("\n"), 1):
        if re.search(r"python3(\s+-[A-Za-z]+)*\s+-(\s|$)", line) or re.search(r"\$\{?PY\}?\s+-(\s|$)", line):
            out.append("line %d: python reads its program from stdin (`python3 -`)" % ln)
        if re.search(r"\$\{?PY\}?\s+(?!-c\b)\S", line):
            out.append("line %d: $PY runs something other than -c '<code>' (root never runs a staged file)" % ln)
    return out


def chk_settings_managed(text: str) -> List[str]:
    out = []
    if 'SETTINGS="%s"' % RS.MANAGED not in text:
        out.append('SETTINGS="%s" not defined (§19.4)' % RS.MANAGED)
    if re.search(r"(?m)^\s*SETTINGS=.*\.claude/settings\.json", text):
        out.append("SETTINGS still points at ~/.claude/settings.json")
    _, unq = RS.shell_view(text)
    for ln, name in unq:
        if name in ("SETTINGS", "BACKUP"):
            out.append("line %d: $%s used outside double quotes (the path contains a space)" % (ln, name))
    return out


def _uses_U(seg: str) -> bool:
    return re.search(r"\$\{?U\b", seg) is not None


def chk_r4na(text: str) -> List[str]:
    view, _ = RS.shell_view(text)
    out = []
    for ln, line in enumerate(view.split("\n"), 1):
        if re.search(r"(?<![<0-9&])>{1,2}\s*\"?\$\{?U\b", line) or re.search(r"\btee\b[^|;]*\$\{?U\b", line):
            out.append("line %d: redirect or tee into $U (root would write into an agent-owned dir)" % ln)
    for ln, seg in RS.segments(view):
        if not _uses_U(seg):
            continue
        rest = RS.strip_assignments(seg)
        if not rest:
            continue  # pure assignment, e.g. U=$(…) whose command part is its own segment
        w = RS.first_word(seg)
        if w in ("[", "[[", "test", "echo", "printf", "local", "trap", "export"):
            continue
        if not rest.startswith("/usr/bin/sudo -u %s " % H.USER):
            out.append("line %d: $U used by a root-context command: %s" % (ln, seg[:120]))
    return out


def chk_r4nc_static(text: str) -> List[str]:
    view, _ = RS.shell_view(text)
    out = []
    hits = 0
    for ln, seg in RS.segments(view):
        if "build_settings_candidate.py" in seg:
            hits += 1
            want = RS.ASUSER + ' /usr/bin/python3 -I "$R/build_settings_candidate.py"'
            if not RS.strip_assignments(seg).startswith(want):
                out.append("line %d: build_settings_candidate.py not run exactly as `%s …`" % (ln, want))
            if re.search(r"\$\{?PY\b", seg):
                out.append("line %d: build_settings_candidate.py run through $PY (root)" % ln)
    if not hits:
        out.append("no build_settings_candidate.py invocation found (§11.2 step 5)")
    return out


def chk_r4h1(text: str) -> List[str]:
    view, _ = RS.shell_view(text)
    out = []
    seen = {"smoke": 0, "build": 0}
    for ln, seg in RS.segments(view):
        s = RS.strip_assignments(seg)
        is_smoke = "smoke.py" in s
        is_build = "build_settings_candidate.py" in s
        runs_py_file = re.search(r'/usr/bin/python3 -I\s+"?\$\{?(R|GOV|U|S)\b', s) is not None
        runs_sh = re.search(r"(^|\s)/bin/sh\s+-c\b", s) is not None
        if is_smoke:
            seen["smoke"] += 1
        if is_build:
            seen["build"] += 1
        if is_smoke or is_build or runs_py_file or runs_sh:
            # Spec step 6 places CHANGE_IMPACT_TEST_HOME="$U" between the prefix and python.
            if not re.match(re.escape(RS.ASUSER) + r'( [A-Z_]+=("[^"]*"|[^\s"]+))* (/usr/bin/python3 -I|/bin/sh -c) ', s):
                out.append("line %d: not prefixed exactly by the R4-H1 account prefix: %s" % (ln, s[:140]))
        if re.match(r"/usr/bin/git\b", s):
            out.append("line %d: git called directly; use \"${G[@]}\" (R4-H1, R4-3)" % ln)
    if seen["smoke"] < 2:
        out.append("expected the step 6 and step 10(d) smoke invocations, found %d" % seen["smoke"])
    if not seen["build"]:
        out.append("no build invocation found")
    return out


def chk_g_array(text: str) -> List[str]:
    view, _ = RS.shell_view(text)
    out = []
    want = "G=(" + RS.ASUSER + ' /usr/bin/git -C "$REPO" --no-replace-objects -c core.fsmonitor= -c core.hooksPath=/dev/null)'
    defs = re.findall(r"(?m)^\s*G=.*$", view)
    if len(defs) != 1:
        out.append("expected exactly one G= definition, found %d" % len(defs))
    elif defs[0].strip() != want:
        out.append("G is not the R4-3 bash array %r: %r" % (want, defs[0].strip()))
    for m in re.finditer(r"\$G\b|\$\{G\}|\$\{G\[\*\]\}|(?<!\")\$\{G\[@\]\}", view):
        ln = view.count("\n", 0, m.start()) + 1
        out.append("line %d: G used other than as \"${G[@]}\"" % ln)
    if '"${G[@]}" cat-file' not in view:
        out.append('no "${G[@]}" cat-file call (§11.2 step 3)')
    return out


def chk_10d(text: str) -> List[str]:
    view, _ = RS.shell_view(text)
    segs = [s for _, s in RS.segments(view) if "--installed-subset" in s]
    if len(segs) != 1:
        return ["expected one --installed-subset smoke invocation, found %d" % len(segs)]
    s = RS.strip_assignments(segs[0])
    out = []
    want = RS.ASUSER + ' /usr/bin/python3 -I "$R/smoke.py" --gov "$GOV" --installed-subset'
    if not s.startswith(want):
        out.append("10(d) is not `%s …` (N-I: smoke runs from the root-owned $R copy): %s" % (want, s[:160]))
    if '--commands-from "$R/settings.candidate.json"' not in s:
        out.append("10(d) lacks --commands-from \"$R/settings.candidate.json\" (§19.6)")
    if re.search(r"\$\{?U\b", s):
        out.append("10(d) references $U")
    return out


def _exiting_functions(view: str) -> List[str]:
    """Names of shell functions whose body contains `exit <non-zero>` (comment-stripped view)."""
    names = []
    for m in re.finditer(r"(?m)^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\)\s*\{([^\n]*)\}\s*$|"
                         r"^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\)\s*\{\s*\n([\s\S]*?)^\s*\}", view):
        name = m.group(1) or m.group(3)
        body = m.group(2) if m.group(1) else m.group(4)
        if body is not None and re.search(r"\bexit\s+[1-9]\d*\b", body):
            names.append(name)
    return names


def _fail_re(view: str) -> str:
    """Regex for a branch that terminates with a non-zero exit."""
    alts = [r"exit\s+[1-9]\d*\b", r"\{[^}\n]*\bexit\s+[1-9]\d*\b[^}\n]*\}"]
    alts += [re.escape(f) + r"\b" for f in _exiting_functions(view)]
    return "(?:" + "|".join(alts) + ")"


def _refuses_when(view: str, lhs: str, rhs: str, eq_ops: str, ne_ops: str) -> bool:
    """True if `[ lhs OP rhs ]` refuses (exits non-zero) on the condition named by eq_ops.

    Accepted forms (either operand order, [ or [[):
      [ L <eq> R ] && FAIL      [ L <ne> R ] || FAIL      if [ L <eq> R ]; then FAIL
    """
    F = _fail_re(view)
    def test(ops):
        pairs = [(lhs, rhs), (rhs, lhs)]
        return "(?:" + "|".join(r"\[\[?\s+%s\s+(?:%s)\s+%s\s+\]\]?" % (a, ops, b) for a, b in pairs) + ")"
    pats = [test(eq_ops) + r"\s*&&\s*" + F,
            test(ne_ops) + r"\s*\|\|\s*" + F,
            # the then-branch may print a reason first (up to two simple statements)
            r"\bif\s+" + test(eq_ops) + r"\s*;?\s*then\s+(?:[^;\n]*[;\n]\s*){0,2}" + F]
    return any(re.search(p, view) for p in pats)


def chk_launcher_pin(text: str) -> List[str]:
    """§19.3 / Gemini 4a-5: comment-stripped; the computed hash must be COMPARED and a mismatch must exit."""
    view, _ = RS.shell_view(text)
    out = []
    if not re.search(r'(?m)^\s*RUNNER=("\$LIB/verified_run\.py"|/usr/local/governance-lib/verified_run\.py|'
                     r'"/usr/local/governance-lib/verified_run\.py")\s*$', view):
        out.append("RUNNER constant for verified_run.py missing (§19.3)")
    if not re.search(r'(?m)^LAUNCHER_SHA256=("?)([0-9a-f]{64})?\1\s*$', view):
        out.append("LAUNCHER_SHA256= (empty until the V-7 remediation fills it, else 64 hex) missing (§19.3)")
    m = re.search(r'(?m)^\s*([A-Za-z_]\w*)=\$\(/usr/bin/shasum -a 256 "\$RUNNER"', view)
    if not m:
        out.append('no `X=$(/usr/bin/shasum -a 256 "$RUNNER" …)` hash computation (§19.3)')
        return out
    x = re.escape('"$%s"' % m.group(1))
    pin = re.escape('"$LAUNCHER_SHA256"')
    # "refuse when they differ": [ X = PIN ] || FAIL, [ X != PIN ] && FAIL, if [ X != PIN ]; then FAIL
    if not _refuses_when(view, x, pin, eq_ops=r"!=", ne_ops=r"==?"):
        out.append("the computed hash is not compared to LAUNCHER_SHA256 in a [ ] / if test whose mismatch branch "
                   "exits non-zero (§19.3, Gemini 4a-5)")
    if "does not match LAUNCHER_SHA256" not in view:
        out.append("refusal text `verified_run.py does not match LAUNCHER_SHA256 …` missing (§19.3)")
    return out


def chk_check_refuses_root(text: str) -> List[str]:
    """--check must refuse when uid IS 0 (polarity), checked in the comment-stripped view."""
    view, _ = RS.shell_view(text)
    lines = view.split("\n")
    idx = [i for i, l in enumerate(lines) if re.search(r"(^|\s)--check\)|\"--check\"", l)]
    if not idx:
        return ["no --check mode"]
    uidvars = re.findall(r'(?m)^\s*([A-Za-z_]\w*)=\$\(/usr/bin/id -u\)\s*$', view)
    uid = "(?:" + "|".join([re.escape('"$(/usr/bin/id -u)"')] + [re.escape('"$%s"' % v) for v in uidvars]) + ")"
    zero = r'"?0"?'
    for i in idx:
        window = "\n".join(lines[i:i + 25])
        if _refuses_when(window, uid, zero, eq_ops=r"==?|-eq", ne_ops=r"!=|-ne"):
            return []
    return ["--check does not refuse when uid is 0 (polarity) within its handler (§11.2, C-1, Gemini 4a-5)"]


ID_STUB = """#!/bin/bash
if [ "$#" -eq 1 ] && [ "$1" = "-u" ]; then echo 0; exit 0; fi
exec /usr/bin/id "$@"
"""


def dyn_check_refuses_root(path: str) -> List[str]:
    """Run a temp copy of the script with /usr/bin/id replaced by a stub that reports uid 0."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    d = tempfile.mkdtemp(prefix="ci-idstub-")
    try:
        stub = os.path.join(d, "id")
        with open(stub, "w") as fh:
            fh.write(ID_STUB)
        os.chmod(stub, 0o755)
        copy = os.path.join(d, os.path.basename(path))
        with open(copy, "w") as fh:
            fh.write(text.replace("/usr/bin/id", stub))
        r = subprocess.run(["/bin/bash", copy, "--check"], capture_output=True, text=True, timeout=120,
                           env={"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")}, cwd="/")
        out = []
        if r.returncode == 0:
            out.append("--check exited 0 while id reported uid 0")
        if "STAGED" in r.stdout:
            out.append("--check reached staging while id reported uid 0")
        if not re.search(r"(?i)root|uid 0", r.stdout + r.stderr):
            out.append("the uid-0 refusal does not say why: %r" % (r.stdout + r.stderr)[-300:])
        return out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def static_all(text: str, kind: str) -> List[str]:
    out = chk_header(text) + chk_absolute(text) + chk_python_isolated(text) + chk_no_python_stdin(text) \
        + chk_settings_managed(text)
    if kind == "installer":
        out += chk_r4na(text) + chk_r4nc_static(text) + chk_r4h1(text) + chk_g_array(text) + chk_10d(text) \
            + chk_launcher_pin(text) + chk_check_refuses_root(text)
    return out


def _report(violations: List[str], what: str) -> None:
    check(not violations, "%s: %d violation(s):\n  %s" % (what, len(violations), "\n  ".join(violations[:25])))


# ---------------------------------------------------------------------------
# Synthetic samples proving each checker (green now; they guard against vacuous checks)
# ---------------------------------------------------------------------------

GOOD = H.localize("\n".join(RS.HEADER) + r'''
REPO=/Users/alice/Code/plugins/governance-plugin
GOV=/Users/alice/.claude/scripts/governance
LIB=/usr/local/governance-lib
SETTINGS="/Library/Application Support/ClaudeCode/managed-settings.json"
BACKUP="$LIB/managed-settings.json.bak-change-impact"
RUNNER="$LIB/verified_run.py"
LAUNCHER_SHA256=
fail() { echo "INSTALL FAILED — reverted: $*" >&2; exit 1; }
case "${1:-}" in
  --check)
    [ "$(/usr/bin/id -u)" = "0" ] && { echo "--check refuses root" >&2; exit 1; }
    ;;
esac
got=$(/usr/bin/shasum -a 256 "$RUNNER" | /usr/bin/sed 's/ .*//')
[ "$got" = "$LAUNCHER_SHA256" ] || fail "verified_run.py does not match LAUNCHER_SHA256 (unset or sha256 mismatch)"
G=(/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/git -C "$REPO" --no-replace-objects -c core.fsmonitor= -c core.hooksPath=/dev/null)
S=$(/usr/bin/mktemp -d /private/var/tmp/change-impact-stage.XXXXXX)
R=$(/usr/bin/mktemp -d /private/var/tmp/change-impact-run.XXXXXX)
"${G[@]}" cat-file commit "$1" > "$S/obj.commit"
$PY -c 'import sys
print(sys.argv[1])  # python here
' "$SETTINGS"
U=$(/usr/bin/sudo -u alice /usr/bin/mktemp -d)
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/build_settings_candidate.py" --in "$R/settings.live.json" --out - > "$S/settings.candidate.json"
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin CHANGE_IMPACT_TEST_HOME="$U" /usr/bin/python3 -I "$R/smoke.py" --gov "$R" --full
/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/smoke.py" --gov "$GOV" --installed-subset --commands-from "$R/settings.candidate.json"
if [ -d "$U" ]; then echo "test home $U (as alice)"; fi
/bin/cp "$S/settings.candidate.json" "$R/settings.candidate.json"
''')


def _mut(text: str, old: str, new: str) -> str:
    check(old in text, "sample mutation anchor missing: %r" % old)
    return text.replace(old, new, 1)


def case_scanner_accepts_good_sample():
    _report(static_all(GOOD, "installer"), "synthetic good installer")


def case_scanner_m_c2_cd_removed():
    check(chk_header(_mut(GOOD, "\ncd /\n", "\n")), "M-C2: removing `cd /` must fail the header check")


def case_scanner_bare_word():
    check(chk_absolute(GOOD + "\ncp a b\n"), "bare `cp` must be flagged")
    check(chk_absolute(GOOD + "\nx=$(id -u)\n"), "bare `id` inside $( ) must be flagged")
    check(chk_absolute(GOOD + '\necho "$(id -u)"\n'), "bare `id` inside \"$( )\" must be flagged")
    check(not chk_absolute(GOOD + '\necho "usage (root): cp is fine in a message"\n'), "message text is not a command")
    check(chk_absolute(GOOD + "\n$PY - <<'EOF'\nprint(1)\nEOF\n"), "heredoc must be flagged")


def case_scanner_python_rules():
    check(chk_python_isolated(GOOD + "\n/usr/bin/python3 -c 'print(1)'\n"), "python3 without -I must fail")
    check(chk_python_isolated(GOOD + "\npython3 -I x.py\n"), "relative python3 must fail")
    check(chk_no_python_stdin(GOOD + "\n/usr/bin/python3 -I - < x\n"), "python3 - must fail")
    check(chk_no_python_stdin(GOOD + '\n$PY "$R/smoke.py"\n'), "$PY running a staged file must fail")


def case_scanner_settings_rules():
    check(chk_settings_managed(GOOD + '\n/bin/cp $SETTINGS "$R/x"\n'), "unquoted $SETTINGS must fail")
    check(chk_settings_managed(_mut(GOOD, 'SETTINGS="/Library/Application Support/ClaudeCode/managed-settings.json"',
                                    H.localize("SETTINGS=/Users/alice/.claude/settings.json"))), "old SETTINGS must fail")


def case_scanner_m_na():
    bad = GOOD + '\n/bin/cp "$R"/*.py "$U"/\n'
    check(chk_r4na(bad), "M-NA: root cp into $U must fail")
    check(chk_r4na(GOOD + '\n/bin/echo x > "$U/f"\n'), "root redirect into $U must fail")
    check(chk_r4na(GOOD + H.localize('\n/usr/bin/sudo -u alice /bin/echo x > "$U/f"\n')),
          "redirect is done by the root shell even on a sudo line")


def case_scanner_m_nc_a():
    bad = GOOD.replace(H.localize('/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin '
                                  '/usr/bin/python3 -I "$R/build_settings_candidate.py"'),
                       '/usr/bin/python3 -I "$R/build_settings_candidate.py"')
    check(chk_r4nc_static(bad), "M-NC-a: build run as root must fail")


def case_scanner_m_h1():
    bad = GOOD.replace(H.localize('/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin '
                                  '/usr/bin/python3 -I "$R/smoke.py" --gov "$GOV"'),
                       '/usr/bin/python3 -I "$R/smoke.py" --gov "$GOV"')
    check(chk_r4h1(bad), "M-H1: 10(d) without the account prefix must fail")
    check(chk_r4h1(GOOD + '\n/usr/bin/git -C "$REPO" status\n'), "direct git must fail")


def case_scanner_m_r43():
    bad = re.sub(r"(?m)^G=\((.*)\)$", lambda m: "G='" + m.group(1) + "'", GOOD)
    bad = bad.replace('"${G[@]}" cat-file', "$G cat-file")
    check(chk_g_array(bad), "M-R43: G as a string must fail")


def case_scanner_m_ni():
    check(chk_10d(GOOD.replace('"$R/smoke.py" --gov "$GOV" --installed-subset',
                               '"$U/smoke.py" --gov "$GOV" --installed-subset')), "M-NI: 10(d) from $U must fail")


PIN_LINE = '[ "$got" = "$LAUNCHER_SHA256" ] || fail "verified_run.py does not match LAUNCHER_SHA256 (unset or sha256 mismatch)"'
CHECK_LINE = '[ "$(/usr/bin/id -u)" = "0" ] && { echo "--check refuses root" >&2; exit 1; }'


def case_scanner_launcher_pin_not_vacuous():
    """[Gemini 4a-5] the pin must be a real comparison whose failing branch exits non-zero."""
    check(not chk_launcher_pin(GOOD), "good sample (empty pin, real comparison) must pass: %r" % chk_launcher_pin(GOOD))
    bad = {
        "comparison commented out": GOOD.replace(PIN_LINE, "# " + PIN_LINE),
        "comparison only warns": GOOD.replace(PIN_LINE, '[ "$got" = "$LAUNCHER_SHA256" ] || echo "warning"'),
        "wrong polarity": GOOD.replace(PIN_LINE, '[ "$got" != "$LAUNCHER_SHA256" ] || fail "mismatch"'),
        "compares another variable": GOOD.replace(PIN_LINE, '[ "$other" = "$LAUNCHER_SHA256" ] || fail "x"'),
        "fail() does not exit": GOOD.replace('fail() { echo "INSTALL FAILED — reverted: $*" >&2; exit 1; }',
                                             'fail() { echo "INSTALL FAILED — reverted: $*" >&2; }'),
        "hash not computed from $RUNNER": GOOD.replace('got=$(/usr/bin/shasum -a 256 "$RUNNER"',
                                                       'got=$(/usr/bin/shasum -a 256 "$OTHER"'),
        "pin in a comment only": GOOD.replace("LAUNCHER_SHA256=\n", "# LAUNCHER_SHA256=\n"),
        "pin not hex": GOOD.replace("LAUNCHER_SHA256=\n", "LAUNCHER_SHA256=deadbeef\n"),
    }
    for name, text in bad.items():
        check(chk_launcher_pin(text), "launcher-pin checker accepted: %s" % name)
    alt = GOOD.replace(PIN_LINE, 'if [ "$got" != "$LAUNCHER_SHA256" ]; then\n'
                                 '  echo "verified_run.py does not match LAUNCHER_SHA256" >&2\n  exit 3\nfi')
    check(not chk_launcher_pin(alt), "if/!=/then exit form must pass: %r" % chk_launcher_pin(alt))


def case_scanner_check_polarity():
    """[Gemini 4a-5] --check must refuse when uid IS 0, not when it is not."""
    check(not chk_check_refuses_root(GOOD), "good sample must pass")
    wrong = GOOD.replace(CHECK_LINE, '[ "$(/usr/bin/id -u)" != "0" ] && { echo "needs root" >&2; exit 1; }')
    check(chk_check_refuses_root(wrong), "wrong polarity (refuses non-root) must fail")
    commented = GOOD.replace(CHECK_LINE, "# " + CHECK_LINE)
    check(chk_check_refuses_root(commented), "commented-out refusal must fail")
    alt = GOOD.replace(CHECK_LINE, 'if [ "$(/usr/bin/id -u)" -eq 0 ]; then\n      exit 1\n    fi')
    check(not chk_check_refuses_root(alt), "if -eq 0 then exit form must pass: %r" % chk_check_refuses_root(alt))


RUNNABLE = "\n".join(RS.HEADER) + r'''
case "${1:-}" in
  --check)
    __GUARD__
    echo STAGED
    ;;
  *) echo "usage" >&2; exit 2 ;;
esac
'''


def case_scanner_check_refuses_root_dynamic():
    """The dynamic uid-0 probe kills a wrong-polarity script and passes a correct one."""
    d = tempfile.mkdtemp(prefix="ci-rs-")
    try:
        good = os.path.join(d, "good.sh")
        with open(good, "w") as fh:
            fh.write(RUNNABLE.replace("__GUARD__", CHECK_LINE))
        wrong = os.path.join(d, "wrong.sh")
        with open(wrong, "w") as fh:
            fh.write(RUNNABLE.replace("__GUARD__", '[ "$(/usr/bin/id -u)" != "0" ] && { echo "needs root" >&2; exit 1; }'))
        eq(dyn_check_refuses_root(good), [], "correct polarity")
        check(dyn_check_refuses_root(wrong), "wrong polarity must be caught by the uid-0 stub run")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_scanner_launcher_and_check():
    check(chk_launcher_pin(GOOD.replace("LAUNCHER_SHA256=", "XLAUNCHER=")), "missing pin must fail")
    check(chk_check_refuses_root(GOOD.replace('[ "$(/usr/bin/id -u)" = "0" ] && { echo "--check refuses root" >&2; exit 1; }',
                                              ":")), "missing uid-0 refusal must fail")


# ---------------------------------------------------------------------------
# The real scripts (red until R4-T5)
# ---------------------------------------------------------------------------


def case_installer_header():
    _report(chk_header(RS.require(RS.INSTALLER)), "installer C-2 header")


def case_ctl_header():
    _report(chk_header(RS.require(RS.CTL)), "ctl C-2 header")


def case_installer_absolute_paths():
    _report(chk_absolute(RS.require(RS.INSTALLER)), "installer absolute binaries")


def case_ctl_absolute_paths():
    _report(chk_absolute(RS.require(RS.CTL)), "ctl absolute binaries")


def case_installer_python_isolated():
    t = RS.require(RS.INSTALLER)
    _report(chk_python_isolated(t) + chk_no_python_stdin(t), "installer -I / no python3 -")


def case_ctl_python_isolated():
    t = RS.require(RS.CTL)
    _report(chk_python_isolated(t) + chk_no_python_stdin(t), "ctl -I / no python3 -")


def case_installer_settings_managed():
    _report(chk_settings_managed(RS.require(RS.INSTALLER)), "installer managed SETTINGS (§19.4)")


def case_ctl_settings_managed():
    _report(chk_settings_managed(RS.require(RS.CTL)), "ctl managed SETTINGS (§19.4)")


def case_r4na_static():
    _report(chk_r4na(RS.require(RS.INSTALLER)), "R4-NA static")


def case_r4nc_static():
    _report(chk_r4nc_static(RS.require(RS.INSTALLER)), "R4-NC static")


def case_r4h1_prefix():
    _report(chk_r4h1(RS.require(RS.INSTALLER)), "R4-H1 prefix")


def case_r43_g_array():
    _report(chk_g_array(RS.require(RS.INSTALLER)), "R4-3 G array")


def case_mni_10d_from_R():
    _report(chk_10d(RS.require(RS.INSTALLER)), "N-I 10(d)")


def case_launcher_pin():
    _report(chk_launcher_pin(RS.require(RS.INSTALLER)), "§19.3 launcher pin")


def case_launcher_pin_filled():
    """Revision 5.2 (§19.12): the pin is filled with the sha256 of the V-7 launcher (repo copy, which an
    installed /usr/local/governance-lib/verified_run.py must equal byte for byte)."""
    import hashlib
    m = re.search(r'(?m)^LAUNCHER_SHA256=([0-9a-f]{64})$', RS.require(RS.INSTALLER))
    check(m is not None, "LAUNCHER_SHA256 is not filled with 64 lower-case hex characters")
    with open(os.path.join(RS.REPO_ROOT, "scripts", "verified_run.py"), "rb") as fh:
        want = hashlib.sha256(fh.read()).hexdigest()
    eq(m.group(1), want, "LAUNCHER_SHA256 vs sha256(scripts/verified_run.py)")


def case_check_refuses_root_dynamic():
    RS.require(RS.INSTALLER)
    _report(dyn_check_refuses_root(RS.INSTALLER), "--check under a uid-0 id stub")


def case_check_refuses_root():
    _report(chk_check_refuses_root(RS.require(RS.INSTALLER)), "--check refuses uid 0")


def _imports(code: str):
    mods = set()
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mods.add((node.module or "").split(".")[0])
    return mods


def _installer_validator() -> str:
    return RS.extract_block(RS.require(RS.INSTALLER), "VALIDATOR", "installer")


def case_r4nc_validator_ast():
    mods = _imports(_installer_validator())
    check(mods <= {"json", "sys"}, "M-NC-b: VALIDATOR imports %s (allowed: json, sys)" % sorted(mods))


def case_validator_identical_to_builder():
    with open(RS.BUILDER, encoding="utf-8") as fh:
        b = RS.extract_block(fh.read(), "VALIDATOR", "build_settings_candidate.py")
    eq(_installer_validator(), b, "installer VALIDATOR must be byte-identical to build_settings_candidate.py's (§19.4)")


def _fixture():
    with open(RS.FIXTURE_MANAGED) as fh:
        return json.load(fh)


def _candidate(live):
    import build_settings_candidate as B
    return B.build(live)


def _run_block(block: str, args, timeout=30):
    return subprocess.run([PY, "-I", "-c", block] + list(args), capture_output=True, text=True,
                          timeout=timeout, cwd="/")


def case_r4nc_validator_behaviour():
    blk = _installer_validator()
    live = _fixture()
    d = tempfile.mkdtemp(prefix="ci-rs-")
    try:
        lp = os.path.join(d, "live.json")
        with open(lp, "w") as fh:
            json.dump(live, fh)

        def run(cand):
            cp = os.path.join(d, "cand.json")
            with open(cp, "w") as fh:
                json.dump(cand, fh)
            return _run_block(blk, [lp, cp])

        r = run(_candidate(live))
        eq((r.returncode, r.stdout.strip()), (0, "VALIDATOR PASS"), "accepts the real candidate")
        c = _candidate(live)
        c["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 99
        eq(run(c).returncode, 1, "rejects an extra edit to another hook (M-NC-c)")
        c = _candidate(live)
        for b in c["hooks"]["Stop"]:
            for h in b["hooks"]:
                h["command"] = h["command"].replace("/usr/bin/python3 -I ", "/usr/bin/python3 ")
        eq(run(c).returncode, 1, "rejects a missing -I")
        c = _candidate(live)
        c["hooks"]["PreToolUse"].append([b for b in c["hooks"]["PreToolUse"]
                                         if "change_impact_gate.py" in json.dumps(b)][0])
        eq(run(c).returncode, 1, "rejects two --pre entries")
        c = _candidate(live)
        c["env"]["CHANGE_IMPACT_GATE_MODE"] = "shadow"
        eq(run(c).returncode, 1, "rejects MODE = shadow")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_safeio_byte_identical():
    a = RS.extract_block(RS.require(RS.INSTALLER), "SAFEIO", "installer")
    b = RS.extract_block(RS.require(RS.CTL), "SAFEIO", "ctl")
    check(a.strip(), "SAFEIO block is empty")
    eq(a, b, "SAFEIO must be byte-identical in the installer and ctl (R4-NB)")


def case_revertfilter_identical_to_builder():
    with open(RS.BUILDER, encoding="utf-8") as fh:
        b = RS.extract_block(fh.read(), "REVERTFILTER", "build_settings_candidate.py")
    eq(RS.extract_block(RS.require(RS.CTL), "REVERTFILTER", "ctl"), b,
       "ctl REVERTFILTER must be byte-identical to build_settings_candidate.py's (Gemini 4a-4)")


def case_revertfilter_roundtrip():
    blk = RS.extract_block(RS.require(RS.CTL), "REVERTFILTER", "ctl")
    live = _fixture()
    d = tempfile.mkdtemp(prefix="ci-rs-")
    try:
        cp = os.path.join(d, "settings.json")
        with open(cp, "w") as fh:
            json.dump(_candidate(live), fh, indent=2)
        r = _run_block(blk, [cp])
        eq(r.returncode, 0, "REVERTFILTER rc (stderr %r)" % r.stderr[-300:])
        out = json.loads(r.stdout)
        eq(out, live, "revert filter output deep-equals the pre-install settings")
        check("change_impact_gate" not in r.stdout, "no gate references after revert")
    finally:
        shutil.rmtree(d, ignore_errors=True)


LIVE_MANAGED = RS.MANAGED


def _harden_status_counts(doc):
    """The same counts harden-hook-env.sh --status prints (clean-env form and launcher routing)."""
    cmds = [h.get("command", "") for v in doc.get("hooks", {}).values() for b in v for h in b.get("hooks", [])]
    guard = H.localize('case "$(/usr/bin/id -u)" in 501) ;; *) exit 0 ;; esac; exec /usr/bin/env -i ')
    gov = [c for c in cmds if "/.claude/scripts/governance/" in c]
    pins = sum(1 for v in (doc.get("env") or {}).values() if v == "")
    return (len(cmds), sum(c.startswith(guard) for c in cmds), len(gov),
            sum("/usr/local/governance-lib/verified_run.py" in c for c in gov), pins)


def case_revertfilter_roundtrip_live_copy():
    """T15: the ctl --revert filter, run as the user on a COPY of the live managed settings with an
    injected path, removes exactly the three gate hooks and the env key: the result deep-equals the
    pre-install copy (every hardened command and env pin intact). Also: the candidate keeps
    harden-hook-env.sh --status at 100% clean-env with every governance command via the launcher."""
    H.require_host_layer("revertfilter_roundtrip_live_copy")
    if not os.path.isfile(LIVE_MANAGED):
        from _harness import SkipCase
        raise SkipCase("no live managed settings at %s (counted as a failure on uid 501)" % LIVE_MANAGED)
    blk = RS.extract_block(RS.require(RS.CTL), "REVERTFILTER", "ctl")
    d = tempfile.mkdtemp(prefix="ci-rs-live-")
    try:
        live_copy = os.path.join(d, "live.json")
        shutil.copyfile(LIVE_MANAGED, live_copy)
        with open(live_copy) as fh:
            live = json.load(fh)
        import build_settings_candidate as B
        # [T18-FIX] state-independent: the live file may already carry the installed gate.
        # pre = the pre-install form; both a first install (from pre) and a re-install (from live).
        pre = B.strip(live)
        n0, clean0, gov0, via0, pins0 = _harden_status_counts(pre)
        eq((clean0, via0), (n0, gov0), "pre-install form is itself 100%% clean-env and launcher-routed")
        for label, src in (("first install", pre), ("re-install over the live file", live)):
            cand = _candidate(src)
            cp = os.path.join(d, "candidate.json")
            with open(cp, "w") as fh:
                json.dump(cand, fh, indent=2)
            n, clean, gov, via, pins = _harden_status_counts(cand)
            eq((n, clean, gov, via, pins), (n0 + 3, n0 + 3, gov0 + 3, gov0 + 3, pins0),
               "%s: candidate harden --status counts (commands, clean-env, governance, via launcher, empty pins)"
               % label)
            r = _run_block(blk, [cp])
            eq(r.returncode, 0, "%s: REVERTFILTER rc (stderr %r)" % (label, r.stderr[-300:]))
            eq(json.loads(r.stdout), pre, "%s: revert deep-equals the pre-install form" % label)
            check("change_impact_gate" not in r.stdout, "%s: no gate references after revert" % label)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _user_env():
    return {"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")}


def case_ctl_modes_refuse_non_root():
    RS.require(RS.CTL)
    if os.getuid() == 0:
        raise AssertionError("run the suite as %s, not root" % H.USER)
    for mode in ("--shadow", "--live", "--revert"):
        r = subprocess.run(["/bin/bash", RS.CTL, mode], capture_output=True, text=True, timeout=30,
                           env=_user_env(), cwd="/")
        check(r.returncode != 0, "%s as a non-root user must refuse (rc %d)" % (mode, r.returncode))
        check(re.search(r"(?i)root|sudo", r.stdout + r.stderr) is not None,
              "%s refusal names sudo/root: %r" % (mode, (r.stdout + r.stderr)[-300:]))


def _run_check(args, timeout=600, installer=None):
    return subprocess.run(["/bin/bash", installer or RS.INSTALLER, "--check"] + list(args), capture_output=True,
                          text=True, timeout=timeout, env=_user_env(), cwd="/")


def _temp_tree(d: str) -> str:
    repo = os.path.join(d, "repo")
    for rel in RS.manifest_paths():
        dst = os.path.join(repo, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        src = os.path.join(RS.REPO_ROOT, rel)
        if os.path.isfile(src):
            shutil.copyfile(src, dst)
        else:
            with open(dst, "w") as fh:
                fh.write("# fixture copy for the staging-refusal test\n")
    return repo


def case_staging_refuses_symlink():
    H.require_host_layer("staging_refuses_symlink")
    RS.require(RS.INSTALLER)
    d = tempfile.mkdtemp(prefix="ci-rs-")
    try:
        repo = _temp_tree(d)
        victim = os.path.join(repo, "change_impact", "impact_ledger.py")
        os.unlink(victim)
        os.symlink(os.path.join(SOURCE_DIR, "impact_ledger.py"), victim)
        r = _run_check(["--repo", repo])
        check(r.returncode != 0, "M-H2: --check must refuse a symlinked manifest file (rc 0)")
        check("symlink" in (r.stdout + r.stderr).lower(), "refusal names the symlink: %r" % (r.stdout + r.stderr)[-400:])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_staging_refuses_empty():
    H.require_host_layer("staging_refuses_empty")
    RS.require(RS.INSTALLER)
    d = tempfile.mkdtemp(prefix="ci-rs-")
    try:
        repo = _temp_tree(d)
        open(os.path.join(repo, "change_impact", "change_impact_gate.py"), "w").close()
        r = _run_check(["--repo", repo])
        check(r.returncode != 0, "--check must refuse an empty manifest file (rc 0)")
        check("empty" in (r.stdout + r.stderr).lower(), "refusal names the empty file: %r" % (r.stdout + r.stderr)[-400:])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_r4na_symlink_plant():
    H.require_host_layer("r4na_symlink_plant")
    RS.require(RS.INSTALLER)
    d = tempfile.mkdtemp(prefix="ci-rs-")
    try:
        u = os.path.join(d, "u")
        os.mkdir(u, 0o700)
        canary = os.path.join(d, "ci-canary-target")
        link = os.path.join(u, "change_impact_gate.py")
        os.symlink(canary, link)
        r = _run_check(["--u-dir", u])
        check("STAGED" in r.stdout, "the run must reach staging, or the plant proves nothing: %r"
              % (r.stdout + r.stderr)[-400:])
        check(not os.path.lexists(canary), "R4-NA: the planted symlink target was created or modified")
        eq(os.readlink(link), canary, "the planted symlink itself is untouched")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_check_mode_full_run():
    """Also [T18-FIX]: a --check run (its --full smoke included) leaves the real
    ~/.claude/state/impact-ledgers and change-impact-shadow without a single smoke or test row.
    Live sessions may write there concurrently, so the check is: no file added or changed during
    the run carries a smoke/test session id (test_test_isolation.MARKERS)."""
    H.require_host_layer("check_mode_full_run")
    import test_test_isolation as ISO
    RS.require(RS.INSTALLER)
    before = ISO.snapshot()
    r = _run_check([])
    eq(ISO.leaked(before, ISO.snapshot()), [], "--check wrote smoke/test state into the real ~/.claude/state")
    out = r.stdout + r.stderr
    eq(r.returncode, 0, "--check rc; tail: %r" % out[-600:])
    check("STAGED" in r.stdout and "VALIDATOR PASS" in r.stdout, "STAGED and VALIDATOR PASS lines")
    check(re.search(r"(?m)^(PASS|PENDING) launcher ", r.stdout) is not None, "launcher line")
    eq(len(re.findall(r"(?m)^PASS pyc ", r.stdout)), 4, "--check precompiles and verifies the 4 imported modules")
    check(re.search(r"(?m)^PASS pyc_probe ", r.stdout) is not None, "--check pyc probe (prefix pyc served)")
    missing = [n for n in SMOKE_NAMES if not re.search(r"(?m)^PASS %s\b" % re.escape(n), r.stdout)]
    check(not missing, "smoke tests not PASS: %s" % missing)


def case_check_by_relative_path():
    """--check invoked by a relative path (from the repo root and from scripts/) resolves its own repo,
    although the C-2 header does `cd /` before anything else runs (conductor finding on 2fac2bc)."""
    H.require_host_layer("check_by_relative_path")
    RS.require(RS.INSTALLER)
    scripts_dir = os.path.dirname(RS.INSTALLER)
    runs = [(os.path.dirname(scripts_dir), os.path.join(os.path.basename(scripts_dir), os.path.basename(RS.INSTALLER))),
            (scripts_dir, os.path.basename(RS.INSTALLER))]
    for cwd, rel in runs:
        r = subprocess.run(["/bin/bash", rel, "--check"], capture_output=True, text=True, timeout=600,
                           env=_user_env(), cwd=cwd)
        out = r.stdout + r.stderr
        eq(r.returncode, 0, "--check as `/bin/bash %s` from %s; tail: %r" % (rel, cwd, out[-500:]))
        check("CHECK PASSED" in r.stdout and "SMOKE 11/11 passed" in r.stdout, "relative run %s: %r" % (rel, out[-300:]))


# ---------------------------------------------------------------------------
# Departure 10 via the V-7b root-owned bytecode cache (spec §19.12)
# ---------------------------------------------------------------------------

PYC_MODULES = ["change_impact_classifier", "impact_ledger", "change_impact_fingerprint", "change_impact_probe",
               "stop_chain", "text_masking"]
PYC_GATE_OWNED = ["change_impact_classifier", "impact_ledger", "change_impact_fingerprint", "change_impact_probe"]
GOVERNANCE_PYCACHE = os.path.join(RS.REPO_ROOT, "scripts", "governance_pycache.py")


def _pycachebuild_block() -> str:
    return RS.extract_block(RS.require(RS.INSTALLER), "PYCACHEBUILD", "installer")


def case_pycachebuild_identical_to_shared_module():
    with open(GOVERNANCE_PYCACHE, encoding="utf-8") as fh:
        shared = RS.extract_block(fh.read(), "PYCACHEBUILD", "governance_pycache.py")
    eq(_pycachebuild_block(), shared, "installer PYCACHEBUILD must be byte-identical to scripts/governance_pycache.py")


def case_pycache_static():
    t = RS.require(RS.INSTALLER)
    view, _ = RS.shell_view(t)
    check(not re.search(r'/bin/rm\s+-rf\s+"\$GOV/__pycache__"', view),
          "the installer must not delete the shared root-owned __pycache__ (other guards keep pycs there)")
    check('"tree:$LIB/pycache"' in view, "V-7b precondition: the root-owned cache dir is checked")
    check('$PY -c "$PYCACHEBUILD_PY" build "$LIB/pycache" 0 0 "$GOV"' in view, "root-mode precompile into the V-7b cache")
    want = '$PY -c "$PYCACHEBUILD_PY" verify "$LIB/pycache" 0 ' + " ".join('"$GOV/%s.py"' % m for m in PYC_MODULES)
    check(want in view, "pyc VERIFY missing: %s" % want)
    check(RS.ASUSER + ' /usr/bin/python3 -I "$R/smoke.py" --pyc-probe "$GOV" --prefix "$LIB/pycache"' in view,
          "VERIFY pyc probe as the governed account through the root-owned prefix missing")
    ctl = RS.require(RS.CTL)
    check("PYCACHE:" in ctl, "ctl --status does not report PYCACHE")
    for m in PYC_GATE_OWNED:
        check(('"$LIB/pycache$GOV/%s".*.pyc' % m) in ctl, "ctl --revert does not remove the %s pycs" % m)
    for m in ("stop_chain", "text_masking"):
        check(("$GOV/%s\"" % m) not in ctl, "ctl --revert must keep the shared %s pycs" % m)


def _pyc_tree(d):
    for m in PYC_MODULES:
        src = os.path.join(SOURCE_DIR, m + ".py")
        if not os.path.isfile(src):
            src = os.path.join(H.GOV, m + ".py")
        shutil.copyfile(src, os.path.join(d, m + ".py"))


def _probe(d, prefix):
    return subprocess.run([PY, "-I", os.path.join(SOURCE_DIR, "smoke.py"), "--pyc-probe", d, "--prefix", prefix],
                          capture_output=True, text=True, timeout=300, env=_user_env(), cwd="/")


def case_pyc_probe_through_prefix():
    """The probe passes only when -s -X pycache_prefix=<prefix> serves the precompiled pyc."""
    H.require_host_layer("pyc_probe_through_prefix")
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-pyc-"))
    try:
        os.chmod(base, 0o755)
        d = os.path.join(base, "gov")
        os.mkdir(d)
        _pyc_tree(d)
        prefix = os.path.join(base, "pycache")
        r = _probe(d, prefix)
        eq(r.returncode, 1, "probe must FAIL (correctness, rc 1) without a built cache: %r" % r.stdout[-300:])
        b = subprocess.run([PY, "-I", GOVERNANCE_PYCACHE, "build", prefix, str(os.getuid()), str(os.getuid()), d],
                           capture_output=True, text=True, cwd="/")
        eq(b.returncode, 0, "build rc %r" % b.stdout)
        subprocess.run(["/bin/chmod", "-R", "a-w", prefix], check=True)
        try:
            r = _probe(d, prefix)
        finally:
            subprocess.run(["/bin/chmod", "-R", "u+w", prefix], check=True)
        # rc 3 = served correctly but the timing comparison lost to load (advisory since review F1).
        check(r.returncode in (0, 3), "probe rc: %r %r" % (r.stdout[-500:], r.stderr[-300:]))
        check(re.search(r"(?m)^PASS pyc_probe .* served from ", r.stdout) is not None, r.stdout[-300:])
        m = re.search(r"cached_ms=([\d.]+) uncached_ms=([\d.]+)", r.stdout)
        check(m is not None, r.stdout[-300:])
        if r.returncode == 0:
            check(float(m.group(1)) < float(m.group(2)), "import time drops: %r" % r.stdout)
        check(not os.path.exists(os.path.join(d, "__pycache__")), "nothing written next to the sources")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def case_check_from_bundle_clone():
    """Item 3 (the second workstation has no checkout): --check --repo <clone of a git bundle> --commit <sha> stages from
    verified git objects of the clone and passes. This is the path the operator uses on the second workstation."""
    H.require_host_layer("check_from_bundle_clone")
    RS.require(RS.INSTALLER)
    d = os.path.realpath(tempfile.mkdtemp(prefix="ci-bundle-"))
    try:
        env = {"PATH": "/usr/bin:/bin", "HOME": os.path.expanduser("~")}
        head = subprocess.run(["/usr/bin/git", "-C", RS.REPO_ROOT, "rev-parse", "HEAD"], capture_output=True,
                              text=True, env=env).stdout.strip()
        bundle = os.path.join(d, "t15.bundle")
        subprocess.run(["/usr/bin/git", "-C", RS.REPO_ROOT, "bundle", "create", bundle, "HEAD"], check=True,
                       capture_output=True, env=env)
        clone = os.path.join(d, "repo")
        subprocess.run(["/usr/bin/git", "clone", "-q", bundle, clone], check=True, capture_output=True, env=env)
        r = subprocess.run(["/bin/bash", RS.INSTALLER, "--check", "--repo", clone, "--commit", head],
                           capture_output=True, text=True, timeout=600, env=_user_env(), cwd="/")
        out = r.stdout + r.stderr
        eq(r.returncode, 0, "--check from a bundle clone; tail: %r" % out[-600:])
        check(len(re.findall(r"(?m)^OBJVERIFY PASS ", r.stdout)) == 6, "all six manifest blobs verified from git")
        check("CHECK PASSED" in r.stdout, out[-300:])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_launcher_pending_only_in_check():
    """V-7b ordering: until the operator runs the launcher upgrade, --check may report the predecessor launcher as
    PENDING; root mode has no such branch and refuses anything but LAUNCHER_SHA256."""
    t = RS.require(RS.INSTALLER)
    view, _ = RS.shell_view(t)
    m = re.search(r"(?m)^LAUNCHER_PREV_SHA256=([0-9a-f]{64})$", view)
    check(m is not None, "LAUNCHER_PREV_SHA256 (the V-7 launcher) missing")
    cur = re.search(r"(?m)^LAUNCHER_SHA256=([0-9a-f]{64})$", view)
    check(cur is not None and cur.group(1) != m.group(1), "previous and current launcher pins must differ")
    eq(view.count("$LAUNCHER_PREV_SHA256"), 1, "the predecessor pin is used exactly once")
    check('if [ "$MODE" = check ] && [ "$got" = "$LAUNCHER_PREV_SHA256" ]; then' in view,
          "the predecessor is accepted only under MODE=check")
    check(re.search(r'elif \[ "\$MODE" = check \]; then\s+echo "PENDING pycache', view) is not None,
          "a missing V-7b cache dir is PENDING only under MODE=check")


def case_shared_modules_precondition():
    """The gate imports stop_chain (Stop) and text_masking. Root mode refuses a host without them
    (the second workstation before its V-7b upgrade), because the Stop check would fail open. Only --check may
    borrow copies from --shared-dir, and the smoke always reads the run-dir copies."""
    t = RS.require(RS.INSTALLER)
    view, _ = RS.shell_view(t)
    check('$PY -c "$PATHCHECK_PY" "file:$GOV/stop_chain.py" "file:$GOV/text_masking.py"' in view,
          "shared-module precondition missing")
    check(re.search(r'elif \[ "\$MODE" = check \] && \[ -n "\$SHARED_DIR" \]; then\s+echo "PENDING shared', view)
          is not None, "--shared-dir is honoured only under MODE=check")
    check("fails open" in view, "the refusal says why (the Stop check fails open)")
    arms = view.split('  -*|"")', 1)
    check(len(arms) == 2 and "--shared-dir)" in arms[0] and "--shared-dir)" not in arms[1].split("esac", 1)[0],
          "--shared-dir is parsed only in the --check arm")
    check(RS.ASUSER + ' CHANGE_IMPACT_TEST_HOME="$U" /usr/bin/python3 -I "$R/smoke.py" --gov "$R" --full --shared-from "$R"'
          in view, "the pre-install smoke reads the shared modules staged in the run dir")
    check(re.search(r'for F in stop_chain\.py text_masking\.py; do\s+.*?\$PY -c "\$SAFEIO_PY\$COPY_PINNED_PY" '
                    r'"\$SHARED_SRC" "\$F" "\$SHARED_UID" "\$PIN" "\$R/\$F"', view, re.S) is not None,
          "shared modules staged into the run dir in both modes (pinned, CISO M1)")


def case_check_with_shared_dir():
    """--check --shared-dir DIR runs end to end; on a host that has the modules installed the
    installed ones win (PASS line) and DIR is not used."""
    H.require_host_layer("check_with_shared_dir")
    RS.require(RS.INSTALLER)
    d = os.path.realpath(tempfile.mkdtemp(prefix="ci-shared-"))
    try:
        for f in ("stop_chain.py", "text_masking.py"):
            shutil.copyfile(os.path.join(H.GOV, f), os.path.join(d, f))
        r = _run_check(["--shared-dir", d])
        out = r.stdout + r.stderr
        eq(r.returncode, 0, "--check --shared-dir; tail: %r" % out[-600:])
        check(re.search(r"(?m)^PASS shared modules ", r.stdout) is not None, out[-300:])
        check("SMOKE 11/11 passed" in r.stdout, out[-300:])
        r = _run_check(["--shared-dir", os.path.join(d, "absent")])
        check(r.returncode != 0 and "--shared-dir needs an existing directory" in r.stderr, "bad --shared-dir refused")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_smoke_full_requires_shared_from():
    # smoke --full refuses a CHANGE_IMPACT_TEST_HOME the invoking user does not own, and the
    # system temp dir is the user's only on macOS (a root-owned /tmp on Linux): use our own.
    d = os.path.realpath(tempfile.mkdtemp(prefix="ci-rs-"))
    try:
        r = subprocess.run([PY, "-I", os.path.join(SOURCE_DIR, "smoke.py"), "--gov", SOURCE_DIR, "--full",
                            "--shared-from", "/nonexistent-ci-shared"], capture_output=True, text=True, timeout=120,
                           cwd="/", env=dict(_user_env(), CHANGE_IMPACT_TEST_HOME=d))
    finally:
        shutil.rmtree(d, ignore_errors=True)
    check(r.returncode != 0 and "shared module /nonexistent-ci-shared/stop_chain.py is missing" in r.stdout,
          "smoke --full must read the shared modules from --shared-from: %r" % (r.stdout + r.stderr)[-300:])


def case_root_mode_accepts_repo_option():
    view, _ = RS.shell_view(RS.require(RS.INSTALLER))
    check("<REVIEWED_COMMIT> [--repo DIR]" in RS.require(RS.INSTALLER), "usage names the root-mode --repo option")
    check(re.search(r'COMMIT="\$1"\s+shift', view) is not None, "root arm shifts past the commit to parse --repo")


# ---------------------------------------------------------------------------
# Review of a25efb8 (CISO M1/L1, adversarial F1/F2/F6/F8/F9/F10, QA H-4/H-6/H-9)
# ---------------------------------------------------------------------------


def _shell_var(text, name):
    m = re.search(r"(?ms)^%s='\n(.*?)\n'$" % re.escape(name), text)
    check(m is not None, "%s=' ... ' block missing" % name)
    return m.group(1)


def _shell_fn(text, name):
    m = re.search(r"(?ms)^%s\(\) \{\n.*?^\}$" % re.escape(name), text)
    check(m is not None, "function %s missing" % name)
    return m.group(0)


def case_restore_previous_functional():
    """[F1] a failure after the first install write restores the state the run started from
    (settings from BACKUP, the previous gate files, ctl and sentinel), it never uninstalls."""
    t = RS.require(RS.INSTALLER)
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-restore-"))
    try:
        d = {k: os.path.join(base, k) for k in ("gov", "lib", "cs", "s")}
        for p in d.values():
            os.mkdir(p, 0o755)
        gate_files = ["change_impact_gate.py", "impact_ledger.py", "change_impact_classifier.py"]
        for f in gate_files:
            with open(os.path.join(d["gov"], f), "w") as fh:
                fh.write("new %s\n" % f)
        with open(os.path.join(d["s"], "prev.impact_ledger.py"), "w") as fh:
            fh.write("old ledger\n")
        with open(os.path.join(d["lib"], "change-impact-ctl.sh"), "w") as fh:
            fh.write("new ctl\n")
        with open(os.path.join(d["s"], "prev.sentinel"), "w") as fh:
            fh.write("shadow\n")
        settings = os.path.join(d["cs"], "managed-settings.json")
        backup = os.path.join(d["lib"], "managed-settings.json.bak-change-impact")
        with open(settings, "w") as fh:
            fh.write('{"candidate": true}\n')
        with open(backup, "w") as fh:
            fh.write('{"before": true}\n')
        for p in (settings, backup):
            os.chmod(p, 0o644)
        script = "\n".join([
            'PY="/usr/bin/python3 -I"',
            "SAFEIO_PY='\n%s\n'" % _shell_var(t, "SAFEIO_PY"),
            "COPY_PY='\n%s\n'" % _shell_var(t, "COPY_PY"),
            "SAFEOP_PY='\n%s\n'" % _shell_var(t, "SAFEOP_PY"),
            'GATE_FILES="%s"' % " ".join(gate_files),
            'GOV="%s"' % d["gov"], 'LIB="%s"' % d["lib"], 'SETTINGS="%s"' % settings, 'BACKUP="%s"' % backup,
            'SENTINEL="%s/change-impact-gate.mode"' % d["lib"], 'S="%s"' % d["s"],
            "OWN_UID=%d" % os.getuid(), "OWN_GID=%d" % os.getgid(),
            _shell_fn(t, "restore_previous"),
            "restore_previous",
            'echo "rc=$?"',
        ]) + "\n"
        r = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=60, cwd="/")
        check("rc=0" in r.stdout, "restore rc: %r %r" % (r.stdout, r.stderr))
        with open(settings) as fh:
            eq(fh.read(), '{"before": true}\n', "settings restored from BACKUP")
        with open(os.path.join(d["gov"], "impact_ledger.py")) as fh:
            eq(fh.read(), "old ledger\n", "previous gate file restored")
        check(not os.path.exists(os.path.join(d["gov"], "change_impact_gate.py")), "file new in this run removed")
        check(not os.path.exists(os.path.join(d["lib"], "change-impact-ctl.sh")), "ctl new in this run removed")
        with open(os.path.join(d["lib"], "change-impact-gate.mode")) as fh:
            eq(fh.read(), "shadow\n", "shadow sentinel restored")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def case_failure_restores_never_uninstalls():
    t = RS.require(RS.INSTALLER)
    view, _ = RS.shell_view(t)
    fail_fn = _shell_fn(view, "fail")
    check("restore_previous" in fail_fn, "fail() restores the snapshot")
    runs = [ln for ln in fail_fn.splitlines() if "--revert" in ln and not ln.strip().startswith("echo ")]
    check(not runs, "fail() must not uninstall a previously working gate (F1); --revert only in its "
                    "emergency instructions: %r" % runs)
    check('[ -e "$BACKUP" ] ||' not in view, "BACKUP is rewritten on every run (F9), not write-once")
    i_snap = view.find('"$R/settings.live.json" 0 "$BACKUP" 600 0 0')
    check(0 <= i_snap < view.find("CHANGED=1"), "the BACKUP snapshot is taken before the first install write")
    check('"$GOV/$F" 0 "$S/prev.$F" 600 0 0' in view, "previous gate files are snapshotted")


def _restore_tree(base, gate_files):
    d = {k: os.path.join(base, k) for k in ("gov", "lib", "cs", "s")}
    for q in d.values():
        os.mkdir(q, 0o755)
    for f in gate_files:
        with open(os.path.join(d["gov"], f), "w") as fh:
            fh.write("new %s\n" % f)
    with open(os.path.join(d["s"], "prev.impact_ledger.py"), "w") as fh:
        fh.write("old ledger\n")
    with open(os.path.join(d["lib"], "change-impact-ctl.sh"), "w") as fh:
        fh.write("new ctl\n")
    with open(os.path.join(d["s"], "prev.sentinel"), "w") as fh:
        fh.write("shadow\n")
    settings = os.path.join(d["cs"], "managed-settings.json")
    backup = os.path.join(d["lib"], "managed-settings.json.bak-change-impact")
    with open(settings, "w") as fh:
        fh.write('{"candidate": true}\n')
    with open(backup, "w") as fh:
        fh.write('{"before": true}\n')
    for q in (settings, backup):
        os.chmod(q, 0o644)
    log = os.path.join(base, "ops.log")
    wrapper = os.path.join(base, "pylog.sh")
    with open(wrapper, "w") as fh:
        fh.write('#!/bin/bash\ncode=$2; shift 2\nprintf "%%s\\n" "$*" >> "%s"\n'
                 'exec /usr/bin/python3 -I -c "$code" "$@"\n' % log)
    return d, settings, backup, log, wrapper


def _restore_script(t, d, settings, backup, wrapper, gate_files, tail):
    return "\n".join([
        'PY="/bin/bash %s"' % wrapper,
        "SAFEIO_PY='\n%s\n'" % _shell_var(t, "SAFEIO_PY"),
        "COPY_PY='\n%s\n'" % _shell_var(t, "COPY_PY"),
        "SAFEOP_PY='\n%s\n'" % _shell_var(t, "SAFEOP_PY"),
        'GATE_FILES="%s"' % " ".join(gate_files),
        'GOV="%s"' % d["gov"], 'LIB="%s"' % d["lib"], 'SETTINGS="%s"' % settings, 'BACKUP="%s"' % backup,
        'SENTINEL="%s/change-impact-gate.mode"' % d["lib"], 'S="%s"' % d["s"],
        "OWN_UID=%d" % os.getuid(), "OWN_GID=%d" % os.getgid(),
        _shell_fn(t, "restore_previous"),
    ] + tail) + "\n"


def case_restore_order_files_then_settings_then_removals():
    """[Adversarial N2, review of 3d59a5b] previous files go back BEFORE the settings; files new in
    this run are removed only AFTER the settings are back (their hooks are gone first)."""
    t = RS.require(RS.INSTALLER)
    gate_files = ["change_impact_gate.py", "impact_ledger.py", "change_impact_classifier.py"]
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-order-"))
    try:
        d, settings, backup, log, wrapper = _restore_tree(base, gate_files)
        r = subprocess.run(["/bin/bash", "-c", _restore_script(t, d, settings, backup, wrapper, gate_files,
                                                               ["restore_previous", 'echo "rc=$?"'])],
                           capture_output=True, text=True, timeout=60, cwd="/")
        check("rc=0" in r.stdout, "restore rc: %r %r" % (r.stdout, r.stderr))
        with open(log) as fh:
            ops = fh.read().splitlines()
        i_settings = [i for i, o in enumerate(ops) if o.startswith(backup + " ")]
        check(len(i_settings) == 1, "one settings restore: %r" % ops)
        i_set = i_settings[0]
        for want in ("prev.impact_ledger.py", "prev.sentinel"):
            i = [k for k, o in enumerate(ops) if want in o]
            check(i and i[0] < i_set, "%s restored before the settings: %r" % (want, ops))
        for gone in ("change_impact_gate.py", "change-impact-ctl.sh"):
            i = [k for k, o in enumerate(ops) if o.startswith("unlink ") and gone in o]
            check(i and i[0] > i_set, "%s removed after the settings: %r" % (gone, ops))
        check(not any(o.startswith("/bin/rm") for o in ops), "no path-based rm")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def case_restore_stops_when_settings_restore_fails():
    """[Adversarial N2] a failed settings restore stops the restore (rc 2): the files new in this
    run stay, so the hooks still registered keep working; fail() prints emergency instructions."""
    t = RS.require(RS.INSTALLER)
    gate_files = ["change_impact_gate.py", "impact_ledger.py", "change_impact_classifier.py"]
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-stop-"))
    try:
        d, settings, backup, log, wrapper = _restore_tree(base, gate_files)
        os.chmod(backup, 0o664)
        r = subprocess.run(["/bin/bash", "-c", _restore_script(t, d, settings, backup, wrapper, gate_files,
                                                               ["restore_previous", 'echo "rc=$?"'])],
                           capture_output=True, text=True, timeout=60, cwd="/")
        check("rc=2" in r.stdout, "settings failure returns 2: %r %r" % (r.stdout, r.stderr))
        with open(settings) as fh:
            eq(fh.read(), '{"candidate": true}\n', "settings untouched")
        check(os.path.exists(os.path.join(d["gov"], "change_impact_gate.py")), "new gate file kept")
        check(os.path.exists(os.path.join(d["lib"], "change-impact-ctl.sh")), "new ctl kept")
        with open(os.path.join(d["gov"], "impact_ledger.py")) as fh:
            eq(fh.read(), "old ledger\n", "previous file was restored before the settings step")
    finally:
        shutil.rmtree(base, ignore_errors=True)
    view, _ = RS.shell_view(t)
    fail_fn = _shell_fn(t, "fail")
    check("EMERGENCY" in fail_fn and "--shadow" in fail_fn and "--revert" in fail_fn,
          "fail() prints emergency instructions when the restore stopped")


def case_restore_stops_before_settings_when_a_file_copy_fails():
    """Adversarial N2 (review of 3a9459f): a previous file that cannot be put back stops the
    restore BEFORE the settings (rc 3); temp files are swept in every dir the installer writes
    (N1); fail() never says "restored" when the restore stopped or was incomplete."""
    t = RS.require(RS.INSTALLER)
    gate_files = ["change_impact_gate.py", "impact_ledger.py", "change_impact_classifier.py"]
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-stop3-"))
    try:
        d, settings, backup, log, wrapper = _restore_tree(base, gate_files)
        os.chmod(os.path.join(d["s"], "prev.impact_ledger.py"), 0o664)
        for k in ("gov", "lib", "cs"):
            with open(os.path.join(d[k], ".ci-install.0011223344556677"), "w") as fh:
                fh.write("x")
        r = subprocess.run(["/bin/bash", "-c", _restore_script(t, d, settings, backup, wrapper, gate_files,
                                                               ["restore_previous", 'echo "rc=$?"'])],
                           capture_output=True, text=True, timeout=60, cwd="/")
        check("rc=3" in r.stdout, "a failed file copy returns 3: %r %r" % (r.stdout, r.stderr))
        with open(settings) as fh:
            eq(fh.read(), '{"candidate": true}\n', "settings not restored after a failed file copy")
        check(os.path.exists(os.path.join(d["gov"], "change_impact_gate.py")), "nothing removed")
        os.chmod(os.path.join(d["s"], "prev.impact_ledger.py"), 0o644)
        r = subprocess.run(["/bin/bash", "-c", _restore_script(t, d, settings, backup, wrapper, gate_files,
                                                               ["restore_previous", 'echo "rc=$?"'])],
                           capture_output=True, text=True, timeout=60, cwd="/")
        check("rc=0" in r.stdout, r.stdout + r.stderr)
        for k in ("gov", "lib", "cs"):
            check(not os.path.exists(os.path.join(d[k], ".ci-install.0011223344556677")), "swept in %s" % k)
    finally:
        shutil.rmtree(base, ignore_errors=True)
    for rrc, want in (("2", "INSTALL FAILED — EMERGENCY"), ("3", "INSTALL FAILED — EMERGENCY"),
                      ("1", "INSTALL FAILED — RESTORE INCOMPLETE"), ("0", "INSTALL FAILED — previous state restored")):
        sh = "\n".join(['LIB=/x; BACKUP=/x/b; CHANGED=1; RESTORING=0; DONE=0; R=; S=; U=; U_OWNED=0',
                        "restore_previous() { return %s; }" % rrc, _shell_fn(t, "fail"), 'fail "boom"']) + "\n"
        r = subprocess.run(["/bin/bash", "-c", sh], capture_output=True, text=True, timeout=30, cwd="/")
        check(want in r.stderr, "rc %s: %r" % (rrc, r.stderr))
        if rrc != "0":
            check("previous state restored" not in r.stderr, "rc %s must not claim a restore: %r" % (rrc, r.stderr))


def _signal_script(t, body_lines, mark):
    return "\n".join([
        'LIB=/x; BACKUP=/x/b; CHANGED=1; RESTORING=0; DONE=0; R=; S=; U=; U_OWNED=0',
        _shell_fn(t, "fail"),
    ] + body_lines) + "\n"


def case_fail_ignores_signals_during_restore():
    """[CISO N2 / adversarial N1] a second INT/TERM/HUP during the restore does not kill it."""
    t = RS.require(RS.INSTALLER)
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-sig-"))
    try:
        mark = os.path.join(base, "mark")
        sh = _signal_script(t, [
            'restore_previous() { kill -INT $$; kill -TERM $$; kill -HUP $$; echo restored-all >> "%s"; return 0; }'
            % mark,
            "trap 'fail \"interrupted\"' INT TERM HUP",
            "kill -TERM $$",
            "sleep 1",
            "echo not-reached",
        ], mark)
        r = subprocess.run(["/bin/bash", "-c", sh], capture_output=True, text=True, timeout=60, cwd="/")
        check(os.path.exists(mark), "the restore ran to the end: rc=%d %r" % (r.returncode, r.stderr))
        eq(r.returncode, 1, "fail exits 1")
        check("RESTORED" in r.stderr, r.stderr)
        check("not-reached" not in r.stdout, "the run stops")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def case_exit_net_restores_unfinished_install():
    """[Adversarial N3 / F2 residual] a set -e exit after the first install write restores; a
    finished run (DONE=1) or a run that changed nothing does not."""
    t = RS.require(RS.INSTALLER)
    i = t.find("\nCHANGED=1\n")
    check(i > 0, "CHANGED=1 found")
    after = t[i + 1:i + 400]
    check("trap 'fail \"unexpected error at line $LINENO\"' ERR" in after, "ERR trap armed with CHANGED=1")
    check(re.search(r"(?m)^DONE=1$", t[i:]) is not None, "DONE=1 set after the last verify")
    i_done = t.find("\nDONE=1\n", i)
    check(t.find("VERIFY (e)", i) < i_done < t.find('echo "INSTALLED from', i), "DONE=1 after the last verify")
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-exit-"))
    try:
        mark = os.path.join(base, "mark")
        for name, lines, want in (
            ("set -e exit after CHANGED", ["CHANGED=1", "false", "echo after"], True),
            ("finished run", ["CHANGED=1", "DONE=1", "exit 0"], False),
            ("nothing changed", ["CHANGED=0", "false"], False),
        ):
            if os.path.exists(mark):
                os.unlink(mark)
            sh = "\n".join([
                "set -euo pipefail",
                'LIB=/x; BACKUP=/x/b; CHANGED=0; RESTORING=0; DONE=0; R=; S=; U=; U_OWNED=0',
                'restore_previous() { echo restored >> "%s"; return 0; }' % mark,
                _shell_fn(t, "fail"), _shell_fn(t, "cleanup"), _shell_fn(t, "on_exit"),
                "trap on_exit EXIT",
            ] + lines) + "\n"
            r = subprocess.run(["/bin/bash", "-c", sh], capture_output=True, text=True, timeout=60, cwd="/")
            eq(os.path.exists(mark), want, "%s: restore ran (rc=%d %r)" % (name, r.returncode, r.stderr))
            check("after" not in r.stdout, name)
    finally:
        shutil.rmtree(base, ignore_errors=True)


def case_traps_before_first_mktemp():
    t = RS.require(RS.INSTALLER)
    first = t.find("$(/usr/bin/mktemp -d")
    check(first > 0, "mktemp found")
    check(0 <= t.find("\ntrap on_exit EXIT\n") < first, "trap on_exit EXIT is set before the first mktemp (H-4)")
    check(0 <= t.find("\ntrap 'fail \"interrupted\"' INT TERM HUP\n") < first,
          "INT/TERM/HUP run the same restore (F2)")


def case_sentinel_kept_unless_live():
    t = RS.require(RS.INSTALLER)
    view, _ = RS.shell_view(t)
    check(not re.search(r'(?m)^/bin/rm -f "\$SENTINEL"\s*$', view), "no unguarded rm of the sentinel (F2)")
    check('/bin/rm -f "$SENTINEL" || fail' in view, "the sentinel removal is guarded")
    check("<REVIEWED_COMMIT> [--repo DIR] [--live]" in t, "root mode documents --live")
    check("NOTICE: the gate stays in shadow mode" in view, "a re-run keeps an emergency shadow (F10)")


def case_timing_checks_are_advisory():
    view, _ = RS.shell_view(RS.require(RS.INSTALLER))
    check('--latency 20 --commands-from "$R/settings.candidate.json" || RC=$?' in view, "latency rc captured")
    check(view.count('3) echo "WARN ') >= 2, "rc 3 (timing only) is a WARN for latency and the probe")
    check("$(/usr/sbin/sysctl -n vm.loadavg)" in view, "the WARN logs the load average")
    check("|| fail \"VERIFY (e) latency\"" not in view, "latency never blocks the install (F1)")


def case_smoke_timing_rc():
    sys.path.insert(0, SOURCE_DIR)
    import smoke as SM

    class FakeRunner:
        def gate(self, payload):
            return subprocess.CompletedProcess([], 0, "", "")
    saved = SM.LATENCY_BUDGET_MS
    SM.LATENCY_BUDGET_MS = -1.0
    try:
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            got = SM.run_latency(FakeRunner(), 3)
        eq(got, SM.RC_TIMING, "over budget is the timing-only code")
    finally:
        SM.LATENCY_BUDGET_MS = saved
    eq(SM.RC_TIMING, 3, "RC_TIMING")

    class Noisy(FakeRunner):
        def gate(self, payload):
            return subprocess.CompletedProcess([], 0, "{}", "")
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = SM.run_latency(Noisy(), 3)
    eq(rc, 1, "a functional failure is still 1")
    check("FAIL latency: benign payload was not silent" in buf.getvalue(), buf.getvalue())


def case_trailing_option_without_value():
    """[F6] a trailing value option is a usage error (rc 2), never a silent rc 1."""
    # --check refuses every uid but OWNER_UID before it reads its options. From any other
    # account the option parser is reached through a temp copy that differs in that one line.
    d = tempfile.mkdtemp(prefix="ci-rs-")
    try:
        installer = RS.INSTALLER
        if os.getuid() != H.UID:
            text, n = re.subn(r"(?m)^OWNER_UID=%d$" % H.UID, "OWNER_UID=%d" % os.getuid(), RS.require(RS.INSTALLER))
            eq(n, 1, "one OWNER_UID line in the installer")
            installer = os.path.join(d, os.path.basename(RS.INSTALLER))
            with open(installer, "w", encoding="utf-8") as fh:
                fh.write(text)
        for opt in ("--u-dir", "--commit", "--repo", "--shared-dir"):
            r = _run_check([opt], installer=installer)
            eq(r.returncode, 2, "%s rc (%r)" % (opt, r.stderr[-200:]))
            check("%s needs a value" % opt in r.stderr, r.stderr[-200:])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_ctl_extra_operands_refused():
    """[F8] ctl modes take no extra operands."""
    for mode in ("--status", "--shadow", "--live", "--revert"):
        RS.require(RS.CTL)
        r = subprocess.run(["/bin/bash", RS.CTL, mode, "typo"], capture_output=True, text=True,
                           timeout=60, env=_user_env(), cwd="/")
        eq(r.returncode, 2, "%s typo rc (%r)" % (mode, r.stderr[-200:]))
        check("unexpected argument" in r.stderr, r.stderr[-200:])


def case_u_dir_template_and_guarded_rm():
    view, _ = RS.shell_view(RS.require(RS.INSTALLER))
    check('/usr/bin/mktemp -d /private/var/tmp/change-impact-u.XXXXXX' in view, "U under a fixed template (H-6)")
    check('[ "${U#/private/var/tmp/change-impact-u.}" != "$U" ]' in view, "prefix verified before rm -rf (H-6)")
    check("# shellcheck disable=SC2024" in RS.require(RS.INSTALLER), "SC2024 intent documented (H-9)")
    check("OWNER_UID=%d and the name %s are fixed" % (H.UID, H.USER) in RS.require(RS.INSTALLER), "H-5 documented")


SHARED_PINS = {"stop_chain.py": None, "text_masking.py": None}


def _copy_pinned(t, src_dir, name, uid, sha, dst):
    script = "\n".join([
        'PY="/usr/bin/python3 -I"',
        "SAFEIO_PY='\n%s\n'" % _shell_var(t, "SAFEIO_PY"),
        "COPY_PINNED_PY='\n%s\n'" % _shell_var(t, "COPY_PINNED_PY"),
        '$PY -c "$SAFEIO_PY$COPY_PINNED_PY" "%s" "%s" %d %s "%s" 644 %d %d' % (
            src_dir, name, uid, sha, dst, os.getuid(), os.getgid()),
    ]) + "\n"
    return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=60, cwd="/")


def case_shared_copy_pinned_and_checked():
    """[CISO M1] the shared-module copy checks the parent dir, one link, and the sha256 pin."""
    import hashlib
    t = RS.require(RS.INSTALLER)
    view, _ = RS.shell_view(t)
    pins = dict(re.findall(r"(?m)^SHARED_SHA256_(\w+)=([0-9a-f]{64})$", view))
    # The pins are the sha256 of the copies this repo ships (guards/), which are the modules
    # the installer copies.
    for f, rel in (("stop_chain", "guards/_vendor/stop_chain.py"), ("text_masking", "guards/text_masking.py")):
        with open(os.path.join(RS.REPO_ROOT, rel), "rb") as fh:
            blob = fh.read()
        eq(pins.get(f), hashlib.sha256(blob).hexdigest(), "pin for %s" % f)
    check('"$SAFEIO_PY$COPY_PINNED_PY" "$SHARED_SRC" "$F"' in view, "the shared modules go through COPY_PINNED_PY")
    base = os.path.realpath(tempfile.mkdtemp(prefix="ci-pinned-"))
    try:
        src = os.path.join(base, "src")
        out = os.path.join(base, "out")
        os.mkdir(src, 0o755)
        os.mkdir(out, 0o755)
        p = os.path.join(src, "m.py")
        with open(p, "w") as fh:
            fh.write("X = 1\n")
        os.chmod(p, 0o644)
        good = hashlib.sha256(b"X = 1\n").hexdigest()
        r = _copy_pinned(t, src, "m.py", os.getuid(), good, os.path.join(out, "m.py"))
        eq(r.returncode, 0, "good copy: %r" % r.stderr)
        r = _copy_pinned(t, src, "m.py", os.getuid(), "0" * 64, os.path.join(out, "m2.py"))
        check(r.returncode != 0 and "sha256" in r.stderr, "pin mismatch refused: %r" % r.stderr)
        os.link(p, os.path.join(base, "elsewhere.py"))
        r = _copy_pinned(t, src, "m.py", os.getuid(), good, os.path.join(out, "m3.py"))
        check(r.returncode != 0 and "link" in r.stderr, "hard link refused: %r" % r.stderr)
        os.unlink(os.path.join(base, "elsewhere.py"))
        os.chmod(src, 0o775)
        r = _copy_pinned(t, src, "m.py", os.getuid(), good, os.path.join(out, "m4.py"))
        check(r.returncode != 0 and "writable" in r.stderr, "writable parent refused: %r" % r.stderr)
    finally:
        shutil.rmtree(base, ignore_errors=True)


def case_manifest_sha256_pins():
    """[CISO L1] every staged manifest file is also checked against a sha256 pin (not only git SHA-1)."""
    import hashlib
    t = RS.require(RS.INSTALLER)
    view, _ = RS.shell_view(t)
    m = re.search(r'(?ms)^MANIFEST_SHA256="(.*?)"$', view)
    check(m is not None, "MANIFEST_SHA256 missing")
    pins = dict(line.replace("$BSC", "build_settings_candidate").replace("$SMK", "smoke").split()
                for line in m.group(1).strip().splitlines())
    eq(sorted(pins), sorted(RS.manifest_paths()), "one pin per manifest file")
    for rel, sha in pins.items():
        with open(os.path.join(RS.REPO_ROOT, rel), "rb") as fh:
            eq(sha, hashlib.sha256(fh.read()).hexdigest(), "pin for %s" % rel)
    check("MANIFEST PIN MISMATCH" in view, "a mismatch refuses")


def case_manifest_pin_refuses_tampered_tree():
    H.require_host_layer("manifest_pin_refuses_tampered_tree")
    d = os.path.realpath(tempfile.mkdtemp(prefix="ci-pin-wt-"))
    try:
        for rel in RS.manifest_paths():
            dst = os.path.join(d, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(os.path.join(RS.REPO_ROOT, rel), dst)
        with open(os.path.join(d, "change_impact", "smoke.py"), "a") as fh:
            fh.write("\n# tampered\n")
        r = _run_check(["--repo", d])
        check(r.returncode != 0 and "MANIFEST PIN MISMATCH change_impact/smoke.py" in r.stdout + r.stderr,
              (r.stdout + r.stderr)[-400:])
        check("VALIDATOR PASS" not in r.stdout, "refused before anything runs from the tree")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def case_shell_view_tokenizer():
    """T13: the scanner every static check above relies on. A backslash-newline
    joins the line (the newline becomes a space and still counts for line
    numbers), any other backslash escape is kept, comments and single-quoted
    text are blanked, $NAME is reported with its source line unless quoted
    or escaped."""
    text = "a=1\necho $X \\\n  $Y \\$Q\n# c $Z\necho \"$W\" '$V'\n$U\n"
    view, unq = RS.shell_view(text)
    eq(view, "a=1\necho $X     $Y \\$Q\n      \necho \"$W\" '  '\n$U\n", "view")
    eq(unq, [(2, "X"), (3, "Y"), (6, "U")], "unquoted variables with their source lines")


CASES = [
    ("shell_view_tokenizer", case_shell_view_tokenizer),
    ("scanner_accepts_good_sample", case_scanner_accepts_good_sample),
    ("scanner_m_c2_cd_removed", case_scanner_m_c2_cd_removed),
    ("scanner_bare_word", case_scanner_bare_word),
    ("scanner_python_rules", case_scanner_python_rules),
    ("scanner_settings_rules", case_scanner_settings_rules),
    ("scanner_m_na", case_scanner_m_na),
    ("scanner_m_nc_a", case_scanner_m_nc_a),
    ("scanner_m_h1", case_scanner_m_h1),
    ("scanner_m_r43", case_scanner_m_r43),
    ("scanner_m_ni", case_scanner_m_ni),
    ("scanner_launcher_and_check", case_scanner_launcher_and_check),
    ("scanner_launcher_pin_not_vacuous", case_scanner_launcher_pin_not_vacuous),
    ("scanner_check_polarity", case_scanner_check_polarity),
    ("scanner_check_refuses_root_dynamic", case_scanner_check_refuses_root_dynamic),
    ("installer_header", case_installer_header),
    ("ctl_header", case_ctl_header),
    ("installer_absolute_paths", case_installer_absolute_paths),
    ("ctl_absolute_paths", case_ctl_absolute_paths),
    ("installer_python_isolated", case_installer_python_isolated),
    ("ctl_python_isolated", case_ctl_python_isolated),
    ("installer_settings_managed", case_installer_settings_managed),
    ("ctl_settings_managed", case_ctl_settings_managed),
    ("r4na_static", case_r4na_static),
    ("r4nc_static", case_r4nc_static),
    ("r4h1_prefix", case_r4h1_prefix),
    ("r43_g_array", case_r43_g_array),
    ("mni_10d_from_R", case_mni_10d_from_R),
    ("launcher_pin", case_launcher_pin),
    ("launcher_pin_filled", case_launcher_pin_filled),
    ("check_refuses_root", case_check_refuses_root),
    ("check_refuses_root_dynamic", case_check_refuses_root_dynamic),
    ("r4nc_validator_ast", case_r4nc_validator_ast),
    ("validator_identical_to_builder", case_validator_identical_to_builder),
    ("r4nc_validator_behaviour", case_r4nc_validator_behaviour),
    ("safeio_byte_identical", case_safeio_byte_identical),
    ("revertfilter_identical_to_builder", case_revertfilter_identical_to_builder),
    ("revertfilter_roundtrip", case_revertfilter_roundtrip),
    ("revertfilter_roundtrip_live_copy", case_revertfilter_roundtrip_live_copy),
    ("ctl_modes_refuse_non_root", case_ctl_modes_refuse_non_root),
    ("staging_refuses_symlink", case_staging_refuses_symlink),
    ("staging_refuses_empty", case_staging_refuses_empty),
    ("r4na_symlink_plant", case_r4na_symlink_plant),
    ("check_mode_full_run", case_check_mode_full_run),
    ("check_by_relative_path", case_check_by_relative_path),
    ("pycachebuild_identical_to_shared_module", case_pycachebuild_identical_to_shared_module),
    ("pycache_static", case_pycache_static),
    ("pyc_probe_through_prefix", case_pyc_probe_through_prefix),
    ("launcher_pending_only_in_check", case_launcher_pending_only_in_check),
    ("shared_modules_precondition", case_shared_modules_precondition),
    ("check_with_shared_dir", case_check_with_shared_dir),
    ("smoke_full_requires_shared_from", case_smoke_full_requires_shared_from),
    ("root_mode_accepts_repo_option", case_root_mode_accepts_repo_option),
    ("restore_previous_functional", case_restore_previous_functional),
    ("failure_restores_never_uninstalls", case_failure_restores_never_uninstalls),
    ("traps_before_first_mktemp", case_traps_before_first_mktemp),
    ("restore_order_files_then_settings_then_removals", case_restore_order_files_then_settings_then_removals),
    ("restore_stops_when_settings_restore_fails", case_restore_stops_when_settings_restore_fails),
    ("fail_ignores_signals_during_restore", case_fail_ignores_signals_during_restore),
    ("restore_stops_before_settings_when_a_file_copy_fails", case_restore_stops_before_settings_when_a_file_copy_fails),
    ("exit_net_restores_unfinished_install", case_exit_net_restores_unfinished_install),
    ("sentinel_kept_unless_live", case_sentinel_kept_unless_live),
    ("timing_checks_are_advisory", case_timing_checks_are_advisory),
    ("smoke_timing_rc", case_smoke_timing_rc),
    ("trailing_option_without_value", case_trailing_option_without_value),
    ("ctl_extra_operands_refused", case_ctl_extra_operands_refused),
    ("u_dir_template_and_guarded_rm", case_u_dir_template_and_guarded_rm),
    ("shared_copy_pinned_and_checked", case_shared_copy_pinned_and_checked),
    ("manifest_sha256_pins", case_manifest_sha256_pins),
    ("manifest_pin_refuses_tampered_tree", case_manifest_pin_refuses_tampered_tree),
    ("check_from_bundle_clone", case_check_from_bundle_clone),
]

if __name__ == "__main__":
    main("test_root_scripts", CASES)
