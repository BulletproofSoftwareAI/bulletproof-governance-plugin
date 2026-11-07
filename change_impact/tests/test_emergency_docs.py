"""T15 / R4-T4: emergency procedure is root-path-only and Claude-independent (spec §16b R4-A1, §18 N-I-M, §19.8).

It parses docs/spec.md:
  - every fenced block in §11.5;
  - the "Emergency" bullet of the rule text in §12;
  - every fenced block in §19.8 (the Revision 5 emergency addendum).

Each command must:
  - shlex-parse;
  - use only paths under /usr/local/governance-lib/ plus absolute system binaries
    (/bin, /usr/bin), with a bare leading `sudo` as the only non-absolute command word;
  - contain no /Users/ path, no `~` and no repo path.
The referenced governance-lib paths must equal the ctl and sentinel paths that §11.0 and
§8.1 define, and that change_impact_gate.py uses. The §11.5 step 7 fallback must be
present. The ctl must implement what the docs promise; that case stays red until the
ctl exists.
"""
from __future__ import annotations

import os
import re
import shlex
from typing import List, Tuple

from _harness import GOV_DIR, check, eq, main
import _root_scripts as RS

SYSTEM_PREFIXES = ("/bin/", "/usr/bin/")
LIB_PREFIX = "/usr/local/governance-lib/"


def _spec_text(path: str = None) -> str:
    with open(path or RS.SPEC, encoding="utf-8") as fh:
        return fh.read()


def _section(text: str, start_pat: str, end_pat: str) -> str:
    m = re.search(start_pat, text, re.M)
    check(m is not None, "spec section not found: %s" % start_pat)
    rest = text[m.end():]
    e = re.search(end_pat, rest, re.M)
    return rest[: e.start()] if e else rest


def _fenced(section: str) -> List[str]:
    return [b for b in re.findall(r"(?ms)^[ \t]*```[a-z]*\n(.*?)^[ \t]*```", section)]


def emergency_commands(text: str) -> List[Tuple[str, str]]:
    """[(where, command)] from §11.5, the §12 rule text's emergency bullet and §19.8."""
    out = []
    s115 = _section(text, r"^### 11\.5 ", r"^## 12\. ")
    for blk in _fenced(s115):
        for line in blk.splitlines():
            if line.strip():
                out.append(("§11.5", line.strip()))
    # Inline commands in §11.5 prose (steps 4-7 name further commands in backticks).
    for span in re.findall(r"`((?:sudo |/)[^`]+)`", s115):
        out.append(("§11.5 inline", span.strip()))
    s12 = _section(text, r"^## 12\. ", r"^## 13\. ")
    bullets = [l for l in s12.splitlines() if l.startswith("- Emergency")]
    check(len(bullets) == 1, "§12 rule text must have exactly one '- Emergency' bullet, found %d" % len(bullets))
    for span in re.findall(r"`((?:sudo |/)[^`]+)`", bullets[0]):
        out.append(("§12", span.strip()))
    if re.search(r"^### 19\.8 ", text, re.M):
        s198 = _section(text, r"^### 19\.8 ", r"^### ")
        for blk in _fenced(s198):
            for line in blk.splitlines():
                if line.strip():
                    out.append(("§19.8", line.strip()))
    return out


def _path_tokens(words: List[str]) -> List[str]:
    out = []
    for w in words:
        for part in re.split(r"[;|&<>]+", w):
            part = part.strip()
            if "/" in part or part.startswith("~"):
                out.append(part)
    return out


def check_command(cmd: str) -> Tuple[List[str], List[str]]:
    """Return (violations, governance-lib paths referenced)."""
    bad: List[str] = []
    libs: List[str] = []
    try:
        words = shlex.split(cmd)
    except ValueError as exc:
        return ["does not parse with shlex: %s" % exc], []
    if not words:
        return ["empty command"], []
    if "~" in cmd:
        bad.append("contains ~")
    if "/Users/" in cmd:
        bad.append("contains a /Users/ path")
    if re.search(r"Code/plugins|governance-plugin|(?<![\w/-])scripts/", cmd):
        bad.append("contains a repo path")
    i = 1 if words[0] == "sudo" else 0
    if i >= len(words) or not words[i].startswith(SYSTEM_PREFIXES):
        bad.append("command word %r is not an absolute /bin or /usr/bin binary" % (words[i] if i < len(words) else ""))
    nested = []
    nested_idx = set()
    for j, w in enumerate(words):
        if w == "-c" and j > 0 and words[j - 1].endswith(("/sh", "/bash")) and j + 1 < len(words):
            nested.append(words[j + 1])
            nested_idx.add(j + 1)
    tokens = _path_tokens([w for k, w in enumerate(words) if k >= i and k not in nested_idx])
    for inner in nested:
        try:
            inner_words = shlex.split(inner, posix=True)
        except ValueError as exc:
            bad.append("nested -c script does not parse: %s" % exc)
            continue
        for k, w in enumerate(inner_words):
            first = k == 0 or inner_words[k - 1].endswith(";")
            if first and not w.startswith(SYSTEM_PREFIXES) and w not in ("umask", "exit", "set"):
                bad.append("nested command word %r is not absolute" % w)
        tokens += _path_tokens(inner_words)
    for t in tokens:
        if t.startswith(LIB_PREFIX):
            libs.append(t)
        elif t.startswith(SYSTEM_PREFIXES):
            continue
        else:
            bad.append("path %r is outside %s and the system binary dirs" % (t, LIB_PREFIX))
    return bad, libs


def defined_paths(text: str) -> Tuple[str, str]:
    """(ctl, sentinel) as defined by §11.0 and §8.1."""
    row = [l for l in _section(text, r"^### 11\.0 ", r"^### 11\.1 ").splitlines() if l.startswith("| Control script")]
    check(len(row) == 1, "§11.0 control-script row not found")
    ctl = re.findall(r"`(/usr/local/governance-lib/[^`]+)`", row[0])
    check(len(ctl) == 1, "§11.0 control-script row must name one root-owned path, found %r" % ctl)
    s81 = _section(text, r"^### 8\.1 ", r"^### 8\.2 ")
    sent = re.findall(r"\*\*Sentinel:\*\* `(/usr/local/governance-lib/[^`]+)`", s81)
    check(len(sent) == 1, "§8.1 sentinel path not found")
    return ctl[0], sent[0]


def violations(text: str) -> List[str]:
    """All R4-A1 violations for a spec text; empty means the procedure is compliant."""
    out = []
    ctl, sentinel = defined_paths(text)
    cmds = emergency_commands(text)
    if not cmds:
        return ["no emergency commands found"]
    for where, cmd in cmds:
        bad, libs = check_command(cmd)
        out += ["%s %r: %s" % (where, cmd, b) for b in bad]
        for p in libs:
            if p not in (ctl, sentinel):
                out.append("%s %r: %s is neither the ctl (%s) nor the sentinel (%s)" % (where, cmd, p, ctl, sentinel))
    step2 = "sudo /bin/bash %s --shadow" % ctl
    if not any(c == step2 for w, c in cmds if w == "§11.5"):
        out.append("§11.5 step 2 command %r missing" % step2)
    fallback = [c for w, c in cmds if w == "§11.5" and "/bin/sh -c" in c and sentinel in c and "shadow" in c]
    if len(fallback) != 1:
        out.append("§11.5 step 7 fallback (sudo /bin/sh -c '… shadow > %s') missing" % sentinel)
    if not any(w == "§12" and c.startswith("sudo /bin/bash %s --shadow" % ctl) for w, c in cmds):
        out.append("§12 rule text emergency bullet does not give the root ctl --shadow command")
    return out


# ---------------------------------------------------------------------------


def case_spec_emergency_commands_compliant():
    v = violations(_spec_text())
    check(not v, "R4-A1 violations:\n  " + "\n  ".join(v))


def case_paths_match_gate_constants():
    ctl, sentinel = defined_paths(_spec_text())
    with open(os.path.join(GOV_DIR, "change_impact_gate.py"), encoding="utf-8") as fh:
        gate = fh.read()
    eq(re.search(r'(?m)^CTL = "([^"]+)"', gate).group(1), ctl, "gate CTL constant vs §11.0")
    eq(re.search(r'(?m)^SENTINEL = "([^"]+)"', gate).group(1), sentinel, "gate SENTINEL constant vs §8.1")
    eq(ctl, RS.CTL_INSTALLED, "ctl path")
    eq(sentinel, RS.SENTINEL, "sentinel path")


def case_every_command_parses():
    for where, cmd in emergency_commands(_spec_text()):
        try:
            shlex.split(cmd)
        except ValueError as exc:
            raise AssertionError("%s %r does not parse: %s" % (where, cmd, exc))


def _mutated_spec(old: str, new: str) -> str:
    text = _spec_text()
    check(old in text, "mutation anchor missing from the spec: %r" % old)
    return text.replace(old, new, 1)


def case_m_a1_repo_ctl_path_detected():
    """M-A1: §11.5 step 2 pointed at the repo copy must be caught."""
    bad = _mutated_spec("   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow\n",
                        "   sudo /bin/bash /Users/alice/Code/plugins/governance-plugin/scripts/"
                        "change-impact-ctl.sh --shadow\n")
    check(violations(bad), "M-A1 survived: the repo ctl path in §11.5 step 2 was not detected")


def case_m_ni_fallback_path_detected():
    """M-NI: the step 7 fallback writing into a non-root-owned dir must be caught."""
    bad = _mutated_spec("/bin/echo shadow > /usr/local/governance-lib/change-impact-gate.mode",
                        "/bin/echo shadow > /tmp/change-impact-gate.mode")
    check(violations(bad), "M-NI survived: a /tmp fallback sentinel was not detected")


def case_tilde_and_users_detected():
    check(check_command("sudo /bin/bash ~/x.sh --shadow")[0], "~ must be flagged")
    check(check_command("/bin/bash /Users/alice/x.sh --status")[0], "/Users/ must be flagged")
    check(check_command("bash /usr/local/governance-lib/change-impact-ctl.sh --status")[0],
          "a bare command word must be flagged")
    check(check_command("sudo /bin/sh -c 'umask 022; echo shadow > /usr/local/governance-lib/x'")[0],
          "a bare word inside sh -c must be flagged")
    eq(check_command("sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --live")[0], [], "clean command")


def case_ctl_implements_documented_modes():
    ctl = RS.require(RS.CTL)
    for flag in ("--status", "--shadow", "--live", "--revert"):
        check(re.search(r"(?m)^\s*%s\)" % re.escape(flag), ctl) is not None, "ctl has no case arm for %s" % flag)
    for text in ("MODE: shadow — the gate now logs only. Takes effect on the next tool call.",
                 "MODE: live — the gate denies and blocks again from the next tool call.",
                 "REVERTED — change-impact hooks removed",
                 "VERIFY: change_impact_gate references in settings:"):
        check(text in ctl, "ctl does not print the documented text %r (§11.3, §11.5)" % text)


CASES = [
    ("spec_emergency_commands_compliant", case_spec_emergency_commands_compliant),
    ("paths_match_gate_constants", case_paths_match_gate_constants),
    ("every_command_parses", case_every_command_parses),
    ("m_a1_repo_ctl_path_detected", case_m_a1_repo_ctl_path_detected),
    ("m_ni_fallback_path_detected", case_m_ni_fallback_path_detected),
    ("tilde_and_users_detected", case_tilde_and_users_detected),
    ("ctl_implements_documented_modes", case_ctl_implements_documented_modes),
]

if __name__ == "__main__":
    main("test_emergency_docs", CASES)
