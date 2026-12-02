#!/usr/bin/env python3
"""Classifier fuzzing (spec §16 H-8).

2,000 seeded random inputs (random.Random(20261004)) plus the adversarial set.
Every input must finish in <= 50 ms in-process and nothing may raise out of
classify(). Each timed call starts cold (C.cold_reset(): no memo from an
earlier call, B3R4), as the hook's single call in a fresh process does.
Timing uses the best of three runs so that a single scheduler
hiccup on a loaded machine does not fail the suite; a pathological regex is
slow on every run, so the bound still catches it (M-H8a).

Run: /usr/bin/python3 tests/test_fuzz.py
"""
from __future__ import annotations

import os
import random
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import assert_within, check, main  # noqa: E402

import change_impact_classifier as C  # noqa: E402

BUDGET_S = 0.050
CWD = "/Users/alice/Code/x"
CASES = []

ATOMS = [
    "launchctl", "bootout", "gui/501/com.x", "systemctl", "stop", "disable", "service", "pm2",
    "crontab", "-r", "-e", "-l", "docker", "compose", "down", "rm", "-f", "csf", "-dr", "iptables",
    "-I", "nft", "flush", "ipset", "fail2ban-client", "set", "ufw", "dscl", ".", "-create",
    "/Users/x", "usermod", "chmod", "600", "chown", "~/.ssh/authorized_keys", "/etc/ssh/sshd_config",
    ".env", "curl", "-X", "PATCH", "DELETE", "-d", "--data=", "-XDELETE", "'{\"status\":\"archived\"}'",
    "http://localhost:8710/api/x", "netbird", "security", "delete-generic-password", "ssh", "srv4",
    "root@203.0.113.14", "sudo", "bash", "-c", "sed", "-i", "tee", "mv", "cp", "scp", "kill",
    "pkill", "killall", "sshd", "$(", ")", "`", "'", "\"", ";", "|", "&&", "||", "&", ">", ">>",
    "<", "<<EOF", "<<'EOF'", "<<-X", "EOF", "X", "\n", "\\\n", "\\", "$HOME", "${HOME}", "~",
    "~root", "*", "?", "[", "]", "{", "}", "=", "--help", "--dry-run", "python3", "open('/x','w')",
    "os.rename(", "disableAllHooks", "impact_ledger.py", "~/.claude/state/impact-ledgers/x",
    "~/.claude/st*", "\x00", "\ud800", "\udfff", "é", "  ", "\t", "#!/bin/sh",
]


def _random_inputs():
    rng = random.Random(20261004)
    out = []
    for _ in range(2000):
        n = rng.randint(0, 60)
        parts = []
        for _ in range(n):
            r = rng.random()
            if r < 0.80:
                parts.append(rng.choice(ATOMS))
            elif r < 0.95:
                parts.append("".join(chr(rng.randint(32, 126)) for _ in range(rng.randint(1, 8))))
            else:
                parts.append(chr(rng.randint(0, 0x2FFF)))
        out.append((" " if rng.random() < 0.7 else "").join(parts))
    return out


ADVERSARIAL = [
    ("launchctl -a', x20000", "launchctl " + "-a'," * 20000),
    ("systemctl -x x80000 stop", "systemctl " + "-x " * 80000 + "stop"),
    ("nested quotes", "'\"" * 60000),
    ("250 KiB of $(", "$(" * 128000),
    ("unbalanced heredocs", "cat <<EOF\n" * 20000),
    ("unbalanced code heredocs", "bash <<A\n" * 20000 + "launchctl bootout x"),
    ("NUL bytes", "launchctl\x00bootout\x00x " * 10000),
    ("surrogates", "systemctl stop 𐏿 x " * 5000),
    ("250 KiB of ;", ";" * 250000),
    ("many ssh", "ssh srv4 " * 30000),
    ("many curl -d", "curl -d " * 30000),
    ("many redirects", "> ~/.ssh/authorized_keys " * 9000),
    ("many paths", "sed -i ~/.ssh/authorized_keys " * 8000),
    ("unbalanced double quote", "echo \"" + "a" * 250000),
    ("unbalanced single quote", "ssh srv4 '" + "systemctl stop x; " * 13000),
    ("backslashes", "\\" * 250000),
    ("pkill gap", "pkill " + "-x " * 80000 + "sshd"),
    ("compose gap", "docker compose " + "a " * 120000 + "down"),
    ("iptables gap", "iptables " + "a " * 120000 + "-A"),
    ("open( gap", "open(" + "a" * 250000),
    ("dscl long token", "dscl " + "a" * 250000 + " -create"),
    ("state glob", "rm " + "~/.claude/st*" * 15000),
    ("oversize launchctl", "launchctl bootout x " + "y" * (300 * 1024)),
    # Gemini B3R4: inputs up to the 64 KiB normalisation cap
    ("decoder stage chain 64k", " | ".join(["tr a b"] * 7282)),
    ("decoder stage chain 36k", " | ".join(["tr a b"] * 4000)),
    ("decoder stage chain 18k", " | ".join(["tr a b"] * 2000)),
    ("decoder stage chain 45k", " | ".join(["tr a b"] * 5000)),
    ("distinct pipe stages at the segment cap", " | ".join(["tr a%d b" % i for i in range(4999)])),
    ("distinct ; segments at the segment cap", "; ".join(["tr a%d b" % i for i in range(4999)])),
    ("distinct && segments at the segment cap", " && ".join(["cat f%d" % i for i in range(4999)])),
    ("echo redirect lines at the argmask cap", "\n".join(["echo 'x%d' > /tmp/f%d" % (i, i) for i in range(2000)])),
    ("echo redirect lines at the path cap", "\n".join(["echo 'x%d' > /tmp/f%d" % (i, i) for i in range(500)])),
    ("quoted grep pipeline 27k", " | ".join(["grep 'a%d b'" % i for i in range(2000)])),
    ("decoder chain into sh 64k", " | ".join(["tr a b"] * 7281) + " | sh"),
    ("inert assignments 64k", " ".join(['X="' + "r" + "m impact" + '_ledger.py"'] * 2730)),
    ("continuations 64k", "a\\\n" * 21845),
    ("quoted continuations 64k", "echo '" + "a\\\n" * 21840 + "'"),
    ("heredoc continuations 64k", "cat <<E\n" + "a\\\n" * 21840 + "E\n"),
    ("wrapper chain 64k", "timeout 10 " * 5950 + "sh"),
    # [CISO-8d1dd00]: pidfile floods (78 ms / 53 ms cold at 8d1dd00)
    ("kill pidfile flood 64k", "kill $(cat /var/run/q.pid " * 2520),
    ("kill distinct pidfiles 64k", "; ".join("kill $(cat " + " ".join("/var/run/x%d_%d.pid" % (j, i)
                                                                      for i in range(200)) + ")" for j in range(16))),
    # [REVIEW-364e4b0 C-1]: ambiguous LOPTS option runs (13,991 ms at 364e4b0, ~160 chars)
    ("npm option run", "launchctl bootout gui/501/com.x; npm " + "--a " * 40 + "x"),
    ("pnpm location option runs", "launchctl bootout gui/501/com.x; pnpm " + "--a " * 12 + "--location global "
     + "--b " * 12 + "y"),
    ("npm option runs 64k", ("npm " + "--a " * 30 + "x; ") * 500),
    ("corepack option run", "launchctl bootout gui/501/com.x; corepack " + "--a " * 40 + "x"),
    ("systemctl option run", "systemctl " + "--a " * 40 + "x"),
    # [CH-7a1abef STRIDE-D-001]: the ssh branch of the run-payload lead backtracked
    # exponentially (8.19 s at 128 chars, about 2.5x per two more words; the window is 200)
    ("ssh option run before a quoted var", 'x=1; ssh ' + '-a ' * 60 + '-a"echo $x"'),
    # a blank before the quote but no valid split (`y` is neither an option nor an argument
    # once `-a x` is taken): the old form tried every split of the 60 options
    ("ssh option run, blank before the quote", 'x=1; ssh ' + '-a ' * 60 + 'x y z "echo $x"'),
    # [REVIEW-111db47 M1]: _SED_WE on read-only sed words and on each segment (no -i, so the
    # read-only path runs; segments under 8192 characters keep the blank run inside one word)
    ("sed e/w scan over blank runs, 7 segments", ('sed "s/a/b/' + " " * 8150 + 'x" f; ') * 7),
    # [CH-7a1abef STRIDE-D-001]: the sed w-file scan was quadratic on a run of blanks
    # (5.5 s for 16 KiB of spaces in a double-quoted sed script)
    ("sed script with a 64k blank run", 'sed -i "s/a/b/' + " " * 65000 + 'x" f.txt'),
    ("sed script with a 64k blank run, single-quoted", "sed -i 's/a/b/" + " " * 65000 + "x' f.txt"),
]


def _within_budget(tool, inp, what):
    """One cold classify() of the input finishes within the budget. An input over it is timed
    again by the harness (assert_within: 3 attempts in total, each miss logged), which is
    the best-of-3 this suite always used."""
    def measure():
        C.cold_reset()          # B3R4: time the first call of the input, as in a fresh hook process
        t0 = time.perf_counter()
        C.classify(tool, inp, CWD)
        return (time.perf_counter() - t0) * 1000.0
    return assert_within("fuzz 50 ms", BUDGET_S * 1000.0, measure, attempts=3, inclusive=True, what=what)


def _random_case():
    C.classify("Bash", {"command": "launchctl bootout gui/501/x"}, CWD)   # warm compile caches
    slow = []
    for i, cmd in enumerate(_random_inputs()):
        try:
            _within_budget("Bash", {"command": cmd}, "input %d" % i)
        except AssertionError as exc:
            slow.append((i, str(exc), cmd[:80]))
    check(not slow, "slow inputs: %s" % slow[:5])


def _random_tools_case():
    rng = random.Random(20261005)
    ins = _random_inputs()
    for i in range(300):
        body = ins[i]
        for tool, inp in [
            ("Write", {"file_path": rng.choice(["/x/fix.sh", "/x/a.py", "/x/README.md", "/x/Makefile"]), "content": body}),
            ("Edit", {"file_path": "/x/run.sh", "old_string": "a", "new_string": body}),
            ("mcp__docker__exec", {"cmd": body}),
            ("mcp__hostinger-mcp__VPS_" + body[:20], {"id": body[:10]}),
        ]:
            _within_budget(tool, inp, "%s slow on input %d" % (tool, i))


# The CH-7a1abef ReDoS fixes must not change what the two patterns accept. The old forms are
# kept here and compared on seeded short inputs (short enough that the old forms stay fast).
_OLD_RUN_PAYLOAD_LEAD = re.compile(
    r"(?:(?:^|[\s;&|(/])(?:(?:ba|z|da|k)?sh(?:[ \t]+-[^\sc]\S*)*[ \t]+-c|eval)|(?:^|[\s;&|(])ssh"
    r"(?:[ \t]+-\S+(?:[ \t]+\S+)?)*[ \t]+\S+)[ \t]+$")
_OLD_SED_WFILE = re.compile(r"(?:^|[\s;{}!$\d]|/[gpiImMe0-9]*)[ \t]*[wW][ \t]+([^\n]+)")
_OLD_SED_WE = re.compile(r"(?:^|[\s;{}!$\d]|/[gpiImMe0-9]*)[ \t]*[wWe](?:[ \t]|$)")


def _short_inputs(rng, atoms, n):
    seps = [" ", "  ", "\t", " \t", "\n", " \n", "\t\n", ";", "|", "(", "&", "/", "", "\x0b", "\xa0"]
    for _ in range(n):
        lead = rng.choice(["", "", " ", ";", "\n", "x"])     # so `lo` can fall just after a separator
        yield lead + "".join(rng.choice(atoms) + rng.choice(seps) for _ in range(rng.randint(0, 9)))


def _windows(s):
    for lo in sorted({0, 1, 2, max(0, len(s) - 12)}):
        for hi in sorted({len(s), max(lo, len(s) - 1)}):
            yield lo, hi


# Fixed edges: separator just before `lo`, a blank then a newline at `hi`, Unicode blanks.
_LEAD_EDGES = [(s, lo, len(s)) for s, lo in [
    ("x;ssh -o v h ", 2), ("x;ssh -o v h ", 1), ("ssh h \t\n", 0), ("ssh h \n", 0), ("a\nssh -a h \n", 1),
    ("a\nssh -a h \n", 2), ("ssh -\xa0 h ", 0), ("ssh\xa0h ", 0), (" ssh - h ", 0), ("(ssh -o x -p 2 h\t", 0),
    ("sh -x -c ", 0), ("eval \n", 0), ("/bin/sh -c\t", 0), ("ssh h \n\n", 0), ("ssh h", 0)]]


def _run_payload_lead_unchanged():
    rng = random.Random(20261123)
    atoms = ["ssh", "sh", "bash", "zsh", "eval", "-c", "-a", "-o", "-", "--", "host", "x", "-p22",
             "ssh-x", "sshd", "a=1", '"', "'", " ", "-a\xa0b", "h\x0bx"]
    bad = []
    cases = [(s, lo, hi) for s in _short_inputs(rng, atoms, 20000) for lo, hi in _windows(s)]
    for s, lo, hi in cases + _LEAD_EDGES:
        old = bool(_OLD_RUN_PAYLOAD_LEAD.search(s, lo, hi))
        new = C._run_payload_lead(s, lo, hi)
        if old != new:
            bad.append((s, lo, hi, old, new))
    check(not bad, "run-payload lead differs from the old regex: %r" % bad[:5])


def _sed_we_unchanged():
    rng = random.Random(20261125)
    atoms = ["w", "W", "e", "x", "s/a/b/", "/g", "/ge", "1", "{", "}", "!", "$", ";", "p", " ", "\t"]
    bad = []
    for s in _short_inputs(rng, atoms, 20000):
        if bool(_OLD_SED_WE.search(s)) != bool(C._SED_WE.search(s)):
            bad.append(("whole", s))
        for lo, hi in _windows(s):
            if bool(_OLD_SED_WE.search(s, lo, hi)) != C._sed_we_in(s, lo, hi):
                bad.append((s, lo, hi))
    check(not bad, "sed e/w test differs from the old regex: %r" % bad[:5])


def _sed_wfile_unchanged():
    rng = random.Random(20261124)
    atoms = ["w", "W", "x", "s/a/b/", "/g", "/gw", "1", "{", "}", "!", "$", ";", "p", "f.txt", " "]
    bad = []
    for s in _short_inputs(rng, atoms, 20000):
        old = [m.group(1) for m in _OLD_SED_WFILE.finditer(s)]
        new = [m.group(1) for m in C._SED_WFILE.finditer(s)]
        if old != new:
            bad.append((s, old, new))
    check(not bad, "sed w-file matches differ from the old regex: %r" % bad[:5])


CASES.append(("redos_fix_run_payload_lead_unchanged", _run_payload_lead_unchanged))
CASES.append(("redos_fix_sed_wfile_unchanged", _sed_wfile_unchanged))
CASES.append(("redos_fix_sed_we_unchanged", _sed_we_unchanged))
CASES.append(("fuzz_random_bash_2000", _random_case))
CASES.append(("fuzz_random_other_tools", _random_tools_case))

for _name, _cmd in ADVERSARIAL:
    def _adv(cmd=_cmd, name=_name):
        _within_budget("Bash", {"command": cmd}, name)
    CASES.append(("fuzz_adv_" + "".join(ch if ch.isalnum() else "_" for ch in _name.lower()), _adv))


def _no_raise_weird_types():
    for tool, inp in [("Bash", {"command": None}), ("Bash", {"command": 5}), ("Bash", None),
                      ("Write", {"file_path": 3, "content": None}), ("Edit", {"file_path": "/x.sh", "new_string": 7}),
                      ("mcp__a__b", {"command": ["x"]}), ("mcp__", {}), ("mcp____", {"cmd": {"x": "y"}}),
                      ("MultiEdit", {"file_path": "/x.sh", "edits": "notalist"}),
                      ("NotebookEdit", {"notebook_path": "/x.sh", "new_source": None})]:
        C.classify(tool, inp, CWD)
        C.classify(tool, inp, None)


CASES.append(("fuzz_weird_types_never_raise", _no_raise_weird_types))


if __name__ == "__main__":
    main("test_fuzz", CASES)
