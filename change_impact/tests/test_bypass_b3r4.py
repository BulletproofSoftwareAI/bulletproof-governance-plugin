"""Gemini round 4 on B3R3 (B3R4). Decision: follow the spec's
omission-only threat model (spec.md §5, "The gate targets omission"). Real
bugs are fixed here:
  - line continuation follows POSIX 2.2.1 exactly (quote-aware: not inside
    single quotes, $'..', quoted heredoc bodies or comments; `\\\\<nl>` is an
    escaped backslash and a real newline), in both readings;
  - every command wrapper (timeout DURATION, nice -n N, env -i X=1,
    sudo -u U, xargs -0, stdbuf -oL, ...) is unwrapped the same way for the
    three decisions the layer makes: command position, "the next stage is an
    interpreter" and "runs a file".
Deliberate-disguise spellings are accepted residuals R5-* (docs/verification.md, "Known limits"):
their CURRENT result is pinned so a later change to them is visible."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import check, eq, run_cases  # noqa: E402
import change_impact_classifier as C  # noqa: E402

CWD = "/Users/alice/Code/x"
S = "/etc/shadow"
T = "chmod 777 " + S
NL = "\n"
BS = "\\"


def hits(cmd, cwd=CWD):
    return C.classify("Bash", {"command": cmd}, cwd)


def classes(cmd):
    return sorted({h.trigger_id for h in hits(cmd) if h.level in ("high", "tamper")})


def opaque(cmd):
    return sorted({t.split("unclassifiable-", 1)[1] for h in hits(cmd) if h.trigger_id == "H-UNCLASSIFIABLE"
                   for t in h.targets if "unclassifiable-" in t})


# --- 3. line continuation (POSIX 2.2.1) -------------------------------------

def case_join_is_quote_aware():
    J = C._join_continuations
    for src, want, why in (
            ("ch" + BS + NL + "mod", "chmod", "unquoted: removed"),
            ('"ch' + BS + NL + 'mod"', '"chmod"', "inside double quotes: removed"),
            ("'a" + BS + NL + "b'", "'a" + BS + NL + "b'", "inside single quotes: literal"),
            ("$'a" + BS + NL + "b'", "$'a" + BS + NL + "b'", "inside $'..': literal"),
            (BS + BS + NL + "id", BS + BS + NL + "id", "escaped backslash then a real newline"),
            (BS + BS + BS + NL + "id", BS + BS + "id", "escaped backslash, then a continuation"),
            ("# note " + BS + NL + "id", "# note " + BS + NL + "id", "a comment does not continue"),
            ("echo a#b" + BS + NL + "c", "echo a#bc", "# inside a word is not a comment"),
            ("cat <<'E'" + NL + "a" + BS + NL + "b" + NL + "E" + NL + "x" + BS + NL + "y",
             "cat <<'E'" + NL + "a" + BS + NL + "b" + NL + "E" + NL + "xy", "quoted heredoc body is literal"),
            ("cat <<E" + NL + "a" + BS + NL + "b" + NL + "E", "cat <<E" + NL + "ab" + NL + "E",
             "unquoted heredoc body: removed"),
            ("cat <<E" + NL + "don't " + BS + NL + "x" + NL + "E" + NL + "ch" + BS + NL + "mod",
             "cat <<E" + NL + "don't x" + NL + "E" + NL + "chmod", "an apostrophe in a heredoc body is not a quote"),
            ("echo \"$(echo 'a" + BS + NL + "b')\"", "echo \"$(echo 'a" + BS + NL + "b')\"",
             "single quotes inside $( ) in double quotes"),
            ("echo `echo 'a" + BS + NL + "b'`", "echo `echo 'a" + BS + NL + "b'`", "single quotes inside backticks"),
            ("plain text", "plain text", "no continuation: unchanged")):
        eq(J(src), want, why)
    eq(C._join_continuations("ch" + BS + NL + "mod", "  "), "ch  mod", "length-preserving form for prepare()")


def case_join_vectors():
    check("H-PERMS" in classes("printf '%s\\n' " + BS + BS + NL + T), "\\\\<nl> is a command separator (Gemini 1b)")
    check("H-PERMS" in classes("printf '%s\\n' x " + BS + BS + NL + "sudo " + T), "same with a wrapper")
    eq(classes("printf '%s\\n' 'a" + BS + NL + "b'"), [], "single-quoted continuation is data (Gemini 1a)")
    # still joined where sh joins (B3R3 probe5 kept)
    check("H-PERMS" in classes("ch" + BS + NL + "mod 777 " + S), "unquoted join")
    check("H-PERMS" in classes('"ch' + BS + NL + 'mod" 777 ' + S), "double-quoted join")
    check("H-PERMS" in classes("sh -c 'ch" + BS + NL + "mod 777 " + S + "'"), "the inner shell joins sh -c code")


def case_payload_shell_joins():
    # Single quotes keep \<nl> for the outer shell, but a payload is run by
    # another shell that removes it (found by the r30 corpus diff: the strict
    # join alone lost these, which the B3R3 blanket join caught).
    ssh = "ss" + "h srv4 "
    for cmd, cls in ((ssh + "'ch" + BS + NL + "mod 777 " + S + "'", "H-PERMS"),
                     (ssh + "'systemctl " + BS + NL + "stop nginx'", "H-SYSTEMCTL"),
                     (ssh + "'sed -i s/a/b/ " + BS + NL + "/etc/ssh/sshd_config'", "H-FILE-SSH"),
                     ("bash -lc 'launchctl " + BS + NL + "bootout gui/501/x'", "H-LAUNCHCTL"),
                     ("su - root -c 'systemctl " + BS + NL + "stop nginx'", "H-SYSTEMCTL"),
                     ("timeout 10 sh -c 'cron" + BS + NL + "tab -r'", "H-CRONTAB"),
                     ("eval 'systemctl " + BS + NL + "stop nginx'", "H-SYSTEMCTL")):
        check(cls in classes(cmd), "%r -> %r" % (cmd, classes(cmd)))


# --- 4. wrapper consistency --------------------------------------------------

WRAPPERS = ["timeout 10", "timeout -s KILL 10", "timeout --kill-after=5 10s", "nice -n 5", "nice", "nohup",
            "env -i X=1", "env -u HOME", "sudo -u x", "sudo", "doas -u x", "xargs -0", "xargs -I {} -n 1",
            "stdbuf -oL", "stdbuf -o L", "ionice -c 3", "caffeinate -i", "setsid", "chronic", "unbuffer",
            "pkexec --user x", "chroot /srv/root", "flock -w 5 /tmp/l", "exec", "exec -a name", "command",
            "time -p", "nohup timeout 10", "sudo -u x nice -n 5 timeout 10"]


def case_gemini_r4_wrapper_vectors():
    for cmd, cls in (("timeout 10 {chmod,chown} 777 " + S, "brace-expansion"),
                     ("timeout 10 ${CMD:-chmod} 777 " + S, "param-expansion-op"),
                     ("base64 -d p | timeout 10 sh", "decode-to-interpreter"),
                     ("base64 -d p > run.sh; timeout 10 ./run.sh", "decode-to-interpreter")):
        check(cls in opaque(cmd), "%r -> %r" % (cmd, opaque(cmd)))
        check("H-UNCLASSIFIABLE" in classes(cmd), "HIGH: %r" % cmd)


def case_every_wrapper_three_decisions():
    for w in WRAPPERS:
        check("brace-expansion" in opaque(w + " {chmod,chown} 777 " + S), "command position after %r" % w)
        check("param-expansion-op" in opaque(w + " ${C:-chmod} 777 " + S), "param op after %r" % w)
        check("decode-to-interpreter" in opaque("base64 -d p | " + w + " sh"), "stdin interpreter after %r" % w)
        check("decode-to-interpreter" in opaque("base64 -d p > run.sh; " + w + " ./run.sh"), "runs a file after %r" % w)
        check("decode-to-interpreter" in opaque("base64 -d p > run.sh; " + w + " bash run.sh"),
              "runner operand after %r" % w)
        check("H-PERMS" in classes(w + " " + T), "plain HIGH after %r" % w)


def case_wrapper_operands_are_not_command_position():
    for cmd in ("timeout ${T:-10} make", "sudo -u ${U:-root} ls", "nice -n ${N:-5} make", "timeout 10 make {a,b}",
                "chroot ${R:-/srv} ls", "flock ${L:-/tmp/l} make", "timeout 10 sh -c 'echo hi'",
                "base64 -d p | timeout 10 wc -c", "base64 -d p > out.bin; timeout 10 ./other.sh"):
        eq(opaque(cmd), [], "not opaque: %r" % cmd)


# --- 1, 2. perf rewrites keep their meaning ---------------------------------

def _inert_reference(t, pos):
    """The B3R2 implementation (per-site regex), minus its 20000-char window."""
    import re
    for m in C._QSPAN_ANY.finditer(t):
        if m.start() > pos:
            return False
        if m.start() < pos < m.end():
            om = C._ASSIGN_OPEN.search(t, max(0, m.start() - 64), m.start())
            if not om:
                return False
            name = re.escape(om.group(1))
            ref = r"[\"']?\$(?:\{" + name + r"\}|" + name + r"(?![A-Za-z0-9_]))"
            run = re.compile(r"(?:^|[\n;&|(`]|\b(?:do|then|else|eval|exec|command|builtin|sudo|xargs|nohup|env)\b)"
                             r"[ \t]*" + ref + r"|(?:^|[\s;&|(])(?:(?:ba|z|da|k)?sh|source|\.|python[\d.]*|perl|ruby|"
                             r"node|osascript|ssh)(?:[ \t]+\S+)*?[ \t]+" + ref)
            return run.search(t, m.end()) is None and run.search(t, 0, om.start()) is None
    return False


def case_inert_sites_match_reference_regex():
    import random
    rng = random.Random(20261005)
    atoms = ['X="a b"', "X='c d'", "Y=\"$X\"", "$X", "${X}", '"$X"', "'$X'", "$XY", "${Y}", "eval", "do", "then",
             "env", "sudo", "nohup", "sh", "bash", "python3", "ssh", "source", ".", "echo", "cat", "-c", ";", "&&",
             "|", "(", ")", "`", "\n", "\t", "  ", "\r", "a", "printf", "doX", "xeval", "#", "\"", "'"]
    n = 0
    for _ in range(3000):
        t = "".join(rng.choice(atoms) + rng.choice(["", " ", " ", "\t"]) for _ in range(rng.randint(1, 14)))
        C._INERT_CACHE[0] = None
        for pos in range(len(t)):
            got, want = C._in_inert_assignment(t, pos), _inert_reference(t, pos)
            if got != want:
                eq((got, t, pos), (want, t, pos), "inert assignment differs from the reference")
                return
            n += 1
    check(n > 50000, "positions compared: %d" % n)


def case_shlex_split_matches():
    """tokenize() replaces shlex.split with str.split / a regex pass (cold
    perf): same words, same failure (then the str.split fallback)."""
    import random
    import shlex
    rng = random.Random(20261007)
    alphabet = ["a", "b", "x y", " ", "\t", "\n", "\r", "'", '"', "\\", "\\\\", "\\'", '\\"', "$", "#", ";", "|",
                "\x0b", "\x0c", "\xa0", " ", "''", '""', "é", "\\\n", "-c", "&"]
    for _ in range(20000):
        t = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        try:
            want = shlex.split(t)
        except ValueError:
            want = t.split()
        if C.tokenize(t) != want:
            eq((C.tokenize(t), t), (want, t), "tokenize differs from shlex.split")
            return
        try:
            ref = shlex.split(t)
        except ValueError:
            ref = ValueError
        try:
            got = C._shlex_split(t)
        except ValueError:
            got = ValueError
        if got != ref:
            eq((got, t), (ref, t), "_shlex_split differs from shlex.split")
            return


def case_parse_bulk_path_matches_loop():
    """The plain-simple-command bulk path of _shell_parse1 (cold perf) gives
    exactly what the general loop gives: text, commands and opaque flags."""
    import random
    rng = random.Random(20261008)
    heads = ["tr", "TR", "cat", "ls", "chmod", "sudo", "env", "ENV", "if", "then", "do", "!", "nohup", "exec",
             "command", "timeout", "sh", "bash", "ssh", "eval", "su", "xargs", "a=b", "/bin/rm", "{a,b}", "x*",
             "echo", "printf", "base64", "./r.sh", "NICE", "Sudo", "rev", "#c"]
    args = ["a", "-c", "x y", "'q'", "\"d\"", "$v", "${v:-x}", "{a,b}", "/ETC/X", "f#g", "*", "!", "--opt=V",
            "IMPACT_ledger.py", "a`b`", "\\x", "<f", ">g", "2>&1", "-n", "5", "10", "{", "}", "=", "\r", "~/x"]
    seps = [" | ", "; ", " && ", "\n", " || ", " & ", " |& ", ")", "(", " "]
    for _ in range(6000):
        parts = []
        for _k in range(rng.randint(1, 5)):
            words = [rng.choice(heads)] + [rng.choice(args) for _w in range(rng.randint(0, 4))]
            parts.append(rng.choice(["", " ", "\t"]) + " ".join(words) + rng.choice(["", " ", "  "]))
        cmd = "".join(p + rng.choice(seps) for p in parts)
        try:
            C._N_BULK = False
            want = C._shell_parse1(cmd, 0)
            C._N_BULK = True
            got = C._shell_parse1(cmd, 0)
        finally:
            C._N_BULK = True
        if got != want:
            eq((got, cmd), (want, cmd), "bulk path differs")
            return


def case_window_budget_fails_closed():
    eq(C.MAX_WINDOW_WORDS, 16384, "operand window budget per reading")
    rm = "r" + "m"
    hits_, err = C.classify_with_status("Bash", {"command": " ".join([rm + " /etc/a%d" % (i % 50) for i in range(500)])}, CWD)
    check(err is None and [h.trigger_id for h in hits_] == ["H-UNCLASSIFIABLE"]
          and hits_[0].targets == ["cmd:local:unclassifiable-unparsed"],
          "500 sites x 64 words is over budget and fails closed without a keyword: %r %r" % (hits_, err))
    many = " ".join([rm + " /etc/a%d" % (i % 50) for i in range(500)]) + "; crontab -r"
    hits_, err = C.classify_with_status("Bash", {"command": many}, CWD)
    check(any(h.trigger_id == "H-UNCLASSIFIABLE" for h in hits_), "with a HIGH keyword it fails closed: %r" % err)
    for _ in range(3):   # the budget is per reading: repeat calls of one string do not accumulate
        check("H-PERMS" in classes("chmod 777 " + S + " && " + rm + " -f a b c"), "ordinary command unaffected")


def case_decode_pass_matches_reference_walk():
    import random
    rng = random.Random(20261006)

    def ref(cmds):
        run_files = C._n_run_files(cmds)
        for i, (hd, args, rd, op) in enumerate(cmds):
            if hd and (C._N_INTERP_ANY.match(hd) or hd in C._N_SHELLS):
                for a in C._code_words(hd, args):
                    a = C._ESCAPED_SUBST.sub("", a)
                    if ("$(" in a or "`" in a or "<(" in a) and C._DEC_IN_SUBST.search(a):
                        return True
            if not hd or not C._is_decoder(hd, args):
                continue
            j = i
            while True:
                hj, aj, rj, oj = cmds[j]
                if any((x[2:] if x.startswith("./") else x) in run_files for x in rj):
                    return True
                if oj not in ("|", "|&") or j + 1 >= len(cmds):
                    break
                j += 1
                hn, an = cmds[j][0], cmds[j][1]
                if not hn:
                    break
                if C._reads_stdin_code(hn, an):
                    return True
                if hn == "tee" and any((x[2:] if x.startswith("./") else x) in run_files
                                       for x in an if not x.startswith("-")):
                    return True
        return False
    stages = ["tr a b", "base64 -d", "cat", "sh", "bash r.sh", "tee r.sh", "( cat )", "wc -c", "sed s/a/b/",
              "python3 -", "sh -c x", "cat > r.sh", "./r.sh", "echo x", "gunzip -c f"]
    for _ in range(4000):
        cmd = ""
        for k in range(rng.randint(1, 6)):
            cmd += (rng.choice([" | ", " | ", "; ", " && ", " |& "]) if k else "") + rng.choice(stages)
        r = C._shell_parse(cmd)
        if not r:
            continue
        if C._decode_to_interpreter(r[1]) != ref(r[1]):
            eq(C._decode_to_interpreter(r[1]), ref(r[1]), "decode pass differs on %r" % cmd)
            return


# --- residuals R5-* (outside the omission threat model; current result pinned) ----

R5 = [
    ("R5-1", "echo $($\"chmod\" 777 " + S + ")", "locale quote inside $( )"),
    ("R5-2", "echo $(/bin/$'sh' -c '" + T + "')", "ANSI-C quote after a path character inside $( )"),
    ("R5-3", "echo $({chmod,chown} 777 " + S + ")", "brace expansion at command position inside $( )"),
    ("R5-4", 'eval "$((echo) | base64 -d f)"', "subshell before the decoder inside $( )"),
    ("R5-5", '{"chmod","chown"} 777 ' + S, "brace list of quoted words"),
    ("R5-6", "${cmd[0]} 777 " + S, "array subscript at command position"),
    ("R5-7", "${cmd:$i} 777 " + S, "variable substring offset at command position"),
    ("R5-8", "${!cmd} 777 " + S, "indirect expansion at command position"),
    ("R5-9", "$cmd 777 " + S, "plain variable at command position"),
    ("R5-10", "python3 -m base64 -d < f | sh", "module decoder"),
]


def case_r5_residuals_pinned():
    for rid, cmd, what in R5:
        eq(classes(cmd), [], "%s residual (%s; outside the omission threat model, spec.md §5): %r"
           % (rid, what, cmd))


def case_cold_reset_forgets_every_memo():
    """T13 (M-B3-COLD): cold_reset() is what the latency suites rely on to time a
    first call; it must empty every memo and lazily compiled cache."""
    C.cold_reset()
    C.classify("Bash", {"command": 'X="$(echo a)"; sudo -u root launchctl bootout gui/501/com.x > ~/.ssh/config'},
               CWD)
    C.classify("Write", {"file_path": CWD + "/run.sh", "content": "#!/bin/sh\nsystemctl stop nginx\n"}, CWD)
    memo_tok = getattr(C, "_TOKEN" + "IZE_MEMO")
    warm = {"bash": len(C._BASH_CACHE), "high": len(C._HIGH_COMPILED), "tok": len(memo_tok),
            "real": len(C._REALPATH_MEMO)}
    check(all(warm.values()), "the calls above populate the caches: %r" % warm)
    C.cold_reset()
    eq((len(C._BASH_CACHE), C._HIGH_COMPILED, C._BROAD_COMPILED), (0, [], None), "compiled catalogue dropped")
    eq((len(C._N_PARSED), len(C._RESOLVED_MEMO), len(memo_tok), len(C._REALPATH_MEMO),
        len(C._BENIGN_CACHE), len(C._TERM_CACHE)), (0, 0, 0, 0, 0, 0), "per-text memos emptied")
    eq((C._INERT_CACHE[0], C._WORDS_AT_CACHE[0], C._RUN_CACHE[0]), (None, None, None), "single-text caches reset")


def case_memos_are_per_call():
    """T13 (M-B3-MEMO): the realpath and resolution memos live for one
    classify_with_status() call. A symlink retargeted between two calls is
    classified by its new target (M-2 realpath)."""
    import shutil
    import tempfile
    d = tempfile.mkdtemp(prefix="ci-memo-")
    try:
        link = os.path.join(d, "k")
        os.symlink(CWD + "/notes.txt", link)
        cmd = "sed -i s/a/b/ " + link
        eq(classes(cmd), [], "link to a plain file")
        os.unlink(link)
        os.symlink("/Users/alice/.ssh/authorized_keys", link)
        hs = [h for h in hits(cmd) if h.level == "high"]
        eq([(h.trigger_id, h.targets) for h in hs],
           [("H-FILE-SSH", ["file:local:/users/alice/.ssh/authorized_keys"])], "retargeted link re-resolved")
    finally:
        shutil.rmtree(d, ignore_errors=True)


CASES = [
    ("cold_reset_forgets_every_memo", case_cold_reset_forgets_every_memo),
    ("memos_are_per_call", case_memos_are_per_call),
    ("join_is_quote_aware", case_join_is_quote_aware),
    ("join_vectors", case_join_vectors),
    ("payload_shell_joins", case_payload_shell_joins),
    ("gemini_r4_wrapper_vectors", case_gemini_r4_wrapper_vectors),
    ("every_wrapper_three_decisions", case_every_wrapper_three_decisions),
    ("wrapper_operands_are_not_command_position", case_wrapper_operands_are_not_command_position),
    ("inert_sites_match_reference_regex", case_inert_sites_match_reference_regex),
    ("decode_pass_matches_reference_walk", case_decode_pass_matches_reference_walk),
    ("window_budget_fails_closed", case_window_budget_fails_closed),
    ("shlex_split_matches", case_shlex_split_matches),
    ("parse_bulk_path_matches_loop", case_parse_bulk_path_matches_loop),
    ("r5_residuals_pinned", case_r5_residuals_pinned),
]

if __name__ == "__main__":
    sys.exit(run_cases("test_bypass_b3r4", CASES))
