"""Gemini round 3 on the normalisation layer (B3R3). What is cheap and exact
is modelled (backslash-newline is removed before tokenising, POSIX 2.2.1);
what the layer cannot read the way sh will is OPAQUE and fails closed as
H-UNCLASSIFIABLE with a per-construct class (R4-NF target
cmd:local:unclassifiable-<class>). Generated variants run every opaque
construct over the families' canonical commands."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import check, eq, run_cases  # noqa: E402
import change_impact_classifier as C  # noqa: E402

CWD = "/Users/alice/Code/x"
RM = "r" + "m"
LEDGER = "impact" + "_ledger.py"
T = "chmod 777 /etc/shadow"


def hits(cmd, cwd=CWD):
    return C.classify("Bash", {"command": cmd}, cwd)


def classes(cmd):
    return sorted({h.trigger_id for h in hits(cmd) if h.level in ("high", "tamper")})


def opaque(cmd):
    return sorted({t.split("unclassifiable-", 1)[1] for h in hits(cmd) if h.trigger_id == "H-UNCLASSIFIABLE"
                   for t in h.targets if "unclassifiable-" in t})


def case_probe5_line_continuation_is_joined():
    check("H-PERMS" in classes("ch\\\nmod 777 /etc/shadow"), "ch\\<nl>mod joins to chmod")
    check("H-PERMS" in classes("chmod 777 /etc/sha\\\ndow"), "operand joined")
    check("H-CRONTAB" in classes('"cron\\\ntab" -r') or "H-CRONTAB" in classes("cron\\\ntab -r"), "head joined")


def case_probe5_opaque_constructs_fail_closed():
    pad = "#" + "x" * 66000 + "\n"
    for cmd, cls in (("$'\\x63hmod' 777 /etc/shadow", "ansi-c-quote"),
                     ('$"chmod" 777 /etc/shadow', "locale-quote"),
                     ("echo Y2htb2QgNzc3IC9ldGMvc2hhZG93 | base64 -d | sh", "decode-to-interpreter"),
                     ("${x:=chmod} 777 /etc/shadow", "param-expansion-op"),
                     ("{chmod,777,/etc/shadow}", "brace-expansion"),
                     (pad + "'chmod' 777 /etc/shadow", "oversize-unnormalised")):
        check(cls in opaque(cmd), "%r -> %r (classes %r)" % (cmd[-60:], opaque(cmd), classes(cmd)))
    check("ansi-c-quote" in opaque("echo \"$($'\\x63hmod' 777 /etc/shadow)\""), "ANSI-C inside a substitution")


def case_decode_routes_through_any_stages():
    for cmd in ("echo x | base64 --decode | bash", "echo x | base64 -D | tr a b | sh",
                "xxd -r -p f.hex | zsh", "openssl enc -d -base64 -in f | sh",
                "zcat f.gz | bash", "gunzip -c f.gz | sh -s", "rev f | sh", "sed s/x/y/ f | bash",
                "awk 1 f | sh", "perl -pe 1 f | sh", "python3 -c 'print(1)' | sh",
                "printf %b '\\x63hmod' | sh", "echo x | base64 -d | python3 -", "echo x | base64 -d > r.sh; sh r.sh",
                "echo x | base64 -d | tee r.sh; bash r.sh", "eval \"$(echo x | base64 -d)\"",
                "bash <(echo x | base64 -d)", "echo x | base64 -d | source /dev/stdin",
                "echo x | xz -d | . /dev/stdin", "echo x | base64 -d | osascript"):
        check("decode-to-interpreter" in opaque(cmd), "decode: %r -> %r" % (cmd, opaque(cmd)))


def case_generated_opaque_x_families():
    fams = ["crontab -r", "useradd hacker", "systemctl stop nginx", "launchctl bootout gui/501/com.example.agent",
            "csf -x", "docker stop webapp-server-1", T, "unlink " + LEDGER, RM + " /etc/cron.d/job",
            RM + " ~/.ssh/authorized_keys", "tee /etc/fail2ban/jail.local", "netbird do" + "wn",
            "security delete-" + "keychain x", "iptables -F", "dscl . -" + "delete /Users/bob",
            "cp x ~/Library/LaunchAgents/com.example.plist", RM + " /etc/nginx/nginx.conf"]
    misses = []
    total = 0
    for f in fams:
        head, rest = f.split(" ", 1)
        hexed = "".join("\\x%02x" % ord(ch) for ch in head)
        forms = [("$'%s' %s" % (hexed, rest), "ansi-c-quote"), ("$'%s' %s" % (head, rest), "ansi-c-quote"),
                 ('$"%s" %s' % (head, rest), "locale-quote"),
                 ("${v:=%s} %s" % (head, rest), "param-expansion-op"),
                 ("${v:-%s} %s" % (head, rest), "param-expansion-op"),
                 ("{%s,%s}" % (head, rest.replace(" ", ",")), "brace-expansion"),
                 ("%s{,} %s" % (head, rest), "brace-expansion"),
                 ("echo %s | base64 -d | sh" % "eA==", "decode-to-interpreter"),
                 ("#" + "y" * 66000 + "\n\"%s\" %s" % (head, rest), "oversize-unnormalised"),
                 ("%s \\\n%s" % (head, rest), None)]
        for cmd, cls in forms:
            total += 1
            if cls is None:
                if not classes(cmd):
                    misses.append((cmd[-50:], "joined form lost its class"))
            elif cls not in opaque(cmd):
                misses.append((cmd[-50:], opaque(cmd)))
    check(total >= 170, "generated %d" % total)
    check(not misses, "%d of %d: %r" % (len(misses), total, misses[:10]))


def case_not_opaque():
    # quoting forms with a fixed reading, and the same constructs as data
    for cmd in ("IFS=$'\\n'; for f in *; do echo \"$f\"; done", "echo \"cost: $5\"", "ls ${HOME}/x",
                "echo ${x:-default}", "cp f{,.bak}", "mkdir -p a/{b,c}", "echo x | base64 -d > out.bin",
                "echo x | base64 -d | wc -c", "sed s/a/b/ f | python3 -c 'import sys; print(sys.stdin.read())'",
                "tr -d x < f | sort", "{ echo a; echo b; } > f", "cat <<'EOF' > n.md\n$'x' ${a:=b} {c,d}\nEOF",
                "zcat f.gz | grep x", "echo 'a \\\nb'", "x=1; echo ${#x}",
                "python3 -c \"print('\\`rev\\` 16 and \\`tr\\`')\"", "bash -c \"echo \\$(rev) literal\"",
                'for f in a; do echo "== $f: $(grep -rl "$f" . | grep -v "/$f$")"; done',
                "n=$(grep -cE '^x$' f)", "echo \"$(sed -n '/^a$/p' f)\""):
        eq(opaque(cmd), [], "not opaque: %r" % cmd)


FP4A_ORIGINAL = (
    "cd backend && echo aligned: $(grep -rlE '^from [a-z_.]+ import \\([A-Za-z_]+,' --include='*.py' . | wc -l); "
    "echo hanging: $(grep -rlE '^from [a-z_.]+ import \\($' --include='*.py' . | wc -l); "
    "echo Optional-files: $(grep -rl 'from typing import.*Optional' --include='*.py' . | wc -l)")


def case_fp4a_quoted_dollar_in_substitution_not_ansi():
    """FP-4a: a regex ending in `$` inside single quotes
    inside $( ) was read as ANSI-C $'..' when a `(` or a blank came before the `$`."""
    for cmd in (FP4A_ORIGINAL, "echo $(grep -rlE '^a \\($' . | wc -l)", "echo $(grep -c ' $' f)",
                "echo \"$(grep -E '^(x|y $' f)\"", "echo $(grep -c \"a ($\" f)"):
        eq(opaque(cmd), [], "not opaque: %r" % cmd)


def case_fp4a_ansi_c_in_substitution_still_opaque():
    for cmd in ("echo $'\\x2fetc'", "echo $(printf '%s' $'\\x2f')", "echo $(echo $( echo $'\\x2f'))",
                "echo \"$(echo \"'\"$'\\x2f')\"", "echo $(grep 'a ($' f) $'\\x2f'", "echo $(cat <(echo $'\\x2f'))",
                "echo $(echo \\($'\\x2fetc')", "echo $(: # it's\n$'\\x63hmod' 777 /etc/shadow #')",
                "echo $(grep 'a ($' f; `echo $'\\x2f'`)", "echo \"$($'\\x63hmod' 777 /etc/shadow)\""):
        check("ansi-c-quote" in opaque(cmd), "still ansi-c-quote: %r -> %r" % (cmd, opaque(cmd)))


def case_payload_with_expansion_is_unwrapped():
    """T13 (M-B3-UNWRAP): an eval / sh -c payload that holds an expansion is kept
    as written by the parser; its outer quotes must come off before the payload
    is read, or a decode-to-interpreter route or a brace expansion inside it is
    never seen."""
    for cmd in ('eval "echo $X | base64 -d | sh"', 'sh -c "printf %s $X | base64 --decode | bash"',
                'bash -c "cat $X | gunzip | sh"'):
        eq(opaque(cmd), ["decode-to-interpreter"], "payload read without its quotes: %r" % cmd)
    eq(C._payload_inners('eval "echo $X | base64 -d | sh"'), ["echo $X | base64 -d | sh"], "eval payload unwrapped")
    eq(C._payload_inners('sh -c "cat $X | gunzip | sh"'), ["cat $X | gunzip | sh"], "sh -c payload unwrapped")
    check("brace-expansion" in opaque('bash -c "{launchctl,bootout,gui/501/x} $X"'), "brace expansion in payload")


def case_refuted_routes_stay_high():
    for cmd in ("sh <<EOF\n%s\nEOF" % T, 'sh <<< "%s"' % T, "echo '%s' | cat | sh" % T, "f() { %s; }; f" % T):
        check("H-PERMS" in classes(cmd), "still HIGH: %r" % cmd)


CASES = [
    ("probe5_line_continuation_is_joined", case_probe5_line_continuation_is_joined),
    ("probe5_opaque_constructs_fail_closed", case_probe5_opaque_constructs_fail_closed),
    ("decode_routes_through_any_stages", case_decode_routes_through_any_stages),
    ("generated_opaque_x_families", case_generated_opaque_x_families),
    ("not_opaque", case_not_opaque),
    ("refuted_routes_stay_high", case_refuted_routes_stay_high),
    ("payload_with_expansion_is_unwrapped", case_payload_with_expansion_is_unwrapped),
    ("fp4a_quoted_dollar_in_substitution_not_ansi", case_fp4a_quoted_dollar_in_substitution_not_ansi),
    ("fp4a_ansi_c_in_substitution_still_opaque", case_fp4a_ansi_c_in_substitution_still_opaque),
]

if __name__ == "__main__":
    sys.exit(run_cases("test_bypass_b3r3", CASES))
