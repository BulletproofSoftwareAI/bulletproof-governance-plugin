#!/usr/bin/env python3
"""Regression suite for secret_output_guard.py.

Written as a Python file rather than inline shell because building JSON payloads in
nested shell quoting can produce an invalid \\$ escape, which silently makes a DENY case
look like a PASS. The test harness must not be the weak link.
"""
import json
import os
import subprocess
import sys

GUARD = os.environ.get("GUARD") or os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "secret_output_guard.py")

# (label, command, expected)  expected in {"DENY", "pass"}
CASES = [
    # --- must DENY: real ways a secret reaches the transcript ---
    ("cat an .env",              "cat /opt/svcbot/.env",                                    "WRAP"),
    ("the 08-17 leak vector",    "docker compose config | grep -A1 ANTHROPIC_API_KEY",     "WRAP"),
    ("grep -A near TOKEN",       "grep -A2 BOT_TOKEN /root/.env",                          "WRAP"),
    ("printenv a secret",        "printenv STRIPE_WEBHOOK_SECRET",                         "WRAP"),
    ("bash -x a script",         "bash -x /opt/svcbot/tg-send.sh",                          "WRAP"),
    ("docker inspect env",       'docker inspect x --format "{{.Config.Env}}"',            "WRAP"),
    ("sed print an .env",        "sed -n 1,5p /root/.env",                                 "WRAP"),
    ("source then echo var",     "source /opt/svcbot/.env; echo $BOT_TOKEN",                "WRAP"),
    ("env dump piped",           "env | grep TOKEN",                                       "WRAP"),
    ("tail an .env",             "tail -5 /root/.env",                                     "WRAP"),
    ("base64 an .env",           "base64 /root/.env",                                      "WRAP"),
    ("python prints a token",    'python3 -c "print(open(\'/root/.env\').read())"',        "WRAP"),
    ("curl with a token",        "curl -H \"Authorization: Bearer $API_KEY\" https://x",   "WRAP"),

    # A heredoc is wrapped like any other command (eval reads its body and terminator).
    ("heredoc is wrapped",       "cat <<EOF > /root/.env\nBOT_TOKEN=x\nEOF",              "WRAP"),
    ("notes heredoc is wrapped", "cat > notes.md <<'EOF'\nput API_KEY in .env\nEOF",     "WRAP"),
    ("background cannot wrap",   "cat /root/.env &",                                       "DENY"),

    # --- newly ALLOWED: mentions secret material, cannot emit content ---
    ("cp backup an .env",        "cp -a /opt/svcbot/.env /opt/svcbot/.env.bak",              "pass"),
    ("chmod an .env",            "chmod 600 /opt/svcbot/.env",                              "pass"),
    ("ls -l an .env",            "ls -l /opt/svcbot/.env",                                  "pass"),
    ("stat an .env",             "stat -c %y /opt/svcbot/.env",                              "pass"),
    ("truncate an .env",         "truncate -s 0 /dev/shm/x.env",                           "pass"),
    ("find .env files",          "find /opt -maxdepth 2 -name x.env",                      "pass"),
    ("mv an .env",               "mv /tmp/a.env /tmp/b.env",                               "pass"),
    ("mkdir near .env",          "mkdir -p /tmp/d && touch /tmp/d/x.env",                  "pass"),

    # --- still allowed: output provably reduced ---
    ("hash only",                'v=x; printf %s "$v" | sha256sum | cut -c1-16',           "pass"),
    ("length only",              'echo len=${#BOT_TOKEN}',                                 "pass"),
    ("grep -c",                  "grep -c BOT_TOKEN /root/.env",                           "pass"),
    ("grep -l",                  "grep -l BOT_TOKEN /root/.env",                           "pass"),
    ("piped to redactor",        "cat /root/.env | python3 ~/.claude/scripts/governance/redact-secrets.py", "pass"),
    ("var NAMES only",           "grep -oE '^[A-Z_]+' /root/.env",                         "pass"),

    # --- unrelated commands must be untouched ---
    ("benign ls",                "ls -la /tmp",                                            "pass"),
    ("benign git log",           "git log --oneline -5",                                   "pass"),
    ("benign docker ps",         'docker ps --format "{{.Names}}"',                        "pass"),
]


def run(cmd):
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})
    r = subprocess.run([sys.executable, GUARD], input=payload, text=True,
                       capture_output=True, timeout=25)
    out = r.stdout.strip()
    if not out:
        return "pass"
    try:
        d = json.loads(out)
    except json.JSONDecodeError:
        return "BADJSON"
    hso = d.get("hookSpecificOutput", {})
    if hso.get("hookEventName") != "PreToolUse":
        return "NO-EVTNAME"          # would be silently discarded by the harness
    if hso.get("permissionDecision") == "deny":
        return "DENY"
    if hso.get("updatedInput", {}).get("command", "").find("redact-secrets.py") >= 0:
        return "WRAP"
    return "other"


def main():
    fails = 0
    for label, cmd, want in CASES:
        got = run(cmd)
        ok = got == want
        if not ok:
            fails += 1
        print("  %-6s want=%-6s %-26s%s" % (got, want, label, "" if ok else "   <<< MISMATCH"))
    print()
    print("  %d/%d passed" % (len(CASES) - fails, len(CASES)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
