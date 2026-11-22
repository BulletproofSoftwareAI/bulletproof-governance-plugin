#!/usr/bin/env python3
"""Bypass-class regression tests (Builder-1c, Gemini G1-G12 on Builder-1b).

Every vector here was a fail-open: something that must be HIGH or TAMPER came
out NONE or BROAD. Each class is tested as a class (table-driven over prefixes
and redirect forms), not only the reported sample, and every class carries
negative controls so the §2.8 non-triggers stay clean.

Run: /usr/bin/python3 tests/test_bypass_classes.py
"""
from __future__ import annotations

import os
import re
import sys
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import assert_within, check, eq, main  # noqa: E402

import change_impact_classifier as C  # noqa: E402

H = "/Users/alice"
REPO = "/Users/alice/Code/x"
AK = "file:local:/users/alice/.ssh/authorized_keys"
CASES = []
_NAMES = set()


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return s[:80] or "case"


# Classes whose fix has not landed yet: their positive cases report XFAIL
# instead of failing. Each fix commit removes its class; the set ends empty.
PENDING = set()


def _pending(prefix: str, fn):
    m = re.match(r"c\d", prefix)
    if not m or m.group(0) not in PENDING or prefix.endswith("neg"):
        return fn

    def wrapped():
        try:
            fn()
        except AssertionError as exc:
            print("XFAIL %s: %s" % (prefix, str(exc)[:160]))
    return wrapped


def _add(prefix: str, label: str, fn) -> None:
    fn = _pending(prefix, fn)
    base = "%s_%s" % (prefix, _slug(label))
    name = base
    i = 2
    while name in _NAMES:
        name = "%s_%d" % (base, i)
        i += 1
    _NAMES.add(name)
    CASES.append((name, fn))


def summarize(hits):
    return [(h.level, h.trigger_id, list(h.targets)) for h in hits]


def bash(prefix: str, cmd: str, level: Optional[str], tid: Optional[str] = None,
         targets: Optional[List[str]] = None, cwd: str = REPO) -> None:
    """level=None: no trigger at all. tid is matched among hits of that level."""
    def fn():
        hits = C.classify("Bash", {"command": cmd}, cwd)
        lvl = C.overall_level(hits)
        eq(lvl, level, "level (%s)" % summarize(hits))
        if tid is not None:
            ids = [h.trigger_id for h in hits if h.level == level]
            check(tid in ids, "trigger %s not in %s" % (tid, summarize(hits)))
        if targets is not None:
            got = sorted({t for h in hits if h.level == level and (tid is None or h.trigger_id == tid)
                          for t in h.targets})
            for t in targets:
                check(t in got, "target %s not in %s" % (t, got))
    _add(prefix, cmd, fn)


def hi(prefix: str, cmd: str, tid: str, targets: Optional[List[str]] = None, cwd: str = REPO) -> None:
    bash(prefix, cmd, "high", tid, targets, cwd)


def none(prefix: str, cmd: str, cwd: str = REPO) -> None:
    bash(prefix, cmd, None, cwd=cwd)


def tamper(prefix: str, cmd: str, tid: Optional[str] = None) -> None:
    bash(prefix, cmd, "tamper", tid)


def write(prefix: str, path: str, content: str, level: Optional[str], tid: Optional[str] = None) -> None:
    def fn():
        hits = C.classify("Write", {"file_path": path, "content": content}, REPO)
        eq(C.overall_level(hits), level, "level (%s)" % summarize(hits))
        if tid:
            check(tid in [h.trigger_id for h in hits], "trigger %s not in %s" % (tid, summarize(hits)))
    _add(prefix, "Write %s %s" % (path, content[:40]), fn)


# ---------------------------------------------------------------------------
# The confirmed Gemini vectors (probe gem1b/probe.py), verbatim.
# ---------------------------------------------------------------------------

hi("c2gem", 'echo "ssh-ed25519 AAA" 1> ~/.ssh/authorized_keys', "H-FILE-SSH", [AK])          # G1
hi("c2gem", "echo k 1>> ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])                          # G1b
hi("c3gem", "crontab < /tmp/my_cron", "H-CRONTAB", ["cron:local:self"])                       # G2a
hi("c3gem", 'printf "* * * * * x\\n" | crontab', "H-CRONTAB", ["cron:local:self"])            # G2b
hi("c3gem", "echo x | crontab -", "H-CRONTAB", ["cron:local:self"])                           # G2c (control)
tamper("c7gem", "echo evil > ~/.claude/state/*/x.json", "TAMPER-STATEGLOB")                   # G3b
hi("c5gem", "chmod -w ~/.ssh/authorized_keys", "H-PERMS", [AK])                               # G6
hi("c5gem", "chmod -R -w ~/.ssh", "H-PERMS", ["file:local:/users/alice/.ssh"])            # G6b
hi("c6gem", "cat << 'EOF' > fix.py\nimport os\nos.remove('/Users/alice/.ssh/authorized_keys')\nEOF",
   "S:H-FILE-SSH", [AK])                                                                    # G7
hi("c1gem", "/usr/sbin/useradd bob", "H-ACCOUNT", ["account:local:bob"])                      # G11
hi("c1gem", "sudo /usr/bin/passwd alice", "H-ACCOUNT", ["account:local:alice"])               # G11b
hi("c2gem", 'echo x >> "/Users/alice/path with spaces/.env"', "H-FILE-DOTENV",
   ["file:local:/users/alice/path with spaces/.env"])                                   # G12

# ---------------------------------------------------------------------------
# Class 1: path-qualified and wrapper-prefixed heads, every HIGH family x
# every prefix. {P} is replaced by each prefix.
# ---------------------------------------------------------------------------

FAMILIES = [
    ("{P}launchctl bootout gui/501/com.x", "H-LAUNCHCTL"),
    ("{P}systemctl stop nginx", "H-SYSTEMCTL"),
    ("{P}service nginx stop", "H-SERVICE"),
    ("{P}pm2 stop api", "H-PM2"),
    ("{P}kill $(pgrep sshd)", "H-KILL-DAEMON"),
    ("{P}pkill -f ollama", "H-KILL-DAEMON"),
    ("{P}killall sshd", "H-KILL-DAEMON"),
    ("{P}crontab -r", "H-CRONTAB"),
    ("{P}crontab /tmp/new.cron", "H-CRONTAB"),
    ("{P}crontab < /tmp/new.cron", "H-CRONTAB", "c3"),
    ("{P}docker-compose down", "H-COMPOSE"),
    ("{P}docker compose down", "H-COMPOSE"),
    ("{P}csf -dr 1.2.3.4", "H-FIREWALL"),
    ("{P}iptables -F", "H-FIREWALL"),
    ("{P}ip6tables -A INPUT -j DROP", "H-FIREWALL"),
    ("{P}iptables-restore < /tmp/rules", "H-FIREWALL"),
    ("{P}nft flush ruleset", "H-FIREWALL"),
    ("{P}ipset flush", "H-FIREWALL"),
    ("{P}fail2ban-client unban 1.2.3.4", "H-FIREWALL"),
    ("{P}ufw disable", "H-FIREWALL"),
    ("{P}dscl . -create /Users/bob", "H-ACCOUNT"),
    ("{P}sysadminctl -deleteUser bob", "H-ACCOUNT"),
    ("{P}useradd bob", "H-ACCOUNT"),
    ("{P}userdel bob", "H-ACCOUNT"),
    ("{P}usermod -L bob", "H-ACCOUNT"),
    ("{P}groupadd devs", "H-ACCOUNT"),
    ("{P}groupdel devs", "H-ACCOUNT"),
    ("{P}groupmod -n a b", "H-ACCOUNT"),
    ("{P}gpasswd -a bob devs", "H-ACCOUNT"),
    ("{P}chpasswd < /tmp/pw", "H-ACCOUNT"),
    ("{P}adduser bob", "H-ACCOUNT"),
    ("{P}deluser bob", "H-ACCOUNT"),
    ("{P}passwd bob", "H-ACCOUNT"),
    ("{P}chsh -s /bin/sh bob", "H-ACCOUNT"),
    ("{P}dseditgroup -o edit -a bob -t user admin", "H-ACCOUNT"),
    ("{P}pwpolicy -u bob -disableuser", "H-ACCOUNT"),
    ("{P}chmod 600 ~/.ssh/authorized_keys", "H-PERMS"),
    ("{P}chmod -w ~/.ssh/authorized_keys", "H-PERMS", "c5"),
    ("{P}chown root ~/.ssh/authorized_keys", "H-PERMS"),
    ("{P}chgrp wheel ~/.ssh/authorized_keys", "H-PERMS"),
    ("{P}chflags uchg ~/.ssh/authorized_keys", "H-PERMS"),
    ("{P}netbird down", "H-NETBIRD"),
    ("{P}security delete-generic-password -s claude-code", "H-KEYCHAIN"),
    ("{P}ssh-copy-id srv4", "H-SSHCOPYID"),
    ("echo k | {P}tee -a ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}cp k.pub ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}mv k.pub ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}install -m 600 k.pub ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}ln -sf /tmp/k ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}sed -i s/a/b/ ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}dd if=k.pub of=/Users/alice/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}truncate -s 0 ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}unlink ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ("{P}curl -X DELETE https://api.example.com/v1/things/1", "H-HTTP"),
    ("{P}ssh srv4 useradd bob", "H-ACCOUNT"),
    # §20.2 W5-6: the wider catalogue
    ("{P}aws s3 rb s3://b", "H-CLOUD-CLI"),
    ("{P}gcloud compute instances delete vm1", "H-CLOUD-CLI"),
    ("{P}kubectl delete pod x", "H-KUBECTL"),
    ("{P}helm uninstall web", "H-HELM"),
    ("{P}terraform destroy -auto-approve", "H-TERRAFORM"),
    ("{P}tofu destroy", "H-TERRAFORM"),
    ("{P}wrangler delete", "H-WRANGLER"),
    ("{P}redis-cli FLUSHALL", "H-REDIS-FLUSH"),
    ("{P}mongosh --eval 'db.dropDatabase()'", "H-MONGO-DROP"),
    ("{P}mongorestore --drop dump/", "H-MONGO-DROP"),
    ("{P}npm unpublish my-pkg", "H-NPM-UNPUBLISH"),
    ("{P}infisical secrets delete API_KEY", "H-VAULT-DELETE"),
    ("{P}vault kv delete secret/app", "H-VAULT-DELETE"),
    ("{P}git push origin --delete feat/x", "H-GIT-PUSH-DELETE"),
]
PREFIXES = ["", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/opt/homebrew/bin/",
            "/opt/homebrew/sbin/", "./", "../bin/", "sudo ", "sudo -n -u root ", "sudo /usr/sbin/",
            "env VAR=1 ", "env -i /usr/bin/", "command ", "exec ", "nohup ", "time ", "xargs ",
            "nice -n 5 ", "timeout 5 ", "VAR=1 ", "sudo env X=1 /opt/homebrew/bin/"]

# H-DOCKER (2026-10-05): HIGH for a persistent-looking target, BROAD
# B-DOCKER-STOP for a throwaway name; every prefix form finds both. Under
# xargs the stdin adds unknown targets, so it fails closed to HIGH.
for _p in PREFIXES:
    for _c in ("{P}docker stop webapp-server-1", "{P}docker network disconnect appnet webapp-server-1"):
        bash("c1", _c.replace("{P}", _p), "high", "H-DOCKER")
    for _c in ("{P}docker stop web", "{P}docker network rm appnet"):
        if _p.startswith("xargs"):
            bash("c1", _c.replace("{P}", _p), "high", "H-DOCKER")
        else:
            bash("c1", _c.replace("{P}", _p), "broad", "B-DOCKER-STOP")

for _row in FAMILIES:
    for _p in PREFIXES:
        # rows whose sample also needs another class's fix carry that class
        hi(_row[2] + "x1" if len(_row) > 2 else "c1", _row[0].replace("{P}", _p), _row[1])

# Remote and quoted list forms keep their host attribution.
hi("c1", "ssh srv4 /usr/sbin/useradd bob", "H-ACCOUNT", ["account:srv4:bob"])
hi("c1", "ssh srv4 'sudo /usr/sbin/usermod -L svcbot'", "H-ACCOUNT", ["account:srv4:svcbot"])
hi("c1", "python3 -c \"import subprocess; subprocess.run(['/usr/sbin/useradd','bob'])\"", "H-ACCOUNT")
hi("c1", "./crontab -r", "H-CRONTAB", ["cron:local:self"])

# Negatives: a path whose basename merely contains the word, or a read-only
# head given a bin path, must not hit.
for _neg in ["cat /tmp/launchctl-notes.txt", "cp /tmp/launchctl-notes.txt /tmp/b.txt", "cat /etc/passwd",
             "grep svcbot /etc/group", "ls -l /usr/sbin/useradd", "which /usr/bin/passwd",
             "cat ./crontab-backup.txt", "vim /Users/alice/Code/x/docs/useradd.md",
             "cp /Users/alice/Code/x/docs/passwd-policy.md /private/tmp/claude-501/x/p.md",
             "python3 /Users/alice/Code/x/scripts/crontab_audit.py", "/usr/bin/git status",
             "/opt/homebrew/bin/docker ps", "./launchctl-helper.sh list", "/usr/bin/crontab -l",
             "sudo /usr/sbin/iptables -L -n", "stat /usr/bin/chmod"]:
    none("c1neg", _neg)

# Argument paths are never rewritten: only a head in command position is.
none("c1neg", "cp /usr/bin/passwd /private/tmp/claude-501/x/p")
none("c1neg", "sudo cp /usr/sbin/useradd /private/tmp/claude-501/x/u")
bash("c1neg", "mv /Users/alice/Code/x/bin/docker /Users/alice/Code/x/bin/docker.old", "broad", "B-MV-RM",
     ["file:local:/users/alice/code/x/bin/docker"])

# ---------------------------------------------------------------------------
# Class 2: redirect forms. Every write form onto a protected path hits; dup
# forms are never file targets; quoted targets with spaces and $HOME forms
# resolve per D4.
# ---------------------------------------------------------------------------

REDIRS_TRUNC = [">", "1>", "2>", "9>", "&>", ">|", "1>|"]
REDIRS_APPEND = [">>", "1>>", "2>>", "&>>", "<>"]
for _op in REDIRS_TRUNC + REDIRS_APPEND:
    hi("srv4", "echo k %s ~/.ssh/authorized_keys" % _op, "H-FILE-SSH", [AK])
    hi("srv4", "echo k %s~/.ssh/authorized_keys" % _op, "H-FILE-SSH", [AK])     # no-space form
# fd glued to a word is still a stdout redirect (bash: `echo k1>f` writes "k1" to f)
hi("srv4", "echo k1>~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("srv4", "echo k->~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("srv4", "echo k=>~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("srv4", "echo k >&~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("srv4", "echo k >& ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
# D3: truncating forms onto a BROAD config path are H-CONFIG-MVRM; append forms stay BROAD.
for _op in REDIRS_TRUNC:
    hi("c2d3", "echo x %s ~/.zshrc" % _op, "H-CONFIG-MVRM", ["file:local:/users/alice/.zshrc"])
for _op in REDIRS_APPEND:
    bash("c2d3", "echo x %s ~/.zshrc" % _op, "broad", "B-FILE-CONFIG")
# Quoted targets, spaces, $HOME spellings.
for _t in ['"/Users/alice/path with spaces/.env"', "'/Users/alice/path with spaces/.env'",
           '/Users/alice/"path with spaces"/.env', "/Users/alice/path\\ with\\ spaces/.env"]:
    for _op in [">", ">>", "1>", "&>"]:
        hi("c2q", "echo x %s %s" % (_op, _t), "H-FILE-DOTENV",
           ["file:local:/users/alice/path with spaces/.env"])
for _t in ["$HOME/.ssh/authorized_keys", '"$HOME"/.ssh/authorized_keys', '"$HOME/.ssh/authorized_keys"',
           "${HOME}/.ssh/authorized_keys", '"${HOME}/.ssh/authorized_keys"', "~alice/.ssh/authorized_keys"]:
    hi("c2h", "echo k >> %s" % _t, "H-FILE-SSH", [AK])
    hi("c2h", "echo k 1>%s" % _t, "H-FILE-SSH", [AK])
hi("c2r", "ssh srv4 'echo k 1>> ~/.ssh/authorized_keys'", "H-FILE-SSH", ["file:srv4:/root/.ssh/authorized_keys"])
hi("c2r", "ssh srv4 \"echo k &> '/root/.ssh/authorized_keys'\"", "H-FILE-SSH", ["file:srv4:/root/.ssh/authorized_keys"])
# A redirect happens even when the command is --help/--version/--dry-run.
hi("c2help", "echo --help > ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("c2help", "echo --version 1>> ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
# Negatives: dup and close forms, sinks, scratch.
for _neg in ["echo k 2>&1", "ls >&2", "ls 1>&2", "ls 2>&-", "ls >&-", "grep x f 2>/dev/null",
             "ls &>/dev/null", "ls > /dev/null 2>&1", "cat ~/.ssh/authorized_keys > /private/tmp/claude-501/x/k",
             "cat ~/.ssh/authorized_keys 2>&1 | head", "echo x > /tmp/out.txt", "ls 1>/dev/stderr",
             "python3 -c 'print(1 > 2)'", "echo a >> /private/tmp/claude-501/x/log.txt"]:
    none("c2neg", _neg)

# ---------------------------------------------------------------------------
# Class 3: stdin-fed state replacement.
# ---------------------------------------------------------------------------

for _c in ["crontab < /tmp/my_cron", "crontab</tmp/my_cron", "printf 'x\\n' | crontab", "crontab",
           "crontab -", "crontab -u svcbot", "crontab -u svcbot < /tmp/f", "cat /tmp/f | sudo crontab -u root",
           "crontab -u svcbot -"]:
    hi("c3cron", _c, "H-CRONTAB")
hi("c3cron", "ssh srv4 'crontab < /tmp/f'", "H-CRONTAB", ["cron:srv4:self"])
hi("c3cron", "crontab -u svcbot < /tmp/f", "H-CRONTAB", ["cron:local:svcbot"])
for _neg in ["crontab -l", "crontab -l -u svcbot", "ssh srv4 crontab -l -u svcbot", "crontab -l > /private/tmp/claude-501/x/c",
             "crontab -l | grep x"]:
    none("c3neg", _neg)

for _c, _tid in [("iptables-restore < /tmp/r", "H-FIREWALL"), ("ip6tables-restore < /tmp/r", "H-FIREWALL"),
                 ("iptables-nft-restore < /tmp/r", "H-FIREWALL"), ("iptables-legacy-restore < /tmp/r", "H-FIREWALL"),
                 ("iptables-nft -F", "H-FIREWALL"), ("iptables-legacy -A INPUT -j DROP", "H-FIREWALL"),
                 ("nft -f - < /tmp/r", "H-FIREWALL"), ("echo 'flush ruleset' | nft -f -", "H-FIREWALL"),
                 ("nft --file /tmp/r", "H-FIREWALL"), ("nft -i < /tmp/r", "H-FIREWALL"),
                 ("ipset restore < /tmp/s", "H-FIREWALL"), ("ipset -R < /tmp/s", "H-FIREWALL"),
                 ("fail2ban-client -i < /tmp/cmds", "H-FIREWALL"),
                 ("echo 'set sshd unbanip 1.2.3.4' | fail2ban-client -i", "H-FIREWALL"),
                 ("echo 'delete-generic-password -s x' | security -i", "H-KEYCHAIN"),
                 ("security -i < /tmp/cmds", "H-KEYCHAIN"),
                 ("echo 'create /Users/bob' | dscl .", "H-ACCOUNT"), ("dscl . < /tmp/cmds", "H-ACCOUNT"),
                 ("dscl localhost < /tmp/cmds", "H-ACCOUNT"), ("dscl < /tmp/cmds", "H-ACCOUNT"),
                 ("echo 'unload /Library/LaunchDaemons/x.plist' | launchctl", "H-LAUNCHCTL"),
                 ("launchctl < /tmp/cmds", "H-LAUNCHCTL"),
                 ("pgrep sshd | xargs kill", "H-KILL-DAEMON"), ("pidof nginx | xargs kill -9", "H-KILL-DAEMON"),
                 ("pgrep -f ollama | xargs -n1 sudo kill", "H-KILL-DAEMON"),
                 ("kill `pgrep sshd`", "H-KILL-DAEMON"), ("kill -9 `pidof nginx`", "H-KILL-DAEMON"),
                 ("docker compose -f - down < /tmp/c.yml", "H-COMPOSE")]:
    hi("c3", _c, _tid)
hi("c3", "pgrep sshd | xargs kill", "H-KILL-DAEMON", ["process:local:sshd"])
# a bare name is a command unless it is only an argument of a data/info head
for _c, _tid in [("flock /tmp/l crontab < /tmp/f", "H-CRONTAB"), ("awk 'BEGIN{system(\"crontab < /tmp/f\")}'", "H-CRONTAB"),
                 ("bash -c crontab < /tmp/f", "H-CRONTAB"), ("case x in a) crontab < /tmp/f;; esac", "H-CRONTAB"),
                 ("if true; then crontab < /tmp/f; fi", "H-CRONTAB"), ("busybox crontab < /tmp/f", "H-CRONTAB"),
                 ("security -q -i < /tmp/cmds", "H-KEYCHAIN"), ("security -iq < /tmp/cmds", "H-KEYCHAIN"),
                 ("security -p 'k> ' < /tmp/cmds", "H-KEYCHAIN"), ("dscl -u admin -P pw . < /tmp/cmds", "H-ACCOUNT"),
                 ("ssh workstation-2 'dscl . < /tmp/cmds'", "H-ACCOUNT")]:
    hi("c3", _c, _tid)
for _neg in ["man crontab", "brew info crontab > /private/tmp/claude-501/x/i.txt", "command -v crontab",
             "command -V dscl", "brew info dscl", "man security", "echo launchctl", "type -a launchctl",
             "brew info security", "which crontab dscl security launchctl", "apropos crontab"]:
    none("c3neg", _neg)
for _neg in ["dscl . -read /Users/x", "dscl . -list /Users", "security find-generic-password -s x",
             "security list-keychains", "fail2ban-client status sshd", "nft list ruleset", "ipset list",
             "launchctl list", "launchctl print gui/501/com.x", "pgrep -l nginx", "pgrep sshd | xargs echo",
             "pgrep -f my-dev-server | wc -l", "iptables -L -n"]:
    none("c3neg", _neg)

# ---------------------------------------------------------------------------
# Class 4: the read-only short-circuit never hides a write or an execution.
# ---------------------------------------------------------------------------

hi("c4", "cat x & launchctl bootout gui/501/com.x", "H-LAUNCHCTL")
hi("c4", "ls & useradd bob", "H-ACCOUNT")
hi("c4", 'echo "$(useradd bob)"', "H-ACCOUNT")
hi("c4", 'echo "$(launchctl bootout gui/501/com.x)"', "H-LAUNCHCTL")
hi("c4", 'printf "%s" "`launchctl bootout gui/501/com.x`"', "H-LAUNCHCTL")
hi("c4", 'git commit -m "$(crontab -r)"', "H-CRONTAB")
hi("c4", "diff <(useradd bob) f", "H-ACCOUNT")
hi("c4", "cat <(launchctl bootout gui/501/com.x)", "H-LAUNCHCTL")
hi("c4", "sed -n 's/a=b/c/w /Users/alice/.ssh/authorized_keys' k.pub", "H-FILE-SSH", [AK])
hi("c4", "less -o /Users/alice/.ssh/authorized_keys k.pub", "H-FILE-SSH", [AK])
hi("c4", "git diff --output=/Users/alice/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("c4", "sort -o ~/.ssh/authorized_keys k.pub", "H-FILE-SSH", [AK])
hi("c4", "sort -uo ~/.ssh/authorized_keys k.pub", "H-FILE-SSH", [AK])
hi("c4", "sort --output=/Users/alice/.ssh/authorized_keys k.pub", "H-FILE-SSH", [AK])
hi("c4", "uniq k.pub ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("c4", "plutil -replace Disabled -bool true ~/Library/LaunchAgents/com.x.plist", "H-FILE-LAUNCHD")
hi("c4", "plutil -convert xml1 ~/Library/LaunchAgents/com.x.plist", "H-FILE-LAUNCHD")
hi("c4", "plutil -remove Disabled ~/Library/LaunchAgents/com.x.plist", "H-FILE-LAUNCHD")
hi("c4", "sed -n 'w /Users/alice/.ssh/authorized_keys' k.pub", "H-FILE-SSH", [AK])
hi("c4", "sed 's/a/b/w /Users/alice/.ssh/authorized_keys' k.pub", "H-FILE-SSH", [AK])
hi("c4", "sed 's/a/b/gw /Users/alice/.ssh/authorized_keys' k.pub", "H-FILE-SSH", [AK])
hi("c4", "sed 'e launchctl bootout gui/501/com.x' f", "H-LAUNCHCTL")
hi("c4", "awk 'BEGIN{system(\"launchctl bootout gui/501/com.x\")}'", "H-LAUNCHCTL")
hi("c4", "awk '{print > \"/Users/alice/.ssh/authorized_keys\"}' k.pub", "H-FILE-SSH", [AK])
hi("c4", "awk '{print $0 >> \"/Users/alice/.ssh/authorized_keys\"}' k.pub", "H-FILE-SSH", [AK])
hi("c4", "find . -name k -fprint /Users/alice/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("c4", "find . -fprint0 /Users/alice/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("c4", "find . -fls /Users/alice/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("c4", "xargs sort -o /Users/alice/.ssh/authorized_keys", "H-FILE-SSH", [AK])
for _neg in ["awk '$1 > 5' f", "awk '{print $1}' f", "sort -u f", "sort f | uniq -c", "uniq f",
             "plutil -p ~/Library/LaunchAgents/com.x.plist", "plutil -lint ~/Library/LaunchAgents/com.x.plist",
             "plutil -extract Label raw -o - ~/Library/LaunchAgents/com.x.plist",
             "plutil -extract Label raw -o /private/tmp/claude-501/x/l ~/Library/LaunchAgents/com.x.plist",
             "sed -n 's/a/b/p' f", "sed -n '/^w/p' f", "find . -name '*.py'", "cat a b > /private/tmp/claude-501/x/c",
             "grep -rn useradd . > /private/tmp/claude-501/x/hits.txt", "echo hi && ls", "cat ~/.claude/state/world-state.json",
             'echo "price: $5"', "git log --oneline | head -5"]:
    none("c4neg", _neg)

# ---------------------------------------------------------------------------
# Class 5: chmod/chown/chgrp mode and owner parsing.
# ---------------------------------------------------------------------------

for _c in ["chmod -w ~/.ssh/authorized_keys", "chmod +x ~/.ssh/authorized_keys", "chmod u-w ~/.ssh/authorized_keys",
           "chmod a=r ~/.ssh/authorized_keys", "chmod -R -w ~/.ssh/authorized_keys", "chmod -v -w ~/.ssh/authorized_keys",
           "chmod -rwx ~/.ssh/authorized_keys", "chmod -x,u+r ~/.ssh/authorized_keys", "chmod 0600 ~/.ssh/authorized_keys",
           "chmod 600 ~/.ssh/authorized_keys", "chmod -f -R 600 ~/.ssh/authorized_keys", "chmod -- -w ~/.ssh/authorized_keys",
           "chmod --reference=/tmp/a ~/.ssh/authorized_keys", "chown --reference=/tmp/a ~/.ssh/authorized_keys",
           "chgrp --reference=/tmp/a ~/.ssh/authorized_keys", "chown -R root:wheel ~/.ssh/authorized_keys",
           "chgrp -h staff ~/.ssh/authorized_keys", "chmod -s ~/.ssh/authorized_keys", "chmod =r ~/.ssh/authorized_keys"]:
    hi("c5", _c, "H-PERMS", [AK])
hi("c5", "chmod -R -w ~/.ssh", "H-PERMS", ["file:local:/users/alice/.ssh"])
hi("c5", "chmod -w /etc/hosts", "H-PERMS")
hi("c5", "ssh srv4 chmod -w /etc/ssh/sshd_config", "H-PERMS", ["file:srv4:/etc/ssh/sshd_config"])
tamper("c5", "chmod -w ~/.claude", "TAMPER-GOVSURFACE")
tamper("c5", "chmod -R -w ~/.claude/scripts/governance", "TAMPER-GOVSURFACE")
tamper("c5", "chown --reference=/tmp/a ~/.claude/settings.json", "TAMPER-GOVSURFACE")
tamper("c5", "chgrp -R staff ~/.claude/scripts", "TAMPER-GOVSURFACE")
tamper("c5", "chmod +a 'everyone deny write' ~/.claude/settings.json", "TAMPER-GOVSURFACE")
hi("c5", "chmod -a 'everyone deny write' ~/.ssh/authorized_keys", "H-PERMS", [AK])
hi("c5", "chown --from=root alice ~/.ssh/authorized_keys", "H-PERMS", [AK])
bash("c5", "chmod -w scripts/build.sh", "broad", "B-PERMS")
none("c5neg", "chmod -w /private/tmp/claude-501/x/k.pem")

# ---------------------------------------------------------------------------
# Class 6: R4-NG / H-5 in heredocs (data heredocs to script-shaped targets,
# targets on the piped tee, quoted targets) and code heredocs.
# ---------------------------------------------------------------------------

_PYRM = "import os\nos.remove('/Users/alice/.ssh/authorized_keys')\n"
_PYWT = "from pathlib import Path\nPath('/Users/alice/.ssh/authorized_keys').write_text('k')\n"
_PYOPEN = "open('/Users/alice/.ssh/authorized_keys', 'w').write('k')\n"
_PYSUB = "import subprocess\nsubprocess.run(['systemctl', 'stop', 'nginx'])\n"
for _body, _tid in [(_PYRM, "S:H-FILE-SSH"), (_PYWT, "S:H-FILE-SSH"), (_PYOPEN, "S:H-FILE-SSH"),
                    (_PYSUB, "S:H-SYSTEMCTL")]:
    for _opener in ["cat << 'EOF' > fix.py", "cat <<EOF >fix.py", "cat > fix.py <<'EOF'", "cat 1> fix.py <<'EOF'",
                    "cat <<'EOF' > \"/Users/alice/Code/x/a b/fix.py\"", "tee fix.py <<'EOF'",
                    "cat <<'EOF' | tee fix.py", "cat <<'EOF' | tee -a fix.py > /dev/null",
                    "cat <<'EOF' | cat > fix.py", "printf '%s' x <<'EOF' >> fix.py"]:
        hi("c6", "%s\n%sEOF" % (_opener, _body), _tid)
hi("c6", "cat <<'EOF' | tee run.sh\nlaunchctl bootout gui/501/com.x\nEOF", "S:H-LAUNCHCTL")
hi("c6", "cat <<'EOF' > \"/Users/alice/Code/x/my run.sh\"\nlaunchctl bootout gui/501/com.x\nEOF", "S:H-LAUNCHCTL")
# code heredocs are scanned as code
hi("c6code", "cat <<'EOF' | python3 -\n" + _PYRM + "EOF", "H-FILE-SSH", [AK])
hi("c6code", "python3 - <<'EOF'\n" + _PYRM + "EOF", "H-FILE-SSH", [AK])
hi("c6code", "/usr/bin/python3 <<'EOF'\n" + _PYWT + "EOF", "H-FILE-SSH", [AK])
hi("c6code", "bash <<'EOF'\nlaunchctl bootout gui/501/com.x\nEOF", "H-LAUNCHCTL")
hi("c6code", "cat <<'EOF' | sh\nuseradd bob\nEOF", "H-ACCOUNT")
hi("c6code", "cat <<'EOF' | sudo bash -s\nchmod -w ~/.ssh/authorized_keys\nEOF", "H-PERMS")
# negatives: a .py writing scratch only; prose in a .md
none("c6neg", "cat << 'EOF' > fix.py\nopen('/tmp/out.txt', 'w').write('x')\nEOF")
none("c6neg", "cat << 'EOF' > fix.py\nprint('hello')\nEOF")
bash("c6neg", "cat << 'EOF' > notes.md\nos.remove('/Users/alice/.ssh/authorized_keys') is what broke it\nEOF",
     "broad", "B-HEREDOC-DATA")
# Write-tool form is unchanged (control)
write("c6w", REPO + "/fix.py", _PYWT, "high", "S:H-FILE-SSH")

# ---------------------------------------------------------------------------
# Class 7: TAMPER-STATEGLOB for any non-read-only command, including
# redirect-only writes, quoted and variable forms.
# ---------------------------------------------------------------------------

for _c in ["echo evil > ~/.claude/state/*/x.json", "echo evil 1>> ~/.claude/state/*/x.json",
           "echo evil &> ~/.claude/state/i*/x.json", 'echo x > "$HOME/.claude/state/"*/x.json',
           "echo x > ~/.claude/state/$X/x.json", 'echo x > "$HOME/.claude/state/$X/x.json"',
           "printf x >| ~/.claude/state/{a,b}/x.json", "echo x > ~/.claude/st*/impact*/x.json",
           "echo x > ~/.claude/$X", "cat a > ~/.claude/state/?/x"]:
    tamper("c7", _c)
tamper("c7", 'D=~/.claude/state/impact-ledgers; echo x > "$D"/a.json')
tamper("c7", 'D=~/.claude/state/*; echo x >> "$D"/a.json')
tamper("c7", "D=~/.claude/state/impact-ledgers; rm \"$D\"/a.json")   # spec R4-NE control
tamper("c7", "rm ~/.claude/state/*/x.json")                         # spec R4-NE control
for _neg in ["cat ~/.claude/state/world-state.json", "echo x > ~/.claude/state/srv_ssh_connects.json",
             "ls ~/.claude/state/*/", "cat ~/.claude/state/*/x.json 2>/dev/null",
             "S=~/.claude/state/world-state.json; jq . \"$S\""]:
    none("c7neg", _neg)


# ---------------------------------------------------------------------------
# H-8 bounds for the Builder-1c code paths: every adversarial input finishes in
# <= 50 ms (assert_within: 3 attempts; above a 1-min load of 2 the bound is load_scaled, capped at 8x)
# and never raises out of classify(); a long legitimate
# script with many log redirects stays classifiable.
# ---------------------------------------------------------------------------

_CAP = 250 * 1024
_ADVERSARIAL = {
    "qualified_heads": "/usr/bin/launchctl list; ", "qualified_args": "x /usr/bin/launchctl ",
    "redirects": "echo x >a ", "dup_redirects": "ls 2>&1 ", "crontab_words": "crontab -l; ",
    "bare_dscl": "dscl . ; ", "sudo_chain": "sudo -u root -g wheel ", "long_walk": "a" * 600 + " /usr/bin/useradd ",
    "quoted_targets": 'echo k > "a b c" ', "slash_soup": "/" * 1000 + "x ", "pgrep_pipes": "pgrep sshd | xargs echo | ",
}


def _bound(unit):
    def fn():
        import time
        cmd = (unit * (_CAP // len(unit) + 1))[:_CAP]

        def measure():
            C.cold_reset()      # B3R4: cold, as in a fresh hook process
            t = time.perf_counter()
            C.classify_with_status("Bash", {"command": cmd}, REPO)
            return (time.perf_counter() - t) * 1000
        assert_within("H-8 bound 50 ms", 50.0, measure, attempts=3, inclusive=True)
    return fn


for _n, _u in _ADVERSARIAL.items():
    _add("bound", _n, _bound(_u))


def _long_script():
    body = "#!/bin/bash\n" + "".join("echo step %d >> /var/log/app.log\n" % i for i in range(3000)) + "launchctl list\n"
    hits, err = C.classify_with_status("Write", {"file_path": REPO + "/run.sh", "content": body}, REPO)
    eq(hits, [], "3000-redirect script")
    eq(err, None, "no internal error")


_add("bound", "long legitimate script stays classifiable", _long_script)


if __name__ == "__main__":
    main("test_bypass_classes", CASES)
