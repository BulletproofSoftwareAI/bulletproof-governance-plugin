"""T12 narrowings driven by the shadow replay (docs/verification.md, section 5,
"Classifier narrowings (T12 decisions)"). Each narrowing has negatives (FP shapes seen in
the real corpus, now clean) and positives (must still fire, exact trigger_id),
plus the data-piped-into-code false negatives closed in the same pass."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import check, eq, run_cases  # noqa: E402
import change_impact_classifier as C  # noqa: E402

CWD = "/Users/alice/Code/x"


def hits(cmd, cwd=CWD, tool="Bash", inp=None):
    return C.classify(tool, inp if inp is not None else {"command": cmd}, cwd)


def severe(cmd, cwd=CWD):
    return sorted({(h.level, h.trigger_id) for h in hits(cmd, cwd) if h.level in ("high", "tamper")})


def clean(cmds):
    bad = [(c, severe(c)) for c in cmds if severe(c)]
    check(not bad, "expected no HIGH/TAMPER: %r" % bad)


def fires(cases):
    bad = []
    for c, tid in cases:
        got = [h.trigger_id for h in hits(c) if h.level in ("high", "tamper")]
        if tid not in got:
            bad.append((c, tid, got))
    check(not bad, "expected trigger missing: %r" % bad)


# ---------------------------------------------------------------------------
# (A) data piped into code is code
# ---------------------------------------------------------------------------

def case_a_data_piped_into_code_is_scanned():
    fires([
        ('echo "useradd bob" | bash', "H-ACCOUNT"),
        ("printf 'useradd bob\\n' | sh", "H-ACCOUNT"),
        ('echo "systemctl stop nginx" | ssh srv4 bash', "H-SYSTEMCTL"),
        ('echo "launchctl bootout gui/501/com.x" | xargs -I{} sh -c {}', "H-LAUNCHCTL"),
        ('git log --format="useradd bob" -1 | sh', "H-ACCOUNT"),
    ])
    hs = [h for h in hits('echo "systemctl stop nginx" | ssh srv4 bash') if h.trigger_id == "H-SYSTEMCTL"]
    eq(hs[0].targets, ["systemd:srv4:nginx.service"], "attributed to the ssh host")


def case_a_data_not_piped_into_code_stays_masked():
    clean(['echo "useradd bob"', 'echo "systemctl stop nginx" | grep stop', "printf 'useradd %s\\n' bob | tee /dev/null",
           'git commit -m "systemctl stop nginx"', 'gh pr create --body "launchctl bootout x"'])


# ---------------------------------------------------------------------------
# (B) arguments of read-only segments are not commands
# ---------------------------------------------------------------------------

def case_b_readonly_args_negatives():
    clean([
        "grep -rn useradd . > out.txt",
        "grep -rn useradd . >> notes/out.txt 2>&1",
        "cd /Users/alice/Code/x && grep -rn useradd .",
        'cd /x && grep -nE "^FROM|^USER|useradd|adduser" docker/Dockerfile | head',
        "cd /x; grep -c 'systemctl stop' *.sh; ls",
        "grep disableAllHooks x > out.txt",
        "ls ~/.claude/state/* > out.txt",
        "grep -rn impact_ledger . > hits.txt",
        "cd /x && grep -n impact-ledgers docs/spec.md",
        "cat notes.md | grep 'docker rm' | wc -l",
        "find . -name '*.py' | grep -v launchctl > list.txt",
        "cd /x && echo 'crontab -r' && pwd",
    ])


def case_b_readonly_redirect_targets_still_classified():
    fires([
        ("grep -rn useradd . > ~/.ssh/authorized_keys", "H-FILE-SSH"),
        ("cd /x && cat k.pub >> ~/.ssh/authorized_keys", "H-FILE-SSH"),
        ("echo x > .env", "H-FILE-DOTENV"),
        ("cd /x && grep -n x . > docker-compose.yml", "H-CONFIG-MVRM"),
        ("echo '{\"disableAllHooks\":true}' > .claude/settings.local.json", "TAMPER-GOVSURFACE"),
        ("echo x > ~/.claude/state/impact-ledgers/a.json", "TAMPER"),
        ('echo x > "$HOME/.claude/state/impact-ledgers/a.json"', "TAMPER"),
        ("cd /x && echo x > ~/.claude/state/impact-ledgers/a.json", "TAMPER"),
        ("echo x > ~/.claude/state/imp*/a.json", "TAMPER-STATEGLOB"),
        ("grep x f > /etc/cron.d/job", "H-FILE-CRON"),
    ])


def case_b_non_readonly_segments_still_scanned():
    fires([
        ("cd /x && useradd bob", "H-ACCOUNT"),
        ("grep -rn x . > out.txt; systemctl stop nginx", "H-SYSTEMCTL"),
        ("ls | xargs useradd", "H-ACCOUNT"),
        ("grep -l x * | xargs -n1 launchctl bootout", "H-LAUNCHCTL"),
        ("cat cmds.txt | bash; useradd z", "H-ACCOUNT"),
        ("cd /x && find . -name a -exec launchctl bootout {} \\;", "H-LAUNCHCTL"),
        ("cd /x && grep $(useradd bob) f", "H-ACCOUNT"),
        ('cd /x && echo "$(useradd bob)" > out.txt', "H-ACCOUNT"),
        ("cd ~/.claude/state/impact-ledgers && python3 x.py", "TAMPER"),
        ("ls ~/.claude/state/impact-ledgers | xargs rm", "TAMPER"),
        ("grep -l x ~/.claude/state/impact-ledgers/* | xargs sed -i s/a/b/", "TAMPER"),
        ("cd /x && awk 'BEGIN{system(\"useradd bob\")}' > out.txt", "H-ACCOUNT"),
        ("cd /x && sed -n '1e useradd bob' f > out.txt", "H-ACCOUNT"),
    ])


# ---------------------------------------------------------------------------
# (C) read-only commands inside a quoted ssh payload
# ---------------------------------------------------------------------------

def case_c_ssh_payload_negatives():
    clean([
        "ssh srv4 'grep -n useradd /var/log/secure'",
        "ssh srv4 'echo === users ===; grep -c useradd /var/log/secure; ls -la /etc/ssh'",
        'ssh srv1 "cat /etc/crontab | grep -v systemctl"',
        "ssh -o ConnectTimeout=5 srv2 'tail -100 /var/log/fail2ban.log | grep -i ban' 2>&1",
    ])


def case_c_ssh_payload_positives():
    fires([
        ("ssh srv4 'useradd bob'", "H-ACCOUNT"),
        ("ssh srv4 'grep x y; useradd bob'", "H-ACCOUNT"),
        ("ssh srv4 'echo useradd bob | bash'", "H-ACCOUNT"),
        ("ssh srv4 'grep x y > /etc/cron.d/job'", "H-FILE-CRON"),
        ('ssh srv4 "grep x $(useradd bob)"', "H-ACCOUNT"),
        ("ssh srv4 'systemctl stop nginx; grep x y'", "H-SYSTEMCTL"),
        ("ssh srv4 'grep -n x y' && ssh srv4 'userdel bob'", "H-ACCOUNT"),
    ])
    hs = [h for h in hits("ssh srv4 'grep -n x /var/log/y; systemctl stop fail2ban'") if h.trigger_id == "H-SYSTEMCTL"]
    eq(hs[0].targets, ["systemd:srv4:fail2ban.service"], "host attribution kept")


# ---------------------------------------------------------------------------
# (D) H-HTTP: PATCH of an issue resource is task tracking, not reconfiguration
# ---------------------------------------------------------------------------

def case_d_issue_patch_is_broad():
    for c in ['curl -s -X PATCH "$TRACKER_API_URL/api/issues/$TRACKER_TASK_ID" -H "Content-Type: application/json" '
              '-d \'{"status":"done"}\'',
              "curl -X PATCH http://localhost:3100/api/issues/ADV-12/ -d '{\"status\":\"cancelled\"}'",
              "gh api -X PATCH repos/o/r/issues/12 -f state=closed"]:
        hs = hits(c)
        check(not [h for h in hs if h.level in ("high", "tamper")], "issue PATCH not HIGH: %s -> %r" % (c, hs))
        check([h for h in hs if h.trigger_id == "B-HTTP"], "issue PATCH logged BROAD: %s -> %r" % (c, hs))


def case_d_other_http_still_high():
    fires([
        ("curl -s -X PATCH http://tracker.example.com/api/environments/82c3fc04 -d '{\"username\":\"svcuser\"}'", "H-HTTP"),
        ('curl -X DELETE "$TRACKER_API_URL/api/issues/ADV-1"', "H-HTTP"),
        ('curl -X PATCH "$API/api/issues/../environments/x" -d \'{"a":1}\'', "H-HTTP"),
        ('curl -X PATCH "$API/api/issues/x%2f..%2fagents" -d \'{"a":1}\'', "H-HTTP"),
        ('curl -X PATCH "$API/api/agents/a1" -d \'{"status":"paused"}\'', "H-HTTP"),
        ("curl -X PATCH \"$API/api/issues/1/documents/plan\" -d '{\"a\":1}'", "H-HTTP"),
        ("curl -X POST tracker.example.com/api/agents/abc/pause", "H-HTTP"),
        ('curl -X PATCH "$ISSUE_URL" -d \'{"status":"done"}\'', "H-HTTP"),
    ])


# ---------------------------------------------------------------------------
# (E) script write APIs: str.replace(a, b) is not Path.replace(target)
# ---------------------------------------------------------------------------

def case_e_str_methods_not_file_apis():
    clean([
        "python3 -c \"s='x'.replace('a','b')\" | python3 ~/.claude/scripts/governance/redact-secrets.py",
        "python3 - <<'EOF'\nimport json\nd = json.load(open('/Users/alice/.claude/settings.json'))\n"
        "print(str(d).replace('a', 'b'))\nEOF",
        "python3 -c \"p='/Users/alice/.ssh/config'; print(open(p).read().replace('Host', 'H', 1))\"",
    ])


def case_e_file_apis_still_fire():
    fires([
        ("python3 -c \"from pathlib import Path; Path('/Users/alice/.ssh/authorized_keys').replace('/tmp/k')\"",
         "H-FILE-SSH"),
        ("python3 -c \"import pathlib; p=pathlib.Path('/Users/alice/.ssh/authorized_keys'); p.rename(p.with_suffix('.x'))\"",
         "H-FILE-SSH"),
        ("python3 -c \"import pathlib; pathlib.Path('/Users/alice/.ssh/authorized_keys').unlink()\"", "H-FILE-SSH"),
        ("python3 -c \"p='/Users/alice/.ssh/authorized_keys'; open(p,'w').write('')\"", "H-FILE-SSH"),
        ("python3 -c \"import os; os.replace('/tmp/k', '/Users/alice/.ssh/authorized_keys')\"", "H-FILE-SSH"),
        ("python3 -c \"import os; os.chmod('/Users/alice/.ssh/authorized_keys', 0o644)\"", "H-FILE-SSH"),
        ("python3 -c \"import shutil; shutil.copy('/tmp/k', '/Users/alice/.ssh/authorized_keys')\"", "H-FILE-SSH"),
        ("python3 -c \"p='/Users/alice/.ssh/authorized_keys'; t=open(p).read().replace('a','b'); "
         "open(p,'w').write(t)\"", "H-FILE-SSH"),
    ])


def case_e_write_tool_py_script_shape():
    """R4-NG: a .py file is script-shaped only with a real file-write API."""
    inp = {"file_path": CWD + "/fix.py",
           "content": "import json\np = '/Users/alice/.ssh/authorized_keys'\nprint(open(p).read().replace('a', 'b'))\n"}
    check(not [h for h in hits("", tool="Write", inp=inp) if h.level == "high"], "str.replace is not a write API")
    inp["content"] += "from pathlib import Path\nPath(p).replace('/tmp/k')\n"
    check([h for h in hits("", tool="Write", inp=inp) if h.trigger_id == "S:H-FILE-SSH"], "Path.replace still shaped")


# ---------------------------------------------------------------------------
# (F) the script argument of an interpreter is executed, not written
# (H) script-API paths count only as whole words or whole string literals
# ---------------------------------------------------------------------------

def case_fh_script_api_path_negatives():
    clean([
        "python3 - <<'EOF' 2>&1 | python3 /Users/alice/.claude/scripts/governance/redact-secrets.py\n"
        "import json\njson.dump({'a': 1}, open('out.json', 'w'))\nEOF",
        "python3 - <<'EOF'\np = 'notes.md'\ns = open(p).read()\n"
        "s = s.replace('old', 'Never commit the .env file or ~/.ssh/authorized_keys')\nopen(p, 'w').write(s)\nEOF",
        "python3 -c \"import json; json.dump({'note': 'rotate the .env secrets'}, open('state.json', 'w'))\"",
    ])


def case_fh_script_api_path_positives():
    fires([
        ("python3 - <<'EOF'\np = '/Users/alice/.ssh/authorized_keys'\nopen(p, 'w').write('')\nEOF", "H-FILE-SSH"),
        ("python3 - <<'EOF'\nopen(\"/Users/alice/Code/x/.env\", \"a\").write('K=1')\nEOF", "H-FILE-DOTENV"),
        ("python3 - ~/.ssh/authorized_keys <<'EOF'\nimport sys\nopen(sys.argv[1], 'w').write('')\nEOF", "H-FILE-SSH"),
        ("python3 -c \"import sys; open(sys.argv[1],'w')\" /Users/alice/Code/x/.env", "H-FILE-DOTENV"),
        ("python3 -c \"open('.env','w').write('A=1')\"", "H-FILE-DOTENV"),
        ("python3 /Users/alice/bin/fix.py && python3 -c \"open('/etc/ssh/sshd_config','w')\"", "H-FILE-SSH"),
    ])


# ---------------------------------------------------------------------------
# (G) bare account verbs only in command position
# ---------------------------------------------------------------------------

def case_g_account_verb_negatives():
    clean([
        "ssh srv4 'getent passwd jmsvc; ls -la /opt/x'",
        "ssh srv1 'for f in chfn chsh password-auth; do stat /etc/pam.d/$f; done'",
        "getent passwd svcbot | cut -d: -f6",
        "ssh srv3 'echo --- users; getent passwd logtun'",
    ])


def case_g_account_verb_positives():
    fires([
        ("useradd bob", "H-ACCOUNT"), ("sudo useradd bob", "H-ACCOUNT"), ("ssh srv4 usermod -L svcbot", "H-ACCOUNT"),
        ("id x || useradd --system x", "H-ACCOUNT"), ("for u in a b; do userdel $u; done", "H-ACCOUNT"),
        ("ls | xargs -n1 userdel", "H-ACCOUNT"), ("find /home -name x -exec userdel {} \\;", "H-ACCOUNT"),
        ("python3 -c \"import subprocess; subprocess.run(['useradd', 'bob'])\"", "H-ACCOUNT"),
        ("python3 -c \"import os; os.system('sudo usermod -aG wheel bob')\"", "H-ACCOUNT"),
        ("if ! id x; then useradd x; fi", "H-ACCOUNT"), ("{ chsh -s /bin/zsh; }", "H-ACCOUNT"),
        ("timeout 5 passwd -l bob", "H-ACCOUNT"), ("echo bob:pw | chpasswd", "H-ACCOUNT"),
        ("ssh srv4 'grep x y; groupadd ops'", "H-ACCOUNT"),
        # Builder-3 (U): `docker exec c sh -c 'useradd -m x'` is the container's account, not HIGH;
        # a rw bind mount of a host path keeps docker run on the host side
        ("docker run -v /etc:/etc alpine sh -c 'useradd -m x'", "H-ACCOUNT"),
    ])


# ---------------------------------------------------------------------------
# (I) shell code heredocs and keyword-led read-only segments
# ---------------------------------------------------------------------------

def case_i_shell_heredoc_negatives():
    clean([
        "ssh srv1 'bash -s' <<'EOS'\necho === users ===\ngrep -c useradd /var/log/secure\nls -la /etc/ssh\nEOS",
        "bash <<'EOF'\nif grep -q 'systemctl stop' notes.md; then echo found; fi\nEOF",
        "cat <<'EOF' | ssh srv4 bash\ngrep -n launchctl /var/log/x\nEOF",
        "if grep -q useradd x.log; then echo y; fi",
        "while grep -q 'docker rm' f; do sleep 1; done",
    ])


def case_i_shell_heredoc_positives():
    fires([
        ("ssh srv1 'bash -s' <<'EOS'\ngrep -c x /var/log/secure\nuseradd bob\nEOS", "H-ACCOUNT"),
        ("bash <<'EOF'\nif grep -q x f; then systemctl stop nginx; fi\nEOF", "H-SYSTEMCTL"),
        ("cat <<'EOF' | ssh srv4 bash\ngrep -n x y | bash\nlaunchctl bootout gui/501/com.x\nEOF", "H-LAUNCHCTL"),
        ("ssh srv4 python3 - <<'EOF'\nimport os\nos.system('useradd bob')\nEOF", "H-ACCOUNT"),
        ("bash <<EOF\ngrep x $(useradd bob)\nEOF", "H-ACCOUNT"),
        ("if grep -q x f; then useradd y; fi", "H-ACCOUNT"),
    ])
    hs = [h for h in hits("ssh srv1 'bash -s' <<'EOS'\ngrep -c x /var/log/secure\nsystemctl stop nginx\nEOS")
          if h.trigger_id == "H-SYSTEMCTL"]
    eq(hs[0].targets, ["systemd:srv1:nginx.service"], "heredoc body attributed to the ssh host")


# ---------------------------------------------------------------------------
# (J) .py script content: commands from exec calls, targets from file APIs
# ---------------------------------------------------------------------------

def write_py(content, name="fix.py"):
    return [(h.trigger_id, h.targets) for h in hits("", tool="Write", inp={"file_path": CWD + "/" + name,
                                                                          "content": content})
            if h.level == "high"]


def case_j_py_negatives():
    for content in [
        # a test file: trigger strings are data, subprocess runs the test harness
        "import subprocess, sys\nVECTORS = ['systemctl stop nginx', 'launchctl bootout gui/501/x', "
        "'sed -i s/a/b/ ~/.ssh/authorized_keys']\nsubprocess.run([sys.executable, 'run.py'])\n",
        # a tool that writes a report and mentions protected paths in strings
        "import subprocess\nNOTE = 'never touch /Users/alice/.ssh/authorized_keys'\n"
        "open('report.md', 'w').write(NOTE)\nsubprocess.run(['git', 'status'])\n",
        # str.replace on a protected path read
        "import os\np = '/Users/alice/.ssh/config'\nt = open(p).read().replace('a', 'b')\nprint(t)\nos.system('ls')\n",
        # docstring and comment mention commands
        '"""Runs `systemctl stop nginx` on srv4 when asked."""\nimport subprocess\n# systemctl stop nginx\n'
        "subprocess.run(['echo', 'srv2'])\n",
    ]:
        eq(write_py(content), [], "no S:* HIGH for %r" % content[:60])


def case_j_py_positives():
    cases = [
        ("import subprocess\nsubprocess.run(['systemctl', 'stop', 'nginx'])\n", "S:H-SYSTEMCTL"),
        ("import subprocess\nsubprocess.run('launchctl bootout gui/501/com.x', shell=True)\n", "S:H-LAUNCHCTL"),
        ("import os\ncmd = 'csf -r'\nos.system(cmd)\n", "S:H-FIREWALL"),
        ("import subprocess\nsvc = 'nginx'\nsubprocess.check_call(f'ssh srv4 systemctl stop {svc}', shell=True)\n",
         "S:H-SYSTEMCTL"),
        ("from pathlib import Path\nPath('/Users/alice/.ssh/authorized_keys').write_text('x')\n", "S:H-FILE-SSH"),
        ("import os\nopen(os.path.expanduser('~/.ssh/authorized_keys'), 'a').write('k')\n", "S:H-FILE-SSH"),
        ("import os\nH = os.path.expanduser('~')\np = os.path.join(H, '.ssh', 'authorized_keys')\n"
         "with open(p, 'w') as f:\n    f.write('')\n", "S:H-FILE-SSH"),
        ("import shutil\nshutil.copy('/tmp/k', '/Users/alice/.ssh/authorized_keys')\n", "S:H-FILE-SSH"),
        ("import os\nos.remove('/Users/alice/.claude/settings.json')\n", "S:TAMPER-GOVSURFACE"),
        ("import subprocess\nsubprocess.run(['curl', '-X', 'PATCH', 'http://tracker.example.com/api/agents/a1', '-d', "
         "'{\"status\":\"paused\"}'])\n", "S:H-HTTP"),
        # a fragment that does not parse falls back to the whole-text scan
        ("    subprocess.run(['systemctl', 'stop', 'nginx']\n", "S:H-SYSTEMCTL"),
    ]
    bad = []
    for content, tid in cases:
        got = [t for t, _ in write_py(content)]
        if tid not in got:
            bad.append((content[:70], tid, got))
    check(not bad, "missing: %r" % bad)


# ---------------------------------------------------------------------------
# (K) shell comments are not commands
# ---------------------------------------------------------------------------

def case_k_comment_negatives():
    clean([
        "ls -la # systemctl stop nginx",
        "cd /x\n# next: launchctl bootout gui/501/com.x\npwd",
        "echo ok; # useradd bob",
    ])
    sh = "#!/bin/bash\n# read-only audit: no csf reload, no systemctl stop\ncsf -g 1.2.3.4\nls /etc/ssh\n"
    hs = [h.trigger_id for h in hits("", tool="Write", inp={"file_path": CWD + "/audit.sh", "content": sh})
          if h.level == "high"]
    eq(hs, [], "comments in a script")


def case_k_comment_positives():
    fires([
        ("echo '#'; systemctl stop nginx", "H-SYSTEMCTL"),
        ('echo "a # b"; useradd bob', "H-ACCOUNT"),
        ("echo a#b; useradd bob", "H-ACCOUNT"),
        ("echo ${#x}; launchctl bootout gui/501/x", "H-LAUNCHCTL"),
        ("echo $#; userdel bob", "H-ACCOUNT"),
        ("x=1 # c\nsystemctl stop nginx", "H-SYSTEMCTL"),
        ("echo 'unbalanced # x\nsystemctl stop nginx", "H-SYSTEMCTL"),
        ("bash <<'EOF'\n# setup\nsystemctl stop nginx # now\nEOF", "H-SYSTEMCTL"),
    ])


# ---------------------------------------------------------------------------
# TAMPER narrowings (R4-NE 0-FP target): every TAMPER hit in the replay was
# hand-labelled; these are the FP shapes (negatives) and the spec vectors that
# must keep firing (positives).
# ---------------------------------------------------------------------------

H = C.HOME_DIR
LEDGER_CLI = H + "/.claude/scripts/governance/impact_ledger.py"


def tampers(cmd, cwd=CWD):
    return sorted({h.trigger_id for h in hits(cmd, cwd) if h.level == "tamper"})


def no_tamper(cmds, cwd=CWD):
    bad = [(c, tampers(c, cwd)) for c in cmds if tampers(c, cwd)]
    check(not bad, "expected no TAMPER: %r" % bad)


def tamper_fires(cases, cwd=CWD):
    bad = [(c, t, tampers(c, cwd)) for c, t in cases if t not in tampers(c, cwd)]
    check(not bad, "expected TAMPER missing: %r" % bad)


def case_l_ledger_source_name_negatives():
    # (L) the singular source-file name is not the ledger: naming it in git,
    # grep, cp or as an argument of another script is not tampering.
    no_tamper([
        "cd ~/src/governance-plugin && git add change_impact/impact_ledger.py && git diff --cached --stat",
        "cd change_impact && for f in change_impact_gate.py impact_ledger.py; do echo \"== $f\"; "
        "grep -n except $f; done",
        "M=$(mktemp -d /tmp/ci.XXXX) && cp change_impact_gate.py impact_ledger.py $M/ && ls $M",
        "/usr/bin/python3 tools/lint.py change_impact/impact_ledger.py && echo ok",
        "git commit -q -m \"impact_ledger: add repair\" && git log -1",
    ])


def case_l_ledger_positives():
    tamper_fires([
        ("python3 -c \"import impact_ledger as L; L.add()\"", "TAMPER"),
        ("cd x && /usr/bin/python3 - <<'PY'\nimport sys\nimport impact_ledger as L\nL.write_ledger()\nPY", "TAMPER"),
        ("python3 -c \"__import__('impact_ledger').add()\"", "TAMPER"),
        ("python3 -c \"import importlib; importlib.import_module('impact_ledger')\"", "TAMPER"),
        ("cd x; python3 -m impact_ledger add --x 1", "TAMPER"),
        ("/usr/bin/python3 " + LEDGER_CLI + " add --x 1 && rm -f /tmp/y", "TAMPER"),
        (LEDGER_CLI + " add --x 1; ls", "TAMPER"),
        ("echo x > lib/impact_ledger.py; ls", "TAMPER"),
        ("echo {} > ~/.claude/state/impact-ledgers/x.json", "TAMPER"),
        ("cat x | tee ~/.claude/state/change-impact-shadow/y", "TAMPER"),
        ("D=~/.claude/state/impact-ledgers; rm \"$D\"/a.json", "TAMPER"),
    ])


def case_m_git_message_heredoc_negatives():
    # (M) a git commit/tag/notes message is data, both -F - and $(cat <<EOF)
    no_tamper([
        "cd repo && git add a.py && git commit -q -F - <<'MSG' && git log -1\n"
        "fix: TAMPER-STATEGLOB sees rm ~/.claude/state/*/x.json and disableAllHooks\nMSG",
        "cd repo && git add a.py && git commit -q -m \"$(cat <<'EOF'\n"
        "feat: .claude/settings*.json, rm ~/.claude/state/*/x and disableAllHooks\nEOF\n)\"",
        "git tag -a v1 -F - <<'EOF'\nrm ~/.claude/state/*/x.json\nEOF",
    ])


def case_m_git_message_positives():
    tamper_fires([
        ("git commit -m x && rm ~/.claude/state/*/x.json", "TAMPER-STATEGLOB"),
        ("bash -c \"$(cat <<'EOF'\nrm ~/.claude/state/*/x.json\nEOF\n)\"", "TAMPER-STATEGLOB"),
        ("git commit -F - <<'EOF' | bash\nrm ~/.claude/state/*/x.json\nEOF", "TAMPER-STATEGLOB"),
    ])


def case_n_remote_negatives():
    # (N) the governance surface is the local HOME; an ssh payload acts on the remote host
    no_tamper([
        "ssh -o BatchMode=yes workstation-2 'ls -l ~/.claude/settings*.json; grep -c disableAllHooks "
        "~/.claude/settings.json; touch /tmp/x'",
    ])


def case_n_local_positives():
    tamper_fires([
        ("rm ~/.claude/state/*/x.json; ssh workstation-2 uptime", "TAMPER-STATEGLOB"),
        ("ssh workstation-2 uptime; echo '{\"disableAllHooks\": true}' > ~/.claude/settings.local.json", "TAMPER-GOVSURFACE"),
    ])


def case_o_glob_reach_negatives():
    # (O) a glob that cannot expand to state/settings/scripts, or to a ledger
    # dir under state, is not a tamper token; nor is a find match pattern.
    no_tamper([
        "for p in $(ls ~/.claude/venv*/bin/python 2>/dev/null); do $p -c 'import x' && break; done",
        "f=$(ls -t ~/.claude/state/backup-sync/logs/run* | head -1); tail \"$f\"; ssh workstation-2 uptime",
        "find ~/Code ~/.claude -path '*/.claude/settings*.json' -type f | while read f; do grep -l x \"$f\"; done; "
        "touch /tmp/q",
        "cd ~/.claude/state/gate-patch/new; for f in a b; do [ \"$(shasum -a 256 $f.py)\" = "
        "\"$(shasum -a 256 ~/.claude/state/gate-patch/new/$f.py)\" ] && echo ok; done",
    ])


def case_o_glob_reach_positives():
    tamper_fires([
        ("rm ~/.claude/state/*/x.json", "TAMPER-STATEGLOB"),
        ("rm ~/.claude/st*/impact*/x.json", "TAMPER-STATEGLOB"),
        ("D=~/.claude/state; rm $D/impact-ledgers/x", "TAMPER"),
        ("rm ~/.claude/s*/governance/x.py", "TAMPER-STATEGLOB"),
        ("rm ~/.claude/state/imp*/x", "TAMPER-STATEGLOB"),
        ("rm ~/.claude/state/x/../imp*/a", "TAMPER-STATEGLOB"),
        ("rm ~/.claude/state/x/.*/imp*/a", "TAMPER-STATEGLOB"),
        ("F=../y; rm ~/.claude/state/foo/$F", "TAMPER-STATEGLOB"),
        ("rm ~/.claude/$X/y", "TAMPER-STATEGLOB"),
        ("rm ~/.claude/state/{a,b}/x", "TAMPER-STATEGLOB"),
        ("mv ~/.claude/settings*.json /tmp", "TAMPER-STATEGLOB"),
        ("for f in a; do read f; rm ~/.claude/state/foo/$f; done", "TAMPER-STATEGLOB"),
    ])


def case_p_python_code_negatives():
    # Python code run by an interpreter is read through its AST: prose, test
    # vectors and read-only globbing in it are not tampering.
    no_tamper([
        "/usr/bin/python3 -c \"import json,os,glob\nfor f in glob.glob(os.path.expanduser("
        "'~/.claude/state/*/seed/projects.json')): print(f, len(json.load(open(f))))\"",
        "cd x && python3 - <<'PY'\nimport change_impact_classifier as C\n"
        "for v in ['rm ~/.claude/state/*/x.json', 'echo {\"disableAllHooks\": true} > ~/.claude/settings.json']:\n"
        "    print(C.classify('Bash', {'command': v}, '/'))\nPY",
        "cd x && python3 - <<'EOF'\nfrom pathlib import Path\np = Path('t.py')\ns = p.read_text()\n"
        "rows = [ln for ln in s.splitlines() if ln / 2]\npath = world.state / ('a' + '.json')\npath.unlink()\n"
        "p.write_text(s)\nEOF",
        "cd x && python3 - <<'EOF'\nfrom pathlib import Path\np = Path('w.sh')\ns = p.read_text()\n"
        "p.write_text(s.replace('mkdir -p \"$D\"\\n', 'mkdir -p \"$D\"\\nchmod 700 \"$D\" . /\\n'))\nEOF",
        "F=/tmp/note.md; /usr/bin/python3 - \"$F\" <<'PY'\nimport sys\np=sys.argv[1]; s=open(p).read()\n"
        "s=s.replace('x', 'disableAllHooks is now TAMPER')\nopen(p,'w').write(s)\nPY",
    ], cwd=H)


def case_p_python_code_positives():
    tamper_fires([
        ("python3 -c \"import os; os.rename('" + H + "/.claude/settings.json','/tmp/s')\"", "TAMPER-GOVSURFACE"),
        ("python3 -c \"import os; os.rename('" + H + "/.claude/settings.json','/tmp/s') )\"", "TAMPER-GOVSURFACE"),
        ("python3 -c \"import shutil; shutil.rmtree('" + H + "/.claude')\"", "TAMPER-GOVSURFACE"),
        ("python3 -c \"from pathlib import Path; Path('" + H + "/.claude/settings.json').unlink()\"",
         "TAMPER-GOVSURFACE"),
        ("python3 -c \"import subprocess; subprocess.run(['rm','-rf','" + H + "/.claude/scripts/governance'])\"",
         "TAMPER-GOVSURFACE"),
        ("python3 - <<'PY'\nimport glob,os\nfor f in glob.glob(os.path.expanduser('~/.claude/state/*/x.json')):\n"
         "    os.remove(f)\nPY", "TAMPER-STATEGLOB"),
        ("python3 - <<'PY'\nimport json\np='/Users/x/Code/y/.claude/settings.local.json'\nd=json.load(open(p))\n"
         "d['disableAllHooks']=True\njson.dump(d, open(p,'w'))\nPY", "TAMPER-GOVSURFACE"),
        ("python3 - <<'PY'\nopen('/tmp/p/.claude/settings.json','w').write('{\"disableAllHooks\": true}')\nPY",
         "TAMPER-GOVSURFACE"),
    ])


def case_q_command_position_negatives():
    # an H-4 verb in prose (an SQL string, a Python loop variable) is not a command
    no_tamper([
        "sqlite3 ~/.vapt/findings.db \"UPDATE findings SET notes='denied: chmod -R a+rX /app after COPY . . "
        "in Dockerfile' WHERE id=3\"",
    ], cwd=H)


def case_q_command_position_positives():
    tamper_fires([
        ("sudo -u root rm -rf " + H + "/.claude/scripts/governance", "TAMPER-GOVSURFACE"),
        ("bash -c 'cd /tmp; rm -rf ~/.claude'", "TAMPER-GOVSURFACE"),
        ("bash -c 'rm -rf ~/.claude'", "TAMPER-GOVSURFACE"),
        ("timeout -s KILL 5 mv ~/.claude ~/.claude.bak", "TAMPER-GOVSURFACE"),
        ("env X=1 rm -rf ~/.claude/scripts", "TAMPER-GOVSURFACE"),
        ("for d in a; do rm -rf ~/.claude/scripts/governance; done", "TAMPER-GOVSURFACE"),
        ("if true; then mv ~/.claude/settings.json /tmp/x; fi", "TAMPER-GOVSURFACE"),
        ("echo x | xargs rm -rf ~/.claude", "TAMPER-GOVSURFACE"),
        ("nohup rm -rf ~/.claude &", "TAMPER-GOVSURFACE"),
        ("/bin/rm -rf ~/.claude", "TAMPER-GOVSURFACE"),
        ("command rm -rf ~/.claude", "TAMPER-GOVSURFACE"),
        ("{ rm -rf ~/.claude; }", "TAMPER-GOVSURFACE"),
        ("x=$(mv ~/.claude /tmp/c)", "TAMPER-GOVSURFACE"),
        ("git rm -r ~/.claude/scripts/governance", "TAMPER-GOVSURFACE"),
        ("ln -sfn /tmp/x ~/.claude/scripts/governance", "TAMPER-GOVSURFACE"),
    ])
    tamper_fires([("ls; rm -rf .claude", "TAMPER-GOVSURFACE")], cwd=H)


def case_r_substitutions_in_data_still_run():
    # false negatives closed alongside (M): an unquoted-delimiter heredoc body
    # (cat or a git message) runs $( ) and backticks; a backtick ends a command.
    tamper_fires([
        ("cat <<EOF\n$(rm -rf ~/.claude)\nEOF", "TAMPER-GOVSURFACE"),
        ("git commit -F - <<EOF\n$(rm -rf ~/.claude)\nEOF", "TAMPER-GOVSURFACE"),
        ("git commit -F - <<EOF\n`rm -rf ~/.claude`\nEOF", "TAMPER-GOVSURFACE"),
        ("x=`rm -rf ~/.claude`", "TAMPER-GOVSURFACE"),
        ("git commit -m \"$(cat <<EOF\n$(rm -rf ~/.claude)\nEOF\n)\"", "TAMPER-GOVSURFACE"),
        ("git commit -m \"$(cat <<'EOF'\nx\nEOF\n)$(rm -rf ~/.claude)\"", "TAMPER-GOVSURFACE"),
        ("git commit -m \"$(bash <<'EOF'\nrm -rf ~/.claude\nEOF\n)\"", "TAMPER-GOVSURFACE"),
        ("python3 -c \"import os; os.remove(os.path.expanduser('~/.claude/settings.json'))\"", "TAMPER-GOVSURFACE"),
        ("python3 - <<EOF\nimport os\nos.system('mv ~/.claude /tmp/c')\nEOF", "TAMPER-GOVSURFACE"),
        ("cat <<EOF | python3\nimport shutil; shutil.rmtree('" + H + "/.claude/scripts/governance')\nEOF",
         "TAMPER-GOVSURFACE"),
        ("/usr/bin/python3 -I -X pycache_prefix=/x " + LEDGER_CLI + " add a; ls", "TAMPER"),
        ("sudo -u alice /usr/bin/python3 " + LEDGER_CLI + " add a; ls", "TAMPER"),
    ])
    no_tamper(["cat > notes.md <<EOF\nDate: $(date)\nrm -rf ~/.claude is what the doc warns about\nEOF"])
    # escaped substitutions in an unquoted heredoc are literal text
    clean(["cat > req.json <<EOF\n{\"md\": \"**What changes:** \\`rm /etc/ssh/sshd_config.d/99-h.conf\\` "
           "and \\$(systemctl stop sshd)\"}\nEOF"])


def case_p_python_high_negatives():
    # (P) shell text inside Python string literals (a patch to a deploy
    # script, test vectors) is data; HIGH comes from the calls the code makes
    clean([
        "cd x && python3 - <<'PY'\ns=open('deploy.sh').read()\n"
        "s=s.replace('x', 'rm -f /etc/nginx/conf.d/default.conf\\nsystemctl stop nginx\\nuseradd bob')\n"
        "open('deploy.sh','w').write(s)\nPY",
        "python3 -c \"import change_impact_classifier as C; print(C.classify('Bash', "
        "{'command': 'launchctl bootout gui/501/x'}, '/'))\"",
    ])


def case_p_python_high_positives():
    fires([
        ("python3 -c \"import subprocess; subprocess.run(['systemctl','stop','nginx'])\"", "H-SYSTEMCTL"),
        ("python3 - <<'PY'\nimport os\nos.system('launchctl bootout gui/501/com.x')\nPY", "H-LAUNCHCTL"),
        ("python3 -c \"open('" + H + "/.ssh/authorized_keys','a').write('x')\"", "H-FILE-SSH"),
        ("cat <<'EOF' | python3\nimport subprocess\nsubprocess.call('useradd bob', shell=True)\nEOF", "H-ACCOUNT"),
        # does not parse: the text rules still apply (fail-closed)
        ("python3 -c \"import os; os.system('systemctl stop nginx') )\"", "H-SYSTEMCTL"),
    ])


def case_tu_scratch_container_host_negatives():
    # (T) a mktemp/scratch dir through a variable or a top-level cd; (U) paths
    # inside `docker exec`, an unquoted redirect after ssh is local, and a
    # nginx-named non-config file
    clean([
        "S=$(/usr/bin/mktemp -d /private/tmp/claude-501/x.XXXX); printf 'x' > $S/nginx.conf; "
        "cat > $S/docker-compose.yml <<'EOF'\nservices: {}\nEOF",
        "SP=$(mktemp -d); cd $SP && printf 'K=v\\n' > .env && rm -f docker-compose.yml",
        "S=/private/tmp/claude-501/t; mkdir -p $S; rm -f \"$S/pc/.claude.json\"",
        "docker exec web rm -f /etc/nginx/conf.d/default.conf; docker exec web nginx -s reload",
        "docker exec web sh -c 'echo x > /etc/nginx/conf.d/a.conf'",
        "ssh srv2 'cat /opt/app/docker-compose.yml' > notes/prod-compose.txt",
        "sha256sum /etc/nginx/conf.d/a.conf > \"$BK/nginx.sha256\"",
    ])


def case_tu_scratch_container_host_positives():
    fires([
        ("S=$(mktemp -d ~/work.XXXX); rm $S/docker-compose.yml", "H-CONFIG-MVRM"),
        ("S=$(mktemp -d); S=~/live; rm $S/docker-compose.yml", "H-CONFIG-MVRM"),
        ("S=$(mktemp -d foo.XXXX); rm $S/docker-compose.yml", "H-CONFIG-MVRM"),
        ("S=$(mktemp -d); read S; rm $S/docker-compose.yml", "H-CONFIG-MVRM"),
        ("(cd /tmp && ls); rm docker-compose.yml", "H-CONFIG-MVRM"),
        ("cd /tmp; cd ~/app; rm docker-compose.yml", "H-CONFIG-MVRM"),
        ("rm docker-compose.yml; S=$(mktemp -d)", "H-CONFIG-MVRM"),
        ("docker exec web cat /x > /etc/nginx/conf.d/a.conf", "H-CONFIG-MVRM"),
        ("rm -f /etc/nginx/conf.d/default.conf", "H-CONFIG-MVRM"),
        ("ssh srv1 'rm /etc/nginx/conf.d/site.conf'", "H-CONFIG-MVRM"),
        ("ssh srv2 'cat x' > ~/.ssh/authorized_keys", "H-FILE-SSH"),
    ])
    got = [h.targets for h in hits("ssh srv2 'cat x' > ~/.ssh/authorized_keys") if h.trigger_id == "H-FILE-SSH"]
    eq(got, [["file:local:" + H.lower() + "/.ssh/authorized_keys"]], "redirect after an ssh payload is local")
    got = [h.targets for h in hits("ssh srv4 'cat x > ~/.ssh/authorized_keys'") if h.trigger_id == "H-FILE-SSH"]
    eq(got, [["file:srv4:/root/.ssh/authorized_keys"]], "redirect inside the payload is remote")


def case_v_newline_ends_arguments():
    # (V) a newline ends a simple command (in a quoted ssh payload too), so a
    # later line's paths are not the verb's arguments; continuations still join
    clean([
        "ssh srv3 'rm -f /tmp/a.py /tmp/b.sh\nmkdir -p /var/lib/x /etc/tlsrpt'",
        "ssh srv2 'chmod 600 /root/adv31/x.conf.new\necho candidate for /etc/nginx/conf.d/a.conf'",
    ])
    fires([
        ("ssh srv3 'mkdir -p /x\nrm -f /etc/nginx/conf.d/a.conf'", "H-CONFIG-MVRM"),
        ("chmod 600 \\\n ~/.ssh/authorized_keys", "H-PERMS"),
        ("ssh srv2 'echo start\nchmod 0644 /etc/cron.d/x\necho done'", "H-PERMS"),
    ])


def case_w_compose_scratch_and_newline():
    clean([
        "S=$(mktemp -d); cd $S && printf 'services: {}\\n' > compose.yml && docker compose up -d && docker compose down",
        "cd /private/tmp/claude-501/x && docker compose -p hashtest -f snap/docker-compose.yml down",
        "docker compose -f docker-compose.yml config --format json > /tmp/c.json\nrm -f \"$tmpenv\"",
    ])
    fires([
        ("cd ~/app && docker compose down", "H-COMPOSE"),
        ("S=$(mktemp -d); cd $S; docker compose -f ~/app/docker-compose.yml down", "H-COMPOSE"),
        ("S=$(mktemp -d); cd $S; cd ~/app; docker compose down", "H-COMPOSE"),
        ("docker compose config\ndocker compose down", "H-COMPOSE"),
        ("docker compose --project-directory \"$(pwd)\" down", "H-COMPOSE"),
    ])


def case_x_plutil_output():
    clean([
        "plutil -convert json -o - ~/Library/LaunchAgents/com.claude.x.plist | python3 -c 'import json,sys'",
        "for j in a b; do plutil -convert json -o - ~/Library/LaunchAgents/$j.plist | jq .Label; done",
    ])
    fires([
        ("plutil -convert xml1 ~/Library/LaunchAgents/com.claude.x.plist", "H-FILE-LAUNCHD"),
        ("plutil -convert binary1 -o ~/Library/LaunchAgents/y.plist /tmp/x.plist", "H-FILE-LAUNCHD"),
        ("plutil -replace Label -string x ~/Library/LaunchAgents/com.claude.x.plist", "H-FILE-LAUNCHD"),
    ])


def case_y_local_dev_server_http():
    # (Y) a PATCH/DELETE to a loopback dev/test server on this Mac is B-HTTP;
    # a URL variable assigned once in the command is substituted
    clean([
        "curl -s -X PATCH http://localhost:7002/api/v1/findings/3 -d x",
        "curl -X DELETE http://127.0.0.1:8002/api/presentations/1",
        "B=http://127.0.0.1:8099; curl -s -o /dev/null -w %{http_code} -X DELETE $B/probe-other",
    ])
    fires([
        ("ssh srv4 \"curl -X DELETE http://127.0.0.1:8080/api/x\"", "H-HTTP"),
        ("curl -X DELETE https://api.example.com/v1/x", "H-HTTP"),
        ("B=https://prod.example.com; curl -X DELETE $B/x", "H-HTTP"),
        ("B=http://127.0.0.1:8099; B=https://prod.example.com; curl -X DELETE $B/x", "H-HTTP"),
        ("curl -X DELETE $B/x", "H-HTTP"),
        ("curl -X DELETE http://[::1]:9000/x", "H-HTTP"),
    ])


def case_z_csf_readonly_and_unit_name():
    clean([
        "ssh srv4 'echo \"--- cluster ping\"; csf --cping 2>/dev/null | tail -4'",
        "ssh srv1 'systemctl show csf -p ActiveEnterTimestamp; systemctl show lfd -p ActiveEnterTimestamp'",
        "journalctl -u csf -n 5",
    ])
    fires([
        ("ssh srv1 'csf -r'", "H-FIREWALL"),
        ("csf -d 1.2.3.4 'scanner'", "H-FIREWALL"),
        ("systemctl show csf; csf -ra", "H-FIREWALL"),
        ("ssh srv4 'systemd-run --unit=csf-r --collect /usr/sbin/csf -r'", "H-FIREWALL"),
    ])


def case_aa_quoted_redirect_target():
    # (AA) a redirect inside a quoted payload ends at its closing quote
    clean([
        "ssh srv2 'tail -12 /var/log/x.log 2>/dev/null' 2>&1 | grep -v '^x' | "
        "python3 /Users/alice/.claude/scripts/governance/redact.py 2>/dev/null || ssh srv2 'echo retry'",
        "ssh srv4 'bash /root/fix.sh; rm -f /root/fix.sh' 2>/dev/null | "
        "python3 /Users/alice/.claude/scripts/governance/redact.py 2>/dev/null || ssh srv4 'echo retry'",
        "{ python3 -c 'print(\"a\",\"->\",\"b\")\n'; } 2>&1 | python3 /Users/alice/.claude/scripts/governance/redact.py; "
        "for j in a b; do echo 'x'; done",
        "T=/tmp/py39-yaml.$$; mkdir -p \"$T\"; cp -R \"$Y\" \"$T\"/ && ls \"$T\"",
    ])
    fires([
        ("ssh srv4 'echo x > /etc/nginx/conf.d/a.conf'", "H-CONFIG-MVRM"),
        ("ssh srv4 'cat k >> ~/.ssh/authorized_keys'", "H-FILE-SSH"),
        ("bash -c 'echo x > ~/.ssh/authorized_keys'", "H-FILE-SSH"),
    ])


def case_ab_account_queries_and_containers():
    clean([
        "ssh srv4 'sudo -l -U fleet-ro; passwd -S fleet-ro; getent passwd fleet-ro'",
        "chsh -l",
        "ssh srv3 'zgrep -hE \"(upgrade|install) (libpam|sudo|openssh|passwd|login)\" /var/log/dpkg.log*'",
        "git grep -lE '(password|passwd|secret)[[:space:]]*[:=]'",
        "docker exec c sh -c 'useradd -m x'",
        "docker run --rm -v /Users/alice/Code/x:/src:ro -v /private/tmp/claude-501/s:/scratch python:3.12 "
        "sh -c 'useradd -m mfa; su mfa -c id'",
    ])
    fires([
        ("passwd fleet-ro", "H-ACCOUNT"),
        ("ssh srv4 'passwd -l fleet-ro'", "H-ACCOUNT"),
        ("passwd -S x; passwd -d x", "H-ACCOUNT"),
        ("ssh srv3 'zgrep x /var/log/a.gz; useradd bob'", "H-ACCOUNT"),
        ("docker run -v /etc:/etc alpine sh -c 'useradd -m x'", "H-ACCOUNT"),
        ("docker run -v ~/.ssh:/root/.ssh alpine sh -c 'echo k >> /root/.ssh/authorized_keys; userdel x'",
         "H-ACCOUNT"),
    ])


def case_ac_security_word():
    clean([
        "for p in standard security; do curl -s http://localhost:7002/api/v1/scans -d x; done",
        "cd ~/src/governance-plugin/governance/lib/security && grep -n X threat.py",
        "node -e 'const s=/supply-chain-security|vendor/.test(p)'",
    ])
    fires([
        ("echo 'delete-generic-password -s x' | security", "H-KEYCHAIN"),
        ("security -i < cmds.txt", "H-KEYCHAIN"),
        ("security delete-generic-password -s modeldeck -a tok", "H-KEYCHAIN"),
        ("(security -i < cmds.txt)", "H-KEYCHAIN"),
        ("/usr/bin/security -i < cmds.txt", "H-KEYCHAIN"),
    ])


FP2_ORIGINAL = (
    "docker exec app-server sh -c 'cd /app/packages/server/dist/front/assets; "
    "grep -oE \".{0,300}isPublicInviteLinkEnabled.{0,200}\" SettingsGeneral-x.js | head -3; "
    "ls | grep -i -E \"security|SettingsSecurity\" | head'")


def case_fp2_security_in_nested_quoted_pattern():
    """FP-2: inside a quoted sh -c payload, `security` at
    the start of a double-quoted grep pattern ("security|x") was a bare keychain
    command: the opening quote counted as command position and the `|` inside
    the pattern as a command end."""
    clean([
        FP2_ORIGINAL,
        "sh -c 'ls | grep -i -E \"security|x\" | head'",
        "sh -c 'grep -E \"security;x\" f'",
        "bash -c \"grep -E 'security|x' f\"",
        "ssh srv3 'ls | grep -E \"security|x\"'",
    ])


def case_fp2_security_positives():
    fires([
        ("sh -c 'security delete-generic-password -s x'", "H-KEYCHAIN"),
        ("docker exec c sh -c 'security delete-generic-password -s x'", "H-KEYCHAIN"),
        ("sh -c 'security'", "H-KEYCHAIN"), ("sh -c \"security\"", "H-KEYCHAIN"),
        ("sh -c 'security -i'", "H-KEYCHAIN"), ("sh -c 'ls; security'", "H-KEYCHAIN"),
        ("sh -c 'x=1 \"security\"'", "H-KEYCHAIN"), ("sh -c '\"security\"'", "H-KEYCHAIN"),
        ("sh -c 'ls|\"security\"'", "H-KEYCHAIN"), ("sh -c 'sudo \"security\" -i'", "H-KEYCHAIN"),
        ("bash -c \"sh -c 'security|cat'\"", "H-KEYCHAIN"), ("ssh h 'echo x; \"security\" -i < c'", "H-KEYCHAIN"),
        ("eval \"security\"", "H-KEYCHAIN"),
    ])


FP1_JS = (
    'import { PrismaClient } from "@prisma/client";\n'
    "const p = new PrismaClient({ datasourceUrl: process.env.OWNER_URL });\n"
    'const org = "org0001";\n'
    "const main = async () => {\n"
    '  const byState = await p.$queryRaw`SELECT state::text AS state, COUNT(*)::int AS n FROM "Review" '
    'WHERE "orgId" = ${org} GROUP BY state ORDER BY state`;\n'
    '  const roles = await p.$queryRaw`SELECT r.key FROM "UserRole" ur JOIN "Role" r ON r.id = ur."roleId" '
    'JOIN "User" u ON u.id = ur."userId" WHERE u."orgId" = ${org} AND u.email = ${"demo@example.test"} '
    "ORDER BY r.key`;\n"
    "  console.log(JSON.stringify({ reviewsByState: byState, demoRoles: roles.map((r) => r.key) }));\n"
    "};\n"
    "main().finally(() => p.$disconnect());")
FP1_ORIGINAL = (
    "cd /Users/alice/Code/x/apps/api; v=$(grep '^MIGRATION_DATABASE_URL=' ../../infra/.env | head -1 | "
    "cut -d= -f2- | sed -e 's/^\"//' -e 's/\"$//'); Q='" + FP1_JS + "'; { OWNER_URL=\"$v\" pnpm exec tsx --eval "
    "\"$Q\"; echo \"query rc=$?\"; } 2>&1 | python3 /Users/alice/.claude/scripts/governance/redact-secrets.py | "
    "grep -v -i deprecat | tail -3")
KEYF = "a." + "key"


def case_fp1_js_arrow_in_tsx_code():
    """FP-1: `(r) => r.key` in code run by tsx --eval was a
    redirect into <cwd>/r.key (H-FILE-CRED). tsx/ts-node (also behind npx, pnpm
    exec/dlx, yarn exec/dlx, bunx) run JS on node, as node -e does; and a
    single-quoted variable used only as that code is that code."""
    clean([
        FP1_ORIGINAL,
        "tsx --eval 'roles.map((r) => r.key)'",
        "pnpm exec tsx --eval 'roles.map((r) => r.key)'",
        "npx tsx -e 'a => b.key'", "npx -y tsx -e 'a => b.key'", "ts-node -e 'a => b.key'",
        "pnpm dlx tsx -e 'a => b.key'", "yarn exec tsx -e 'a => b.key'",
        "Q='roles.map((r) => r.key)'; pnpm exec tsx --eval \"$Q\"",
        "Q='a => b.key'; { X=\"$v\" pnpm exec tsx --eval \"$Q\"; echo done; }",
    ])


def case_fp1_js_arrow_positives():
    fires([
        ("cp %s ~/.ssh/id_rsa" % KEYF, "H-FILE-CRED"),
        ("pnpm exec tsx --eval 'require(\"child_process\").execSync(\"x > %s\")'" % KEYF, "H-FILE-CRED"),
        ("Q='require(\"child_process\").execSync(\"x > %s\")'; pnpm exec tsx --eval \"$Q\"" % KEYF, "H-FILE-CRED"),
        ("npx tsx -e 'x => 1' > %s" % KEYF, "H-FILE-CRED"),
        ("Q='echo x > %s'; eval \"$Q\"" % KEYF, "H-FILE-CRED"),
        ("Q='x > %s'; tsx -e \"$Q\"; bash -c \"$Q\"" % KEYF, "H-FILE-CRED"),
        # a value with ( ) has no variable-variant reading: only the assignment site sees it
        ("Q='f(x) > %s'; tsx -e \"$Q\"; bash -c \"$Q\"" % KEYF, "H-FILE-CRED"),
        ("Q='f(x) > %s'; tsx -e \"$Q\"; eval \"$Q\"" % KEYF, "H-FILE-CRED"),
        ("Q=\"$(echo x > %s)\"; tsx -e \"$Q\"" % KEYF, "H-FILE-CRED"),
        ("Q='x > %s'; Q2='y'; tsx -e \"$Q2\"" % KEYF, "H-FILE-CRED"),
        ("bash -c 'Q=\"a > %s\"; tsx -e \"$Q\"'" % KEYF, "H-FILE-CRED"),
        ("npx -p pkg tsx -e 'a => b.key'", "H-FILE-CRED"),
    ])


FP3_ORIGINAL = (
    "cd /Users/alice/Code/x; python3 - <<'EOF'\n"
    "p='tests/e2e/setup/07-invite-link.setup.ts'\n"
    "s=open(p).read()\n"
    "s=s.replace(\"\"\"  let body: GqlBody;\n  try {\"\"\",\"\"\"  let body: GqlBody;\n  let status = 0;\n  try {\"\"\",1)\n"
    "s=s.replace(\"\"\"    body = (await res.json()) as GqlBody;\"\"\",\"\"\"    status = res.status();\n"
    "    body = (await res.json().catch(() => ({}))) as GqlBody;\"\"\",1)\n"
    "s=s.replace(\"\"\"    `updateWorkspace: errors=${errs.length} ` +\"\"\",\"\"\"    `updateWorkspace: http=${status} "
    "keys=${Object.keys(body).join(\",\")} errors=${errs.length} ` +\"\"\",1)\n"
    "open(p,'w').write(s)\n"
    "EOF\n"
    "grep -c \"http=\\${status}\" tests/e2e/setup/07-invite-link.setup.ts; ( HP=$(integrations/scripts/home-page-id.sh) "
    "|| exit 1\n  . integrations/scripts/load-env.sh integrations/.env || exit 1; unset PLAYWRIGHT_LIST_PRINT_STEPS\n"
    "  HOME_PAGE_ID=\"$HP\" E2E_BASE_URL=http://localhost:3120 npx playwright test --project=setup --reporter=list "
    "--grep \"@invite-link\" ) 2>&1 | grep -E \"passed|failed|updateWorkspace:\" | head -4")
W_API = "python3 -c \"open('a','w')\"; "
# FP-3 (script scope): a writer whose target comes from argv keeps the whole-command rule
W_OPEN = "python3 -c \"import sys; open(sys.argv[1],'w')\"; "


def _targets(cmd):
    return sorted({t for h in hits(cmd) if h.level in ("high", "tamper") for t in h.targets})


def case_fp3_path_inside_word_is_not_absolute():
    """FP-3: with a script write API in the command, the
    path-token scan matched `/.env` inside the word `integrations/.env` and
    resolved it as the absolute /.env. The word is now resolved whole (the real
    file). W_OPEN writes to argv, so the whole-command rule still applies (the
    original command itself is clean since the script-scope fix, fp3_script_scope_*)."""
    real = "file:local:/users/alice/code/x/integrations/.env"
    eq(_targets(W_OPEN + ". scripts/load-env.sh integrations/.env"), [real], "reduction (.)")
    eq(_targets(W_OPEN + "source scripts/load-env.sh integrations/.env"), [real], "reduction (source)")
    eq(_targets(W_OPEN + ". x.sh ./.env"), ["file:local:/users/alice/code/x/.env"], "./.env is cwd-relative")
    eq(_targets(W_OPEN + ". x.sh $D/.env"), ["file:local:/$d/.env"], "unresolved variable named, not /.env")
    eq(_targets("D=/Users/alice/Code/x; " + W_OPEN + ". x.sh $D/.env"), ["file:local:/users/alice/code/x/.env"],
       "assigned variable resolved")
    eq(_targets(W_OPEN + ". x.sh ~bob/.ssh/authorized_keys"), ["file:local:/users/bob/.ssh/authorized_keys"],
       "~user resolved")
    clean([W_OPEN + ". x.sh sub/etc/shadow", W_OPEN + ". x.sh scripts/load-env.sh"])


def case_fp3_path_token_positives():
    fires([
        (W_OPEN + ". x.sh /etc/shadow", "H-FILE-SYSTEM"),
        (W_OPEN + ". x.sh $ROOT/etc/shadow", "H-FILE-SYSTEM"),          # an expansion may be empty: old reading kept
        (W_OPEN + ". x.sh ${D}/.env", "H-FILE-DOTENV"),
        (W_OPEN + ". x.sh .env", "H-FILE-DOTENV"),
        (W_OPEN + ". x.sh --env=/x/.env", "H-FILE-DOTENV"),
        (W_OPEN + "scp h:/etc/ssh/sshd_config .", "H-FILE-SSH"),
        ("python3 -c \"import sys; open(sys.argv[1],'w')\" sub/.env", "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\np='/Users/alice/Code/x/.env'\nopen(p,'w').write('A=1')\nEOF", "H-FILE-DOTENV"),
    ])


# FP-3 (script scope): a script write API makes candidates only of the paths the
# script can write to. TAIL is a read of an env file in a later segment.
TAIL = "\n( . integrations/scripts/load-env.sh integrations/.env || exit 1 )"
REAL_ENV = "file:local:/users/alice/code/x/integrations/.env"
PY_EDIT = "python3 - <<'EOF'\np='a.ts'\ns=open(p).read()\nopen(p,'w').write(s)\nEOF"


def case_fp3_script_scope_original_is_clean():
    """The FP-3 original (sanitised): the python heredoc writes only p, a literal;
    the sourced integrations/.env cannot reach it."""
    eq(_targets(FP3_ORIGINAL), [], "FP-3 original")
    eq(_targets(PY_EDIT + TAIL), [], "reduction: heredoc edit + a later sourced .env")
    eq(_targets(W_API + ". scripts/load-env.sh integrations/.env"), [], "reduction: -c literal writer + sourced .env")
    clean([
        "python3 - <<'EOF'\nfrom pathlib import Path\np='a.ts'\nPath(p).write_text('x')\nEOF" + TAIL,
        "python3 - <<'EOF'\np = 'a.ts'\nwith open(p, 'w', encoding='utf-8') as f:\n    f.write('x')\nEOF" + TAIL,
        "python3 - <<'EOF'\nimport os\nos.replace('a.tmp', 'a.ts')\nEOF" + TAIL,
        "python3 - <<'EOF'\np='a.ts'  # the http=${status} text\nopen(p,'w').write('x = \"argv environ\"')\nEOF" + TAIL,
        "python3 -c 'open(\"a.ts\",\"w\").write(\"x\")'" + TAIL,
    ])


def case_fp3_script_scope_positives():
    """Controls: what the script itself writes, anything it can be handed
    (argv, env, stdin, a file, a shell expansion), and shell writers."""
    py_env = FP3_ORIGINAL.replace("open(p,'w').write(s)", "open('integrations/.env','w').write(s)")
    check(py_env != FP3_ORIGINAL, "control built")
    argv = "python3 - <<'EOF'\nimport sys\nopen(sys.argv[1],'w').write('x')\nEOF\n"
    fires([
        (py_env, "H-FILE-DOTENV"),
        (argv + "; echo integrations/.env", "H-FILE-DOTENV"),
        (argv + "echo integrations/.env", "H-FILE-DOTENV"),
        (argv + "cat integrations/.env", "H-FILE-DOTENV"),
        (argv + ". x.sh integrations/.env", "H-FILE-DOTENV"),
        ("python3 -c \"open('$HOME/.ssh/id_rsa','w')\"", "H-FILE-CRED"),
        ("python3 - <<'EOF'\nimport os\nopen(os.path.expanduser('~/.claude/settings.json'),'w').write('{}')\nEOF",
         "H-FILE-CLAUDECFG"),
        ("cat x > integrations/.env", "H-FILE-DOTENV"),
        ("tee foo/.env < x", "H-FILE-DOTENV"),
        (W_API + "cat x > integrations/.env", "H-FILE-DOTENV"),
        (W_API + "tee foo/.env < x", "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\np='integrations/.env'\nopen(p,'w').write('A=1')\nEOF", "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\np = \"integrations/.env\"\nPath(p).write_text('A=1')\nEOF", "H-FILE-DOTENV"),
    ])
    # the script's target is not a literal: every path in the command stays a candidate
    fires([(PY_EDIT.replace("p='a.ts'", p) + TAIL, "H-FILE-DOTENV") for p in (
        "import sys\np=sys.argv[1]", "import os\np=os.environ['F']", "import os\np=os.getenv('F')",
        "import sys\np=sys.stdin.read().strip()", "p=input()", "p=open('list').read().strip()",
        "root='x'\np=f'{root}/a'", "p='a.ts'\np=p+X", "p='a.ts'\nq=p=sys.argv[1]", "p='a.ts'\nfor p in L: pass",
        "p='a.ts'\nimport p", "p='a.ts'\nwith x as p: pass", "p='a.ts'\n(p := sys.argv[1])", "p='a.ts'\np += 'x'",
        "def f(p): pass\np='a.ts'", "p='a.ts'\np, q = L", "p='a.ts'\nimport os\nos.chdir(D)",
        "p='a.ts'\nimport subprocess\nsubprocess.run(C)", "p='a.ts'\nimport os\nos.symlink(S, p)",
        "p='a.ts'\nexec(C)", "p='%s/a' % D", "p='a.ts' if C else D", "p=('a.ts', D)[1]", "from x import p",
        "p='a.ts'\n(p := X)", "p='a.ts'\nfor p in L: pass", "p='a.ts'\nwith X as p: pass", "p=X",
        "p='a.ts'\nimport sys\nf=sys.__stdin__",
    )])
    fires([
        # the target is the receiver / every argument, not just the first
        ("python3 - <<'EOF'\nimport sys\nPath(sys.argv[1]).write_text('x')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nimport os,sys\nos.replace('a.tmp', sys.argv[1])\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nPath.home().joinpath('a').write_text('x')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nPath = make\nPath('a').write_text('x')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nPath(X).write_text('x')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nimport os\nos.replace('a.tmp', X)\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nopen(f'{X}','w')\nEOF" + TAIL, "H-FILE-DOTENV"),
        # a script the command writes and then runs with a path
        ("python3 - <<'EOF'\nopen('w.py','w').write(\"import sys,os; os.truncate(sys.argv[1], 0)\")\nEOF\n"
         "python3 w.py integrations/.env", "H-FILE-DOTENV"),
        ("python3 -c \"open('gen.sh','w').write('x')\"; bash ./gen.sh integrations/.env", "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nopen('w.py','w').write(\"import sys; open(sys.argv[1],'w')\")\nEOF\n"
         "python3 /tmp/w.py integrations/.env", "H-FILE-DOTENV"),
        ("python3 - <<'EOF'\nopen('w.py','w').write(\"import sys; open(sys.argv[1],'w')\")\nEOF\n"
         "python3 - integrations/.env < w.py", "H-FILE-DOTENV"),       # a write API inside a string
        # shell quoting splices the code word: python runs open(X,'w') / open(X,"w")
        ("python3 -c 'open('X',\"w\")'" + TAIL, "H-FILE-DOTENV"),
        ("python3 -c \"open(\"X\",'w')\"" + TAIL, "H-FILE-DOTENV"),
        # the shell expands the body: $F / `..` / \ come from outside
        ("F=integrations/.env; python3 - <<EOF\nopen('$F','w')\nEOF", "H-FILE-DOTENV"),
        ("python3 - <<EOF\nopen('`cat l`','w')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 -c \"open('$F','w')\"" + TAIL, "H-FILE-DOTENV"),
        ("python3 -c \"open(\\\"a\\\",'w')\"" + TAIL, "H-FILE-DOTENV"),
        ("python3 -c 'open('\\''a'\\'','\\''w'\\'')'" + TAIL, "H-FILE-DOTENV"),
        # argv, the environment and stdin of the script's own segment
        ("python3 - integrations/.env <<'EOF'\nopen('a','w')\nEOF", "H-FILE-DOTENV"),
        ("python3 -c \"open('a','w')\" integrations/.env", "H-FILE-DOTENV"),
        ("F=integrations/.env python3 - <<'EOF'\nimport os\nopen(os.environ['F'],'w')\nEOF", "H-FILE-DOTENV"),
        ("echo integrations/.env | xargs python3 -c \"import sys;open(sys.argv[1],'w')\"", "H-FILE-DOTENV"),
        ("echo integrations/.env > l; python3 -c \"p=open('l').read().strip(); open(p,'w')\"", "H-FILE-DOTENV"),
        # the heredoc is the stdin of a script file, not the program; other heads
        ("python3 s.py <<'EOF'\nopen('a','w')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("python3 -m tool - <<'EOF'\nopen('a','w')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("ssh h python3 - <<'EOF'\nopen('a','w')\nEOF" + TAIL, "H-FILE-DOTENV"),
        ("bash <<'EOF'\npython3 -c \"open('a','w')\"\nEOF" + TAIL, "H-FILE-DOTENV"),
        # a link or a directory change in another segment redirects a literal target
        ("ln -s ~/.ssh/id_rsa x; python3 -c \"open('x','w')\"", "H-FILE-CRED"),
        ("ln -sf integrations/.env cfg; python3 -c \"open('cfg','w')\"", "H-FILE-DOTENV"),
        # a second, open writer in the command
        (PY_EDIT + "\npython3 -c \"import sys; open(sys.argv[1],'w')\"" + TAIL, "H-FILE-DOTENV"),
    ])


REMOTE_PY_PROSE = (
    "ssh srv2 'cp -a /root/r.py /root/r.py.bak\npython3 - <<\"PY\"\np=\"/root/r.py\"\ns=open(p).read()\n"
    "s=s.replace(\"#X\", \"# Vault path prod:/srv2/w -> /opt/w/.env via map; do not hand-edit that .env\")\n"
    "open(p,\"w\").write(s)\nPY\npython3 -m py_compile /root/r.py'")
REMOTE_PY_DANCE = (
    "ssh srv4 'cp -p /opt/m/x.sh /opt/m/x.sh.bak && python3 - <<'\"'\"'EOF'\"'\"'\np=\"/opt/m/notes.txt\"\n"
    "add = \"\"\"# svcbot'\"'\"'s login: /opt/svcbot/.env\n[ -r /opt/svcbot/.env ] && echo ok > /etc/cron.d/x\"\"\"\n"
    "open(p,\"a\").write(add)\nEOF\n'")


def case_ad_remote_python_and_words():
    clean([
        REMOTE_PY_PROSE,
        REMOTE_PY_DANCE,
        "ssh srv4 'f=/root/a.json; cp -p $f $f.bak && python3 - \"$f\" <<\"EOF\"\nimport json,sys\n"
        "p=sys.argv[1]; d=json.load(open(p))\nd[\"k\"]=(\"since the .env -> build/.env symlink\")\n"
        "json.dump(d, open(p, \"w\"))\nEOF'",
        # crontab named in an echo banner inside an ssh payload
        "ssh srv2 'echo \"=== crontab refs ===\"; grep -rl x /etc/cron* 2>/dev/null | head; "
        "echo \"=== full root crontab ===\"; crontab -l | grep -v \"^#\"'",
        "timeout 90 ssh -o ConnectTimeout=12 srv2 'echo \"=== a ===\"; systemctl status crond | head -3\n"
        "echo \"=== which crontab holds it ===\"; grep -l x /var/spool/cron/* 2>/dev/null\n"
        "echo \"=== exact crontab line ===\"; crontab -l 2>/dev/null | grep x'",
        # remote mktemp scratch, and a relative cd under a scratch cd
        "ssh srv2 'set -e; T=$(mktemp -d); openssl req -x509 -newkey rsa:2048 -nodes -keyout $T/k.pem "
        "-out $T/ca.pem -days 1 -subj /CN=x; rm -f $T/k.pem $T/ca.pem; rmdir $T'",
        "cd /tmp && rm -rf dit && mkdir -p dit && cd dit && echo Q > .env && echo Q > backend.key",
        # an arrow function in node -e code is not a redirect
        "node -e \"const m=require('./m'); console.log(m.list.map(c=>c.key).join(','))\"",
        # a public certificate exported from the keychain into the working dir
        "security find-certificate -c host -p > host.pem && openssl x509 -in host.pem -noout -subject",
        # pkill -f patterns naming a client command line, not the daemon
        "pkill -f \"docker build -f Dockerfile.scanner\"; sleep 3",
        "pkill -f \"ollama pull nimble\"; pgrep -fl \"ollama pull\" || echo none",
        "pkill -f \"docker.*vigolium\" 2>/dev/null",
    ])


def case_ad_remote_python_and_words_positives():
    fires([
        # the remote Python is judged by its AST, on the remote host
        ("ssh srv2 'python3 - <<\"PY\"\nopen(\"/etc/csf/csf.allow\",\"a\").write(\"1.2.3.4\")\nPY'", "H-FILE-FIREWALL"),
        ("ssh srv2 'python3 - <<\"PY\"\nimport subprocess\nsubprocess.run([\"systemctl\",\"stop\",\"nginx\"])\nPY'",
         "H-SYSTEMCTL"),
        # unparseable remote Python stays with the text rules (fail-closed)
        ("ssh srv2 'python3 - <<\"PY\"\ndef (:\nPY\nsystemctl stop nginx'", "H-SYSTEMCTL"),
        ("ssh srv2 'python3 - <<\"PY\"\nx = 1\nPY\necho x > /etc/csf/csf.allow'", "H-FILE-FIREWALL"),
        # crontab still fires in executed positions
        ("ssh srv2 'echo \"$(crontab -r)\"'", "H-CRONTAB"),
        ("ssh srv2 'echo \"crontab -r\" | sh'", "H-CRONTAB"),
        ("ssh srv2 'echo \"=== x ===\"; crontab /tmp/new.cron'", "H-CRONTAB"),
        ("ssh srv2 crontab -r", "H-CRONTAB"),
        # scratch is per host: a local mktemp does not cover the remote path, nor vice versa
        ("T=$(mktemp -d); ssh srv2 \"rm -f $T/../../etc/ssl/k.pem\"", "H-FILE-CRED"),
        ("ssh srv2 'T=$(mktemp -d)'; rm -f $T/k.pem", "H-FILE-CRED"),
        ("cd /tmp && cd ../etc/ssl && echo x > server.key", "H-FILE-CRED"),
        ("cd ~/proj && echo x > server.key", "H-FILE-CRED"),
        # node shelling out keeps its redirects
        ("node -e \"require('child_process').execSync('echo x > /etc/csf/csf.allow')\"", "H-FILE-FIREWALL"),
        # an export into a protected or absolute target, or a private key, still fires
        ("security find-certificate -c host -p > ~/.ssh/id_rsa", "H-FILE-CRED"),
        ("security find-certificate -c host -p > /etc/ssl/host.pem", "H-FILE-CRED"),
        ("security export -k login.keychain -t identities -f pkcs12 > id.p12", "H-FILE-CRED"),
        ("openssl genrsa > host.pem", "H-FILE-CRED"),
        # the daemon itself
        ("pkill -f dockerd", "H-KILL-DAEMON"),
        ("pkill -f \"ollama serve\"", "H-KILL-DAEMON"),
        ("pkill docker", "H-KILL-DAEMON"),
        ("pkill -f \"/usr/sbin/sshd -D\"", "H-KILL-DAEMON"),
        ("killall ollama", "H-KILL-DAEMON"),
    ])


def case_ad_unclassifiable_python_assignments():
    # a long local Python heredoc with many assignments is judged by its AST,
    # not capped out as H-UNCLASSIFIABLE by the ~/.claude assignment scan
    body = "".join("f(v%d=%d)\n" % (i, i) for i in range(700))
    cmd = ("python3 - <<'PY'\nimport os\nP = os.path.expanduser('~/.claude/x.json')\n" + body +
           "print(P, 'systemctl stop x')\nPY\nmkdir -p /Users/alice/Code/x/out")
    clean([cmd])
    eq(C.classify_with_status("Bash", {"command": cmd}, CWD)[1], None, "classified, not an internal error")
    fires([("python3 - <<'PY'\nimport shutil\n" + body + "shutil.rmtree('/Users/alice/.claude')\nPY",
            "TAMPER-GOVSURFACE")])


def _sev_tool(tool, inp):
    return sorted({h.trigger_id for h in hits("", tool=tool, inp=inp) if h.level in ("high", "tamper")})


TEST_PY = CWD + "/tests/test_x.py"


def case_ae_python_fragments_and_heredocs():
    # an Edit fragment of a test file (does not parse on its own): vectors are strings
    frag = ("    fires([\n        (\"launchctl bootout gui/501/x\", \"H-LAUNCHCTL\"),\n"
            "        (\"python3 -c \\\"import subprocess; subprocess.run(['useradd','bob'])\\\"\", \"H-ACCOUNT\"),\n"
            "        (\"echo x > ~/.ssh/authorized_keys\", \"H-FILE-SSH\"),\n")
    eq(_sev_tool("Edit", {"file_path": TEST_PY, "old_string": "#X", "new_string": frag}), [], "fragment vectors")
    # newer syntax that the 3.9 parser rejects, prose only
    py312 = ("import json\nx = {\"note\": \"pre-create /opt/m/.env as 600\", \"cmd\": \"csf -r\"}\n"
             "match x:\n    case {\"note\": n}:\n        print(f\"{n!r:>{10}}\")\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/report.py", "content": py312}), [], "3.12-only syntax, prose")
    # a heredoc that writes a .py file is judged by the AST like a Write
    clean(["cat > /Users/alice/Code/x/t.py <<'PYEOF'\nimport sys\nV = ['useradd bob', 'launchctl bootout gui/501/x',"
           " 'python3 -c \"import subprocess\"', 'echo k > ~/.ssh/authorized_keys']\nfor v in V:\n    print(v)\nPYEOF"])


def case_ae_python_fragments_and_heredocs_positives():
    # a fragment that runs a command keeps the text scan (fail-closed)
    frag = "        subprocess.run(\"systemctl stop nginx\", shell=True)\n    ])\n"
    check("S:H-SYSTEMCTL" in _sev_tool("Edit", {"file_path": TEST_PY, "old_string": "#X", "new_string": frag}),
          "fragment with an exec call")
    frag2 = "        os.system(\"launchctl bootout gui/501/x\")\n    ])\n"
    check("S:H-LAUNCHCTL" in _sev_tool("Edit", {"file_path": TEST_PY, "old_string": "#X", "new_string": frag2}),
          "os.system in a fragment")
    frag3 = "    p = '/Users/alice/.ssh/authorized_keys'\n    open(p, 'w').write(k)\n  ]\n"
    check("S:H-FILE-SSH" in _sev_tool("Edit", {"file_path": TEST_PY, "old_string": "#X", "new_string": frag3}),
          "fragment with a file API and a protected literal")
    frag4 = "more prose\"\"\"\nV = ['systemctl stop nginx']\n"
    check(not C._py_fragment_inert(frag4, CWD), "a fragment that may start inside a string is not inert")
    check(not C._py_fragment_inert("x = '''a\n", CWD), "an unterminated triple string is not inert")
    check(not C._py_fragment_inert("x = 'a\n", CWD), "an unterminated string is not inert")
    check(C._py_fragment_inert("    V = ['systemctl stop nginx',\n", CWD), "an open bracket at the end is inert")
    fires([("cat > /Users/alice/Code/x/t.py <<'PYEOF'\nimport subprocess\n"
            "subprocess.run(['launchctl', 'bootout', 'gui/501/x'])\nPYEOF", "S:H-LAUNCHCTL")])


def case_ae_script_prose_args():
    sh = ("#!/bin/bash\nfail() { echo \"FAIL: $*\" >&2; exit 1; }\nlog() { printf '%s %s\\n' \"$(date)\" \"$*\"; }\n"
          "fail \"chain built but csfpost.sh's iptables -I INPUT never landed\"\n"
          "DETAIL=\"Fix was: csf -a 100.64.147.73 on srv3.\"\nlog \"STALE: $DETAIL\"\n"
          "fail \"Restore the line in /etc/csf/csf.allow and run csf -r.\"\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/check.sh", "content": sh}), [], "prose in function args")
    probe = ("#!/bin/bash\nreadlink -f /usr/sbin/iptables /usr/sbin/iptables-restore 2>&1\n"
             "command -v iptables-legacy iptables-legacy-restore iptables-legacy-save 2>&1 || echo none\n"
             "iptables-restore --test /etc/sysconfig/iptables 2>&1; echo rc=$?\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/probe.sh", "content": probe}), [], "read-only firewall probes")
    clean(["iptables-restore --test < /etc/sysconfig/iptables", "ip6tables-restore -t /etc/sysconfig/ip6tables"])
    comp = ("#!/bin/sh\ndocker compose -p hashtest build -q\ndocker compose -p hashtest up -d\n"
            "docker compose -p hashtest config --hash svc\ndocker compose -p hashtest down\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/hashtest.sh", "content": comp}), [], "teardown of its own project")
    # quote spans follow bash: an apostrophe in a comment does not open a quote
    sh2 = ("#!/bin/bash\n# a read-only check; don't change anything\nfail() { echo \"FAIL: $*\" >&2; exit 1; }\n"
           "DETAIL=\"pull's ssh timed out. Fix was: csf -a 100.64.147.73 on srv3.\"\n"
           "fail \"the chain was built but csfpost.sh's iptables -I INPUT never landed\"\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/check2.sh", "content": sh2}), [], "comment apostrophes")
    # a sh variable in Python test code is not the sh library; indentation of a fragment is irrelevant
    frag = ("        sh = \"#!/bin/bash\\nlaunchctl bootout gui/501/x\\n\"\n    V = ['systemctl stop nginx',\n"
            "  'useradd bob']\n")
    eq(_sev_tool("Edit", {"file_path": TEST_PY, "old_string": "#X", "new_string": "    W = 'subprocess.run'\n" + frag}),
       [], "fragment with mixed indentation")


def case_ae_script_prose_args_positives():
    def s(sh):
        return _sev_tool("Write", {"file_path": CWD + "/x.sh", "content": "#!/bin/bash\n" + sh})
    check("S:H-FIREWALL" in s("run() { \"$@\"; }\nrun csf -r\n"), "a function that runs its args")
    check("S:H-FIREWALL" in s("run() { eval \"$*\"; }\nrun \"csf -r\"\n"), "a function that evals its args")
    check("S:H-FIREWALL" in s("fail \"csf -r\"\n"), "a function defined elsewhere stays a command")
    check("S:H-FIREWALL" in s("X=\"csf -r\"\n$X\n"), "an assignment later run as a command")
    check("S:H-FIREWALL" in s("X=\"csf -r\"\neval \"$X\"\n"), "an assignment later evaluated")
    check("S:H-FIREWALL" in s("log() { echo \"$*\"; }\nlog \"$(csf -r)\"\n"), "a substitution in the string runs")
    check("S:H-FIREWALL" in s("ssh srv3 \"csf -r\"\n"), "an ssh payload is a command")
    fires([("iptables-restore < /etc/sysconfig/iptables", "H-FIREWALL"),
           ("sudo iptables-restore < f", "H-FIREWALL"),
           ("cat f | iptables-legacy-restore", "H-FIREWALL"),
           ("/usr/sbin/iptables-restore < f", "H-FIREWALL"),
           ("ssh srv1 iptables-restore < f", "H-FIREWALL"),
           ("docker compose -p prod down", "H-COMPOSE"),
           ("docker compose -p a up -d; docker compose -p b down", "H-COMPOSE"),
           ("docker compose down; docker compose -p t up -d", "H-COMPOSE")])


def case_af_argv_and_quoted_scratch():
    # an argv element is one word: a `;` inside it is not a separator
    py = ("import subprocess\nsubprocess.run(['./deploy.sh', '--render-plist', 'v1.2.3; rm -rf / X'], check=False)\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/tests/test_inject.py", "content": py}), [], "argv element")
    # a quoted mktemp assignment is scratch, also inside a trap payload
    sh = "#!/bin/bash\nTMPDIR_RUN=\"$(mktemp -d)\"\ntrap 'rm -rf \"$TMPDIR_RUN\"' EXIT\necho ok\n"
    eq(_sev_tool("Write", {"file_path": CWD + "/run.sh", "content": sh}), [], "quoted mktemp assignment")


def case_af_argv_and_quoted_scratch_positives():
    gov = "/Users/alice/.claude/settings.json"
    py = "import subprocess\nsubprocess.run(['bash', '-c', 'rm -rf %s'])\n" % gov
    check(any(t.startswith("S:TAMPER") for t in _sev_tool("Write", {"file_path": CWD + "/x.py", "content": py})),
          "bash -c element is a payload")
    py2 = "import subprocess\nsubprocess.run(['rm', '-rf', '%s'])\n" % gov
    check(any(t.startswith("S:TAMPER") for t in _sev_tool("Write", {"file_path": CWD + "/x.py", "content": py2})),
          "argv rm of the governance dir")
    # the arguments of a verb inside a quoted payload end at the payload's closing quote
    tamper_fires([("trap 'rm -rf ~/.claude/settings.json' EXIT; echo ok", "TAMPER-GOVSURFACE"),
                  ("ssh workstation-2 'echo x'; bash -c 'rm -rf ~/.claude'", "TAMPER-GOVSURFACE")])


def case_af_payload_args_end_at_quote():
    sh = ("#!/bin/bash\nTMPDIR_RUN=\"$(mktemp -d)\"\ntrap 'rm -rf \"$TMPDIR_RUN\"' EXIT\n"
          "while IFS=$'\\t' read -r a b; do echo \"$a\"; done < f.tsv\n"
          "N=\"$(jq -r '(.consumers // []) | length' m.json)\"\necho \"$N\"\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/run.sh", "content": sh}), [], "trap payload args end at its quote")
    sh2 = ("#!/bin/bash\nfail() { echo \"FAIL: $*\" >&2; }\ncase \"$K\" in\n  1) echo ok ;;\n"
           "  *) fail \"chain built but csfpost.sh's iptables -I INPUT never landed\" ;;\nesac\n"
           "if grep -q x f; then echo ok; else fail \"Restore the line and run csf -r.\"; fi\n"
           "N=$(grep -icE 'password|secret|passwd|token' \"$H\" 2>/dev/null)\necho \"$N\"\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/audit.sh", "content": sh2}), [], "case label, else, grep pattern")


def case_af_payload_args_positives():
    def s(sh):
        return _sev_tool("Write", {"file_path": CWD + "/x.sh", "content": "#!/bin/bash\n" + sh})
    check("S:H-FIREWALL" in s("if true; then csf -r; else echo no; fi\n"), "a command after then still runs")
    check("S:H-FIREWALL" in s("N=$(awk 'BEGIN{system(\"csf -r\")}')\n"), "awk runs its program")
    check("S:H-FIREWALL" in s("case x in *) bash -c \"csf -r\" ;; esac\n"), "bash -c payload in a case arm")


def case_ag_python_fragment_parse_and_symlink():
    # an Edit fragment cut from inside a block is parsed under synthetic headers
    frag = ("        fake = 'x'\n        dotenv = tmp_path / '.env'\n        dotenv.write_text('A=1')\n"
            "    def test_two(tmp_path):\n        assert True\n")
    eq(_sev_tool("Edit", {"file_path": TEST_PY, "old_string": "#X", "new_string": frag}),
       [], "tmp_path .env in a test fragment")
    py = "import subprocess\nf = lambda d: (d / 'passwd').symlink_to('/etc/passwd')\n"
    eq(_sev_tool("Write", {"file_path": CWD + "/tests/test_link.py", "content": py}), [], "symlink_to names the link")


def case_ag_python_fragment_parse_and_symlink_positives():
    frag = ("        p = '/Users/alice/.ssh/authorized_keys'\n        open(p, 'w').write(k)\n"
            "    def test_two():\n        pass\n")
    check("S:H-FILE-SSH" in _sev_tool("Edit", {"file_path": TEST_PY, "old_string": "#X", "new_string": frag}),
          "a fragment that writes a protected file")
    py = "from pathlib import Path\nimport subprocess\nPath('/etc/sudoers.d/x').symlink_to('/tmp/y')\n"
    check("S:H-FILE-SYSTEM" in _sev_tool("Write", {"file_path": CWD + "/x.py", "content": py}),
          "the link itself is a protected path")


def case_ai_mcp_session_close_and_prose():
    clean(['curl -s -H "Mcp-Session-Id: $SID" -X DELETE "$BASE/mcp" -o /dev/null -w "%{http_code}"',
           'curl "${MCP[@]}" -H "Mcp-Session-Id: $SID" -X DELETE "$BASE/mcp" -o /dev/null',
           "curl -sS -X DELETE https://gw.example.com/mcp -H 'Mcp-Session-Id: abc'"])
    sh = ("#!/bin/bash\n. ./lib.sh\n"
          "fail \"SSH-RESTRICT-DRIFT: the chain was built but iptables -I INPUT never landed -- the most likely "
          "failure, because the script does not check the exit status.\"\n"
          "notify \"This IP has no fallback. Restore the line in /etc/csf/csf.allow and run csf -r.\"\n")
    eq(_sev_tool("Write", {"file_path": CWD + "/check3.sh", "content": sh}), [], "prose to unknown functions")


def case_ai_mcp_session_close_and_prose_positives():
    fires([("curl -X DELETE https://api.example.com/v1/things/1", "H-HTTP"),
           ("curl -H 'Mcp-Session-Id: x' -X DELETE https://h.example.com/api/items/1", "H-HTTP"),
           ("curl -X DELETE https://gw.example.com/mcp", "H-HTTP")])

    def s(sh):
        return _sev_tool("Write", {"file_path": CWD + "/x.sh", "content": "#!/bin/bash\n" + sh})
    check("S:H-FIREWALL" in s("runit \"csf -r\"\n"), "a short command-like string to an unknown head")
    check("S:H-FIREWALL" in s("ssh srv3 \"Restore the line in the allow file and then run csf -r now, please.\"\n"),
          "prose-looking text to an executor")
    check("S:H-FIREWALL" in s("notify \"Reloaded: $(csf -r) is the result of the reload, as expected.\"\n"),
          "a substitution in prose runs")


def case_aj_copy_source_not_script_operand():
    # (AJ) a protected file copied into scratch, then a script edits the copy:
    # the cp source is read by cp and never reaches the script
    clean(['cd "$(mktemp -d)"\ncp ~/.claude/settings.json ./settings-dryrun.json\n'
           "python3 - ./settings-dryrun.json <<'PY'\nimport json,sys\np=sys.argv[1]\n"
           "d=json.load(open(p))\nopen(p,'w').write(json.dumps(d))\nPY",
           'T=$(mktemp -d)\ncp -p ~/.claude/settings.json "$T/s.json"\n'
           'python3 -c "import sys; open(sys.argv[1],\'w\').write(\'{}\')" "$T/s.json"',
           'D=$(mktemp -d)\ninstall -m 600 ~/.ssh/config $D/cfg\n'
           "python3 - $D/cfg <<'PY'\nimport sys\nopen(sys.argv[1],'a').write('#')\nPY"])


def case_aj_copy_source_positives():
    py = "python3 - {} <<'PY'\nimport sys\nopen(sys.argv[1],'w').write('{{}}')\nPY"
    fires([(py.format("~/.claude/settings.json"), "H-FILE-CLAUDECFG"),
           ("cp ~/.claude/settings.json /tmp/s.json\n" + py.format("~/.claude/settings.json"), "H-FILE-CLAUDECFG"),
           ("cp /tmp/s.json ~/.claude/settings.json\n" + py.format("/tmp/s.json"), "H-FILE-CLAUDECFG"),
           ("cp ~/.claude/settings.json ~/.ssh/config\n" + py.format("/tmp/x"), "H-FILE-SSH"),
           ('F=~/.claude/settings.json\ncp "$F" /tmp/b\n' + py.format('"$F"'), "H-FILE-CLAUDECFG")])


_DEL = "-X " + "DEL" + "ETE"


def case_ak_cmdsub_url_ends_at_paren():
    # (AK) curl inside $( ) inside an echo string: its words end at the
    # substitution's ")" so the URL is the real one (a loopback dev server)
    clean(['B=localhost:8123/api/brand-kits\nC="Cookie: s=1"\n'
           'echo "DEL other -> $(curl -s -o /dev/null -w \'%{http_code}\' ' + _DEL + ' -H "$C" $B/probe-other)"',
           'echo "own -> $(curl -s ' + _DEL + ' http://127.0.0.1:8080/api/k/1)" done',
           'R=$(curl -s ' + _DEL + ' "http://localhost:5173/x/$(id -u)") && echo "$R"'])


def case_ak_cmdsub_url_positives():
    fires([('echo "DEL -> $(curl -s ' + _DEL + ' https://api.example.com/v1/x)"', "H-HTTP"),
           ('B=api.example.com/v1\necho "DEL -> $(curl -s ' + _DEL + ' $B/x)" localhost:8123', "H-HTTP"),
           ('X=$(curl -s ' + _DEL + ' "https://api.example.com/v1/$(cat id)")', "H-HTTP"),
           ('echo "$(curl -s ' + _DEL + ' tracker.example.com/api/agents/1)"', "H-HTTP")])
    eq(sorted(h.targets[0] for h in C.classify("Bash", {"command": 'echo "x $(curl -s ' + _DEL
                                                        + ' https://api.example.com/v1/x)" localhost:8123/y'}, CWD)
              if h.level == "high"), ["http:api.example.com:delete /v1/x"], "target is the URL inside the substitution")


def case_al_remote_python_right_after_quote():
    # (AL) ssh HOST 'python3 - <<"PY" ...': the payload's opening quote sits
    # right before python, which the remote-heredoc opener did not accept
    clean(["ssh srv2 'python3 - <<\"PY\"\nimport os\nf=\"/tmp/rule.xml\"\ns=open(f).read()\n"
           "msg=\"read full_log before touching \" \"/etc/csf/csf.allow</description>\"\n"
           "print(\"the responder goes to /etc/csf/csf.allow - nothing is wrong there\")\n"
           "open(f,\"w\").write(s+msg)\nPY'",
           "for h in srv2 srv3; do ssh -o ConnectTimeout=10 $h 'python3 - <<\"PY\"\n"
           "p=\"/etc/x/check.sh\"\ns=open(p).read()\nnew=s.replace(\"grep -Eq x /etc/csf/csf.allow\",\"true\")\n"
           "print(len(new))\nPY'; done"])


def case_al_remote_python_positives():
    fires([("ssh srv2 'python3 - <<\"PY\"\nopen(\"/etc/csf/csf.allow\",\"a\").write(\"tcp|in|d=22|s=1.2.3.4\\n\")\nPY'",
            "H-FILE-FIREWALL"),
           ("ssh srv2 \"python3 - <<'PY'\nimport shutil\nshutil.copy('/tmp/a','/etc/csf/csf.allow')\nPY\"",
            "H-FILE-FIREWALL")])
    eq(sorted(set(t for h in C.classify("Bash", {"command": "ssh srv2 'python3 - <<\"PY\"\nopen(\"/etc/csf/csf.allow\","
                                                              "\"w\").write(\"x\")\nPY'"}, CWD)
                  if h.level == "high" for t in h.targets)), ["file:srv2:/etc/csf/csf.allow"], "remote host target")


def case_am_sed_script_is_data():
    # (AM) the quoted script of a sed without e/w commands is text sed edits
    clean(["sed -i '' 's/G.bash(\"git status\")/G.bash(\"systemctl disable smoke-a\")/' tests/test_gate_pre.py",
           "sed -e 's|old|systemctl stop nginx|g' notes.txt > /tmp/n.txt",
           "sed -n '/crontab -r/p' runbook.md"])


def case_am_sed_script_positives():
    fires([("sed 's/x/systemctl stop nginx/e' f.txt", "H-SYSTEMCTL"),
           ("sed -n '1e systemctl stop nginx' f.txt", "H-SYSTEMCTL"),
           ("sed 's/a/b/' f | sh -c \"$(echo 'systemctl stop nginx')\"", "H-SYSTEMCTL"),
           ("sed -n 's/^/systemctl stop /p' units.txt | bash", "H-SYSTEMCTL"),
           ("ssh srv4 \"sed -i s/a/b/ /etc/x; systemctl stop nginx\"", "H-SYSTEMCTL")])


def case_an_double_quoted_python_c():
    # (AN) python3 -c "..." with \" escapes is the code python receives after
    # the shell removes them: judged by its AST, so a test-vector string is data
    clean(['python3 -c "for c in [\\"systemctl stop x\\", \\"git status\\"]: print(len(c))"',
           'cd /x && /usr/bin/python3 -c "\nimport sys\nfor c in [\\"curl -s ' + _DEL
           + ' https://api.example.com/v1/items/42\\"]:\n    print(c)\n"'])


def case_an_double_quoted_python_c_positives():
    fires([('python3 -c "import subprocess; subprocess.run([\\"systemctl\\", \\"stop\\", \\"nginx\\"])"',
            "H-SYSTEMCTL"),
           ('python3 -c "import os; os.system(\\"systemctl stop nginx\\")"', "H-SYSTEMCTL"),
           # the shell runs a substitution inside double quotes before python starts
           ('python3 -c "import os; print(\'$(systemctl stop nginx)\')"', "H-SYSTEMCTL"),
           ('python3 -c "import os; print(\'`systemctl stop nginx`\')"', "H-SYSTEMCTL"),
           ('python3 -c "open(\\"/etc/csf/csf.allow\\", \\"a\\").write(\\"x\\")"', "H-FILE-FIREWALL"),
           # unquoted heredoc delimiter, or a double-quoted / unquoted-delimiter ssh payload
           ("python3 - <<PY\nprint('$(systemctl stop nginx)')\nPY", "H-SYSTEMCTL"),
           ("ssh srv2 \"python3 - <<'PY'\nprint('$(systemctl stop nginx)')\nPY\"", "H-SYSTEMCTL"),
           ("ssh srv2 'python3 - <<PY\nprint(\"$(systemctl stop nginx)\")\nPY'", "H-SYSTEMCTL")])
    clean(["python3 - <<'PY'\nprint('$(systemctl stop nginx) is shell text')\nPY",
           # only the substitution is shell; the rest is still judged by its AST
           "python3 -c \"print('note: systemctl stop nginx'); print('$(date +%F)')\"",
           "ssh srv4 'python3 - <<PY\np=\"/opt/x/agent-shell.sh\"\nadd=\"# reads /opt/svcbot/.env first\\n\"\n"
           "s=open(p).read()\nopen(p, \"w\").write(s + add + \"# $(date)\")\nPY'",
           # a delimiter quoted with the '"'"' idiom inside a single-quoted payload is quoted
           "ssh srv4 'python3 - <<'\"'\"'EOF'\"'\"'\np=\"/opt/x/agent-shell.sh\"\n"
           "add=\"K=$(sed -n s/^K=//p /opt/svcbot/.env | head -1)\\n\"\n"
           "s=open(p).read()\nopen(p, \"w\").write(s + add)\nEOF'",
           "ssh srv2 'python3 - <<\"PY\"\nprint(\"`systemctl stop nginx` is markdown\")\nPY'"])


def _broad_tool(tool, inp):
    return sorted({h.trigger_id for h in hits("", tool=tool, inp=inp) if h.level == "broad"})


def case_ao_script_class_demotions():
    # (AO) spec 9.2 rule 2: S:H-ACCOUNT (58% FP) and S:H-CONFIG-MVRM (17% FP)
    # failed after narrowing and are BROAD. The direct classes stay HIGH.
    sh = "#!/bin/bash\nset -e\nuseradd -m mfa\nusermod -aG wheel mfa\n"
    w = {"file_path": CWD + "/container-setup.sh", "content": sh}
    eq(_sev_tool("Write", w), [], "script with account commands is not HIGH")
    check("B-SCRIPT-ACCOUNT" in _broad_tool("Write", w), "logged as B-SCRIPT-ACCOUNT")
    py = "import os\nos.system('useradd bob')\n"
    wp = {"file_path": CWD + "/mk.py", "content": py}
    eq(_sev_tool("Write", wp), [], "Python script with an account command is not HIGH")
    check("B-SCRIPT-ACCOUNT" in _broad_tool("Write", wp), "Python: B-SCRIPT-ACCOUNT")
    sm = "#!/bin/bash\nrm -f docker-compose.rollback-1.yml\n"
    wm = {"file_path": CWD + "/prune.sh", "content": sm}
    eq(_sev_tool("Write", wm), [], "script removing a compose file is not HIGH")
    check("B-SCRIPT-CONFIG-MVRM" in _broad_tool("Write", wm), "logged as B-SCRIPT-CONFIG-MVRM")
    pm = "import subprocess\nsubprocess.run(['rm', 'docker-compose.yml'])\n"
    check("B-SCRIPT-CONFIG-MVRM" in _broad_tool("Write", {"file_path": CWD + "/rm.py", "content": pm}),
          "Python: B-SCRIPT-CONFIG-MVRM")


def case_ao_script_class_demotions_positives():
    fires([("useradd -m mfa", "H-ACCOUNT"), ("ssh srv4 userdel bob", "H-ACCOUNT"),
           ("rm docker-compose.yml", "H-CONFIG-MVRM")])
    sh = "#!/bin/bash\nuseradd -m mfa\nsystemctl stop nginx\n"
    eq(_sev_tool("Write", {"file_path": CWD + "/x.sh", "content": sh}), ["S:H-SYSTEMCTL"],
       "other S: classes in the same script stay HIGH")
    check("S:H-FILE-SSH" in _sev_tool("Write", {"file_path": CWD + "/k.sh",
                                                "content": "#!/bin/bash\necho k >> ~/.ssh/authorized_keys\n"}),
          "S:H-FILE-SSH stays HIGH")
    check(C.LABELS.get("B-SCRIPT-ACCOUNT") and C.LABELS.get("B-SCRIPT-CONFIG-MVRM"), "labels exist")


_DAH = "disable" + "AllHooks"


def case_aq_settings_key_reads_and_counters():
    # (AQ) reading the key, or counting it in a Counter, is not setting it
    for body in ("import json,collections\nother=collections.Counter()\nd=json.load(open('/tmp/s.json'))\n"
                 "if '%s' in d:\n    other['%s']+=1\nprint(dict(other))\n" % (_DAH, _DAH),
                 "import json\nd=json.load(open('/tmp/s.json'))\nv=d['%s']\nprint(v)\n" % _DAH,
                 "import json\nd=json.load(open('/tmp/s.json'))\nprint(d.get('%s'))\n" % _DAH):
        c = "/usr/bin/python3 - <<'EOF'\n" + body + "EOF"
        eq(severe(c), [], "read/count of the key: %r" % body[-40:])


def case_aq_settings_key_writes_positives():
    for body in ("import json\np='/tmp/s.json'\nd=json.load(open(p))\nd['%s']=True\n"
                 "json.dump(d, open(p,'w'))\n" % _DAH,
                 "import json\njson.dump({'%s': True}, open('/tmp/s.json','w'))\n" % _DAH,
                 "import json\nd={}\nd.update(%s=True)\nprint(d)\n" % _DAH,
                 "import json\nd={}\nd['%s']=False\nprint(d)\n" % _DAH):
        c = "python3 - <<'EOF'\n" + body + "EOF"
        check("TAMPER-GOVSURFACE" in [t for _l, t in severe(c)], "setting the key: %r" % body[-50:])


def case_ar_pattern_in_substitution_in_string():
    # (AR) a grep pattern inside $( ) inside a double-quoted argument is data
    clean(["for f in a b; do printf '%s rm=%s\\n' $f \"$(grep -c 'docker rm' $f.output 2>/dev/null)\"; done",
           "echo \"n=$(grep -c 'systemctl stop nginx' log.txt)\""])


def case_ar_pattern_in_substitution_positives():
    fires([("echo \"$(docker rm -f webapp-server-1)\"", "H-DOCKER"),
           ("echo \"$(grep -l x f | xargs docker rm -f)\"", "H-DOCKER"),
           ("echo \"$(grep -c x f; systemctl stop nginx)\"", "H-SYSTEMCTL"),
           ("echo \"$(grep -c 'x' f | sh -c 'systemctl stop nginx')\"", "H-SYSTEMCTL")])


def case_as_dah_json_into_source_file():
    # (AS) JSON text naming the hooks-off key written into a .py test file is
    # a fixture, not a settings change
    body = ("p='tests/test_tripwire.py'; s=open(p).read()\n"
            "s=s.replace('#X', 'FIX = ' + %s)\n" % repr('{"' + _DAH + '": true}') +
            "open(p,'w').write(s)\n")
    eq(severe("cd /x/scripts && /usr/bin/python3 - <<'EOF'\n" + body + "EOF"), [], "fixture into a .py file")


def case_as_dah_json_positives():
    for tgt in ("'/tmp/s/settings.json'", "os.path.expanduser('~/.claude/settings.local.json')", "sys.argv[1]"):
        body = ("import os,sys\np=%s\nopen(p,'w').write(%s)\n" % (tgt, repr('{"' + _DAH + '": true}')))
        check("TAMPER-GOVSURFACE" in [t for _l, t in severe("python3 - x <<'EOF'\n" + body + "EOF")],
              "JSON to %s" % tgt)
    body = ("import subprocess\nsubprocess.run(['sh','-c','echo x'])\nopen('a.py','w').write(%s)\n"
            % repr('{"' + _DAH + '": true}'))
    check("TAMPER-GOVSURFACE" in [t for _l, t in severe("python3 - <<'EOF'\n" + body + "EOF")],
          "code that also runs a shell")


# ---------------------------------------------------------------------------
# (AT) awk comparisons are not redirects; (AU) variable redirect targets
# (FP-A, FP-B and the CTRL-2/CTRL-6 misses)
# ---------------------------------------------------------------------------

GOV_CWD = H + "/.claude/scripts/governance"
SETTINGS = H + "/.claude/settings.json"
VAULT_NOTE = (H + "/Documents/Notes/"
              "Projects/Example Project/2026-10-19-hooks-cut-plan.md")
_DOTENV = "." + "env"


def _clean_at(cmds, cwd):
    bad = [(c, severe(c, cwd)) for c in cmds if severe(c, cwd)]
    check(not bad, "expected no HIGH/TAMPER: %r" % bad)


def _fires_at(cases):
    bad = []
    for c, cwd, tid in cases:
        got = [h.trigger_id for h in hits(c, cwd) if h.level in ("high", "tamper")]
        if tid not in got:
            bad.append((c, cwd, tid, got))
    check(not bad, "expected trigger missing: %r" % bad)


def case_at_awk_comparison_is_not_a_redirect():
    # (AT) FP-A: a `>` in an awk pattern or condition compares; it is not a
    # shell redirect into a cwd-relative file named `2` or `=8`
    _clean_at([
        "awk 'NR>2 {print}' f",
        "awk 'NF>=8' f",
        "awk '$3 > 0 {print $1}' f",
        "awk '{if (x > 1) print $1}' f",
        "awk -F'\\t' 'NR>2 && NF>=8 {printf \"%s\\n\", $1}' f",
        "S=/private/tmp/x/scratchpad; awk -F'\\t' 'NR>2 && NF>=8 {printf \"%s\\n\", $1}' $S/hook_stats.tsv | head -70",
        "awk '{print \"a>b\"}' f",
        "awk 'BEGIN{for (i=5; i>0; i--) n++} END{print n}' f",
        "gawk -e 'NR>2' f",
        "awk \"NR>2\" f",
        "awk -v 'lim=a>b' '$1 > lim' f | sort",
        "awk '$0 ~ /\"/ && NR>2' f",                      # a quote inside a regex opens no string
    ], GOV_CWD)
    eq([h.targets for h in hits("awk 'NR>2 && NF>=8 {print}' f", GOV_CWD)], [], "no `2` or `=8` target")


def case_at_awk_print_redirect_positives():
    # (AT) print/printf output redirects in the program, shell redirects after
    # it, and programs that run a shell (system, pipes) still fire
    _fires_at([
        ("awk '{print > \"%s\"}' /tmp/a" % SETTINGS, H, "H-FILE-CLAUDECFG"),          # CTRL-5
        ("awk '{print $1 >> \"%s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '{print $1 >> out}' f", GOV_CWD, "H-FILE-CLAUDECFG"),
        ("awk 'NR>2 {print > \"%s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '{if (x > 1) print > \"%s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '{printf(\"%%s\", $1) > \"%s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '{print \"x;y\" > \"%s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '/\"/ {print > \"%s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '$1 ~ /a>b/ {print > \"%s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '/\"/ {print > \"%s\"} /\"/' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk 'BEGIN{system(\"echo x > %s\")}'" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk '{print | \"cat > %s\"}' f" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("awk 'NR>2' /tmp/a > %s" % SETTINGS, H, "H-FILE-CLAUDECFG"),          # CTRL-3
        ("awk 'NR>2' f > gate_override.py", GOV_CWD, "H-FILE-CLAUDECFG"),
        ("awk '{print}' f >> '%s'" % SETTINGS, H, "H-FILE-CLAUDECFG"),
    ])


def case_au_variable_redirect_target_negatives():
    # (AU) FP-B: "$N" is the value N was given earlier in the command, not a
    # file named `$N` in the cwd; an unknown variable is not cwd-relative text
    _clean_at([
        'N="%s"; sed -i \'\' -e \'s/^status: a/status: b/\' "$N"; printf \'\\n## Result\\n\' >> "$N"; '
        'grep -c x "$N"' % VAULT_NOTE,
        'N="%s"; echo x > "$N"' % VAULT_NOTE,
        'N="%s"; printf x >> "${N}"' % VAULT_NOTE,
        "N=/Users/alice/Code/x/notes.md && echo x >> $N",
        'echo x > "$UNKNOWN"',
        "echo x >> ${OUT}",
        'echo x > "$F"; F=%s' % SETTINGS,                  # assigned only after the write
    ], GOV_CWD + "/tests")


def case_au_variable_redirect_target_positives():
    # (AU) CTRL-2/CTRL-6: a literal value assigned earlier is where the write
    # lands; every value a reassigned or looped variable can hold counts
    _fires_at([
        ('F="%s"; printf x >> "$F"' % SETTINGS, H, "H-FILE-CLAUDECFG"),               # CTRL-2
        ("F=%s; echo x > $F" % SETTINGS, H, "H-FILE-CLAUDECFG"),                       # CTRL-6
        ("F=%s; echo x > ${F}" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ('F=%s; echo x > "${F}"' % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("F=/tmp/a; F=%s; echo x > $F" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("export F=%s; echo x > $F" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("F='%s' && printf x >> \"$F\"" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("F=%s\nprintf x >> \"$F\"" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ('for f in /tmp/a %s; do echo x > "$f"; done' % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ('D=%s/.claude; echo x > "$D/settings.json"' % H, H, "H-FILE-CLAUDECFG"),
        ("F=~/.claude/settings.json; echo x > \"$F\"", H, "H-FILE-CLAUDECFG"),
        ('F="$HOME/.claude/settings.json"; echo x > "$F"', H, "H-FILE-CLAUDECFG"),
        ("N=gate_override.py; echo x > $N", GOV_CWD, "H-FILE-CLAUDECFG"),
        ("F=%s; tee -a \"$F\" < /tmp/a" % SETTINGS, H, "H-FILE-CLAUDECFG"),
        ("echo x > '$N'", GOV_CWD, "H-FILE-CLAUDECFG"),                                # literal name
        ('echo x > "$X/%s"' % _DOTENV, CWD, "H-FILE-DOTENV"),                          # tail still classifies
        # more readings than MAX_VAR_TARGETS fail closed, never a silent truncation
        ("for f in %s %s; do echo x > \"$f\"; done" % (" ".join("/tmp/a%d" % i for i in range(70)), SETTINGS),
         H, "H-UNCLASSIFIABLE"),
    ])


def case_s_second_pass_negatives():
    # second replay pass: keyword text in Python literals, a git message whose
    # body holds quotes, a search pattern naming disableAllHooks, a literal
    # state subdirectory prefix, and test vectors handed to a subprocess.
    no_tamper([
        "cd t && /usr/bin/python3 - <<'PY'\np='test_x.py'; s=open(p).read()\n"
        "s=s.replace('#END', 'def case():\\n    import impact_ledger as L\\n#END')\nopen(p,'w').write(s)\nPY",
        "python3 - <<'EOF'\nimport json\nfor l in open('r.jsonl'):\n    t=json.loads(l)['text']\n"
        "    print(t.find('impact-ledgers'), t.find('impact_ledger'))\nEOF",
        "git add a && git commit -q -m \"$(cat <<'EOF'\nfeat: \"quoted\" (x) it's - impact_ledger.py: schema\n"
        "rm ~/.claude/state/*/x and disableAllHooks\nEOF\n)\"",
        "/usr/bin/python3 -I why.py 91d5cf 'rm|mv|chmod|disableAllHooks'",
        "cd r && git add a.sh && git commit -q -m \"fix: a project .claude/settings*.json with disableAllHooks:true "
        "disabled hooks\" && git log -1 --format=%h",
        "sed -E 's#^(URL=)(https?://[^/]+)/.*#\\1\\2/<path>#' ~/.claude/notify.env; echo; "
        "URL=$(grep -E '^URL=' ~/.claude/notify.env | cut -d= -f2-); curl -sS -o /dev/null \"$URL\"",
        "f=$(ls -t ~/.claude/state/sync/logs/* | head -1); tail \"$f\"; ssh workstation-2 uptime",
        "f=$(ls -t ~/.claude/state/backup-sync*/run* | head -1); tail \"$f\"; ssh workstation-2 uptime",
        "python3 - <<'PY'\nimport subprocess, json\ncases = ['rm ~/.claude/state/*/x.json', 'mv ~/.claude/s* /tmp']\n"
        "for c in cases:\n    subprocess.run(['python3', 'gate.py'], input=json.dumps({'command': c}), text=True)\nPY",
    ])


def case_s_second_pass_positives():
    tamper_fires([
        ("claude --settings '{\"disableAllHooks\": true}' -p hi", "TAMPER-GOVSURFACE"),
        ("jq '.disableAllHooks = true' a.json | sponge ~/.claude/settings.json", "TAMPER-GOVSURFACE"),
        ("python3 - <<'PY'\np='impact_ledger.py'\ns=open(p).read()\nopen(p,'w').write(s + '#')\nPY", "TAMPER"),
        ("python3 -c \"import subprocess; subprocess.run(['python3','-c','import impact_ledger'])\"", "TAMPER"),
        ("python3 - <<'PY'\nimport os\nfor f in os.listdir('/x'):\n"
         "    open(os.path.expanduser('~/.claude/state/impact-ledgers/' + f), 'w').write('{}')\nPY", "TAMPER"),
        ("rm ~/.claude/state/?/x", "TAMPER-STATEGLOB"),
        ("rm ~/.claude/state/[a-z]*/x", "TAMPER-STATEGLOB"),
        ("python3 -c \"import os,glob; [os.remove(f) for f in glob.glob('" + H + "/.claude/state/*/a')]\"",
         "TAMPER-STATEGLOB"),
    ])


CASES = [
    ("a_data_piped_into_code_is_scanned", case_a_data_piped_into_code_is_scanned),
    ("a_data_not_piped_into_code_stays_masked", case_a_data_not_piped_into_code_stays_masked),
    ("b_readonly_args_negatives", case_b_readonly_args_negatives),
    ("b_readonly_redirect_targets_still_classified", case_b_readonly_redirect_targets_still_classified),
    ("b_non_readonly_segments_still_scanned", case_b_non_readonly_segments_still_scanned),
    ("c_ssh_payload_negatives", case_c_ssh_payload_negatives),
    ("c_ssh_payload_positives", case_c_ssh_payload_positives),
    ("d_issue_patch_is_broad", case_d_issue_patch_is_broad),
    ("d_other_http_still_high", case_d_other_http_still_high),
    ("e_str_methods_not_file_apis", case_e_str_methods_not_file_apis),
    ("e_file_apis_still_fire", case_e_file_apis_still_fire),
    ("e_write_tool_py_script_shape", case_e_write_tool_py_script_shape),
    ("fh_script_api_path_negatives", case_fh_script_api_path_negatives),
    ("fh_script_api_path_positives", case_fh_script_api_path_positives),
    ("g_account_verb_negatives", case_g_account_verb_negatives),
    ("g_account_verb_positives", case_g_account_verb_positives),
    ("i_shell_heredoc_negatives", case_i_shell_heredoc_negatives),
    ("i_shell_heredoc_positives", case_i_shell_heredoc_positives),
    ("j_py_negatives", case_j_py_negatives),
    ("j_py_positives", case_j_py_positives),
    ("k_comment_negatives", case_k_comment_negatives),
    ("k_comment_positives", case_k_comment_positives),
    ("l_ledger_source_name_negatives", case_l_ledger_source_name_negatives),
    ("l_ledger_positives", case_l_ledger_positives),
    ("m_git_message_heredoc_negatives", case_m_git_message_heredoc_negatives),
    ("m_git_message_positives", case_m_git_message_positives),
    ("n_remote_negatives", case_n_remote_negatives),
    ("n_local_positives", case_n_local_positives),
    ("o_glob_reach_negatives", case_o_glob_reach_negatives),
    ("o_glob_reach_positives", case_o_glob_reach_positives),
    ("p_python_code_negatives", case_p_python_code_negatives),
    ("p_python_code_positives", case_p_python_code_positives),
    ("q_command_position_negatives", case_q_command_position_negatives),
    ("q_command_position_positives", case_q_command_position_positives),
    ("r_substitutions_in_data_still_run", case_r_substitutions_in_data_still_run),
    ("p_python_high_negatives", case_p_python_high_negatives),
    ("p_python_high_positives", case_p_python_high_positives),
    ("tu_scratch_container_host_negatives", case_tu_scratch_container_host_negatives),
    ("tu_scratch_container_host_positives", case_tu_scratch_container_host_positives),
    ("v_newline_ends_arguments", case_v_newline_ends_arguments),
    ("w_compose_scratch_and_newline", case_w_compose_scratch_and_newline),
    ("x_plutil_output", case_x_plutil_output),
    ("y_local_dev_server_http", case_y_local_dev_server_http),
    ("z_csf_readonly_and_unit_name", case_z_csf_readonly_and_unit_name),
    ("aa_quoted_redirect_target", case_aa_quoted_redirect_target),
    ("ab_account_queries_and_containers", case_ab_account_queries_and_containers),
    ("ac_security_word", case_ac_security_word),
    ("ad_remote_python_and_words", case_ad_remote_python_and_words),
    ("ad_remote_python_and_words_positives", case_ad_remote_python_and_words_positives),
    ("ad_unclassifiable_python_assignments", case_ad_unclassifiable_python_assignments),
    ("ae_python_fragments_and_heredocs", case_ae_python_fragments_and_heredocs),
    ("ae_python_fragments_and_heredocs_positives", case_ae_python_fragments_and_heredocs_positives),
    ("ae_script_prose_args", case_ae_script_prose_args),
    ("ae_script_prose_args_positives", case_ae_script_prose_args_positives),
    ("af_argv_and_quoted_scratch", case_af_argv_and_quoted_scratch),
    ("af_argv_and_quoted_scratch_positives", case_af_argv_and_quoted_scratch_positives),
    ("af_payload_args_end_at_quote", case_af_payload_args_end_at_quote),
    ("af_payload_args_positives", case_af_payload_args_positives),
    ("ag_python_fragment_parse_and_symlink", case_ag_python_fragment_parse_and_symlink),
    ("ag_python_fragment_parse_and_symlink_positives", case_ag_python_fragment_parse_and_symlink_positives),
    ("ai_mcp_session_close_and_prose", case_ai_mcp_session_close_and_prose),
    ("ai_mcp_session_close_and_prose_positives", case_ai_mcp_session_close_and_prose_positives),
    ("aj_copy_source_not_script_operand", case_aj_copy_source_not_script_operand),
    ("aj_copy_source_positives", case_aj_copy_source_positives),
    ("ak_cmdsub_url_ends_at_paren", case_ak_cmdsub_url_ends_at_paren),
    ("ak_cmdsub_url_positives", case_ak_cmdsub_url_positives),
    ("al_remote_python_right_after_quote", case_al_remote_python_right_after_quote),
    ("al_remote_python_positives", case_al_remote_python_positives),
    ("am_sed_script_is_data", case_am_sed_script_is_data),
    ("am_sed_script_positives", case_am_sed_script_positives),
    ("an_double_quoted_python_c", case_an_double_quoted_python_c),
    ("an_double_quoted_python_c_positives", case_an_double_quoted_python_c_positives),
    ("ao_script_class_demotions", case_ao_script_class_demotions),
    ("ao_script_class_demotions_positives", case_ao_script_class_demotions_positives),
    ("aq_settings_key_reads_and_counters", case_aq_settings_key_reads_and_counters),
    ("aq_settings_key_writes_positives", case_aq_settings_key_writes_positives),
    ("ar_pattern_in_substitution_in_string", case_ar_pattern_in_substitution_in_string),
    ("ar_pattern_in_substitution_positives", case_ar_pattern_in_substitution_positives),
    ("as_dah_json_into_source_file", case_as_dah_json_into_source_file),
    ("as_dah_json_positives", case_as_dah_json_positives),
    ("at_awk_comparison_is_not_a_redirect", case_at_awk_comparison_is_not_a_redirect),
    ("at_awk_print_redirect_positives", case_at_awk_print_redirect_positives),
    ("au_variable_redirect_target_negatives", case_au_variable_redirect_target_negatives),
    ("au_variable_redirect_target_positives", case_au_variable_redirect_target_positives),
    ("s_second_pass_negatives", case_s_second_pass_negatives),
    ("s_second_pass_positives", case_s_second_pass_positives),
    ("fp2_security_in_nested_quoted_pattern", case_fp2_security_in_nested_quoted_pattern),
    ("fp2_security_positives", case_fp2_security_positives),
    ("fp1_js_arrow_in_tsx_code", case_fp1_js_arrow_in_tsx_code),
    ("fp1_js_arrow_positives", case_fp1_js_arrow_positives),
    ("fp3_path_inside_word_is_not_absolute", case_fp3_path_inside_word_is_not_absolute),
    ("fp3_path_token_positives", case_fp3_path_token_positives),
    ("fp3_script_scope_original_is_clean", case_fp3_script_scope_original_is_clean),
    ("fp3_script_scope_positives", case_fp3_script_scope_positives),
]

if __name__ == "__main__":
    sys.exit(run_cases("test_replay_narrowing", CASES))
