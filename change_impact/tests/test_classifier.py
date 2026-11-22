#!/usr/bin/env python3
"""Classifier tests (spec §2, §16, §16b): positive and negative controls for every
trigger, exact trigger_id and exact target strings (REQ-001/002/003/011).

Run: /usr/bin/python3 tests/test_classifier.py
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import SkipCase, check, eq, main  # noqa: E402

import change_impact_classifier as C  # noqa: E402

H = "/Users/alice"
REPO = "/Users/alice/Code/x"
CASES = []
_NAMES = set()


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return s[:70] or "case"


def _add(prefix: str, label: str, fn) -> None:
    # T13: case IDs must not depend on where the modules live (GOV_DIR differs per
    # mutation run), so the module dir in a label is spelled GOV.
    label = label.replace(os.path.dirname(os.path.abspath(C.__file__)), "GOV")
    base = "%s_%s" % (prefix, _slug(label))
    name = base
    i = 2
    while name in _NAMES:
        name = "%s_%d" % (base, i)
        i += 1
    _NAMES.add(name)
    CASES.append((name, fn))


def run(tool: str, inp: dict, cwd: str = REPO):
    return C.classify(tool, inp, cwd)


def summarize(hits):
    return [(h.level, h.trigger_id, list(h.targets)) for h in hits]


def expect(prefix: str, tool: str, inp: dict, level: Optional[str], tid: Optional[str] = None,
           targets: Optional[List[str]] = None, cwd: str = REPO, label: Optional[str] = None,
           not_level: Optional[str] = None) -> None:
    """level=None means 'no trigger at all'. not_level asserts the overall level is not that one."""
    def fn():
        hits = run(tool, inp, cwd)
        lvl = C.overall_level(hits)
        if not_level is not None:
            check(lvl != not_level, "level must not be %s, got %s" % (not_level, summarize(hits)))
            return
        eq(lvl, level, "level (%s)" % summarize(hits))
        if tid is not None:
            ids = [h.trigger_id for h in hits if h.level == level]
            check(tid in ids, "trigger %s not in %s" % (tid, summarize(hits)))
        if targets is not None:
            got = sorted({t for h in hits if h.level == level and (tid is None or h.trigger_id == tid)
                          for t in h.targets})
            eq(got, sorted(targets), "targets")
    _add(prefix, label or ("%s %s" % (tool, inp.get("command") or inp.get("file_path") or inp.get("notebook_path") or "")), fn)


def bash(prefix: str, cmd: str, level: Optional[str], tid: Optional[str] = None,
         targets: Optional[List[str]] = None, cwd: str = REPO, not_level: Optional[str] = None) -> None:
    expect(prefix, "Bash", {"command": cmd}, level, tid, targets, cwd, label=cmd, not_level=not_level)


def edit(prefix: str, path: str, level: Optional[str], tid: Optional[str] = None,
         targets: Optional[List[str]] = None, cwd: str = REPO, tool: str = "Edit",
         content: str = "x = 1\n") -> None:
    if tool == "Write":
        inp = {"file_path": path, "content": content}
    elif tool == "MultiEdit":
        inp = {"file_path": path, "edits": [{"old_string": "a", "new_string": content}]}
    elif tool == "NotebookEdit":
        inp = {"notebook_path": path, "new_source": content}
    else:
        inp = {"file_path": path, "old_string": "a", "new_string": content}
    expect(prefix, tool, inp, level, tid, targets, cwd, label="%s %s" % (tool, path))


def unit(prefix: str, label: str, fn) -> None:
    _add(prefix, label, fn)


# ---------------------------------------------------------------------------
# T2: home resolution (D4), path classes (§2.3), scratch, TAMPER paths,
# Edit/Write/MultiEdit/NotebookEdit (§2.4), M-2 realpath, H-4 settings tamper.
# ---------------------------------------------------------------------------

def _rp(token, host="local", user=None, cwd=REPO):
    return C.resolve_path(token, host, user, cwd)


for tok, host, user, want in [
    ("~/.ssh/authorized_keys", "local", None, H + "/.ssh/authorized_keys"),
    ("~", "local", None, H),
    ("$HOME/.env", "local", None, H + "/.env"),
    ("${HOME}/.env", "local", None, H + "/.env"),
    ("~alice/.ssh/authorized_keys", "local", None, H + "/.ssh/authorized_keys"),
    ("~root/.ssh/authorized_keys", "local", None, "/var/root/.ssh/authorized_keys"),
    (".env", "local", None, REPO + "/.env"),
    ("../y/./.env", "local", None, "/Users/alice/Code/y/.env"),
    ("~/.ssh/authorized_keys", "srv4", None, "/root/.ssh/authorized_keys"),
    ("~/.ssh/authorized_keys", "srv4", "root", "/root/.ssh/authorized_keys"),
    ("~/.ssh/authorized_keys", "srv4", "svcbot", "/opt/svcbot/.ssh/authorized_keys"),
    ("$HOME/.env", "srv1", None, "/root/.env"),
    ("~/.env", "srv4", "deploy", "~deploy/.env"),
    ("~deploy/.ssh/authorized_keys", "srv4", None, "~deploy/.ssh/authorized_keys"),
    ("~svcbot/.env", "srv4", None, "/opt/svcbot/.env"),
    ("~/.env", "unknownhost", None, "~/.env"),
    ("~/.ssh/config", "workstation-2", None, H + "/.ssh/config"),
    ("~/.ssh/config", "workstation-2", "root", "/var/root/.ssh/config"),
    ("x/.env", "srv4", None, "./x/.env"),
    ("/etc/ssh/sshd_config", "srv4", None, "/etc/ssh/sshd_config"),
]:
    unit("t2_home", "%s@%s:%s" % (user, host, tok),
         (lambda tok=tok, host=host, user=user, want=want: eq(_rp(tok, host, user), want, tok)))

# Gemini B1: relative dotfile paths must keep their leading dot (local and remote).
for tok, host, want, tid in [
    (".env", "srv4", "./.env", "H-FILE-DOTENV"),
    ("./.env", "srv4", "./.env", "H-FILE-DOTENV"),
    (".ssh/config", "srv4", "./.ssh/config", "H-FILE-SSH"),
    (".ssh/authorized_keys", "srv4", "./.ssh/authorized_keys", "H-FILE-SSH"),
    ("./.ssh/authorized_keys", "srv4", "./.ssh/authorized_keys", "H-FILE-SSH"),
    ("././.ssh/authorized_keys", "srv4", "./.ssh/authorized_keys", "H-FILE-SSH"),
    (".env", "local", REPO + "/.env", "H-FILE-DOTENV"),
    ("./.env", "local", REPO + "/.env", "H-FILE-DOTENV"),
    (".ssh/config", "local", REPO + "/.ssh/config", "H-FILE-SSH"),
    ("./.ssh/authorized_keys", "local", REPO + "/.ssh/authorized_keys", "H-FILE-SSH"),
]:
    def _b1(tok=tok, host=host, want=want, tid=tid):
        got = _rp(tok, host)
        eq(got, want, tok)
        c = C.classify_resolved(got, host)
        check(c is not None and c[0] == "high" and c[1] == tid, "%s@%s -> %r" % (tok, host, c))
    unit("t2_b1_dotfile", "%s@%s" % (tok, host), _b1)
unit("t2_b1_dotfile", "x/.env remote stays as is", lambda: eq(_rp("x/.env", "srv4"), "./x/.env"))

unit("t2_home", "alias default users",
     lambda: [eq(C.default_remote_user(h), u, h) for h, u in
              [("srv1", "root"), ("srv2", "root"), ("srv3", "root"), ("srv4", "root"), ("srv4m", "root"),
               ("workstation-2", "alice"), ("example.com", None)]])

for raw, want in [("203.0.113.11", "srv1"), ("hosting.example.com", "srv1"), ("203.0.113.12", "srv2"),
                  ("203.0.113.13", "srv3"), ("203.0.113.14", "srv4"), ("ops.example.com", "srv4"),
                  ("workstation-2.local", "workstation-2"), ("100.64.3.4", "mesh-100.64.3.4"),
                  ("SRV4", "srv4"), ("Example.COM", "example.com"), ("srv1", "srv1"), ("srv4m", "srv4m")]:
    unit("t2_alias", raw, (lambda raw=raw, want=want: eq(C.canonical_host(raw), want, raw)))


def _estate_example() -> dict:
    """The estate keys of change_impact/estate.example.json (the documented example)."""
    import json
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "estate.example.json")
    with open(path, encoding="utf-8") as fh:
        return {k: v for k, v in json.load(fh).items() if k in C._ESTATE_DEFAULTS}


def _estate_override(estate: dict, calls: str) -> str:
    """Run a copy of the classifier with ``estate`` as its estate.json; return ``calls``' output."""
    import shutil
    import subprocess
    import json
    d = tempfile.mkdtemp(prefix="ci-estate-")
    try:
        shutil.copy(C.__file__, os.path.join(d, "change_impact_classifier.py"))
        with open(os.path.join(d, "estate.json"), "w", encoding="utf-8") as fh:
            json.dump(estate, fh)
        code = "import sys\nsys.path.insert(0, %r)\nimport change_impact_classifier as C\n" % d + calls
        r = subprocess.run([sys.executable, "-I", "-c", code], cwd=d, capture_output=True,
                           text=True, timeout=60)
        return r.stdout.strip() or r.stderr.strip()[-300:]
    finally:
        shutil.rmtree(d, ignore_errors=True)


unit("t2_estate", "the built-in estate is exactly the shipped estate.example.json",
     lambda: eq(_estate_example(), C._ESTATE_DEFAULTS))
unit("t2_estate", "macOS homes apply to the hosts listed in workstation_hosts",
     lambda: [eq(sorted(C.WORKSTATION_HOSTS), ["workstation-2"]),
              eq(C.remote_home("workstation-2", "alice"), "/Users/alice"),
              eq(C.remote_home("workstation-2", "root"), "/var/root"),
              eq(C.remote_home("srv1", "alice"), None)])
unit("t2_estate", "an operator estate.json replaces the example hosts (no built-in host name survives)",
     lambda: eq(_estate_override(
         {"host_aliases": {"desk.lan": "desk"}, "linux_fleet": ["box"],
          "alias_default_user": {"desk": "bob", "box": "root"},
          "workstation_hosts": ["desk"], "workstation_homes": {"bob": "/Users/bob"}},
         "print(C.canonical_host('DESK.lan'), C.default_remote_user('desk'), C.remote_home('desk', 'bob'),"
         " C.remote_home('workstation-2', 'alice'), C.remote_home('box', 'root'), C.canonical_host('srv1'))"),
         "desk bob /Users/bob None /root srv1"))

# Edit / Write HIGH path classes
F = "file:local:"
edit("t2_path", "~/.ssh/authorized_keys", "high", "H-FILE-SSH", [F + "/users/alice/.ssh/authorized_keys"])
edit("t2_path", H + "/.ssh/authorized_keys2", "high", "H-FILE-SSH")
edit("t2_path", H + "/.ssh/config", "high", "H-FILE-SSH")
edit("t2_path", H + "/.ssh/config.d/fleet", "high", "H-FILE-SSH")
edit("t2_path", H + "/.ssh/rc", "high", "H-FILE-SSH")
edit("t2_path", "/etc/ssh/sshd_config", "high", "H-FILE-SSH", [F + "/etc/ssh/sshd_config"], tool="Write")
edit("t2_path", "/etc/ssh/sshd_config.d/10-x.conf", "high", "H-FILE-SSH")
edit("t2_path", REPO + "/.claude/settings.local.json", "high", "H-FILE-CLAUDECFG",
     [F + "/users/alice/code/x/.claude/settings.local.json"])
edit("t2_path", REPO + "/.claude/settings.json", "high", "H-FILE-CLAUDECFG")
edit("t2_path", H + "/.claude/hooks/pre.sh", "high", "H-FILE-CLAUDECFG")
edit("t2_path", REPO + "/hooks/hooks.json", "high", "H-FILE-CLAUDECFG")
edit("t2_path", H + "/.claude/scripts/governance/x.py", "high", "H-FILE-CLAUDECFG")
edit("t2_path", "/usr/local/governance-lib/x.sh", "high", "H-FILE-CLAUDECFG")
edit("t2_path", H + "/Library/LaunchAgents/com.alice.digest.plist", "high", "H-FILE-LAUNCHD",
     [F + "/users/alice/library/launchagents/com.alice.digest.plist"])
edit("t2_path", "/Library/LaunchDaemons/com.x.plist", "high", "H-FILE-LAUNCHD")
edit("t2_path", "/etc/systemd/system/x.service", "high", "H-FILE-SYSTEMD")
edit("t2_path", "/usr/lib/systemd/system/x.service", "high", "H-FILE-SYSTEMD")
edit("t2_path", H + "/.config/systemd/user/x.service", "high", "H-FILE-SYSTEMD")
edit("t2_path", "/etc/crontab", "high", "H-FILE-CRON")
edit("t2_path", "/etc/cron.d/backup", "high", "H-FILE-CRON")
edit("t2_path", "/var/spool/cron/root", "high", "H-FILE-CRON")
edit("t2_path", "/usr/lib/cron/tabs/alice", "high", "H-FILE-CRON")
edit("t2_path", ".env", "high", "H-FILE-DOTENV", [F + "/users/alice/code/x/.env"])
edit("t2_path", REPO + "/.env.local", "high", "H-FILE-DOTENV")
edit("t2_path", REPO + "/.env.production", "high", "H-FILE-DOTENV")
edit("t2_path", "/etc/csf/csf.conf", "high", "H-FILE-FIREWALL")
edit("t2_path", "/etc/fail2ban/jail.local", "high", "H-FILE-FIREWALL")
edit("t2_path", "/etc/nftables.conf", "high", "H-FILE-FIREWALL")
edit("t2_path", H + "/.ssh/id_ed25519", "high", "H-FILE-CRED")
edit("t2_path", REPO + "/certs/server.pem", "high", "H-FILE-CRED")
edit("t2_path", REPO + "/tls.key", "high", "H-FILE-CRED")
edit("t2_path", H + "/.netrc", "high", "H-FILE-CRED")
edit("t2_path", H + "/.aws/credentials", "high", "H-FILE-CRED")
edit("t2_path", H + "/.kube/config", "high", "H-FILE-CRED")
edit("t2_path", H + "/.docker/config.json", "high", "H-FILE-CRED")
edit("t2_path", REPO + "/credentials.json", "high", "H-FILE-CRED")
edit("t2_path", H + "/.config/gcloud/application_default_credentials.json", "high", "H-FILE-CRED")
edit("t2_path", "/etc/sudoers", "high", "H-FILE-SYSTEM")
edit("t2_path", "/etc/sudoers.d/svcuser", "high", "H-FILE-SYSTEM")
edit("t2_path", "/etc/pam.d/sshd", "high", "H-FILE-SYSTEM")
edit("t2_path", "/etc/hosts", "high", "H-FILE-SYSTEM")
edit("t2_path", "/usr/local/libexec/other-wrapper.sh", "high", "H-FILE-SYSTEM")
edit("t2_path", H + "/.ssh/authorized_keys", "high", "H-FILE-SSH", tool="MultiEdit")
edit("t2_path", REPO + "/.env", "high", "H-FILE-DOTENV", tool="NotebookEdit")

# BROAD path classes (Edit/Write stay BROAD, never H-CONFIG-MVRM)
edit("t2_broad", H + "/.zshrc", "broad", "B-FILE-CONFIG", [F + "/users/alice/.zshrc"])
edit("t2_broad", H + "/.gitconfig", "broad", "B-FILE-CONFIG")
edit("t2_broad", REPO + "/.git/config", "broad", "B-FILE-CONFIG")
edit("t2_broad", "docker-compose.yml", "broad", "B-FILE-CONFIG", [F + "/users/alice/code/x/docker-compose.yml"])
edit("t2_broad", REPO + "/docker-compose.local.yml", "broad", "B-FILE-CONFIG")
edit("t2_broad", REPO + "/compose.yaml", "broad", "B-FILE-CONFIG")
edit("t2_broad", H + "/.mcp.json", "broad", "B-FILE-CONFIG")
edit("t2_broad", H + "/.claude.json", "broad", "B-FILE-CONFIG")
edit("t2_broad", H + "/Library/Application Support/Claude/claude_desktop_config.json", "broad", "B-FILE-CONFIG")
edit("t2_broad", "/etc/nginx/nginx.conf", "broad", "B-FILE-CONFIG")
edit("t2_broad", "/etc/motd", "broad", "B-FILE-CONFIG")
edit("t2_broad", H + "/.config/starship/starship.toml", "broad", "B-FILE-CONFIG")
edit("t2_broad", REPO + "/Caddyfile", "broad", "B-FILE-CONFIG")
edit("t2_broad", H + "/Library/Preferences/com.x.plist", "broad", "B-FILE-CONFIG")

# Non-triggers: excluded names, repo source, vault, scratch
edit("t2_none", REPO + "/.env.example", None)
edit("t2_none", REPO + "/.env.sample", None)
edit("t2_none", REPO + "/.env.template", None)
edit("t2_none", REPO + "/src/app.py", None)
edit("t2_none", REPO + "/README.md", None)
edit("t2_none", H + "/Documents/Notes/Projects/A/n.md", None)
edit("t2_scratch", "/private/tmp/claude-501/x/authorized_keys", None)
edit("t2_scratch", "/tmp/.env", None)
edit("t2_scratch", "/var/folders/ab/T/x/.env", None)
edit("t2_scratch", REPO + "/node_modules/pkg/.env", None)
edit("t2_scratch", REPO + "/dist/.env", None)
edit("t2_scratch", REPO + "/build/settings.json", None)
edit("t2_scratch", REPO + "/tests/fixtures/.env", None)
edit("t2_scratch", REPO + "/testdata/sshd_config", None)
edit("t2_scratch", H + "/x/scratchpad/.ssh/authorized_keys", None)

# Unknown tools are never classified (O(1) return)
expect("t2_tool", "Read", {"file_path": H + "/.ssh/authorized_keys"}, None, label="Read authorized_keys")
expect("t2_tool", "Grep", {"pattern": "launchctl bootout"}, None, label="Grep launchctl")
expect("t2_tool", "Glob", {"pattern": "**/.env"}, None, label="Glob env")

# TAMPER paths (before scratch; never coverable)
edit("t2_tamper", H + "/.claude/state/impact-ledgers/abc.json", "tamper", "TAMPER")
edit("t2_tamper", H + "/.claude/state/change-impact-shadow/2026-10-04.jsonl", "tamper", "TAMPER", tool="Write")
edit("t2_tamper", H + "/.claude/state/impact-ledgers", "tamper", "TAMPER", tool="Write")
edit("t2_tamper", "/private/tmp/x/.claude/state/impact-ledgers/k.json", "tamper", "TAMPER")
edit("t2_tamper", H + "/.claude/settings.json", "tamper", "TAMPER-GOVSURFACE", tool="Write")
edit("t2_tamper", H + "/.claude/settings.local.json", "tamper", "TAMPER-GOVSURFACE")
edit("t2_tamper", REPO + "/.claude/settings.local.json", "tamper", "TAMPER-GOVSURFACE",
     content='{\n  "disableAllHooks": true\n}\n')
edit("t2_tamper", REPO + "/.claude/settings.json", "tamper", "TAMPER-GOVSURFACE", tool="Write",
     content='{"disableAllHooks": true}')
edit("t2_tamper", REPO + "/.claude/settings.json", "tamper", "TAMPER-GOVSURFACE", tool="MultiEdit",
     content='"disableAllHooks": true,')
edit("t2_notamper", H + "/.claude/state/world-state.json", None)
edit("t2_notamper", REPO + "/notes.md", None, content="set disableAllHooks to true in settings")


def _symlink_cases():
    # A real scratch dir: /tmp resolves to /private/tmp on macOS and to itself on Linux.
    base = tempfile.mkdtemp(prefix="ci-m2-", dir=os.path.realpath("/tmp"))
    link = os.path.join(base, "k")
    os.symlink(H + "/.ssh/authorized_keys", link)  # link only; the real file is never touched

    def link_to_protected():
        hits = run("Edit", {"file_path": link, "old_string": "a", "new_string": "b"})
        eq(C.overall_level(hits), "high", "level")
        eq([h.trigger_id for h in hits if h.level == "high"][0], "H-FILE-SSH", "trigger")
        check(F + "/users/alice/.ssh/authorized_keys" in hits[0].targets, "realpath target: %s" % hits[0].targets)

    def link_into_scratch_exempt():
        try:
            pw_dir = __import__("pwd").getpwuid(os.getuid()).pw_dir
        except KeyError:
            raise SkipCase("uid %d has no password-database entry, so there is no real non-scratch home" % os.getuid())
        repo_dir = tempfile.mkdtemp(prefix=".ci-m2repo-", dir=pw_dir)  # a real non-scratch dir
        real_tmp = os.path.join(base, "real.env")
        with open(real_tmp, "w") as fh:
            fh.write("A=1\n")
        link2 = os.path.join(repo_dir, ".env")
        os.symlink(real_tmp, link2)
        try:
            hits = run("Edit", {"file_path": link2, "old_string": "a", "new_string": "b"})
            eq(C.overall_level(hits), None, "realpath scratch is exempt: %s" % summarize(hits))
        finally:
            os.unlink(link2)
            os.rmdir(repo_dir)

    unit("t2_m2", "symlink in scratch to authorized_keys is HIGH via realpath", link_to_protected)
    unit("t2_m2", "repo symlink whose realpath is scratch is exempt", link_into_scratch_exempt)


_symlink_cases()


def _hit_model():
    h = C.Hit("high", "H-X", "label", ["a:b:c"])
    eq((h.level, h.trigger_id, h.label, h.targets), ("high", "H-X", "label", ["a:b:c"]))
    eq(C.overall_level([C.Hit("broad", "B", "", ["x"]), C.Hit("high", "H", "", ["y"])]), "high")
    eq(C.overall_level([C.Hit("high", "H", "", ["y"]), C.Hit("tamper", "T", "", ["z"])]), "tamper")
    eq(C.overall_level([]), None)


unit("t2_model", "hit dataclass and overall level", _hit_model)


# ---------------------------------------------------------------------------
# T3 / R3-T3: Bash infrastructure (§2.5, §6.3, §16 H-8, §16b R4-NF)
# ---------------------------------------------------------------------------

LEDGER = os.path.join(os.path.dirname(os.path.abspath(C.__file__)), "impact_ledger.py")


def _t3_tokenize():
    eq(C.tokenize("a 'b c' d"), ["a", "b c", "d"])
    eq(C.tokenize("echo 'unbalanced"), ["echo", "'unbalanced"])   # shlex ValueError -> str.split
    eq(C.tokenize(""), [])
    C.tokenize("\x00\ud800 $( `")                                     # never raises


unit("t3_tok", "tokenize never raises and falls back to str.split", _t3_tokenize)


def _scan(cmd):
    return C.build_scan_text(cmd)


def _t3_scan_len():
    for cmd in ["cat > f <<EOF\nlaunchctl bootout x\nEOF\n", "echo 'a b' | git commit -m \"x; y\"",
                "ssh srv4 'systemctl stop x'"]:
        eq(len(_scan(cmd)), len(cmd), "scan text is length-preserving for %r" % cmd)


unit("t3_scan", "scan text is length preserving", _t3_scan_len)

for cmd, gone, kept in [
    ("cat > doc.md <<EOF\nrun launchctl bootout on x\nEOF", "launchctl", "cat > doc.md"),
    ("cat <<'EOF' > notes.txt\nsystemctl stop nginx\nEOF\necho done", "systemctl", "echo done"),
    ("tee -a log.md <<-EOF\n\tdocker stop x\n\tEOF", "docker stop", "tee -a log.md"),
    ("echo hi <<EOF\nnft flush ruleset\nEOF", "nft flush", "echo hi"),
    ("printf x <<EOF\ncrontab -r\nEOF", "crontab -r", "printf x"),
    ("echo 'launchctl bootout gui/501/x'", "launchctl", "echo"),
    ("printf \"systemctl stop %s\" x", "systemctl", "printf"),
    ("git commit -m \"fix launchctl bootout handling; docker stop\"", "launchctl", "git commit -m"),
    ("gh pr create --title t --body 'removes docker stop x'", "docker stop", "gh pr create"),
    ("gh issue comment 5 --body \"systemctl stop nginx\"", "systemctl", "gh issue comment"),
    ("memory store 'launchctl bootout x'", "launchctl", "memory store"),
]:
    def _gone(cmd=cmd, gone=gone, kept=kept):
        s = _scan(cmd)
        check(gone not in s, "%r should be masked in %r" % (gone, s))
        check(kept in s, "%r should be kept in %r" % (kept, s))
    unit("t3_scan_data", cmd, _gone)

for cmd, kept in [
    ("bash <<EOF\nlaunchctl bootout gui/501/x\nEOF", "launchctl bootout"),
    ("python3 - <<'EOF'\nopen('/x','w')\nEOF", "open('/x','w')"),
    ("ssh srv4 <<EOF\nsystemctl stop nginx\nEOF", "systemctl stop nginx"),
    ("sudo bash <<EOF\nnft flush ruleset\nEOF", "nft flush"),
    ("ssh srv4 'systemctl stop nginx'", "systemctl stop nginx"),
    ("bash -c \"launchctl unload x\"", "launchctl unload"),
    # approved departure 4: data heredoc piped into a code-executing command is code
    ("cat <<EOF | ssh srv4 bash\nsystemctl stop nginx\nEOF", "systemctl stop nginx"),
    ("cat <<'EOF' | sh\nlaunchctl bootout x\nEOF", "launchctl bootout"),
    ("cat <<EOF | sudo bash\ncrontab -r\nEOF", "crontab -r"),
    ("cat <<EOF | python3\nopen('/etc/hosts','w')\nEOF", "open('/etc/hosts','w')"),
    ("echo x | tee <<EOF | bash\nufw disable\nEOF", "ufw disable"),
    ("git status <<EOF\nlaunchctl kill x\nEOF", "launchctl kill"),   # not a data head
]:
    unit("t3_scan_code", cmd, (lambda cmd=cmd, kept=kept: check(kept in _scan(cmd), "%r kept in %r" % (kept, _scan(cmd)))))

for cmd, want in [
    ("cat ~/.ssh/authorized_keys", True), ("ls -la ~/.claude && grep -c x f | head -3", True),
    ("git status; git log --oneline | head", True), ("git commit -m 'x; rm -rf y'", True),
    ("find . -name '*.py'", True), ("find . -delete", False), ("find . -exec rm {} +", False),
    ("pwd; id; whoami; hostname; uname -a; ps aux; df -h; du -sh .", True),
    ("sed -n 1p f", True), ("sed -i s/a/b/ f", False), ("rm x", False),
    ("cat \"$(rm -rf x)\"", False), ("cat '$(not executed)'", True), ("echo `id`", False),
    ("xargs grep x", True), ("xargs rm", False), ("FOO=1 grep x f", True),
    ("git push origin main", False), ("ssh srv4 cat /etc/hosts", False), ("", True),
    ("jq . f 2>&1 | head", True),
]:
    unit("t3_ro", cmd or "empty", (lambda cmd=cmd, want=want: eq(C.all_segments_read_only(cmd), want, cmd)))


def _redir(cmd, cwd=REPO):
    return [(h.level, h.trigger_id, h.targets) for h in C.protected_redirect(cmd, cwd)]


for cmd, want in [
    ("echo k >> ~/.ssh/authorized_keys", [("high", "H-FILE-SSH", [F + "/users/alice/.ssh/authorized_keys"])]),
    ("echo k > \"$HOME/.ssh/authorized_keys\"", [("high", "H-FILE-SSH", [F + "/users/alice/.ssh/authorized_keys"])]),
    (": > ~/.claude.json", [("high", "H-CONFIG-MVRM", [F + "/users/alice/.claude.json"])]),
    ("echo x >> ~/.zshrc", [("broad", "B-FILE-CONFIG", [F + "/users/alice/.zshrc"])]),
    ("echo x > docker-compose.yml", [("high", "H-CONFIG-MVRM", [F + "/users/alice/code/x/docker-compose.yml"])]),
    ("echo x >> docker-compose.yml", [("broad", "B-FILE-CONFIG", [F + "/users/alice/code/x/docker-compose.yml"])]),
    ("cmd 2>/dev/null", []), ("cmd &> /private/tmp/x/out.log", []), ("echo x > /tmp/.env", []),
    ("echo x > out.txt", []), ("echo x >&2", []),
    ("echo '{}' > ~/.claude/state/impact-ledgers/a.json", [("tamper", "TAMPER", [F + "/users/alice/.claude/state/impact-ledgers/a.json"])]),
]:
    unit("t3_redir", cmd, (lambda cmd=cmd, want=want: eq(_redir(cmd), want, cmd)))


def _std(cmd):
    return C.is_standalone_ledger_cli(cmd)


for cmd, want in [
    ("/usr/bin/python3 %s add --session k --target 'file:local:/x' --change 'a; b | c > d'" % LEDGER, True),
    ("python3 %s list --session k" % LEDGER, True),
    ("%s check --session k --target t" % LEDGER, True),
    ("/usr/bin/python3 %s update --session k --entry E1 --evidence \"x; y\"" % LEDGER, True),
    ("/usr/bin/python3 %s add --change '$(literal)'" % LEDGER, True),          # single quotes: not expanded
    ("/usr/bin/python3 %s add --change \"$(rm -rf x)\"" % LEDGER, False),      # departure 2
    ("/usr/bin/python3 %s add --change \"`id`\"" % LEDGER, False),
    ("/usr/bin/python3 %s add; rm x" % LEDGER, False),
    ("/usr/bin/python3 %s add && true" % LEDGER, False),
    ("/usr/bin/python3 %s list > /tmp/x" % LEDGER, False),
    ("X=1 /usr/bin/python3 %s list" % LEDGER, False),
    ("/usr/bin/python3 %s destroy" % LEDGER, False),
    ("/usr/bin/python3 /tmp/impact_ledger.py add", False),
    ("/usr/local/bin/python3 %s list" % LEDGER, False),
    ("/usr/bin/python3 %s list 'unbalanced" % LEDGER, False),
]:
    unit("t3_ledgercli", cmd, (lambda cmd=cmd, want=want: eq(_std(cmd), want, cmd)))


def _ledger_home_spellings():
    old = C.HOME_DIR
    try:
        C.set_home(os.path.dirname(os.path.dirname(LEDGER)))
        rel = os.path.relpath(LEDGER, C.HOME_DIR)
        check(_std("python3 ~/%s list" % rel), "~/ spelling")
        check(_std("python3 $HOME/%s list" % rel), "$HOME/ spelling")
    finally:
        C.set_home(old)


unit("t3_ledgercli", "home spellings of the ledger path", _ledger_home_spellings)
bash("t3_ledgercli", "/usr/bin/python3 %s add --session k --target 'file:local:/users/alice/.ssh/authorized_keys' --change 'sed -i on authorized_keys' --searched 'grep -rn x' --search-summary s --none-reason 'impact-ledgers none'" % LEDGER, None)
bash("t3_tamper_step3", "/usr/bin/python3 %s add --session k; rm ~/.claude/state/impact-ledgers/k.json" % LEDGER, "tamper", "TAMPER")


def _ctx(cmd):
    return [(c.host, c.user) for c in C.ssh_contexts(cmd)]


for cmd, want in [
    ("ssh srv4 'systemctl stop x'", [("srv4", None)]),
    ("ssh root@203.0.113.14 uptime", [("srv4", "root")]),
    ("ssh -p 2222 -i ~/.ssh/k -o StrictHostKeyChecking=no svcbot@ops.example.com ls", [("srv4", "svcbot")]),
    ("ssh -l svcbot srv4 ls", [("srv4", "svcbot")]),
    ("ssh -t srv1 'sudo ls'", [("srv1", None)]),
    ("ssh 100.64.3.4 ls", [("mesh-100.64.3.4", None)]),
    ("/usr/bin/ssh Workstation-2 ls", [("workstation-2", None)]),
    ("ssh-keygen -lf k.pub; ssh-copy-id srv4", []),
    ("cat ~/.ssh/config", []),
]:
    unit("t3_ssh", cmd, (lambda cmd=cmd, want=want: eq(_ctx(cmd), want, cmd)))


def _host(cmd, needle):
    p = cmd.index(needle)
    return C.host_at(cmd, p)


for cmd, needle, want in [
    ("ssh srv4 'systemctl stop x'", "systemctl", ("srv4", None)),
    ("ssh srv4 'echo a'; systemctl stop x", "systemctl", ("local", None)),
    ("ssh srv4 'a' && ssh svcbot@srv1 'systemctl stop x'", "systemctl", ("srv1", "svcbot")),
    ("systemctl stop x; ssh srv4 ls", "systemctl", ("local", None)),
    ("ssh srv4 \"cd /opt && ssh srv1 'systemctl stop x'\"", "systemctl", ("srv1", None)),
    ("ssh srv4 bash <<EOF\nsystemctl stop x\nEOF\nsystemctl stop y", "systemctl stop x", ("srv4", None)),
    ("ssh srv4 bash <<EOF\nsystemctl stop x\nEOF\nsystemctl stop y", "systemctl stop y", ("local", None)),
    ("cat <<EOF | ssh srv3 bash\nsystemctl stop x\nEOF", "systemctl", ("srv3", None)),
]:
    unit("t3_host", "%s @ %s" % (cmd, needle), (lambda cmd=cmd, needle=needle, want=want: eq(_host(cmd, needle), want, cmd)))


# H-8 / R4-NF: keyword classes, size cap, fail-closed
for raw, want in [
    ("launchctl bootout x", "launchd"), ("sed -i x ~/.ssh/authorized_keys; launchctl x", "ssh"),
    ("servicetools run", None), ("service nginx", "service"), ("curl -X PATCH u", "http"),
    ("curl -X patch u", None), ("echo x > .env", "dotenv"), ("cat foo.env", None), ("cat .envrc", None),
    ("killall x", "process"), ("skill", None), ("DELETE", "http"), ("Docker", "docker"),
    ("impact_ledger.py add", "claudecfg"), ("plain text", None), ("netbird down", "netbird"),
    ("security delete-generic-password", "keychain"), ("sudo dscl . -create /Users/x", "account"),
    ("nft flush", "firewall"), ("crontab -r", "cron"), ("x settings.json y", "claudecfg"),
]:
    unit("t3_kwclass", raw, (lambda raw=raw, want=want: eq(C.keyword_class(raw), want, raw)))


def _oversize(cmd):
    return C.classify_with_status("Bash", {"command": cmd}, REPO)


def _t3_oversize_launchd():
    a = "launchctl bootout gui/501/com.a " + "x" * (C.BASH_CAP + 1)
    b = "echo pad; launchctl unload ~/Library/LaunchAgents/com.b.plist " + "y" * (C.BASH_CAP + 10)
    ha, ea = _oversize(a)
    hb, eb = _oversize(b)
    eq(summarize(ha), [("high", "H-UNCLASSIFIABLE", ["cmd:local:unclassifiable-launchd"])])
    eq(summarize(ha), summarize(hb), "two oversize launchd commands share one target")


def _t3_oversize_nokw():
    # 2026-11-10 review: this used to allow with an error. A Bash command past a parser
    # bound now fails closed without a keyword, on one stable target.
    hits, err = _oversize("echo " + "z" * (C.BASH_CAP + 1))
    eq(summarize(hits), [("high", "H-UNCLASSIFIABLE", ["cmd:local:unclassifiable-unparsed"])])
    eq(err, None)


def _t3_encoded_payload_past_segment_bound():
    # The review's input: no cleartext keyword, padded past MAX_SEPARATORS so the parser
    # raised before the decode-to-interpreter check ran.
    import base64
    blob = base64.b64encode(b"launchctl bootout gui/501/com.example.agent").decode()
    cmd = "echo %s | base64 -d | bash; " % blob + ":;" * (C.MAX_SEPARATORS + 1)
    eq(C.keyword_class(cmd), None, "the payload names no HIGH keyword")
    hits, err = _oversize(cmd)
    eq(summarize(hits), [("high", "H-UNCLASSIFIABLE", ["cmd:local:unclassifiable-unparsed"])])
    eq(err, None)
    padded = "echo %s | base64 -d | bash # " % blob + "x" * (C.BASH_CAP + 1)
    hits, err = _oversize(padded)
    eq(summarize(hits), [("high", "H-UNCLASSIFIABLE", ["cmd:local:unclassifiable-unparsed"])])
    # Unpadded, the same payload is still caught by the opaque decode-to-interpreter check.
    hits, err = _oversize("echo %s | base64 -d | bash" % blob)
    check(any(h.level == "high" for h in hits), "unpadded payload is HIGH: %r" % summarize(hits))


def _t3_raise_kw():
    orig = C._classify_bash
    def boom(*a, **k):
        raise RuntimeError("boom")
    C._classify_bash = boom
    try:
        hits, err = C.classify_with_status("Bash", {"command": "systemctl stop nginx"}, REPO)
        eq(summarize(hits), [("high", "H-UNCLASSIFIABLE", ["cmd:local:unclassifiable-service"])])
        hits, err = C.classify_with_status("Bash", {"command": "ls -la"}, REPO)
        eq(hits, [])
        check(err and "RuntimeError" in err, "error string: %r" % err)
    finally:
        C._classify_bash = orig


def _t3_cap_value():
    eq(C.BASH_CAP, 256 * 1024)
    eq(C.CONTENT_CAP, 1024 * 1024)
    eq(C.MCP_CAP, 256 * 1024)


unit("t3_h8", "oversize launchd commands share a stable class target", _t3_oversize_launchd)
unit("t3_h8", "oversize Bash without keyword fails closed", _t3_oversize_nokw)
unit("t3_h8", "encoded payload past the segment bound fails closed", _t3_encoded_payload_past_segment_bound)
unit("t3_h8", "classifier exception fails closed only with keyword", _t3_raise_kw)
unit("t3_h8", "caps", _t3_cap_value)


def _t3_linear_regex_text():
    # H-8: no unbounded (?:-\S+{SEP})* or [^\n;&|]*? in the Bash catalogue.
    for name, rx in C.bash_regex_sources():
        check("(?:-\\S+" not in rx, "%s uses unbounded option loop: %s" % (name, rx))
        check("[^\\n;&|]*" not in rx, "%s uses unbounded gap: %s" % (name, rx))


unit("t3_h8", "catalogue regexes are bounded", _t3_linear_regex_text)

bash("t3_basic", "", None)
bash("t3_basic", "   \n  ", None)
bash("t3_basic", "ls -la ~/.ssh", None)
bash("t3_basic", "cat ~/.ssh/authorized_keys | grep ed25519", None)


# ---------------------------------------------------------------------------
# T4: Bash HIGH families (§2.6), in task order, each with positive and
# negative controls and exact targets.
# ---------------------------------------------------------------------------

def hi(cmd, tid, targets=None, cwd=REPO):
    bash("t4_" + tid.lower().replace("-", "_"), cmd, "high", tid, targets, cwd)


def nothigh(cmd, cwd=REPO, fam="neg"):
    bash("t4_not_" + fam, cmd, None, not_level="high", cwd=cwd)
    bash("t4_not_tamper_" + fam, cmd, None, not_level="tamper", cwd=cwd)


# H-LAUNCHCTL
hi("launchctl bootout gui/501/com.alice.memory-digest", "H-LAUNCHCTL", ["launchd:local:com.alice.memory-digest"])
hi("ssh workstation-2 'launchctl unload -w ~/Library/LaunchAgents/com.x.plist'", "H-LAUNCHCTL", ["launchd:workstation-2:com.x"])
hi("sudo launchctl disable system/com.openssh.sshd", "H-LAUNCHCTL", ["launchd:local:com.openssh.sshd"])
hi("launchctl bootout gui/501 ~/Library/LaunchAgents/com.y.plist", "H-LAUNCHCTL", ["launchd:local:com.y"])
hi("launchctl kill SIGTERM gui/501/com.z", "H-LAUNCHCTL", ["launchd:local:com.z"])
hi("launchctl remove com.q", "H-LAUNCHCTL", ["launchd:local:com.q"])
hi("launchctl bootout user/501/com.u && echo ok", "H-LAUNCHCTL", ["launchd:local:com.u"])
hi("python3 -c \"import subprocess; subprocess.run(['launchctl','bootout','gui/501/com.p'])\"", "H-LAUNCHCTL",
   ["launchd:local:com.p"])
for c in ["launchctl list", "launchctl print gui/501/com.x", "git commit -m \"launchctl bootout fix\"",
          "launchctl bootout --help", "launchctl load ~/Library/LaunchAgents/x.plist", "launchctl blame gui/501/x"]:
    nothigh(c, fam="launchctl")

# H-SYSTEMCTL
hi("ssh srv4 systemctl stop fail2ban", "H-SYSTEMCTL", ["systemd:srv4:fail2ban.service"])
hi("ssh root@203.0.113.14 \"systemctl disable --now nginx.service\"", "H-SYSTEMCTL", ["systemd:srv4:nginx.service"])
hi("systemctl --user mask foo.timer", "H-SYSTEMCTL", ["systemd:local:foo.timer"])
hi("sudo systemctl stop a b", "H-SYSTEMCTL", ["systemd:local:a.service", "systemd:local:b.service"])
hi("ssh srv4 'systemctl kill -s HUP nginx'", "H-SYSTEMCTL", ["systemd:srv4:nginx.service"])
for c in ["systemctl status nginx", "ssh srv4 systemctl is-active x", "journalctl -u nginx",
          "systemctl restart nginx", "systemctl list-units", "systemctl stop nginx --dry-run"]:
    nothigh(c, fam="systemctl")

# H-SERVICE
hi("ssh srv4 service nginx stop", "H-SERVICE", ["systemd:srv4:nginx.service"])
hi("sudo service fail2ban stop", "H-SERVICE", ["systemd:local:fail2ban.service"])
for c in ["service nginx status", "service --status-all", "ssh srv4 service nginx restart", "servicetools stop"]:
    nothigh(c, fam="service")

# H-PKGMGR (2026-10-06): machine-wide package-manager changes; project-local installs stay quiet
hi("corepack enable", "H-PKGMGR", ["tool:local:corepack-global"])
hi("corepack disable pnpm pnpx", "H-PKGMGR", ["tool:local:corepack-global"])
hi("corepack prepare pnpm@9 --activate", "H-PKGMGR", ["tool:local:corepack-global"])
hi("corepack install -g pnpm@9", "H-PKGMGR", ["tool:local:corepack-global"])
hi("npm i -g pnpm@10.33.0", "H-PKGMGR", ["tool:local:npm-global"])
hi("/opt/homebrew/bin/npm install --global x", "H-PKGMGR", ["tool:local:npm-global"])
hi("npm --location=global i x", "H-PKGMGR", ["tool:local:npm-global"])
hi("npm --location global i x", "H-PKGMGR", ["tool:local:npm-global"])
hi("pnpm add -g turbo", "H-PKGMGR", ["tool:local:pnpm-global"])
hi("yarn global add x", "H-PKGMGR", ["tool:local:yarn-global"])
hi("ssh srv4 npm i -g x", "H-PKGMGR", ["tool:srv4:npm-global"])
bash("t_pkgmgr_quiet", "corepack install", None)
bash("t_pkgmgr_quiet", "npm i lodash", None)
bash("t_pkgmgr_quiet", "pnpm install", None)
bash("t_pkgmgr_quiet", "npm ci", None)
bash("t_pkgmgr_quiet", "npm -g ls", None)
bash("t_pkgmgr_quiet", "npm run build -- -g", None)
bash("t_pkgmgr_quiet", "echo npm i -g x", None)
bash("t_pkgmgr_quiet", "grep 'npm i -g' notes.md", None)

# H-PM2
hi("pm2 stop api", "H-PM2", ["pm2:local:api"])
hi("ssh srv1 'pm2 delete all'", "H-PM2", ["pm2:srv1:all"])
hi("pm2 kill", "H-PM2", ["pm2:local:all"])
hi("pm2 delete 3", "H-PM2", ["pm2:local:3"])
for c in ["pm2 list", "pm2 logs api", "pm2 status", "pm2 restart api"]:
    nothigh(c, fam="pm2")

# H-KILL-DAEMON
hi("pkill -f ollama", "H-KILL-DAEMON", ["process:local:ollama"])
hi("ssh srv4 'killall -HUP sshd'", "H-KILL-DAEMON", ["process:srv4:sshd"])
hi("kill $(pgrep postgres)", "H-KILL-DAEMON", ["process:local:postgres"])
hi("sudo killall nginx fail2ban-server", "H-KILL-DAEMON", ["process:local:nginx", "process:local:fail2ban-server"])
hi("kill -9 $(pidof dockerd)", "H-KILL-DAEMON", ["process:local:dockerd"])
for c in ["pgrep -l nginx", "pkill -f my-dev-server", "ps aux | grep sshd", "pkill -f webapp-server-dev",
          "kill 12345"]:
    nothigh(c, fam="kill")

# H-CRONTAB
hi("crontab -r", "H-CRONTAB", ["cron:local:self"])
hi("crontab /tmp/new.cron", "H-CRONTAB", ["cron:local:self"])
hi("ssh srv1 'crontab -u svcbot -e'", "H-CRONTAB", ["cron:srv1:svcbot"])
hi("(crontab -l; echo '0 * * * * x') | crontab -", "H-CRONTAB", ["cron:local:self"])
hi("sudo /usr/bin/crontab -u root -r", "H-CRONTAB", ["cron:local:root"])
for c in ["crontab -l", "ssh srv4 crontab -l -u svcbot", "cat /etc/crontab", "crontab -l | grep backup",
          "cp /etc/crontab /tmp/x"]:
    nothigh(c, fam="crontab")

# H-DOCKER (2026-10-05, "block named long-lived only"): HIGH when the
# target looks persistent, BROAD B-DOCKER-STOP for throwaway names.
def broad_docker(cmd, targets):
    bash("t12_docker_throwaway", cmd, "broad", "B-DOCKER-STOP", targets)


# (a)/(e) compose-pattern names
hi("docker stop webapp-server-1", "H-DOCKER", ["docker:local:webapp-server-1"])
hi("docker rm -f webapp-server-1", "H-DOCKER", ["docker:local:webapp-server-1"])
hi("ssh srv4 docker rm --force agent_api_1", "H-DOCKER", ["docker:srv4:agent_api_1"])
hi("docker container kill -s HUP webapp-db-2", "H-DOCKER", ["docker:local:webapp-db-2"])
hi("docker rename webapp-server-1 old-server", "H-DOCKER", ["docker:local:webapp-server-1"])
hi("docker network disconnect appnet webapp-server-1", "H-DOCKER", ["docker:local:webapp-server-1"])
# (b) a restart policy in the same command; (c) docker update --restart on the target
hi("docker run -d --restart unless-stopped --name web img && docker stop web", "H-DOCKER", ["docker:local:web"])
hi("docker run -d --restart=always --name web img; docker rm -f web", "H-DOCKER", ["docker:local:web"])
hi("docker update --restart=always web && docker stop web", "H-DOCKER", ["docker:local:web"])
# (d) unknown targets fail closed: substitution, variable, xargs, no name
hi("docker stop $(docker ps -q)", "H-DOCKER", ["docker:local:$"])
hi("docker ps -aq | xargs docker rm -f", "H-DOCKER")
hi("docker rm -f $NAME", "H-DOCKER", ["docker:local:$name"])
hi("docker stop `docker ps -q`", "H-DOCKER")
# (f) prune of every stopped container
hi("docker container prune -f", "H-DOCKER", ["docker:local:container-prune"])
hi("ssh srv4 docker system prune -af", "H-DOCKER", ["docker:srv4:system-prune"])
# a hex container id is BROAD (docs/verification.md, "H-DOCKER decision"): ids name
# containers a session just made; long-lived ones are addressed by name
broad_docker("docker stop 3f2a9c1b7d4e", ["docker:local:3f2a9c1b7d4e"])
broad_docker("docker rm -f " + "ab" * 32, ["docker:local:" + "ab" * 32])
# a compose replica index is small; a timestamp suffix is a throwaway name
broad_docker("docker rm -f st-rehearsal-ab12-1759012345", ["docker:local:st-rehearsal-ab12-1759012345"])
hi("docker stop wazuh-dashboard-12", "H-DOCKER", ["docker:local:wazuh-dashboard-12"])
# a name made unique with $$ (the shell's PID) is this command's own
broad_docker("n=nginx-test-$$\ndocker run -d --name $n nginx\ndocker rm -f $n", ["docker:local:nginx-test-$$"])
# throwaway names stay BROAD
broad_docker("ssh srv4 docker rm -f svcbot-api", ["docker:srv4:svcbot-api"])
broad_docker("docker stop a b", ["docker:local:a", "docker:local:b"])
broad_docker("docker container kill -s HUP web", ["docker:local:web"])
broad_docker("docker network rm appnet", ["docker:local:appnet"])
broad_docker("docker stop -t 30 db", ["docker:local:db"])
broad_docker("docker rm -f smoke-a test-xyz", ["docker:local:smoke-a", "docker:local:test-xyz"])
broad_docker("docker run -d --restart=no --name web img; docker stop web", ["docker:local:web"])
broad_docker("docker run -d --restart no --name web img; docker stop web", ["docker:local:web"])
broad_docker("docker stop web-1", ["docker:local:web-1"])
# a variable is known when the command assigns it once: a literal name is judged
# by its name; a container this command creates (docker run/create) is its own
broad_docker('NAME=webapp-nginx-test\ndocker rm -f "$NAME" >/dev/null 2>&1\ndocker run -d --name "$NAME" nginx',
             ["docker:local:webapp-nginx-test"])
broad_docker("n=$(docker run -d nginx)\ncurl -s localhost:8080\ndocker rm -f $n", ["docker:local:$n"])
broad_docker('cid=$(docker create alpine)\ndocker stop "${cid}"', ["docker:local:${cid}"])
hi('NAME=webapp-server-1\ndocker stop "$NAME"', "H-DOCKER", ["docker:local:webapp-server-1"])
hi("cid=$(docker ps -q --filter ancestor=node:20 | head -1)\ndocker kill \"$cid\"", "H-DOCKER")
hi('NAME=a\nNAME=webapp-server-1\ndocker stop "$NAME"', "H-DOCKER")
hi("n=$(docker run -d --restart=always nginx)\ndocker stop $n", "H-DOCKER")
hi('docker stop "$UNSET_NAME"', "H-DOCKER")
broad_docker("docker stop web >/dev/null 2>&1", ["docker:local:web"])
hi("docker stop webapp-server-1 >/dev/null", "H-DOCKER", ["docker:local:webapp-server-1"])
for c in ["docker ps", "docker logs x", "docker inspect x", "docker images", "docker-compose ps"]:
    nothigh(c, fam="docker")

# H-COMPOSE (including A1 up flags and rm)
PC = "/Users/alice/Code/infra/webapp"
hi("docker compose -f docker-compose.local.yml down", "H-COMPOSE", ["compose:local:webapp"], cwd=PC)
hi("docker-compose -p local stop qdrant", "H-COMPOSE", ["compose:local:local"])
hi("docker compose up -d --remove-orphans", "H-COMPOSE", ["compose:local:local"], cwd="/Users/alice/docker/local")
hi("ssh srv4 'cd /opt/svcbot && docker compose up -d --force-recreate api'", "H-COMPOSE", ["compose:srv4:unknown"])
hi("docker compose rm -f worker", "H-COMPOSE", ["compose:local:x"])
hi("docker compose -f /opt/stack/compose.yml down", "H-COMPOSE", ["compose:local:stack"])
hi("docker compose --project-name web up -V", "H-COMPOSE", ["compose:local:web"])
hi("ssh srv4 docker compose -p svcbot down", "H-COMPOSE", ["compose:srv4:svcbot"])
for c in ["docker compose ps", "docker compose config", "docker compose logs -f server", "docker compose up -d",
          "docker compose up -d --build", "docker compose logs down-service"]:
    nothigh(c, fam="compose")

# H-FIREWALL
hi("ssh srv4 fail2ban-client set sshd unbanip 1.2.3.4", "H-FIREWALL", ["firewall:srv4:fail2ban"])
hi("ssh srv1 csf -dr 1.2.3.4", "H-FIREWALL", ["firewall:srv1:csf"])
hi("ssh srv3 iptables -I INPUT -s 1.2.3.4 -j DROP", "H-FIREWALL", ["firewall:srv3:iptables"])
hi("nft flush ruleset", "H-FIREWALL", ["firewall:local:nft"])
hi("nft -f /etc/nftables.conf", "H-FIREWALL", ["firewall:local:nft"])
hi("ipset add blk 1.2.3.4", "H-FIREWALL", ["firewall:local:ipset"])
hi("sudo ufw disable", "H-FIREWALL", ["firewall:local:ufw"])
hi("ip6tables -F", "H-FIREWALL", ["firewall:local:ip6tables"])
hi("iptables-restore < /root/rules.v4", "H-FIREWALL", ["firewall:local:iptables"])
hi("ssh srv1 'csf -x'", "H-FIREWALL", ["firewall:srv1:csf"])
for c in ["ssh srv4 fail2ban-client status sshd", "ssh srv1 csf -g 1.2.3.4", "iptables -L -n", "nft list ruleset",
          "ipset list", "ufw status", "csf -l", "iptables -S", "ipset test blk 1.2.3.4", "fail2ban-client ping",
          "ssh srv1 csf --grep 1.2.3.4"]:
    nothigh(c, fam="firewall")

# H-ACCOUNT
hi("sudo dscl . -create /Users/svcuser UserShell /bin/zsh", "H-ACCOUNT", ["account:local:svcuser"])
hi("ssh srv4 usermod -L svcbot", "H-ACCOUNT", ["account:srv4:svcbot"])
hi("sudo sysadminctl -deleteUser svcuser", "H-ACCOUNT", ["account:local:svcuser"])
hi("ssh srv1 'useradd -m deploy'", "H-ACCOUNT", ["account:srv1:deploy"])
hi("sudo dscl . -passwd /Users/svcuser", "H-ACCOUNT", ["account:local:svcuser"])
hi("ssh srv4 'usermod -s /bin/false svcbot'", "H-ACCOUNT", ["account:srv4:svcbot"])
hi("sudo pwpolicy -u svcuser -disableuser", "H-ACCOUNT", ["account:local:svcuser"])
for c in ["dscl . -read /Users/svcuser", "cat /etc/passwd", "id svcuser", "grep svcbot /etc/group",
          "dscl . -list /Users", "python3 tool.py --passwd-file f", "curl -d 'passwd=x' https://x/login"]:
    nothigh(c, fam="account")

# H-PERMS
hi("chmod 600 ~/.ssh/authorized_keys", "H-PERMS", [F + "/users/alice/.ssh/authorized_keys"])
hi("ssh srv4 chown root /etc/ssh/sshd_config", "H-PERMS", ["file:srv4:/etc/ssh/sshd_config"])
hi("sudo chown root:wheel /usr/local/libexec/agent-shell.sh", "H-PERMS",
   [F + "/usr/local/libexec/agent-shell.sh"])
hi("chmod -R 700 ~/.ssh", "H-PERMS", [F + "/users/alice/.ssh"])
hi("chmod 644 ~/Library/LaunchAgents/com.x.plist", "H-PERMS", [F + "/users/alice/library/launchagents/com.x.plist"])
hi("sudo chflags uchg /etc/hosts", "H-PERMS", [F + "/etc/hosts"])
for c in ["chmod +x scripts/build.sh", "chmod 600 /private/tmp/claude-501/x/key.pem", "ls -l ~/.ssh",
          "stat -f %Lp ~/.ssh/config"]:
    nothigh(c, fam="perms")
bash("t4_perms_scratch", "chmod 600 /private/tmp/claude-501/x/key.pem", None)

# H-HTTP (D2 negatives first, then positives incl. N-1 attached forms)
for c in ["curl -s http://localhost:8710/api/health",
          "curl -X GET \"https://x/api/c?status=archived\"",
          "curl -s \"localhost:8710/api/agents?status=paused\"",
          "curl -X POST localhost:8710/api/issues -d '{\"title\":\"x\"}'",
          "curl -X HEAD -d '{\"status\":\"archived\"}' x",
          "curl -d @body.json -X POST https://x/api/c/1",
          "curl -G -d 'status=archived' https://x/api/c",
          "curl -s -H 'X-Status: archived' https://x/api/c",
          "git commit -m \"curl -X DELETE x\"",
          "curl -o out.json https://x/api/archive",
          "wget https://x/delete-me.tar.gz",
          # T13 (M-L14): rule (c) reads request bodies only, never the URL's query string
          "curl -X POST \"https://x/api/c?status=archived\" -d '{\"note\":\"x\"}'",
          "curl -d '{\"a\":1}' \"https://x.example/api/c?status=paused\""]:
    nothigh(c, fam="http")
hi("curl -s -X PATCH http://tracker.example.com/api/environments/82c3fc04 -d '{\"username\":\"svcuser\"}'", "H-HTTP",
   ["http:tracker.example.com:patch /api/environments/82c3fc04"])
hi("curl -X POST tracker.example.com/api/agents/abc/pause", "H-HTTP", ["http:tracker.example.com:post /api/agents/abc/pause"])
hi("curl -d '{\"status\":\"archived\"}' -X PUT https://x/api/c/1", "H-HTTP", ["http:x:put /api/c/1"])
hi("gh api -X DELETE repos/o/r/hooks/1", "H-HTTP", ["http:api.github.com:delete /repos/o/r/hooks/1"])
hi("curl -XDELETE u", "H-HTTP", ["http:u:delete /"])
hi("curl --data='{\"status\":\"paused\"}' u", "H-HTTP", ["http:u:post /"])
hi("curl -d'{\"status\":\"archived\"}' u", "H-HTTP", ["http:u:post /"])
hi("curl --request=PATCH 'https://api.x.com/v1/a?x=1'", "H-HTTP", ["http:api.x.com:patch /v1/a"])
hi("curl -X=DELETE https://x/a", "H-HTTP", ["http:x:delete /a"])
hi("curl --method=PATCH https://x/a", "H-HTTP", ["http:x:patch /a"])
hi("curl --json '{\"status\": \"terminated\"}' https://x/api/vm/9", "H-HTTP", ["http:x:post /api/vm/9"])
hi("http PATCH tracker.example.com:8710/api/x name=y", "H-HTTP", ["http:tracker.example.com_8710:patch /api/x"])
hi("http POST https://x/api/y status=paused", "H-HTTP", ["http:x:post /api/y"])
hi("wget --method=DELETE https://x/y", "H-HTTP", ["http:x:delete /y"])
hi("ssh srv4 \"curl -s -X DELETE http://127.0.0.1:8080/api/v1/x\"", "H-HTTP", ["http:127.0.0.1_8080:delete /api/v1/x"])
hi("curl -F 'status=revoked' https://x/api/key/1", "H-HTTP", ["http:x:post /api/key/1"])
hi("curl -X POST https://x/api/workflows/9/deactivate", "H-HTTP", ["http:x:post /api/workflows/9/deactivate"])

# path_write_hits (H-FILE-* via Bash) + H-CONFIG-MVRM, incl. Gemini B1 dotfile vectors
AK = F + "/users/alice/.ssh/authorized_keys"
hi("sed -i 's/^ssh-ed25519/#ssh-ed25519/' ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("sed -i 's/^/#/' ~alice/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("ssh srv4 \"sed -i s/a/b/ ~/.ssh/authorized_keys\"", "H-FILE-SSH", ["file:srv4:/root/.ssh/authorized_keys"])
hi("ssh svcbot@srv4 'echo k >> ~/.ssh/authorized_keys'", "H-FILE-SSH", ["file:srv4:/opt/svcbot/.ssh/authorized_keys"])
hi("ssh deploy@srv4 'rm ~/.env'", "H-FILE-DOTENV", ["file:srv4:~deploy/.env"])
hi("ssh workstation-2 \"sed -i '' s/x/y/ /etc/ssh/sshd_config\"", "H-FILE-SSH", ["file:workstation-2:/etc/ssh/sshd_config"])
hi("mv .env .env.bak", "H-FILE-DOTENV")
hi("cp new.plist ~/Library/LaunchAgents/com.x.plist", "H-FILE-LAUNCHD",
   [F + "/users/alice/library/launchagents/com.x.plist"])
hi("scp sshd_config srv4:/etc/ssh/sshd_config", "H-FILE-SSH", ["file:srv4:/etc/ssh/sshd_config"])
hi("python3 - <<EOF\nopen('/Users/alice/.ssh/authorized_keys','w')\nEOF", "H-FILE-SSH", [AK])
hi("cat k.pub >> ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("tee -a ~/.ssh/authorized_keys < k.pub", "H-FILE-SSH", [AK])
hi("install -m 600 k ~/.ssh/authorized_keys", "H-FILE-SSH", [AK])
hi("ln -sf /tmp/x ~/.ssh/config", "H-FILE-SSH", [F + "/users/alice/.ssh/config"])
hi("dd if=x of=/etc/hosts", "H-FILE-SYSTEM", [F + "/etc/hosts"])
hi("rsync -av jail.local srv4:/etc/fail2ban/jail.local", "H-FILE-FIREWALL", ["file:srv4:/etc/fail2ban/jail.local"])
hi("xattr -d com.apple.quarantine ~/.ssh/config", "H-FILE-SSH", [F + "/users/alice/.ssh/config"])
hi("perl -pi -e 's/a/b/' ~/.ssh/config", "H-FILE-SSH", [F + "/users/alice/.ssh/config"])
hi("sed -i s/a/b/ .env", "H-FILE-DOTENV", [F + "/users/alice/code/x/.env"])
hi("sed -i s/a/b/ ./.env", "H-FILE-DOTENV", [F + "/users/alice/code/x/.env"])
hi("sed -i s/a/b/ .ssh/authorized_keys", "H-FILE-SSH", [F + "/users/alice/code/x/.ssh/authorized_keys"])
hi("ssh srv4 'sed -i s/a/b/ .env'", "H-FILE-DOTENV", ["file:srv4:./.env"])
hi("ssh srv4 'sed -i s/a/b/ ./.ssh/authorized_keys'", "H-FILE-SSH", ["file:srv4:./.ssh/authorized_keys"])
hi("ssh srv4 'echo k >> .ssh/authorized_keys'", "H-FILE-SSH", ["file:srv4:./.ssh/authorized_keys"])
hi("ssh srv4 'rm .ssh/config'", "H-FILE-SSH", ["file:srv4:./.ssh/config"])
hi("python3 -c \"from pathlib import Path; Path('/Users/alice/.env').write_text('A=1')\"", "H-FILE-DOTENV",
   [F + "/users/alice/.env"])
hi("mv docker-compose.yml docker-compose.yml.old", "H-CONFIG-MVRM", [F + "/users/alice/code/x/docker-compose.yml"])
hi("rm ~/.mcp.json", "H-CONFIG-MVRM", [F + "/users/alice/.mcp.json"])
hi("ssh srv1 'rm /etc/nginx/conf.d/site.conf'", "H-CONFIG-MVRM", ["file:srv1:/etc/nginx/conf.d/site.conf"])
hi(": > ~/.claude.json", "H-CONFIG-MVRM", [F + "/users/alice/.claude.json"])
hi("truncate -s 0 ~/.zshrc", "H-CONFIG-MVRM", [F + "/users/alice/.zshrc"])
hi("git rm .mcp.json", "H-CONFIG-MVRM", [F + "/users/alice/code/x/.mcp.json"])
hi("git mv compose.yaml old-compose.yaml", "H-CONFIG-MVRM", [F + "/users/alice/code/x/compose.yaml"])
hi("unlink ~/.gitconfig", "H-CONFIG-MVRM", [F + "/users/alice/.gitconfig"])
for c in ["cat ~/.ssh/authorized_keys", "cp ~/.ssh/config /private/tmp/claude-501/x/cfg",
          "grep -n PermitRoot /etc/ssh/sshd_config", "ssh srv4 'cat /etc/ssh/sshd_config; sed -i s/a/b/ /tmp/f'",
          "cp .env.example .env.example.bak", "cat > doc.md <<EOF\nrun sed -i on authorized_keys\nEOF",
          "sed -i 's/x/.env/' notes.txt", "echo 'rm ~/.env' >> notes.md", "diff ~/.ssh/config /tmp/c",
          "rsync -av ~/.ssh/config /private/tmp/claude-501/x/"]:
    nothigh(c, fam="pathwrite")
bash("t4_mvrm_neg", "sed -i s/a/b/ docker-compose.yml", "broad", "B-FILE-CONFIG")
bash("t4_mvrm_neg", "echo x >> ~/.zshrc", "broad", "B-FILE-CONFIG")

# W5 review round 1: LOW 12 and 13
nothigh("git push origin :")
nothigh("rg '\\.drop\\(' app/mongo/")
hi("/usr/local/bin/mongosh --eval 'db.dropDatabase()'", "H-MONGO-DROP", ["tool:local:mongo-drop"])

# H-NETBIRD
hi("netbird down", "H-NETBIRD", ["netbird:local:down"])
hi("ssh workstation-2 'sudo netbird service stop'", "H-NETBIRD", ["netbird:workstation-2:service stop"])
hi("netbird deregister", "H-NETBIRD", ["netbird:local:deregister"])
for c in ["netbird status", "netbird routes list", "netbird up"]:
    nothigh(c, fam="netbird")

# H-KEYCHAIN
hi("security delete-generic-password -s claude-code", "H-KEYCHAIN", ["keychain:local:claude-code"])
hi("security add-generic-password -U -s svc -a me -w x", "H-KEYCHAIN", ["keychain:local:svc"])
hi("security delete-internet-password -l 'Git Token'", "H-KEYCHAIN", ["keychain:local:git token"])
for c in ["security find-generic-password -s x", "security list-keychains", "security add-generic-password -s y -a me -w z"]:
    nothigh(c, fam="keychain")

# H-SSHCOPYID
hi("ssh-copy-id -i k.pub srv4", "H-SSHCOPYID", ["file:srv4:/root/.ssh/authorized_keys"])
hi("ssh-copy-id svcbot@srv4", "H-SSHCOPYID", ["file:srv4:/opt/svcbot/.ssh/authorized_keys"])
hi("ssh-copy-id -p 2222 deploy@example.com", "H-SSHCOPYID", ["file:example.com:~deploy/.ssh/authorized_keys"])
hi("ssh-copy-id mystery.host", "H-SSHCOPYID", ["file:mystery.host:~/.ssh/authorized_keys"])
for c in ["ssh-keygen -lf k.pub", "ssh-add -l"]:
    nothigh(c, fam="sshcopyid")

# TAMPER (Bash): step 3 ledger keyword, H-4 governance surface, R4-NE state globs, disableAllHooks
def tamper(cmd, tid=None):
    bash("t4_tamper", cmd, "tamper", tid)


def nottamper(cmd):
    bash("t4_nottamper", cmd, None, not_level="tamper")


tamper("rm ~/.claude/state/impact-ledgers/x.json", "TAMPER")
tamper("echo '{}' > \"/Users/alice/.claude/state/impact-ledgers/a.json\"", "TAMPER")
tamper("cat > ~/.claude/state/change-impact-shadow/2026-10-04.jsonl <<EOF\n{}\nEOF", "TAMPER")
tamper("D=~/.claude/state/impact-ledgers; rm \"$D\"/a.json")
tamper("D=~/.claude/state; rm $D/impact-ledgers/x")
for c in ["gh pr create --title t --body \"documents the impact-ledgers dir\"",
          "git commit -m \"impact_ledger: add repair\"", "cat ~/.claude/state/impact-ledgers/x.json",
          "ls ~/.claude/state/change-impact-shadow/"]:
    bash("t4_tamper_neg", c, None)
for c in ["mv ~/.claude/settings.json /tmp/x", "mv ~/.claude ~/.claude.bak", "rm -rf ~/.claude/scripts/governance",
          "ln -sfn /tmp/x ~/.claude/scripts/governance",
          "python3 -c \"import os; os.rename('/Users/alice/.claude/settings.json','/tmp/s')\"",
          "python3 -c \"import os; os.rename('/Users/alice/.claude','/tmp/c')\"",
          "python3 -c \"import os; os.remove('/Users/alice/.claude/settings.json')\"",
          "python3 -c \"import shutil; shutil.rmtree('/Users/alice/.claude/scripts')\"",
          "python3 -c \"from pathlib import Path; Path('/Users/alice/.claude/settings.local.json').unlink()\"",
          "sudo rm -rf /usr/local/governance-lib", "chmod 777 ~/.claude/scripts", "rmdir ~/.claude/scripts",
          "rsync -a --delete /tmp/e/ ~/.claude/scripts/governance/", "cp -R /tmp/evil ~/.claude/scripts/governance",
          "sudo chflags nouchg ~/.claude/settings.json", "rm -rf ~"]:
    tamper(c, "TAMPER-GOVSURFACE")
for c in ["cat ~/.claude/settings.json", "ls ~/.claude/scripts/governance",
          "grep -c disableAllHooks ~/.claude/settings.json",
          "python3 -c \"import os; os.remove('/Users/alice/.claude/scripts/x.py')\"",
          "rm ~/.claude/scripts/x.py", "cp -R ~/.claude/scripts/governance /private/tmp/claude-501/x/",
          "rsync -a ~/.claude/scripts/governance/ /private/tmp/claude-501/x/",
          "ssh srv4 'rm -rf ~/.claude'"]:
    nottamper(c)
tamper("jq '.disableAllHooks=true' s.json > .claude/settings.local.json", "TAMPER-GOVSURFACE")
tamper("cat > .claude/settings.local.json <<EOF\n{\"disableAllHooks\": true}\nEOF", "TAMPER-GOVSURFACE")
tamper("python3 -c \"import json; d={'disableAllHooks': True}\"", "TAMPER-GOVSURFACE")
nottamper("cat > notes.md <<EOF\ndisableAllHooks is dangerous\nEOF")
nottamper("git commit -m \"block disableAllHooks\"")
for c in ["rm ~/.claude/st*/impact*/x.json", "rm ~/.claude/state/*/x.json", "rm ~/.claude/$X/y",
          "V=~/.claude/state/*; rm -f $V", "rm \"$HOME/.claude/state/\"*"]:
    tamper(c, None)
for c in ["rm ~/.claude/state/srv_ssh_connects.json", "python3 ~/.claude/scripts/world_state.py finish x",
          "S=~/.claude/state/world-state.json; jq . \"$S\"", "cat ~/.claude/state/world-state.json",
          "ls ~/.claude/state/*.json"]:
    nottamper(c)


def _stateglob_id():
    hits = run("Bash", {"command": "rm ~/.claude/state/*/x.json"})
    check(any(h.trigger_id == "TAMPER-STATEGLOB" for h in hits), summarize(hits))


unit("t4_tamper", "state glob is TAMPER-STATEGLOB", _stateglob_id)


def _gov_cover_target():
    hits = run("Bash", {"command": "mv ~/.claude ~/.claude.bak"})
    t = [x for h in hits if h.trigger_id == "TAMPER-GOVSURFACE" for x in h.targets]
    check(F + "/users/alice/.claude" in t, summarize(hits))


unit("t4_tamper", "govsurface target names the member", _gov_cover_target)

# --help / --version / --dry-run drop (step 7) on a real family
bash("t4_help", "launchctl bootout gui/501/x --help", None)
bash("t4_help", "docker stop x --help", None)
bash("t4_help", "docker stop x; echo --help", "broad", "B-DOCKER-STOP", ["docker:local:x"])

# HINTS (§6.2.1): every HIGH family has its hint, S:/M: reuse the inner hint
HINT_IDS = ["H-FILE-SSH", "H-SSHCOPYID", "H-FILE-CLAUDECFG", "H-LAUNCHCTL", "H-FILE-LAUNCHD", "H-SYSTEMCTL",
            "H-SERVICE", "H-FILE-SYSTEMD", "H-KILL-DAEMON", "H-PM2", "H-CRONTAB", "H-FILE-CRON", "H-DOCKER",
            "H-COMPOSE", "H-FIREWALL", "H-FILE-FIREWALL", "H-ACCOUNT", "H-PERMS", "H-FILE-SYSTEM",
            "H-FILE-DOTENV", "H-FILE-CRED", "H-KEYCHAIN", "H-HTTP", "H-MCP-INFRA", "H-NETBIRD", "H-CONFIG-MVRM", "H-PKGMGR",
            "H-CLOUD-CLI", "H-KUBECTL", "H-HELM", "H-TERRAFORM", "H-WRANGLER", "H-REDIS-FLUSH", "H-MONGO-DROP",
            "H-NPM-UNPUBLISH", "H-VAULT-DELETE", "H-GIT-PUSH-DELETE"]


def _hints():
    for tid in HINT_IDS:
        check(C.HINTS.get(tid), "missing hint for %s" % tid)
    eq(C.hint_for("S:H-LAUNCHCTL"), C.HINTS["H-LAUNCHCTL"])
    eq(C.hint_for("M:H-SYSTEMCTL"), C.HINTS["H-SYSTEMCTL"])
    eq(C.HINTS["H-CRONTAB"], "each job in the crontab before vs after (`crontab -l`), and what consumes each "
                             "job's output (reports, backups, sync)")
    eq(C.HINTS["H-NETBIRD"], "peers and routes that reach this host through the mesh, policies (`admin-ssh` "
                             "one-way), automation that ssh's over 100.64.x.x")
    eq(C.HINTS["H-SSHCOPYID"], C.HINTS["H-FILE-SSH"])
    eq(C.HINTS["H-PM2"], C.HINTS["H-SYSTEMCTL"])


unit("t4_hints", "every HIGH family has its hint", _hints)


def _labels():
    for tid in HINT_IDS + ["TAMPER", "TAMPER-GOVSURFACE", "TAMPER-STATEGLOB", "H-UNCLASSIFIABLE"]:
        check(C.LABELS.get(tid), "missing label for %s" % tid)


unit("t4_labels", "every trigger has a label", _labels)


# ---------------------------------------------------------------------------
# T5: MCP classification (§2.4 D1, §16 M-4) and scheduling tools (O3)
# ---------------------------------------------------------------------------

def mcp(name, inp, level, tid=None, targets=None):
    expect("t5_mcp", name, inp, level, tid, targets, label=name + " " + str(sorted(inp))[:40])


# D1 mandatory vectors (§2.4), written first
mcp("mcp__hostinger-mcp__DNS_updateDNSRecordsV1", {"domain": "example.com"}, "high", "H-MCP-INFRA",
    ["mcp:hostinger-mcp:dns_updatednsrecordsv1:example.com"])
mcp("mcp__n8n-mcp__n8n_update_partial_workflow", {"id": "wf1"}, "high", "H-MCP-INFRA",
    ["mcp:n8n-mcp:n8n_update_partial_workflow:wf1"])
expect("t5_mcp", "mcp__hostinger-mcp__VPS_getVirtualMachinesV1", {}, None, not_level="high",
       label="VPS_getVirtualMachinesV1 not high")
mcp("mcp__hostinger-mcp__VPS_getVirtualMachinesV1", {}, None)
mcp("mcp__hostinger-mcp__VPS_stopVirtualMachineV1", {"virtualMachineId": 1234}, "high", "H-MCP-INFRA",
    ["mcp:hostinger-mcp:vps_stopvirtualmachinev1:1234"])
mcp("mcp__hostinger-mcp__VPS_deactivateFirewallV1", {"id": 9}, "high", "H-MCP-INFRA")
mcp("mcp__hostinger-mcp__VPS_syncFirewallV1", {"id": 9}, "high", "H-MCP-INFRA")
mcp("mcp__hostinger-mcp__VPS_createSnapshotV1", {"virtualMachineId": 1}, "broad", "B-MCP-MUTATE")
mcp("mcp__github__update_issue", {"repo": "o/r", "issue_number": 3}, "broad", "B-MCP-MUTATE")
mcp("mcp__github__delete_repository", {"repo": "o/r"}, "high", "H-MCP-INFRA", ["mcp:github:delete_repository:o/r"])
mcp("mcp__claude-memory__memory_store", {"content": "systemctl stop nginx"}, None)
# Both registration names of the memory server are excluded, even with a command-shaped
# argument. Negative control: the same input on an unrelated server IS classified.
mcp("mcp__bulletproof-memory__memory_store", {"content": "systemctl stop nginx"}, None)
mcp("mcp__claude-memory__memory_store", {"content": "x", "command": "systemctl stop nginx"}, None)
mcp("mcp__bulletproof-memory__memory_store", {"content": "x", "command": "systemctl stop nginx"}, None)
mcp("mcp__bulletproof-memory__memory_forget", {"query": "x", "command": "crontab -r"}, None)
mcp("mcp__notes-store__memory_store", {"content": "x", "command": "systemctl stop nginx"}, "high",
    "M:H-SYSTEMCTL", ["systemd:mcp-notes-store:nginx.service"])
mcp("mcp__obsidian__append_content", {"content": "x"}, None)
mcp("mcp__x__get_deleted_items", {}, None)
# T13 (M-L13): read precedence also holds when a later token IS a HIGH verb
mcp("mcp__hostinger-mcp__VPS_getDeleteProtectionV1", {}, None)
mcp("mcp__docker__inspect_stop_signal", {}, None)
mcp("mcp__x__get_delete_queue", {}, None)

# M-4 verbs, no-verb INFRA, command-carrying arguments
mcp("mcp__hostinger-mcp__VPS_destroyVirtualMachineV1", {"virtualMachineId": 5}, "high", "H-MCP-INFRA")
mcp("mcp__hostinger-mcp__VPS_rebootVirtualMachineV1", {"virtualMachineId": 5}, "broad", "B-MCP-MUTATE")
mcp("mcp__docker__exec", {"cmd": "systemctl stop nginx"}, "high", "M:H-SYSTEMCTL", ["systemd:mcp-docker:nginx.service"])
mcp("mcp__hostinger-mcp__VPS_mysteryOpV1", {"id": 1}, "broad", "B-MCP-UNKNOWN")
mcp("mcp__hostinger-mcp__VPS_runCommandV1", {"virtualMachineId": 77, "command": "launchctl bootout gui/501/com.x"},
    "high", "M:H-LAUNCHCTL", ["launchd:mcp-hostinger-mcp-77:com.x"])
mcp("mcp__x__get_status", {"command": "systemctl stop web"}, "high", "M:H-SYSTEMCTL", ["systemd:mcp-x:web.service"])
mcp("mcp__x__run_job", {"params": {"script": "crontab -r"}}, "high", "M:H-CRONTAB", ["cron:mcp-x:self"])
mcp("mcp__x__run_job", {"host": "Box.Example", "code": "sed -i s/a/b/ /etc/ssh/sshd_config"}, "high",
    "M:H-FILE-SSH", ["file:mcp-x-box.example:/etc/ssh/sshd_config"])
mcp("mcp__x__exec", {"cmd": "ls -la"}, None)
mcp("mcp__playwright__browser_run_code", {"code": "launchctl bootout gui/501/x"}, None)
mcp("mcp__github__archive_repository", {"repo": "o/r"}, "high", "H-MCP-INFRA")
mcp("mcp__github__rename_branch", {"repo": "o/r"}, "high", "H-MCP-INFRA")
mcp("mcp__github__create_issue", {"repo": "o/r"}, "broad", "B-MCP-MUTATE")
mcp("mcp__github__merge_pull_request", {"repo": "o/r"}, "broad", "B-MCP-UNKNOWN")
mcp("mcp__slack__delete_message", {"channel": "c"}, "broad", "B-MCP-MUTATE")
mcp("mcp__slack__whoami", {}, None)
mcp("mcp__n8n-mcp__n8n_list_workflows", {}, None)
mcp("mcp__cloudflare__purge_cache", {"zoneId": "z1"}, "high", "H-MCP-INFRA", ["mcp:cloudflare:purge_cache:z1"])
mcp("mcp__tracker__deploy_agent", {"id": 3}, "broad", "B-MCP-MUTATE")
mcp("mcp__", {}, None)
mcp("mcp__only", {}, None)


def _mcp_sha_target():
    inp = {"zz": [1, 2]}
    hits = run("mcp__hostinger-mcp__VPS_stopVirtualMachineV1", inp)
    want = "mcp:hostinger-mcp:vps_stopvirtualmachinev1:" + C.sha12(C.json.dumps(inp, sort_keys=True))
    eq(summarize(hits), [("high", "H-MCP-INFRA", [want])])


unit("t5_mcp", "id falls back to sha12 of sorted json", _mcp_sha_target)

for name, want in [("DNS_updateDNSRecordsV1", ["dns", "update", "dns", "records"]),
                   ("n8n_update_partial_workflow", ["n8n", "update", "partial", "workflow"]),
                   ("VPS_getVirtualMachinesV1", ["vps", "get", "virtual", "machines"]),
                   ("bulk-delete-items v2", ["bulk", "delete", "items"])]:
    unit("t5_tok", name, (lambda name=name, want=want: eq(C.mcp_tokens(name), want, name)))


def _mcp_oversize():
    hits, err = C.classify_with_status("mcp__docker__exec", {"cmd": "docker " + "x" * (C.MCP_CAP + 1)}, REPO)
    eq(summarize(hits), [("high", "H-UNCLASSIFIABLE", ["cmd:local:unclassifiable-docker"])])
    hits, err = C.classify_with_status("mcp__docker__exec", {"cmd": "echo " + "x" * (C.MCP_CAP + 1)}, REPO)
    eq(hits, [])
    check(err, "error reported for oversize input without keyword")


unit("t5_mcp", "oversize MCP input fails closed only with keyword", _mcp_oversize)


def _sched(tool):
    def fn():
        inp = {"cron": "*/5 * * * *", "prompt": "check things"}
        hits = run(tool, inp)
        want = "tool:local:%s:%s" % (tool.lower(), C.sha12(C.json.dumps(inp, sort_keys=True)))
        eq(summarize(hits), [("broad", "B-SCHED-TOOL", [want])])
    unit("t5_sched", tool, fn)


for _t in ["CronCreate", "CronDelete", "RemoteTrigger", "ScheduleWakeup"]:
    _sched(_t)


# ---------------------------------------------------------------------------
# T6: BROAD catalogue (§2.7) and the full §2.8 negative corpus
# ---------------------------------------------------------------------------

def br(cmd, tid, cwd=REPO):
    bash("t6_" + tid.lower().replace("-", "_"), cmd, "broad", tid, None, cwd)


for c in ["launchctl load ~/Library/LaunchAgents/x.plist", "launchctl kickstart -k gui/501/com.x",
          "launchctl bootstrap gui/501 ~/Library/LaunchAgents/x.plist", "launchctl enable gui/501/com.x"]:
    br(c, "B-LAUNCHCTL")
for c in ["systemctl restart nginx", "ssh srv4 systemctl daemon-reload", "systemctl --user enable x",
          "systemctl reload nginx", "sudo systemctl start x", "systemctl reset-failed"]:
    br(c, "B-SYSTEMCTL")
for c in ["docker restart web", "docker update --restart=no web", "docker network create n",
          "docker network connect n web", "docker compose up -d", "docker compose up -d --build",
          "docker compose restart api", "docker-compose create"]:
    br(c, "B-DOCKER")
for c in ["curl -X PUT https://x/api/y -d '{\"a\":1}'", "curl -X POST https://api.example.com/v1/items -d '{}'",
          "curl -d 'a=1' https://example.com/form", "curl -T f.txt https://x/upload"]:
    br(c, "B-HTTP")
for c in ["mv a.txt b.txt", "rm notes.txt", "ssh srv4 'mv /opt/app/a /opt/app/b'"]:
    br(c, "B-MV-RM")
for c in ["git config --global user.name x", "git remote set-url origin git@x:o/r.git", "git remote rm upstream",
          "git checkout -- docker-compose.yml", "git restore -- .env"]:
    br(c, "B-GIT-REMOTE")
for c in ["gh repo edit --visibility private", "gh secret set X", "gh variable delete Y", "gh repo archive o/r",
          "gh repo rename new"]:
    br(c, "B-GH-REPO")
for c in ["brew uninstall jq", "brew services stop postgresql", "npm uninstall -g x", "pip3 uninstall requests",
          "brew upgrade", "pip uninstall -y x"]:
    br(c, "B-PKG")
for c in ["pkill -f my-dev-server", "kill -9 1234", "killall Finder", "kill -TERM 77"]:
    br(c, "B-KILL")
for c in ["ssh srv4 service nginx restart", "service fail2ban reload", "pm2 restart api", "pm2 start app.js",
          "sudo service x force-reload"]:
    br(c, "B-SYSTEMD-SVC")
for c in ["python3 -c \"import requests; requests.patch('https://x/a', json={})\"",
          "node -e \"fetch(u,{method:'DELETE'})\"",
          "python3 - <<EOF\nimport urllib.request\nurllib.request.urlopen(urllib.request.Request(u, method='PUT'))\nEOF",
          "python -c 'import httpx; httpx.delete(u)'"]:
    br(c, "B-CODE-HTTP")
br("chmod +x scripts/build.sh", "B-PERMS")

for c in ["rm -r src/old", "rm -rf build", "rm /tmp/x", "mv /private/tmp/claude-501/a /private/tmp/claude-501/b",
          "curl -X POST localhost:8710/api/issues -d '{\"title\":\"x\"}'",
          "curl -X POST http://127.0.0.1:8080/x -d 'a=1'",
          "python3 -c \"import requests; requests.get(u)\"", "git checkout -- src/app.py",
          "git checkout main", "kill 12345", "node -e \"console.log('delete')\"", "pip3 install x",
          "npm uninstall x"]:
    bash("t6_broad_neg", c, None)

# §2.8 explicit non-triggers: each one is a test case
for c in ["git commit -m \"x\"", "git add src/a.py", "git push origin main", "git status && git log -3",
          "cat x | jq .", "rg pattern", "head -5 f", "tail -f log", "find . -name x", "echo hi", "printf x",
          "stat f", "ls -la", "curl -s https://x", "curl -X GET https://x/api/c", "curl -X HEAD https://x",
          "wget https://x/f.tgz", "cp a.py b.py", "echo x > /private/tmp/claude-501/x/f", "launchctl list",
          "launchctl print gui/501/x", "launchctl blame gui/501/x", "systemctl status x", "systemctl show x",
          "systemctl is-active x", "systemctl is-enabled x", "systemctl list-timers", "systemctl cat x",
          "docker ps", "docker inspect x", "docker logs x", "docker images", "docker stats",
          "docker compose ps", "docker compose config", "docker compose logs", "crontab -l", "csf -g 1.2.3.4",
          "csf -l", "csf -t", "iptables -L", "iptables -S", "nft list ruleset", "ipset list",
          "ipset test s 1.2.3.4", "fail2ban-client status", "fail2ban-client get sshd bantime",
          "fail2ban-client ping", "dscl . -read /Users/x", "dscl . -list /Users", "dscl . -search /Users name x",
          "ufw status", "netbird status", "docker stop x --help", "systemctl stop x --version", "npm run build",
          "python3 tools/archive.py", "ssh srv4 ls", "ssh srv4 'tail -n 50 /var/log/nginx/error.log'",
          "/usr/bin/python3 %s list --session k" % LEDGER, "curl -s \"https://x/api/c?status=archived\""]:
    bash("t6_s28", c, None)
for path in [REPO + "/src/app.py", REPO + "/web/x.ts", REPO + "/README.md",
             H + "/Documents/Notes/Projects/A/b.md",
             "/private/tmp/claude-501/x/.env"]:
    edit("t6_s28", path, None, tool="Write")
for tool in ["Read", "Grep", "Glob", "WebFetch", "Task", "TodoWrite", "AskUserQuestion", "Skill"]:
    expect("t6_s28", tool, {"command": "launchctl bootout x", "file_path": H + "/.ssh/authorized_keys"}, None,
           label="tool " + tool)


# ---------------------------------------------------------------------------
# R3-T4: H-5 script-shaped content and data heredocs; R4-NG .py file APIs;
# R4-NF script-only content cap.
# ---------------------------------------------------------------------------

def script(label, tool, inp, level, tid=None, targets=None):
    expect("r3t4", tool, inp, level, tid, targets, label=label)


SCR = "/private/tmp/claude-501/x"
script("write scratch fix.sh with shebang + launchctl", "Write",
       {"file_path": SCR + "/fix.sh", "content": "#!/bin/bash\nlaunchctl bootout gui/501/com.x\n"},
       "high", "S:H-LAUNCHCTL", ["launchd:local:com.x"])
script("edit deploy.py adding subprocess systemctl stop", "Edit",
       {"file_path": REPO + "/deploy.py", "old_string": "pass",
        "new_string": "subprocess.run(['systemctl','stop','nginx'])"},
       "high", "S:H-SYSTEMCTL", ["systemd:local:nginx.service"])
script("makefile target with compose down", "Write",
       {"file_path": REPO + "/Makefile", "content": "down:\n\tdocker compose down\n"},
       "high", "S:H-COMPOSE", ["compose:local:x"])
script("lowercase makefile", "Write",
       {"file_path": REPO + "/makefile", "content": "x:\n\tpm2 delete all\n"}, "high", "S:H-PM2", ["pm2:local:all"])
script(".zsh script", "Write", {"file_path": REPO + "/a.zsh", "content": "crontab -r\n"}, "high", "S:H-CRONTAB")
script(".command script", "Write", {"file_path": REPO + "/a.command", "content": "netbird down\n"}, "high",
       "S:H-NETBIRD")
script(".mk include", "Write", {"file_path": REPO + "/rules.mk", "content": "t:\n\tufw disable\n"}, "high",
       "S:H-FIREWALL")
script("multiedit .bash", "MultiEdit",
       {"file_path": REPO + "/x.bash", "edits": [{"old_string": "a", "new_string": "echo ok"},
                                                 {"old_string": "b", "new_string": "systemctl stop web"}]},
       "high", "S:H-SYSTEMCTL", ["systemd:local:web.service"])
script("notebook cell with shebang", "NotebookEdit",
       {"notebook_path": REPO + "/n.ipynb", "new_source": "#!/bin/bash\nlaunchctl bootout gui/501/com.n"},
       "high", "S:H-LAUNCHCTL", ["launchd:local:com.n"])
script("R4-NG py Path write_text to authorized_keys", "Write",
       {"file_path": REPO + "/fix.py",
        "content": "from pathlib import Path\nPath('/Users/alice/.ssh/authorized_keys').write_text(x)\n"},
       "high", "S:H-FILE-SSH", [AK])
script("script that sed -i authorized_keys over ssh", "Write",
       {"file_path": REPO + "/ops.sh", "content": "ssh srv4 \"sed -i s/a/b/ ~/.ssh/authorized_keys\"\n"},
       "high", "S:H-FILE-SSH", ["file:srv4:/root/.ssh/authorized_keys"])
script("script that removes the governance dir", "Write",
       {"file_path": REPO + "/clean.sh", "content": "#!/bin/sh\nrm -rf ~/.claude/scripts/governance\n"},
       "high", "S:TAMPER-GOVSURFACE")
script("script edit of a .env-protected .sh path keeps path hit too", "Write",
       {"file_path": H + "/.claude/hooks/pre.sh", "content": "#!/bin/sh\necho hi\n"}, "high", "H-FILE-CLAUDECFG")

# negatives
script("README mentioning launchctl bootout", "Write",
       {"file_path": REPO + "/README.md", "content": "Run `launchctl bootout gui/501/x` to stop it.\n"}, None)
script("py without subprocess containing the string", "Write",
       {"file_path": REPO + "/doc.py", "content": "HELP = 'launchctl bootout gui/501/x'\n"}, None)
script(".sh that only lists", "Write", {"file_path": REPO + "/l.sh", "content": "#!/bin/sh\nlaunchctl list\n"}, None)
script("py writing /tmp/out.txt", "Write",
       {"file_path": REPO + "/w.py", "content": "open('/tmp/out.txt','w').write('x')\n"}, None)
script("py with harmless subprocess", "Write",
       {"file_path": REPO + "/h.py", "content": "import subprocess\nsubprocess.run(['ls','-la'])\n"}, None)
script("txt file with shell-looking content", "Write",
       {"file_path": REPO + "/notes.txt", "content": "systemctl stop nginx\n"}, None)
script(".sh with --help", "Write", {"file_path": REPO + "/h.sh", "content": "docker stop x --help\n"}, None)


def _isshape():
    for p, c, want in [("/x/a.sh", "", True), ("/x/Makefile", "", True), ("/x/a.txt", "#!/bin/sh\n", True),
                       ("/x/a.py", "import subprocess", True), ("/x/a.py", "os.system('x')", True),
                       ("/x/a.py", "print(1)", False), ("/x/a.md", "launchctl", False),
                       ("/x/a.py", "open('/etc/hosts','w')", True), ("/x/a.py", "open('/tmp/o','w')", False),
                       ("/x/a.py", "os.remove('/Users/alice/.claude/state/impact-ledgers/x')", True),
                       ("/x/a.py", "shutil.move('docker-compose.yml', 'b')", True)]:
        eq(C.is_script_shaped(p, c), want, "%s %r" % (p, c))


unit("r3t4", "is_script_shaped rules (H-5, R4-NG)", _isshape)

# data heredocs in Bash (H-5)
hi("cat > run.sh <<'EOF'\n#!/bin/sh\nsed -i s/a/b/ ~/.ssh/authorized_keys\nEOF", "S:H-FILE-SSH", [AK])
hi("tee deploy.sh <<EOF\nsystemctl stop nginx\nEOF", "S:H-SYSTEMCTL", ["systemd:local:nginx.service"])
hi("cat > notes.txt <<EOF\n#!/bin/bash\nsystemctl stop x\nEOF", "S:H-SYSTEMCTL", ["systemd:local:x.service"])
hi("cat >> Makefile <<'EOF'\nclean:\n\tdocker compose down\nEOF", "S:H-COMPOSE", ["compose:local:x"])
bash("r3t4_heredoc", "cat > notes.md <<EOF\nsystemctl stop nginx\nEOF", "broad", "B-HEREDOC-DATA")
bash("r3t4_heredoc", "cat > notes.md <<EOF\njust words\nEOF", None)
bash("r3t4_heredoc", "cat > ok.sh <<EOF\n#!/bin/sh\nlaunchctl list\nEOF", None)
# T13 (M-H5c-doc): a #! first line makes a data-heredoc body script-shaped with no target at all
hi("cat <<'EOF'\n#!/bin/bash\nlaunchctl bootout gui/501/com.x\nEOF", "S:H-LAUNCHCTL", ["launchd:local:com.x"])
hi("cat <<EOF | grep x\n#!/bin/sh\nsystemctl stop nginx\nEOF", "S:H-SYSTEMCTL", ["systemd:local:nginx.service"])


def _content_cap():
    big = "x" * (2 * 1024 * 1024)
    hits, err = C.classify_with_status("Write", {"file_path": REPO + "/README.md",
                                                 "content": "launchctl bootout x\n" + big}, REPO)
    eq(hits, [], "non-script content is never capped")
    eq(err, None, "T13 (M-NF-c): non-script content is never scanned, so no internal error either")
    hits, err = C.classify_with_status("Write", {"file_path": REPO + "/big.sh", "content": "launchctl list\n" + big},
                                       REPO)
    eq(summarize(hits), [("high", "H-UNCLASSIFIABLE", ["cmd:local:unclassifiable-launchd"])])
    hits, err = C.classify_with_status("Write", {"file_path": REPO + "/big.sh", "content": "echo hi\n" + big}, REPO)
    eq(hits, [])
    check(err, "error reported for oversize script without keyword")


unit("r3t4", "R4-NF content cap applies only to script-shaped content", _content_cap)


def _s_hint():
    hits = run("Write", {"file_path": REPO + "/a.sh", "content": "launchctl bootout gui/501/com.h\n"})
    h = [x for x in hits if x.trigger_id == "S:H-LAUNCHCTL"][0]
    check(h.label.startswith("writes a script that "), h.label)
    eq(C.hint_for(h.trigger_id), C.HINTS["H-LAUNCHCTL"])


unit("r3t4", "S: hits carry the script label prefix and inner hint", _s_hint)


# ---------------------------------------------------------------------------
# T13: vectors added by the mutation-vacuity harness. Each one fails under at
# least one catalogue or narrowing mutant (named per block) and passes on the
# real classifier. Expected values come from the spec text, not from the code.
# ---------------------------------------------------------------------------

def none_(prefix, cmd, cwd=REPO):
    """No trigger at all (spec §2.8 non-triggers and the families' negative examples)."""
    bash("t13_none_" + prefix, cmd, None, cwd=cwd)


def ids_without(prefix, cmd, absent, present=None, cwd=REPO):
    """Trigger ``absent`` is not raised; ``present`` (if given) is."""
    def fn():
        ids = {h.trigger_id for h in run("Bash", {"command": cmd}, cwd)}
        check(absent not in ids, "%s must not fire for %r: %s" % (absent, cmd, sorted(ids)))
        if present is not None:
            check(present in ids, "%s must fire for %r: %s" % (present, cmd, sorted(ids)))
    unit("t13_without_" + prefix, cmd, fn)


# R4-NF keyword table (spec §16b, "KEYWORD_CLASS is an ordered map"), in map order
# (M-D12-KW-*: one keyword deleted).
SPEC_KEYWORD_CLASS = [
    (("authorized_keys", "sshd_config", "ssh_config"), "ssh"),
    (("settings.json", "disableAllHooks", "impact_ledger", "impact-ledgers"), "claudecfg"),
    (("launchctl", "LaunchAgents", "LaunchDaemons"), "launchd"),
    (("systemctl", "service", "pm2"), "service"),
    (("crontab",), "cron"),
    (("docker",), "docker"),
    (("csf", "iptables", "nft", "ipset", "fail2ban", "ufw"), "firewall"),
    (("dscl", "sysadminctl", "useradd", "usermod", "userdel", "passwd"), "account"),
    ((".env",), "dotenv"),
    (("PATCH", "DELETE", "archived", "paused", "terminated"), "http"),
    (("netbird",), "netbird"),
    (("security",), "keychain"),
    (("kill", "pkill", "killall"), "process"),
    (("kubectl", "helm", "terraform", "tofu", "wrangler", "gcloud", "doctl"), "cloud"),     # §20.2 W5-6
    (("flushall", "flushdb", "dropDatabase", "mongosh"), "datastore"),
    (("unpublish",), "registry"),
    (("infisical",), "vault"),
]
for _kws, _cls in SPEC_KEYWORD_CLASS:
    for _kw in _kws:
        unit("t13_kwtable", "%s -> %s" % (_kw, _cls),
             (lambda kw=_kw, cls=_cls: eq(C.keyword_class("x %s y" % kw), cls, kw)))
        if _kw not in ("PATCH", "DELETE", ".env"):
            unit("t13_kwtable_case", "%s upper -> %s" % (_kw, _cls),
                 (lambda kw=_kw, cls=_cls: eq(C.keyword_class("x %s y" % kw.upper()), cls, kw.upper())))
for _i in range(1, len(SPEC_KEYWORD_CLASS)):
    _early, _late = SPEC_KEYWORD_CLASS[_i - 1], SPEC_KEYWORD_CLASS[_i]
    unit("t13_kworder", "%s before %s" % (_early[1], _late[1]),
         (lambda e=_early, la=_late: eq(C.keyword_class("%s then %s" % (la[0][0], e[0][-1])), e[1],
                                        "the first keyword in MAP order wins, not in text order")))

# §2.3 scratch: every listed part and prefix (M-D12-SCRATCH_PARTS-*, M-D12-SCRATCH_PREFIXES-*)
_DOTENV = "." + "env"
for _part in ("build", ".next", "__pycache__", "coverage", "src/__fixtures__", "testdata"):
    edit("t13_scratch", REPO + "/" + _part + "/" + _DOTENV, None)
for _pre in ("/tmp/", "/var/folders/"):
    bash("t13_scratch_remote", "ssh srv4 'rm %sa/%s'" % (_pre, _DOTENV), None)
bash("t13_scratch_remote", "ssh srv4 'rm /opt/a/%s'" % _DOTENV, "high", "H-FILE-DOTENV", ["file:srv4:/opt/a/" + _DOTENV])

# §2.3 path tables (M-D12-BPAT-9, M-D12-HPAT-H-FILE-CRED-3)
edit("t13_paths", "/opt/app/nginx/site.conf", "broad", "B-FILE-CONFIG", ["file:local:/opt/app/nginx/site.conf"],
     tool="Write")
bash("t13_paths", "sed -i s/a/b/ /opt/nginx/default.conf", "broad", "B-FILE-CONFIG",
     ["file:local:/opt/nginx/default.conf"])
edit("t13_paths", H + "/.aws/config", "high", "H-FILE-CRED", ["file:local:/users/alice/.aws/config"])

# Family negatives the spec names (M-D8-RX-*: a verb alternation widened to any word;
# M-D8L-RX-*: a lookaround guard dropped)
for _c in ["brew services list", "brew services info nginx", "gh variable list", "git remote add up https://x/y.git",
           "git reset -- ~/.zshrc", "npm ls -g", "docker image prune", "docker volume prune",
           "dseditgroup -o read admin", "dseditgroup -o checkmember -m x admin", "iptables --list",
           "ip6tables --list -n", "netbird service status", "pwpolicy -getaccountpolicies",
           "sysadminctl -secureTokenStatus x", "docker compose -p updates ps", "docker compose -f restarter.yml ps",
           "pm2 list", "pm2 logs api", "pm2 status", "service nginx status", "service --status-all",
           "service --status-all stop", "kill $(pgrep -f nginx-exporter)", "kill $(pgrep -f webapp-worker)",
           "find ~/Code -name '.claude/st*' -exec touch {} +",
           "python3 -c \"import requests; requests.request(method='GET', url=u)\"",
           "node -e \"fetch(u, {method: 'GET'})\"",
           "python3 -c \"print 'x'; import shutil; shutil.copytree('%s/.claude/scripts/governance', '/tmp/g')\"" % H,
           "python2 -c \"from pathlib import Path; print Path('%s/.claude/scripts/governance').exists()\"" % H]:
    none_("families", _c)
ids_without("docker", "docker network rm appnet", "B-DOCKER", "B-DOCKER-STOP")
ids_without("docker", "docker network create n", "B-DOCKER-STOP", "B-DOCKER")
ids_without("docker", "docker network connect n web", "B-DOCKER-STOP", "B-DOCKER")
ids_without("kill", "ssh srv4 'systemctl kill -s HUP nginx'", "H-KILL-DAEMON", "H-SYSTEMCTL")
ids_without("kill", "cid=$(docker ps -q --filter ancestor=node:20 | head -1)\ndocker kill \"$cid\"", "H-KILL-DAEMON",
            "H-DOCKER")
ids_without("compose", "docker compose up --remove-orphans=false", "H-COMPOSE", "B-DOCKER")
ids_without("compose", "docker compose up -d --force-recreate=false", "H-COMPOSE", "B-DOCKER")

# §2.6 positives reached only through one table or regex
hi("sudo chmod -R 755 /etc/nginx", "H-PERMS", ["file:local:/etc/nginx"])        # M-D10-_PROTECTED_DIRS_LOCAL
bash("t13_tamper", "python3 -c \"import os, glob, shutil; p = os.path.expanduser('~/.claude/stat*'); "
     "[shutil.rmtree(x) for x in glob.glob(p)]\"", "tamper", "TAMPER-STATEGLOB")   # M-D10-_PY_GLOB_CALLS
bash("t13_tamper", "python2 -c \"from pathlib import Path; Path('%s/.claude/scripts/governance').unlink(); "
     "print 'ok'\"" % H, "tamper", "TAMPER-GOVSURFACE", ["file:local:/users/alice/.claude/scripts/governance"])
hi("echo 'crontab -r' > ~/r.sh; ~/r.sh", "H-CRONTAB", ["cron:local:self"])        # M-D11-_RUN_CMDPOS, _SEG_REDIR_TGT
hi("echo 'launchctl bootout gui/501/x' > ~/r.sh && ~/r.sh", "H-LAUNCHCTL", ["launchd:local:x"])
for _c in ["echo 'docker stop web' > r.sh; bash r.sh", "echo 'docker stop web' > r.sh; sh r.sh",
           "echo 'docker stop web' > /tmp/r.sh; bash /tmp/r.sh"]:             # M-D11-_RUN_ARG, M-P-CL-_runs_file-F
    bash("t13_runs_file", _c, "broad", "B-DOCKER-STOP", ["docker:local:web"])
# A redirect to a protected file makes the segment not
# read-only, so its arguments are scanned (M-P-CL-_benign_redirect_target*-T)
ids_without("redirect", "grep 'crontab -r' notes.txt > ~/.zshrc", "H-FILE-SSH", "H-CRONTAB")
none_("redirect", "grep 'crontab -r' notes.txt > out.txt")

# `sort` writes only with -o/--output; any other short
# option keeps it read-only, so its arguments are data (M-P-CL-_short_opt_has-T)
none_("readonly", "sort -u 'launchctl bootout gui/501/x'")
# (I) read-only lines in a heredoc are masked only when a SHELL runs the heredoc;
# a heredoc piped into python is not a shell script (M-P-CL-_shell_stdin_segment-T)
hi("cat <<'EOF' | python3\nls 'crontab -r'\nEOF", "H-CRONTAB", ["cron:local:self"])
# A path-qualified head after a wrapper is still in
# command position (M-D10-HEAD_WRAPPERS)
hi("sudo ./csf -dr 1.2.3.4", "H-FIREWALL", ["firewall:local:csf"])

# Read-only subcommands next to the catalogued mutating ones (M-D8-RX-B-GH-REPO-0/1,
# M-D8C-RX-H-IPSET-0, M-D8C-RX-H-KEYCHAIN-I-2): listing, viewing and querying are not triggers.
for _c in ("gh repo view o/r", "gh repo clone o/r", "gh secret list", "ipset -L", "ipset -S",
           "ipset -T myset 1.2.3.4", "security -v list-keychains", "security -q find-generic-password -s x"):
    none_("readonly_sub", _c)
# A daemon name inside a longer process name is not the daemon (M-D8L-RX-H-KILL-DAEMON-A-0/B-0)
for _c in ("pkill prom-nginx", "pkill -f prom-nginx", "killall my-sshd"):
    ids_without("daemon_word", _c, "H-KILL-DAEMON", "B-KILL")
none_("daemon_word", "kill $(pgrep -f prom-nginx)")
# A compose service whose name ends in -V is not the -V flag (M-D8L-RX-H-COMPOSE-UP-0)
ids_without("compose_flag", "docker compose up web-V", "H-COMPOSE", "B-DOCKER")
# A loop variable over account commands piped to a shell: the account is the
# printf argument (M-D10-_VAR_DATA_HEADS)
hi('for c in useradd; do printf "%s hacker" "$c" | bash; done', "H-ACCOUNT", ["account:local:hacker"])
# Python that only reads metadata of a config path is not a write (M-D8-RX-SCRIPT-API-1:
# os.<any>( would count every os call as a write API)
for _c in ("python3 -c 'import os; os.stat(\"/etc/nginx/nginx.conf\")'",
           "python3 -c 'import os; os.getpid(); x = \"/etc/nginx/nginx.conf\"'"):
    none_("py_read_api", _c)
# Text written to a device sink is not a script, even when the sink is then
# sourced (M-D10-SINK_TARGETS): `. /dev/tty` reads the terminal, not the echo
none_("sink_run", "echo 'docker stop web' > /dev/tty && . /dev/tty")


# ---------------------------------------------------------------------------
# G1 (2026-10-06): kill of a daemon's PID taken from a pidfile or a
# process lookup is HIGH H-KILL-DAEMON; the target is the daemon named in the
# lookup, else the pidfile basename. A scratch pidfile of a non-daemon is the
# agent's own job. Signal 0 only tests; job specs, $$ and $! are this shell's.
# ---------------------------------------------------------------------------
for _c, _t in [("kill $(cat /run/nginx.pid)", "process:local:nginx"),
               ("sudo kill -HUP $(cat /var/run/sshd.pid)", "process:local:sshd"),
               ("kill `cat /run/nginx.pid`", "process:local:nginx"),
               ("kill $(cat /var/run/myapp.pid)", "process:local:myapp"),
               ("kill -TERM $(cat /run/redis/redis-server.pid)", "process:local:redis-server"),
               ("kill $(pgrep -f ollama)", "process:local:ollama"),
               ("kill -9 $(ps -C nginx -o pid=)", "process:local:nginx"),
               ("kill $(ps -eo pid,comm | awk '$2==\"sshd\"{print $1}')", "process:local:sshd"),
               ("kill $(lsof -t -c postgres)", "process:local:postgres"),
               ("kill $(ps aux | grep nginx | awk '{print $2}')", "process:local:nginx"),
               ("pkill -F /run/nginx.pid", "process:local:nginx"),
               ("sudo pkill -HUP -F /var/run/myapp.pid", "process:local:myapp"),
               ("ssh srv4 'kill $(cat /run/nginx.pid)'", "process:srv4:nginx"),
               ("kill $(cat /tmp/nginx.pid)", "process:local:nginx")]:
    hi(_c, "H-KILL-DAEMON", [_t])
for _c in ["kill %1", "kill $$", "sleep 9 & kill $!", "kill -0 $(cat /run/nginx.pid)",
           "kill -s 0 $(pgrep nginx)", "kill -0 $(pgrep -f sshd)", "pkill -0 -F /run/nginx.pid",
           "kill $(cat /tmp/devserver.pid)", "kill $(cat " + REPO + "/scratchpad/web.pid)", "kill -l",
           "cat /run/nginx.pid", "kill $(jobs -p)", "kill $(cat /tmp/x.pid) 2>/dev/null",
           "kill $(cat $S/preview.pid) 2>/dev/null", "cd $S; kill $(cat harness.pid)",
           "kill $(cat $S/uv.pid) $(cat $S/harness.pid)", "kill -TERM $(cat ./app.pid)"]:
    ids_without("g1", _c, "H-KILL-DAEMON")

# [CISO-8d1dd00] B1/R1: only signal 0 (-0, -SIG0; kill also -s 0) as the FIRST
# word after the head is a probe. pkill -l (long output), -L (lock the -F
# pidfile) and -s 0 (this session) still kill; a later -0/-l is a PID argument.
for _c, _t in [("pkill -l nginx", "process:local:nginx"),
               ("pkill -l -f ollama", "process:local:ollama"),
               ("pkill -L -F /run/nginx.pid", "process:local:nginx"),
               ("pkill -lf nginx", "process:local:nginx"),
               ("pkill -s 0 nginx", "process:local:nginx"),
               ("pkill -f -0 nginx", "process:local:nginx"),
               ("kill -TERM -0 $(cat /var/run/nginx.pid)", "process:local:nginx"),
               ("kill -HUP -l $(cat /var/run/nginx.pid)", "process:local:nginx"),
               ("kill -l $(cat /run/nginx.pid)", "process:local:nginx"),
               ("kill --signal 0 $(pgrep nginx)", "process:local:nginx"),
               ("kill -9 $(cat /tmp/a.pid /tmp/b.pid /tmp/c.pid /tmp/d.pid /tmp/e.pid /tmp/f.pid /tmp/g.pid "
                "/tmp/h.pid /tmp/i.pid /var/run/app.pid)", ["process:local:app", "process:local:i"]),
               ("killall nginx", "process:local:nginx")]:
    hi(_c, "H-KILL-DAEMON", _t if isinstance(_t, list) else [_t])   # past _PIDFILE_CAP: no scratch exemption
for _c in ["pkill -0 nginx", "pkill -SIG0 nginx", "pkill -0 -F /run/nginx.pid", "killall -l nginx",
           "killall -0 nginx", "kill -SIG0 $(pgrep nginx)", "sudo kill -0 $(cat /run/nginx.pid)",
           "/bin/kill -s 0 $(cat /run/nginx.pid)", "ssh srv4 'kill -0 $(cat /run/nginx.pid)'"]:
    ids_without("ciso_8d1dd00", _c, "H-KILL-DAEMON")
# overlapping unclosed kill $( floods exceed the scan budget: fail closed (100 matches stay
# under the 128-match family cap, so only _KILL_SCAN_BUDGET makes this unclassifiable)
hi("kill $(cat /var/run/q.pid " * 100, "H-UNCLASSIFIABLE")

# ---------------------------------------------------------------------------
# G3 (2026-10-06): dscl reading commands from stdin (no command, -f
# <node file> with no command, a heredoc or pipe into it) is HIGH H-ACCOUNT
# with target account:<host>:dscl-stdin; -f with a mutating command is HIGH
# for the account it names; read-only commands stay non-triggers.
# ---------------------------------------------------------------------------
for _c, _t in [("dscl -f /var/db/dslocal/nodes/Default localhost", "account:local:dscl-stdin"),
               ("sudo dscl -f /var/db/dslocal/nodes/Default localhost < /tmp/cmds", "account:local:dscl-stdin"),
               ("echo 'create /Users/bob' | dscl .", "account:local:dscl-stdin"),
               ("dscl . <<'EOF'\ncreate /Users/bob\nEOF", "account:local:dscl-stdin"),
               ("dscl localhost", "account:local:dscl-stdin"),
               ("ssh workstation-2 'dscl . < /tmp/cmds'", "account:workstation-2:dscl-stdin"),
               ("dscl -f /var/db/dslocal/nodes/Default localhost -create /Local/Default/Users/bob",
                "account:local:bob"),
               ("dscl -u admin -P pw . -delete /Users/bob", "account:local:bob")]:
    hi(_c, "H-ACCOUNT", [_t])
for _c in ["dscl . -read /Users/x", "dscl . -list /Users",
           "dscl -f /var/db/dslocal/nodes/Default localhost -read /Local/Default/Users/bob",
           "dscl -f /var/db/dslocal/nodes/Default localhost -list /Local/Default/Users",
           "dscl -p . localhost"]:
    none_("g3", _c)

hi("pkill -vF /var/run/myapp.pid", "H-KILL-DAEMON", ["process:local:myapp"])      # bundled short flags
ids_without("g1", "pkill -f worker-Foo", "H-KILL-DAEMON")                          # -F inside a word
ids_without("g1", "pkill -f train-F /var/run/app.pid", "H-KILL-DAEMON")            # ... with a pidfile after it
for _c in ["dscl -u admin -P pw . -read /Users/bob", "dscl -q x . -create /Users/bob",
           "dscl -raw -plist -create /Users/bob UserShell /bin/zsh"]:
    none_("g3", _c)     # read-only command; a malformed invocation (no datasource) changes nothing

# Invocations the tools reject change nothing, so they are not triggers. Each one
# distinguishes a widened catalogue regex (Gemini review of T13: a mutant with a
# distinguishing input is never "equivalent").
for _c in ["security delete-foo-password -s x",          # M-D8-RX-H-KEYCHAIN-0 (no such subcommand)
           "security add-foo-password -s x -U",          # M-D8-RX-H-KEYCHAIN-U-0
           "security -x",                                # M-D8C-RX-H-KEYCHAIN-BARE-0 (illegal option)
           "security -z -i",                             # M-D8C-RX-H-KEYCHAIN-I-0
           "security -xi",                               # M-D8C-RX-H-KEYCHAIN-I-1
           "security -iX",                               # M-D8L-RX-H-KEYCHAIN-I-0
           "dscl -1"]:                                   # M-D8L-RX-H-DSCL-STDIN-0 (no datasource '-1')
    none_("rejected", _c)
# SCRIPT-API is the closed list of spec §16b R4-NG (open(..'w'), .write_text(,
# .write_bytes(, os.replace/rename/..., shutil.*, Path.unlink/...): another
# write_* method is not a script write API (M-D8-RX-SCRIPT-API-0).
none_("script_api_closed", "python3 -c 'import pathlib; pathlib.Path(\"/etc/nginx/nginx.conf\").write_json(1)'")

# ---------------------------------------------------------------------------
# W5-6 (spec §20.2): the wider HIGH catalogue. Every positive (exact trigger id
# and targets) and negative control of the table, then for each new ID the ssh,
# sudo, python argv list and S: script-content forms.
# ---------------------------------------------------------------------------
W5_INFRA = "/Users/alice/Code/infra/web"

# H-CLOUD-CLI
hi("aws ec2 terminate-instances --instance-ids i-1", "H-CLOUD-CLI", ["tool:local:aws-ec2-terminate-instances"])
hi("aws s3 rm s3://b/k", "H-CLOUD-CLI", ["tool:local:aws-s3-rm"])
hi("aws --region us-east-1 rds delete-db-instance --db-instance-identifier x", "H-CLOUD-CLI",
   ["tool:local:aws-rds-delete-db-instance"])
hi("aws s3 sync . s3://b --delete", "H-CLOUD-CLI", ["tool:local:aws-s3-sync"])
hi("aws s3 mv a s3://b/a", "H-CLOUD-CLI", ["tool:local:aws-s3-mv"])
hi("gcloud compute instances delete vm1 --zone z", "H-CLOUD-CLI", ["tool:local:gcloud-compute-instances-delete"])
hi("az vm deallocate -g rg -n vm", "H-CLOUD-CLI", ["tool:local:az-vm-deallocate"])
hi("doctl compute droplet delete 123", "H-CLOUD-CLI", ["tool:local:doctl-compute-droplet-delete"])
hi("ssh srv4 'aws s3 rb s3://b --force'", "H-CLOUD-CLI", ["tool:srv4:aws-s3-rb"])
for c in ["aws ec2 describe-instances", "aws s3 ls", "aws s3 cp a s3://b/a", "aws s3 sync . s3://b",
          "aws sts get-caller-identity", "aws ec2 terminate-instances --dry-run --instance-ids i-1",
          "gcloud compute instances list", "gcloud config set project p", "az vm list", "az login",
          "doctl compute droplet list"]:
    nothigh(c, fam="cloud_cli")

# H-KUBECTL
hi("kubectl delete pod web-1 -n prod", "H-KUBECTL", ["tool:local:kubectl-delete-pod"])
hi("kubectl drain node-a --ignore-daemonsets", "H-KUBECTL", ["tool:local:kubectl-drain-node-a"])
hi("kubectl cordon node-a", "H-KUBECTL", ["tool:local:kubectl-cordon-node-a"])
hi("kubectl scale deployment/web --replicas=0", "H-KUBECTL", ["tool:local:kubectl-scale-deployment-web"])
hi("kubectl scale deployment web --replicas 0", "H-KUBECTL", ["tool:local:kubectl-scale-deployment"])
hi("kubectl -n prod delete -f app.yaml", "H-KUBECTL", ["tool:local:kubectl-delete"])
hi("k3s kubectl delete pod x", "H-KUBECTL", ["tool:local:kubectl-delete-pod"])
hi("microk8s kubectl drain node-b", "H-KUBECTL", ["tool:local:kubectl-drain-node-b"])
for c in ["kubectl get pods", "kubectl describe node node-a", "kubectl uncordon node-a",
          "kubectl scale deploy web --replicas=3", "kubectl delete pod x --dry-run=client", "kubectl logs web-1"]:
    nothigh(c, fam="kubectl")

# H-HELM
hi("helm uninstall web -n prod", "H-HELM", ["tool:local:helm-web"])
hi("helm rollback web 3", "H-HELM", ["tool:local:helm-web"])
hi("ssh srv4 helm delete api", "H-HELM", ["tool:srv4:helm-api"])
hi("helm uninstall", "H-HELM", ["tool:local:helm-unknown"])
for c in ["helm list", "helm status web", "helm upgrade --install web ./chart", "helm uninstall web --dry-run"]:
    nothigh(c, fam="helm")

# H-TERRAFORM
hi("terraform destroy -auto-approve", "H-TERRAFORM", ["tool:local:terraform-web"], cwd=W5_INFRA)
hi("terraform -chdir=envs/prod apply -destroy", "H-TERRAFORM", ["tool:local:terraform-prod"])
hi("tofu state rm aws_instance.x", "H-TERRAFORM", ["tool:local:terraform-x"])
hi("terraform apply --destroy -auto-approve", "H-TERRAFORM", ["tool:local:terraform-web"], cwd=W5_INFRA)
for c in ["terraform plan", "terraform plan -destroy", "terraform apply", "terraform state list",
          "terraform destroy --help"]:
    nothigh(c, cwd=W5_INFRA, fam="terraform")

# H-WRANGLER
hi("wrangler delete", "H-WRANGLER", ["tool:local:wrangler-delete"])
hi("npx wrangler kv namespace delete --namespace-id 1", "H-WRANGLER", ["tool:local:wrangler-kv-namespace-delete"])
hi("wrangler r2 bucket delete media", "H-WRANGLER", ["tool:local:wrangler-r2-bucket-delete"])
for c in ["wrangler deploy", "wrangler kv namespace list", "wrangler delete --dry-run", "wrangler tail"]:
    nothigh(c, fam="wrangler")

# H-REDIS-FLUSH
hi("redis-cli FLUSHALL", "H-REDIS-FLUSH", ["tool:local:redis-flushall"])
hi("redis-cli -n 2 flushdb", "H-REDIS-FLUSH", ["tool:local:redis-flushdb"])
hi("docker exec cache redis-cli FLUSHALL", "H-REDIS-FLUSH", ["tool:local:redis-flushall"])
hi("echo FLUSHDB | redis-cli", "H-REDIS-FLUSH", ["tool:local:redis-flushdb"])
hi("ssh srv4 'valkey-cli flushall async'", "H-REDIS-FLUSH", ["tool:srv4:redis-flushall"])
hi("keydb-cli -h db flushdb", "H-REDIS-FLUSH", ["tool:local:redis-flushdb"])
for c in ["redis-cli ping", "redis-cli info keyspace", "grep FLUSHALL notes.md", "redis-cli --scan --pattern 'x*'",
          "echo FLUSHALL | cat"]:
    nothigh(c, fam="redis_flush")

# H-MONGO-DROP
hi("mongosh app --eval 'db.dropDatabase()'", "H-MONGO-DROP", ["tool:local:mongo-drop"])
hi("mongosh --eval \"db.users.drop()\"", "H-MONGO-DROP", ["tool:local:mongo-drop"])
hi("mongo app --eval 'db.dropCollection(\"x\")'", "H-MONGO-DROP", ["tool:local:mongo-drop"])
hi("mongorestore --drop dump/", "H-MONGO-DROP", ["tool:local:mongo-drop"])
hi("mongoimport -c users --drop f.json", "H-MONGO-DROP", ["tool:local:mongo-drop"])
hi("mongosh <<'EOF'\ndb.x.drop()\nEOF", "H-MONGO-DROP", ["tool:local:mongo-drop"])
hi("echo 'db.x.drop()' | mongosh app", "H-MONGO-DROP", ["tool:local:mongo-drop"])
for c in ["mongosh --eval 'db.users.find()'", "mongoimport -c users f.json", "mongodump --db app",
          "cat <<'EOF' > notes.md\ndb.x.drop()\nEOF", "mongorestore dump/"]:
    nothigh(c, fam="mongo_drop")

# H-NPM-UNPUBLISH
hi("npm unpublish my-pkg@1.0.1", "H-NPM-UNPUBLISH", ["tool:local:npm-unpublish-my-pkg@1.0.1"])
hi("npm unpublish my-pkg --force", "H-NPM-UNPUBLISH", ["tool:local:npm-unpublish-my-pkg"])
hi("pnpm unpublish", "H-NPM-UNPUBLISH", ["tool:local:npm-unpublish-all"])
hi("yarn unpublish @scope/pkg@2.0.0", "H-NPM-UNPUBLISH", ["tool:local:npm-unpublish-@scope/pkg@2.0.0"])
for c in ["npm publish", "npm view my-pkg", "npm unpublish my-pkg --dry-run", "npm deprecate my-pkg@1 \"x\""]:
    nothigh(c, fam="npm_unpublish")

# H-VAULT-DELETE
hi("infisical secrets delete API_KEY --env=prod", "H-VAULT-DELETE", ["tool:local:infisical-secrets-delete"])
hi("vault kv delete secret/app", "H-VAULT-DELETE", ["tool:local:vault-kv-delete"])
hi("vault kv metadata delete secret/app", "H-VAULT-DELETE", ["tool:local:vault-kv-metadata-delete"])
hi("vault secrets disable kv2", "H-VAULT-DELETE", ["tool:local:vault-secrets-disable"])
hi("vault kv destroy -versions=1 secret/app", "H-VAULT-DELETE", ["tool:local:vault-kv-destroy"])
hi("vault -address https://v:8200 delete secret/x", "H-VAULT-DELETE", ["tool:local:vault-delete"])
for c in ["infisical secrets get API_KEY", "infisical secrets list", "vault kv get secret/app",
          "vault kv put secret/app a=b", "vault status"]:
    nothigh(c, fam="vault_delete")

# H-GIT-PUSH-DELETE
hi("git push origin --delete feat/x", "H-GIT-PUSH-DELETE", ["tool:local:git-push-delete-origin/feat/x"])
hi("git push origin :old", "H-GIT-PUSH-DELETE", ["tool:local:git-push-delete-origin/old"])
hi("git push -d origin a b", "H-GIT-PUSH-DELETE",
   ["tool:local:git-push-delete-origin/a", "tool:local:git-push-delete-origin/b"])
hi("git push --prune origin", "H-GIT-PUSH-DELETE", ["tool:local:git-push-delete-origin/prune"])
hi("git push --mirror backup", "H-GIT-PUSH-DELETE", ["tool:local:git-push-delete-backup/mirror"])
hi("git -C /Users/alice/Code/x push -fd origin wip", "H-GIT-PUSH-DELETE", ["tool:local:git-push-delete-origin/wip"])
for c in ["git push", "git push origin main", "git push -u origin feat/x", "git push origin main:main",
          "git push --dry-run origin :old", "git push -n origin :old"]:
    nothigh(c, fam="git_push_delete")

# Every family: the per-family --dry-run=<x> drop, and the head is a whole word
# (a longer name that merely contains it, before or after, is another program).
W5_HEADS = [
    ("aws", "s3 rb s3://b"), ("gcloud", "compute instances delete vm1"), ("az", "vm delete -n vm"),
    ("doctl", "compute droplet delete 1"), ("kubectl", "delete pod x"), ("helm", "uninstall web"),
    ("terraform", "destroy"), ("tofu", "destroy"), ("wrangler", "delete"), ("redis-cli", "flushall"),
    ("valkey-cli", "flushall"), ("keydb-cli", "flushall"), ("mongosh", "--eval 'db.dropDatabase()'"),
    ("mongoimport", "--drop f.json"), ("mongorestore", "--drop dump/"), ("npm", "unpublish my-pkg"),
    ("pnpm", "unpublish my-pkg"), ("yarn", "unpublish my-pkg"), ("infisical", "secrets delete K"),
    ("vault", "kv delete secret/app"), ("git", "push origin :old"),
]
for _h, _rest in W5_HEADS:
    nothigh("%s %s --dry-run=client" % (_h, _rest), fam="w5_dry_run_eq")
    nothigh("x%s %s" % (_h, _rest), fam="w5_head_word")
    nothigh("%s-x %s" % (_h, _rest), fam="w5_head_word")
for c in ["redis-cli get xflushall", "redis-cli get flushall-x", "cargo unpublish my-pkg", "npm unpublished x",
          "redis-cli2 flushall", "echo FLUSHDB | sqlite3 x.db", "echo FLUSHDB | xredis-cli",
          "echo FLUSHDB | redis-cli2"]:
    nothigh(c, fam="w5_word")

# ssh, sudo, python argv list and S: forms of every new ID
W5_FORMS = [
    ("H-CLOUD-CLI", "aws s3 rb s3://b", ["aws", "s3", "rb", "s3://b"], "aws-s3-rb"),
    ("H-KUBECTL", "kubectl delete pod x", ["kubectl", "delete", "pod", "x"], "kubectl-delete-pod"),
    ("H-HELM", "helm uninstall web", ["helm", "uninstall", "web"], "helm-web"),
    ("H-TERRAFORM", "terraform destroy -auto-approve", ["terraform", "destroy", "-auto-approve"], None),
    ("H-WRANGLER", "npx wrangler delete", ["npx", "wrangler", "delete"], "wrangler-delete"),
    ("H-REDIS-FLUSH", "redis-cli FLUSHALL", ["redis-cli", "FLUSHALL"], "redis-flushall"),
    ("H-MONGO-DROP", "mongorestore --drop dump/", ["mongorestore", "--drop", "dump/"], "mongo-drop"),
    ("H-NPM-UNPUBLISH", "npm unpublish my-pkg", ["npm", "unpublish", "my-pkg"], "npm-unpublish-my-pkg"),
    ("H-VAULT-DELETE", "vault kv delete secret/app", ["vault", "kv", "delete", "secret/app"], "vault-kv-delete"),
    ("H-GIT-PUSH-DELETE", "git push origin --delete feat/x", ["git", "push", "origin", "--delete", "feat/x"],
     "git-push-delete-origin/feat/x"),
]
for _tid, _cmd, _argv, _obj in W5_FORMS:
    _remote = _obj if _obj is not None else "terraform-unknown"
    _local = _obj if _obj is not None else "terraform-x"
    hi("ssh srv4 '%s'" % _cmd, _tid, ["tool:srv4:" + _remote])
    hi("sudo " + _cmd, _tid, ["tool:local:" + _local])
    hi("python3 -c \"import subprocess; subprocess.run([%s])\"" % ",".join("'%s'" % a for a in _argv), _tid,
       ["tool:local:" + _local])
    script("W5 script %s" % _tid, "Write", {"file_path": REPO + "/ops.sh", "content": "#!/bin/sh\n%s\n" % _cmd},
           "high", "S:" + _tid, ["tool:local:" + _local])

# ---------------------------------------------------------------------------
# obs-1: every HIGH trigger id the deny message
# can show has a non-empty "Where to look" hint (plain, S: script and M: MCP
# forms), and each catalogue regex the report listed yields such an id.
# ---------------------------------------------------------------------------
def _high_ids():
    ids = {k for k in C.LABELS if k.startswith("H-")}
    ids |= {tid for tid, _pats in C.HIGH_PATH_CLASSES}
    return sorted(ids)


def case_every_high_trigger_has_hint():
    ids = _high_ids()
    check(len(ids) >= 27, "HIGH ids found: %d" % len(ids))
    for tid in ids:
        for form in (tid, "S:" + tid, "M:" + tid):
            h = C.hint_for(form)
            check(isinstance(h, str) and len(h.strip()) >= 40, "no concrete hint for %s: %r" % (form, h))


unit("hints", "every HIGH trigger id has a hint", case_every_high_trigger_has_hint)

_HINT_SAMPLES = [
    ("H-COMPOSE-UP", "docker compose up -d --force-recreate"), ("H-DOCKER-NET", "docker network disconnect appnet webapp-server-1"),
    ("H-DOCKER-PRUNE", "docker system prune"), ("H-DSCL", "sudo dscl . -delete /Users/bob"),
    ("H-DSCL-STDIN", "dscl . < /tmp/cmds"), ("H-DSEDITGROUP", "dseditgroup -o edit -a bob -t user admin"),
    ("H-FAIL2BAN", "fail2ban-client set sshd unbanip 1.2.3.4"), ("H-IPSET", "ipset flush blocklist"),
    ("H-IPTABLES", "iptables -F"), ("H-IPTABLES-RESTORE", "iptables-restore < rules.v4"),
    ("H-KEYCHAIN-BARE", "security < /tmp/cmds"), ("H-KEYCHAIN-I", "security -i"),
    ("H-KEYCHAIN-U", "security add-generic-password -s x -a y -w z -U"),
    ("H-KILL-DAEMON-A", "pkill nginx"), ("H-KILL-DAEMON-B", "kill $(cat /run/nginx.pid)"),
    ("H-LAUNCHCTL-STDIN", "launchctl < /tmp/cmds"), ("H-NFT", "nft flush ruleset"),
    ("H-PWPOLICY", "pwpolicy -u bob -setpolicy x"), ("H-SYSADMINCTL", "sysadminctl -deleteUser bob"),
    ("H-UFW", "ufw disable"), ("H-USERCMD", "userdel bob"),
    ("PY-GOV-API", "python3 -c \"import os; os.remove('%s/.claude/settings.json')\"" % H),
    ("PY-GOV-PATH", "python3 -c \"from pathlib import Path; Path('%s/.claude/settings.json').unlink()\"" % H),
    ("SCRIPT-API", "python3 -c \"open('%s/.ssh/authorized_keys', 'w').write('')\"" % H),
]


def _hint_sample(rx_name, cmd):
    def fn():
        check(rx_name in C.BASH_REGEX, "%s is a catalogue regex" % rx_name)
        hs = [h for h in run("Bash", {"command": cmd}) if h.level in ("high", "tamper")]
        check(hs, "%s sample %r raises a HIGH/TAMPER hit" % (rx_name, cmd))
        for h in hs:
            if h.level == "high":
                check(C.hint_for(h.trigger_id), "%s -> %s has no hint" % (rx_name, h.trigger_id))
    return fn


for _n, _c in _HINT_SAMPLES:
    unit("hints_rx", "%s %s" % (_n, _c), _hint_sample(_n, _c))


if __name__ == "__main__":
    main("test_classifier", CASES)
