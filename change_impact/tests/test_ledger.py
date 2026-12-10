#!/usr/bin/env python3
"""T7/T8 (+R3-T5): impact ledger library and CLI (spec §3, §4, §16 M-1, M-5, M-7,
L-1, H-6(b), §16b R4-H3, §18 R4-2).

Run: /usr/bin/python3 tests/test_ledger.py
Every test uses a temp home; the real ~/.claude/state is never touched.
"""
from __future__ import annotations

import datetime
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import GOV_DIR, PY, check, eq, main, pw_home  # noqa: E402

import impact_ledger as L  # noqa: E402

LEDGER_PY = os.path.join(GOV_DIR, "impact_ledger.py")
VAULT_REL = "Documents/Notes"
_TMP_ROOTS = []


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def new_home() -> str:
    h = tempfile.mkdtemp(prefix="ci-ledger-")
    _TMP_ROOTS.append(h)
    L.configure(h)
    return h


def now_dt():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def dep(n=1, action="fix", state="planned", **over):
    d = {"n": n, "name": "alice.com env 82c3fc04 plus agents",
         "impact": "all runs fail with Permission denied (publickey)",
         "action": action, "state": state, "obsidian_note": None, "acceptance_quote": None,
         "verification": None,
         "history": [{"ts": iso(now_dt()), "from": None, "to": state}]}
    d.update(over)
    return d


def entry(**over):
    e = {"id": "E1", "created_at": iso(now_dt()), "status": "open", "closed_at": None,
         "close_reason": None,
         "targets": ["file:local:/users/alice/.ssh/authorized_keys"],
         "change_description": "Comment out the agent key (containment WS1)",
         "dependents_search": {
             "commands": ["grep -rn 'alice@host.docker.internal' ~/Code/infra/webapp"],
             "summary": "Listed every environment that uses the key; five use username alice"},
         "none_reason": None, "dependents": [dep()], "applications": []}
    e.update(over)
    return e


def ledger(*entries, key="sess-1"):
    return {"schema": L.SCHEMA, "ledger_key": key, "created_at": iso(now_dt()),
            "updated_at": iso(now_dt()), "entries": list(entries)}


def verification(cmd="/usr/bin/shasum -a 256 /x/.env", evidence="3f1c0aa9e2 /x/.env and more text"):
    return {"command": cmd, "evidence": evidence,
            "evidence_sha256": hashlib.sha256(evidence.encode()).hexdigest(),
            "recorded_at": iso(now_dt())}


def make_note(home: str, rel: str, body: str) -> str:
    p = os.path.join(home, VAULT_REL, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(body)
    return p


def problems_contain(problems, needle):
    check(any(needle in p for p in problems), "expected a problem containing %r, got %r" % (needle, problems))


def run_cli(home, *args, env_extra=None, timeout=30):
    env = {"PATH": "/usr/bin:/bin", "CHANGE_IMPACT_TEST_HOME": home}
    if env_extra:
        env.update(env_extra)
    return subprocess.run([PY, "-I", LEDGER_PY] + list(args), capture_output=True, text=True,
                          env=env, timeout=timeout, cwd="/")


# ---------------------------------------------------------------------------
# T7: pattern validator (§3.3 targets row)
# ---------------------------------------------------------------------------

GOOD_PATTERNS = [
    "file:local:/users/alice/.ssh/authorized_keys",
    "launchd:local:com.alice.*",
    "file:local:/users/alice/code/x/.env*",
    "http:localhost_8710:patch /api/environments/82c3fc04",
    "cmd:local:unclassifiable-launchd",
    "mcp:hostinger-mcp:vps_stopvirtualmachinev1:123",
    "docker:srv4:svcbot-api",
    "systemd:srv4:nginx.service",
    "tool:local:croncreate:0123456789ab",
    "file:srv4:~deploy/.ssh/authorized_keys",
]
BAD_PATTERNS = [
    "*", "file:local:*", "file:local:/*", "launchd:local:*digest", "docker:srv4:*",
    "bogus:local:abc", "file:LOCAL:/etc/hosts", "file:lo*cal:/etc/hosts", "file:local:/etc/ho[s]ts",
    "file:local:/users/alice/*/authorized_keys", "launchd:local:com.abc*?*", "file:local:",
    "file:local:/x/" + "a" * 520, "launchd:local:com.Alice.x", "docker::abc", "docker:srv4",
]


def case_pattern_good():
    for p in GOOD_PATTERNS:
        eq(L.validate_pattern(p), [], p)


def case_pattern_bad():
    for p in BAD_PATTERNS:
        check(L.validate_pattern(p) != [], "pattern should be rejected: %r" % p)


def case_pattern_literal_prefix_rule():
    # exactly 3 alnum chars before the wildcard passes, 2 fails
    eq(L.validate_pattern("launchd:local:abc*"), [], "3 alnum")
    check(L.validate_pattern("launchd:local:ab.*") != [], "2 alnum must fail")


def case_kinds_match_spec():
    eq(set(L.KINDS), set("file launchd systemd cron docker compose firewall account http mcp netbird keychain "
                         "pm2 process tool cmd".split()), "kind list (§2.2)")


def case_kinds_cover_classifier_targets():
    import change_impact_classifier as C
    samples = [
        ("Bash", {"command": "launchctl bootout gui/501/com.alice.memory-digest"}),
        ("Bash", {"command": "docker stop a b"}),
        ("Bash", {"command": "ssh srv4 systemctl stop fail2ban"}),
        ("Bash", {"command": "curl -s -X PATCH http://localhost:8710/api/environments/82c3fc04 -d '{}'"}),
        ("Bash", {"command": "crontab -r"}),
        ("Bash", {"command": "pm2 stop api"}),
        ("Bash", {"command": "pkill -f ollama"}),
        ("Bash", {"command": "netbird down"}),
        ("Bash", {"command": "security delete-generic-password -s claude-code"}),
        ("Bash", {"command": "ssh srv4 usermod -L svcbot"}),
        ("Bash", {"command": "nft flush ruleset"}),
        ("Bash", {"command": "docker compose -p local down"}),
        ("Write", {"file_path": "/Users/alice/.ssh/config", "content": "x"}),
        ("mcp__hostinger-mcp__VPS_stopVirtualMachineV1", {"virtualMachineId": 123}),
        ("CronCreate", {"cron": "* * * * *"}),
    ]
    for tool, inp in samples:
        for h in C.classify(tool, inp, "/Users/alice/Code/x"):
            for t in h.targets:
                eq(L.validate_pattern(t), [], "classifier target %r (%s)" % (t, h.trigger_id))


# ---------------------------------------------------------------------------
# T7: validate_entry (§3.3, M-5, L-1, H-6(b), placeholders)
# ---------------------------------------------------------------------------

def case_entry_good():
    new_home()
    eq(L.validate_entry(entry()), [], "good entry")


def case_entry_targets_count():
    new_home()
    problems_contain(L.validate_entry(entry(targets=[])), "targets")
    many = ["docker:srv4:name%02d" % i for i in range(21)]
    problems_contain(L.validate_entry(entry(targets=many)), "targets")
    eq(L.validate_entry(entry(targets=many[:20])), [], "20 targets ok")


def case_entry_target_not_lowercase():
    new_home()
    problems_contain(L.validate_entry(entry(targets=["docker:srv4:Svcbot"])), "target")


def case_entry_change_description_len():
    new_home()
    problems_contain(L.validate_entry(entry(change_description="x" * 19)), "change_description")
    eq(L.validate_entry(entry(change_description="Stop the svcbot api now")), [], "20+ ok")


def case_entry_search_commands():
    new_home()
    problems_contain(L.validate_entry(entry(dependents_search={"commands": [], "summary": "s" * 50})), "commands")
    problems_contain(L.validate_entry(entry(dependents_search={"commands": ["ls x"], "summary": "s" * 50})),
                     "commands")


def case_entry_search_summary():
    new_home()
    e = entry()
    e["dependents_search"]["summary"] = "too short summary text"
    problems_contain(L.validate_entry(e), "summary")
    e = entry()
    e["dependents_search"]["summary"] = e["change_description"] = "Same text used for both fields here ok"
    problems_contain(L.validate_entry(e), "summary")


def case_entry_dependents_xor_none_reason():
    new_home()
    problems_contain(L.validate_entry(entry(dependents=[], none_reason=None)), "none_reason")
    problems_contain(L.validate_entry(entry(none_reason="Nothing reads this key besides the test box")),
                     "none_reason")
    problems_contain(L.validate_entry(entry(dependents=[], none_reason="x" * 29)), "none_reason")
    eq(L.validate_entry(entry(dependents=[], none_reason="Nothing reads this key besides the test box")), [],
       "none_reason ok")


def case_entry_dep_name_impact():
    new_home()
    problems_contain(L.validate_entry(entry(dependents=[dep(name="ab")])), "name")
    problems_contain(L.validate_entry(entry(dependents=[dep(impact="too short")])), "impact")


def case_entry_action_state():
    new_home()
    problems_contain(L.validate_entry(entry(dependents=[dep(action="fix", state="accepted")])), "state")
    problems_contain(L.validate_entry(entry(dependents=[dep(action="accepted_by_operator", state="planned")])),
                     "state")
    problems_contain(L.validate_entry(entry(dependents=[dep(action="carried_forward", state="planned")])),
                     "state")
    problems_contain(L.validate_entry(entry(dependents=[dep(action="ignore", state="planned")])), "action")


def case_entry_verified():
    new_home()
    eq(L.validate_entry(entry(dependents=[dep(state="verified", verification=verification())])), [], "verified ok")
    problems_contain(L.validate_entry(entry(dependents=[dep(state="verified")])), "verification")
    problems_contain(L.validate_entry(entry(dependents=[dep(state="verified",
                                                            verification=verification(cmd="ls x"))])), "command")
    problems_contain(L.validate_entry(entry(dependents=[dep(state="verified",
                                                            verification=verification(evidence="short"))])),
                     "evidence")
    v = verification()
    v["evidence_sha256"] = "0" * 64
    problems_contain(L.validate_entry(entry(dependents=[dep(state="verified", verification=v)])), "sha256")


def case_entry_verified_trivial_command():
    new_home()
    for cmd in ["echo everything is fine", "printf 'ok fine\\n'", "true && echo ok ok",
                "cat <<EOF\nall good here\nEOF", "yes | cat", "cat - && true"]:
        problems_contain(L.validate_entry(entry(dependents=[dep(state="verified",
                                                                verification=verification(cmd=cmd))])),
                         "trivial")


def case_entry_accepted_quote():
    new_home()
    ok = dep(action="accepted_by_operator", state="accepted", acceptance_quote="leave staging broken until Friday")
    eq(L.validate_entry(entry(dependents=[ok])), [], "quote ok")
    problems_contain(L.validate_entry(entry(dependents=[dep(action="accepted_by_operator", state="accepted",
                                                            acceptance_quote="leave it  ")])), "quote")
    problems_contain(L.validate_entry(entry(dependents=[dep(action="accepted_by_operator", state="accepted",
                                                            acceptance_quote="x" * 501)])), "quote")


def _carried(note, name="agent-shell SKIP_HEADLESS"):
    return dep(action="carried_forward", state="carried_forward", obsidian_note=note, name=name)


def case_entry_carried_forward_notes():
    home = new_home()
    name = "agent-shell SKIP_HEADLESS"
    make_note(home, "Projects/Example Project/good.md", "# x\n- [ ] agent-shell SKIP_HEADLESS line\n")
    make_note(home, "Projects/Example Project/ticked.md", "- [x] AGENT-shell skip_headless done\n")
    make_note(home, "Projects/Example Project/nobox.md", "Mentions agent-shell SKIP_HEADLESS only\n")
    make_note(home, "Projects/Example Project/noname.md", "- [ ] something else\n")
    make_note(home, "Elsewhere/out.md", "- [ ] agent-shell SKIP_HEADLESS\n")
    make_note(home, "Projects/Example Project/plain.txt", "- [ ] agent-shell SKIP_HEADLESS\n")
    rel = "Projects/Example Project/good.md"
    eq(L.validate_entry(entry(dependents=[_carried(rel, name)]), strict_notes=(1,)), [], "vault-relative good")
    absn = os.path.join(home, VAULT_REL, rel)
    eq(L.validate_entry(entry(dependents=[_carried(absn, name)]), strict_notes=(1,)), [], "absolute good")
    ticked = "Projects/Example Project/ticked.md"
    eq(L.validate_entry(entry(dependents=[_carried(ticked, name)])), [], "ticked ok at read/stop time")
    problems_contain(L.validate_entry(entry(dependents=[_carried(ticked, name)]), strict_notes=(1,)), "- [ ]")
    for bad in ["Projects/Example Project/missing.md", "Projects/Example Project/nobox.md",
                "Projects/Example Project/noname.md", "Elsewhere/out.md",
                "Projects/Example Project/plain.txt", "Projects/../Elsewhere/out.md"]:
        check(L.validate_entry(entry(dependents=[_carried(bad, name)])) != [], "note should fail: %s" % bad)
    # symlink inside Projects pointing outside it: realpath check rejects
    link = os.path.join(home, VAULT_REL, "Projects/link.md")
    os.symlink(os.path.join(home, VAULT_REL, "Elsewhere/out.md"), link)
    check(L.validate_entry(entry(dependents=[_carried("Projects/link.md", name)])) != [], "symlink escape")
    # check_notes=False skips the filesystem check (the Stop gate re-checks with its own message)
    eq(L.validate_entry(entry(dependents=[_carried("Projects/Example Project/missing.md", name)]),
                        check_notes=False), [], "check_notes=False")


def case_entry_placeholders():
    new_home()
    for marker in L.PLACEHOLDER_MARKERS:
        e = entry(change_description="Change things now " + marker + " and more text")
        problems_contain(L.validate_entry(e), "placeholder")
    for bad in ["TBD", "todo", "n/a", "none", "-", " TBD "]:
        e = entry(dependents=[dep(impact=bad)])
        check(L.validate_entry(e) != [], "bare filler %r must fail" % bad)
    e = entry()
    e["dependents_search"]["commands"] = ["grep -rn x . <exact command or query you ran>"]
    problems_contain(L.validate_entry(e), "placeholder")


def case_entry_search_type_l1():
    new_home()
    for cmd in ["echo looked everywhere", "printf 'searched it'", "true searched", "curl -X POST localhost/x",
                "cat ~/.ssh/config", "python3 find_things.py"]:
        e = entry()
        e["dependents_search"]["commands"] = [cmd]
        problems_contain(L.validate_entry(e), "search-type")
    for cmd in ["grep -rn x ~/Code", "rg -n agent ~/Code", "find ~ -name '*.plist'", "ls -la ~/Library/LaunchAgents",
                "jq . file.json", "curl -s localhost:8710/api/projects", "launchctl list | grep alice",
                "systemctl list-dependencies --reverse nginx", "docker network inspect bridge",
                "ssh srv4 'grep -rn svcbot /etc'", "crontab -l", "memory_recall agent ssh key",
                "rag_search containment", "Grep authorized_keys", "Glob **/*.plist", "git grep -n key",
                "git log --oneline -5", "/usr/bin/grep -c x y", "sudo grep x /etc/sudoers",
                "cd ~/Code && grep -rn x ."]:
        e = entry()
        e["dependents_search"]["commands"] = [cmd]
        eq(L.validate_entry(e), [], "search-type %r" % cmd)


def case_entry_created_at_future_rejected():
    new_home()
    future = iso(now_dt() + datetime.timedelta(hours=2))
    problems_contain(L.validate_entry(entry(created_at=future)), "future")


def case_entry_status_and_abandoned():
    new_home()
    problems_contain(L.validate_entry(entry(status="pending")), "status")
    ab = entry(status="abandoned", closed_at=iso(now_dt()), close_reason="short")
    problems_contain(L.validate_entry(ab), "close_reason")
    ab = entry(status="abandoned", closed_at=iso(now_dt()), close_reason="The change was never applied at all",
               applications=[{"ts": iso(now_dt())}])
    problems_contain(L.validate_entry(ab), "applications")


def case_entry_history_required():
    new_home()
    problems_contain(L.validate_entry(entry(dependents=[dep(history=[])])), "history")


# ---------------------------------------------------------------------------
# T7: ledger_key (§3.4), norm, mask_secrets (M-7), trivial / search helpers
# ---------------------------------------------------------------------------

def case_ledger_key():
    uuid = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
    eq(L.ledger_key({"session_id": "x", "transcript_path":
                     "/Users/m/.claude/projects/-p/%s/subagents/agent-1.jsonl" % uuid}), uuid, "subagent")
    eq(L.ledger_key({"session_id": uuid}), uuid, "session")
    eq(L.ledger_key({"session_id": "a/b c;d"}), "a_b_c_d", "sanitised")
    eq(L.ledger_key({}), "unknown", "missing")
    check(L.valid_key(uuid) and not L.valid_key("../x") and not L.valid_key("") and not L.valid_key("a b"),
          "valid_key")


def case_norm():
    eq(L.norm("  Hello“World”  \n\t it’s  "), "hello\"world\" it's", "norm")


def _fake_tok() -> str:
    return "zq" + secrets.token_hex(16)  # 34 chars, generated at runtime, never committed


def case_mask_secrets_rules():
    tok = _fake_tok()
    out = L.mask_secrets("key " + tok + " end")
    check(tok not in out and "<tok>" in out, "token run: %r" % out)
    v = "hunter" + secrets.token_hex(2)
    for word in ["password", "passwd", "pwd", "token", "secret", "api_key", "api-key", "apikey",
                 "authorization", "cookie"]:
        out = L.mask_secrets("%s=%s rest" % (word, v))
        check(v not in out and "<redacted>" in out, "%s: %r" % (word, out))
        out = L.mask_secrets("%s: %s rest" % (word.upper(), v))
        check(v not in out, "%s colon: %r" % (word, out))
    out = L.mask_secrets("curl -H 'X: Bearer " + v + "' u")
    check(v not in out and "Bearer <redacted>" in out, "bearer: %r" % out)
    out = L.mask_secrets("https://bob:" + v + "@example.com/x")
    check(v not in out and "://<redacted>@" in out, "url creds: %r" % out)
    pem = "-----BEGIN PRIVATE KEY-----\n" + "abc\n" + "-----END PRIVATE KEY-----"
    out = L.mask_secrets("a " + pem + " b")
    check("abc" not in out and "<pem>" in out, "pem: %r" % out)
    eq(L.mask_secrets("plain words stay"), "plain words stay", "untouched")
    path = "file:local:/users/alice/library/launchagents/com.alice.memory-digest.plist"
    eq(L.mask_secrets(path), path, "plain paths are not tokens")
    home_path = "/Users/alice/Code/x/" + "." + "env"
    eq(L.mask_secrets(home_path), home_path, "home path")
    out = L.mask_secrets("/api/keys/" + tok)
    check(tok not in out, "a secret-length path component is still masked: %r" % out)
    b64 = "/" + secrets.token_hex(6) + "+" + secrets.token_hex(8)
    check(b64 not in L.mask_secrets(b64), "a run with '+' is never a path")
    # T13: a non-string is shown as its text, None as nothing (never raises)
    eq(L.mask_secrets(None), "", "None")
    eq(L.mask_secrets(12), "12", "int")


def case_read_nofollow_reasons():
    """T13: read_nofollow names why it refused (the Stop and CLI messages quote it)."""
    d = new_home()
    real = os.path.join(d, "real.json")
    with open(real, "w") as fh:
        fh.write("{}")
    eq(L.read_nofollow(real, 100), (b"{}", None), "regular file")
    link = os.path.join(d, "link.json")
    os.symlink(real, link)
    eq(L.read_nofollow(link, 100), (None, "symlink"), "symlink")
    eq(L.read_nofollow(os.path.join(d, "absent.json"), 100), (None, "missing"), "missing")
    eq(L.read_nofollow(real, 1), (None, "over 1 bytes"), "cap")
    eq(L.read_nofollow(d, 100), (None, "not a regular file"), "directory")
    if os.getuid() != 0:
        locked = os.path.join(d, "locked.json")
        with open(locked, "w") as fh:
            fh.write("{}")
        os.chmod(locked, 0)
        eq(L.read_nofollow(locked, 100), (None, "unreadable (EACCES)"), "permission denied")


def case_mask_obj_keeps_json_valid():
    v = "hunter" + secrets.token_hex(2)
    obj = {"a": ["password: " + v, {"b": "ok"}], "n": 3}
    out = L.mask_obj(obj)
    s = json.dumps(out)
    json.loads(s)
    check(v not in s, "mask_obj masks nested strings")


def case_trivial_verify():
    for cmd in ["echo ok", "printf x", "true", ":", "yes", "cat <<EOF\nx\nEOF", "cat <<< 'hello'", "cat",
                "echo a | cat", "echo a; printf b", "FOO=1 echo hi"]:
        check(L.is_trivial_verify(cmd), "trivial: %r" % cmd)
    for cmd in ["/usr/bin/shasum -a 256 /x/.env", "cat /etc/hosts", "grep -c x y", "echo a && curl -s u",
                "launchctl print gui/501/com.x"]:
        check(not L.is_trivial_verify(cmd), "not trivial: %r" % cmd)
    check(L.is_trivial_verify("cat notes.txt", written_paths={"/w/notes.txt"}, cwd="/w"), "cat of written file")
    check(not L.is_trivial_verify("cat other.txt", written_paths={"/w/notes.txt"}, cwd="/w"), "cat of other file")


def case_is_ledger_cli_command():
    p = os.path.join(os.path.dirname(os.path.abspath(L.__file__)), "impact_ledger.py")
    check(L.is_ledger_cli_command("/usr/bin/python3 %s update --session k --evidence 'x y'" % p), "standalone")
    check(L.is_ledger_cli_command("python3 %s add --session k" % p), "python3 form")
    check(not L.is_ledger_cli_command("echo x; /usr/bin/python3 %s list --session k" % p), "chained")
    check(not L.is_ledger_cli_command("/usr/bin/python3 /tmp/impact_ledger.py update --evidence x"), "other path")
    check(not L.is_ledger_cli_command("/usr/bin/python3 %s rm --session k" % p), "bad subcommand")


# ---------------------------------------------------------------------------
# T7: atomic I/O, modes, corrupt handling, O_NOFOLLOW (M-1), limits
# ---------------------------------------------------------------------------

def _mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def case_save_load_roundtrip_modes():
    new_home()
    lg = ledger(entry())
    with L.lock("sess-1", timeout=1):
        L.save("sess-1", lg)
    got, err = L.load("sess-1")
    eq(err, None, "load err")
    eq(got["entries"][0]["id"], "E1", "roundtrip")
    eq(_mode(L.ledger_dir()), 0o700, "dir mode")
    eq(_mode(L.ledger_path("sess-1")), 0o600, "file mode")
    left = [n for n in os.listdir(L.ledger_dir()) if ".tmp" in n]
    eq(left, [], "no tmp left behind")


def case_save_restores_dir_mode():
    new_home()
    L.save("sess-1", ledger(entry()))
    os.chmod(L.ledger_dir(), 0o755)
    L.save("sess-1", ledger(entry()))
    eq(_mode(L.ledger_dir()), 0o700, "chmod on every write")


def case_load_absent():
    new_home()
    eq(L.load("nope"), (None, None), "absent ledger")
    L.save("other", ledger(entry()))
    eq(L.load("nope"), (None, None), "absent ledger, dir exists")


def _write_raw(key, data: bytes):
    os.makedirs(L.ledger_dir(), mode=0o700, exist_ok=True)
    os.chmod(L.ledger_dir(), 0o700)
    p = L.ledger_path(key)
    with open(p, "wb") as fh:
        fh.write(data)
    os.chmod(p, 0o600)
    return p


def _expect_corrupt(key, needle):
    got, err = L.load(key)
    eq(got, None, "corrupt load returns None")
    check(isinstance(err, str) and err.startswith("corrupt:") and needle in err, "err %r lacks %r" % (err, needle))


def case_load_corrupt_json():
    new_home()
    _write_raw("k", b"{not json")
    _expect_corrupt("k", "JSON")


def case_load_wrong_schema():
    new_home()
    _write_raw("k", json.dumps({"schema": "other/v9", "entries": []}).encode())
    _expect_corrupt("k", "schema")


def case_load_oversize():
    new_home()
    lg = ledger(entry())
    lg["pad"] = "x" * (1024 * 1024 + 10)
    _write_raw("k", json.dumps(lg).encode())
    _expect_corrupt("k", "1 MiB")


def case_load_too_many_entries():
    new_home()
    lg = ledger(*[entry(id="E%d" % i) for i in range(1, 202)])
    _write_raw("k", json.dumps(lg).encode())
    _expect_corrupt("k", "200")


def case_load_symlinked_ledger_is_corrupt():
    home = new_home()
    real = os.path.join(home, "elsewhere.json")
    with open(real, "w") as fh:
        json.dump(ledger(entry()), fh)
    os.makedirs(L.ledger_dir(), mode=0o700)
    os.symlink(real, L.ledger_path("k"))
    _expect_corrupt("k", "")


def case_load_symlinked_dir_is_corrupt():
    home = new_home()
    real = os.path.join(home, "realdir")
    os.makedirs(real, mode=0o700)
    with open(os.path.join(real, "k.json"), "w") as fh:
        json.dump(ledger(entry()), fh)
    os.makedirs(os.path.dirname(L.ledger_dir()), exist_ok=True)
    os.symlink(real, L.ledger_dir())
    _expect_corrupt("k", "dir")
    try:
        L.save("k", ledger(entry()))
        raise AssertionError("save into a symlinked ledger dir must refuse")
    except L.LedgerError:
        pass


def case_load_wrong_dir_mode_is_corrupt():
    new_home()
    L.save("k", ledger(entry()))
    os.chmod(L.ledger_dir(), 0o755)
    _expect_corrupt("k", "dir")


def case_load_fifo_is_corrupt_fast():
    new_home()
    os.makedirs(L.ledger_dir(), mode=0o700)
    os.mkfifo(L.ledger_path("k"), 0o600)
    t = time.time()
    _expect_corrupt("k", "")
    check(time.time() - t < 2.0, "FIFO must not hang the load")


def case_load_never_raises_on_directory():
    new_home()
    os.makedirs(L.ledger_path("k"), mode=0o700)
    _expect_corrupt("k", "")


def case_save_refuses_oversize():
    new_home()
    lg = ledger(entry())
    lg["entries"][0]["change_description"] = "x" * (1024 * 1024 + 5)
    try:
        L.save("k", lg)
        raise AssertionError("oversize save must raise")
    except L.LedgerError:
        pass
    eq(L.load("k"), (None, None), "nothing written")


# ---------------------------------------------------------------------------
# T7: lock (§3.1)
# ---------------------------------------------------------------------------

_HOLDER = """
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
sys.stdout.write("held\\n"); sys.stdout.flush()
time.sleep(float(sys.argv[2]))
"""


def hold_lock(path, seconds):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(path), 0o700)
    p = subprocess.Popen([PY, "-c", _HOLDER, path, str(seconds)], stdout=subprocess.PIPE, text=True)
    eq(p.stdout.readline().strip(), "held", "holder started")
    return p


def case_lock_contention_times_out():
    new_home()
    p = hold_lock(L.lock_path("k"), 3)
    try:
        t = time.time()
        try:
            with L.lock("k", timeout=0.3):
                raise AssertionError("lock acquired while held")
        except L.LockTimeout:
            pass
        dt = time.time() - t
        check(0.25 <= dt < 1.5, "timeout honoured (%.2fs)" % dt)
    finally:
        p.kill()
        p.wait()
    with L.lock("k", timeout=1):
        pass


# ---------------------------------------------------------------------------
# T7: coverage (§3.5)
# ---------------------------------------------------------------------------

T_SSH = "file:local:/users/alice/.ssh/authorized_keys"


def case_covered_basic():
    new_home()
    eq(L.covered(ledger(entry()), T_SSH), True, "open fresh valid")
    eq(L.covered(None, T_SSH), False, "no ledger")
    eq(L.covered(ledger(entry()), "file:local:/users/alice/.ssh/config"), False, "other target")


def case_covered_wildcard():
    new_home()
    e = entry(targets=["launchd:local:com.alice.*"])
    eq(L.covered(ledger(e), "launchd:local:com.alice.memory-digest"), True, "wildcard")
    eq(L.covered(ledger(e), "launchd:local:com.other.x"), False, "wildcard miss")
    eq(L.covered(ledger(e), "LAUNCHD:LOCAL:COM.ALICE.X"), True, "target lower-cased")


def case_covered_expired():
    new_home()
    old = iso(now_dt() - datetime.timedelta(hours=25))
    eq(L.covered(ledger(entry(created_at=old)), T_SSH), False, "expired")
    edge = iso(now_dt() - datetime.timedelta(hours=23, minutes=59))
    eq(L.covered(ledger(entry(created_at=edge)), T_SSH), True, "just inside TTL")


def case_covered_closed_abandoned_invalid():
    new_home()
    eq(L.covered(ledger(entry(status="closed", closed_at=iso(now_dt()))), T_SSH), False, "closed")
    eq(L.covered(ledger(entry(status="abandoned", closed_at=iso(now_dt()),
                              close_reason="Never applied, plan changed entirely")), T_SSH), False, "abandoned")
    eq(L.covered(ledger(entry(change_description="short")), T_SSH), False, "invalid")


def case_covered_by_second_entry():
    new_home()
    e1 = entry(id="E1", targets=["docker:local:a"])
    e2 = entry(id="E2", targets=["docker:local:b"])
    lg = ledger(e1, e2)
    check(L.covered(lg, "docker:local:a") and L.covered(lg, "docker:local:b"), "different entries cover")
    eq(L.covering_entry(lg, "docker:local:b")["id"], "E2", "covering_entry")


# ---------------------------------------------------------------------------
# T7: prune and repair (§3.1)
# ---------------------------------------------------------------------------

def _age(path, days):
    t = time.time() - days * 86400
    os.utime(path, (t, t))


def case_prune():
    new_home()
    L.save("old-clean", ledger(entry(dependents=[], none_reason="Nothing depends on this test canary key")))
    L.save("old-planned", ledger(entry()))
    L.save("new-clean", ledger(entry(dependents=[], none_reason="Nothing depends on this test canary key")))
    _write_raw("old-corrupt", b"{bad")
    for k in ("old-clean", "old-planned", "old-corrupt"):
        _age(L.ledger_path(k), 31)
    junk = os.path.join(L.ledger_dir(), "x.json.corrupt-20260101T000000Z")
    lockf = os.path.join(L.ledger_dir(), "x.lock")
    newjunk = os.path.join(L.ledger_dir(), "y.json.corrupt-20261001T000000Z")
    for p in (junk, lockf, newjunk):
        with open(p, "w") as fh:
            fh.write("x")
    _age(junk, 31)
    _age(lockf, 31)
    L.prune(force=True)
    left = set(os.listdir(L.ledger_dir()))
    check("old-clean.json" not in left, "old clean deleted")
    check("old-planned.json" in left, "old planned kept")
    check("new-clean.json" in left, "new kept")
    check("old-corrupt.json" in left, "old corrupt (open problem) kept")
    check(os.path.basename(junk) not in left and "x.lock" not in left, "old junk deleted")
    check(os.path.basename(newjunk) in left, "new junk kept")


def case_prune_stop_detail():
    """The gate's Stop detail files (<key>.stop.txt) age out like the other side files, and a
    crashed write's tmp file is swept like a ledger tmp."""
    new_home()
    L.save("keep", ledger(entry()))
    oldstop = os.path.join(L.ledger_dir(), "old-clean.stop.txt")
    newstop = os.path.join(L.ledger_dir(), "new-clean.stop.txt")
    stoptmp = os.path.join(L.ledger_dir(), "x.stop.txt.tmp.4242")
    for p in (oldstop, newstop, stoptmp):
        with open(p, "w") as fh:
            fh.write("x")
    _age(oldstop, 31)
    _age(stoptmp, 1)
    L.prune(force=True)
    left = set(os.listdir(L.ledger_dir()))
    check("old-clean.stop.txt" not in left, "old Stop detail deleted")
    check("new-clean.stop.txt" in left, "new Stop detail kept")
    check("x.stop.txt.tmp.4242" not in left, "a crashed Stop detail tmp is swept like a ledger tmp")
    check("keep.json" in left, "the ledger itself is untouched")


def case_prune_odds():
    new_home()
    L.save("old-clean", ledger(entry(dependents=[], none_reason="Nothing depends on this test canary key")))
    _age(L.ledger_path("old-clean"), 31)

    class NeverZero:
        def randrange(self, n):
            return 1
    L.prune(rng=NeverZero())
    check(os.path.exists(L.ledger_path("old-clean")), "1-in-50 roll lost: nothing pruned")


def case_repair():
    new_home()
    L.save("good", ledger(entry()))
    code, _msg = L.repair("good")
    eq(code, 2, "repair refuses a valid ledger")
    _write_raw("bad", b"{bad")
    code, msg = L.repair("bad")
    eq(code, 0, "repair of corrupt")
    moved = [n for n in os.listdir(L.ledger_dir()) if n.startswith("bad.json.corrupt-")]
    eq(len(moved), 1, "renamed")
    check(moved[0][len("bad.json.corrupt-"):].endswith("Z"), "UTC stamp")
    eq(_mode(os.path.join(L.ledger_dir(), moved[0])), 0o600, "0600")
    eq(L.load("bad"), (None, None), "gone")
    code, _ = L.repair("absent")
    eq(code, 2, "nothing to repair")


# ---------------------------------------------------------------------------
# T7: home and test mode (H-3, R4-H3, §18 R4-2)
# ---------------------------------------------------------------------------

def case_test_mode_rule():
    home = tempfile.mkdtemp(prefix="ci-tm-")
    _TMP_ROOTS.append(home)
    gov = os.path.join(home, ".claude", "scripts", "governance")
    os.makedirs(gov)
    inst = os.path.join(gov, "impact_ledger.py")
    open(inst, "w").close()
    eq(L.compute_test_mode(inst, home), False, "installed path: not test mode")
    other = os.path.join(home, "src")
    os.makedirs(other)
    src = os.path.join(other, "impact_ledger.py")
    open(src, "w").close()
    eq(L.compute_test_mode(src, home), True, "source copy: test mode")
    # R4-2: abspath inside installed dir via a symlinked dir, realpath outside -> NOT test mode
    home2 = tempfile.mkdtemp(prefix="ci-tm2-")
    _TMP_ROOTS.append(home2)
    os.makedirs(os.path.join(home2, ".claude", "scripts"))
    os.symlink(other, os.path.join(home2, ".claude", "scripts", "governance"))
    via = os.path.join(home2, ".claude", "scripts", "governance", "impact_ledger.py")
    eq(L.compute_test_mode(via, home2), False, "abspath installed, realpath elsewhere")
    # and the reverse: a symlink outside pointing at the installed file -> NOT test mode
    link = os.path.join(other, "link_ledger.py")
    os.symlink(inst, link)
    eq(L.compute_test_mode(link, home), False, "realpath installed")


def case_test_home_env_only_in_test_mode():
    fake = tempfile.mkdtemp(prefix="ci-th-")
    _TMP_ROOTS.append(fake)
    eq(L.resolve_home(test_mode=True, env={"CHANGE_IMPACT_TEST_HOME": fake}), fake, "test mode honours")
    check(L.resolve_home(test_mode=False, env={"CHANGE_IMPACT_TEST_HOME": fake}) != fake, "installed ignores")
    env_home = L.resolve_home(test_mode=False, env={"HOME": fake})
    check(env_home != fake, "$HOME never read")
    eq(env_home, pw_home(), "pw home")


CASES_T7 = [
    ("pattern_good", case_pattern_good),
    ("pattern_bad", case_pattern_bad),
    ("pattern_literal_prefix_rule", case_pattern_literal_prefix_rule),
    ("kinds_match_spec", case_kinds_match_spec),
    ("kinds_cover_classifier_targets", case_kinds_cover_classifier_targets),
    ("entry_good", case_entry_good),
    ("entry_targets_count", case_entry_targets_count),
    ("entry_target_not_lowercase", case_entry_target_not_lowercase),
    ("entry_change_description_len", case_entry_change_description_len),
    ("entry_search_commands", case_entry_search_commands),
    ("entry_search_summary", case_entry_search_summary),
    ("entry_dependents_xor_none_reason", case_entry_dependents_xor_none_reason),
    ("entry_dep_name_impact", case_entry_dep_name_impact),
    ("entry_action_state", case_entry_action_state),
    ("entry_verified", case_entry_verified),
    ("entry_verified_trivial_command", case_entry_verified_trivial_command),
    ("entry_accepted_quote", case_entry_accepted_quote),
    ("entry_carried_forward_notes", case_entry_carried_forward_notes),
    ("entry_placeholders", case_entry_placeholders),
    ("entry_search_type_l1", case_entry_search_type_l1),
    ("entry_created_at_future_rejected", case_entry_created_at_future_rejected),
    ("entry_status_and_abandoned", case_entry_status_and_abandoned),
    ("entry_history_required", case_entry_history_required),
    ("ledger_key", case_ledger_key),
    ("norm", case_norm),
    ("mask_secrets_rules", case_mask_secrets_rules),
    ("read_nofollow_reasons", case_read_nofollow_reasons),
    ("mask_obj_keeps_json_valid", case_mask_obj_keeps_json_valid),
    ("trivial_verify", case_trivial_verify),
    ("is_ledger_cli_command", case_is_ledger_cli_command),
    ("save_load_roundtrip_modes", case_save_load_roundtrip_modes),
    ("save_restores_dir_mode", case_save_restores_dir_mode),
    ("load_absent", case_load_absent),
    ("load_corrupt_json", case_load_corrupt_json),
    ("load_wrong_schema", case_load_wrong_schema),
    ("load_oversize", case_load_oversize),
    ("load_too_many_entries", case_load_too_many_entries),
    ("load_symlinked_ledger_is_corrupt", case_load_symlinked_ledger_is_corrupt),
    ("load_symlinked_dir_is_corrupt", case_load_symlinked_dir_is_corrupt),
    ("load_wrong_dir_mode_is_corrupt", case_load_wrong_dir_mode_is_corrupt),
    ("load_fifo_is_corrupt_fast", case_load_fifo_is_corrupt_fast),
    ("load_never_raises_on_directory", case_load_never_raises_on_directory),
    ("save_refuses_oversize", case_save_refuses_oversize),
    ("lock_contention_times_out", case_lock_contention_times_out),
    ("covered_basic", case_covered_basic),
    ("covered_wildcard", case_covered_wildcard),
    ("covered_expired", case_covered_expired),
    ("covered_closed_abandoned_invalid", case_covered_closed_abandoned_invalid),
    ("covered_by_second_entry", case_covered_by_second_entry),
    ("prune", case_prune),
    ("prune_stop_detail", case_prune_stop_detail),
    ("prune_odds", case_prune_odds),
    ("repair", case_repair),
    ("test_mode_rule", case_test_mode_rule),
    ("test_home_env_only_in_test_mode", case_test_home_env_only_in_test_mode),
]

# ---------------------------------------------------------------------------
# T8: CLI (§4) — every subcommand and exit code
# ---------------------------------------------------------------------------

SESSION = "11111111-2222-4333-8444-555555555555"
GOOD_ADD = ["add", "--session", SESSION, "--target", "docker:local:smoke-a",
            "--change", "Stop the smoke-a container for the canary test",
            "--searched", "docker network inspect bridge",
            "--search-summary", "Nothing on the bridge network references smoke-a at all"]


def cli_home():
    h = new_home()
    return h


def add_fix(home, *extra):
    r = run_cli(home, *(GOOD_ADD + ["--dep", "smoke dashboard :: loses its data source :: fix"] + list(extra)))
    eq(r.returncode, 0, "add rc (%s %s)" % (r.stdout, r.stderr))
    return r


def ledger_now(key=SESSION):
    lg, err = L.load(key)
    eq(err, None, "ledger loads")
    return lg


def case_cli_add_fix():
    home = cli_home()
    r = add_fix(home)
    check(r.stdout.startswith("E1 added to "), r.stdout)
    check("Covers: docker:local:smoke-a" in r.stdout and "Retry the original call now." in r.stdout, r.stdout)
    e = ledger_now()["entries"][0]
    eq((e["id"], e["status"], e["dependents"][0]["state"], e["dependents"][0]["action"]),
       ("E1", "open", "planned", "fix"), "entry shape")
    eq(e["dependents"][0]["history"][0]["to"], "planned", "history")
    eq(e["applications"], [], "applications")
    eq(L.validate_entry(e), [], "valid")


def case_cli_add_none_reason_and_second_entry():
    home = cli_home()
    r = run_cli(home, *(GOOD_ADD + ["--none-reason", "The container is a throwaway canary nobody uses"]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    add_fix(home)
    eq([e["id"] for e in ledger_now()["entries"]], ["E1", "E2"], "ids")


def case_cli_add_both_or_neither():
    home = cli_home()
    r = run_cli(home, *(GOOD_ADD + ["--dep", "a thing :: breaks badly now :: fix", "--none-reason", "x" * 40]))
    eq(r.returncode, 2, "both")
    r = run_cli(home, *GOOD_ADD)
    eq(r.returncode, 2, "neither")
    check("INVALID:" in r.stdout, r.stdout)


def case_cli_add_invalid_lines():
    home = cli_home()
    args = list(GOOD_ADD)
    args[args.index("--change") + 1] = "too short"
    r = run_cli(home, *(args + ["--dep", "x :: y :: fix"]))
    eq(r.returncode, 2, "invalid")
    lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
    check(len(lines) >= 2 and all(ln.startswith("INVALID:") for ln in lines), r.stdout)
    eq(L.load(SESSION), (None, None), "nothing written")


def case_cli_add_placeholder_rejected():
    home = cli_home()
    args = list(GOOD_ADD)
    args[args.index("--change") + 1] = "<what you are changing and why>"
    r = run_cli(home, *(args + ["--dep", "<dependent> :: <impact> :: fix"]))
    eq(r.returncode, 2, "placeholder")
    check("placeholder" in r.stdout, r.stdout)


def case_cli_add_search_type_rejected():
    home = cli_home()
    args = list(GOOD_ADD)
    args[args.index("--searched") + 1] = "echo looked everywhere"
    r = run_cli(home, *(args + ["--dep", "smoke dashboard :: loses its data source :: fix"]))
    eq(r.returncode, 2, "L-1")
    check("search-type" in r.stdout, r.stdout)


def _legacy_accept_value() -> str:
    """The accept action name that ledgers written before 0.3.4 carry. Built at runtime so the
    former name appears in no source file; the module knows it only by its sha256 digest."""
    v = "accepted_by_" + bytes.fromhex("6d617263").decode("ascii")
    eq(hashlib.sha256(v.encode("utf-8")).hexdigest(), L.LEGACY_ACCEPT_ACTION_SHA256,
       "the runtime-built legacy value matches the stored digest")
    return v


def _legacy_accepted_ledger():
    old = dep(action=_legacy_accept_value(), state="accepted", acceptance_quote="leave staging broken until Friday")
    return ledger(entry(targets=["docker:local:smoke-a"], dependents=[old]), key=SESSION)


def case_legacy_accept_name_is_only_a_digest():
    v = _legacy_accept_value()
    with open(LEDGER_PY, encoding="utf-8") as fh:
        src = fh.read()
    check(v not in src, "impact_ledger.py must not spell the legacy accept action")
    check(L.LEGACY_ACCEPT_ACTION_SHA256 in src and not hasattr(L, "LEGACY_ACCEPT_ACTION"),
          "the legacy name is held only as a digest")


def case_legacy_accept_action_still_reads():
    """Ledgers written before 0.3.4 use the former accept name: they still load and validate."""
    home = new_home()
    v = _legacy_accept_value()
    old = dep(action=v, state="accepted", acceptance_quote="leave staging broken until Friday")
    eq(L.validate_entry(entry(dependents=[old])), [], "legacy accept action validates")
    eq(L.canonical_action(v), "accepted_by_operator", "legacy name maps to the new one")
    L.save(SESSION, _legacy_accepted_ledger())
    lg, err = L.load(SESSION)
    eq(err, None, "a legacy ledger loads")
    eq(L.validate_entry(lg["entries"][0]), [], "the loaded legacy entry validates")
    r = run_cli(home, "check", "--session", SESSION, "--target", "docker:local:smoke-a")
    eq(r.returncode, 0, r.stdout)
    check("covered by E1" in r.stdout, r.stdout)


def case_legacy_accept_name_near_misses_are_rejected():
    """Only the exact legacy name maps: case and whitespace variants of it (built at runtime from
    the digest's preimage) are unknown actions, so the reader never normalises before hashing."""
    new_home()
    v = _legacy_accept_value()
    head, tail = v[:len("accepted_by_")], v[len("accepted_by_"):]
    variants = [v.upper(), head + tail.upper(), head + tail.capitalize(), v.title(), head + tail[:-1] + tail[-1].upper(),
                v + " ", " " + v, v + "\n", "\t" + v, v + "\t", head + " " + tail, v + "\u00a0", " %s " % v.upper()]
    check(len(set(variants)) == len(variants) and v not in variants, "variants are distinct near misses")
    for x in variants:
        check(not L.is_legacy_accept_action(x), "near miss %r is not the legacy name" % x)
        eq(L.canonical_action(x), x, "near miss %r is not mapped" % x)
        bad = dep(action=x, state="accepted", acceptance_quote="leave staging broken until Friday")
        problems_contain(L.validate_entry(entry(dependents=[bad])), "action must be fix, accepted_by_operator")


def case_legacy_accept_action_is_rewritten_on_the_next_write():
    home = new_home()
    L.save(SESSION, _legacy_accepted_ledger())
    r = run_cli(home, "update", "--session", SESSION, "--entry", "E1",
                "--add-dep", "second consumer :: loses one nightly run :: fix")
    eq(r.returncode, 0, r.stdout + r.stderr)
    d = ledger_now()["entries"][0]["dependents"][0]
    eq((d["action"], d["state"]), ("accepted_by_operator", "accepted"), "stored under the new name")
    with open(L.ledger_path(SESSION), encoding="utf-8") as fh:
        check(_legacy_accept_value() not in fh.read(), "no write keeps the legacy name")


def case_new_accept_action_validates():
    new_home()
    ok = dep(action="accepted_by_operator", state="accepted", acceptance_quote="leave staging broken until Friday")
    eq(L.validate_entry(entry(dependents=[ok])), [], "accepted_by_operator validates")


def case_other_accept_action_is_rejected():
    home = new_home()
    other = "accepted_by_" + secrets.token_hex(4)
    bad = dep(action=other, state="accepted", acceptance_quote="leave staging broken until Friday")
    problems_contain(L.validate_entry(entry(dependents=[bad])), "action must be fix, accepted_by_operator")
    eq(L.canonical_action(other), other, "an unknown action is not mapped")
    r = run_cli(home, *(GOOD_ADD + ["--dep", "staging box :: stays broken until Friday :: %s :: "
                                    "leave staging broken until Friday" % other]))
    eq(r.returncode, 2, r.stdout)
    eq(L.load(SESSION), (None, None), "nothing written")


def case_cli_offers_only_the_new_accept_action():
    home = cli_home()
    r = run_cli(home, "update", "--help")
    eq(r.returncode, 0, r.stderr)
    check("accepted_by_operator" in r.stdout, r.stdout)
    eq(sorted(set(re.findall(r"accepted_by_\w+", r.stdout))), ["accepted_by_operator"], "one accept action offered")


def _stored_dep(n=1):
    return ledger_now()["entries"][0]["dependents"][n - 1]


def _ledger_text():
    with open(L.ledger_path(SESSION), encoding="utf-8") as fh:
        return fh.read()


def case_cli_legacy_accept_name_is_normalised():
    """The CLI takes the pre-0.3.4 accept name (known by digest) in --dep and --action and stores
    ACCEPT_ACTION; the verbatim quote is still required."""
    home = cli_home()
    v = _legacy_accept_value()
    r = run_cli(home, *(GOOD_ADD + ["--dep", "staging box :: stays broken until Friday :: %s" % v]))
    eq(r.returncode, 2, "the legacy name still needs the quote (%s)" % r.stdout)
    eq(L.load(SESSION), (None, None), "nothing written")
    r = run_cli(home, *(GOOD_ADD + ["--dep", "staging box :: stays broken until Friday :: %s :: "
                                    "leave staging broken until Friday" % v]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    d = _stored_dep()
    eq((d["action"], d["state"], d["acceptance_quote"]),
       ("accepted_by_operator", "accepted", "leave staging broken until Friday"), "stored under the canonical name")
    check(v not in _ledger_text(), "the legacy name is never written")
    r = run_cli(home, "update", "--session", SESSION, "--entry", "E1", "--add-dep",
                "smoke dashboard :: loses its data source :: fix")
    eq(r.returncode, 0, r.stdout + r.stderr)
    base = ["update", "--session", SESSION, "--entry", "E1", "--dep", "2", "--action", v]
    r = run_cli(home, *base)
    eq(r.returncode, 2, "--action with the legacy name needs --quote")
    eq(_stored_dep(2)["state"], "planned", "unchanged")
    r = run_cli(home, *(base + ["--quote", "fine, leave the dashboard broken"]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    d = _stored_dep(2)
    eq((d["action"], d["state"], d["acceptance_quote"]),
       ("accepted_by_operator", "accepted", "fine, leave the dashboard broken"), "--action stored canonical")
    check(v not in _ledger_text(), "the legacy name is never written")


ALIAS = "signed_off_by_lead"


def _ledger_copy(estate):
    """impact_ledger.py copied to a temp dir with ``estate`` as its estate.json (None: no file).
    Returns the path of the copy; the CLI runs in test mode there (outside ~/.claude)."""
    d = tempfile.mkdtemp(prefix="ci-ledger-estate-")
    _TMP_ROOTS.append(d)
    shutil.copy(LEDGER_PY, os.path.join(d, "impact_ledger.py"))
    if estate is not None:
        with open(os.path.join(d, "estate.json"), "w", encoding="utf-8") as fh:
            json.dump(estate, fh)
    return os.path.join(d, "impact_ledger.py")


def run_copy(path, home, *args):
    env = {"PATH": "/usr/bin:/bin", "CHANGE_IMPACT_TEST_HOME": home}
    return subprocess.run([PY, "-I", path] + list(args), capture_output=True, text=True, env=env, timeout=30, cwd="/")


def case_accept_alias_from_estate():
    """An alias listed in estate.json accept_action_aliases is the accept action: stored as
    ACCEPT_ACTION, and only with the operator's verbatim quote."""
    home = cli_home()
    cli = _ledger_copy({"accept_action_aliases": [ALIAS]})
    r = run_copy(cli, home, *(GOOD_ADD + ["--dep", "staging box :: stays broken until Friday :: %s" % ALIAS]))
    eq(r.returncode, 2, "the alias needs the quote (%s)" % r.stdout)
    check("verbatim quote" in r.stdout, r.stdout)
    eq(L.load(SESSION), (None, None), "nothing written")
    r = run_copy(cli, home, *(GOOD_ADD + ["--dep", "staging box :: stays broken until Friday :: %s :: "
                                          "leave staging broken until Friday" % ALIAS]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    d = _stored_dep()
    eq((d["action"], d["state"], d["acceptance_quote"]),
       ("accepted_by_operator", "accepted", "leave staging broken until Friday"), "stored under the canonical name")
    r = run_copy(cli, home, "update", "--session", SESSION, "--entry", "E1", "--add-dep",
                 "smoke dashboard :: loses its data source :: fix")
    eq(r.returncode, 0, r.stdout + r.stderr)
    base = ["update", "--session", SESSION, "--entry", "E1", "--dep", "2", "--action", ALIAS]
    r = run_copy(cli, home, *base)
    eq(r.returncode, 2, "--action with the alias needs --quote")
    eq(_stored_dep(2)["state"], "planned", "unchanged")
    r = run_copy(cli, home, *(base + ["--quote", "fine, leave the dashboard broken"]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    eq((_stored_dep(2)["action"], _stored_dep(2)["state"]), ("accepted_by_operator", "accepted"), "canonical")
    check(ALIAS not in _ledger_text(), "the alias is never written")
    r = run_copy(cli, home, "update", "--help")
    eq(sorted(set(re.findall(r"accepted_by_\w+", r.stdout))), ["accepted_by_operator"], "help offers the canonical name")
    check(ALIAS not in r.stdout, "help does not list the alias")


def case_accept_alias_cannot_stand_in_for_fix_or_carried_forward():
    """Aliases naming another action (or a state) are dropped: fix and carried_forward keep
    their own meaning and rules."""
    home = cli_home()
    cli = _ledger_copy({"accept_action_aliases": ["fix", "carried_forward", "FIX", "Carried_Forward", "planned",
                                                  "verified", "accepted", "accepted_by_operator", ALIAS]})
    eq(L._clean_accept_aliases(["fix", "carried_forward", "FIX", "Carried_Forward", "planned", "verified",
                                "accepted", "accepted_by_operator", ALIAS]), (ALIAS,), "only the real alias stays")
    r = run_copy(cli, home, *(GOOD_ADD + ["--dep", "fixit :: misses one run :: fix :: leave it broken"]))
    eq(r.returncode, 2, "fix still takes no 4th field (%s)" % r.stdout)
    r = run_copy(cli, home, *(GOOD_ADD + ["--dep", "fixit :: misses one run :: FIX :: leave it broken"]))
    eq(r.returncode, 2, "FIX is not an accept alias")
    r = run_copy(cli, home, *(GOOD_ADD + ["--dep", "fixit :: misses one run :: carried_forward :: leave it broken"]))
    eq(r.returncode, 2, "carried_forward still needs a real note")
    eq(L.load(SESSION), (None, None), "nothing written")
    r = run_copy(cli, home, *(GOOD_ADD + ["--dep", "fixit :: misses one run :: fix"]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    eq((_stored_dep()["action"], _stored_dep()["state"]), ("fix", "planned"), "fix stays fix")
    make_note(home, "Projects/Example Project/n.md", "- [ ] fixit follow-up\n")
    r = run_copy(cli, home, "update", "--session", SESSION, "--entry", "E1", "--dep", "1",
                 "--action", "carried_forward", "--note", "Projects/Example Project/n.md")
    eq(r.returncode, 0, r.stdout + r.stderr)
    eq((_stored_dep()["action"], _stored_dep()["state"]), ("carried_forward", "carried_forward"), "carried stays")
    r = run_copy(cli, home, "update", "--session", SESSION, "--entry", "E1", "--dep", "1",
                 "--action", "fix", "--quote", "leave it broken")
    eq(r.returncode, 0, r.stdout + r.stderr)
    eq((_stored_dep()["action"], _stored_dep()["state"], _stored_dep()["acceptance_quote"]),
       ("fix", "planned", None), "--action fix is not turned into an accept by a listed 'fix'")


def case_accept_alias_unset_or_malformed_is_refused():
    home = cli_home()
    spec = "staging box :: stays broken until Friday :: %s :: leave staging broken until Friday" % ALIAS
    for estate in (None, {}, {"accept_action_aliases": ALIAS}, {"accept_action_aliases": {ALIAS: True}},
                   {"accept_action_aliases": [5, "", "bad name", ALIAS + "\n", ALIAS.upper()]}):
        r = run_copy(_ledger_copy(estate), home, *(GOOD_ADD + ["--dep", spec]))
        eq(r.returncode, 2, "alias refused with estate %r (%s)" % (estate, r.stdout))
        check("ACTION must be fix, accepted_by_operator or carried_forward" in r.stdout, r.stdout)
        eq(L.load(SESSION), (None, None), "nothing written")
    r = run_copy(_ledger_copy({"accept_action_aliases": [5, "", "bad name", ALIAS]}), home, *(GOOD_ADD + ["--dep", spec]))
    eq(r.returncode, 0, "the well-formed entry of a partly bad list still applies (%s)" % r.stdout)
    eq(L.ACCEPT_ACTION_ALIASES, (), "the shipped ledger has no aliases")


def case_cli_add_accepted_and_carried():
    home = cli_home()
    r = run_cli(home, *(GOOD_ADD + ["--dep", "staging box :: stays broken until Friday :: accepted_by_operator"]))
    eq(r.returncode, 2, "accepted needs a quote")
    r = run_cli(home, *(GOOD_ADD + ["--dep", "staging box :: stays broken until Friday :: accepted_by_operator :: "
                                    "leave staging broken until Friday"]))
    eq(r.returncode, 0, r.stdout)
    d = ledger_now()["entries"][0]["dependents"][0]
    eq((d["state"], d["acceptance_quote"]), ("accepted", "leave staging broken until Friday"), "accepted")
    make_note(home, "Projects/Example Project/n.md", "- [ ] canary consumer follow-up\n")
    make_note(home, "Projects/Example Project/nobox.md", "canary consumer follow-up\n")
    r = run_cli(home, *(GOOD_ADD + ["--dep", "canary consumer :: misses one run :: carried_forward :: "
                                    "Projects/Example Project/nobox.md"]))
    eq(r.returncode, 2, "M-5 unchecked box required")
    r = run_cli(home, *(GOOD_ADD + ["--dep", "canary consumer :: misses one run :: carried_forward :: "
                                    "Projects/Example Project/n.md"]))
    eq(r.returncode, 0, r.stdout)
    r = run_cli(home, *(GOOD_ADD + ["--dep", "fixit :: misses one run :: fix :: extra"]))
    eq(r.returncode, 2, "fix takes no 4th field")


def case_cli_add_lowercases_targets():
    home = cli_home()
    args = list(GOOD_ADD)
    args[args.index("--target") + 1] = "docker:local:Smoke-A"
    r = run_cli(home, *(args + ["--dep", "smoke dashboard :: loses its data source :: fix"]))
    eq(r.returncode, 0, r.stdout)
    eq(ledger_now()["entries"][0]["targets"], ["docker:local:smoke-a"], "lower-cased")


def case_cli_bad_session_key():
    home = cli_home()
    args = list(GOOD_ADD)
    args[args.index("--session") + 1] = "../escape"
    r = run_cli(home, *(args + ["--dep", "smoke dashboard :: loses its data source :: fix"]))
    eq(r.returncode, 2, "bad key")


def case_cli_corrupt_exit_3():
    home = cli_home()
    _write_raw(SESSION, b"{broken")
    for args in (GOOD_ADD + ["--dep", "smoke dashboard :: loses its data source :: fix"],
                 ["list", "--session", SESSION], ["check", "--session", SESSION, "--target", "docker:local:x"],
                 ["update", "--session", SESSION, "--entry", "E1", "--add-target", "docker:local:zzz"],
                 ["close", "--session", SESSION, "--entry", "E1"]):
        r = run_cli(home, *args)
        eq(r.returncode, 3, "corrupt rc for %s" % args[0])
        check("repair --session %s" % SESSION in r.stdout, r.stdout)


def case_cli_lock_timeout_exit_4():
    home = cli_home()
    p = hold_lock(L.lock_path(SESSION), 10)
    try:
        t = time.time()
        r = run_cli(home, *(GOOD_ADD + ["--dep", "smoke dashboard :: loses its data source :: fix"]))
        eq(r.returncode, 4, r.stdout + r.stderr)
        check(4.5 <= time.time() - t < 9, "5 s CLI timeout")
    finally:
        p.kill()
        p.wait()


def case_cli_internal_error_exit_1():
    home = cli_home()
    state = os.path.join(home, ".claude", "state")
    os.makedirs(state)
    os.chmod(state, 0o500)
    try:
        r = run_cli(home, *(GOOD_ADD + ["--dep", "smoke dashboard :: loses its data source :: fix"]))
        eq(r.returncode, 1, r.stdout + r.stderr)
    finally:
        os.chmod(state, 0o700)


def case_cli_update_verified():
    home = cli_home()
    add_fix(home)
    base = ["update", "--session", SESSION, "--entry", "E1", "--dep", "1", "--state", "verified"]
    r = run_cli(home, *(base + ["--verify-cmd", "echo looks fine", "--evidence", "looks fine to me, honest"]))
    eq(r.returncode, 2, "trivial verify")
    check("trivial" in r.stdout, r.stdout)
    r = run_cli(home, *(base + ["--verify-cmd", "docker ps --filter name=smoke"]))
    eq(r.returncode, 2, "missing evidence")
    ev = "CONTAINER ID   IMAGE   smoke-a   Up 3 minutes"
    r = run_cli(home, *(base + ["--verify-cmd", "docker ps --filter name=smoke", "--evidence", ev]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    d = ledger_now()["entries"][0]["dependents"][0]
    eq(d["state"], "verified", "state")
    eq(d["verification"]["evidence_sha256"], hashlib.sha256(ev.encode()).hexdigest(), "sha")
    eq([h["to"] for h in d["history"]], ["planned", "verified"], "history appended")
    r = run_cli(home, "update", "--session", SESSION, "--entry", "E1", "--dep", "1", "--state", "planned")
    eq(r.returncode, 0, r.stdout)
    d = ledger_now()["entries"][0]["dependents"][0]
    eq((d["state"], d["verification"]), ("planned", None), "back to planned")


def case_cli_update_actions():
    home = cli_home()
    add_fix(home)
    base = ["update", "--session", SESSION, "--entry", "E1", "--dep", "1"]
    r = run_cli(home, *(base + ["--action", "accepted_by_operator"]))
    eq(r.returncode, 2, "quote required")
    r = run_cli(home, *(base + ["--action", "accepted_by_operator", "--quote", "fine, leave the dashboard broken"]))
    eq(r.returncode, 0, r.stdout)
    eq(ledger_now()["entries"][0]["dependents"][0]["state"], "accepted", "accepted")
    make_note(home, "Projects/Example Project/c.md", "- [ ] smoke dashboard rewire\n")
    r = run_cli(home, *(base + ["--action", "carried_forward", "--note", "Projects/Example Project/c.md"]))
    eq(r.returncode, 0, r.stdout)
    d = ledger_now()["entries"][0]["dependents"][0]
    eq((d["state"], d["acceptance_quote"]), ("carried_forward", None), "carried, quote cleared")
    r = run_cli(home, *(base + ["--action", "fix"]))
    eq(r.returncode, 0, r.stdout)
    d = ledger_now()["entries"][0]["dependents"][0]
    eq((d["action"], d["state"], d["obsidian_note"]), ("fix", "planned", None), "back to fix")
    eq([h["to"] for h in d["history"]], ["planned", "accepted", "carried_forward", "planned"], "history")


def case_cli_update_add_dep_target_none_reason():
    home = cli_home()
    add_fix(home)
    base = ["update", "--session", SESSION, "--entry", "E1"]
    r = run_cli(home, *(base + ["--add-dep", "second consumer :: loses metrics feed :: fix",
                                "--add-target", "docker:local:smoke-b"]))
    eq(r.returncode, 0, r.stdout)
    e = ledger_now()["entries"][0]
    eq([d["n"] for d in e["dependents"]], [1, 2], "dep added")
    eq(e["targets"], ["docker:local:smoke-a", "docker:local:smoke-b"], "target added")
    r = run_cli(home, *(base + ["--none-reason", "Nothing depends on this canary container at all"]))
    eq(r.returncode, 2, "none-reason with dependents")
    r = run_cli(home, *(base + ["--add-target", "docker:srv4:*"]))
    eq(r.returncode, 2, "bad pattern")
    r = run_cli(home, "update", "--session", SESSION, "--entry", "E9", "--add-target", "docker:local:zzz")
    eq(r.returncode, 2, "no such entry")


def case_cli_update_closed_entry_refused():
    home = cli_home()
    run_cli(home, *(GOOD_ADD + ["--none-reason", "The container is a throwaway canary nobody uses"]))
    eq(run_cli(home, "close", "--session", SESSION, "--entry", "E1").returncode, 0, "close")
    r = run_cli(home, "update", "--session", SESSION, "--entry", "E1", "--add-target", "docker:local:zzz")
    eq(r.returncode, 2, "closed entries are read-only")


def case_cli_update_closed_entry_reverify():
    """2026-10-06: an already-verified dependent of a closed entry can be re-evidenced; nothing else can."""
    home = cli_home()
    add_fix(home)
    base = ["update", "--session", SESSION, "--entry", "E1", "--dep", "1"]
    ev1 = "CONTAINER ID   IMAGE   smoke-a   Exited (0)"
    ev2 = "smoke-a   Exited (0) 3 minutes ago   canary"
    r = run_cli(home, *(base + ["--state", "verified", "--verify-cmd", "docker ps -a --filter name=smoke",
                                "--evidence", ev1]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    eq(run_cli(home, "close", "--session", SESSION, "--entry", "E1").returncode, 0, "close")
    r = run_cli(home, *(base + ["--state", "verified", "--verify-cmd", "docker ps -a --filter name=smoke-a",
                                "--evidence", ev2]))
    eq(r.returncode, 0, r.stdout + r.stderr)
    e = ledger_now()["entries"][0]
    eq(e["status"], "closed", "stays closed")
    d = e["dependents"][0]
    eq((d["state"], d["verification"]["evidence"]), ("verified", ev2), "evidence replaced")
    eq([h["to"] for h in d["history"]][-2:], ["verified", "verified"], "re-evidence is in the history")
    for extra, why in ((["--action", "fix"], "no state change on a closed entry"),
                       (["--state", "planned"], "no un-verify on a closed entry"),
                       (["--state", "verified", "--verify-cmd", "docker ps -a", "--evidence", ev1,
                         "--add-target", "docker:local:zzz"], "no target change with a re-verify")):
        r = run_cli(home, *(base + extra))
        eq(r.returncode, 2, why)


def case_cli_list_formats():
    home = cli_home()
    add_fix(home)
    r = run_cli(home, "list", "--session", SESSION)
    eq(r.returncode, 0, r.stderr)
    check("E1" in r.stdout and "smoke dashboard" in r.stdout and "planned" in r.stdout, r.stdout)
    r = run_cli(home, "list", "--session", SESSION, "--format", "json")
    obj = json.loads(r.stdout)
    eq(obj["entries"][0]["id"], "E1", "json")
    r = run_cli(home, "list", "--session", SESSION, "--format", "md")
    lines = r.stdout.splitlines()
    hdr = next(ln for ln in lines if ln.startswith("| #"))
    eq([c.strip() for c in hdr.strip("|").split("|")],
       ["#", "Dependent", "Host", "Impact", "Action", "Verification", "State"], "md columns")
    check(any("smoke dashboard" in ln and "| local |" in ln and "planned" in ln for ln in lines), r.stdout)
    r = run_cli(home, "list", "--session", "absent-session")
    eq(r.returncode, 0, "absent session lists nothing")


def case_cli_list_all_sessions_open_only():
    home = cli_home()
    add_fix(home)
    other = list(GOOD_ADD)
    other[other.index("--session") + 1] = "other-session"
    run_cli(home, *(other + ["--none-reason", "The container is a throwaway canary nobody uses"]))
    eq(run_cli(home, "close", "--session", "other-session", "--entry", "E1").returncode, 0, "close other")
    _write_raw("broken-session", b"{x")
    r = run_cli(home, "list", "--all-sessions", "--open-only")
    eq(r.returncode, 0, r.stderr)
    check(SESSION in r.stdout, "open session listed")
    check("other-session" not in r.stdout, "closed-only session hidden with --open-only")
    check("broken-session" in r.stdout and "unreadable" in r.stdout, "corrupt reported")
    r = run_cli(home, "list", "--all-sessions")
    check("other-session" in r.stdout, "all entries without --open-only")


def case_cli_close():
    home = cli_home()
    add_fix(home)
    r = run_cli(home, "close", "--session", SESSION, "--entry", "E1")
    eq(r.returncode, 2, "planned dependent blocks close")
    ev = "CONTAINER ID   IMAGE   smoke-a   Exited (0)"
    run_cli(home, "update", "--session", SESSION, "--entry", "E1", "--dep", "1", "--state", "verified",
            "--verify-cmd", "docker ps -a --filter name=smoke", "--evidence", ev)
    r = run_cli(home, "close", "--session", SESSION, "--entry", "E1")
    eq(r.returncode, 0, r.stdout)
    e = ledger_now()["entries"][0]
    eq(e["status"], "closed", "closed")
    check(L.parse_iso(e["closed_at"]) is not None, "closed_at")


def case_cli_close_abandoned():
    home = cli_home()
    add_fix(home)
    r = run_cli(home, "close", "--session", SESSION, "--entry", "E1", "--abandoned", "too short")
    eq(r.returncode, 2, "short reason")
    lg = ledger_now()
    lg["entries"][0]["applications"] = [{"ts": iso(now_dt()), "tool": "Bash", "trigger_id": "H-DOCKER",
                                         "target": "docker:local:smoke-a", "input_sha256": "0" * 64}]
    L.save(SESSION, lg)
    r = run_cli(home, "close", "--session", SESSION, "--entry", "E1", "--abandoned",
                "Plan changed; the container stays up after all")
    eq(r.returncode, 2, "applications block abandonment")
    lg["entries"][0]["applications"] = []
    L.save(SESSION, lg)
    r = run_cli(home, "close", "--session", SESSION, "--entry", "E1", "--abandoned",
                "Plan changed; the container stays up after all")
    eq(r.returncode, 0, r.stdout)
    e = ledger_now()["entries"][0]
    eq((e["status"], e["close_reason"]), ("abandoned", "Plan changed; the container stays up after all"), "abandoned")


def _shadow_row(home, **row):
    d = os.path.join(home, ".claude", "state", "change-impact-shadow")
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    p = os.path.join(d, now_dt().strftime("%Y-%m-%d") + ".jsonl")
    with open(p, "a") as fh:
        fh.write(json.dumps(row) + "\n")
    os.chmod(p, 0o600)


def case_cli_close_abandoned_shadow_cross_check():
    home = cli_home()
    add_fix(home)
    _shadow_row(home, ledger_key=SESSION, session_id=SESSION, outcome="allowed_covered",
                ts=iso(now_dt()), target_sha12=[L.sha12("docker:local:smoke-a")],
                target_masked=["docker:local:smoke-a"])
    r = run_cli(home, "close", "--session", SESSION, "--entry", "E1", "--abandoned",
                "Plan changed; the container stays up after all")
    eq(r.returncode, 2, "L-1 shadow cross-check")
    check("allowed_covered" in r.stdout or "applied" in r.stdout, r.stdout)


def case_cli_close_abandoned_rechecks_search():
    home = cli_home()
    add_fix(home)
    lg = ledger_now()
    lg["entries"][0]["dependents_search"]["commands"] = ["echo looked everywhere"]
    L.save(SESSION, lg)
    r = run_cli(home, "close", "--session", SESSION, "--entry", "E1", "--abandoned",
                "Plan changed; the container stays up after all")
    eq(r.returncode, 2, "L-1 search quality at abandonment")


def case_cli_check():
    home = cli_home()
    r = run_cli(home, "check", "--session", SESSION, "--target", "docker:local:smoke-a")
    eq(r.returncode, 5, "no ledger")
    add_fix(home)
    r = run_cli(home, "check", "--session", SESSION, "--target", "docker:local:smoke-a")
    eq(r.returncode, 0, r.stdout)
    check("covered by E1" in r.stdout, r.stdout)
    r = run_cli(home, "check", "--session", SESSION, "--target", "docker:local:other")
    eq(r.returncode, 5, "not covered")
    check("no entry" in r.stdout, r.stdout)


def case_cli_repair():
    home = cli_home()
    add_fix(home)
    eq(run_cli(home, "repair", "--session", SESSION).returncode, 2, "valid ledger refused")
    _write_raw(SESSION, b"{broken")
    r = run_cli(home, "repair", "--session", SESSION)
    eq(r.returncode, 0, r.stdout)
    eq(L.load(SESSION), (None, None), "moved aside")


def case_cli_output_masked():
    home = cli_home()
    tok = _fake_tok()
    pw = "pw" + secrets.token_hex(3)
    args = list(GOOD_ADD)
    args[args.index("--change") + 1] = "Rotate key %s and password=%s for smoke" % (tok, pw)
    r = run_cli(home, *(args + ["--dep", "consumer with token %s :: loses access entirely :: fix" % tok]))
    eq(r.returncode, 0, r.stdout)
    for fmt in ("text", "json", "md"):
        r = run_cli(home, "list", "--session", SESSION, "--format", fmt)
        check(tok not in r.stdout and pw not in r.stdout, "list %s leaks: %s" % (fmt, r.stdout))
    r = run_cli(home, "list", "--all-sessions", "--format", "json")
    check(tok not in r.stdout and pw not in r.stdout, "all-sessions json leaks")
    lg = ledger_now()
    check(tok in lg["entries"][0]["change_description"], "raw text kept in the 0600 ledger")
    r = run_cli(home, *(args + ["--dep", "short :: x :: fix"]))
    eq(r.returncode, 2, "invalid")
    check(tok not in r.stdout and pw not in r.stdout, "INVALID lines masked")


CASES_T8 = [
    ("cli_add_fix", case_cli_add_fix),
    ("cli_add_none_reason_and_second_entry", case_cli_add_none_reason_and_second_entry),
    ("cli_add_both_or_neither", case_cli_add_both_or_neither),
    ("cli_add_invalid_lines", case_cli_add_invalid_lines),
    ("cli_add_placeholder_rejected", case_cli_add_placeholder_rejected),
    ("cli_add_search_type_rejected", case_cli_add_search_type_rejected),
    ("legacy_accept_name_is_only_a_digest", case_legacy_accept_name_is_only_a_digest),
    ("legacy_accept_action_still_reads", case_legacy_accept_action_still_reads),
    ("legacy_accept_name_near_misses_are_rejected", case_legacy_accept_name_near_misses_are_rejected),
    ("legacy_accept_action_is_rewritten_on_the_next_write", case_legacy_accept_action_is_rewritten_on_the_next_write),
    ("new_accept_action_validates", case_new_accept_action_validates),
    ("other_accept_action_is_rejected", case_other_accept_action_is_rejected),
    ("cli_offers_only_the_new_accept_action", case_cli_offers_only_the_new_accept_action),
    ("cli_legacy_accept_name_is_normalised", case_cli_legacy_accept_name_is_normalised),
    ("accept_alias_from_estate", case_accept_alias_from_estate),
    ("accept_alias_cannot_stand_in_for_fix_or_carried_forward",
     case_accept_alias_cannot_stand_in_for_fix_or_carried_forward),
    ("accept_alias_unset_or_malformed_is_refused", case_accept_alias_unset_or_malformed_is_refused),
    ("cli_add_accepted_and_carried", case_cli_add_accepted_and_carried),
    ("cli_add_lowercases_targets", case_cli_add_lowercases_targets),
    ("cli_bad_session_key", case_cli_bad_session_key),
    ("cli_corrupt_exit_3", case_cli_corrupt_exit_3),
    ("cli_lock_timeout_exit_4", case_cli_lock_timeout_exit_4),
    ("cli_internal_error_exit_1", case_cli_internal_error_exit_1),
    ("cli_update_verified", case_cli_update_verified),
    ("cli_update_actions", case_cli_update_actions),
    ("cli_update_add_dep_target_none_reason", case_cli_update_add_dep_target_none_reason),
    ("cli_update_closed_entry_refused", case_cli_update_closed_entry_refused),
    ("cli_update_closed_entry_reverify", case_cli_update_closed_entry_reverify),
    ("cli_list_formats", case_cli_list_formats),
    ("cli_list_all_sessions_open_only", case_cli_list_all_sessions_open_only),
    ("cli_close", case_cli_close),
    ("cli_close_abandoned", case_cli_close_abandoned),
    ("cli_close_abandoned_shadow_cross_check", case_cli_close_abandoned_shadow_cross_check),
    ("cli_close_abandoned_rechecks_search", case_cli_close_abandoned_rechecks_search),
    ("cli_check", case_cli_check),
    ("cli_repair", case_cli_repair),
    ("cli_output_masked", case_cli_output_masked),
]

CASES = list(CASES_T7) + list(CASES_T8)


def _cleanup():
    for r in _TMP_ROOTS:
        shutil.rmtree(r, ignore_errors=True)


if __name__ == "__main__":
    try:
        rc = __import__("_harness").run_cases("test_ledger", CASES)
    finally:
        _cleanup()
    sys.exit(rc)
