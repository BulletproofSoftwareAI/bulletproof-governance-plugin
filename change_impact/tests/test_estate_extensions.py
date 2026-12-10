#!/usr/bin/env python3
"""Operator extension points of the estate catalogue (estate.json beside the classifier):

  cli_wrappers     {command: [destructive subcommands]}: a call of that command with one of
                   those subcommands is H-HTTP (an API change made through a wrapper)
  local_api_ports  [port]: loopback HTTP to these ports is not narrowed to B-HTTP as a local
                   dev/test server; it is judged as a remote API is
  high_risk_files  [path or glob]: an edit or write of a matching file is H-FILE-OPERATOR

Each key defaults to empty, and with the key unset every verdict below is the one the
classifier gave before the key existed. Every case runs a copy of the classifier in a
subprocess, so the estate.json it reads is the one the case wrote (none, or the fixture).

Run: /usr/bin/python3 tests/test_estate_extensions.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _harness import PY, check, eq, main  # noqa: E402

import change_impact_classifier as C  # noqa: E402

REPO = "/Users/alice/Code/x"
ESTATE = {
    "cli_wrappers": {"acme-ctl": ["archive", "pause", "terminate", "delete"]},
    "local_api_ports": [3999],
    "high_risk_files": ["/opt/acme/run.sh", "/opt/acme/hooks/*.sh", "acme/agents.yaml", "/srv/acme/conf/"],
}
_CODE = r"""
import json, sys
sys.path.insert(0, %(dir)r)
import change_impact_classifier as C
C.set_home("/Users/alice")
req = json.load(sys.stdin)
out = {"hits": [], "attrs": {
    "cli_wrappers": {k: sorted(v) for k, v in getattr(C, "CLI_WRAPPERS", {"<missing>": []}).items()},
    "local_api_ports": sorted(getattr(C, "LOCAL_API_PORTS", ["<missing>"])),
    "high_risk_files": list(getattr(C, "HIGH_RISK_FILES", ["<missing>"])),
    "keyword_acme": C.keyword_class("acme-ctl archive agent-7"),
}}
for tool, inp, cwd in req:
    hits = C.classify(tool, inp, cwd)
    out["hits"].append([[h.level, h.trigger_id, sorted(h.targets)] for h in hits])
print(json.dumps(out))
"""
_CACHE = {}


def _run(estate, calls):
    """(hits per call, module attrs) from a classifier copy reading `estate` as its
    estate.json (None: no estate.json at all)."""
    key = json.dumps([estate, calls], sort_keys=True)
    if key in _CACHE:
        return _CACHE[key]
    d = tempfile.mkdtemp(prefix="ci-estate-ext-")
    try:
        shutil.copy(C.__file__, os.path.join(d, "change_impact_classifier.py"))
        if estate is not None:
            with open(os.path.join(d, "estate.json"), "w", encoding="utf-8") as fh:
                json.dump(estate, fh)
        r = subprocess.run([PY, "-I", "-c", _CODE % {"dir": d}], input=json.dumps(calls), cwd=d,
                           capture_output=True, text=True, timeout=120)
        check(r.returncode == 0, "classifier copy failed: %s" % r.stderr[-800:])
        res = json.loads(r.stdout)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    _CACHE[key] = (res["hits"], res["attrs"])
    return _CACHE[key]


def bash(cmd):
    return ["Bash", {"command": cmd}, REPO]


def edit(path):
    return ["Edit", {"file_path": path, "old_string": "a", "new_string": "b"}, REPO]


def write(path):
    return ["Write", {"file_path": path, "content": "x\n"}, REPO]


def _high(hits):
    return [h for h in hits if h[0] in ("high", "tamper")]


def verdicts(estate, calls):
    hits, _attrs = _run(estate, [c for c, _want in calls])
    for (call, want), got in zip(calls, hits):
        label = call[1].get("command") or call[1].get("file_path")
        if want is None:
            eq(_high(got), [], "%s: no HIGH hit expected" % label)
        elif isinstance(want, str):
            eq(sorted(h[1] for h in got), [want], "%s: only %s expected (%r)" % (label, want, got))
            check(all(h[0] == "broad" for h in got), "%s: %s must stay BROAD (%r)" % (label, want, got))
        else:
            eq(_high(got), [list(want)], "%s" % label)


# ---------------------------------------------------------------------------
# defaults
# ---------------------------------------------------------------------------

def case_defaults_are_empty():
    eq(C._ESTATE_DEFAULTS.get("cli_wrappers"), {}, "cli_wrappers default")
    eq(C._ESTATE_DEFAULTS.get("local_api_ports"), [], "local_api_ports default")
    eq(C._ESTATE_DEFAULTS.get("high_risk_files"), [], "high_risk_files default")
    _hits, attrs = _run(None, [])
    eq(attrs["cli_wrappers"], {}, "no wrappers without estate.json")
    eq(attrs["local_api_ports"], [], "no ports without estate.json")
    eq(attrs["high_risk_files"], [], "no files without estate.json")
    check("H-FILE-OPERATOR" not in [t for t, _p in C.HIGH_PATH_CLASSES],
          "no operator path class without estate.json (an empty pattern list would match every path)")


def case_example_documents_the_keys():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "estate.example.json")
    with open(path, encoding="utf-8") as fh:
        ex = json.load(fh)
    for k in ("cli_wrappers", "local_api_ports", "high_risk_files"):
        check(k in ex, "estate.example.json names %s" % k)


# The same calls, with and without the keys. Without them every verdict is the pre-existing one.
WRAPPER_CALLS = [
    "acme-ctl archive agent-7",
    "/opt/acme/acme-ctl.sh pause agent-7",
    "bash ./acme-ctl.sh delete agent-7",
    "sudo acme-ctl --env prod terminate agent-9",
    "ssh srv4 'acme-ctl archive agent-7'",
]
PORT_CALLS = [
    "curl -X DELETE http://127.0.0.1:3999/api/agents/7",
    "curl -s -X PATCH http://localhost:3999/api/agents/7 -d '{\"status\": \"archived\"}'",
    "curl -X POST http://localhost:3999/api/agents/7/pause",
]
FILE_CALLS = ["/opt/acme/run.sh", "/opt/acme/hooks/pre.sh", "/etc/acme/agents.yaml", "/srv/acme/conf/main.toml"]


def case_unset_wrappers_unchanged():
    verdicts(None, [(bash(c), None) for c in WRAPPER_CALLS])


def case_unset_ports_unchanged():
    verdicts(None, [(bash(c), "B-HTTP") for c in PORT_CALLS])


def case_unset_files_unchanged():
    verdicts(None, [(edit(p), None) for p in FILE_CALLS] + [(write(p), None) for p in FILE_CALLS])


# ---------------------------------------------------------------------------
# cli_wrappers
# ---------------------------------------------------------------------------

def case_wrapper_destructive_subcommand_is_high():
    verdicts(ESTATE, [
        (bash(WRAPPER_CALLS[0]), ("high", "H-HTTP", ["tool:local:acme-ctl-archive-agent-7"])),
        (bash(WRAPPER_CALLS[1]), ("high", "H-HTTP", ["tool:local:acme-ctl-pause-agent-7"])),
        (bash(WRAPPER_CALLS[2]), ("high", "H-HTTP", ["tool:local:acme-ctl-delete-agent-7"])),
        (bash(WRAPPER_CALLS[3]), ("high", "H-HTTP", ["tool:local:acme-ctl-terminate-agent-9"])),
        (bash(WRAPPER_CALLS[4]), ("high", "H-HTTP", ["tool:srv4:acme-ctl-archive-agent-7"])),
        (bash("acme-ctl delete"), ("high", "H-HTTP", ["tool:local:acme-ctl-delete"])),
        (bash("acme-ctl 'ARCHIVE' agent-7"), ("high", "H-HTTP", ["tool:local:acme-ctl-archive-agent-7"])),
        (bash("python3 -c \"import subprocess; subprocess.run(['acme-ctl', 'pause', 'agent-7'])\""),
         ("high", "H-HTTP", ["tool:local:acme-ctl-pause-agent-7"])),
    ])
    hits, _attrs = _run(ESTATE, [bash("acme-ctl archive agent-7 && acme-ctl delete agent-8")])
    eq(sorted(t for h in hits[0] for t in h[2]),
       ["tool:local:acme-ctl-archive-agent-7", "tool:local:acme-ctl-delete-agent-8"], "one target per call")


def case_wrapper_negative_controls():
    verdicts(ESTATE, [
        (bash("acme-ctl list"), None),                       # a subcommand not listed
        (bash("acme-ctl status agent-7"), None),
        (bash("acme-ctl list --filter archive"), None),      # the verb as an option value later on
        (bash("acme-ctl archive --help"), None),             # help drops the hit, as for every family
        (bash("other-ctl archive agent-7"), None),           # a wrapper not listed
        (bash("acme-ctl2 archive agent-7"), None),           # a longer name is another command
        (bash("my-acme-ctl archive agent-7"), None),
        (bash("cat /opt/acme/acme-ctl.sh"), None),           # reading the wrapper
        (bash("grep -n archive /opt/acme/acme-ctl.sh"), None),
        (bash("echo \"run acme-ctl archive agent-7 later\""), None),   # quoted prose
        (bash("git commit -m \"acme-ctl archive agent-7\""), None),
    ])


def case_wrapper_names_are_a_fail_closed_keyword():
    _hits, attrs = _run(ESTATE, [])
    eq(attrs["keyword_acme"], "http", "an unclassifiable command naming a wrapper fails closed")
    _hits, attrs = _run(None, [])
    eq(attrs["keyword_acme"], None, "not a keyword when unset")


# ---------------------------------------------------------------------------
# local_api_ports
# ---------------------------------------------------------------------------

def case_port_mutations_are_high():
    verdicts(ESTATE, [
        (bash(PORT_CALLS[0]), ("high", "H-HTTP", ["http:127.0.0.1_3999:delete /api/agents/7"])),
        (bash(PORT_CALLS[1]), ("high", "H-HTTP", ["http:localhost_3999:patch /api/agents/7"])),
        (bash(PORT_CALLS[2]), ("high", "H-HTTP", ["http:localhost_3999:post /api/agents/7/pause"])),
    ])


def case_port_negative_controls():
    verdicts(ESTATE, [
        (bash("curl -X DELETE http://127.0.0.1:4000/api/agents/7"), "B-HTTP"),   # another loopback port
        (bash("curl http://127.0.0.1:3999/api/agents"), None),                    # a read
        (bash("curl -X DELETE http://localhost/api/agents/7"), "B-HTTP"),         # no port, 80/443 not listed
    ])


def case_port_plain_post_is_broad_like_a_remote_api():
    hits, _attrs = _run(ESTATE, [bash("curl -X POST http://127.0.0.1:3999/api/agents -d name=x")])
    eq(hits[0], [["broad", "B-HTTP", ["http:127.0.0.1_3999:post /api/agents"]]], "logged as for a remote host")
    hits, _attrs = _run(None, [bash("curl -X POST http://127.0.0.1:3999/api/agents -d name=x")])
    eq(hits[0], [], "a loopback POST stays unlogged when the port is not listed")


def case_port_default_http_port():
    verdicts(dict(ESTATE, local_api_ports=[80]), [
        (bash("curl -X DELETE http://localhost/api/agents/7"),
         ("high", "H-HTTP", ["http:localhost:delete /api/agents/7"])),
        (bash("curl -X DELETE http://localhost:3999/api/agents/7"), "B-HTTP"),
    ])


# ---------------------------------------------------------------------------
# high_risk_files
# ---------------------------------------------------------------------------

def case_listed_files_are_high():
    verdicts(ESTATE, [
        (edit("/opt/acme/run.sh"), ("high", "H-FILE-OPERATOR", ["file:local:/opt/acme/run.sh"])),
        (write("/opt/acme/hooks/pre.sh"), ("high", "H-FILE-OPERATOR", ["file:local:/opt/acme/hooks/pre.sh"])),
        (edit("/etc/acme/agents.yaml"), ("high", "H-FILE-OPERATOR", ["file:local:/etc/acme/agents.yaml"])),
        (write("/srv/acme/conf/main.toml"), ("high", "H-FILE-OPERATOR", ["file:local:/srv/acme/conf/main.toml"])),
        (bash("sed -i 's/a/b/' /opt/acme/run.sh"), ("high", "H-FILE-OPERATOR", ["file:local:/opt/acme/run.sh"])),
        (bash("echo x > /opt/acme/run.sh"), ("high", "H-FILE-OPERATOR", ["file:local:/opt/acme/run.sh"])),
    ])


def case_file_negative_controls():
    verdicts(ESTATE, [
        (edit("/opt/acme/readme.md"), None),
        (edit("/opt/acme/run.sh.bak"), None),
        (edit("/opt/acme/hooks/sub/pre.sh"), None),          # * does not cross a directory
        (edit("/opt/acme/hooks/pre.py"), None),
        (edit("/opt/other/run.sh"), None),
        (edit("/etc/notacme/agents.yaml"), None),            # a relative pattern starts at a directory
        (edit("/srv/acme/config/main.toml"), None),
    ])


def case_builtin_classes_still_win_first():
    verdicts(dict(ESTATE, high_risk_files=["*.env", "/Users/alice/.ssh/*"]), [
        (edit(REPO + "/.env"), ("high", "H-FILE-DOTENV", ["file:local:" + REPO.lower() + "/.env"])),
        (edit("/Users/alice/.ssh/authorized_keys"),
         ("high", "H-FILE-SSH", ["file:local:/users/alice/.ssh/authorized_keys"])),
    ])


# ---------------------------------------------------------------------------
# loader validation
# ---------------------------------------------------------------------------

def case_wrong_types_keep_the_defaults():
    bad = {"cli_wrappers": ["acme-ctl"], "local_api_ports": "3999", "high_risk_files": "/opt/acme/run.sh"}
    _hits, attrs = _run(bad, [])
    eq((attrs["cli_wrappers"], attrs["local_api_ports"], attrs["high_risk_files"]), ({}, [], []), "defaults kept")
    verdicts(bad, [(bash(WRAPPER_CALLS[0]), None), (bash(PORT_CALLS[0]), "B-HTTP"), (edit(FILE_CALLS[0]), None)])


def case_bad_entries_are_dropped_one_by_one():
    est = {"cli_wrappers": {"acme-ctl": ["archive", 7, ""], "beta-ctl": "delete", "": ["delete"],
                            "bad name": ["delete"], "/usr/local/bin/gamma-ctl": ["Revoke"]},
           "local_api_ports": [3999, "4000", True, 0, 70000, 3999.0, 4001],
           "high_risk_files": ["/opt/acme/run.sh", 5, "", "  ", "bad\npath", None]}
    _hits, attrs = _run(est, [])
    eq(attrs["cli_wrappers"], {"acme-ctl": ["archive"], "gamma-ctl": ["revoke"]}, "wrappers")
    eq(attrs["local_api_ports"], [3999, 4001], "ports")
    eq(attrs["high_risk_files"], ["/opt/acme/run.sh"], "files")
    verdicts(est, [
        (bash("gamma-ctl revoke key-1"), ("high", "H-HTTP", ["tool:local:gamma-ctl-revoke-key-1"])),
        (bash("beta-ctl delete x"), None),
        (bash("acme-ctl pause agent-7"), None),
    ])


CASES = [
    ("defaults_are_empty", case_defaults_are_empty),
    ("example_documents_the_keys", case_example_documents_the_keys),
    ("unset_wrappers_unchanged", case_unset_wrappers_unchanged),
    ("unset_ports_unchanged", case_unset_ports_unchanged),
    ("unset_files_unchanged", case_unset_files_unchanged),
    ("wrapper_destructive_subcommand_is_high", case_wrapper_destructive_subcommand_is_high),
    ("wrapper_negative_controls", case_wrapper_negative_controls),
    ("wrapper_names_are_a_fail_closed_keyword", case_wrapper_names_are_a_fail_closed_keyword),
    ("port_mutations_are_high", case_port_mutations_are_high),
    ("port_negative_controls", case_port_negative_controls),
    ("port_plain_post_is_broad_like_a_remote_api", case_port_plain_post_is_broad_like_a_remote_api),
    ("port_default_http_port", case_port_default_http_port),
    ("listed_files_are_high", case_listed_files_are_high),
    ("file_negative_controls", case_file_negative_controls),
    ("builtin_classes_still_win_first", case_builtin_classes_still_win_first),
    ("wrong_types_keep_the_defaults", case_wrong_types_keep_the_defaults),
    ("bad_entries_are_dropped_one_by_one", case_bad_entries_are_dropped_one_by_one),
]


if __name__ == "__main__":
    main("test_estate_extensions", CASES)
