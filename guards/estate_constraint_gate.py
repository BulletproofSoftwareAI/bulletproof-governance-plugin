#!/usr/bin/env python3
"""
estate_constraint_gate.py — enforce the estate model in ~/.claude/ontology/estate.yaml.

WHY THIS EXISTS
---------------
Rules about an estate (the hosts an operator runs) usually start as English prose in
agent instructions: which host may carry which kind of service, where new services go,
which value an attribute must have, when a credential expires, how often an operation
may repeat. Prose is read by a probabilistic model, which can reason past it.

This gate makes those rules configurable data instead: each one is a constraint in
estate.yaml (see guards/examples/estate.example.yaml), and a deterministic engine checks
tool calls against the model in under a millisecond, offline.

DESIGN
------
This file holds NO estate facts. Every host, address, role signature, verb and verdict
is loaded from estate.yaml. Adding a rule is a YAML edit; this engine only grows when a
genuinely new KIND of predicate is needed. That keeps the model and its enforcement in
one artifact instead of two that must agree (two artifacts drift: a registration's name
stops matching the artifact a reviewer greps for).

THE MODEL IS ALSO A COVERAGE MAP. Each constraint declares where it is enforced:
  enforced: true       this engine checks it; `kind` must be implemented here
  enforced: external   another component checks it; `enforced_by` names that component
  enforced: false      DECLARED BUT UNCHECKED — an honest, visible gap
A constraint marked `true` naming an unimplemented `kind` is a CONFIGURATION ERROR:
reported loudly on stderr and skipped, never silently passed.

Predicate kinds implemented:
  forbidden_role       host must not gain a role listed in its forbidden_roles
  functional_attribute an attribute has exactly one correct value (ssh_port)
  placement            new services may only be stood up on accepting hosts
  credential_expiry    a credential past its expiry must not be used
  rate_limit           an operation must not repeat within min_interval_seconds
  precondition         an operation requires fresh evidence that a probe passed
  forbidden_path       no new work is written beneath a listed path (reads pass)

FALSE POSITIVES ARE THE REAL RISK. A gate that fires on ordinary work becomes noise and
gets disabled. So
forbidden_role and placement require a THREE-WAY conjunction: an identified fleet host,
a mutating verb, and a matching signature. Judgment calls ask; only hard invariants deny.

MODES
-----
  (no args)                 PreToolUse hook. Reads a tool call on stdin, emits a decision.
  --probe <name>            Run the named probe from the model, cache its result, print it.
                            Keeps the hook itself offline: the network call happens here,
                            deliberately, not inside a gate that must stay fast.
  --coverage                Print the constraint coverage map and exit. No stdin needed.

Fail-open by design: any internal error allows the call and logs to stderr.
"""

import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import time

MODEL_PATH = os.path.expanduser("~/.claude/ontology/estate.yaml")
STATE_DIR = os.path.expanduser("~/.claude/state/estate-gate")

IMPLEMENTED_KINDS = {
    "forbidden_role",
    "functional_attribute",
    "placement",
    "credential_expiry",
    "rate_limit",
    "precondition",
    "forbidden_path",
}

# Trivially safe shapes. `echo`/`printf` are exempt ONLY without a redirect: quoting a
# dangerous-looking command is harmless, but `echo x > /forbidden/path` is a real write.
# The unguarded version of this rule let exactly that through until the suite caught it.
BENIGN_OVERRIDES = [
    r"^\s*(echo|printf)\b[^>]*$",
    r"^\s*#",
]


# ---------------------------------------------------------------------------
# harness I/O
# ---------------------------------------------------------------------------

def _emit(decision, reason=None):
    out = {"hookEventName": "PreToolUse", "permissionDecision": decision}
    if reason:
        out["permissionDecisionReason"] = reason
    print(json.dumps({"hookSpecificOutput": out}))
    sys.exit(0)


def allow():
    _emit("allow")


def deny(reason):
    _emit("deny", reason)


def ask(reason):
    _emit("ask", reason)


# ---------------------------------------------------------------------------
# model + state
# ---------------------------------------------------------------------------

def load_model():
    import yaml  # imported late so an env without pyyaml fails open, not at import time
    with open(MODEL_PATH) as fh:
        return yaml.safe_load(fh)


def _state_file(kind, name):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    d = os.path.join(STATE_DIR, kind)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, f"{safe}.json")


def read_state(kind, name):
    try:
        with open(_state_file(kind, name)) as fh:
            return json.load(fh)
    except Exception:
        return None


def write_state(kind, name, data):
    try:
        with open(_state_file(kind, name), "w") as fh:
            json.dump(data, fh)
    except Exception as exc:  # bookkeeping must never break a session
        print(f"estate_constraint_gate: state write failed: {exc}", file=sys.stderr)


def resolve_target_host(command, model):
    """Which fleet host does this command act on? None if it is purely local.

    Recognises ssh/rsync/scp by alias and by public address. An explicit remote
    invocation is the only reliable signal of intent — merely mentioning a hostname
    in a local grep must not arm the gate.
    """
    hosts = model.get("hosts", {})
    remote_shapes = [
        r"\bssh\b[^|;&]*?(?:root@)?(?P<t>{tokens})\b",
        r"\brsync\b[^|;&]*?(?:root@)?(?P<t>{tokens}):",
        r"\bscp\b[^|;&]*?(?:root@)?(?P<t>{tokens}):",
    ]
    for key, spec in hosts.items():
        tokens = list(spec.get("aliases") or [])
        tokens.append(key)
        if spec.get("address"):
            tokens.append(spec["address"])
        token_re = "|".join(re.escape(t) for t in sorted(set(tokens), key=len, reverse=True))
        for shape in remote_shapes:
            if re.search(shape.format(tokens=token_re), command):
                return key, spec
    return None, None


def matches_any(text, patterns):
    for pat in patterns or []:
        if not pat:
            continue
        try:
            if re.search(pat, text, re.IGNORECASE):
                return pat
        except re.error:
            continue
    return None


def _days_ago(datestr):
    d = datestr if isinstance(datestr, datetime.date) else datetime.date.fromisoformat(str(datestr))
    return (datetime.date.today() - d).days


def _model_line(c_or_name):
    return f"Model: {MODEL_PATH} ({c_or_name})"


# ---------------------------------------------------------------------------
# predicates — each returns (severity, reason) or None
# ---------------------------------------------------------------------------

def check_forbidden_role(c, ctx, model):
    host_key, host, command = ctx["host_key"], ctx["host"], ctx["command"]
    if host_key is None or (c.get("applies_to") and host_key not in c["applies_to"]):
        return None
    if not matches_any(command, model.get("mutating_verbs")):
        return None

    vocab = model.get("role_vocabulary", {})
    for role in host.get("forbidden_roles") or []:
        hit = matches_any(command, [r"\b" + re.escape(s) + r"\b" for s in vocab.get(role) or []])
        if hit:
            token = hit.replace("\\b", "").replace("\\", "")
            return c.get("severity", "deny"), (
                f"BLOCKED by estate constraint `{c['id']}` — installing a `{role}` "
                f"component ({token}) on {host_key} ({host.get('address')}).\n\n"
                f"{(c.get('why') or '').strip()}\n\n"
                f"{host_key}: {(host.get('description') or '').strip()}\n"
                f"Forbidden roles on this host: {', '.join(host.get('forbidden_roles') or [])}\n\n"
                f"Source of this rule: {c.get('source')}\n"
                f"{_model_line('constraint ' + repr(c['id']))}\n\n"
                "If this genuinely belongs here, change the MODEL — do not work around "
                "the gate. Otherwise " + _route_hint(model, "route the component to")
            )
    return None


def _route_hint(model, verb):
    """Where-to-deploy advice from the model's accepting hosts (the engine names no host)."""
    accepting = [k for k, v in (model.get("hosts") or {}).items() if v.get("accepts_new_services")]
    if not accepting:
        return "pick a host the estate model marks accepts_new_services: true (none is marked)."
    return "%s %s." % (verb, " or ".join(accepting))


def check_functional_attribute(c, ctx, model):
    host_key, host, command = ctx["host_key"], ctx["host"], ctx["command"]
    if c.get("attribute") != "ssh_port" or host_key is None:
        return None
    m = re.search(r"\b(?:ssh\s[^|;&]*?-p|scp\s[^|;&]*?-P)\s*(\d+)", command)
    if not m:
        return None
    given, expected = int(m.group(1)), host.get("ssh_port")
    if expected is None or given == expected:
        return None
    return c.get("severity", "deny"), (
        f"BLOCKED by estate constraint `{c['id']}` — port {given} given for {host_key}, "
        f"which listens on {expected}.\n\n"
        f"{(c.get('why') or '').strip()}\n\n"
        f"Source of this rule: {c.get('source')}\n"
        f"{_model_line('constraint ' + repr(c['id']))}\n\n"
        f"Use -p {expected}, or drop the flag if your SSH config already sets the port."
    )


def check_placement(c, ctx, model):
    host_key, host, command = ctx["host_key"], ctx["host"], ctx["command"]
    if host_key is None or (c.get("applies_to") and host_key not in c["applies_to"]):
        return None
    if host.get("accepts_new_services"):
        return None
    if not matches_any(command, model.get("new_service_signatures")):
        return None

    # Maintaining a service this host already owns is normal work, not a placement
    # decision. Only an unrecognised service name reaches the operator.
    for existing in host.get("existing_services") or []:
        if re.search(re.escape(existing), command, re.IGNORECASE):
            return None

    accepting = [k for k, v in (model.get("hosts") or {}).items() if v.get("accepts_new_services")]
    return c.get("severity", "ask"), (
        f"Estate constraint `{c['id']}` — this looks like standing up a NEW service on "
        f"{host_key}, which is not an accepting host.\n\n"
        f"{(c.get('why') or '').strip()}\n\n"
        f"{host_key}: {(host.get('description') or '').strip()}\n"
        f"Services {host_key} already owns: "
        f"{', '.join(host.get('existing_services') or []) or '(none recorded)'}\n"
        f"Hosts accepting new services: {', '.join(accepting)}\n\n"
        f"Source of this rule: {c.get('source')}\n"
        f"{_model_line('constraint ' + repr(c['id']))}\n\n"
        "Approve if this is maintenance of something already there; otherwise "
        + _route_hint(model, "deploy to")
    )


def check_credential_expiry(c, ctx, model):
    host_key, command = ctx["host_key"], ctx["command"]
    today = datetime.date.today()
    for name, cred in (model.get("credentials") or {}).items():
        if cred.get("host") and host_key and cred["host"] != host_key:
            continue
        if not matches_any(command, [cred.get("used_by")]):
            continue
        expires = cred.get("expires")
        if not expires:
            continue
        try:
            days = _days_ago(expires)
        except Exception:
            continue
        if days <= 0:
            continue
        return c.get("severity", "deny"), (
            f"BLOCKED by estate constraint `{c['id']}` — credential `{name}` expired "
            f"{expires} ({days} days ago, today is {today.isoformat()}).\n\n"
            f"{(c.get('why') or '').strip()}\n\n"
            f"Vault reference: {cred.get('vault_ref')}\n"
            f"Rotate with: {cred.get('rotate_with')}\n\n"
            f"Source of this rule: {c.get('source')}\n"
            f"{_model_line('credential ' + repr(name))}\n\n"
            "Rotate the credential and update `expires` in the model, then re-run."
        )
    return None


def check_rate_limit(c, ctx, model):
    """Deny a repeat of a throttled operation inside its cooling window.

    Complements rather than duplicates a per-call confirmation gate elsewhere: a
    confirmation prompt answered three times in a minute still produces three rapid
    calls. This is the only thing that sees the INTERVAL.
    """
    target = ctx["tool_name"] or ""
    if not matches_any(target, c.get("applies_to_tools")):
        return None

    window = int(c.get("min_interval_seconds") or 120)
    prior = read_state("rate", c["id"]) or {}
    last = prior.get("last_invoked_at", 0)
    elapsed = time.time() - last

    if last and elapsed < window:
        return c.get("severity", "deny"), (
            f"BLOCKED by estate constraint `{c['id']}` — `{target}` was invoked "
            f"{int(elapsed)}s ago; this operation must not repeat inside {window}s.\n\n"
            f"{(c.get('why') or '').strip()}\n\n"
            f"Last invocation: {prior.get('last_invoked_human', 'unknown')}\n"
            f"Wait {window - int(elapsed)}s more, then re-run.\n\n"
            f"Source of this rule: {c.get('source')}\n"
            f"{_model_line('constraint ' + repr(c['id']))}\n\n"
            "NOTE: the cooling window is a conservative default, not a measured "
            "threshold — no one has characterised how fast is too fast. If you need "
            "to proceed now, change `min_interval_seconds` in the model deliberately."
        )

    # Allowed: start the window now. Recorded at PreToolUse, so an attempt counts even
    # if the call later fails — deliberately conservative for a corruption risk.
    write_state("rate", c["id"], {
        "last_invoked_at": time.time(),
        "last_invoked_human": time.strftime("%Y-%m-%d %H:%M:%S"),
        "tool": target,
    })
    return None


def check_precondition(c, ctx, model):
    """Require fresh evidence that a named probe passed before a risky operation.

    The probe runs in `--probe` mode, never here: this gate must stay offline and
    fast. Stale or missing evidence ASKS (with the exact command to run); a probe
    that actually failed DENIES.
    """
    command = ctx["command"]
    if not matches_any(command, c.get("triggers")):
        return None

    probe_name = c.get("probe")
    probe = (model.get("probes") or {}).get(probe_name) or {}
    ttl = int(c.get("evidence_ttl_seconds") or probe.get("ttl_seconds") or 300)
    ev = read_state("probe", probe_name) or {}
    age = time.time() - (ev.get("checked_at") or 0)

    head = f"Estate constraint `{c['id']}` — {(c.get('why') or '').strip()}\n\n"
    tail = (
        f"Source of this rule: {c.get('source')}\n"
        f"{_model_line('constraint ' + repr(c['id']) + ', probe ' + repr(probe_name))}"
    )
    probe_cmd = f"python3 {os.path.abspath(__file__)} --probe {probe_name}"

    if not ev:
        return "ask", (
            head + f"No evidence from probe `{probe_name}` exists.\n\n"
            f"Run this first — it performs the check and caches the result:\n"
            f"  {probe_cmd}\n\n"
            f"It runs: {probe.get('command')}\n"
            f"Expected: {probe.get('expect')}\n\n" + tail
        )

    if age > ttl:
        return "ask", (
            head + f"Evidence from probe `{probe_name}` is stale "
            f"({int(age)}s old, TTL {ttl}s; checked {ev.get('checked_at_human')}).\n\n"
            f"Refresh it:\n  {probe_cmd}\n\n" + tail
        )

    if not ev.get("passed"):
        return c.get("severity", "deny"), (
            f"BLOCKED by estate constraint `{c['id']}` — probe `{probe_name}` FAILED "
            f"at {ev.get('checked_at_human')} (got {ev.get('observed')!r}, "
            f"expected {probe.get('expect')!r}).\n\n"
            f"{(c.get('why') or '').strip()}\n\n"
            "Do not proceed: the check this operation depends on has failed. Fix or "
            "report that first, then refresh the probe.\n\n" + tail
        )
    return None


# Verbs after which the very next path argument is unambiguously being CREATED.
_CREATION_LEAD = re.compile(r"(>>?|\btee\b|\bmkdir\b|\btouch\b|\bgit\s+clone\b|\bgit\s+init\b)\s*$")


def _destination_under(command, root, raw_forms):
    """Return the offending token if the forbidden path is written TO, else None.

    Destination position means either: the last path-like token of the command (the
    conventional target slot for cp/mv/rsync/clone), or a token immediately following
    a creation verb or redirect.
    """
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    def under(tok):
        try:
            p = os.path.realpath(os.path.expanduser(tok))
        except Exception:
            return False
        return p == root or p.startswith(root + os.sep)

    # last path-like token
    path_tokens = [t for t in tokens if "/" in t]
    if path_tokens and under(path_tokens[-1]):
        return path_tokens[-1]

    # token immediately after a creation verb or redirect
    for form in raw_forms:
        for m in re.finditer(re.escape(form), command):
            if _CREATION_LEAD.search(command[:m.start()]):
                return form
    return None


def check_forbidden_path(c, ctx, model):
    """Refuse WRITES beneath a path that must not receive new work. Reads pass.

    Two surfaces, because a rule that only covers one is not a rule: the file tools
    (exact file_path) and Bash (path token plus a write verb). Reading the old tree to
    compare against it is legitimate and stays allowed — only new work is refused.
    """
    registry = model.get("forbidden_paths") or {}
    tool, command = ctx["tool_name"], ctx["command"]

    for name in c.get("paths") or []:
        entry = registry.get(name) or {}
        root = os.path.realpath(os.path.expanduser(entry.get("path", "")))
        if not root or root == "/":
            continue

        hit = None
        # Surface 1: the file tools name their target outright.
        fp = (ctx["tool_input"] or {}).get("file_path")
        if fp:
            target = os.path.realpath(os.path.expanduser(fp))
            if target == root or target.startswith(root + os.sep):
                hit = fp
        # Surface 2: Bash. Three-way: the path appears, the command is mutating, AND
        # the path sits in DESTINATION position. Without that last test, migrating work
        # OUT of the tree (`cp ~/Documents/Code/x ~/Code/y`) would be refused — which is
        # the opposite of what the rule wants.
        if not hit and command and matches_any(command, model.get("write_verbs")):
            raw = entry.get("path", "")
            tilde = raw.replace(os.path.expanduser("~"), "~", 1)
            if raw in command or tilde in command:
                hit = _destination_under(command, root, (raw, tilde))

        if not hit:
            continue

        return c.get("severity", "deny"), (
            f"BLOCKED by estate constraint `{c['id']}` — writing beneath "
            f"`{entry.get('path')}` (matched {hit!r} via {tool or 'Bash'}).\n\n"
            f"{(entry.get('reason') or c.get('why') or '').strip()}\n\n"
            f"Use instead: {entry.get('canonical')}\n\n"
            f"Source of this rule: {c.get('source')}\n"
            f"{_model_line('constraint ' + repr(c['id']) + ', path ' + repr(name))}\n\n"
            "Reading this tree is still allowed — only new work is refused."
        )
    return None


DISPATCH = {
    "forbidden_path": check_forbidden_path,
    "forbidden_role": check_forbidden_role,
    "functional_attribute": check_functional_attribute,
    "placement": check_placement,
    "credential_expiry": check_credential_expiry,
    "rate_limit": check_rate_limit,
    "precondition": check_precondition,
}


# ---------------------------------------------------------------------------
# evaluation
# ---------------------------------------------------------------------------

def evaluate(tool_name, tool_input, model):
    """Return (severity, reason) for the governing constraint, else None.

    Deny outranks ask: every constraint is evaluated and denials win, so a call that
    trips both a hard invariant and a judgment call is refused, not queried.
    """
    command = (tool_input or {}).get("command", "") or ""

    if command:
        for pat in BENIGN_OVERRIDES:
            if re.match(pat, command):
                return None
    elif not tool_name:
        return None

    host_key, host = resolve_target_host(command, model) if command else (None, None)
    ctx = {
        "tool_name": tool_name or "",
        "tool_input": tool_input or {},
        "command": command,
        "host_key": host_key,
        "host": host or {},
    }

    findings = []
    for c in model.get("constraints") or []:
        if c.get("enforced") is not True:
            continue  # `external` and `false` are documentation, not this engine's job
        kind = c.get("kind")
        if kind not in IMPLEMENTED_KINDS:
            print(
                f"estate_constraint_gate: CONFIG ERROR — constraint {c.get('id')!r} is "
                f"enforced:true but kind {kind!r} is not implemented; skipping.",
                file=sys.stderr,
            )
            continue
        result = DISPATCH[kind](c, ctx, model)
        if result:
            findings.append(result)

    if not findings:
        return None
    for severity, reason in findings:
        if severity == "deny":
            return severity, reason
    return findings[0]


# ---------------------------------------------------------------------------
# auxiliary modes
# ---------------------------------------------------------------------------

def run_probe(name):
    model = load_model()
    probe = (model.get("probes") or {}).get(name)
    if not probe:
        print(f"unknown probe {name!r}. Known: {', '.join((model.get('probes') or {}))}",
              file=sys.stderr)
        return 2
    # shlex.split + shell=False deliberately: the probe string comes from a local model
    # file, but a probe runner has no need of a shell and should not have one.
    proc = subprocess.run(shlex.split(probe["command"]), capture_output=True,
                          text=True, timeout=int(probe.get("timeout_seconds") or 15))
    observed = proc.stdout.strip()
    passed = observed == str(probe.get("expect"))
    write_state("probe", name, {
        "checked_at": time.time(),
        "checked_at_human": time.strftime("%Y-%m-%d %H:%M:%S"),
        "observed": observed,
        "expect": str(probe.get("expect")),
        "passed": passed,
    })
    print(f"probe {name}: {'PASS' if passed else 'FAIL'} "
          f"(observed {observed!r}, expected {str(probe.get('expect'))!r})")
    return 0 if passed else 1


def print_coverage():
    model = load_model()
    rows = []
    for c in model.get("constraints") or []:
        state = c.get("enforced")
        where = ("this gate" if state is True
                 else c.get("enforced_by", "?") if state == "external"
                 else "NOT ENFORCED")
        label = {True: "enforced", "external": "external", False: "gap"}.get(state, str(state))
        rows.append((c.get("id", "?"), c.get("kind", "?"), label, where))
    w = [max(len(r[i]) for r in rows + [("id", "kind", "state", "where")]) for i in range(4)]
    print(f"{'CONSTRAINT'.ljust(w[0])}  {'KIND'.ljust(w[1])}  {'STATE'.ljust(w[2])}  ENFORCED BY")
    for r in rows:
        print(f"{r[0].ljust(w[0])}  {r[1].ljust(w[1])}  {r[2].ljust(w[2])}  {r[3]}")
    return 0


# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--probe":
        sys.exit(run_probe(sys.argv[2]) if len(sys.argv) > 2 else 2)
    if len(sys.argv) > 1 and sys.argv[1] == "--coverage":
        sys.exit(print_coverage())

    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception as exc:
        print(f"estate_constraint_gate: bad payload: {exc}", file=sys.stderr)
        allow()

    try:
        model = load_model()
    except FileNotFoundError:
        allow()  # no model, no opinion
    except Exception as exc:
        print(f"estate_constraint_gate: model load failed: {exc}", file=sys.stderr)
        allow()

    result = evaluate(payload.get("tool_name", ""), payload.get("tool_input") or {}, model)
    if result is None:
        allow()
    severity, reason = result
    ask(reason) if severity == "ask" else deny(reason)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # fail open, loudly
        print(f"estate_constraint_gate: {exc}", file=sys.stderr)
        allow()
