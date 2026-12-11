#!/usr/bin/env python3
"""PreToolUse(Bash) guard: refuse to signal our own process ancestry.

Why this exists: a Claude Code session can terminate itself, and to the user it
looks like the session "aborting". The shape is a command such as
`kill <pid> ... echo "STATE=GONE"` whose transcript ends on a dangling Bash
tool_use with NO tool_result. The missing result is the proof: the command was
written to print a confirmation line and never printed anything, because the
process that would have written the output back was the process being killed.

The reasoning error is in the DETECTION, not the kill. A session justifies the
kill with "that PID is parented by the same login shell as this session" --
treating a shared parent as evidence of a SIBLING. It is the
opposite: each terminal tab gets its own `login` -> `-zsh` chain, so a `claude`
process sharing your ppid is YOU. The backup heuristic ("trace MCP children
holding the repo cwd up to their parent") has the same defect -- a session's
own MCP servers are children of its own pid holding its own cwd. Both roads
lead home.

So the invariant this enforces is narrow and mechanical, not a judgement call:
never deliver a signal to a PID in our own ancestor chain. That chain is
computed live via ps(1) at hook time, so no PID list is ever hardcoded.

Covers:
  1. `kill [-SIG] <pid>`      -- numeric target that is an ancestor (or self).
  2. `kill -9 -1` / `kill 0`  -- broadcast and process-group targets that
                                 necessarily include us.
  3. `pkill -f <pat>` /
     `killall <name>`         -- pattern that matches an ancestor's argv,
                                 e.g. the `pkill -f claude` variant.

Everything else passes untouched: killing a stuck docker exec, a runaway
scanner, a genuinely foreign session in another login chain -- all still work.
Reads PreToolUse JSON on stdin; emits a deny decision only on a real self-hit.
Never breaks the tool on a parse, ps, or regex error.
"""
import sys, json, re, os, subprocess

MAX_DEPTH = 24  # ancestry walk bound; real chains are ~5 deep


# By absolute path, never from PATH: the guard decides on the ancestor chain ps returns.
_PS = next((p for p in ("/bin/ps", "/usr/bin/ps") if os.path.isfile(p)), "/bin/ps")


def _ps_field(pid, fmt):
    """Return one ps field for pid, or '' on any failure."""
    try:
        out = subprocess.run(
            [_PS, "-o", fmt, "-p", str(pid)],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip()
    except Exception:
        return ""


def ancestry():
    """[(pid, command), ...] for this process and every ancestor up to init.

    At hook time this process is a child of the Claude Code process, so the
    chain is: python -> claude -> -zsh (login shell) -> login -> launchd.
    Protecting the whole chain protects the session and the terminal it runs in.
    """
    chain = []
    pid = os.getpid()
    for _ in range(MAX_DEPTH):
        if pid <= 1:
            break
        cmd = _ps_field(pid, "command=")
        chain.append((pid, cmd))
        ppid_raw = _ps_field(pid, "ppid=")
        if not ppid_raw.isdigit():
            break
        pid = int(ppid_raw)
    return chain


def segments(cmd):
    """Split a command line into segments on shell separators."""
    return re.split(r'(?:\|\||&&|[;|&\n()])', cmd)


# Wrappers that run the command after them: (name, options that take a value). `timeout`
# also takes its duration as the first plain word.
_WRAPPERS = {
    "sudo": ("-u", "-g", "-C", "-D", "-h", "-p", "-U"),
    "command": (), "builtin": (), "exec": ("-a",), "env": ("-u", "-C", "-S"),
    "nohup": (), "time": (), "nice": ("-n",), "timeout": ("-s", "-k", "--signal", "--kill-after"),
    "xargs": ("-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a", "-J", "-R"),
}

# A PID list produced by pgrep/pidof and handed to kill: `kill $(pgrep -x claude)`,
# `pgrep claude | xargs kill`. The pgrep pattern is then the real target. Only these
# calls count: a pgrep on its own (`pgrep -x claude; kill 123`) signals nothing. Read with
# a linear scan, not a backtracking regex (a padded command must not outlast the hook's
# timeout, which lets the call through).
_PGREP_VALUE_OPTS = ("-u", "-U", "-g", "-G", "-P", "-s", "-t", "-F", "-o")
_FEED_TOKEN = re.compile(r"\$\(|`|\)|\|\|?|[^\s$`)|]+|\$")


def _unq(word):
    return word.strip("'\"")


def _fed_pgrep_patterns(cmd):
    pats = []
    for seg in re.split(r"[;&\n]", cmd):
        if "kill" not in seg or ("pgrep" not in seg and "pidof" not in seg):
            continue
        toks = _FEED_TOKEN.findall(seg)
        for i, t in enumerate(toks):
            if os.path.basename(_unq(t)) not in ("pgrep", "pidof"):
                continue
            j, words = i + 1, []
            while j < len(toks) and toks[j] not in ("$(", "`", ")", "|", "||"):
                words.append(toks[j])
                j += 1
            in_subst = i > 0 and toks[i - 1] in ("$(", "`") and \
                any(os.path.basename(_unq(x)) == "kill" for x in toks[:i - 1])
            to_xargs = j < len(toks) and toks[j] == "|" and \
                any(os.path.basename(_unq(x)) == "xargs" for x in toks[j + 1:]) and \
                any(os.path.basename(_unq(x)) == "kill" for x in toks[j + 1:])
            if not (in_subst or to_xargs):
                continue
            k = 0
            while k < len(words):
                if words[k] in _PGREP_VALUE_OPTS:
                    k += 2
                    continue
                if not words[k].startswith("-"):
                    pats.append(_unq(words[k]))
                k += 1
    return pats


def signal_calls(cmd):
    """Yield (tool, [args]) for each kill/pkill/killall at a command position, after any
    wrapper that runs it (sudo, env, exec, timeout, nice, nohup, xargs, ...), plus
    pgrep/pidof calls whose PIDs are fed to kill (reported as "pgrep")."""
    fed = _fed_pgrep_patterns(cmd)
    if fed:
        yield "pgrep", fed
    for seg in segments(cmd):
        toks = seg.strip().split()
        if not toks:
            continue
        i = 0
        while i < len(toks):
            t = toks[i]
            base = os.path.basename(t)
            if re.match(r'^\w+=', t):
                i += 1
                continue
            if base not in _WRAPPERS:
                break
            takes_value = _WRAPPERS[base]
            i += 1
            while i < len(toks) and toks[i].startswith("-") and toks[i] != "-":
                opt = toks[i]
                i += 1
                if opt in takes_value and i < len(toks):
                    i += 1
            if base == "timeout" and i < len(toks):
                i += 1  # the duration
            if base == "env":
                while i < len(toks) and re.match(r'^\w+=', toks[i]):
                    i += 1
        if i >= len(toks):
            continue
        tool = os.path.basename(toks[i])
        if tool in ("kill", "pkill", "killall"):
            yield tool, toks[i + 1:]


def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        sys.exit(0)
    # A Bash matcher also receives Monitor commands (Claude Code hooks docs).
    if data.get("tool_name") not in ("Bash", "Monitor"):
        sys.exit(0)
    cmd = (data.get("tool_input") or {}).get("command") or ""

    if not re.search(r'(?:^|[\s;&|(`$/])(?:kill|pkill|killall)\b', cmd):
        sys.exit(0)

    # Past this point the command DOES contain a signalling verb, so a silent
    # pass-through is not a safe default -- a crash here would restore exactly
    # the unguarded behaviour that killed two sessions. Any internal failure
    # escalates to `ask` (The operator decides) instead of a silent allow.
    try:
        chain = ancestry()
        hits, chain_str = analyse(cmd, chain)
    except Exception as exc:
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": (
                    f"self_kill_guard failed to verify this command ({type(exc).__name__}: {exc}). "
                    "It could NOT confirm the signal target is not this session's own "
                    "process. Confirm the target PID is foreign before approving."
                ),
            }
        }))
        sys.exit(0)

    if not hits:
        sys.exit(0)
    emit_denial(hits, chain_str)


def analyse(cmd, chain):
    anc_pids = {p for p, _ in chain}
    hits = []
    for tool, args in signal_calls(cmd):
        if tool == "kill":
            # Only the FIRST argument can be the signal spec (`kill -9 123`).
            # A later negative number is a process GROUP (`kill -9 -1`), not a
            # signal -- so the two cannot be filtered by shape alone.
            sig, targets = None, args
            if args and args[0].startswith("-"):
                sig, targets = args[0][1:], args[1:]
            # Signal 0 delivers nothing; it is the standard existence check
            # (`kill -0 <pid>`) and cannot terminate anything. Always allowed.
            if sig == "0":
                continue
        else:
            targets = [a.strip("'\"") for a in args if not a.startswith("-")]

        if tool == "kill":
            for t in targets:
                # $PPID in the command is the parent of the Bash tool's shell: this session
                # (or the wrapper that started the shell, which is in our ancestry too).
                if re.fullmatch(r'-?(?:\$PPID|\$\{PPID\}|"\$PPID"|"\$\{PPID\}")', t):
                    hits.append("`$PPID` is the parent of the shell running this command: "
                                "this session's own process")
                    continue
                if re.match(r'^-?\d+$', t):
                    n = int(t)
                    if n == -1:
                        hits.append("`kill -1` broadcasts to every process you own, including this session")
                    elif n == 0:
                        hits.append("`kill 0` signals this session's entire process group")
                    elif n < 0 and abs(n) in anc_pids:
                        hits.append(f"process group {abs(n)} is in this session's own ancestry")
                    elif n in anc_pids:
                        who = dict(chain).get(n, "")
                        label = "this session's own process" if n == os.getppid() else "an ancestor of this session"
                        hits.append(f"PID {n} is {label} ({who[:60] or 'unknown'})")
        else:
            # pkill / killall, or a pgrep/pidof whose PIDs go to kill: does the pattern
            # match anything in our ancestry?
            #
            # Match against argv[0] only (path + basename), NOT the whole argv.
            # Transient shells in our ancestry carry the *user's own command
            # text* in their argv -- matching that makes every pattern a
            # self-hit (e.g. `pkill -f codehardener-scanner` would "match" the
            # zsh -c wrapper that is running it). argv[0] is the stable
            # identity of a process; the wrapper's is just /bin/zsh.
            #
            # Exception: for the claude process itself, match the full argv too,
            # so `pkill -f dangerously-skip-permissions` is still caught. Its
            # argv is its own flags, never a carried-in payload.
            for pat in targets:
                for pid, ccmd in chain:
                    if pid == os.getpid():
                        continue  # this guard's own short-lived process is not the session
                    argv0 = ccmd.split()[0] if ccmd else ""
                    base = os.path.basename(argv0)
                    hay = [argv0, base]
                    if base == "claude":
                        hay.append(ccmd)
                    try:
                        matched = any(re.search(pat, h) for h in hay)
                    except re.error:
                        matched = any(pat in h for h in hay)
                    if matched:
                        hits.append(
                            f"`{tool} {pat}` matches PID {pid} in this session's own "
                            f"ancestry ({argv0[:60] or 'unknown'})"
                        )
                        break

    chain_str = " <- ".join(
        f"{p}({os.path.basename(c.split()[0]) if c else '?'})" for p, c in chain
    )
    return hits, chain_str


def emit_denial(hits, chain_str):
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                "BLOCKED — self-directed signal. " + "; ".join(dict.fromkeys(hits)) + ".\n"
                f"Your own ancestry right now: {chain_str}\n"
                "This is how a session ends itself: the 'rogue session' it signals "
                "is its own process. A `claude` process that shares "
                "your ppid is NOT a sibling: every terminal tab gets its own "
                "login->shell chain, so a shared parent means it is YOU. Same trap "
                "for 'MCP children holding the repo cwd' — those are your own.\n"
                "Before signalling any claude PID, prove it is foreign: compare its "
                "full ancestry against yours (`ps -o pid=,ppid=,command= -p <pid>` "
                "walked to init) and confirm it does not share your login shell. "
                "If you meant a different process, name that PID explicitly."
            ),
        }
    }))
    sys.exit(0)


if __name__ == "__main__":
    main()
