"""Build the candidate MANAGED settings for the change-impact gate (spec §1, §1.1, §19.3, §19.7).

Runs only as alice (spec §16b R4-NC), never as root:

    /usr/bin/python3 -I build_settings_candidate.py --in <copy of managed settings> --out <path|->

The output adds exactly three hook blocks (PreToolUse, Stop, SessionStart) with the
§19.3 commands and the env key CHANGE_IMPACT_GATE_MODE=live. Any stale change-impact
hooks in the input are removed first, so the build is idempotent. The input file is
never modified. Before writing, the result must pass the VALIDATOR block below, which
is byte-identical to the block the frozen installer runs as root (§19.4).

Exit codes: 0 success, 1 refused (bad input or self-check failed), 2 usage.
"""
from __future__ import annotations


# Two nested blocks, each copied byte for byte into a root script:
#   VALIDATOR    -> installer, run as `$PY -c '<block>' <live> <candidate>`
#   REVERTFILTER -> ctl, run as `$PY -c '<block>' <settings>`; it contains the VALIDATOR
#                   block verbatim, so strip() has exactly one implementation.
# Rules for both: imports only json and sys, no single-quote character, column 0.
# BEGIN REVERTFILTER
VAL_ROLE = "revert"
# BEGIN VALIDATOR
import json
import sys

# Revision 5.3 (spec §19.12): each command is exactly what scripts/hook_env_wrap.py produces
# for a governance script on the TARGET host. The env -i allowlist is not baked in: host_env()
# copies it from the host own launcher-routed governance commands, so each governed
# workstation gets its own TMPDIR, PATH and baked settings env, and validate_transform() and
# harden-hook-env.sh --status accept the three entries. chr(39) is the single quote, and the
# interpreter path is assembled so the root-script raw-text -I scan only sees real calls.
VAL_Q = chr(39)
VAL_PY = "/usr/bin/" + "python3"
VAL_GOV = "/Users/alice/.claude/scripts/governance/"
VAL_GATE = VAL_GOV + "change_impact_gate.py"
VAL_RUNNER = "/usr/local/governance-lib/verified_run.py"
VAL_GUARD = "case \"$(/usr/bin/id -u)\" in 501) ;; *) exit 0 ;; esac; "
VAL_ENV_HEAD = "exec /usr/bin/env -i "
VAL_PASS = "${CLAUDE_PROJECT_DIR+\"CLAUDE_PROJECT_DIR=$CLAUDE_PROJECT_DIR\"}"
VAL_SH = " /bin/sh -c "
VAL_LAUNCH = VAL_PY + " -I " + VAL_RUNNER + " " + VAL_PY + " "
VAL_FIXED_KEYS = ("HOME=", "USER=", "LOGNAME=", "SHELL=", "LANG=", "TMPDIR=", "PATH=")
VAL_MATCHER_PRE = "Bash|Edit|Write|MultiEdit|NotebookEdit|CronCreate|CronDelete|RemoteTrigger|ScheduleWakeup|mcp__.*"
VAL_MODE_KEY = "CHANGE_IMPACT_GATE_MODE"
VAL_MARK = "change_impact_gate.py"
VAL_SPEC = {
    "PreToolUse": ("pre", VAL_MATCHER_PRE, 10),
    "Stop": ("stop", "", 30),
    "SessionStart": ("session-start", "", 10),
}


def gate_command(mode, fixed):
    """The exact hook command for one gate mode on a host whose fixed env -i words are `fixed` (§19.12)."""
    return (VAL_GUARD + VAL_ENV_HEAD + fixed + " " + VAL_PASS + VAL_SH + VAL_Q + VAL_LAUNCH + VAL_GATE
            + " --" + mode + VAL_Q)


def gate_block(event, fixed):
    mode, matcher, timeout = VAL_SPEC[event]
    h = {"type": "command", "command": gate_command(mode, fixed), "timeout": timeout}
    if event == "PreToolUse":
        # Fail CLOSED. With onFailure unset, a gate that crashes, cannot start or times out
        # lets the call through (Claude Code hooks reference). Stop and SessionStart stay
        # unset: a crashed Stop gate that blocked would trap the session.
        h["onFailure"] = "block"
    return {"matcher": matcher, "hooks": [h]}


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON key %r" % (k,))
        out[k] = v
    return out


def load_json_text(text):
    """Parse JSON, rejecting duplicate object keys (json.load would keep the last one)."""
    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def _mentions_gate(h):
    return VAL_MARK in json.dumps(h)


def _hook_items(settings):
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    if not isinstance(hooks, dict):
        return
    for ev, blocks in hooks.items():
        if not isinstance(blocks, list):
            continue
        for b in blocks:
            if not isinstance(b, dict) or not isinstance(b.get("hooks"), list):
                continue
            for h in b["hooks"]:
                if isinstance(h, dict):
                    yield ev, b, h


VAL_BAD_WORD_CHARS = ("$", "\"", "\\", "`", VAL_Q, ";", "&", "|", "<", ">", "(", ")", "\n", "\t")
VAL_NAME_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
# Adversarial N4 (review of 3d59a5b): names that change how a shell, the dynamic loader or an
# interpreter starts. A hook carrying one is never treated as the gate (nor as the host allowlist).
VAL_DENY_NAMES = ("ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "BASH_XTRACEFD",
                  "IFS", "CDPATH", "GLOBIGNORE", "DEVELOPER_DIR", "PERLLIB", "PERL5LIB", "PERL5OPT",
                  "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH")
VAL_DENY_PREFIXES = ("PYTHON", "DYLD_", "LD_", "BASH_FUNC", "MALLOC", "ZDOTDIR")


def env_words_error(words):
    """None when the env -i words are the plain host allowlist shape, else the reason.

    Every word is NAME=value with NAME in [A-Z_][A-Z0-9_]*, no shell metacharacter, no loader or
    startup name (VAL_DENY_NAMES, VAL_DENY_PREFIXES), no name twice; the first word is
    HOME=/Users/alice and every VAL_FIXED_KEYS name is present.
    """
    seen = []
    for w in words:
        name, eq, _ = w.partition("=")
        if (not eq or not name or name[0].isdigit() or any(ch not in VAL_NAME_CHARS for ch in name)
                or any(ch in w for ch in VAL_BAD_WORD_CHARS)):
            return "unsupported env -i word %r" % (w[:80],)
        if name in VAL_DENY_NAMES or name.startswith(VAL_DENY_PREFIXES):
            return "unsupported env -i word %r (loader or startup variable)" % (w[:80],)
        if name in seen:
            return "unsupported env -i word %r (duplicate name)" % (w[:80],)
        seen.append(name)
    for k in VAL_FIXED_KEYS:
        if k[:-1] not in seen:
            return "env -i allowlist lacks %s" % k
    if not words or words[0] != "HOME=/Users/alice":
        return "env -i allowlist does not start with HOME=/Users/alice"
    return None


def host_env(settings):
    """(fixed, None) or (None, reason): the fixed env -i words of the host hardened commands.

    Taken from every hook command in the hook_env_wrap form that runs a governance Python
    script through the launcher, ignoring hooks that mention the gate. They must all agree;
    passthrough words (${...}) are dropped; only plain NAME=value words are accepted.
    """
    found = []
    head = VAL_GUARD + VAL_ENV_HEAD
    for ev, b, h in _hook_items(settings):
        c = h.get("command")
        if not isinstance(c, str) or _mentions_gate(h) or not c.startswith(head):
            continue
        rest = c[len(head):]
        i = rest.find(VAL_SH + VAL_Q + VAL_LAUNCH + VAL_GOV)
        if i < 0:
            continue
        fixed = rest[:i].split(" ${", 1)[0]
        if fixed not in found:
            found.append(fixed)
    if not found:
        return None, "no hardened governance command to copy the env -i allowlist from"
    if len(found) != 1:
        return None, "hardened governance commands disagree on the env -i allowlist (%d variants)" % len(found)
    err = env_words_error(found[0].split(" "))
    if err:
        return None, err
    return found[0], None


def val_canon(settings):
    """({generated command: event}, None) for this host, or ({}, reason)."""
    fixed, err = host_env(settings)
    if fixed is None:
        return {}, err
    return dict((gate_command(VAL_SPEC[ev][0], fixed), ev) for ev in VAL_SPEC), None


def _is_gate_hook(h, canon):
    """True only for a hook whose command EQUALS one of the three generated commands (Gemini 4a-3)."""
    return isinstance(h, dict) and isinstance(h.get("command"), str) and h["command"] in canon


VAL_HEAD = VAL_GUARD + VAL_ENV_HEAD


def _gate_mode(h):
    """The mode of a hook in the generated gate form with ANY plain env -i allowlist, else None.

    Adversarial F3: when a harden re-run changes the host allowlist, the installed gate entries
    stop being exactly canonical. strip() and the revert filter still remove them by this
    identity: the uid guard, env -i, words in the host allowlist shape (env_words_error: no
    loader or startup names, adversarial N4), the passthrough, the launcher, the gate script and
    a known mode, with nothing before or after. Anything else that mentions the gate is left in
    place and reported by foreign_mentions().
    """
    c = h.get("command") if isinstance(h, dict) else None
    if not isinstance(c, str) or not c.startswith(VAL_HEAD):
        return None
    for ev in VAL_SPEC:
        mode = VAL_SPEC[ev][0]
        tail = " " + VAL_PASS + VAL_SH + VAL_Q + VAL_LAUNCH + VAL_GATE + " --" + mode + VAL_Q
        if not c.endswith(tail):
            continue
        if env_words_error(c[len(VAL_HEAD):len(c) - len(tail)].split(" ")):
            return None
        return mode
    return None


def foreign_mentions(settings, canon=None):
    """(event, command) for every hook that mentions the gate but is not in the generated gate form."""
    out = []
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    if not isinstance(hooks, dict):
        return out
    for ev, blocks in hooks.items():
        if not isinstance(blocks, list):
            continue
        for b in blocks:
            if not isinstance(b, dict) or not isinstance(b.get("hooks"), list):
                continue
            for h in b["hooks"]:
                if _mentions_gate(h) and _gate_mode(h) is None:
                    out.append((ev, str(h.get("command", "") if isinstance(h, dict) else h)))
    return out


def strip(settings):
    """Return a copy with every generated change-impact hook and the env key removed.

    Only hooks in the generated gate form (_gate_mode, any env -i allowlist) are removed; any
    other hook, including one that mentions change_impact_gate.py, is kept (and validate()
    fails on it).

    Blocks, event lists, the hooks object and the env object are dropped only when this
    removal emptied them, so stripping settings that never had the gate changes nothing.
    """
    d = json.loads(json.dumps(settings))
    if not isinstance(d, dict):
        return d
    hooks = d.get("hooks")
    if isinstance(hooks, dict) and hooks:
        for ev in list(hooks):
            blocks = hooks[ev]
            if not isinstance(blocks, list):
                continue
            kept = []
            for b in blocks:
                if isinstance(b, dict) and isinstance(b.get("hooks"), list) and b["hooks"]:
                    rest = [h for h in b["hooks"] if _gate_mode(h) is None]
                    if not rest:
                        continue
                    if len(rest) != len(b["hooks"]):
                        b = dict(b)
                        b["hooks"] = rest
                kept.append(b)
            if blocks and not kept:
                del hooks[ev]
            else:
                hooks[ev] = kept
        if not hooks:
            del d["hooks"]
    env = d.get("env")
    if isinstance(env, dict) and VAL_MODE_KEY in env:
        del env[VAL_MODE_KEY]
        if not env:
            del d["env"]
    return d


def normalise(settings):
    """Drop an empty env object, empty event lists and an empty hooks object.

    The validator applies this to both sides before comparing (Gemini 4a-2). The builder
    adds to an empty env or event list, and strip() then drops the container it emptied.
    Comparing the containers without this step would reject a correct candidate.
    """
    d = json.loads(json.dumps(settings))
    if not isinstance(d, dict):
        return d
    hooks = d.get("hooks")
    if isinstance(hooks, dict):
        for ev in [k for k, v in hooks.items() if v == []]:
            del hooks[ev]
        if not hooks:
            del d["hooks"]
    if d.get("env") == {}:
        del d["env"]
    return d


def validate(live, cand):
    """Return a list of reasons the candidate is unacceptable; empty means it passes."""
    errs = []
    if not isinstance(live, dict):
        return ["live settings are not a JSON object"]
    if not isinstance(cand, dict):
        return ["candidate is not a JSON object"]
    hooks = cand.get("hooks")
    if not isinstance(hooks, dict):
        return ["candidate has no hooks object"]
    fixed, err = host_env(live)
    if fixed is None:
        return ["live settings: " + err]
    canon = val_canon(live)[0]
    if host_env(cand)[0] != fixed:
        errs.append("candidate env -i allowlist differs from the host allowlist")
    for ev, cmd in foreign_mentions(cand):
        detail = " (lacks -I)" if " -I " not in cmd else ""
        errs.append("non-canonical hook mentions change_impact_gate.py under %s%s: %s" % (ev, detail, cmd[:200]))
    found = {}
    for ev, blocks in hooks.items():
        if not isinstance(blocks, list):
            continue
        for b in blocks:
            if not isinstance(b, dict) or not isinstance(b.get("hooks"), list):
                continue
            for h in b["hooks"]:
                if _is_gate_hook(h, canon):
                    found.setdefault(ev, []).append((b, h))
                elif _gate_mode(h) is not None:
                    errs.append("stale gate hook under %s (another env -i allowlist): %s" % (ev, h["command"][:200]))
    for ev in sorted(found):
        if ev not in VAL_SPEC:
            errs.append("change-impact hook registered under %s" % ev)
    for ev in VAL_SPEC:
        mode = VAL_SPEC[ev][0]
        items = found.get(ev, [])
        if len(items) != 1:
            errs.append("expected exactly one --%s entry under %s, found %d" % (mode, ev, len(items)))
            continue
        b, h = items[0]
        if h.get("command") != gate_command(mode, fixed):
            errs.append("--%s command under %s is the generated command of another mode" % (mode, ev))
        if b != gate_block(ev, fixed):
            errs.append("--%s block differs from the spec (matcher, timeout, type or extra hooks)" % mode)
    env = cand.get("env")
    if not isinstance(env, dict) or env.get(VAL_MODE_KEY) != "live":
        errs.append("env %s must be live" % VAL_MODE_KEY)
    if normalise(strip(live)) != normalise(strip(cand)):
        errs.append("candidate changes settings beyond the change-impact entries")
    return errs


def _validator_cli(argv):
    if len(argv) != 2:
        print("VALIDATOR FAIL: usage: <live.json> <candidate.json>")
        return 1
    docs = []
    for p in argv:
        try:
            with open(p, "rb") as fh:
                docs.append(load_json_text(fh.read().decode("utf-8")))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            print("VALIDATOR FAIL: cannot read %s: %s" % (p, exc))
            return 1
    errs = validate(docs[0], docs[1])
    for e in errs:
        print("VALIDATOR FAIL: " + e)
    if errs:
        return 1
    print("VALIDATOR PASS")
    return 0


if __name__ == "__main__" and sys.argv[:1] == ["-c"] and globals().get("VAL_ROLE", "validate") == "validate":
    sys.exit(_validator_cli(sys.argv[1:]))
# END VALIDATOR


def _revert_cli(argv):
    """Print the settings with the generated change-impact hooks and env key removed (ctl --revert)."""
    def refuse(msg):
        sys.stderr.write("REVERTFILTER REFUSED: " + msg + "\n")
        return 1
    if len(argv) != 1:
        return refuse("usage: <settings.json>")
    try:
        with open(argv[0], "rb") as fh:
            doc = load_json_text(fh.read().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return refuse("cannot read %s: %s" % (argv[0], exc))
    if not isinstance(doc, dict):
        return refuse("settings are not a JSON object")
    foreign = foreign_mentions(doc)
    if foreign:
        return refuse("non-canonical hook mentions change_impact_gate.py under %s: %s" % (foreign[0][0],
                                                                                           foreign[0][1][:200]))
    out = strip(doc)
    text = json.dumps(out, indent=2, ensure_ascii=False)
    if VAL_MARK in text:
        return refuse("change_impact_gate.py still referenced after filtering")
    sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__" and sys.argv[:1] == ["-c"] and VAL_ROLE == "revert":
    sys.exit(_revert_cli(sys.argv[1:]))
# END REVERTFILTER

import argparse
import os
import stat

READ_CAP = 4 * 1024 * 1024
ANCHORS = {
    "PreToolUse": "destructive_action_guard.py",
    "Stop": "dead_end_gate.py",
    "SessionStart": "session-warm-start.sh",
}


class BuildError(Exception):
    pass


def read_input(path: str) -> bytes:
    """Read a regular file without following a symlink and without blocking on a FIFO."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise BuildError("cannot open %s (symlink or missing?): %s" % (path, exc))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BuildError("%s is not a regular file" % path)
        if st.st_size > READ_CAP:
            raise BuildError("%s is larger than %d bytes" % (path, READ_CAP))
        import fcntl
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, fl & ~os.O_NONBLOCK)
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > READ_CAP:
                raise BuildError("%s is larger than %d bytes" % (path, READ_CAP))
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _anchor_index(blocks: list, needle: str):
    for i, b in enumerate(blocks):
        if isinstance(b, dict) and isinstance(b.get("hooks"), list):
            for h in b["hooks"]:
                if isinstance(h, dict) and needle in str(h.get("command", "")):
                    return i
    return None


def build(live: dict, notes: list = None) -> dict:
    """Return the candidate: stale gate entries removed, the three canonical blocks inserted."""
    if not isinstance(live, dict):
        raise BuildError("settings are not a JSON object")
    notes = [] if notes is None else notes
    fixed, err = host_env(live)
    if fixed is None:
        raise BuildError(err)
    foreign = foreign_mentions(live)
    if foreign:
        raise BuildError("non-canonical hook mentions change_impact_gate.py under %s: %s. Remove it first "
                         "(ctl --revert from the version that installed it, or a reviewed root edit)"
                         % (foreign[0][0], foreign[0][1][:200]))
    cand = strip(live)
    hooks = cand.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise BuildError("hooks is not a JSON object")
    for ev in VAL_SPEC:
        blocks = hooks.setdefault(ev, [])
        if not isinstance(blocks, list):
            raise BuildError("hooks.%s is not a JSON array" % ev)
        idx = _anchor_index(blocks, ANCHORS[ev])
        if idx is None:
            blocks.append(gate_block(ev, fixed))
            notes.append("anchor %s not found in %s; block appended at the end" % (ANCHORS[ev], ev))
        else:
            blocks.insert(idx + 1, gate_block(ev, fixed))
    env = cand.setdefault("env", {})
    if not isinstance(env, dict):
        raise BuildError("env is not a JSON object")
    env[VAL_MODE_KEY] = "live"
    return cand


def render(cand: dict) -> bytes:
    return (json.dumps(cand, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_output(dest: str, data: bytes) -> None:
    if dest == "-":
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    # Owner-only: the installer takes the candidate from stdout (--out -), and an operator
    # who writes it to a path reads it back as the same account.
    try:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise BuildError("cannot create %s (exists or symlink?): %s" % (dest, exc))
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build the candidate managed settings for the change-impact gate.")
    ap.add_argument("--in", dest="src", required=True, help="copy of the live managed settings")
    ap.add_argument("--out", dest="dst", required=True, help="output path, or - for stdout")
    args = ap.parse_args(argv)
    try:
        raw = read_input(args.src)
        try:
            live = load_json_text(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise BuildError("%s is not valid JSON: %s" % (args.src, exc))
        notes = []
        cand = build(live, notes)
        data = render(cand)
        errs = validate(live, load_json_text(data.decode("utf-8")))
        if errs:
            raise BuildError("self-check failed: " + "; ".join(errs))
        for n in notes:
            sys.stderr.write("build_settings_candidate: %s\n" % n)
        write_output(args.dst, data)
    except BuildError as exc:
        sys.stderr.write("build_settings_candidate: REFUSED: %s\n" % exc)
        return 1
    return 0


if __name__ == "__main__" and sys.argv[:1] != ["-c"]:
    sys.exit(main())
