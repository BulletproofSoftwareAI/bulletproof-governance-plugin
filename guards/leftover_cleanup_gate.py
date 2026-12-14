#!/usr/bin/env python3
"""Stop gate: never end a turn with the session's own leftovers silently still running.

WHY. A background shell left tailing a log, or a throwaway container started to test
something, keeps running long after the turn that started it, until the user notices
it in the status bar and has to ask for the cleanup. A note in the instructions does
not change that behaviour; a Stop gate does.

WHAT IT CHECKS. Things THIS session started, read from its own transcript:
  - background shells   Bash run_in_background -> "Command running in background
                        with ID: <id>. Output is being written to: <file>".
                        LIVE check: a running task's shell holds <file> open, a
                        finished or stopped one does not (asked with lsof). If lsof
                        is missing or cannot answer, the shell is not counted.
  - background agents   Agent result with status "async_launched" + agentId;
                        closed by a <task-notification> naming that id with a
                        terminal status (written as queue-operation / attachment
                        entries, so every raw line is scanned), or by TaskStop.
                        LIVE check: the agent's outputFile is still being written.
  - containers          Bash tool calls running `docker run --name X` or
                        `docker start|restart|unpause X..` whose call did not error.
                        LIVE check: `docker inspect`; only THROWAWAYS count (restart
                        policy "no"). Restarting a service (always / unless-stopped /
                        on-failure) is a repair, not a leftover.

WHEN IT BLOCKS. Something above is still running AND the assistant's visible text over
the last 3 turns does not name it (task id, description, agent id or container name).
The rule: stop it, or tell the user it is still running and why. Because the window is
3 turns, a leftover cannot be acknowledged once and then forgotten for the session.

LOOP SAFETY. One block per turn chain, using the shared stop_chain walk
(_vendor/stop_chain.py): if this gate already blocked in the chain, it passes.

FAILS OPEN. Any parse, lsof or docker error means "do not block on that item". A
missed nag is cheaper than a wrong block. Python 3.9+ stdlib only.

Configuration:
    LEFTOVER_CLEANUP_LSOF=<path>     lsof binary (default: first `lsof` on PATH,
                                     then /usr/sbin/lsof, /usr/bin/lsof)
    LEFTOVER_CLEANUP_DOCKER=<path>   docker binary (default: `docker` on PATH)
    operator_name in stop-gates.json (or STOP_GATES_CONFIG) words the block message;
    it never changes the verdict.

Output contract (Stop hook): {"decision":"block","reason":...} or {}.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# Bundled layout keeps the shared stop-chain walk in _vendor/ (owned by the
# validation-gate project); an installed flat layout has it beside this file.
sys.path.insert(1, os.path.join(os.path.dirname(os.path.abspath(__file__)), "_vendor"))
try:
    from stop_chain import own_block_in_chain
except Exception:  # shared walk missing -> treat every chain as already spent
    own_block_in_chain = None

OWN_SIGNATURES = ["LEFTOVERS STILL RUNNING."]


def _operator_name() -> str:
    """Message wording only, from the Stop gates' shared config (see guards/README.md)."""
    path = os.environ.get("STOP_GATES_CONFIG") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "stop-gates.json")
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        v = cfg.get("operator_name") if isinstance(cfg, dict) else None
        if isinstance(v, str) and v.strip():
            return v.strip()
    except (OSError, ValueError):
        pass
    return "the user"


def _lsof_path():
    env = os.environ.get("LEFTOVER_CLEANUP_LSOF")
    if env:
        return env
    found = shutil.which("lsof")
    if found:
        return found
    for p in ("/usr/sbin/lsof", "/usr/bin/lsof"):
        if os.access(p, os.X_OK):
            return p
    return None


def _docker_path():
    return os.environ.get("LEFTOVER_CLEANUP_DOCKER") or shutil.which("docker")


LSOF_TIMEOUT_S = 4
DOCKER_TIMEOUT_S = 6
MAX_ITEMS_CHECKED = 40
# An agent mid-tool-call (a 10-minute test run) writes nothing until it returns.
AGENT_STALE_S = 30 * 60

BG_SHELL_RE = re.compile(
    r"Command running in background with ID: (\w+)\. Output is being written to: (\S+?\.output)"
)
STOPPED_RE = re.compile(r"Successfully stopped task: (\w+)")
NOTIF_RE = re.compile(
    r"<task-id>\s*([\w-]+)\s*</task-id>.*?<status>\s*(\w+)\s*</status>", re.S
)
TERMINAL_STATUSES = {"completed", "failed", "stopped", "killed", "cancelled", "canceled", "error"}

DOCKER_START_RE = re.compile(r"\bdocker\s+(?:container\s+)?(run|start|restart|unpause)\b")
SHELL_SPLIT_RE = re.compile(r"&&|\|\||;|\||\n")
NAME_FLAG_RE = re.compile(r"--name(?:=|\s+)([A-Za-z0-9][A-Za-z0-9_.-]*)")


def emit_pass() -> None:
    print("{}")
    sys.exit(0)


def emit_block(reason: str) -> None:
    print(json.dumps({"decision": "block", "reason": reason}))
    sys.exit(0)


# --------------------------------------------------------------------------
# transcript reading
# --------------------------------------------------------------------------

def role_of(entry) -> str:
    msg = entry.get("message")
    if isinstance(msg, dict) and msg.get("role"):
        return msg["role"]
    return entry.get("type") or ""


def content_of(entry):
    msg = entry.get("message")
    if isinstance(msg, dict):
        c = msg.get("content")
        if isinstance(c, list):
            return c
        if isinstance(c, str):
            return [{"type": "text", "text": c}]
    return []


def result_text(block) -> str:
    c = block.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(
            b.get("text", "") for b in c if isinstance(b, dict) and b.get("type") == "text"
        )
    return ""


def read_entries(path: str):
    """(main-chain entries, ids closed by a task notification).

    Completion notices are not ordinary messages: they are written as
    `queue-operation` entries (top-level "content") and `attachment` entries
    (attachment.prompt). So the closure scan runs over every raw line, whatever its
    entry type."""
    entries = []
    closed = set()
    if not path:
        return entries, closed
    try:
        fh = open(path, "r", errors="ignore")
    except Exception:
        return entries, closed
    with fh:
        for line in fh:
            if "<task-notification>" in line:
                # json-escaped newlines keep the block on one physical line
                for tid, status in NOTIF_RE.findall(line):
                    if status.lower() in TERMINAL_STATUSES:
                        closed.add(tid)
            try:
                entry = json.loads(line)
            except Exception:
                continue
            if not isinstance(entry, dict) or entry.get("isSidechain"):
                continue
            entries.append(entry)
    return entries, closed


def is_genuine_user_prompt(entry) -> bool:
    """A real prompt from the user: role user, not meta, not only tool results."""
    if role_of(entry) != "user" or entry.get("isMeta"):
        return False
    msg = entry.get("message") or {}
    c = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(c, str):
        s = c.lstrip()
        return not (s.startswith("<task-notification>") or s.startswith("Stop hook feedback:"))
    if isinstance(c, list):
        return any(isinstance(b, dict) and b.get("type") == "text" for b in c) and not all(
            isinstance(b, dict) and b.get("type") == "tool_result" for b in c
        )
    return False


def recent_turns_text(entries, turns: int = 3) -> str:
    """Visible assistant text over the last `turns` turns (current included).

    Naming a still-running item in any of the last 3 turns counts as having told the
    user. A server they are actively using then does not cost a block every turn,
    while a forgotten leftover is raised again within 3 turns."""
    texts = []
    seen_prompts = 0
    for entry in reversed(entries):
        if is_genuine_user_prompt(entry):
            seen_prompts += 1
            if seen_prompts >= turns:
                break
            continue
        if role_of(entry) == "assistant":
            for b in content_of(entry):
                if isinstance(b, dict) and b.get("type") == "text":
                    texts.append(b.get("text", ""))
    return "\n".join(reversed(texts))


def docker_names_from_command(cmd: str):
    """Container names a command starts. Conservative: unknown -> nothing."""
    names = []
    for segment in SHELL_SPLIT_RE.split(cmd):
        m = DOCKER_START_RE.search(segment)
        if not m:
            continue
        verb = m.group(1)
        rest = segment[m.end():]
        if verb == "run":
            n = NAME_FLAG_RE.search(rest)
            if n:
                names.append(n.group(1))
            continue
        try:
            toks = shlex.split(rest, comments=False)
        except ValueError:
            toks = rest.split()
        skip_next = False
        for t in toks:
            if skip_next:
                skip_next = False
                continue
            if t.startswith("-"):
                # start/restart flags that take a value
                if t in ("-t", "--time", "--detach-keys", "--checkpoint", "--checkpoint-dir", "-s", "--signal"):
                    skip_next = True
                continue
            if t.startswith(("$", "`", ">", "<", "2>")) or "=" in t:
                break
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", t):
                names.append(t)
            else:
                break
    return names


def collect(entries):
    """Return (shells, agents, containers, closed_ids)."""
    tool_uses = {}  # tool_use_id -> (name, input)
    shells = {}  # id -> {"file":..., "desc":...}
    agents = {}  # agentId -> {"desc":..., "file":...}
    container_calls = []  # (tool_use_id, [names])
    closed = set()
    errored_tool_ids = set()

    for entry in entries:
        for b in content_of(entry):
            if not isinstance(b, dict):
                continue
            t = b.get("type")
            if t == "tool_use":
                tool_uses[b.get("id")] = (b.get("name"), b.get("input") or {})
                if b.get("name") == "Bash":
                    cmd = (b.get("input") or {}).get("command") or ""
                    if "docker" in cmd:
                        names = docker_names_from_command(cmd)
                        if names:
                            container_calls.append((b.get("id"), names))
            elif t == "tool_result":
                txt = result_text(b)
                if b.get("is_error"):
                    errored_tool_ids.add(b.get("tool_use_id"))
                m = BG_SHELL_RE.search(txt)
                if m:
                    _name, inp = tool_uses.get(b.get("tool_use_id"), (None, {}))
                    shells[m.group(1)] = {
                        "file": m.group(2),
                        "desc": (inp.get("description") or inp.get("command") or "")[:120],
                    }
                for s in STOPPED_RE.findall(txt):
                    closed.add(s)
            elif t == "text":
                txt = b.get("text", "")
                if "<task-notification>" in txt:
                    for tid, status in NOTIF_RE.findall(txt):
                        if status.lower() in TERMINAL_STATUSES:
                            closed.add(tid)
        # agent launches + TaskStop results carry structured toolUseResult
        tur = entry.get("toolUseResult")
        if isinstance(tur, dict):
            if tur.get("status") == "async_launched" and tur.get("agentId"):
                agents[str(tur["agentId"])] = {
                    "desc": (tur.get("description") or "")[:120],
                    "file": tur.get("outputFile") or "",
                }
            if tur.get("task_id") and "Successfully stopped" in json.dumps(tur)[:400]:
                closed.add(str(tur["task_id"]))

    containers = {}
    for tool_id, names in container_calls:
        if tool_id in errored_tool_ids:
            continue
        for n in names:
            containers[n] = True
    return shells, agents, list(containers), closed


# --------------------------------------------------------------------------
# live checks
# --------------------------------------------------------------------------

def shell_running(path: str):
    """True/False from lsof, or None if lsof could not answer."""
    if not path or not os.path.isabs(path):
        return None
    if not os.path.exists(path):
        return False
    lsof = _lsof_path()
    if not lsof:
        return None
    try:
        r = subprocess.run(
            [lsof, "-t", "--", path],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=LSOF_TIMEOUT_S, check=False,
        )
    except Exception:
        return None
    # lsof exits 1 with no output when nobody holds the file.
    return bool(r.stdout.strip())


def agent_alive(output_file: str):
    """An async agent's outputFile is (a link to) its own transcript, appended on every
    message. Missing -> gone (e.g. killed by a crash, so no completion notice was ever
    written). Not written for AGENT_STALE_S -> treat as dead, fail open. No path
    recorded (older transcripts) -> None, rely on the notification alone."""
    if not output_file:
        return None
    try:
        target = os.path.realpath(output_file)
        if not os.path.exists(target):
            return False
        return (time.time() - os.path.getmtime(target)) < AGENT_STALE_S
    except Exception:
        return None


def running_throwaways(names):
    """Of `names`, the running containers that are throwaways: restart policy "no" (or
    none). Returns None if docker could not answer."""
    if not names:
        return set()
    docker = _docker_path()
    if not docker:
        return None
    try:
        r = subprocess.run(
            [docker, "inspect", "--format",
             "{{.Name}}\t{{.State.Running}}\t{{.HostConfig.RestartPolicy.Name}}"] + list(names),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=DOCKER_TIMEOUT_S, check=False,
        )
    except Exception:
        return None
    # inspect exits 1 if ANY name is gone but still prints the ones it found.
    out = set()
    for ln in r.stdout.decode(errors="ignore").splitlines():
        parts = ln.strip().split("\t")
        if len(parts) != 3:
            continue
        name, running, policy = parts[0].lstrip("/"), parts[1], parts[2].strip()
        if running == "true" and policy in ("", "no"):
            out.add(name)
    if r.returncode != 0 and not out and not r.stdout.strip():
        # nothing printed: either all gone (fine) or docker is down (unknown)
        return set() if _docker_up(docker) else None
    return out


def _docker_up(docker: str) -> bool:
    try:
        r = subprocess.run([docker, "version", "--format", "{{.Server.Version}}"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=DOCKER_TIMEOUT_S, check=False)
        return r.returncode == 0
    except Exception:
        return False


def mentioned(text_lower: str, *needles) -> bool:
    """Is any needle (id, name or description) named in the reply, as a whole word?
    `web` must not match `website`; a 1-char needle is too weak to count."""
    for n in needles:
        n = (n or "").strip().lower()
        if len(n) < 2:
            continue
        if re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w-])", text_lower):
            return True
    return False


DESC_MAX = 30


def item_text(kind: str, ident: str, desc: str) -> str:
    """One leftover, short: Claude Code prints the whole Stop reason in the terminal."""
    desc = " ".join((desc or "").split())
    if len(desc) > DESC_MAX:
        desc = desc[:DESC_MAX - 1].rstrip() + "…"
    return '%s %s "%s"' % (kind, ident, desc) if desc else "%s %s" % (kind, ident)


def block_text(leftovers: list) -> str:
    """Two short lines: what is still running, then the rule."""
    return (
        "LEFTOVERS STILL RUNNING. %d started this session: %s.\n"
        "Stop each now (TaskStop task_id=<id>; container: docker stop + docker rm), or name it by id "
        "in your reply and say why it stays up. Never hand %s the cleanup."
        % (len(leftovers), "; ".join(leftovers), _operator_name())
    )


def main() -> None:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        emit_pass()
    if not isinstance(data, dict):
        emit_pass()

    entries, raw_closed = read_entries(data.get("transcript_path", ""))
    if not entries:
        emit_pass()

    if data.get("stop_hook_active"):
        if own_block_in_chain is None or own_block_in_chain(entries, OWN_SIGNATURES):
            emit_pass()

    shells, agents, containers, closed = collect(entries)
    closed |= raw_closed
    if not (shells or agents or containers):
        emit_pass()

    said = recent_turns_text(entries).lower()
    leftovers = []
    checked = 0

    for tid, info in shells.items():
        if tid in closed or checked >= MAX_ITEMS_CHECKED:
            continue
        checked += 1
        live = shell_running(info["file"])
        if not live:
            continue  # unknown -> fail open; not running -> fine
        if mentioned(said, tid, info["desc"]):
            continue
        leftovers.append(item_text("shell", tid, info["desc"]))

    for aid, info in agents.items():
        if aid in closed:
            continue
        if agent_alive(info.get("file", "")) is False:
            continue
        if mentioned(said, aid, info["desc"]):
            continue
        leftovers.append(item_text("agent", aid, info["desc"]))

    if containers:
        live = running_throwaways(containers[:MAX_ITEMS_CHECKED])
        if live is not None:
            for name in containers:
                if name in live and not mentioned(said, name):
                    leftovers.append(item_text("container", name, ""))

    if not leftovers:
        emit_pass()

    emit_block(block_text(leftovers))


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        print("{}")
        sys.exit(0)
