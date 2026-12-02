"""Change-impact gate hook: --pre (PreToolUse), --stop (Stop), --session-start (SessionStart). Spec §6-§8."""
from __future__ import annotations

import json
import os
import sys

# ---------------------------------------------------------------------------
# Constants. Registration lives in root-owned MANAGED settings: the install moves
# every user hook to managed-settings.json, and ~/.claude/settings.json holds
# none. MODE is read from there (§8.1, H-3).
# ---------------------------------------------------------------------------

GATE_FILE = os.path.abspath(__file__)
GATE_DIR = os.path.dirname(GATE_FILE)
INSTALLED_REL = os.path.join(".claude", "scripts", "governance")
MANAGED_SETTINGS = "/Library/Application Support/ClaudeCode/managed-settings.json"
SENTINEL = "/usr/local/governance-lib/change-impact-gate.mode"
MODE_KEY = "CHANGE_IMPACT_GATE_MODE"
TEST_HOME_VAR = "CHANGE_IMPACT_TEST_HOME"
TEST_TRUST_VAR = "CHANGE_IMPACT_TEST_TRUST_ANY"
GATED_TOOLS = {"Bash", "Edit", "Write", "MultiEdit", "NotebookEdit", "CronCreate", "CronDelete", "RemoteTrigger",
               "ScheduleWakeup"}
SETTINGS_READ_CAP = 4 * 1024 * 1024
SHADOW_RETENTION_DAYS = 30
PRUNE_ODDS = 50
APP_LOCK_TIMEOUT = 1.0
CTL = "/usr/local/governance-lib/change-impact-ctl.sh"

# ---------------------------------------------------------------------------
# T11 read-only fast path (Builder-3). Decided with str operations only, before
# the classifier (and with it `re`) is imported. It accepts a strict subset of
# what classify() already returns [] for (§2.5 step 5): one segment, a bare
# read-only head and arguments drawn from a charset with no shell meaning
# (no quotes, $, backticks, globs, ~, braces, redirects, separators,
# backslashes, comments or whitespace other than a space).
# tests/test_perf.py proves agreement with classify() over a cross-product
# corpus, and shadow_replay.py checks it on every real Bash call it replays.
# ---------------------------------------------------------------------------

FAST_MAX_LEN = 512
FAST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-./:@%+,=")
# Each is in the classifier's READ_ONLY_HEADS and has no special case in
# _words_read_only (no option of theirs writes or executes).
FAST_HEADS = frozenset({"ls", "pwd", "cat", "head", "tail", "wc", "stat", "grep", "du", "df", "which", "id",
                        "whoami", "uname", "echo", "basename", "dirname"})
FAST_GIT_SUBS = frozenset({"status", "log", "diff", "show", "rev-parse"})


def fast_read_only(cmd) -> bool:
    if not isinstance(cmd, str) or not cmd or len(cmd) > FAST_MAX_LEN:
        return False
    for ch in cmd:
        if ch not in FAST_CHARS:
            return False
    words = cmd.split(" ")
    words = [w for w in words if w]
    if not words:
        return False
    head = words[0]
    if head == "git":
        if len(words) < 2 or words[1] not in FAST_GIT_SUBS:
            return False
        return not any(w == "-c" or w.startswith("--output") or w == "--ext-diff" for w in words[2:])
    return head in FAST_HEADS


# Set by setup(); module-level so every helper sees the same context.
CTX = None
C = None   # change_impact_classifier, imported lazily
L = None   # impact_ledger, imported lazily


# ---------------------------------------------------------------------------
# Home, test mode, context (H-3, R4-H3, §18 R4-2)
# ---------------------------------------------------------------------------

NO_PW_HOME = "/nonexistent"


def _pw_home() -> str:
    """The password-database home, never $HOME (§16 H-3). A uid with no entry (a container
    run with --user <uid>, a CI sandbox) gets NO_PW_HOME: nothing is installed under it, so
    compute_test_mode is True and the state home is the test home or a fresh isolated dir."""
    import pwd
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except KeyError:
        return NO_PW_HOME


def _under(path: str, base: str) -> bool:
    base = base.rstrip("/")
    return path == base or path.startswith(base + "/")


def compute_test_mode(file_path: str, home: str) -> bool:
    """Test mode only when BOTH abspath and realpath of the gate lie outside the
    installed governance dir. Production hooks always name the installed path."""
    installed = os.path.join(home, INSTALLED_REL)
    installed_real = os.path.realpath(installed)
    a = os.path.dirname(os.path.abspath(file_path))
    r = os.path.dirname(os.path.realpath(file_path))
    return not any(_under(p, b) for p in (a, r) for b in (installed, installed_real))


class Context:
    def __init__(self, home: str, test_mode: bool, settings_path: str, sentinel_path: str, require_root: bool):
        self.home = home
        self.test_mode = test_mode
        self.settings_path = settings_path
        self.sentinel_path = sentinel_path
        self.require_root = require_root


def isolated_home() -> str:
    """CISO R4 (review of 3a9459f): test mode without a usable CHANGE_IMPACT_TEST_HOME gets a
    fresh per-process path under the temp dir (created only when something is written), never
    the pw home."""
    if not _ISOLATED:
        import tempfile
        _ISOLATED.append(os.path.join(tempfile.gettempdir(), "change-impact-isolated-%d-%s"
                                      % (os.getuid(), os.urandom(6).hex())))
    return _ISOLATED[0]


_ISOLATED = []


def make_context(test_mode: bool, env=None) -> Context:
    env = os.environ if env is None else env
    home = _pw_home()
    settings, sentinel, require_root = MANAGED_SETTINGS, SENTINEL, True
    if test_mode:
        th = env.get(TEST_HOME_VAR) or ""
        home = (th.rstrip("/") or "/") if (th.startswith("/") and os.path.isdir(th)) else isolated_home()
        settings = os.path.join(home, MANAGED_SETTINGS.lstrip("/"))
        sentinel = os.path.join(home, SENTINEL.lstrip("/"))
        if env.get(TEST_TRUST_VAR) == "1":
            require_root = False
    return Context(home, test_mode, settings, sentinel, require_root)


class IsolationRefused(Exception):
    """A test-isolation refusal (main: stderr line; --pre denies; nothing is written)."""


def isolation_guard(home: str) -> str:
    """[T18-FIX] With CHANGE_IMPACT_TEST_HOME set, the state home must BE that directory and
    never the pw home. Independent of compute_test_mode / _under: the T13 mutation run stubs
    every ``-> bool`` function, and a wrong test-mode answer would send the test suites' fixture
    ledgers into the real ~/.claude/state. Production hooks run under env -i with
    a fixed allowlist and never carry the variable."""
    th = os.environ.get(TEST_HOME_VAR)
    if th is None:
        return home
    want = th.rstrip("/") or "/"
    real = _pw_home().rstrip("/") or "/"
    if not want.startswith("/") or (home.rstrip("/") or "/") != want or want == real:
        raise IsolationRefused("change_impact_gate: refusing: %s is set (%r) but the state home resolved to %s; "
                               "a test run never reads or writes the real ~/.claude/state" % (TEST_HOME_VAR, th, home))
    return home


def _log_isolation_refused(mode: str, exc) -> None:
    try:
        th = os.environ.get(TEST_HOME_VAR) or ""
        want = th.rstrip("/") or "/"
        if (CTX is None or not want.startswith("/") or not os.path.isdir(want) or os.path.islink(want)
                or want == (_pw_home().rstrip("/") or "/")):
            return
        CTX.home = want
        log_row(base_row({}, mode.lstrip("-") or "main", None), "isolation_refused",
                detail_head=_mask(str(exc)[:200]))
    except Exception:  # noqa: BLE001 - the refusal itself already happened
        return


def setup() -> Context:
    global CTX
    CTX = make_context(compute_test_mode(GATE_FILE, _pw_home()))
    isolation_guard(CTX.home)
    # -I drops the script dir from sys.path; the governance dir is root-owned (H-3).
    if GATE_DIR not in sys.path:
        sys.path.insert(0, GATE_DIR)
    gov = os.path.join(CTX.home, INSTALLED_REL)
    if gov not in sys.path:
        sys.path.append(gov)
    return CTX


def _import_classifier():
    global C
    if C is None:
        import change_impact_classifier as mod
        C = mod
    return C


def _import_ledger():
    global L
    if L is None:
        import impact_ledger as mod
        mod.configure(CTX.home)
        L = mod
    return L


# ---------------------------------------------------------------------------
# Mode (§8.1, H-3, L-3)
# ---------------------------------------------------------------------------

def _trusted_bytes(path: str, require_root: bool, root_uid: int, check_parent: bool):
    """Bytes of a regular file, or None. With ``require_root``: owner root_uid,
    not group/world-writable, and (``check_parent``) a parent dir with the same
    properties. O_NOFOLLOW|O_NONBLOCK: a symlink or FIFO is never followed or
    waited on."""
    import stat
    try:
        if check_parent and require_root:
            pst = os.lstat(os.path.dirname(path))
            if (stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or pst.st_uid != root_uid
                    or pst.st_mode & 0o022):
                return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > SETTINGS_READ_CAP:
            return None
        if require_root and (st.st_uid != root_uid or st.st_mode & 0o022):
            return None
        chunks = []
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def resolve_mode(settings_path: str, sentinel_path: str, require_root: bool = True, root_uid: int = 0):
    """(mode, source). Process env is ignored. Anything untrusted or unclear is
    live; shadow is never entered from an untrusted source."""
    data = _trusted_bytes(sentinel_path, require_root, root_uid, check_parent=True)
    if data is not None and data.decode("utf-8", "replace").strip().lower() == "shadow":
        return "shadow", "sentinel"
    data = _trusted_bytes(settings_path, require_root, root_uid, check_parent=True)
    if data is not None:
        try:
            cfg = json.loads(data.decode("utf-8"))
            val = cfg.get("env", {}).get(MODE_KEY) if isinstance(cfg, dict) else None
            if isinstance(val, str) and val.strip().lower() == "shadow":
                return "shadow", "settings"
        except (ValueError, AttributeError, UnicodeDecodeError):
            pass
    return "live", "default"


def current_mode():
    return resolve_mode(CTX.settings_path, CTX.sentinel_path, CTX.require_root)


# ---------------------------------------------------------------------------
# Shadow log (§9.1, M-1: O_NOFOLLOW, owner checks)
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _shadow_dir() -> str:
    return os.path.join(isolation_guard(CTX.home), ".claude", "state", "change-impact-shadow")


def _prune_shadow(d: str) -> None:
    try:
        import random
        if random.randrange(PRUNE_ODDS) != 0:
            return
        import datetime
        cutoff = (datetime.datetime.now(datetime.timezone.utc).date()
                  - datetime.timedelta(days=SHADOW_RETENTION_DAYS)).isoformat()
        for name in os.listdir(d):
            if name.endswith(".jsonl") and len(name) == 16 and name[:10] < cutoff:
                os.unlink(os.path.join(d, name))
    except Exception:  # noqa: BLE001 - best effort
        return


def shadow_log(row: dict) -> None:
    """One JSONL row: umask 077, dir 0700, file 0600, single O_APPEND write.
    A logging failure is swallowed."""
    import stat
    try:
        d = _shadow_dir()
        old = os.umask(0o077)
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            st = os.lstat(d)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                return
            os.chmod(d, 0o700)
            import datetime
            day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
            path = os.path.join(d, day + ".jsonl")
            line = (json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8", "replace")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                    return
                os.fchmod(fd, 0o600)
                os.write(fd, line)
            finally:
                os.close(fd)
        finally:
            os.umask(old)
        _prune_shadow(d)
    except Exception:  # noqa: BLE001 - the log must never be why a call fails
        return


def _mask(text) -> str:
    if L is not None:
        return L.redact_secrets(text)
    import re
    return re.sub(r"[A-Za-z0-9+/=_-]{24,}", "<tok>", str(text or ""))


def _mask_quotes(cmd: str) -> str:
    if C is not None:
        try:
            return C.mask_quotes(cmd)
        except Exception:  # noqa: BLE001
            pass
    import re
    return re.sub(r"'[^']*'|\"[^\"]*\"", "'Q'", cmd)


def detail_head(tool: str, inp) -> str:
    """§9.1: Bash quote-masked with token runs replaced; Edit/Write the path;
    MCP the tool name plus sorted input keys. Masked (M-7), <= 200 chars."""
    try:
        if not isinstance(inp, dict):
            inp = {}
        if tool == "Bash":
            cmd = inp.get("command")
            text = _mask_quotes(cmd) if isinstance(cmd, str) else ""
        elif tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
            p = inp.get("notebook_path") if tool == "NotebookEdit" else inp.get("file_path")
            text = p if isinstance(p, str) else ""
        else:  # MCP and scheduling tools: the tool name is not secret, the keys are masked
            keys = _mask(",".join(sorted(str(k) for k in inp.keys())))
            return " ".join(("%s %s" % (tool, keys)).split())[:200]
        return _mask(" ".join(text.split()))[:200]
    except Exception:  # noqa: BLE001
        return ""


def _sha12(t: str) -> str:
    import hashlib
    return hashlib.sha256(t.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def base_row(payload: dict, path: str, key) -> dict:
    return {"session_id": payload.get("session_id"), "ledger_key": key, "agent_id": payload.get("agent_id"),
            "hook": "change_impact_gate", "path": path, "ts": _now_iso(), "mode": None, "mode_source": None,
            "outcome": None, "would_block": False, "level": None, "trigger_id": None, "tool": None,
            "target_sha12": [], "target_masked": [], "entries": [], "detail_head": ""}


def log_row(row: dict, outcome: str, **fields) -> None:
    r = dict(row)
    r.update(fields)
    r["outcome"] = outcome
    r["would_block"] = outcome in ("denied", "would_deny", "blocked", "would_block")
    shadow_log(r)


def internal_error(where: str, exc, payload=None, path="pre") -> None:
    msg = "change_impact_gate: %s: %s" % (exc.__class__.__name__ if isinstance(exc, BaseException) else "Error",
                                         str(exc)[:300])
    try:
        sys.stderr.write(_mask(msg) + "\n")
    except Exception:  # noqa: BLE001
        pass
    payload = payload if isinstance(payload, dict) else {}
    row = base_row(payload, path, None)
    log_row(row, "internal_error", detail_head=_mask(("%s: %s" % (where, msg))[:200]))


# ---------------------------------------------------------------------------
# --pre (§6)
# ---------------------------------------------------------------------------

def emit_deny(reason: str) -> None:
    sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                        "permissionDecision": "deny",
                                                        "permissionDecisionReason": reason}}) + "\n")


def _ledger_cli() -> str:
    return "/usr/bin/python3 " + os.path.join(GATE_DIR, "impact_ledger.py")


TAMPER_LEDGER_MSG = ("CHANGE-IMPACT GATE — direct edits to the impact ledger or its shadow log are not allowed. "
                     "Use {cli} (add/update/list/close/check/repair) as its own Bash call.")


def tamper_message(hits: list) -> str:
    ids = []
    for h in hits:
        if h.trigger_id not in ids:
            ids.append(h.trigger_id)
    cli = _ledger_cli()
    lines = []
    if "TAMPER-GOVSURFACE" in ids:
        lines.append("CHANGE-IMPACT GATE — this call moves, removes or disables the Claude governance surface "
                     "(~/.claude, its settings files, ~/.claude/scripts/governance, /usr/local/governance-lib, or "
                     "disableAllHooks). That is denied outright and no ledger entry can cover it.")
        lines.append("Targets: " + ", ".join(_mask(t) for h in hits for t in h.targets
                                             if h.trigger_id == "TAMPER-GOVSURFACE"))
        lines.append("If this change is genuinely needed, stop and tell the operator; quote trigger TAMPER-GOVSURFACE.")
    if "TAMPER" in ids or "TAMPER-STATEGLOB" in ids:
        if lines:
            lines.append("")
        lines.append(TAMPER_LEDGER_MSG.format(cli=cli))
        if "TAMPER-STATEGLOB" in ids:
            lines.append("This call reaches ~/.claude/state through a glob or a variable (TAMPER-STATEGLOB). Name "
                         "the state file explicitly instead.")
    if not lines:
        lines.append(TAMPER_LEDGER_MSG.format(cli=cli))
    return "\n".join(lines)


_DESTRUCTIVE_HINT = None


def _destructive_overlap(tool: str, inp: dict) -> bool:
    """Heuristic for §6.2's 'destructive_action_guard also matches' line (§13 row 9)."""
    global _DESTRUCTIVE_HINT
    if tool != "Bash" or not isinstance(inp.get("command"), str):
        return False
    import re
    if _DESTRUCTIVE_HINT is None:
        _DESTRUCTIVE_HINT = re.compile(
            r"\bdocker\b[^\n;&|]{0,200}?\brm\b|-X\s*=?\s*['\"]?DELETE\b|--request\s*=?\s*['\"]?DELETE\b"
            r"|\bgh\s+api\b[^\n;&|]{0,200}?\bDELETE\b|\bcompose\b[^\n;&|]{0,200}?\bdown\b|\brm\s+-\w*[rR]")
    return bool(_DESTRUCTIVE_HINT.search(inp["command"]))


def deny_message(tool: str, inp: dict, key: str, uncovered: list, ledger_err) -> str:
    """§6.2 exact template. ``uncovered``: [(hit, target)] in order."""
    import shlex
    cli = _ledger_cli()
    hits, targets = [], []
    for h, t in uncovered:
        if all(h.trigger_id != x.trigger_id for x in hits):
            hits.append(h)
        if t not in targets:
            targets.append(t)
    primary = hits[0]
    lines = ["CHANGE-IMPACT GATE — this call %s and no open ledger entry covers it." % primary.label, ""]
    for h in hits:
        lines.append("Trigger: %s (%s)" % (h.trigger_id, h.label))
    for t in targets:
        lines.append("Target:  %s" % _mask(t))
    lines.append("Tool:    %s" % tool)
    lines.append("Input:   %s" % detail_head(tool, inp))
    lines += ["",
              "Why: one changed key, port or config file can silently break the services that",
              "depend on it. The rule: every change that disables, revokes, moves, renames, archives",
              "or reconfigures something carries a ledger of what depends on it. Nothing is left",
              "silently broken.",
              "",
              "Do this, in order:",
              "1. Search for what depends on the target. Note exactly what you ran.",
              "   Where to look for this kind of change:"]
    seen = []
    for h in hits:
        hint = C.hint_for(h.trigger_id) if C is not None else None
        if h.trigger_id == "H-UNCLASSIFIABLE":
            hint = ("read the command and list every service, job, key or config it would change; then search "
                    "for each of those as you would for a classified change")
        if hint and hint not in seen:
            seen.append(hint)
            lines.append("   - " + hint)
    target_args = " ".join("--target " + shlex.quote(t) for t in targets)
    lines += ["   Always also: memory_recall on the target name.",
              "2. Run this as its OWN Bash call — nothing chained before or after it:",
              "",
              "%s add --session %s %s --change '<what you are changing and why>' --searched '<exact command or "
              "query you ran>' --search-summary '<what you found>' --dep '<dependent> :: <impact> :: fix'"
              % (cli, shlex.quote(key), target_args),
              "",
              "   --searched is repeatable: one exact command (or tool query, e.g. memory_recall \"<query>\") per",
              "   flag, copied verbatim from what you ran; never paraphrase or join several with ';'.",
              "   Repeat --dep once per dependent. If the search found nothing, replace every --dep",
              "   with: --none-reason '<why nothing depends on it>'",
              "3. Retry the original call. The entry covers it for 24h, in this session only.",
              "4. Before ending the turn, close out every 'fix' dependent:",
              "   %s update --session %s --entry E<n> --dep <n> --state verified --verify-cmd '<command you ran>' "
              "--evidence '<output excerpt>'" % (cli, shlex.quote(key)),
              "   A dependent the operator agrees to leave broken needs their exact words (--action accepted_by_operator "
              "--quote ...).",
              "   One handled later needs an Obsidian note (--action carried_forward --note "
              "'Projects/<folder>/<file>.md').",
              ""]
    if _destructive_overlap(tool, inp):
        lines.append("destructive_action_guard may separately require CONFIRMED_DESTRUCTIVE=1 after the operator confirms; "
                     "that token does not affect this ledger.")
    if ledger_err:
        lines.append("Your ledger file is unreadable (%s). First run: %s repair --session %s"
                     % (ledger_err, cli, shlex.quote(key)))
    if any(h.trigger_id == "H-UNCLASSIFIABLE" for h in hits):
        lines.append("This call could not be classified (too large or unparsable) and names a HIGH-risk keyword, "
                     "or is a shell command past a parser bound, so it is denied until a ledger entry covers its "
                     "class target.")
        lines.append("The operator can check the gate with: /bin/bash %s --status — and, if this is blocking legitimate "
                     "work, switch to log-only with: sudo /bin/bash %s --shadow" % (CTL, CTL))
    lines.append("If this denial is wrong, say so to the operator and quote trigger %s. Do not route around it."
                 % primary.trigger_id)
    return "\n".join(lines)


def _record_application(key: str, tool: str, inp: dict, covered_pairs: list, row: dict) -> None:
    import hashlib
    try:
        sha = hashlib.sha256(json.dumps(inp, sort_keys=True, default=str).encode("utf-8", "replace")).hexdigest()
        with L.lock(key, timeout=APP_LOCK_TIMEOUT):
            lg, err = L.load(key)
            if lg is None:
                log_row(row, "application_record_skipped", detail_head="ledger unreadable: %s" % (err or "absent"))
                return
            changed = False
            ts = _now_iso()
            for h, t in covered_pairs:
                e = L.covering_entry(lg, t)
                if e is None:
                    continue
                apps = e.get("applications")
                if not isinstance(apps, list):
                    apps = e["applications"] = []
                if len(apps) < L.MAX_APPLICATIONS:
                    apps.append({"ts": ts, "tool": tool, "trigger_id": h.trigger_id, "target": t,
                                 "input_sha256": sha})
                    changed = True
            if changed:
                L.save(key, lg)
    except Exception as exc:  # noqa: BLE001 - LockTimeout included; never blocks the call
        log_row(row, "application_record_skipped", detail_head=_mask("%s: %s" % (exc.__class__.__name__, exc))[:200])


def _classify(tool: str, inp: dict, cwd):
    """(hits, error). A classifier that raises is fail-closed only with a HIGH
    keyword (§16 H-8); otherwise the call is allowed and logged."""
    try:
        return C.classify_with_status(tool, inp, cwd)
    except Exception as exc:  # noqa: BLE001
        cls = None
        try:
            cls = C.keyword_class(C._raw_text(tool, inp))
        except Exception:  # noqa: BLE001
            cls = None
        if cls:
            return [C.unclassifiable_hit(cls)], None
        return [], "%s: %s" % (exc.__class__.__name__, str(exc)[:200])


# ---------------------------------------------------------------------------
# Actual-change check (spec §20.4-§20.7, W5-1)
# ---------------------------------------------------------------------------

F = None   # change_impact_fingerprint, imported lazily
FP_PROBLEM = "changed with no ledger entry"
FP_ERROR = "actual-change check error"
FP_UNREADABLE = "actual-change record unreadable"


def _import_fingerprint():
    global F
    if F is None:
        import change_impact_fingerprint as mod
        F = mod
    return F


FP_PRE_BUDGET = 2.5    # seconds for every probe of a --pre fingerprint together (review W5 M1)
FP_STOP_BUDGET = 5.0


def _fp_env(budget: float):
    import time
    return _import_fingerprint().Env(CTX.home, CTX.test_mode, deadline=time.monotonic() + budget)


def _fingerprint_point(key: str, payload: dict, targets: list, row: dict) -> None:
    """At every HIGH-class point: the first one saves the baseline, later ones add their
    watched targets. Never denies; a failure is a shadow row (§20.5)."""
    try:
        _import_fingerprint()
        env = _fp_env(FP_PRE_BUDGET)
        with L.lock(key, timeout=APP_LOCK_TIMEOUT):
            rec, err = F.load(L, key)
            if err:
                raise F.FingerprintError(err)
            if rec is None:
                rec = F.take_baseline(env, key, payload.get("cwd"), _now_iso(), targets)
                F.save(L, key, rec)
            elif F.add_point(env, rec, targets, payload.get("cwd")):
                F.save(L, key, rec)
    except Exception as exc:  # noqa: BLE001 - LockTimeout included; never blocks the call
        log_row(row, "fingerprint_error", detail_head=_mask("%s: %s" % (exc.__class__.__name__, exc))[:200])


def _fp_record_path(key: str) -> str:
    return os.path.join(isolation_guard(CTX.home), ".claude", "state", "impact-ledgers", "fingerprints",
                        key + ".json")


def _fingerprint_check(key: str, lg, row: dict) -> list:
    """Stop items for changed targets no ledger entry covers (§20.6). A covered change is
    acknowledged. A check error is one item (it blocks once per chain, never passes)."""
    items = []
    if not os.path.lexists(_fp_record_path(key)):
        return items
    try:
        _import_fingerprint()
        env = _fp_env(FP_STOP_BUDGET)
        with L.lock(key, timeout=APP_LOCK_TIMEOUT):
            rec, err = F.load(L, key)
            if err:
                items.append(("actual-change", None, None, FP_UNREADABLE + ": " + str(err)))
                return items
            if rec is None:
                return items
            states, sources, truncated = F.snapshot(env, rec)
            if truncated:
                log_row(row, "fingerprint_truncated", detail_head="over %d files" % F.MAX_FILES)
            now = _now_iso()
            uncovered = []
            for t, before, after in F.changes(rec, states, sources):
                e = L.change_covering_entry(lg, t)
                if e is not None:
                    F.acknowledge(rec, t, after, e.get("id"), now)
                    continue
                uncovered.append(t)
                items.append((t, None, None, FP_PROBLEM + ": " + F.short(before) + " → " + F.short(after)))
            rec["last_check"] = {"at": now, "changed": len(uncovered), "uncovered": uncovered,
                                 "compared": F.compared(rec, states, sources)}
            F.save(L, key, rec)
    except Exception as exc:  # noqa: BLE001
        log_row(row, "fingerprint_error", detail_head=_mask("%s: %s" % (exc.__class__.__name__, exc))[:200])
        items.append(("actual-change", None, None, FP_ERROR + " (" + exc.__class__.__name__ + ")"))
    return items


def run_pre(raw: str) -> None:
    try:
        payload = json.loads(raw) if raw.strip() else None
    except ValueError:
        return
    if not isinstance(payload, dict):
        return
    tool = payload.get("tool_name")
    if not isinstance(tool, str) or (tool not in GATED_TOOLS and not tool.startswith("mcp__")):
        return  # O(1): nothing imported
    inp = payload.get("tool_input")
    if not isinstance(inp, dict):
        inp = {}
    if tool == "Bash" and fast_read_only(inp.get("command")):
        return  # T11: clearly read-only, classify() would return []
    try:
        _import_classifier()
    except Exception as exc:  # noqa: BLE001 - a missing module allows (§1)
        internal_error("import classifier", exc, payload)
        return
    hits, err = _classify(tool, inp, payload.get("cwd"))
    if not hits and not err:
        return  # the common case: no ledger import, no row
    try:
        _import_ledger()
    except Exception as exc:  # noqa: BLE001
        internal_error("import ledger", exc, payload)
        return
    key = L.ledger_key(payload)
    row = base_row(payload, "pre", key)
    row["tool"] = tool
    row["detail_head"] = detail_head(tool, inp)
    if err:
        sys.stderr.write("change_impact_gate: classify: %s\n" % _mask(err))
        log_row(row, "internal_error")
        return
    if not hits:
        return
    level = C.overall_level(hits)
    sel = [h for h in hits if h.level == level]
    row["level"] = level
    row["trigger_id"] = sel[0].trigger_id
    all_targets = []
    for h in sel:
        for t in h.targets:
            if t not in all_targets:
                all_targets.append(t)
    row["target_sha12"] = [_sha12(t) for t in all_targets]
    row["target_masked"] = [_mask(t) for t in all_targets]
    if level == "broad":
        log_row(row, "broad_logged")
        return
    _fingerprint_point(key, payload, all_targets, row)
    mode, source = current_mode()
    row["mode"], row["mode_source"] = mode, source
    if level == "tamper":
        if mode == "shadow":
            log_row(row, "would_deny")
            return
        log_row(row, "denied")
        emit_deny(tamper_message(sel))
        return
    lg, lerr = L.load(key)
    pairs = [(h, t) for h in sel for t in h.targets]
    uncovered = [(h, t) for h, t in pairs if not L.covered(lg, t)]
    if not uncovered:
        # Builder-2c (G3, L4): name the covering entries in the row, so the
        # abandon guard and the Stop search check still see this application
        # when the ledger record is skipped (lock timeout) or the target is masked.
        idents = []
        for _h, t in pairs:
            e = L.covering_entry(lg, t)
            it = {"id": e.get("id"), "created_at": e.get("created_at")} if e is not None else None
            if it is not None and it not in idents:
                idents.append(it)
        row["entries"] = idents
        _record_application(key, tool, inp, pairs, row)
        log_row(row, "allowed_covered")
        return
    utargets = []
    for _h, t in uncovered:
        if t not in utargets:
            utargets.append(t)
    row["target_sha12"] = [_sha12(t) for t in utargets]
    row["target_masked"] = [_mask(t) for t in utargets]
    row["trigger_id"] = uncovered[0][0].trigger_id
    if mode == "shadow":
        log_row(row, "would_deny")
        return
    log_row(row, "denied")
    emit_deny(deny_message(tool, inp, key, uncovered, lerr))


# ---------------------------------------------------------------------------
# --stop (§7.1-§7.3, §8.2, H-6, H-7, M-3, M-5, M-6)
# ---------------------------------------------------------------------------

OWN_SIGNATURES = ["CHANGE-IMPACT LEDGER OPEN", "CHANGE-IMPACT EVIDENCE UNVERIFIABLE"]
MAX_TX_BYTES = 256 * 1024 * 1024
MAX_SUBAGENT_FILES = 20
STAMP_GUARD_SECONDS = 15 * 60
MAX_REASON_ITEMS = 15
ASK_TOOLS = {"AskUserQuestion", "mcp__AskUserQuestion__AskUserQuestion"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
STOP_FEEDBACK_PREFIX = "Stop hook feedback:"
_TAG_SPANS = None
_ASK_PAIR = None


def emit_stop_pass() -> None:
    sys.stdout.write("{}\n")


def emit_block(reason: str) -> None:
    sys.stdout.write(json.dumps({"decision": "block", "reason": reason}) + "\n")


def _strip_tag_spans(text: str) -> str:
    """M-3: drop spans that are tool or harness output, not the operator's words."""
    global _TAG_SPANS
    if _TAG_SPANS is None:
        import re
        _TAG_SPANS = re.compile(r"<(system-reminder|bash-stdout|bash-stderr|bash-input|local-command-stdout|"
                                r"local-command-stderr|command-[a-z-]+)>[\s\S]*?</\1>")
    return _TAG_SPANS.sub(" ", text)


def _content_blocks(entry: dict):
    msg = entry.get("message")
    c = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(c, str):
        return [{"type": "text", "text": c}]
    return c if isinstance(c, list) else []


def _role(entry: dict) -> str:
    msg = entry.get("message")
    if isinstance(msg, dict) and msg.get("role"):
        return msg["role"]
    return entry.get("type") or ""


def _result_text(block: dict) -> str:
    c = block.get("content")
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(b.get("text", "") for b in c if isinstance(b, dict) and isinstance(b.get("text"), str))
    return ""


class TxScan:
    """One streaming pass over the main transcript (and, when evidence is needed,
    up to 20 subagent transcripts), keeping only what the checks need (H-7)."""

    def __init__(self, lg, applied=frozenset()):
        self.verify_keys = set()     # norm(command) or "tool:<name lower>"
        self.verify_bash = {}        # norm(command) -> (recorded command, prefilter tokens)
        self.evidences = set()       # norm(evidence)
        self.search = {}             # norm(search command) -> (recorded command, prefilter tokens)
        self.quotes = set()          # norm(quote)
        for e in (lg or {}).get("entries") or []:
            if not isinstance(e, dict) or e.get("status") == "abandoned":
                continue
            if entry_applied(e, applied) and not e.get("_search_by"):
                for c in (e.get("dependents_search") or {}).get("commands") or []:
                    if isinstance(c, str):
                        for part in L.search_parts(c):
                            self.search[L.search_part_key(part)] = (part, _prefilter_part(part))
            for d in e.get("dependents") or []:
                if not isinstance(d, dict):
                    continue
                if d.get("state") == "verified" and isinstance(d.get("verification"), dict):
                    vc = d["verification"].get("command")
                    k = verify_key(vc)
                    self.verify_keys.add(k)
                    if isinstance(vc, str) and not k.startswith("tool:") and k:
                        self.verify_bash[k] = (vc, _prefilter(vc))
                    ev = L.norm(d["verification"].get("evidence"))
                    if ev:
                        self.evidences.add(ev)
                elif d.get("state") == "accepted" and L.norm(d.get("acceptance_quote")):
                    self.quotes.add(L.norm(d.get("acceptance_quote")))
        self.pending = {}            # tool_use_id -> [("v", verify key) | ("s", search key)]
        self.paired = {}             # verify key -> [(norm(result text), position)]
        self.ran = set()             # verify keys with an executed, paired result
        self.verify_cwd = {}
        self.ev_inputs = {}          # norm(evidence) -> [position of a tool input containing it]
        self.search_found = set()
        self.search_texts = {}       # part key -> [normalised tool input that evidenced it] (CISO R2)
        self.search_seen = set()     # part keys matched by a call that did not count (block wording)
        self.written = set()
        self.gate_state = set()      # the gate's own ledger and Stop detail files (gate_state_files)
        self.ask_ids = set()
        self.quote_times = {}        # norm(quote) -> [datetime]
        self.chain = []
        self.unreadable = None       # None or a reason string
        self.written_unknown = []    # R2-3: positions after which the written-set is incomplete
        self._fidx = 0
        self._seq = 0

    def _pos(self, entry: dict):
        """(file index, line sequence, timestamp): G5 ordering of inputs and results."""
        return (self._fidx, self._seq, L.parse_iso(entry.get("timestamp")))

    def _note_bash_writes(self, cmd: str, cwd, pos=None) -> None:
        """G2: files written by a Bash command (redirects, tee, cp/mv/install/
        ln/rsync/ditto destinations, dd of=, sed/perl -i), parsed with the
        classifier's own redirect and word parsers."""
        if not any(x in cmd for x in (">", "tee", "cp", "mv", "install", "ln", "rsync", "dd", "ditto", "sed",
                                      "perl")):
            return
        try:
            _import_classifier()
            P = C.prepare(cmd)
            toks, cds = [], []
            for _pos, _trunc, words in C.iter_redirects(P.s, P.cb):
                toks.extend(words)
            for seg in P.segs[:500]:
                words = C.seg_words(P.cb, seg, 64)
                h = C.head_of(words)
                args = words[1:]
                if h == "tee":
                    toks.extend(C._opt_args(args))
                elif h in ("cp", "mv", "install", "ln", "rsync", "ditto", "scp"):
                    a = C._opt_args(args, ("-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "-e", "-t",
                                           "--target-directory"))
                    tdir = [args[i + 1] for i, w in enumerate(args[:-1]) if w in ("-t", "--target-directory")]
                    if tdir:
                        toks.extend(tdir[0].rstrip("/") + "/" + os.path.basename(s.rstrip("/")) for s in a)
                    elif len(a) >= 2:
                        toks.append(a[-1])
                        toks.extend(a[-1].rstrip("/") + "/" + os.path.basename(s.rstrip("/")) for s in a[:-1])
                elif h == "dd":
                    toks.extend(w[3:] for w in args if w.startswith("of="))
                elif h in ("sed", "perl"):
                    toks.extend(C._sed_perl_files(h, args) or [])
                elif h == "cd" and args:
                    cds.append(args[0])
            if len(P.segs) > 500 or len(toks) > 200 or len(cds) > 8:
                raise ValueError("too many segments or write targets to track")
        except Exception:  # noqa: BLE001 - R2-3: fail CLOSED, the written-set is unknown from here on
            self.written_unknown.append(pos)
            return
        bases = [cwd] + [L._resolve(d, cwd) for d in cds]
        for t in toks:
            if not isinstance(t, str) or not t or t.startswith("-") or t.startswith("/dev/") or ":" in t:
                continue
            for b in bases:
                p = L._resolve(t, b)
                self.written.add(p)
                try:
                    self.written.add(os.path.realpath(p))
                except (OSError, ValueError):
                    pass

    # -- per-entry processing -------------------------------------------------
    def _tool_use(self, b: dict, entry: dict, main: bool) -> None:
        name = b.get("name") if isinstance(b.get("name"), str) else ""
        inp = b.get("input") if isinstance(b.get("input"), dict) else {}
        tid = b.get("id")
        cmd = inp.get("command") if name == "Bash" and isinstance(inp.get("command"), str) else None
        is_cli = cmd is not None and L.is_ledger_cli_command(cmd)
        if cmd is not None:
            text = cmd
        else:
            try:
                text = json.dumps(inp)
            except (TypeError, ValueError):
                text = ""
        pos = self._pos(entry)
        cwd = entry.get("cwd") if isinstance(entry.get("cwd"), str) else None
        if not is_cli and self.evidences:
            n = L.norm(text)
            for ev in self.evidences:
                if ev in n:
                    self.ev_inputs.setdefault(ev, []).append(pos)
        roles = []
        if cmd is not None and not is_cli and (self.verify_bash or self.search):
            n = L.norm(cmd)
            for k, (rec, toks) in self.verify_bash.items():
                if all(t in n for t in toks) and L.command_equals(cmd, rec):
                    roles.append(("v", k, None))
                    self.verify_cwd.setdefault(k, cwd)
            units = None
            for s, (part, toks) in self.search.items():
                if s in self.search_found or not all(t in n for t in toks):
                    continue
                if units is None:
                    units, pure_and = L.ran_search_units(cmd)
                # Adversarial D3: within one pipeline; a unit after && counts only in a pure &&
                # chain whose result is not an error ("s!"); a unit after || never counts.
                for unit, how in units:
                    if L.part_in_unit(part, unit):
                        self.search_seen.add(s)
                        if how == "":
                            roles.append(("s", s, None))
                            break
                        if how == "&&" and pure_and:
                            roles.append(("s!", s, None))
                            break
        elif cmd is None and self.search:
            blob = None
            for s, (part, _toks) in self.search.items():
                if s in self.search_found:
                    continue
                tp = L.tool_part(part)
                if tp and L.tool_name_matches(name, tp[0]):
                    if L.tool_query_matches(tp[1], inp):
                        if blob is None:
                            try:
                                blob = L.norm(json.dumps(inp, sort_keys=True))
                            except (TypeError, ValueError):
                                blob = ""
                        roles.append(("s", s, blob))
                        continue
                    if name.lower().startswith("mcp__"):
                        continue    # D2: an MCP part needs the token-wise query match, no fallback
                if _is_search_tool(name) and _search_tool_match(name, inp, s):
                    if blob is None:
                        try:
                            blob = L.norm(json.dumps(inp, sort_keys=True))
                        except (TypeError, ValueError):
                            blob = ""
                    roles.append(("s", s, blob))
        if cmd is not None and not is_cli and self.verify_keys:
            self._note_bash_writes(cmd, cwd, pos)    # G2 / R2-1: Bash- and tool-based verifies both need it
        tk = "tool:" + name.lower()
        if tk in self.verify_keys:
            roles.append(("v", tk, _read_paths(name, inp, cwd)))
            self.verify_cwd.setdefault(tk, cwd)
        if roles and isinstance(tid, str):
            self.pending[tid] = roles
        if name in WRITE_TOOLS:
            p = inp.get("notebook_path") if name == "NotebookEdit" else inp.get("file_path")
            if isinstance(p, str) and p.startswith("/"):
                self.written.add(os.path.normpath(p))
                try:
                    self.written.add(os.path.realpath(p))
                except (OSError, ValueError):
                    pass
        if main and name in ASK_TOOLS and isinstance(tid, str):
            self.ask_ids.add(tid)

    def _match_quotes(self, text: str, when) -> None:
        if not self.quotes or when is None:
            return
        n = L.norm(text)
        for q in self.quotes:
            if q in n:
                self.quote_times.setdefault(q, []).append(when)

    def _ask_answers(self, entry: dict, text: str):
        global _ASK_PAIR
        tur = entry.get("toolUseResult")
        if isinstance(tur, dict) and isinstance(tur.get("answers"), dict):
            return [v for v in tur["answers"].values() if isinstance(v, str)]
        if _ASK_PAIR is None:
            import re
            _ASK_PAIR = re.compile(r'"((?:[^"\\]|\\.)*)"="((?:[^"\\]|\\.)*)"')
        return [m.group(2) for m in _ASK_PAIR.finditer(text)]

    def feed(self, entry: dict, main_file: bool) -> None:
        if not isinstance(entry, dict):
            return
        self._seq += 1
        side = bool(entry.get("isSidechain")) or not main_file
        role = _role(entry)
        blocks = _content_blocks(entry)
        if role == "assistant":
            for b in blocks:
                if isinstance(b, dict) and b.get("type") == "tool_use":
                    self._tool_use(b, entry, not side)
            return
        if role != "user":
            return
        results = [b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_result"]
        if results:
            when = L.parse_iso(entry.get("timestamp"))
            pos = self._pos(entry)
            for b in results:
                tid = b.get("tool_use_id")
                text = _result_text(b)
                roles = self.pending.pop(tid, None) if isinstance(tid, str) else None
                if roles and _executed(b, text):
                    nt = L.norm(text)
                    for kind, k, reads in roles:
                        if kind == "v":
                            self.ran.add(k)
                            self.paired.setdefault(k, []).append((nt, pos, reads))
                        else:
                            # Adversarial N3 (review of 1a48a56): a search-type part after && whose
                            # command exited 1 with no other output found nothing, which is a result.
                            if kind == "s!" and b.get("is_error") and not (
                                    text.strip() in ("Exit code 1", "Error: Exit code 1") and L.is_search_command(k)):
                                continue
                            self.search_found.add(k)
                            if reads:
                                self.search_texts.setdefault(k, []).append(reads)
                if not side and tid in self.ask_ids:
                    for ans in self._ask_answers(entry, text):
                        self._match_quotes(ans, when)
            return
        if side:
            return
        text = "\n".join(b.get("text", "") for b in blocks
                         if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str))
        minimal = {"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": text}]}}
        if text.lstrip().startswith(STOP_FEEDBACK_PREFIX):
            self.chain.append(minimal)
        else:
            self.chain = [minimal]
        if entry.get("isMeta") or entry.get("isCompactSummary"):
            return
        when = L.parse_iso(entry.get("timestamp"))
        for b in blocks:
            if not (isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)):
                continue
            t = b["text"].lstrip()
            if t.startswith(STOP_FEEDBACK_PREFIX) or t.startswith("[Request interrupted"):
                continue
            self._match_quotes(_strip_tag_spans(b["text"]), when)

    # -- streaming --------------------------------------------------------------
    def run(self, transcript_path, key: str, with_subagents: bool) -> "TxScan":
        if not isinstance(transcript_path, str) or not transcript_path:
            self.unreadable = "no transcript path"
            return self
        # G1b: a transcript path inside <project>/<key>/subagents/ names a
        # subagent file; the root transcript is <project>/<key>.jsonl and the
        # subagent dir is the path's own dir. (Real Stop payloads carry the
        # root path; §3.4 accepts both shapes, so both are read the same way.)
        sub_dir = os.path.dirname(transcript_path)
        if os.path.basename(sub_dir) == "subagents" and os.path.basename(os.path.dirname(sub_dir)) == key:
            transcript_path = os.path.join(os.path.dirname(os.path.dirname(sub_dir)), key + ".jsonl")
        files = [(transcript_path, True)]
        if with_subagents:
            import glob
            pat = os.path.join(os.path.dirname(transcript_path), glob.escape(key), "subagents", "*.jsonl")
            subs = []
            for p in glob.glob(pat):
                try:
                    subs.append((os.stat(p).st_mtime, p))
                except OSError:
                    self.written_unknown.append(None)   # R2-3: an unread subagent file
                    continue
            subs.sort(reverse=True)
            if len(subs) > MAX_SUBAGENT_FILES:
                self.written_unknown.append(None)   # R2-3: writes in unread subagent files are unseen
            files += [(p, False) for _m, p in subs[:MAX_SUBAGENT_FILES]]
        total = 0
        sizes = []
        for p, main in files:
            try:
                sz = os.stat(p).st_size
            except OSError:
                if main:
                    self.unreadable = "transcript missing"
                    return self
                self.written_unknown.append(None)
                continue
            total += sz
            sizes.append((p, main))
        if total > MAX_TX_BYTES:
            self.unreadable = "transcript over 256 MiB"
            return self
        for i, (p, main) in enumerate(sizes):
            self._fidx = i
            self._seq = 0
            try:
                with open(p, "rb") as fh:
                    for raw in fh:
                        if not raw.strip():
                            continue
                        try:
                            entry = json.loads(raw.decode("utf-8", "replace"))
                        except ValueError:
                            continue
                        self.feed(entry, main)
            except OSError:
                if main:
                    self.unreadable = "transcript unreadable"
                    return self
                self.written_unknown.append(None)
            except Exception as exc:  # noqa: BLE001 - R2-3: a scan error is "unverifiable" (H-7), never a pass
                self.unreadable = "transcript scan error (%s)" % exc.__class__.__name__
                return self
        return self


def verify_key(cmd) -> str:
    if isinstance(cmd, str) and cmd.strip().lower().startswith("tool:"):
        return "tool:" + cmd.strip()[5:].strip().lower()
    return L.norm(cmd)


SEARCH_TOOLS = {"Grep", "Glob"}
SEARCH_TOOL_SUFFIXES = ("memory_recall", "rag_search", "memory_search")


def _prefilter_part(part) -> list:
    """Words every executed Bash form of a search part contains (cheap test first)."""
    out = []
    for seg in part:
        out.extend(w for w in seg.split(" ")[1:] if len(w) >= 2)
        head = seg.split(" ")[0]
        if head:
            out.append(head)
    return out[:32]


def _prefilter(cmd) -> list:
    """Words every executed form of ``cmd`` contains (cheap test before the
    shlex-based canonical comparison)."""
    out = []
    for seg in L.canon_command(cmd)[0]:
        out.extend(w for w in seg.split(" ")[1:] if len(w) >= 2)
        head = seg.split(" ")[0]
        if head:
            out.append(head)
    return out[:32]


def _executed(block: dict, text: str) -> bool:
    """Builder-2c (G4, G6): the tool actually ran. A Bash command that exited
    non-zero ran (``Exit code N``); a hook denial, permission refusal,
    interruption or tool_use_error did not."""
    if not block.get("is_error"):
        return True
    t = text.lstrip()
    if t.startswith("Error: "):
        t = t[7:]
    return t.startswith("Exit code ")


def _is_search_tool(name: str) -> bool:
    return name in SEARCH_TOOLS or name.lower().endswith(SEARCH_TOOL_SUFFIXES)


def _search_tool_match(name: str, inp: dict, s: str) -> bool:
    """A non-Bash search tool evidences ``s`` (normalised) when ``s`` is a
    substring of its input (§5 item 3: the query or pattern itself), or when
    ``s`` starts with the tool's name and contains its pattern/query."""
    try:
        blob = L.norm(json.dumps(inp, sort_keys=True))
    except (TypeError, ValueError):
        return False
    if len(s) >= 8 and s in blob:
        return True
    low = name.lower()
    short = next((x for x in ("grep", "glob") + SEARCH_TOOL_SUFFIXES if low == x or low.endswith(x)), None)
    first = s.split(" ", 1)[0]
    if short is None or not first.endswith(short):
        return False
    primary = inp.get("pattern") or inp.get("query") or inp.get("q")
    p = L.norm(primary) if isinstance(primary, str) else ""
    return len(p) >= 3 and p in s


class _AllPaths:
    """R2-3: a written-set that contains every path. ``is_trivial_verify``
    with it answers "does this command only read files (or print/filter)?"."""

    def __contains__(self, item) -> bool:
        return True

    def __bool__(self) -> bool:
        return True


ALL_PATHS = _AllPaths()
READ_PATH_KEYS = ("file_path", "notebook_path", "path")
DIR_DEFAULT_TOOLS = {"Grep", "Glob"}


def _read_paths(name: str, inp: dict, cwd):
    """R2-1: the paths a tool-based verification reads (Read, NotebookRead,
    Grep, Glob and any tool with a file_path/notebook_path/path input).
    Grep and Glob without a path search the cwd. A tool that names no path
    returns () (it reads no session file)."""
    out = []
    for k in READ_PATH_KEYS:
        v = inp.get(k)
        if isinstance(v, str) and v.strip():
            out.append(L._resolve(v.strip(), cwd))
    if not out and name in DIR_DEFAULT_TOOLS:
        out.append(L._resolve(cwd or "/", "/"))
    return tuple(out)


def _reads_written(reads, written) -> bool:
    """A read path is a written file, or a directory holding one."""
    for r in reads:
        if r in written:
            return True
        try:
            if os.path.realpath(r) in written:
                return True
        except (OSError, ValueError):
            pass
        pre = r.rstrip("/") + "/"
        if any(w.startswith(pre) for w in written):
            return True
    return False


def _reads_gate_state(reads, gate_state) -> bool:
    """A read path IS one of the gate's own state files. Exact files only: unlike
    _reads_written, a directory that merely holds them (the home, ~/.claude) does not count,
    so an ordinary search from the working directory is not flagged."""
    for r in reads:
        if r in gate_state or os.path.normpath(r) in gate_state:
            return True
        try:
            if os.path.realpath(r) in gate_state:
                return True
        except (OSError, ValueError):
            pass
    return False


UNKNOWN_WRITES = ("verified, but a Bash command this session could not be parsed for writes; verify with a command "
                  "that does not read session files")


def superseded_view(lg, applied=frozenset()):
    """[T18-FIX] The ledger as the Stop checks see it: a closed entry E1 with superseded_by E2
    (E2 valid, not abandoned, not itself superseded, covering every E1 target) keeps its
    dependents checked but hands its search check to E2 (``_search_by``), and E2 counts as
    applied when E1 was. Anything else leaves E1 to be checked as it is. Never written back."""
    if not isinstance(lg, dict):
        return lg
    entries = [e for e in lg.get("entries") or [] if isinstance(e, dict)]
    # Only a string id can name or be named by superseded_by. An entry with any other id is
    # left as it is, for validate_entry to report (a list or dict id used to raise here).
    entries = [e for e in entries if isinstance(e.get("id"), str)]
    by_id = dict((e.get("id"), e) for e in entries)
    flags, moved = {}, {}
    for e in entries:
        s2 = e.get("superseded_by")
        succ = by_id.get(s2) if isinstance(s2, str) and s2 != e.get("id") else None
        if (e.get("status") != "closed" or not isinstance(succ, dict) or succ.get("status") == "abandoned"
                or succ.get("superseded_by") or L.validate_entry(succ, check_notes=False)
                or not L.targets_cover(succ.get("targets"), e.get("targets"))):
            continue
        flags[e.get("id")] = s2
        if entry_applied(e, applied):
            moved.setdefault(s2, []).extend(e.get("applications") or [
                {"ts": e.get("created_at"), "tool": "superseded", "trigger_id": "SUPERSEDED",
                 "target": (e.get("targets") or ["?"])[0], "input_sha256": "0" * 64}])
    if not flags:
        return lg
    view = dict(lg)
    out = []
    for e in lg.get("entries") or []:
        if not (isinstance(e, dict) and isinstance(e.get("id"), str)):
            pass
        elif e.get("id") in flags:
            e = dict(e, _search_by=flags[e.get("id")])
        elif e.get("id") in moved:
            e = dict(e, applications=list(e.get("applications") or []) + moved[e.get("id")])
        out.append(e)
    view["entries"] = out
    return view


def entry_applied(e: dict, applied) -> bool:
    """G3: the gate allowed a call this entry covered: an ``applications``
    record, or a shadow row naming the entry (the record may have been skipped)."""
    return bool(e.get("applications")) or L.entry_ident(e) in applied


def _before(i, r) -> bool:
    """G5: is tool input position ``i`` at or before result position ``r``?
    Same file: line order. Different files: timestamps; a missing timestamp
    counts as before (fail toward a block)."""
    fi, si, ti = i
    fr, sr, tr = r
    if fi == fr:
        return si < sr
    if ti is None or tr is None:
        return True
    return ti <= tr


def _needs_transcript(lg, applied=frozenset()) -> bool:
    for e in (lg or {}).get("entries") or []:
        if not isinstance(e, dict) or e.get("status") == "abandoned":
            continue
        if entry_applied(e, applied):
            return True
        for d in e.get("dependents") or []:
            if isinstance(d, dict) and d.get("state") in ("accepted", "verified"):
                return True
    return False


ABANDONED_APPLIED = ("entry invalid: abandoned, but the gate allowed a call this entry covered (shadow log); "
                     "it was applied")


def ledger_problems(lg, applied=frozenset()) -> list:
    """Ledger-only problems: [(entry_id, dep_n or None, name or None, problem)]."""
    out = []
    for e in (lg or {}).get("entries") or []:
        if not isinstance(e, dict):
            continue
        eid = e.get("id") or "E?"
        probs = L.validate_entry(e, check_notes=False)
        if probs:
            out.append((eid, None, None, "entry invalid: " + probs[0]))
            continue
        if e.get("status") == "abandoned":
            if L.entry_ident(e) in applied:
                why = getattr(applied, "unknown", None)
                out.append((eid, None, None, ABANDONED_APPLIED if not why else
                            "entry invalid: abandoned, but the shadow log cannot be read in full (%s), so the gate "
                            "cannot confirm it was never applied" % why))
            continue
        for d in e.get("dependents") or []:
            if not isinstance(d, dict):
                continue
            if d.get("state") == "planned":
                out.append((eid, d.get("n"), d.get("name"), "still planned (action fix)"))
            elif d.get("state") == "carried_forward":
                if L.note_problem(d.get("obsidian_note"), d.get("name"), strict=False):
                    out.append((eid, d.get("n"), d.get("name"),
                                "carried_forward note missing or does not name it: %s" % d.get("obsidian_note")))
    return out


def unverifiable_items(lg, why: str, applied=frozenset()) -> list:
    out = []
    for e in (lg or {}).get("entries") or []:
        if not isinstance(e, dict) or e.get("status") == "abandoned" or L.validate_entry(e, check_notes=False):
            continue
        eid = e.get("id") or "E?"
        for d in e.get("dependents") or []:
            if isinstance(d, dict) and d.get("state") in ("accepted", "verified"):
                out.append((eid, d.get("n"), d.get("name"), "%s evidence unverifiable: %s" % (d.get("state"), why)))
        if entry_applied(e, applied) and not e.get("_search_by"):
            out.append((eid, None, None, "dependents search unverifiable: %s" % why))
    return out


def transcript_problems(lg, tx: TxScan, applied=frozenset()) -> list:
    out = []
    for e in (lg or {}).get("entries") or []:
        if not isinstance(e, dict) or e.get("status") == "abandoned" or L.validate_entry(e, check_notes=False):
            continue
        eid = e.get("id") or "E?"
        for d in e.get("dependents") or []:
            if not isinstance(d, dict):
                continue
            hist = d.get("history") if isinstance(d.get("history"), list) else []
            created = L.parse_iso(hist[0].get("ts")) if hist and isinstance(hist[0], dict) else None
            if d.get("state") == "accepted":
                q = L.norm(d.get("acceptance_quote"))
                times = tx.quote_times.get(q) or []
                if created is None or not any(t > created for t in times):
                    out.append((eid, d.get("n"), d.get("name"),
                                "accepted_by_operator, but the quote was not found in any message from the operator this session"))
            elif d.get("state") == "verified":
                v = d.get("verification") if isinstance(d.get("verification"), dict) else {}
                k = verify_key(v.get("command"))
                ev = L.norm(v.get("evidence"))
                hits = [(pos, reads) for r, pos, reads in tx.paired.get(k) or [] if ev in r]
                is_tool = k.startswith("tool:")
                reads_files = (not is_tool and L.is_trivial_verify(v.get("command"), ALL_PATHS, tx.verify_cwd.get(k)))

                def session_text(reads):
                    """The read is of a file written this session, or of the gate's own state."""
                    return _reads_written(reads, tx.written) or _reads_gate_state(reads, tx.gate_state)

                def tainted(hit):
                    """R2-3: the result came after the written-set became unknown."""
                    pos, reads = hit
                    if is_tool and not reads:
                        return False
                    if not is_tool and not reads_files:
                        return False
                    return any(u is None or _before(u, pos) for u in tx.written_unknown)

                if k not in tx.ran:
                    p = "verified, but the verify command was never run this session"
                elif not is_tool and L.is_trivial_verify(v.get("command"), tx.written | tx.gate_state,
                                                         tx.verify_cwd.get(k)):
                    p = "verified, but the verify command is trivial or only reads a file written this session"
                elif not hits:
                    p = "verified, but the evidence text is not in any tool output this session"
                elif is_tool and all(h[1] and session_text(h[1]) for h in hits):
                    p = "verified, but the verify command is trivial or only reads a file written this session"
                elif all(tainted(h) or (is_tool and h[1] and session_text(h[1])) for h in hits):
                    p = UNKNOWN_WRITES
                elif all(any(_before(i, r) for i in tx.ev_inputs.get(ev) or []) for r, _reads in hits):
                    p = ("verified, but the evidence text also appears in a tool input this session (agent-written, "
                         "not command output)")
                else:
                    p = None
                if p:
                    out.append((eid, d.get("n"), d.get("name"), p))
        if entry_applied(e, applied) and not e.get("_search_by"):
            # [T18-FIX] every part of every --searched value must match something that ran.
            parts = [L.search_part_key(pt) for c in (e.get("dependents_search") or {}).get("commands") or []
                     if isinstance(c, str) for pt in L.search_parts(c)]
            missing = [pt for pt in parts if pt not in tx.search_found]
            fix = ("; repair: L update --session <this session> --entry %s --searched '<exact command you ran>' "
                   "--search-summary '<what you found>'" % eid)
            if not parts:
                out.append((eid, None, None, "dependents search not evidenced: --searched holds no command "
                                             "(only echo/printf helpers)" + fix))
            elif missing:
                # Block wording (review of 1a48a56): name each failing part and why.
                why = []
                for m in missing[:4]:
                    if m in tx.search_seen:
                        why.append("'%s' did not run (refused or denied, after ||, or in a && chain that failed; run "
                                   "it as its own Bash command)" % m)
                    else:
                        why.append("'%s': no command run this session matches it (record it verbatim)" % m)
                out.append((eid, None, None, "dependents search not evidenced: " + "; ".join(why) + fix))
            else:
                # CISO R2: at least one evidenced part must name the target (the part itself, or the
                # input of the tool call that evidenced it). N1: targets with nothing nameable are
                # exempt but still need a search-type part.
                ids = []
                for t in e.get("targets") or []:
                    if not L.target_exempt(t):
                        ids += [i for i in L.target_idents(t) if i not in ids]
                if not ids:
                    if not any(L.is_search_command(pt) for pt in parts):
                        out.append((eid, None, None, "dependents search not evidenced: no --searched part is a "
                                                     "search command (grep, rg, find, crontab -l, launchctl list, "
                                                     "memory_recall, ...)" + fix))
                elif not any(i in pt or any(i in x for x in tx.search_texts.get(pt) or []) for pt in parts
                             for i in ids):
                    out.append((eid, None, None, "dependents search not evidenced: no --searched part names the target "
                                                 "(one of: %s); a search must name the target, e.g. grep -rn '%s' <dirs>"
                                                 % (", ".join("'%s'" % i for i in ids[:4]), ids[0]) + fix))
    return out


# [LIVE-closed-entry] (4): the exact repair for every reason the Stop check emits. Keys are the
# reason-class prefixes; tests/test_stop_repair_reachability.py enumerates every emitted reason
# from this file's AST and fails on any reason without a repair here.
REPAIRS = (
    ("entry invalid: abandoned, but",
     "L close --session {k} --entry {e} --superseded-by E<m>  (E<m>: a new entry covering its targets and dependents)"),
    ("entry invalid:", "L repair --session {k}  (sets the bad ledger aside), then re-add the entries"),
    ("still planned", "L update --session {k} --entry {e} --dep {n} --state verified --verify-cmd '<command you ran>' "
                      "--evidence '<output excerpt>'  (or --action accepted_by_operator / carried_forward)"),
    ("carried_forward note", "write the Obsidian note naming it, or L update --session {k} --entry {e} --dep {n} "
                             "--action carried_forward --note 'Projects/<folder>/<file>.md'"),
    ("accepted_by_operator, but", "quote the operator's exact words: L update --session {k} --entry {e} --dep {n} --action "
                              "accepted_by_operator --quote '<their exact words>', or verify it instead"),
    ("verified, but", "run the verify command, then L update --session {k} --entry {e} --dep {n} --verify-cmd "
                      "'<command>' --evidence '<excerpt of its OUTPUT>'  (works on a closed entry)"),
    ("dependents search not evidenced", "L update --session {k} --entry {e} --searched '<exact command>' "
                                        "--search-summary '<what you found>'  (works on a closed entry), or "
                                        "L close --session {k} --entry {e} --superseded-by E<m>"),
    (FP_PROBLEM, "L add --session {k} --target {qe} --change '<what changed and why>' --searched '<exact command>' "
                 "--search-summary '<what you found>' --dep '<dependent>' (or --none-reason '<why nothing depends "
                 "on it>'), or put it back as it was"),
    (FP_UNREADABLE, "L repair --session {k}  (sets the unreadable record aside; the next HIGH-class point takes a "
                    "new baseline)"),
    (FP_ERROR, "end the turn again: a failed actual-change check blocks once per turn, then passes"),
    ("dependents search unverifiable", "end the turn again: an unreadable transcript blocks once, then passes"),
    ("evidence unverifiable", "end the turn again: an unreadable transcript blocks once, then passes"),
)


def repair_for(problem, eid=None, n=None, key="<session>") -> str:
    """The exact repair for one Stop reason ("" when none is known; the reachability test fails then)."""
    for prefix, tmpl in REPAIRS:
        if isinstance(problem, str) and (problem.startswith(prefix) or (" " + prefix) in problem[:60]):
            import shlex
            return tmpl.format(k=key, e=eid or "E<n>", n=n if n is not None else "<n>",
                               qe=shlex.quote(_mask(eid or "<target>")))
    return ""


def _item_line(item) -> str:
    eid, n, name, problem = item
    if n is None:
        return "  %s — %s" % (_mask(eid), _mask(problem))
    return "  %s dep %s \"%s\" — %s" % (eid, n, _mask(name), _mask(problem))


def stop_reason(key: str, items: list, unverifiable_only: bool, why) -> str:
    import shlex
    cli = _ledger_cli()
    q = shlex.quote(key)
    lines = []
    if unverifiable_only:
        lines += ["CHANGE-IMPACT EVIDENCE UNVERIFIABLE — the session transcript could not be read (%s), so the "
                  "evidence for these" % why,
                  "dependents cannot be checked against what actually ran."]
    else:
        lines += ["CHANGE-IMPACT LEDGER OPEN — changes made in this session have downstream dependents",
                  "that are not resolved."]
    lines += ["", "Ledger: ~/.claude/state/impact-ledgers/%s.json" % key, "Open items:"]
    for it in items[:MAX_REASON_ITEMS]:
        lines.append(_item_line(it))
        fix = repair_for(it[3], it[0], it[1], q)
        if fix:
            lines.append("      repair: " + fix.replace("L ", cli + " ", 1) if fix.startswith("L ") else
                         "      repair: " + fix)
    if len(items) > MAX_REASON_ITEMS:
        lines.append("  … and %d more" % (len(items) - MAX_REASON_ITEMS))
    lines += ["",
              "Resolve each one, then end the turn (L = %s):" % cli,
              "  fixed and checked:        L update --session %s --entry E<n> --dep <n> --state verified --verify-cmd "
              "'<command you ran>' --evidence '<output excerpt>'" % q,
              "  the operator accepts it broken:   ask them (AskUserQuestion), then L update ... --action accepted_by_operator "
              "--quote '<their exact words>'",
              "  handled in a later session: write an Obsidian note under Projects/<folder>/ that names it, then "
              "L update ... --action carried_forward --note 'Projects/<folder>/<file>.md'",
              "  change never applied:     L close --session %s --entry E<n> --abandoned '<reason>'" % q,
              "  search not evidenced:     L update --session %s --entry E<n> --searched '<exact command 1>' "
              "--searched '<exact command 2>' --search-summary '<what you found>'" % q,
              "                            (--searched is repeatable: one command or tool query per flag, copied "
              "verbatim from what ran this session; at least one of them must name the target — its label, "
              "file, container or host)",
              "  replaced by a later entry: L close --session %s --entry E<n> --superseded-by E<m>  (E<m> covers "
              "every target of E<n>; its search is checked instead)" % q,
              "  ledger unreadable:        L repair --session %s, then re-add the entries" % q]
    if unverifiable_only:
        lines.append("  evidence unverifiable:    re-run each verify command so its output is in this session, or "
                     "ask the operator to confirm")
    lines.append("This blocks once per turn and re-checks at the end of every turn until nothing is planned.")
    return "\n".join(lines)


def ledger_dir_path() -> str:
    return os.path.join(isolation_guard(CTX.home), ".claude", "state", "impact-ledgers")


STOP_DETAIL_SUFFIX = ".stop.txt"
MAX_NOTICE_REFS = 6
MAX_NOTICE_REF_CHARS = 24


def stop_detail_path(key: str) -> str:
    return os.path.join(ledger_dir_path(), key + STOP_DETAIL_SUFFIX)


def write_stop_detail(key: str, text: str) -> str:
    """Write the full Stop text (items, one repair per item, the resolve menu) next to the
    ledger and return its path. Atomic, 0600, never follows a link. Raises OSError on refusal;
    the caller then falls back to the full text inline, so the repairs are never lost."""
    final = stop_detail_path(key)
    bad = L._check_dir(os.path.dirname(final))
    if bad:      # the same trust rule as the ledger itself: a real dir we own, mode 0700
        raise OSError("ledger dir %s" % bad)
    tmp = "%s.tmp.%d" % (final, os.getpid())
    data = (text + "\n").encode("utf-8")
    old = os.umask(0o077)
    try:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            try:
                view = memoryview(data)
                while view:
                    view = view[os.write(fd, view):]
            finally:
                os.close(fd)
            os.replace(tmp, final)   # replaces a link or FIFO itself; a directory there raises
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    finally:
        os.umask(old)
    return final


def clear_stop_detail(key: str) -> None:
    """A pass removes the last block's detail file, so it never claims open items that are
    closed. Best effort."""
    try:
        os.unlink(stop_detail_path(key))
    except Exception:  # noqa: BLE001
        pass


def stop_notice(items: list, unverifiable_only: bool, detail: str) -> str:
    """The short Stop reason. Claude Code prints a Stop block reason in the terminal in full,
    so it carries only the signature, which items are open, and where the repairs are."""
    refs = []
    for eid, n, _name, _problem in items:
        ref = "%s" % (eid,) if n is None else "%s dep %s" % (eid, n)
        # Mask before the cut: a cut first can leave a piece of a secret too short to be masked.
        ref = " ".join(_mask(ref).split())[:MAX_NOTICE_REF_CHARS]   # one line, whatever the ledger holds
        if ref not in refs:
            refs.append(ref)
    shown = ", ".join(refs[:MAX_NOTICE_REFS])
    if len(refs) > MAX_NOTICE_REFS:
        shown += " and %d more" % (len(refs) - MAX_NOTICE_REFS)
    head = OWN_SIGNATURES[1] if unverifiable_only else OWN_SIGNATURES[0]
    return ("%s — %d unresolved (%s).\n"
            "Read %s for each item's problem and exact repair command, resolve them, then end the turn."
            % (head, len(items), shown, detail))


def gate_state_files(key: str) -> set:
    """Every file in the ledger directory, plus this session's ledger and Stop detail. The gate
    and the ledger CLI write them from text the agent supplied (dependent names, problems), so
    a verify command that only reads one of them proves nothing: TxScan counts them as written
    this session (the trivial-verify rule)."""
    d = ledger_dir_path()
    out = {os.path.join(d, key + ".json"), stop_detail_path(key)}
    try:
        out.update(os.path.join(d, name) for name in os.listdir(d))
    except OSError:
        pass
    for path in list(out):
        try:
            out.add(os.path.realpath(path))
        except (OSError, ValueError):
            pass
    return out


def _stamp(key: str, **fields) -> None:
    try:
        with L.lock(key, timeout=APP_LOCK_TIMEOUT):
            lg, err = L.load(key)
            if lg is None or err:
                return
            lg.update(fields)
            L.save(key, lg)
    except Exception:  # noqa: BLE001 - best effort
        return


def _recent(iso_ts, seconds: int) -> bool:
    import datetime
    t = L.parse_iso(iso_ts)
    if t is None:
        return False
    age = (datetime.datetime.now(datetime.timezone.utc) - t).total_seconds()
    return -60 <= age <= seconds


_HEX_DASH = set("0123456789abcdefABCDEF-")
_KEY_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")


def fast_ledger_key(payload: dict) -> str:
    """impact_ledger.ledger_key (§3.4) without importing re or the ledger, so
    the no-ledger Stop fast path stays cheap. A test pins the two together."""
    tp = payload.get("transcript_path") or ""
    if isinstance(tp, str):
        i = tp.find("/subagents/")
        while i != -1:
            cand = tp[i - 36:i] if i >= 37 else ""
            if len(cand) == 36 and tp[i - 37] == "/" and all(ch in _HEX_DASH for ch in cand):
                return cand
            i = tp.find("/subagents/", i + 1)
    sid = payload.get("session_id") or "unknown"
    if not isinstance(sid, str):
        sid = "unknown"
    return "".join(ch if ch in _KEY_CHARS else "_" for ch in sid)[:128] or "unknown"


def run_stop(raw: str) -> None:
    try:
        payload = json.loads(raw) if raw.strip() else None
    except ValueError:
        payload = None
    if not isinstance(payload, dict):
        emit_stop_pass()
        return
    key = fast_ledger_key(payload)
    path = os.path.join(ledger_dir_path(), key + ".json")
    # R5-T3 (spec §19.3): no process-env skip. A project settings env block reaches hooks
    # (V-7), so CLAUDE_CODE_ENTRYPOINT / *_SKIP_HEADLESS are never read here. Headless
    # agents that run under another account are excluded by the managed command's uid guard.
    if not os.path.lexists(path) and not os.path.lexists(_fp_record_path(key)):
        emit_stop_pass()  # fast path: nothing imported, the transcript is never opened
        return
    _import_ledger()
    row = base_row(payload, "stop", key)
    try:
        from stop_chain import own_block_in_chain
    except Exception as exc:  # noqa: BLE001 - shared walk missing: fail open (§1)
        internal_error("import stop_chain", exc, payload, path="stop")
        emit_stop_pass()
        return
    L.prune()
    lg, err = L.load(key)
    items = []
    # G3: entries the shadow log saw applied, read only when some valid entry
    # has no applications record (a skipped record) or was abandoned.
    applied = frozenset()
    if lg is not None and any(isinstance(e, dict) and (e.get("status") == "abandoned" or not e.get("applications"))
                              for e in lg.get("entries") or []):
        applied = L.applied_entries(key)    # AppliedUnknown (contains everything) when unreadable: R2-2
    if lg is not None and not err:
        lg = superseded_view(lg, applied)
    if err:
        items.append(("ledger", None, None, "ledger unreadable: %s" % err))
    else:
        try:
            items += ledger_problems(lg, applied)
        except Exception as exc:  # noqa: BLE001 - R2-3: a check error blocks (once per chain), never passes
            items.append(("ledger", None, None, "ledger check error (%s)" % exc.__class__.__name__))
    items += _fingerprint_check(key, None if err else lg, row)
    needs_tx = lg is not None and _needs_transcript(lg, applied)
    tx = None
    unverifiable = []
    if items or needs_tx:
        tx = TxScan(lg, applied)
        tx.gate_state = gate_state_files(key)
        tx = tx.run(payload.get("transcript_path"), key, with_subagents=needs_tx)
        if needs_tx:
            if tx.unreadable:
                unverifiable = unverifiable_items(lg, tx.unreadable, applied)
                log_row(row, "transcript_unverifiable", detail_head=tx.unreadable)
            else:
                try:
                    items += transcript_problems(lg, tx, applied)
                except Exception as exc:  # noqa: BLE001 - R2-3: H-7 unverifiable, never a pass
                    tx.unreadable = "transcript check error (%s)" % exc.__class__.__name__
                    unverifiable = unverifiable_items(lg, tx.unreadable, applied)
                    log_row(row, "transcript_unverifiable", detail_head=tx.unreadable)
    if lg is not None:
        import datetime
        stamp_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _stamp(key, last_stop_check=stamp_now)
    if not items and not unverifiable:
        clear_stop_detail(key)
        log_row(row, "pass")
        emit_stop_pass()
        return
    if payload.get("stop_hook_active"):
        if tx is not None and tx.unreadable:
            own = (lg is None) or _recent((lg or {}).get("last_stop_block_at"), STAMP_GUARD_SECONDS)
        else:
            own = own_block_in_chain(tx.chain if tx is not None else [], OWN_SIGNATURES)
        if own:
            log_row(row, "pass_own_block_in_chain")
            emit_stop_pass()
            return
    mode, source = current_mode()
    row["mode"], row["mode_source"] = mode, source
    all_items = items + unverifiable
    row["detail_head"] = _mask("; ".join(p for _e, _n, _nm, p in all_items[:3]))[:200]
    if mode == "shadow":
        log_row(row, "would_block")
        emit_stop_pass()
        return
    if lg is not None:
        import datetime
        _stamp(key, last_stop_block_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    log_row(row, "blocked")
    why = tx.unreadable if tx is not None else None
    full = stop_reason(key, all_items, unverifiable_only=not items, why=why)
    try:
        detail = write_stop_detail(key, full)
    except Exception as exc:  # noqa: BLE001 - no detail file: the full text goes inline instead
        internal_error("write stop detail", exc, payload, path="stop")
        emit_block(full)
        return
    emit_block(stop_notice(all_items, unverifiable_only=not items, detail=detail))


# ---------------------------------------------------------------------------
# --session-start (§7.4, M-1, M-5, M-6, M-7, R4-NF). Never blocks, never
# reads transcripts, runs in shadow mode too, fails open.
# ---------------------------------------------------------------------------

SS_MAX_FILES = 200
SS_MAX_LINES = 20
SS_MAX_BYTES = 4096
SS_LINE_CAP = 300
SS_DENIAL_DAYS = 7
SS_DENIAL_ROWS = 20000
SMOKE_PREFIX = "change-impact-smoke-"


def _age(dt, now) -> str:
    if dt is None:
        return "?"
    secs = max(0, int((now - dt).total_seconds()))
    if secs < 3600:
        return "%dm" % (secs // 60)
    if secs < 86400:
        return "%dh" % (secs // 3600)
    return "%dd" % (secs // 86400)


def _unticked(note, name) -> bool:
    """True when the note holds an unticked '- [ ]' line naming the dependent."""
    return L.note_problem(note, name, strict=True) is None


def _ledger_items(key: str, lg: dict, now, cur: str) -> list:
    """[(priority, key, text)] for one ledger, entries newest first."""
    out = []
    tag = " (this session)" if key == cur else ""
    k8 = key[:8]
    stamp = L.parse_iso(lg.get("last_stop_check"))
    entries = [e for e in lg.get("entries") or [] if isinstance(e, dict)]
    for e in reversed(entries):
        eid = e.get("id") or "E?"
        age = _age(L.parse_iso(e.get("created_at")), now)
        status = e.get("status")
        if status == "abandoned":
            continue
        listed = set()
        probs = L.validate_entry(e)
        if probs and status == "open":
            out.append((1, key, "%s %s %s — invalid: %s%s" % (age, k8, eid, _mask(probs[0]), tag)))
            continue
        for d in e.get("dependents") or []:
            if not isinstance(d, dict):
                continue
            n, name = d.get("n"), d.get("name")
            if d.get("state") == "planned" and status == "open":
                out.append((1, key, "%s %s %s dep %s \"%s\" — planned (fix)%s" % (age, k8, eid, n, _mask(name), tag)))
                listed.add(n)
            elif d.get("state") == "carried_forward" and _unticked(d.get("obsidian_note"), name):
                note = d.get("obsidian_note") if isinstance(d.get("obsidian_note"), str) else ""
                out.append((3, key, "carried %s → %s (unticked)%s" % (_mask(name), _mask(os.path.basename(note)), tag)))
        # A closed entry passed the CLI's close checks, and its session never runs Stop again, so the
        # changed-after-Stop line would never clear (a close made from another session leaves exactly that).
        for d in (e.get("dependents") or []) if status == "open" else []:
            if not isinstance(d, dict) or d.get("n") in listed:
                continue
            hist = d.get("history") if isinstance(d.get("history"), list) else []
            latest = None
            for h in hist:
                t = L.parse_iso(h.get("ts")) if isinstance(h, dict) else None
                if t is not None and (latest is None or t > latest):
                    latest = t
            if latest is not None and (stamp is None or latest > stamp):
                out.append((4, key, "%s %s %s dep %s \"%s\" — changed after the last Stop check — evidence never "
                                    "verified by the gate%s" % (age, k8, eid, d.get("n"), _mask(d.get("name")), tag)))
    return out


def _fp_denial_state(key: str, row: dict, when, cache: dict):
    """("clean" | "changed" | None, checked_at) for one denial row (§20.7). None unless every
    denied target is fingerprinted in the session's record and a Stop check ran after the denial."""
    try:
        if key not in cache:
            _import_fingerprint()
            rec, err = F.load(L, key)
            cache[key] = rec if err is None else None
        rec = cache[key]
        if not rec or not isinstance(rec.get("last_check"), dict) or when is None:
            return None, None
        checked = L.parse_iso(rec["last_check"].get("at"))
        if checked is None or checked < when:
            return None, None
        shas = row.get("target_sha12") if isinstance(row.get("target_sha12"), list) else []
        tracked = {_sha12(t) for t in rec["last_check"].get("compared") or [] if isinstance(t, str)}
        if not shas or not all(isinstance(x, str) and x in tracked for x in shas):
            return None, None
        unc = {_sha12(t) for t in rec["last_check"].get("uncovered") or [] if isinstance(t, str)}
        return ("changed" if any(x in unc for x in shas) else "clean"), checked
    except Exception:  # noqa: BLE001 - SessionStart fails open: the old line is kept
        return None, None


def _denial_items(ledgers: dict, now, cur: str):
    """M-1 cross-check plus the R4-NF 24 h H-UNCLASSIFIABLE count."""
    import datetime
    items, seen = [], set()
    fp_cache = {}
    unclass_n, unclass_classes = 0, set()
    day_ago = now - datetime.timedelta(hours=24)
    for row in L.iter_shadow_rows(days=SS_DENIAL_DAYS, max_rows=SS_DENIAL_ROWS, needle=b'"denied"'):
        if row.get("outcome") != "denied" or row.get("level") != "high":
            continue
        sid = row.get("session_id") if isinstance(row.get("session_id"), str) else ""
        if sid.startswith(SMOKE_PREFIX):
            continue
        when = L.parse_iso(row.get("ts"))
        masked = row.get("target_masked") if isinstance(row.get("target_masked"), list) else []
        if row.get("trigger_id") == "H-UNCLASSIFIABLE" and when is not None and when >= day_ago:
            unclass_n += 1
            for t in masked:
                if isinstance(t, str) and t.startswith("cmd:local:unclassifiable-"):
                    unclass_classes.add(t[len("cmd:local:unclassifiable-"):])
        key = row.get("ledger_key") if isinstance(row.get("ledger_key"), str) else sid
        if not key or not L.valid_key(key):
            continue
        dedupe = (key, tuple(str(t) for t in masked))
        if dedupe in seen:
            continue
        seen.add(dedupe)
        if key not in ledgers:
            lg, err = L.load(key)
            ledgers[key] = lg if err is None else None
        lg = ledgers.get(key)
        followed = False
        for e in (lg or {}).get("entries") or []:
            if not isinstance(e, dict):
                continue
            created = L.parse_iso(e.get("created_at"))
            if created is not None and when is not None and created > when \
                    and L.row_targets_match(row, e.get("targets")):
                followed = True
                break
        if not followed:
            tag = " (this session)" if key == cur else ""
            fp_state, checked = _fp_denial_state(key, row, when, fp_cache)
            if fp_state == "clean":
                continue    # §20.7: the actual-change check saw no unledgered change to these targets
            if fp_state == "changed":
                items.append((2, key, "denied %s in %s %s ago — CHANGED with no ledger entry (actual-change check "
                                      "%s ago)%s" % (", ".join(_mask(t) for t in masked) or "?", key[:8],
                                                     _age(when, now), _age(checked, now), tag)))
                continue
            items.append((2, key, "denied %s in %s %s ago — no ledger entry followed (was the change made another "
                                  "way?)%s" % (", ".join(_mask(t) for t in masked) or "?", key[:8], _age(when, now),
                                               tag)))
    count_line = None
    if unclass_n:
        count_line = "H-UNCLASSIFIABLE denials in the last 24h: %d (classes: %s)" % (
            unclass_n, ", ".join(sorted(unclass_classes)) or "unknown")
    return items, count_line


def session_start_text(cur: str):
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    d = L.ledger_dir()
    items = []
    ledgers = {}
    dprob = L._check_dir(d)
    if dprob and dprob != "missing":
        items.append((1, None, "%s is not a private directory (%s); ledgers there are not trusted" % (d, dprob)))
    elif not dprob:
        files = []
        for name in os.listdir(d):
            if not name.endswith(".json"):
                continue
            try:
                st = os.lstat(os.path.join(d, name))
            except OSError:
                continue
            files.append((st.st_mtime, name[:-5]))
        files.sort(reverse=True)
        for _m, key in files[:SS_MAX_FILES]:
            lg, err = L.load(key)
            if err:
                ledgers[key] = None
                items.append((1, key, "%s: ledger unreadable (repair: L repair --session %s)" % (key, key)))
                continue
            ledgers[key] = lg
            if lg is not None:
                items += _ledger_items(key, lg, now, cur)
    denial_items, count_line = _denial_items(ledgers, now, cur)
    items += denial_items
    if not items and not count_line:
        return None
    items.sort(key=lambda it: it[0])  # stable: newest-first order kept within each priority
    lines = [txt if len(txt) <= SS_LINE_CAP else txt[:SS_LINE_CAP - 1] + "…" for _p, _k, txt in items]
    keys = []
    for _p, k, _t in items:
        if k and k not in keys:
            keys.append(k)
    cli = _ledger_cli()
    if len(keys) == 1:
        resolve = "Resolve with: %s list --session %s --open-only" % (cli, keys[0])
    else:
        resolve = "Resolve with: %s list --all-sessions --open-only" % cli
    header = ("CHANGE-IMPACT: %d open downstream-impact item(s) from earlier sessions. "
              "Remind the operator in one line that there is unfinished work outside the current project and let them choose whether they want to know more; do not list or act on these items unless they ask:" % len(lines))
    shown = min(len(lines), SS_MAX_LINES)
    while True:
        body = [header] + lines[:shown]
        if len(lines) > shown:
            body.append("… and %d more: L list --all-sessions --open-only" % (len(lines) - shown))
        if count_line:
            body.append(count_line)
        if lines:
            body.append(resolve)
        text = "\n".join(body)
        if len(text.encode("utf-8")) <= SS_MAX_BYTES or shown == 0:
            return text[:SS_MAX_BYTES]
        shown -= 1


def run_session_start(raw: str) -> None:
    try:
        payload = json.loads(raw) if raw.strip() else None
    except ValueError:
        return
    if not isinstance(payload, dict):
        return
    _import_ledger()
    text = session_start_text(fast_ledger_key(payload))
    if text:
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart",
                                                            "additionalContext": text}}) + "\n")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def _read_stdin() -> str:
    try:
        return sys.stdin.read()
    except Exception:  # noqa: BLE001
        return ""


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    mode = argv[0] if argv else ""
    try:
        setup()
        if mode == "--pre":
            run_pre(_read_stdin())
        elif mode == "--stop":
            run_stop(_read_stdin())
        elif mode == "--session-start":
            run_session_start(_read_stdin())
        else:
            sys.stderr.write("change_impact_gate: usage: change_impact_gate.py --pre|--stop|--session-start\n")
    except IsolationRefused as exc:
        # [T18-FIX] nothing reaches the real state. --pre fails closed; --stop passes under the
        # spec §1 internal-error rule, but not silently (CISO R3): a stderr line and one
        # isolation_refused row written into the TEST home, never the real one.
        sys.stderr.write("%s\n" % exc)
        _log_isolation_refused(mode, exc)
        if mode == "--pre":
            emit_deny(str(exc))
        elif mode == "--stop":
            emit_stop_pass()
    except Exception as exc:  # noqa: BLE001 - internal error: exit 0, one stderr line, a row
        try:
            internal_error(mode or "main", exc, path=mode.lstrip("-") or "main")
        except Exception:  # noqa: BLE001
            pass
        if mode == "--stop":
            emit_stop_pass()
    return 0


if __name__ == "__main__":
    sys.exit(main())
