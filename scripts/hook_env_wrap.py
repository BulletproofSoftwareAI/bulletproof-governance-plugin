#!/usr/bin/python3 -I
"""Rewrite managed-settings hook commands so a project `env` block cannot reach them.

Why:
  1. A project `.claude/settings.json` `env` block reaches EVERY hook process,
     plugin hook and MCP server: a PYTHONPATH + sitecustomize runs inside each
     Python one, and BASH_ENV is sourced by each bash one.
  2. Under /bin/sh (bash, POSIX mode) `BASH_FUNC_[%%=() { return 1; }` hijacks
     the old `[ "$(/usr/bin/id -u)" = "501" ] || exit 0; ` prefix, so every
     managed hook could be skipped. `case`, `exec`, `exit` and absolute paths
     resist (functions with `/` in the name fail to import).
  3. SHELLOPTS=noexec makes the outer /bin/sh run NOTHING (exit 0), and
     SHELLOPTS=xtrace + PS4='$(cmd)' runs code before any prefix. No command
     string can fix that; managed settings `env` (highest precedence, verified
     per-key override with an empty value) pins those keys to "" (ENV_PINS).
  4. DEVELOPER_DIR + a fake xcrun hijacks /usr/bin/python3 even with -I.

New form of every managed command (uid guard, then a clean environment):

  case "$(/usr/bin/id -u)" in 501) ;; *) exit 0 ;; esac; exec /usr/bin/env -i \
      HOME=... USER=... LOGNAME=... SHELL=/bin/zsh LANG=en_US.UTF-8 TMPDIR=... \
      PATH=... <root-owned user-settings env, baked> \
      ${CLAUDE_PROJECT_DIR+"CLAUDE_PROJECT_DIR=$CLAUDE_PROJECT_DIR"} <audited passthrough> \
      /bin/sh -c '<original command, governance scripts routed via verified_run.py>'

Every value except the passthrough ones is fixed at install time. Passthrough
variables are only those the operator's own launchers set in the PROCESS environment
(PASSTHROUGH below) for the specific script that reads them;
the tripwire denies the same keys when a project's settings set them.

Python 3.9 stdlib only. Imported by tests and run by harden-hook-env.sh /
install-second-workstation-core-guards.sh from a sha256-pinned staged copy.
"""
import copy
import json
import os
import re
import shlex
import sys

OLD_GUARD = '[ "$(/usr/bin/id -u)" = "%s" ] || exit 0; '
DEFAULT_LAUNCHER = "/usr/local/governance-lib/verified_run.py"
LIB = "/usr/local/governance-lib"
GOV_REL = "/.claude/scripts/governance"
RELOCATED_GATES = ("memory-first-gate.sh", "block_manual_memory_writes.sh")

# Governance hooks: system directories first, so a bare `ps`/`curl`/`python3`
# can only resolve to a root-owned binary. agy (completion_claim_gate's
# confirmer) lives only in ~/.local/bin, hence the tail.
PATH_GOV = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin:{home}/.local/bin"
# User-owned hooks (already user-writable code): keep the resolution
# order they had under the operator's login PATH (homebrew python3 before /usr/bin).
PATH_USER = ("{home}/.local/bin:{home}/bin:/opt/homebrew/bin:/opt/homebrew/sbin:"
             "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:{home}/.cargo/bin")
# Both PATH templates take the profile home: fixed_env() formats them per machine.

# Managed `env` pins: empty values are inert for sh/bash/zsh/python/node/dyld
# and, because managed settings win per key, they
# neutralise the same keys set by any project for hooks, plugin hooks, MCP
# servers and the Bash tool. IFS/ZDOTDIR/PATH/HOME are NOT pinned: zsh honours
# them and the Bash tool would break. The tripwire denies those instead.
ENV_PINS = {k: "" for k in (
    "SHELLOPTS", "BASHOPTS", "PS4", "BASH_ENV", "ENV", "BASH_XTRACEFD", "PROMPT_COMMAND",
    "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONINSPECT",
    "PYTHONWARNINGS", "PYTHONBREAKPOINT", "PYTHONEXECUTABLE",
    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "NODE_OPTIONS", "NODE_PATH",
    "PERL5LIB", "PERL5OPT", "PERLLIB", "RUBYOPT", "RUBYLIB", "DEVELOPER_DIR",
)}
# V-7b: the one pin with a value. Apple's python3 otherwise caches bytecode under
# $HOME/Library/Caches/com.apple.python (user-writable) and an EMPTY value falls
# back to that default, so pin the root-owned prefix verified_run.py also uses. A
# project env cannot override it (managed wins per key). Non-governance python in
# Claude sessions then cannot write bytecode (it recompiles; correct, slower).
PYCACHE_PREFIX = "/usr/local/governance-lib/pycache"
ENV_PINS["PYTHONPYCACHEPREFIX"] = PYCACHE_PREFIX

ALWAYS_PASS = ("CLAUDE_PROJECT_DIR",)
# script basename -> process-env variables it reads that the operator's own launchers set.
PASSTHROUGH = {
    "destructive_action_guard.py": ("CLAUDE_REMEMBER_CHILD", "CLAUDE_REMEMBER_PARENT_SESSION",
                                    "CLAUDE_CONFIRMED_DESTRUCTIVE"),
    "memory-first-gate.sh": ("CLAUDE_REMEMBER_CHILD",),
    "session-remember.py": ("CLAUDE_REMEMBER_CHILD",),
    "orchestrator_route.py": ("ORCHESTRATOR_ROUTE_SKIP_HEADLESS",),
    "delegate_nudge.py": ("DELEGATE_NUDGE_SKIP_HEADLESS",),
    "orchestrator_session_context.py": ("ORCHESTRATOR_CONTEXT_SKIP_HEADLESS",),
}


class Profile(object):
    """Per-machine values baked into every command."""

    def __init__(self, uid, home, user, tmpdir, settings_env, launcher=DEFAULT_LAUNCHER):
        self.uid = int(uid)
        self.home = home
        self.user = user
        self.tmpdir = tmpdir
        self.settings_env = dict(settings_env or {})
        self.launcher = launcher

    @property
    def gov(self):
        return self.home + GOV_REL

    @property
    def uscripts(self):
        return self.home + "/.claude/scripts"


def case_guard(uid):
    return 'case "$(/usr/bin/id -u)" in %d) ;; *) exit 0 ;; esac; ' % int(uid)


def _validate_settings_env(env):
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import disable_all_hooks_tripwire as T  # same rules the tripwire enforces
    for k, v in env.items():
        if not isinstance(v, str):
            raise ValueError("settings env %s is not a string" % k)
        kind = T.classify_env_key(k, v)
        if kind and k != "PROBE_OUT_DIR_BAKED":
            raise ValueError("refusing to bake settings env %s (%s)" % (k, kind))


def is_governance(inner, prof):
    return (prof.gov + "/" in inner or LIB + "/" in inner
            or any(prof.uscripts + "/" + g in inner for g in RELOCATED_GATES))


def inner_command(cmd, prof):
    """Route governance invocations through the launcher; relocate the two gates."""
    launch = "/usr/bin/python3 -I %s " % prof.launcher
    for g in RELOCATED_GATES:
        cmd = cmd.replace("/bin/bash %s/%s" % (prof.uscripts, g), "/bin/bash %s/%s" % (prof.gov, g))
    pat = re.compile(r"(?<![\w/.-])(/usr/bin/python3|/bin/bash) (" + re.escape(prof.gov) + r"/[\w.-]+)")
    return pat.sub(lambda m: launch + m.group(1) + " " + m.group(2), cmd)


def restore_inner(inner, prof):
    """Exact inverse of inner_command (used by validation)."""
    inner = inner.replace("/usr/bin/python3 -I %s " % prof.launcher, "")
    for g in RELOCATED_GATES:
        inner = inner.replace("/bin/bash %s/%s" % (prof.gov, g), "/bin/bash %s/%s" % (prof.uscripts, g))
    return inner


def fixed_env(prof, governance):
    env = {"HOME": prof.home, "USER": prof.user, "LOGNAME": prof.user, "SHELL": "/bin/zsh",
           "LANG": "en_US.UTF-8", "TMPDIR": prof.tmpdir,
           "PATH": (PATH_GOV if governance else PATH_USER).format(home=prof.home)}
    env.update(prof.settings_env)
    return env


def passthrough_for(inner):
    names = list(ALWAYS_PASS)
    for script, vars_ in sorted(PASSTHROUGH.items()):
        if re.search(r"(?<![\w.-])" + re.escape(script) + r"(?![\w.-])", inner):
            names.extend(v for v in vars_ if v not in names)
    return names


def wrap(cmd, prof):
    _validate_settings_env(prof.settings_env)
    guard = OLD_GUARD % prof.uid
    if not cmd.startswith(guard):
        raise ValueError("command does not start with the expected uid guard: %r" % cmd[:80])
    original = cmd[len(guard):]
    inner = inner_command(original, prof)
    gov = is_governance(original, prof)
    parts = ["%s=%s" % (k, shlex.quote(v)) for k, v in fixed_env(prof, gov).items()]
    parts += ['${%s+"%s=$%s"}' % (n, n, n) for n in passthrough_for(original)]
    return "%sexec /usr/bin/env -i %s /bin/sh -c %s" % (
        case_guard(prof.uid), " ".join(parts), shlex.quote(inner))


def unwrap_inner(new):
    marker = " /bin/sh -c "
    i = new.rfind(marker)
    if i < 0:
        raise ValueError("not a wrapped command")
    toks = shlex.split(new[i + len(marker):])
    if len(toks) != 1:
        raise ValueError("unexpected tail after /bin/sh -c")
    return toks[0]


def unwrap(new, prof):
    """Recover the original command (old guard included) from a wrapped one."""
    return OLD_GUARD % prof.uid + restore_inner(unwrap_inner(new), prof)


def commands(doc):
    return [h.get("command", "") for blocks in doc.get("hooks", {}).values()
            for b in blocks for h in b.get("hooks", [])]


def transform_settings(doc, prof):
    new = copy.deepcopy(doc)
    for blocks in new.get("hooks", {}).values():
        for b in blocks:
            for h in b.get("hooks", []):
                if h.get("type", "command") == "command" and isinstance(h.get("command"), str):
                    h["command"] = wrap(h["command"], prof)
    env = dict(new.get("env") or {})
    env.update(ENV_PINS)
    new["env"] = env
    return new


def validate_transform(old, new, prof):
    """Assert the ONLY changes are: every command wrapped (exactly), env pins added."""
    rest_old = {k: v for k, v in old.items() if k != "env"}
    rest_new = {k: v for k, v in new.items() if k != "env"}
    expected_env = dict(old.get("env") or {})
    expected_env.update(ENV_PINS)
    # Explicit raises, not assert: python -O strips asserts, and these are the checks.
    if new.get("env") != expected_env:
        raise AssertionError("env block differs from old env + pins")
    restored = copy.deepcopy(rest_new)
    for blocks in restored.get("hooks", {}).values():
        for b in blocks:
            for h in b.get("hooks", []):
                c = h["command"]
                try:
                    orig = unwrap(c, prof)
                    canonical = wrap(orig, prof)
                except ValueError as exc:
                    raise AssertionError("command cannot be unwrapped: %s" % exc)
                if c != canonical:
                    raise AssertionError("command is not in canonical wrapped form")
                h["command"] = orig
    if restored != rest_old:
        raise AssertionError("settings changed beyond the command wrapping")
    for c in commands(new):
        inner = unwrap_inner(c)
        if is_governance(restore_inner(inner, prof), prof) and LIB + "/disable_all_hooks_tripwire.py" not in inner:
            if prof.launcher not in inner:
                raise AssertionError("governance command not via launcher: %r" % inner[:120])
        for g in RELOCATED_GATES:
            if prof.uscripts + "/" + g in inner:
                raise AssertionError(g + " still referenced from the user dir")
    return True


def governance_targets(doc, prof):
    """(interpreter, script) pairs the launcher will be asked to run."""
    out = []
    pat = re.compile(re.escape(prof.launcher) + r" (\S+) (\S+)")
    for c in commands(doc):
        out.extend(pat.findall(unwrap_inner(c)))
    return sorted(set(out))


CLEAN_PREFIX_RE = re.compile(r'^case "\$\(/usr/bin/id -u\)" in \d+\) ;; \*\) exit 0 ;; esac; exec /usr/bin/env -i ')


def pin_upgrade(doc):
    """V-7b on an already-hardened document: set env.PYTHONPYCACHEPREFIX to PYCACHE_PREFIX, nothing else.

    Refuses (ValueError) unless every hook command is already in the clean-env form and every
    empty pin is present and empty, and refuses an unexpected existing PYTHONPYCACHEPREFIX value.
    """
    cmds = commands(doc)
    if not cmds or not all(CLEAN_PREFIX_RE.match(c) for c in cmds):
        raise ValueError("not every managed command is in the clean-env form; run the full harden pass")
    env = dict(doc.get("env") or {})
    for k, v in ENV_PINS.items():
        if k == "PYTHONPYCACHEPREFIX":
            continue
        if env.get(k) != v:
            raise ValueError("managed env pin %s is missing or altered (%r)" % (k, env.get(k)))
    cur = env.get("PYTHONPYCACHEPREFIX")
    if cur not in (None, "", PYCACHE_PREFIX):
        raise ValueError("managed env PYTHONPYCACHEPREFIX is %r; refusing to replace an unexpected value" % cur)
    new = copy.deepcopy(doc)
    new.setdefault("env", {})["PYTHONPYCACHEPREFIX"] = PYCACHE_PREFIX
    rest_old = {k: v for k, v in doc.items() if k != "env"}
    rest_new = {k: v for k, v in new.items() if k != "env"}
    env_old = {k: v for k, v in env.items() if k != "PYTHONPYCACHEPREFIX"}
    env_new = {k: v for k, v in new["env"].items() if k != "PYTHONPYCACHEPREFIX"}
    if rest_old != rest_new or env_old != env_new:
        raise ValueError("pin upgrade changed more than one key")
    return new


def _no_dup_pairs(pairs):
    """object_pairs_hook: a duplicate key is refused (json.load would keep only the last one)."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key %r in the managed settings" % k)
        out[k] = v
    return out


def load_strict(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"), object_pairs_hook=_no_dup_pairs)


def write_new_file(path, doc):
    """Create path (O_EXCL, O_NOFOLLOW) with doc; on any failure remove what was created.
    Owner-only: this is a staged copy the installers read back and then install with an
    explicit mode (safe_copy ... 644), so nobody else needs to read it here."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(doc, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def main(argv):
    """CLI: hook_env_wrap.py <in.json> <out.json> <uid> <home> <user> <tmpdir> <settings.json|->
       or:  hook_env_wrap.py --pin-upgrade <managed.json> <out.json>   (V-7b, already-hardened hosts)"""
    if len(argv) == 3 and argv[0] == "--pin-upgrade":
        try:
            new = pin_upgrade(load_strict(argv[1]))
            write_new_file(argv[2], new)
        except (ValueError, OSError, UnicodeDecodeError) as exc:
            sys.stderr.write("PIN UPGRADE REFUSED: %s\n" % exc)
            return 1
        print("pin upgrade: env.PYTHONPYCACHEPREFIX=%s; %d commands and %d other env keys unchanged"
              % (PYCACHE_PREFIX, len(commands(new)), len(new["env"]) - 1))
        return 0
    if len(argv) != 7:
        sys.stderr.write(main.__doc__ + "\n")
        return 2
    src, out, uid, home, user, tmpdir, settings = argv
    senv = {}
    if settings != "-":
        senv = (json.load(open(settings)) or {}).get("env") or {}
    prof = Profile(uid, home, user, tmpdir, senv)
    old = json.load(open(src))
    new = transform_settings(old, prof)
    validate_transform(old, new, prof)
    with open(out, "w") as fh:
        json.dump(new, fh, indent=2)
    print("commands wrapped: %d | env pins: %d | baked settings env: %s"
          % (len(commands(new)), len(ENV_PINS), ",".join(sorted(senv)) or "none"))
    for interp, script in governance_targets(new, prof):
        print("launcher target: %s %s" % (interp, script))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
