#!/usr/bin/env python3
"""install_gate_guard.py — PreToolUse(Bash): refuse a package install that cannot be verified.

WHY
    An agent that may run `pip install` or `npm install` can install a package that does
    not exist yet (a name it made up, registered by someone waiting for it), or a version
    published an hour ago. This guard lets an install through only when every package it
    names
      1. exists in its registry,
      2. was published at least 14 days ago (the version asked for; with no version, the
         newest file of the package, so whatever the manager picks is old enough), and
      3. is in the lock or on the allow-list of the gate's policy.
    Every registry miss is logged. Anything the guard cannot verify is refused: no
    registry answer, no publication date, no policy, a form of the command it cannot
    read, a manager it does not cover.

OPT-IN, LIKE THE OTHER GUARDS
    Installing the plugin does not arm it (guards/README.md). Register it as a PreToolUse
    hook with matcher "Bash". Once registered it FAILS CLOSED, unlike its siblings: with
    no policy directory every install is refused.

MANAGERS COVERED: pip and npm. The only forms that can pass:

    pip install --no-deps --only-binary=:all: NAME==VERSION ...     (or `python -m pip`)
    npm install --before=YYYY-MM-DD NAME@VERSION ...                (also `npm i`, `npm add`)

    pip: `--no-deps` and `--only-binary=:all:` are required, so pip installs exactly the
    named packages and builds nothing (a source build downloads its build requirements,
    which nobody checked). A requirements file, a path, a URL, a range and another index
    are refused.
    npm: `--before=<a date at least 14 days back>` is required. npm always completes the
    tree (the named packages' dependencies, and what the project's own package.json asks
    for); with `--before` it takes no version published after that date.
    A NAME without a version passes only from the allow-list, and only when the package's
    newest publication is itself 14 days old.

    Everything else that installs or fetches-and-runs a package is refused: `npm ci`,
    `npm update`, `npm exec`/`npx` (unless `--no-install`), `pip download`, and every other
    manager (uv, pipx, poetry, yarn, pnpm, bun, conda, apt, apk, brew, gem, cargo, go ...).

POLICY: A DIRECTORY OF ROOT-OWNED FILES, NEVER THE ENVIRONMENT
    The first of these that exists is the only one read, and it must be root-owned, with
    no group or other write bit and no symlink, as must each file in it:
        /usr/local/governance-lib/install-gate
        /opt/bp/etc/install-gate
    Otherwise ~/.claude/state/install-gate, owned by this user or root (a file you own is
    a file the session can rewrite: use a root-owned directory to take it out of reach).

        allow     one entry per line:  pypi:NAME   pypi:NAME==VERSION   npm:NAME   npm:NAME@VERSION
        lock      one entry per line:  pypi:NAME==VERSION               npm:NAME@VERSION
        config    optional KEY=VALUE lines:
                    PYPI_URL=https://pypi.org              the JSON API base
                    NPM_URL=https://registry.npmjs.org     the registry base
                    PROXY=http://egress:8180               the only proxy used (none when absent)
                    CA_FILE=/abs/path.pem                  extra trust for a private registry
                    COOLDOWN_DAYS=14                       may be raised, never lowered
                    LOG=/abs/path/install-gate.log         default <governance data dir>/logs/install-gate.log

    `allow` and `lock` must both exist (an empty file is a valid, empty list). No proxy
    variable, index variable or other environment variable is read.

LIMITS, STATED PLAINLY
  - A shell cannot be decided statically. An install hidden behind a variable, an alias,
    a script file or an encoded string is not seen. The guard reads the command text; it
    refuses the forms it recognises as installs and cannot read (a wrapper, `bash -c`,
    a substitution). Where installs must be impossible rather than refused, the boundary
    is the network: let the machine reach only the registries, through a proxy.
  - The session's own pip or npm configuration (pip.conf, .npmrc, exported variables) can
    name another index. The guard refuses an index named ON THE COMMAND; it cannot see
    the rest. Its own lookups always go to the configured registry.
  - npm: packages beyond the named ones are held to the cooldown by `--before`, not to
    the allow-list.
  - The log is written by the session's own account: an audit trail, not evidence.

Standard library only, Python 3.9+. Exit 0 with no output: no decision. A refusal is a
PreToolUse deny on stdout. An internal error when run as a script is exit 2 (blocks).
"""
from __future__ import annotations

import datetime
import json
import os
import re
import shlex
import ssl
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT_POLICY_DIRS = ("/usr/local/governance-lib/install-gate", "/opt/bp/etc/install-gate")
USER_POLICY_DIR = Path.home() / ".claude" / "state" / "install-gate"
MIN_COOLDOWN_DAYS = 14
DEFAULT_PYPI = "https://pypi.org"
DEFAULT_NPM = "https://registry.npmjs.org"
_FILE_CAP = 4 * 1024 * 1024
_BODY_CAP = 64 * 1024 * 1024
REQUEST_TIMEOUT = 8.0
TOTAL_BUDGET = 15.0          # bp-guard-run ends a guard after 20 s; answer before that
MAX_PACKAGES = 12

# --------------------------------------------------------------------------- the command

_PY_RE = re.compile(r"^(?:python|pypy)[0-9.]*$")
_PIP_RE = re.compile(r"^pip-?[0-9.]*$")
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PY_MODULE_FLAG_RE = re.compile(r"^-[A-Za-z]*m(.*)$")
_PY_MANAGER_MODULES = ("easy_install", "pipx", "uv", "poetry", "pdm", "pipenv", "conda", "hatch")
_EXPORTERS = {"export", "declare", "typeset", "readonly", "local", "setenv", "set"}
_WRAPPERS = {"sudo", "doas", "env", "command", "exec", "builtin", "nohup", "time", "nice",
             "ionice", "stdbuf", "setsid", "unbuffer",
             # shell keywords: what follows them is a command like any other
             "if", "then", "elif", "else", "while", "until", "do", "{", "!"}
# Wrapper options that take a value (the value is skipped with the option).
_WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "stdbuf": {"-i", "-o", "-e"},
}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "eval", "xargs", "su", "watch",
           "parallel", "script", "expect", "busybox", "ssh", "timeout", "find", "source", ".",
           "awk", "gawk", "mawk", "perl", "ruby", "node", "nodejs", "php", "lua", "tclsh",
           "osascript", "make", "trap"}
# Commands whose arguments are text, not a command to run.
_TEXT_COMMANDS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "cat", "man",
                  "which", "type", "whereis", "ls", "true", ":", "apropos", "whatis", "help"}

# Managers this guard does not cover: (the words after the program that make it an install).
# An empty tuple means every use fetches and runs or installs a package.
_UNCOVERED = {
    "uv": ("pip", "add", "sync", "tool", "run", "install"),
    "uvx": (), "pipx": ("install", "run", "inject", "upgrade", "upgrade-all", "reinstall"),
    "poetry": ("add", "install", "update", "sync"), "pdm": ("add", "install", "update", "sync"),
    "pipenv": ("install", "sync", "update"), "hatch": ("run", "env"),
    "conda": ("install", "create", "update", "upgrade"), "mamba": ("install", "create", "update"),
    "micromamba": ("install", "create", "update"), "easy_install": (),
    # "" = the bare command, which installs the project's whole tree
    "yarn": ("", "add", "install", "up", "upgrade", "dlx", "create", "global"),
    "pnpm": ("add", "install", "i", "up", "update", "dlx", "create", "import"), "pnpx": (),
    "bun": ("add", "install", "i", "x", "create", "update"), "bunx": (),
    "deno": ("install", "add", "cache"), "corepack": ("install", "prepare", "use", "up"),
    "apt": ("install", "upgrade", "full-upgrade", "dist-upgrade"),
    "apt-get": ("install", "upgrade", "dist-upgrade"), "aptitude": ("install", "upgrade"),
    "apk": ("add", "upgrade"), "dnf": ("install", "upgrade", "update"),
    "yum": ("install", "upgrade", "update"), "zypper": ("install", "in", "update"),
    "pacman": ("-S", "-Sy", "-Syu", "-U"), "brew": ("install", "upgrade", "reinstall", "tap"),
    "port": ("install", "upgrade"), "snap": ("install", "refresh"), "flatpak": ("install", "update"),
    "nix-env": ("-i", "-iA", "--install"), "gem": ("install", "update"),
    "bundle": ("", "install", "update", "add"), "bundler": ("", "install", "update", "add"),
    "cargo": ("install", "add", "update", "binstall", "build", "run", "fetch", "test", "check",
              "bench", "doc", "vendor", "generate-lockfile"),
    "go": ("install", "get", "run", "build", "test", "mod", "generate", "work", "vet", "list"),
    "composer": ("require", "install", "update", "create-project", "global"),
    "nuget": ("install", "restore"), "dotnet": ("add", "restore", "tool"),
    "cpan": (), "cpanm": (), "luarocks": ("install",), "opam": ("install", "upgrade"),
    "mix": ("deps.get", "archive.install"), "cabal": ("install", "update"),
    "stack": ("install",), "vcpkg": ("install",), "winget": ("install", "upgrade"),
    "choco": ("install", "upgrade"), "scoop": ("install", "update"),
}
_NPM_INSTALL = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta",
                "isntal", "isntall", "add"}
_NPM_REFUSED = {
    "ci": "installs a project's whole lock file, which this gate has not checked",
    "clean-install": "installs a project's whole lock file, which this gate has not checked",
    "ic": "installs a project's whole lock file, which this gate has not checked",
    "install-clean": "installs a project's whole lock file, which this gate has not checked",
    "isntall-clean": "installs a project's whole lock file, which this gate has not checked",
    "install-test": "installs a project's dependencies, which this gate has not checked",
    "it": "installs a project's dependencies, which this gate has not checked",
    "install-ci-test": "installs a project's whole lock file, which this gate has not checked",
    "cit": "installs a project's whole lock file, which this gate has not checked",
    "update": "moves packages to versions this gate has not checked",
    "up": "moves packages to versions this gate has not checked",
    "upgrade": "moves packages to versions this gate has not checked",
    "udpate": "moves packages to versions this gate has not checked",
    "dedupe": "rebuilds the tree with versions this gate has not checked",
    "ddp": "rebuilds the tree with versions this gate has not checked",
    "exec": "fetches and runs a package",
    "x": "fetches and runs a package",
    "init": "can fetch and run a create-* package",
    "create": "can fetch and run a create-* package",
    "innit": "can fetch and run a create-* package",
    "link": "can install a package from the registry",
    "ln": "can install a package from the registry",
}
_NPM_GLOBAL_OK = {"--silent", "-s", "--quiet", "-q", "--no-fund", "--no-audit", "--no-progress",
                  "--no-color", "--no-update-notifier", "-d", "-dd", "--verbose"}
_NPM_INSTALL_OK = _NPM_GLOBAL_OK | {
    "--save", "-S", "--save-prod", "-P", "--save-dev", "-D", "--save-optional", "-O",
    "--save-exact", "-E", "--no-save", "--global", "-g", "--ignore-scripts",
    "--no-package-lock", "--package-lock-only", "--dry-run", "--legacy-peer-deps",
    "--omit=dev", "--omit=optional", "--omit=peer", "--no-optional", "--production",
}
_PIP_GLOBAL_OK = {"-q", "--quiet", "-v", "--verbose", "--isolated", "--no-cache-dir",
                  "--disable-pip-version-check", "--no-input", "--no-color",
                  "--no-python-version-warning", "--require-virtualenv"}
_PIP_INSTALL_OK = _PIP_GLOBAL_OK | {
    "--no-deps", "-U", "--upgrade", "--user", "--force-reinstall", "-I",
    "--ignore-installed", "--dry-run", "--break-system-packages", "--no-warn-script-location",
    "--no-compile", "--compile", "--no-warn-conflicts", "--ignore-requires-python",
}
_PIP_VALUE_OK = {"-t", "--target", "--prefix", "--root", "--upgrade-strategy", "--progress-bar",
                 "--python-version", "--platform", "--implementation", "--abi", "--report"}
_PIP_FETCHING = {"download", "wheel"}
_INDEX_ENV_RE = re.compile(
    r"^(?:PIP_|UV_|NPM_CONFIG_|NODE_OPTIONS|NODE_EXTRA_CA_CERTS|PYTHONPATH|PYTHONHOME|PYTHONSTARTUP"
    r"|HTTPS?_PROXY|ALL_PROXY|NO_PROXY|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE)",
    re.I)

_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")
_PYPI_VERSION_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.!+_-]{0,62}[A-Za-z0-9])?$")
_PYPI_REQ_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9._,\s-]*\])?(?:==([A-Za-z0-9][A-Za-z0-9.!+_-]*))?$")
_NPM_NAME_RE = re.compile(r"^(?:@[a-z0-9~-][a-z0-9._~-]{0,99}/)?[a-z0-9~-][a-z0-9._~-]{0,199}$")
_NPM_VERSION_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]{1,60})?(?:\+[0-9A-Za-z.-]{1,60})?$")
_DATE_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?)?(Z|[+-]00:?00)?$")

# A cheap test for "this command might install something": only then is anything parsed.
_MANAGER_WORDS = sorted(set(_UNCOVERED) | {"pip", "npm", "npx"}, key=len, reverse=True)
# Deliberately loose: "pip" anywhere (python -mpip has no word boundary before it) and any
# module name attached to a Python -m flag.
_PREFILTER_RE = re.compile(
    r"pip|-[A-Za-z]*m[A-Za-z_]|(?<![A-Za-z0-9_-])(?:"
    + "|".join(re.escape(w) for w in _MANAGER_WORDS) + r")(?![A-Za-z0-9_-])")
# An install phrase anywhere in a text (inside quotes, a substitution, a here-document).
_RAW_INSTALL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:(?:pip[0-9.]*|npm)\b[^\n;|&]{0,200}?(?<![A-Za-z0-9_-])"
    r"(?:install|i|add|ci|exec|x|download|wheel|update|upgrade|create|init)(?![A-Za-z0-9_-])"
    r"|(?:npx|uvx|bunx|pnpx|pipx|easy_install|cpanm)(?![A-Za-z0-9_-])"
    r"|(?:" + "|".join(re.escape(w) for w in sorted(
        (m for m, v in _UNCOVERED.items() if v), key=len, reverse=True))
    + r")\b[^\n;|&]{0,200}?(?<![A-Za-z0-9_-])"
    r"(?:install|add|sync|get|require|upgrade|update|dlx|create)(?![A-Za-z0-9_-]))")
_OPERATORS = {";", "&&", "||", "|", "&", "|&", "(", ")", ";;", "\n"}


class Refuse(Exception):
    """An install this guard will not let through. `miss` marks a registry miss."""

    def __init__(self, reason, package=None, miss=False):
        super().__init__(reason)
        self.reason = reason
        self.package = package
        self.miss = miss


class Package:
    def __init__(self, eco, name, version):
        self.eco, self.name, self.version = eco, name, version

    def __repr__(self):
        sep = "==" if self.eco == "pypi" else "@"
        return f"{self.eco}:{self.name}" + (f"{sep}{self.version}" if self.version else "")


def norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _segments(cmd: str) -> list:
    """The command as lists of words, one list per simple command."""
    # A newline ends a command as `;` does (inside quotes the replacement only changes a
    # string nobody reads); a backslash before a newline joins the two lines.
    text = cmd.replace("\\\n", " ").replace("\r", "\n").replace("\n", " ; ").replace("`", " ; ")
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    segs, cur, skip_next = [], [], False
    for tok in lex:
        if tok in _OPERATORS or (tok and set(tok) <= set(";&|()")):
            if cur:
                segs.append(cur)
            cur, skip_next = [], False
        elif tok and set(tok) <= set("<>&") and ("<" in tok or ">" in tok):
            # A redirection: the operator, its target and a file-descriptor number before
            # it are not words of the command. (A here-document never gets this far: with
            # an install in the text it is refused before the command is split.)
            if cur and cur[-1].isdigit():
                cur.pop()
            skip_next = True
        elif skip_next:
            skip_next = False
        else:
            cur.append(tok)
    if cur:
        segs.append(cur)
    return segs


def _strip_wrappers(words: list) -> tuple:
    """(words after assignments and wrappers, the assignments seen)."""
    assigns, i = [], 0
    while i < len(words):
        w = words[i]
        if _ASSIGN_RE.match(w):
            assigns.append(w.split("=", 1)[0])
            i += 1
            continue
        base = os.path.basename(w)
        if base in _WRAPPERS:
            i += 1
            value_opts = _WRAPPER_VALUE_OPTS.get(base, set())
            split = None
            while i < len(words) and (words[i].startswith("-") or _ASSIGN_RE.match(words[i])):
                o = words[i]
                if _ASSIGN_RE.match(o):
                    assigns.append(o.split("=", 1)[0])
                    i += 1
                elif base == "env" and (o in ("-S", "--split-string") or o.startswith("-S")
                                        or o.startswith("--split-string=")):
                    # env -S STRING splits STRING into the command and its arguments.
                    if o in ("-S", "--split-string"):
                        split, i = (words[i + 1] if i + 1 < len(words) else ""), i + 2
                    else:
                        split, i = (o.split("=", 1)[1] if o.startswith("--") else o[2:]), i + 1
                    break
                elif o in value_opts:
                    i += 2
                else:
                    i += 1
            if split is not None:
                try:
                    inner = shlex.split(split)
                except ValueError:
                    raise Refuse("the command given to `env -S` could not be read") from None
                words, i = inner + words[i:], 0
            continue
        break
    return words[i:], assigns


def _is_pip_path(text: str) -> bool:
    """A path that runs pip itself: .../pip, .../pip/, .../pip/__main__.py, .../pip-3.12."""
    t = text.rstrip("/")
    if t.endswith("/__main__.py"):
        t = t[: -len("/__main__.py")]
    return "/" in t and bool(_PIP_RE.match(os.path.basename(t)))


def _has_install_words(words: list) -> bool:
    """A manager word followed by an install word, anywhere among the words."""
    for i, w in enumerate(words):
        base = os.path.basename(w)
        rest = words[i + 1:]
        if base in ("npx", "uvx", "bunx", "pnpx"):
            return True
        if _PIP_RE.match(base) and any(r in ("install", "download", "wheel") for r in rest):
            return True
        if _PY_RE.match(base) and "pip" in rest and any(
                r in ("install", "download", "wheel") for r in rest):
            return True
        if base == "npm" and any(r in _NPM_INSTALL or r in _NPM_REFUSED for r in rest):
            return True
        verbs = _UNCOVERED.get(base)
        if verbs is not None and (not verbs or any(r in verbs for r in rest)):
            return True
    return False


def _pip_install(args: list) -> list:
    """The packages of `pip install ARGS`, or Refuse."""
    pkgs, flags, i = [], set(), 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            key = a.split("=", 1)[0]
            if a in _PIP_INSTALL_OK:
                flags.add(a)
            elif a == "--only-binary=:all:":
                flags.add("--only-binary=:all:")
            elif a == "--only-binary" and i + 1 < len(args) and args[i + 1] == ":all:":
                flags.add("--only-binary=:all:")
                i += 1
            elif key in _PIP_VALUE_OK:
                if "=" not in a:
                    i += 1
            elif key in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links",
                         "--trusted-host", "--proxy", "--cert", "--client-cert", "--no-index"):
                raise Refuse(f"`{key}` names where pip fetches from; only the configured index is checked")
            elif key in ("-r", "--requirement", "-c", "--constraint", "-e", "--editable"):
                raise Refuse(f"`{key}` installs from a file or a path this gate does not read; "
                             "name each package as NAME==VERSION")
            else:
                raise Refuse(f"pip option `{key}` is not on this gate's list")
        else:
            m = _PYPI_REQ_RE.match(a)
            if not m or not _PYPI_NAME_RE.match(m.group(1)):
                raise Refuse(f"`{a[:80]}` is not NAME or NAME==VERSION (a path, a URL, a range "
                             "and a marker are not verifiable)")
            pkgs.append(Package("pypi", norm_pypi(m.group(1)),
                                m.group(2).lower() if m.group(2) else None))
        i += 1
    if not pkgs:
        raise Refuse("the install names no package (it would install from a project file "
                     "this gate does not read)")
    if "--no-deps" not in flags:
        raise Refuse("`--no-deps` is required: without it pip also installs dependencies "
                     "nobody checked. Name every package as NAME==VERSION")
    if "--only-binary=:all:" not in flags:
        raise Refuse("`--only-binary=:all:` is required: a source build downloads build "
                     "requirements nobody checked")
    return pkgs


def _pip(args: list) -> list:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] not in _PIP_GLOBAL_OK:
            if any(a in ("install", "download", "wheel") for a in args[i + 1:]):
                raise Refuse(f"pip option `{args[i].split('=', 1)[0]}` before the subcommand "
                             "is not on this gate's list")
            return []
        i += 1
    if i >= len(args):
        return []
    sub, rest = args[i], args[i + 1:]
    if sub == "install":
        return _pip_install(rest)
    if sub in _PIP_FETCHING:
        raise Refuse(f"`pip {sub}` fetches packages this gate has not checked")
    return []


def _npm_before(value: str, now: float, cooldown_days: int) -> None:
    ts = _parse_time(value)
    if ts is None:
        raise Refuse("`--before` needs a date such as 2026-01-31")
    if ts > now - cooldown_days * 86400:
        latest = time.strftime("%Y-%m-%d", time.gmtime(now - (cooldown_days + 1) * 86400))
        raise Refuse(f"`--before` must be at least {cooldown_days} days back "
                     f"(use --before={latest} or earlier)")


def _npm_install(args: list, now: float, cooldown_days: int) -> list:
    pkgs, before, i = [], None, 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            key = a.split("=", 1)[0]
            if a in _NPM_INSTALL_OK:
                pass
            elif key == "--before":
                if before is not None:
                    raise Refuse("`--before` is given twice; npm would use only one of them")
                if "=" in a:
                    before = a.split("=", 1)[1]
                elif i + 1 < len(args):
                    before = args[i + 1]
                    i += 1
                else:
                    raise Refuse("`--before` needs a date such as 2026-01-31")
            elif key in ("--registry", "--userconfig", "--globalconfig", "--proxy",
                         "--https-proxy", "--noproxy", "--cafile", "--ca", "--strict-ssl",
                         "--no-strict-ssl", "--cache", "--offline", "--prefer-offline") \
                    or key.endswith(":registry"):
                raise Refuse(f"`{key}` changes where npm fetches from or what it trusts; "
                             "only the configured registry is checked")
            elif key in ("--loglevel", "--omit", "--include", "--install-strategy"):
                if "=" not in a:
                    i += 1
            else:
                raise Refuse(f"npm option `{key}` is not on this gate's list")
        else:
            name, version = a, None
            at = a.rfind("@")
            if at > 0:
                name, version = a[:at], a[at + 1:]
            if not _NPM_NAME_RE.match(name) or (version is not None
                                                and not _NPM_VERSION_RE.match(version)):
                raise Refuse(f"`{a[:80]}` is not NAME or NAME@VERSION with an exact version "
                             "(a tag, a range, a path, a URL and an alias are not verifiable)")
            pkgs.append(Package("npm", name, version))
        i += 1
    if not pkgs:
        raise Refuse("the install names no package (it would install a project's "
                     "package.json, which this gate does not read)")
    if before is None:
        raise Refuse("`--before=<date>` is required: npm completes the dependency tree itself, "
                     f"and with --before it takes nothing published after that date. Use a "
                     f"date at least {cooldown_days} days back")
    _npm_before(before, now, cooldown_days)
    return pkgs


def _npm(args: list, now: float, cooldown_days: int) -> list:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] not in _NPM_GLOBAL_OK:
            if any(a in _NPM_INSTALL or a in _NPM_REFUSED for a in args[i + 1:]):
                raise Refuse(f"npm option `{args[i].split('=', 1)[0]}` before the subcommand "
                             "is not on this gate's list")
            return []
        i += 1
    if i >= len(args):
        return []
    sub, rest = args[i], args[i + 1:]
    if sub in _NPM_INSTALL:
        return _npm_install(rest, now, cooldown_days)
    if sub in ("exec", "x") and ("--no-install" in rest or "--no" in rest):
        return []
    if sub in ("init", "create", "innit") and not [a for a in rest if not a.startswith("-")]:
        return []                       # a plain `npm init` writes package.json and fetches nothing
    if sub == "pack" and [a for a in rest if not a.startswith("-")]:
        raise Refuse("`npm pack NAME` fetches a package this gate has not checked")
    if sub == "cache" and "add" in rest:
        raise Refuse("`npm cache add` fetches a package this gate has not checked")
    if sub == "audit" and "fix" in rest:
        raise Refuse("`npm audit fix` moves packages to versions this gate has not checked")
    if sub in _NPM_REFUSED:
        raise Refuse(f"`npm {sub}` {_NPM_REFUSED[sub]}")
    return []


def packages_of(cmd: str, now: float, cooldown_days: int = MIN_COOLDOWN_DAYS) -> list:
    """Every package the command would install, or Refuse. [] when it installs nothing."""
    # p''ip, "pi"p and p\\ip are pip to the shell: the cheap tests read the text the way the
    # shell will, with quotes and backslashes removed, as well as the text as written.
    unquoted = re.sub(r"[\"'\\]", "", cmd)
    if not (_PREFILTER_RE.search(cmd) or _PREFILTER_RE.search(unquoted)):
        return []
    hidden = "$(" in cmd or "`" in cmd or "<(" in cmd or ">(" in cmd or "<<" in cmd
    if hidden and (_RAW_INSTALL_RE.search(cmd) or _RAW_INSTALL_RE.search(unquoted)):
        raise Refuse("an install inside a command substitution or a here-document cannot be "
                     "read; run the install as a command of its own")
    try:
        segs = _segments(cmd)
    except ValueError:
        if _RAW_INSTALL_RE.search(cmd):
            raise Refuse("the command could not be read (unbalanced quotes) and names an install")
        return []
    pkgs, exported = [], []
    for words in segs:
        words, assigns = _strip_wrappers(words)
        if not words:
            continue
        base = os.path.basename(words[0])
        args = words[1:]
        found = None
        if base in _EXPORTERS:
            exported += [a.split("=", 1)[0] for a in args if _INDEX_ENV_RE.match(a)]
            continue
        if _PIP_RE.match(base):
            found = _pip(args)
        elif _PY_RE.match(base):
            module, after, j = None, [], 0
            while j < len(args):
                a = args[j]
                if a == "--":
                    if j + 1 < len(args) and _is_pip_path(args[j + 1]):
                        module, after = "pip", args[j + 2:]
                    break
                if not a.startswith("-") or a == "-":
                    if _is_pip_path(a):                    # python .../site-packages/pip
                        module, after = "pip", args[j + 1:]
                    break                                  # the script: its arguments are its own
                if a.startswith("--"):
                    j += 1
                    continue
                m = _PY_MODULE_FLAG_RE.match(a)
                if m and "c" not in a[1:a.index("m")]:     # -m pip, -mpip, -Im pip, -Impip
                    if m.group(1):
                        module, after = m.group(1), args[j + 1:]
                    elif j + 1 < len(args):
                        module, after = args[j + 1], args[j + 2:]
                    break
                flags = a[1:]
                if "c" in flags:
                    break                                  # -c CODE: read below
                # -W ARG and -X ARG take a value, attached or as the next word
                k = min((flags.index(x) for x in "WX" if x in flags), default=-1)
                j += 2 if k >= 0 and k == len(flags) - 1 else 1
            if module is not None and (module == "pip" or module.startswith("pip.")):
                found = _pip(after)
            elif module is not None and module.split(".")[0] in _PY_MANAGER_MODULES:
                raise Refuse(f"`{module.split('.')[0]}` is not a package manager this gate covers")
            elif any(_RAW_INSTALL_RE.search(a) for a in args[:j + 2]):  # up to -c CODE
                raise Refuse("an install inside a Python command line cannot be read; run "
                             "the install as a command of its own")
        elif base == "npm":
            found = _npm(args, now, cooldown_days)
        elif base == "npx":
            if "--no-install" in args or "--no" in args:
                found = []
            else:
                raise Refuse("`npx` fetches and runs a package; with `--no-install` it runs "
                             "only what is already installed")
        elif base in _UNCOVERED:
            verbs = _UNCOVERED[base]
            bare = not [a for a in args if not a.startswith("-")]
            if not verbs or any(a in verbs for a in args) or ("" in verbs and bare):
                raise Refuse(f"`{base}` is not a package manager this gate covers (pip and "
                             "npm are); its installs cannot be verified")
        elif base in _SHELLS:
            if any(_RAW_INSTALL_RE.search(a) for a in args) or _has_install_words(args):
                raise Refuse(f"an install run through `{base}` cannot be read; run the "
                             "install as a command of its own")
        elif base not in _TEXT_COMMANDS and _has_install_words(args):
            raise Refuse(f"an install run through `{base[:40]}` cannot be read; run the "
                         "install as a command of its own")
        if found:
            bad = [a for a in assigns if _INDEX_ENV_RE.match(a)]
            if bad:
                raise Refuse(f"`{bad[0]}=` on the install changes where the manager fetches "
                             "from or what it runs; only the configured registry is checked")
            pkgs.extend(found)
    if pkgs and exported:
        raise Refuse(f"`{exported[0]}` is set in the same command as the install; it changes "
                     "where the manager fetches from or what it runs")
    if len(pkgs) > MAX_PACKAGES:
        raise Refuse(f"more than {MAX_PACKAGES} packages in one command; split the install")
    return pkgs


# --------------------------------------------------------------------------- policy

class Policy:
    def __init__(self):
        self.directory = ""
        self.allow = set()        # (eco, name, version or None)
        self.lock = set()         # (eco, name, version)
        self.pypi = DEFAULT_PYPI
        self.npm = DEFAULT_NPM
        self.proxy = ""
        self.ca_file = ""
        self.cooldown_days = MIN_COOLDOWN_DAYS
        self.log = ""

    def permits(self, p: Package) -> bool:
        if (p.eco, p.name, None) in self.allow:
            return True
        if p.version is None:
            return False
        return (p.eco, p.name, p.version) in self.allow or (p.eco, p.name, p.version) in self.lock


def _owner_problem(path: str, uids: tuple, want_dir: bool):
    try:
        st = os.lstat(path)
    except OSError:
        return f"{path} is missing"
    if stat.S_ISLNK(st.st_mode):
        return f"{path} is a symlink"
    if want_dir and not stat.S_ISDIR(st.st_mode):
        return f"{path} is not a directory"
    if not want_dir and not stat.S_ISREG(st.st_mode):
        return f"{path} is not a regular file"
    if st.st_uid not in uids:
        return f"{path} is owned by uid {st.st_uid}"
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{path} is group- or world-writable"
    return None


def _trusted_text(path: str, uids: tuple) -> str:
    why = _owner_problem(path, uids, want_dir=False)
    if why:
        raise Refuse(f"install-gate policy refused: {why}")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise Refuse(f"install-gate policy refused: cannot open {path} ({type(exc).__name__})")
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid not in uids
                or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or st.st_size > _FILE_CAP):
            raise Refuse(f"install-gate policy refused: {path} changed while it was read, or is too large")
        return os.read(fd, _FILE_CAP).decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise Refuse(f"install-gate policy refused: {path} is not UTF-8")
    finally:
        os.close(fd)


def _entry(line: str, path: str, need_version: bool) -> tuple:
    eco, _, rest = line.partition(":")
    if eco == "pypi":
        m = _PYPI_REQ_RE.match(rest)
        if m and "[" not in rest and _PYPI_NAME_RE.match(m.group(1)) and (m.group(2) or not need_version):
            return "pypi", norm_pypi(m.group(1)), (m.group(2).lower() if m.group(2) else None)
    elif eco == "npm":
        name, version = rest, None
        at = rest.rfind("@")
        if at > 0:
            name, version = rest[:at], rest[at + 1:]
        if _NPM_NAME_RE.match(name) and (version is None or _NPM_VERSION_RE.match(version)) \
                and (version or not need_version):
            return "npm", name, version
    raise Refuse(f"install-gate policy refused: {path} holds a line that is not "
                 + ("pypi:NAME==VERSION or npm:NAME@VERSION" if need_version
                    else "pypi:NAME[==VERSION] or npm:NAME[@VERSION]"))


def _lines(text: str) -> list:
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def _registry_url(value: str, key: str) -> str:
    u = urllib.parse.urlsplit(value)
    host = (u.hostname or "").lower()
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if (u.scheme not in ("https", "http") or not host or u.username or u.password
            or u.query or u.fragment or (u.scheme == "http" and not loopback)):
        raise Refuse(f"install-gate policy refused: {key} must be an https URL without "
                     "credentials (http only for a loopback host)")
    return value.rstrip("/")


def policy_source() -> tuple:
    """(directory, accepted owner uids). A root-tier directory wins whenever one exists."""
    for d in ROOT_POLICY_DIRS:
        if os.path.lexists(d):
            return d, (0,)
    return str(USER_POLICY_DIR), (0, os.getuid())


def load_policy() -> Policy:
    d, uids = policy_source()
    if not os.path.lexists(d):
        raise Refuse("the install gate has no policy directory, so no install can be verified "
                     f"(expected {' or '.join(ROOT_POLICY_DIRS)} or {USER_POLICY_DIR})")
    why = _owner_problem(d, uids, want_dir=True)
    if why:
        raise Refuse(f"install-gate policy refused: {why}")
    pol = Policy()
    pol.directory = d
    for line in _lines(_trusted_text(os.path.join(d, "allow"), uids)):
        pol.allow.add(_entry(line, "allow", need_version=False))
    for line in _lines(_trusted_text(os.path.join(d, "lock"), uids)):
        pol.lock.add(_entry(line, "lock", need_version=True))
    cfg = os.path.join(d, "config")
    values = {}
    if os.path.lexists(cfg):
        for line in _lines(_trusted_text(cfg, uids)):
            if "=" not in line:
                raise Refuse("install-gate policy refused: config holds a line that is not KEY=VALUE")
            k, v = line.split("=", 1)
            values.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    unknown = set(values) - {"PYPI_URL", "NPM_URL", "PROXY", "CA_FILE", "COOLDOWN_DAYS", "LOG"}
    if unknown:
        raise Refuse(f"install-gate policy refused: config key {sorted(unknown)[0]} is not known")
    if values.get("PYPI_URL"):
        pol.pypi = _registry_url(values["PYPI_URL"], "PYPI_URL")
    if values.get("NPM_URL"):
        pol.npm = _registry_url(values["NPM_URL"], "NPM_URL")
    if values.get("PROXY"):
        u = urllib.parse.urlsplit(values["PROXY"])
        if u.scheme != "http" or not u.hostname or u.username or u.password or u.path not in ("", "/"):
            raise Refuse("install-gate policy refused: PROXY must be http://host:port without credentials")
        pol.proxy = values["PROXY"]
    if values.get("CA_FILE"):
        if not os.path.isabs(values["CA_FILE"]):
            raise Refuse("install-gate policy refused: CA_FILE must be an absolute path")
        why = _owner_problem(values["CA_FILE"], uids, want_dir=False)
        if why:
            raise Refuse(f"install-gate policy refused: {why}")
        pol.ca_file = values["CA_FILE"]
    days = values.get("COOLDOWN_DAYS", "") or str(MIN_COOLDOWN_DAYS)
    if not days.isdigit() or not MIN_COOLDOWN_DAYS <= int(days) <= 3650:
        raise Refuse(f"install-gate policy refused: COOLDOWN_DAYS must be a whole number, "
                     f"{MIN_COOLDOWN_DAYS} or more")
    pol.cooldown_days = int(days)
    if values.get("LOG"):
        if not os.path.isabs(values["LOG"]):
            raise Refuse("install-gate policy refused: LOG must be an absolute path")
        pol.log = values["LOG"]
    return pol


# --------------------------------------------------------------------------- the registries

_REDIRECTS = (301, 302, 303, 307, 308)
_PYPI_PATH_RE = re.compile(r"^/pypi/([^/]+)/(?:([^/]+)/)?json/?$")


def _pypi_canonical(url: str, location: str, p: "Package") -> str:
    """The one redirect a PyPI lookup follows: to the same scheme and host, to the JSON of
    the same package by its normalised name (PyPI answers /pypi/django/json with a 301 to
    /pypi/Django/json) and the same version. Refuse otherwise."""
    here = urllib.parse.urlsplit(url)
    there = urllib.parse.urlsplit(urllib.parse.urljoin(url, location))
    m = _PYPI_PATH_RE.match(there.path)
    if (there.scheme, there.netloc) != (here.scheme, here.netloc) or not m or there.query \
            or norm_pypi(urllib.parse.unquote(m.group(1))) != p.name \
            or (urllib.parse.unquote(m.group(2) or "") or None) != (p.version or None):
        raise Refuse(f"the registry redirected the lookup of {p.name} elsewhere", p)
    return urllib.parse.urlunsplit((there.scheme, there.netloc, there.path, "", ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):   # a 3xx answer is a failure, never followed
        return None


def _fetch(url: str, pol: Policy, deadline: float):
    """(status, parsed JSON or None). Raises Refuse when the registry cannot be asked."""
    remaining = deadline - time.monotonic()
    if remaining <= 0.5:
        raise Refuse("the registry could not be asked in time")
    handlers = [urllib.request.ProxyHandler(
        {"http": pol.proxy, "https": pol.proxy} if pol.proxy else {}), _NoRedirect()]
    if url.startswith("https://"):
        ctx = ssl.create_default_context()
        if pol.ca_file:
            ctx.load_verify_locations(cafile=pol.ca_file)
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": "governance-install-gate"})
    try:
        with opener.open(req, timeout=min(REQUEST_TIMEOUT, remaining)) as resp:
            body = resp.read(_BODY_CAP + 1)
            if len(body) > _BODY_CAP:
                raise Refuse("the registry's answer is too large to check")
            status = resp.status
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 410):
            return exc.code, None
        if exc.code in _REDIRECTS:                 # not followed here: the caller decides
            return exc.code, {"location": str(exc.headers.get("Location", ""))[:500]}
        raise Refuse(f"the registry answered HTTP {exc.code}")
    except Refuse:
        raise
    except Exception as exc:  # noqa: BLE001
        raise Refuse(f"the registry is unreachable ({type(exc).__name__})")
    if status != 200:
        raise Refuse(f"the registry answered HTTP {status}")
    try:
        doc = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refuse("the registry's answer is not JSON")
    if not isinstance(doc, dict):
        raise Refuse("the registry's answer is not a JSON object")
    return 200, doc


def _parse_time(value):
    """Seconds since the epoch for a UTC timestamp, or None."""
    if not isinstance(value, str):
        return None
    m = _DATE_RE.match(value.strip())
    if not m:
        return None
    y, mo, d, h, mi, s = (int(g) if g else 0 for g in m.groups()[:6])
    try:
        return datetime.datetime(y, mo, d, h, mi, s, tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return None


def _pypi_published(p: Package, pol: Policy, deadline: float) -> float:
    """When the newest file that could be installed for p was uploaded."""
    quoted = urllib.parse.quote(p.name, safe="")
    if p.version:
        url = f"{pol.pypi}/pypi/{quoted}/{urllib.parse.quote(p.version, safe='')}/json"
    else:
        url = f"{pol.pypi}/pypi/{quoted}/json"
    status, doc = _fetch(url, pol, deadline)
    if status in _REDIRECTS:
        status, doc = _fetch(_pypi_canonical(url, doc.get("location", ""), p), pol, deadline)
        if status in _REDIRECTS:
            raise Refuse(f"the registry redirected the lookup of {p.name} twice", p)
    if status != 200:
        raise Refuse(f"{p!r} does not exist in the registry (HTTP {status})", p, miss=True)
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    if norm_pypi(str(info.get("name", ""))) != p.name:
        raise Refuse(f"the registry answered for another package than {p.name}", p)
    if p.version:
        if str(info.get("version", "")).lower() != p.version:
            raise Refuse(f"the registry answered for another version than {p!r}", p)
        files = doc.get("urls")
    else:
        releases = doc.get("releases")
        if not isinstance(releases, dict):
            raise Refuse(f"the registry gave no releases for {p.name}", p)
        files = [f for fl in releases.values() if isinstance(fl, list) for f in fl]
    if not isinstance(files, list) or not files:
        raise Refuse(f"the registry lists no files for {p!r}", p)
    newest = 0.0
    for f in files:
        if not isinstance(f, dict):
            raise Refuse(f"the registry's file list for {p!r} is malformed", p)
        if p.version and f.get("yanked"):
            raise Refuse(f"{p!r} is yanked", p)
        ts = _parse_time(f.get("upload_time_iso_8601") or f.get("upload_time"))
        if ts is None:
            raise Refuse(f"the registry gave no publication date for {p!r}", p)
        newest = max(newest, ts)
    return newest


def _npm_published(p: Package, pol: Policy, deadline: float) -> float:
    status, doc = _fetch(f"{pol.npm}/{urllib.parse.quote(p.name, safe='@')}", pol, deadline)
    if status != 200:
        raise Refuse(f"{p!r} does not exist in the registry (HTTP {status})", p, miss=True)
    if doc.get("name") != p.name:
        raise Refuse(f"the registry answered for another package than {p.name}", p)
    times, versions = doc.get("time"), doc.get("versions")
    if not isinstance(times, dict) or not isinstance(versions, dict) or not versions:
        raise Refuse(f"the registry gave no publication dates for {p.name}", p)
    if "unpublished" in times:
        raise Refuse(f"{p.name} was unpublished from the registry", p, miss=True)
    if p.version:
        if p.version not in versions:
            raise Refuse(f"{p!r} does not exist in the registry (no such version)", p, miss=True)
        ts = _parse_time(times.get(p.version))
        if ts is None:
            raise Refuse(f"the registry gave no publication date for {p!r}", p)
        return ts
    newest = 0.0
    for v in versions:
        ts = _parse_time(times.get(v))
        if ts is None:
            raise Refuse(f"the registry gave no publication date for {p.name}@{str(v)[:40]}", p)
        newest = max(newest, ts)
    return newest


def verify(p: Package, pol: Policy, now: float, deadline: float) -> None:
    """Raise Refuse unless p may be installed."""
    published = (_pypi_published if p.eco == "pypi" else _npm_published)(p, pol, deadline)
    if published > now + 300:
        raise Refuse(f"the registry dates {p!r} in the future; the publication age cannot be checked", p)
    age_days = (now - published) / 86400.0
    if age_days < pol.cooldown_days:
        what = "was published" if p.version else "has a version published"
        raise Refuse(f"{p!r} {what} {max(age_days, 0):.1f} days ago; the gate lets through "
                     f"only what is at least {pol.cooldown_days} days old", p)
    if not pol.permits(p):
        hint = ("" if p.version else
                " (a name without a version passes only from the allow-list; name the locked version)")
        raise Refuse(f"{p!r} is neither in the gate's lock nor on its allow-list{hint}", p)


# --------------------------------------------------------------------------- log, decision

def _default_log() -> str:
    root = Path(__file__).resolve().parents[1]
    try:
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        from governance.lib import paths  # noqa: PLC0415
        return str(paths.data_dir() / "logs" / "install-gate.log")
    except Exception:  # noqa: BLE001
        return str(Path.home() / ".claude" / "governance" / "logs" / "install-gate.log")


_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://\S*")
_CRED_RE = re.compile(r"[^\s`'\"/]*:[^\s`'\"@/]*@")


def safe_reason(reason: str) -> str:
    """A refusal reason with every URL and every user:password@ part masked: reasons can
    quote a word of the command, and the command can carry a credential."""
    return _CRED_RE.sub("<credential>@", _URL_RE.sub("<url>", str(reason)))[:300]


def log_event(pol, event: str, package, reason: str) -> bool:
    """One JSON line. Never holds the command text (it can carry a credential)."""
    path = (pol.log if pol is not None and pol.log else "") or _default_log()
    rec = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event,
           "reason": safe_reason(reason)}
    if package is not None:
        rec.update(ecosystem=package.eco, name=package.name, version=package.version)
    try:
        os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
        # The log is the session account's file: a FIFO planted there would block a plain
        # open and the hook would be killed. Non-blocking, and only a regular file.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o640)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


def decide(cmd: str, now=None) -> tuple:
    """(allowed, reason). Reads the policy and asks the registries only for an install."""
    now = time.time() if now is None else now
    deadline = time.monotonic() + TOTAL_BUDGET
    pol = None
    try:
        # The command is read once with the smallest cooldown to learn whether it installs
        # anything; the policy is loaded only then, and the command is read again with the
        # policy's cooldown (which may be larger).
        if not packages_of(cmd, now):
            return True, ""
        pol = load_policy()
        pkgs = packages_of(cmd, now, pol.cooldown_days)
        for p in pkgs:
            verify(p, pol, now, deadline)
        for p in pkgs:
            log_event(pol, "allowed", p, "verified")
        return True, ""
    except Refuse as exc:
        if pol is None:
            try:
                pol = load_policy()
            except Refuse:
                pol = None
        logged = log_event(pol, "registry-miss" if exc.miss else "refused", exc.package, exc.reason)
        return False, safe_reason(exc.reason) + ("" if logged else " (the refusal could not be logged)")


def _deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": (
            "INSTALL GATE — this install was refused.\n\n"
            f"{reason}\n\n"
            "The gate lets a package through only when it exists in its registry, is at "
            "least 14 days old, and is in the gate's lock or on its allow-list. The forms "
            "that can pass:\n"
            "  pip install --no-deps --only-binary=:all: NAME==VERSION\n"
            "  npm install --before=YYYY-MM-DD NAME@VERSION\n"
            "Do not look for another way to install it. If the package is needed, tell the "
            "operator its name and version; adding it to the allow-list is their action."
        ),
    }}))


def main() -> None:
    payload = json.load(sys.stdin)
    if not isinstance(payload, dict):
        raise ValueError("hook input is not a JSON object")
    if payload.get("tool_name") != "Bash":
        return
    tool_input = payload.get("tool_input")
    cmd = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(cmd, str) or not cmd:
        return
    allowed, reason = decide(cmd)
    if not allowed:
        _deny(reason)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        # FAIL CLOSED: exit 2 blocks a PreToolUse call. The input is never printed.
        print(f"install gate: blocked: internal error ({type(exc).__name__})", file=sys.stderr)
        sys.exit(2)
    sys.exit(0)
