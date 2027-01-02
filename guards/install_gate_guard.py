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

THE DECISION (operator ruling 2 for 0.3.8, 2026-11-19: "Allowlist, refusals to approver")
    A command that mentions an install-capable tool anywhere passes on its own only when it
    is EXACTLY `pip install --no-deps --only-binary=:all: NAME==VERSION ...` and every
    package passes the three checks above. Every other command that mentions one, and every
    command this guard cannot read plainly, goes to the 0.3.7 web approver
    (guards/web_approval.py, which must sit next to this file): the guard files the request
    and refuses; after a person approves it in the home app the identical command passes
    once, before the request expires. No approver: refused. See "the allowlist" below; the reader
    described next is what decides "cannot be read plainly" and what the approver is told.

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
    `npm update`, `npm exec`/`npx` (unless `--no-install`; npm's own abbreviations and
    camelCase names are resolved first), `pip download`, and every other manager in the
    guard's table (`_UNCOVERED`: uv, pipx, poetry, yarn, pnpm, bun, deno, conda, rye, pixi,
    mise, apt, apk, brew, gem, cargo, go ...). A manager not in that table is not seen.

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
    a substitution). A program it does not know that runs one of its arguments as a
    command (`foo 'pip install x'`) is not seen. Where installs must be impossible rather
    than refused, the boundary is the network: let the machine reach only the registries,
    through a proxy.
  - The session's own pip or npm configuration (pip.conf, .npmrc, exported variables) can
    name another index. The guard refuses an index named ON THE COMMAND; it cannot see
    the rest. Its own lookups always go to the configured registry.
  - npm: packages beyond the named ones are not held to the allow-list, and `--before`
    holds only registry versions to the cooldown: a project package.json naming a tarball
    URL, a git or file: dependency (or a pinned lock entry) is installed unchecked.
  - The log is written by the session's own account: an audit trail, not evidence.
  - The command is read the way bash reads it (a comment, $'...', $"...", a here-document,
    a descriptor number against `<` or `>`, zsh's =NAME), and text given to a shell is read
    again, up to three levels. Not every bash or zsh expansion is modelled; a command
    whose quotes do not close and that names a manager is refused, and so is install text
    in what the guard takes for a comment or a here-document body (it is read again as
    commands: bash reads no comment inside ${...} or [[ ]], and `<<` in $((...)) is a shift).
  - The lookups trust OpenSSL's compiled-in bundle and CA_FILE; SSL_CERT_FILE and
    SSL_CERT_DIR are not read (on Windows Python's own loader still reads them).

Standard library only, Python 3.9+. Exit 0 with no output: no decision. A refusal is a
PreToolUse deny on stdout. An internal error when run as a script is exit 2 (blocks).

BULLETPROOF-CORE. Run as a hook, this file hands the call to the vendored bulletproof-core
policy of the same name (guards/_vendor, loaded pinned by guards/plugin_guard.py), which
holds this guard's decision with byte parity (its golden corpus replays this guard's
recorded answers, log lines and request files). The machine is still this file's: the
policy tiers (ROOT_POLICY_DIRS, USER_POLICY_DIR), the default log (_default_log), the web
approver beside this file (_web, _approver_config) and the clock are handed to the core's
InstallGateHost. The core fails closed as this file does: an internal error is exit 2.
main() below is the fallback, run as before when the core cannot be loaded (with a note
on stderr).
"""
from __future__ import annotations

import datetime
import hashlib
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
try:
    USER_POLICY_DIR = Path.home() / ".claude" / "state" / "install-gate"
except (RuntimeError, KeyError, OSError):      # no HOME and no passwd entry: no user tier
    USER_POLICY_DIR = Path("/nonexistent/.claude/state/install-gate")
MIN_COOLDOWN_DAYS = 14
# Marc's ruling for 0.3.8: no npm pass form in this release. The checks stay (and tested).
NPM_INSTALLS = False
DEFAULT_PYPI = "https://pypi.org"
DEFAULT_NPM = "https://registry.npmjs.org"
_FILE_CAP = 4 * 1024 * 1024
_BODY_CAP = 64 * 1024 * 1024
REQUEST_TIMEOUT = 8.0
TOTAL_BUDGET = 15.0          # bp-guard-run ends a guard after 20 s; answer before that
MAX_PACKAGES = 12

# --------------------------------------------------------------------------- the command

_PY_RE = re.compile(r"^(?:python|pypy|ipython|py)[0-9.]*(?:-[A-Za-z0-9]+)?$")
_PIP_RE = re.compile(r"^pip-?[0-9.]*$")
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PY_MODULE_FLAG_RE = re.compile(r"^-[A-Za-z]*m(.*)$")
_PY_MANAGER_MODULES = ("easy_install", "pipx", "uv", "poetry", "pdm", "pipenv", "conda", "hatch",
                       "build", "tox", "nox", "pre_commit", "flit", "maturin", "installer",
                       "piptools", "rye", "pixi")
_EXPORTERS = {"export", "declare", "typeset", "readonly", "local", "setenv", "set"}
_WRAPPERS = {"sudo", "doas", "env", "command", "exec", "builtin", "nohup", "time", "nice",
             "ionice", "stdbuf", "setsid", "unbuffer",
             # shell keywords: what follows them is a command like any other
             "if", "then", "elif", "else", "while", "until", "do", "{", "!"}
# Wrapper options that take a value (the value is skipped with the option).
_WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-R", "-T", "--user",
             "--group", "--close-from", "--host", "--prompt", "--role", "--type",
             "--other-user", "--chdir", "--chroot", "--command-timeout", "--login-class"},
    "doas": {"-u", "-C", "-a"},
    "env": {"-u", "-C", "-P", "-a", "--unset", "--chdir", "--argv0"},
    "exec": {"-a"},
    "time": {"-o", "-f", "--output", "--format"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "stdbuf": {"-i", "-o", "-e"},
}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "eval", "xargs", "su", "watch",
           "parallel", "script", "expect", "busybox", "ssh", "timeout", "find", "source", ".",
           "awk", "gawk", "mawk", "perl", "ruby", "node", "nodejs", "php", "lua", "tclsh",
           "osascript", "make", "trap"}
# Commands whose arguments are text, not a command to run.
_TEXT_COMMANDS = {"echo", "printf", "grep", "egrep", "fgrep", "cat",
                  "which", "type", "whereis", "ls", "true", ":", "apropos", "whatis", "help"}

# Managers this guard does not cover: (the words after the program that make it an install).
# An empty tuple means every use fetches and runs or installs a package.
_UNCOVERED = {
    "uv": ("pip", "add", "sync", "tool", "run", "install", "build"),
    "uvx": (), "pipx": ("install", "run", "inject", "upgrade", "upgrade-all", "reinstall"),
    "poetry": ("add", "install", "update", "sync"), "pdm": ("add", "install", "update", "sync"),
    "pipenv": ("install", "sync", "update"), "hatch": ("run", "env"),
    "tox": (), "nox": (), "pre-commit": ("install", "run", "autoupdate", "install-hooks"),
    "conda": ("install", "create", "update", "upgrade"), "mamba": ("install", "create", "update"),
    "micromamba": ("install", "create", "update"), "easy_install": (),
    # "" = the bare command, which installs the project's whole tree
    "yarn": ("", "add", "install", "up", "upgrade", "dlx", "create", "global"),
    "pnpm": ("add", "install", "i", "it", "up", "update", "dlx", "create", "import", "fetch",
             "deploy"), "pnpx": (),
    "bun": ("add", "install", "i", "x", "create", "update"), "bunx": (),
    "deno": ("install", "add", "cache", "run", "x", "compile", "test", "bench", "serve", "eval",
             "repl", "outdated", "upgrade", "jupyter"),
    "corepack": ("install", "prepare", "use", "up"),
    "pip-sync": (), "pip-compile": (), "rye": ("sync", "add", "install", "tools", "run"),
    "pixi": ("add", "install", "run", "global", "exec", "update", "upgrade", "shell", "x"),
    "bower": ("install", "i", "update"), "volta": ("install", "fetch", "pin", "run"),
    "mise": ("install", "i", "use", "u", "exec", "x", "run", "r", "upgrade", "up"),
    "apt": ("install", "upgrade", "full-upgrade", "dist-upgrade", "build-dep", "source"),
    "apt-get": ("install", "upgrade", "dist-upgrade", "build-dep", "source"), "aptitude": ("install", "upgrade"),
    "apk": ("add", "upgrade"), "dnf": ("install", "upgrade", "update"),
    "yum": ("install", "upgrade", "update"), "zypper": ("install", "in", "update"),
    "pacman": ("-S", "-Sy", "-Syu", "-U"), "brew": ("install", "upgrade", "reinstall", "tap", "bundle"),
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
# npm resolves a subcommand word itself (lib/utils/cmd-list.js, `deref`): camelCase to
# kebab-case, an alias, or an unambiguous abbreviation of a command or an alias. npm 11.
_NPM_COMMANDS = (
    "access", "adduser", "approve-scripts", "audit", "bugs", "cache", "ci", "completion",
    "config", "dedupe", "deny-scripts", "deprecate", "diff", "dist-tag", "docs", "doctor", "edit",
    "exec", "explain", "explore", "find-dupes", "fund", "get", "help", "help-search", "init",
    "install", "install-ci-test", "install-scripts", "install-test", "link", "ll", "login",
    "logout", "ls", "org", "outdated", "owner", "pack", "ping", "pkg", "prefix", "profile",
    "prune", "publish", "query", "rebuild", "repo", "restart", "root", "run", "sbom", "search",
    "set", "shrinkwrap", "stage", "star", "stars", "start", "stop", "team", "test", "token",
    "trust", "undeprecate", "uninstall", "unpublish", "unstar", "update", "version", "view",
    "whoami")
_NPM_ALIASES = {
    "author": "owner", "home": "docs", "issues": "bugs", "info": "view", "show": "view",
    "find": "search", "add": "install", "unlink": "uninstall", "remove": "uninstall",
    "rm": "uninstall", "r": "uninstall", "un": "uninstall", "rb": "rebuild", "list": "ls",
    "ln": "link", "create": "init", "i": "install", "it": "install-test",
    "cit": "install-ci-test", "u": "update", "up": "update", "c": "config", "s": "search",
    "se": "search", "tst": "test", "t": "test", "ddp": "dedupe", "v": "view",
    "run-script": "run", "clean-install": "ci", "clean-install-test": "install-ci-test",
    "x": "exec", "why": "explain", "la": "ll", "verison": "version", "ic": "ci",
    "innit": "init", "in": "install", "ins": "install", "inst": "install", "insta": "install",
    "instal": "install", "isnt": "install", "isnta": "install", "isntal": "install",
    "isntall": "install", "install-clean": "ci", "isntall-clean": "ci", "hlep": "help",
    "dist-tags": "dist-tag", "upgrade": "update", "udpate": "update", "rum": "run",
    "sit": "install-ci-test", "urn": "run", "ogr": "org", "add-user": "adduser",
}
_NPM_NAMES = _NPM_COMMANDS + tuple(_NPM_ALIASES)


def _npm_deref(word: str) -> str:
    """The npm command a subcommand word runs, resolved the way npm resolves it; the word
    itself when npm would not know it (npm then fails with "Unknown command")."""
    if re.search("[A-Z]", word):
        word = re.sub("[A-Z]", lambda m: "-" + m.group(0).lower(), word)
    if word in _NPM_COMMANDS:
        return word
    if word in _NPM_ALIASES:
        return _NPM_ALIASES[word]
    hits = [n for n in _NPM_NAMES if n.startswith(word)] if word else []
    if len(hits) != 1:
        return word
    word = hits[0]
    for _ in range(5):
        if word not in _NPM_ALIASES:
            break
        word = _NPM_ALIASES[word]
    return word


def _check_exec_target(args: list, now: float, cooldown_days: int, depth: int) -> None:
    """What `npx --no` / `npm exec --no` runs: a -c / --call string and the command after
    the options are read as commands (npx --no npm i x runs npm from the global bin)."""
    calls, rest, k = [], [], 0
    while k < len(args):
        a = args[k]
        if a in ("-c", "--call") and k + 1 < len(args):
            calls.append(args[k + 1])
            k += 2
            continue
        if a.startswith("--call="):
            calls.append(a.split("=", 1)[1])
        elif a == "--":
            rest = args[k + 1:]
            break
        elif not a.startswith("-"):
            rest = args[k:]
            break
        k += 1
    texts = calls + ([shlex.join(rest)] if rest else [])
    if any(_dropped_installs(t, now, cooldown_days, depth) for t in texts):
        raise Refuse("what npx / npm exec would run is an install this gate cannot verify")


def _runs_installed_only(args: list, npx: bool) -> bool:
    """npx / npm exec with --no (npx also --no-install) among ITS options: the options
    before the first positional word; everything after it belongs to what is run."""
    for a in args:
        if a == "--" or not a.startswith("-"):
            return False
        if a == "--no" or (npx and a == "--no-install"):
            return True
    return False


def _npm_fetches(word: str) -> bool:
    w = _npm_deref(word)
    return w in _NPM_INSTALL or w in _NPM_REFUSED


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
_PIP_FETCHING = {"download", "wheel", "lock"}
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
    r"pip|-[A-Za-z]*m[ \t]*[A-Za-z_]|(?<![A-Za-z0-9_-])(?:"
    + "|".join(re.escape(w) for w in _MANAGER_WORDS) + r")(?![A-Za-z0-9_-])", re.I)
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


_TABLE_RAW = []
# Where a command can start inside a text: the start, a line, ; & | ( ` $( and a quote.
_CMD_POS = r"(?:^|(?<=[\n;&|(`'\"]))[ \t]*(?:(?:sudo|env|command|exec|nohup|time)[ \t]+)*"


def _table_raw_re():
    """An install phrase as the guard's own tables define one: npm and npx with every word
    npm resolves to a fetching command (aliases and abbreviations included), pip and
    `-m pip`, and each manager of _UNCOVERED in command position with one of its verbs (or
    alone, where the bare command installs). Built once, on first use."""
    if not _TABLE_RAW:
        npm_words = {n[:k] for n in _NPM_NAMES for k in range(1, len(n) + 1)
                     if _npm_fetches(n[:k])}
        alt = lambda ws: "|".join(sorted(map(re.escape, ws), key=len, reverse=True))  # noqa: E731
        parts = [
            r"(?<![\w-])(?:npm|npm-cli\.js)(?![\w.-])[^\n;|&]{0,200}?(?<![\w-])(?:%s)(?![\w-])"
            % alt(npm_words),
            r"(?<![\w-])(?:npx|npx-cli\.js)(?![\w.-])",
            r"(?<![\w-])pip-?[0-9.]*(?![\w.-])[^\n;|&]{0,200}?(?<![\w-])(?:install|download|wheel)(?![\w-])",
            r"(?<![\w])-[A-Za-z]*m[ \t]*pip(?![\w-])",
        ]
        for mgr, verbs in sorted(_UNCOVERED.items()):
            vs = [v for v in verbs if v]
            if not vs or "" in verbs:
                parts.append(_CMD_POS + r"(?:\S*/)?%s(?![\w.-])" % re.escape(mgr))
            if vs:
                parts.append(_CMD_POS + r"(?:\S*/)?%s(?![\w.-])[^\n;|&]{0,200}?(?<![\w-])(?:%s)(?![\w-])"
                             % (re.escape(mgr), alt(vs)))
        _TABLE_RAW.append(re.compile("|".join(parts), re.M))
    return _TABLE_RAW[0]


def _raw_install(text: str):
    return _RAW_INSTALL_RE.search(text) or _table_raw_re().search(text)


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


_FD_RE = re.compile(r"[0-9]+(?=[<>])")
_ANSI_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n",
                "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
_ANSI_NUM_RE = re.compile(
    r"([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|c(.)", re.S)
_METACHARS = frozenset(" \t\n;&|()<>")


def _ansi_c(cmd: str, i: int) -> tuple:
    """bash's $'...' decoded, from just after the opening quote: (text, index after it)."""
    out, n = [], len(cmd)
    while True:
        if i >= n:
            raise ValueError("unterminated $'...'")
        c = cmd[i]
        if c == "'":
            return "".join(out).split("\0", 1)[0], i + 1
        if c != "\\":
            out.append(c)
            i += 1
            continue
        e = cmd[i + 1:i + 2]
        if not e:
            raise ValueError("unterminated $'...'")
        m = None if e in _ANSI_SIMPLE else _ANSI_NUM_RE.match(cmd, i + 1)
        if e in _ANSI_SIMPLE:
            out.append(_ANSI_SIMPLE[e])
            i += 2
        elif m is None:
            out.append("\\" + e)              # bash keeps an unknown escape as written
            i += 2
        else:
            if m.group(1):
                out.append(chr(int(m.group(1), 8) & 0xFF))
            elif m.group(5) is not None:
                out.append(chr(ord(m.group(5)) & 0x1F))
            else:
                v = int(m.group(2) or m.group(3) or m.group(4), 16)
                out.append(chr(v) if v <= 0x10FFFF else "�")
            i = m.end()


def _normalise(cmd: str, dropped: list = None) -> str:
    """The command rewritten so that shlex splits it the way bash does. shlex alone does
    not: it has no comments, no $'...' and no here-documents, and it cannot tell `2>log`
    from `2 >log`. So: a comment (a `#` that starts a word) is left out, $'...' is decoded
    into a plain quoted string, $"..." is read as "...", a backslash-newline joins two
    lines, a file-descriptor number written against `<` or `>` is left out (a number with a
    space before the operator is a word and stays), and the body of a here-document is left
    out (an install in it is refused before this runs). ValueError when the quotes do not
    close, which bash refuses too. Inside ${...} a `#` opens no comment, and $((...)) and
    ((...)) are copied as they stand (their `<<` is a shift). The text of each comment and
    each here-document body left out is appended to `dropped`."""
    out, i, n = [], 0, len(cmd)
    word_start, heredocs, braces = True, [], 0
    while i < n:
        c = cmd[i]
        if c == "\\":
            if cmd.startswith("\n", i + 1):
                i += 2
                continue
            out.append(cmd[i:i + 2])
            i += 2
            word_start = False
        elif c == "'":
            j = cmd.find("'", i + 1)
            if j < 0:
                raise ValueError("unterminated quote")
            out.append(cmd[i:j + 1])
            i, word_start = j + 1, False
        elif c == "$" and cmd.startswith("'", i + 1):
            text, i = _ansi_c(cmd, i + 2)
            out.append("'" + text.replace("'", "'\\''") + "'")
            word_start = False
        elif c == '"' or (c == "$" and cmd.startswith('"', i + 1)):
            i += 1 if c == '"' else 2
            buf = ['"']
            while True:
                if i >= n:
                    raise ValueError("unterminated quote")
                d = cmd[i]
                if d == "\\" and cmd.startswith("\n", i + 1):
                    i += 2
                elif d == "\\" and cmd[i + 1:i + 2] in ("$", "`"):
                    buf.append(cmd[i + 1])            # bash drops this backslash; shlex keeps it
                    i += 2
                elif d == "\\":
                    buf.append(cmd[i:i + 2])
                    i += 2
                else:
                    buf.append(d)
                    i += 1
                    if d == '"':
                        break
            out.append("".join(buf))
            word_start = False
        elif c == "#" and word_start and not braces:
            j = cmd.find("\n", i)
            if dropped is not None:
                dropped.append(cmd[i:] if j < 0 else cmd[i:j])
            i = n if j < 0 else j
        elif cmd.startswith("$((", i) or (word_start and cmd.startswith("((", i)):
            j, depth = i + (3 if c == "$" else 2), 2
            while j < n and depth:
                depth += {"(": 1, ")": -1}.get(cmd[j], 0)
                j += 1
            if depth:
                raise ValueError("unterminated arithmetic")
            out.append(cmd[i:j])
            i, word_start = j, False
        elif c == "$" and cmd.startswith("{", i + 1):
            out.append("${")
            i, braces, word_start = i + 2, braces + 1, False
        elif c == "}" and braces:
            out.append("}")
            i, braces, word_start = i + 1, braces - 1, False
        elif word_start and not braces and c in "0123456789" and _FD_RE.match(cmd, i):
            i = _FD_RE.match(cmd, i).end()
        elif cmd.startswith("<<", i) and not cmd.startswith("<<<", i):
            j = i + 2
            strip = cmd.startswith("-", j)
            j += strip
            while j < n and cmd[j] in " \t":
                j += 1
            k = j
            while k < n and cmd[k] not in _METACHARS:
                k += 1
            delim = re.sub(r"[\"'\\]", "", cmd[j:k])
            if not delim:
                raise ValueError("a here-document without a delimiter")
            heredocs.append((delim, strip))
            out.append("<< " + delim)
            i, word_start = k, False
        elif c == "\n":
            out.append("\n")
            i += 1
            word_start = True
            for delim, strip in heredocs:         # the bodies start on the next line
                body = []
                while i < n:
                    j = cmd.find("\n", i)
                    line = cmd[i:] if j < 0 else cmd[i:j]
                    i = n if j < 0 else j + 1
                    if (line.lstrip("\t") if strip else line) == delim:
                        break
                    body.append(line)
                if dropped is not None:
                    dropped.append("\n".join(body))
            heredocs = []
        else:
            out.append(c)
            i += 1
            word_start = c in _METACHARS
    return "".join(out)


def _segments(cmd: str) -> list:
    """The command (as `_normalise` gives it) as lists of words, one per simple command."""
    # A newline ends a command as `;` does (inside quotes the replacement only changes a
    # string nobody reads).
    text = cmd.replace("\r", "\n").replace("\n", " ; ").replace("`", " ; ")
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
            # A redirection: the operator and its target are not words of the command (a
            # file-descriptor number against the operator was left out by _normalise).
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
                elif o in value_opts or (
                        re.match(r"^-[A-Za-z]{2,}$", o) and "-" + o[-1] in value_opts):
                    i += 2                      # -u NAME, and a cluster ending in one: -iu NAME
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


def _is_pip_zipapp(text: str) -> bool:
    return bool(re.match(r"^pip[-0-9.]*\.pyz$", os.path.basename(text)))


def _is_pip_path(text: str) -> bool:
    """A path that runs pip itself: .../pip, .../pip/, .../pip/__main__.py, .../pip-3.12."""
    t = text.rstrip("/")
    if os.path.basename(t).lower() == "__pip-runner__.py":   # runpy.run_module("pip")
        return True
    if t.endswith("/__main__.py"):
        t = t[: -len("/__main__.py")]
    return bool(_PIP_RE.match(os.path.basename(t).lower()))   # also python3 pip


_PY_MODPIP_RE = re.compile(r"^-[A-Za-z]*mpip(?:\.\S*)?$")
_PY_MODFLAG_RE = re.compile(r"^-[A-Za-z]*m$")


def _has_install_words(words: list) -> bool:
    """A manager word followed by an install word, anywhere among the words."""
    for i, w in enumerate(words):
        base = os.path.basename(w)
        rest = words[i + 1:]
        if base in ("npx", "npx-cli.js", "uvx", "bunx", "pnpx"):
            return True
        if _PIP_RE.match(base) and any(r in ("install", "download", "wheel") for r in rest):
            return True
        if _PY_RE.match(base) and "pip" in rest and any(
                r in ("install", "download", "wheel") for r in rest):
            return True
        if (base in ("npm", "npm-cli.js") or "/npm/" in "/" + w.lower()) and any(
                _npm_fetches(r) for r in rest):
            return True
        if (_PY_MODPIP_RE.match(w) or (_PY_MODFLAG_RE.match(w) and rest[:1] == ["pip"])) and any(
                r in ("install", "download", "wheel") for r in rest):
            return True                                    # (any interpreter) -mpip install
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
                raise Refuse(f"`{safe_reason(a)[:80]}` is not NAME or NAME==VERSION (a path, a URL, a range "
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
    if re.search(r"\d[T ]\d", value) and not re.search(r"(?:Z|[+-]00:?00)$", value):
        raise Refuse("`--before` with a time needs Z or +00:00: npm reads a time without an "
                     "offset as local time")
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
                raise Refuse(f"`{safe_reason(a)[:80]}` is not NAME or NAME@VERSION with an exact version "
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
            if any(_npm_fetches(a) for a in args[i + 1:]):
                raise Refuse(f"npm option `{args[i].split('=', 1)[0]}` before the subcommand "
                             "is not on this gate's list")
            return []
        i += 1
    if i >= len(args):
        return []
    sub, rest = _npm_deref(args[i]), args[i + 1:]
    if sub in ("uninstall", "prune", "rebuild", "dedupe") and not NPM_INSTALLS:
        raise Refuse(f"`npm {sub}` rebuilds the project tree from package.json; npm is "
                     "refused in this release (pip only)")
    if sub in _NPM_INSTALL and not NPM_INSTALLS:
        raise Refuse("npm installs are refused in this release (pip only): npm reads the "
                     "project's package.json, whose tarball, git and file: dependencies this "
                     "gate cannot hold to its checks")
    if sub in _NPM_INSTALL:
        return _npm_install(rest, now, cooldown_days)
    if sub in ("exec", "x") and _runs_installed_only(rest, npx=False):
        _check_exec_target(rest, now, cooldown_days, 0)
        return []
    if sub == "explore" and len([a for a in rest if not a.startswith("-")]) > 1:
        raise Refuse("`npm explore PKG -- CMD` runs CMD in a shell this gate cannot read")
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


_ANSI_ANY_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)


def _ansi_or_as_is(m) -> str:
    try:
        return _ansi_c(m.group(1) + "'", 0)[0]
    except ValueError:                                     # `\c'`: the quote was eaten
        return m.group(0)


def _ansi_views(cmd: str) -> list:
    """Every $'...' in the text decoded wherever it stands, also with the backslashes of up
    to three levels of nested quoting collapsed: `bash -c "\\$'\\\\x70ip' ..."` runs pip."""
    if "$'" not in cmd:
        return []
    out, t = [], cmd
    for _ in range(4):
        dec = _ANSI_ANY_RE.sub(_ansi_or_as_is, t)
        out += [dec, _unq(dec)]
        t = t.replace("\\\\", "\\")
    return out


def _unq(text: str) -> str:
    """The text with the shell's quotes and backslashes taken out: p''ip, "pi"p and p\\ip
    are all pip to the shell."""
    return re.sub(r"[\"'\\]", "", text)


def _python_target(args: list) -> tuple:
    """What a Python command line runs, read option by option the way Python reads it:
    ("module", NAME, rest), ("code", CODE, rest), ("script", PATH, rest) or ("stdin", "", rest).
    -W and -X take a value (attached or the next word); -m and -c end the options."""
    j = 0
    while j < len(args):
        a = args[j]
        if a == "--":
            if j + 1 < len(args):
                return "script", args[j + 1], args[j + 2:]
            return "stdin", "", []
        if a == "-":
            return "stdin", "", args[j + 1:]
        if not a.startswith("-"):
            return "script", a, args[j + 1:]
        if a.startswith("--"):
            j += 2 if a == "--check-hash-based-pycs" else 1
            continue
        nxt = j + 1
        for k in range(1, len(a)):
            ch = a[k]
            if ch in "mcWX":
                value = a[k + 1:] if k + 1 < len(a) else (args[j + 1] if j + 1 < len(args) else "")
                nxt = j + 1 if k + 1 < len(a) else j + 2
                if ch == "m":
                    return "module", value, args[nxt:]
                if ch == "c":
                    return "code", value, args[nxt:]
                break                                      # -W ARG / -X ARG: the value is used up
        j = nxt
    return "stdin", "", []


_GLOB_RE = re.compile(r"[][{}*?]")           # pi[p] and {pip,} are pip to the shell, too
_NPM_PROGRAMS = {"npm", "npm-cli.js"}          # /usr/lib/node_modules/npm/bin/npm-cli.js
_NPX_PROGRAMS = {"npx", "npx-cli.js"}
# Modules that run another module or script given as their arguments.
_PY_RUNNER_MODULES = {"cProfile", "profile", "trace", "pdb", "runpy", "timeit", "tracemalloc",
                      "coverage", "pyinstrument", "debugpy"}
_STDIN_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "busybox", "nu", "powershell"}
# A program named like a shell is read as one: rbash, ash, mksh, lksh, tcsh, csh, yash, posh,
# hush, oksh, xonsh, elvish, pwsh, bash5.2 ...
_SHELL_NAME_RE = re.compile(r"^[a-z]{0,6}sh[0-9.]*$")
# Words that, after a program name the shell expands ($X, a glob, a brace), make it an install.
_VERB_WORDS = {"install", "i", "download", "wheel", "exec", "x", "ci", "dlx", "sync"}
_MAX_DEPTH = 3


def _shell_reads_stdin(args: list) -> bool:
    shorts = [a[1:] for a in args if a.startswith("-") and not a.startswith("--")]
    if any("c" in f for f in shorts):
        return False                                       # -c STRING: read as a command
    if any("s" in f for f in shorts):
        return True
    return not [a for a in args if not a.startswith(("-", "+"))]


def _dropped_installs(d: str, now: float, cooldown_days: int, depth: int) -> bool:
    if _raw_install(d) or _raw_install(_unq(d)):
        return True
    if depth >= _MAX_DEPTH:
        return any(_PREFILTER_RE.search(v) for v in [d, _unq(d)] + _ansi_views(d))
    try:
        _normalise(d)
        parts = [d]
    except ValueError:
        parts = [ln for ln in d.splitlines() if _readable(ln)]
    for part in parts:
        try:
            if packages_of(part, now, cooldown_days, depth + 1):
                return True
        except Refuse:
            return True
    return False


def _readable(line: str) -> bool:
    try:
        _normalise(line)
        return True
    except ValueError:
        return False


# Programs that run a command given as an option's value: (options).
_OPTION_RUNNERS = {"man": ("-P", "--pager"), "rg": ("--pre",), "ag": ("--pager",),
                   "git": ("-c",)}


def _option_values(args: list, opts: tuple) -> list:
    out = []
    for k, a in enumerate(args):
        for o in opts:
            if a == o and k + 1 < len(args):
                out.append(args[k + 1])
            elif a.startswith(o + "=") or (len(o) == 2 and a.startswith(o) and len(a) > 2):
                out.append(a.split("=", 1)[1] if a.startswith(o + "=") else a[2:])
    return out


def _runs_programs(word: str) -> bool:
    b = os.path.basename(word)
    return bool(b in _SHELLS or b in _STDIN_SHELLS or _SHELL_NAME_RE.match(b) or _PY_RE.match(b)
                or _PIP_RE.match(b) or b in _NPM_PROGRAMS or b in _NPX_PROGRAMS
                or b in _UNCOVERED)


def _check_unknown(base: str, args: list, now: float, cooldown_days: int, depth: int) -> None:
    """A program in none of the tables. What it does with its arguments is not known (a
    script, a watcher): a manager word followed by an install word is refused, and from the
    first argument that names a shell, Python or a manager on, the arguments are read as a
    command (`entr sh -c '...'`, `watchexec -- npm i x`). One argument holding a whole
    install for a program that runs it is not seen: SECURITY.md (a)."""
    if _has_install_words(args):
        raise Refuse(f"an install run through `{base}` cannot be read; run the install as a "
                     "command of its own")
    for k, a in enumerate(args):
        if _runs_programs(a):
            if _dropped_installs(shlex.join(args[k:]), now, cooldown_days, depth):
                raise Refuse(f"an install run through `{base}` cannot be read; run the "
                             "install as a command of its own")
            return


def _check_shell(base: str, args: list, now: float, cooldown_days: int, depth: int) -> None:
    """A shell (or any program that runs its arguments as commands): its arguments are read
    as written, with the quotes taken out, and each one again as a command of its own."""
    plain = [_unq(a) for a in args]
    if (any(_raw_install(a) for a in args + plain) or _raw_install(" ".join(args))
            or _raw_install(" ".join(plain)) or _has_install_words(args)
            or _has_install_words(plain)):
        raise Refuse(f"an install run through `{base}` cannot be read; run the install as a "
                     "command of its own")
    for a in args:
        if _dropped_installs(a, now, cooldown_days, depth):
            raise Refuse(f"an install run through `{base}` cannot be read; run the install as "
                         "a command of its own")


_SQ_RE = re.compile(r"'[^']+'")
_DQ_RE = re.compile(r'"(?:[^"\\]|\\.)+"')
_CONSTRUCTS_SQ = [(re.compile(r"\$\{"), "a parameter expansion"),
                  (re.compile(r"\$\(\(|\(\("), "arithmetic"),
                  (re.compile(r"<<"), "a here-document or here-string"),
                  (re.compile(r"\$\(|`"), "a command substitution"),
                  (re.compile(r"<\(|>\("), "a process substitution"),
                  (re.compile(r"\$'|\$\""), "ANSI-C or locale quoting")]
_CONSTRUCTS_BARE = [(re.compile(r"\\"), "a backslash escape"),
                    (re.compile(r"\$"), "a parameter expansion"),
                    (re.compile(r"[*?\[\]{}]"), "a glob or brace expansion (quote it)"),
                    (re.compile(r"(?<![\w-])(?:eval|source)(?![\w-])|(?:^|[;&|(]\s*)\.\s"),
                     "eval or source")]
_MIDWORD_QUOTE = re.compile(r"[A-Za-z0-9_](?:''|\"\")|(?:''|\"\")[A-Za-z0-9_]|[A-Za-z0-9_]['\"][A-Za-z0-9_]")


def _unread_construct(cmd: str):
    """The first construct outside the plain grammar (words, plain quotes around whole
    words, ; && || | and simple redirections), or None."""
    cmd = cmd.replace("\\\n", " ")                  # a line continuation is plain
    if re.search(r"\$['\"]", cmd):                   # before quoted text is blanked
        return "ANSI-C or locale quoting"
    sq = _SQ_RE.sub(" ", cmd)
    for rx, name in _CONSTRUCTS_SQ:
        if rx.search(sq):
            return name
    bare = _DQ_RE.sub(" ", sq)
    for rx, name in _CONSTRUCTS_BARE:
        if rx.search(bare):
            return name
    if _MIDWORD_QUOTE.search(cmd):
        return "quotes inside a word"
    return None


def _names_manager(text: str) -> bool:
    """A manager word outside quoted text (here-document bodies are already left out)."""
    bare = _DQ_RE.sub(" ", _SQ_RE.sub(" ", text))
    return bool(_PREFILTER_RE.search(bare) or _PREFILTER_RE.search(_unq(bare)))


def packages_of(cmd: str, now: float, cooldown_days: int = MIN_COOLDOWN_DAYS,
                _depth: int = 0) -> list:
    """Every package the command would install, or Refuse. [] when it installs nothing."""
    dropped = []
    try:
        text = _normalise(cmd, dropped)
    except ValueError:
        text = None
    # The cheap tests read the command as written, with the quotes taken out, and as bash
    # reads it ($'\x70ip' is pip too).
    views = [cmd, _unq(cmd), _GLOB_RE.sub("", _unq(cmd))] + (
        [text, _unq(text)] if text is not None else []) + _ansi_views(cmd)
    if not any(_PREFILTER_RE.search(v) for v in views):
        return []
    if text is None:
        raise Refuse("the command could not be read (unbalanced quotes) and names a "
                     "package manager")
    raw_install = any(_raw_install(v) for v in views)
    # Marc's ruling for 0.3.8 ("fail closed"): a command that names a package manager may
    # use only the plain grammar this guard reads. Any other construct is refused.
    construct = _unread_construct(cmd)
    if construct and (raw_install or _names_manager(text) or any(
            _PREFILTER_RE.search(v) for v in _ansi_views(cmd))):
        raise Refuse(f"the command uses {construct} next to a package manager; this gate reads "
                     "only plain commands: write the install as one")
    hidden = "$(" in cmd or "`" in cmd or "<(" in cmd or ">(" in cmd or "<<" in cmd
    if hidden and raw_install:
        raise Refuse("an install inside a command substitution or a here-document cannot be "
                     "read; run the install as a command of its own")
    # What the guard left out (a comment, a here-document body) must not read as an install
    # either: where bash disagrees with the guard's reading, that text runs. Each is read
    # as commands of its own, with every recogniser, failing closed; a text that does not
    # parse is read line by line (a line bash could not parse either cannot run).
    for d in dropped:
        d = d[1:] if d.startswith("#") else d
        if _dropped_installs(d, now, cooldown_days, _depth):
            raise Refuse("install text in a comment or a here-document cannot be told from "
                         "a command; take it out or run the install on its own")
    try:
        segs = _segments(text)
    except ValueError:
        raise Refuse("the command could not be read and names a package manager") from None
    pkgs, exported, reads_stdin = [], [], False
    for words in segs:
        before = len(words)
        words, assigns = _strip_wrappers(words)
        if not words:
            continue
        if len(words) < before and os.path.basename(words[0]).lower() in _TEXT_COMMANDS and (
                _has_install_words(words[1:]) or _raw_install(" ".join(words[1:]))):
            raise Refuse("a wrapper option this gate does not know may have taken a value; "
                         "run the install without the wrapper option")
        if len(words[0]) > 1 and words[0].startswith("="):
            words = [words[0][1:]] + words[1:]            # zsh: =pip is the path of pip
        base = os.path.basename(words[0]).lower()     # APFS: PIP3 runs pip3
        args = words[1:]
        found = None
        if base in _EXPORTERS:
            exported += [a.split("=", 1)[0] for a in args if _INDEX_ENV_RE.match(a)]
            continue
        if (_PIP_RE.match(base) or base in _NPM_PROGRAMS) and any("$" in a for a in args) and any(
                a in _VERB_WORDS or a == "add" for a in args):
            raise Refuse(f"an expansion in a `{base}` command line cannot be read; write "
                         "the words out")
        if _PIP_RE.match(base) or _is_pip_zipapp(words[0]):
            found = _pip(args)
        elif _PY_RE.match(base):
            kind, value, rest = _python_target(args)
            via_runner = kind == "module" and value in _PY_RUNNER_MODULES
            for _ in range(4):
                if kind == "module" and value in _PY_RUNNER_MODULES:
                    kind, value, rest = _python_target(rest)
                else:
                    break
            if kind == "module" and value in _PY_RUNNER_MODULES:
                raise Refuse("Python runner modules nested too deep")
            if kind == "module" and value == "venv" and any(
                    a == "--upgrade-deps" for a in rest):
                raise Refuse("`python -m venv --upgrade-deps` fetches the newest pip without "
                             "a cooldown; create the venv without it")
            if kind == "module" and (value == "pip" or value.startswith("pip.")):
                found = _pip(rest)
            elif kind == "module" and value.split(".")[0] in _PY_MANAGER_MODULES:
                raise Refuse(f"`{value.split('.')[0]}` is not a package manager this gate covers")
            elif kind == "script" and (_is_pip_path(value) or _is_pip_zipapp(value)):
                found = _pip(rest)
            elif kind == "code" and (_raw_install(value) or _raw_install(
                    _unq(value)) or ("pip" in _unq(value) and re.search(
                        r"install|download|wheel", _unq(value)))):
                raise Refuse("an install inside a Python command line cannot be read; run "
                             "the install as a command of its own")
            elif kind == "stdin":
                reads_stdin = True
            # A plain script's arguments are its own (python3 tool.py -m pip install x is
            # tool.py's business); a runner module's options are not Python's.
            if found is None and (via_runner or kind != "script") and (
                    _has_install_words(words[1:]) or _raw_install(
                    " ".join(words[1:])) or _raw_install(" ".join(_unq(a) for a in words[1:]))):
                raise Refuse("an install inside a Python command line cannot be read (a "
                             "runner's own options, or pip run by a file); run `pip install` "
                             "as a command of its own")
        elif base in _NPM_PROGRAMS:
            found = _npm(args, now, cooldown_days)
        elif base in _NPX_PROGRAMS:
            if _runs_installed_only(args, npx=True):
                _check_exec_target(args, now, cooldown_days, _depth)
                found = []
            else:
                raise Refuse("`npx` fetches and runs a package; with `--no-install` it runs "
                             "only what is already installed")
        elif base in _UNCOVERED:
            verbs = _UNCOVERED[base]
            bare = not [a for a in args if not a.startswith("-")]
            pacman = base == "pacman" and any(
                a in ("--sync", "--upgrade") or (re.match(r"^-[A-Za-z]+$", a) and (
                    "U" in a or ("S" in a and not (set(a[1:]) - {"S"}
                                                   and set(a[1:]) - {"S"} <= set("silgp")))))
                for a in args)
            seed = base == "uv" and "venv" in args and "--seed" in args
            if (not verbs or any(a in verbs for a in args) or ("" in verbs and bare) or pacman
                    or seed):
                raise Refuse(f"`{base}` is not a package manager this gate covers (pip and "
                             "npm are); its installs cannot be verified")
            _check_shell(base, args, now, cooldown_days, _depth)   # poetry run npx x
        elif base in _SHELLS or base in _STDIN_SHELLS or _SHELL_NAME_RE.match(base):
            _check_shell(base, args, now, cooldown_days, _depth)
            if (base in _STDIN_SHELLS or _SHELL_NAME_RE.match(base)) and _shell_reads_stdin(args):
                reads_stdin = True
        elif any(ch in words[0] for ch in "$*?[{") and (
                any(a in _VERB_WORDS for a in args)
                or any(_PREFILTER_RE.search(v) for v in (
                    words[0], _GLOB_RE.sub("", _unq(words[0])).replace(",", " ")))
                or _raw_install(" ".join(words))):
            raise Refuse(f"the program `{safe_reason(words[0])[:40]}` is a name the shell "
                         "expands, followed by an install word; run the manager by its name")
        elif base in _OPTION_RUNNERS:
            # man -P CMD, rg --pre CMD, git -c core.pager=CMD / alias.x=!CMD run CMD
            values = [v.split("=", 1)[1] if base == "git" and "=" in v else v
                      for v in _option_values(args, _OPTION_RUNNERS[base])]
            if values:
                _check_shell(base, values, now, cooldown_days, _depth)
            if base == "git":
                _check_unknown("git", args, now, cooldown_days, _depth)
        elif base not in _TEXT_COMMANDS:
            _check_unknown(safe_reason(base)[:40], args, now, cooldown_days, _depth)
        if found:
            bad = [a for a in assigns if _INDEX_ENV_RE.match(a)]
            if bad:
                raise Refuse(f"`{bad[0]}=` on the install changes where the manager fetches "
                             "from or what it runs; only the configured registry is checked")
            pkgs.extend(found)
    if reads_stdin and raw_install:
        raise Refuse("install text is given to a shell or to Python on its standard input; "
                     "run the install as a command of its own")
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


class _FixedProxy(urllib.request.ProxyHandler):
    """The configured PROXY for every lookup. The stock handler skips its proxy for any host
    in no_proxy / NO_PROXY (and the macOS exceptions): the environment would choose the
    route. PROXY never carries credentials (load_policy refuses them)."""

    def proxy_open(self, req, proxy, type):  # noqa: A002 - the stdlib's signature
        proxy_type, _user, _password, hostport = urllib.request._parse_proxy(proxy)
        req.set_proxy(urllib.parse.unquote(hostport), proxy_type or req.type)
        return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a, **_k):   # a 3xx answer is a failure, never followed
        return None


def _tls_context(pol: Policy) -> ssl.SSLContext:
    """The certificates the lookups trust: OpenSSL's compiled-in bundle plus the policy's
    CA_FILE. SSL_CERT_FILE and SSL_CERT_DIR are not read: the session's environment must
    not choose them. (On Windows the system store is used, as Python does.)"""
    if os.name == "nt":
        ctx = ssl.create_default_context()
    else:
        paths = ssl.get_default_verify_paths()
        cafile = paths.openssl_cafile if os.path.isfile(paths.openssl_cafile or "") else None
        capath = paths.openssl_capath if os.path.isdir(paths.openssl_capath or "") else None
        if cafile or capath:
            ctx = ssl.create_default_context(cafile=cafile, capath=capath)
        elif pol.ca_file:
            return ssl.create_default_context(cadata=_ca_text(pol.ca_file))
        else:
            raise Refuse("no certificate bundle at OpenSSL's default path; set CA_FILE in "
                         "the gate's policy")
    if pol.ca_file:
        ctx.load_verify_locations(cadata=_ca_text(pol.ca_file))
    return ctx


def _ca_text(path: str) -> str:
    """CA_FILE's text, read through one descriptor: no link, a regular file, at most 1 MiB
    (so it cannot be swapped between a check and a second open by path)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise Refuse(f"CA_FILE cannot be opened ({exc.strerror})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 20:
            raise Refuse("CA_FILE is not a regular file of at most 1 MiB")
        data = os.read(fd, (1 << 20) + 1)
    finally:
        os.close(fd)
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise Refuse("CA_FILE is not a PEM text file") from None


def _fetch(url: str, pol: Policy, deadline: float):
    """(status, parsed JSON or None). Raises Refuse when the registry cannot be asked."""
    remaining = deadline - time.monotonic()
    if remaining <= 0.5:
        raise Refuse("the registry could not be asked in time")
    handlers = [_FixedProxy({"http": pol.proxy, "https": pol.proxy}) if pol.proxy
                else urllib.request.ProxyHandler({}), _NoRedirect()]
    if url.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=_tls_context(pol)))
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
    if status in _REDIRECTS:
        raise Refuse(f"the registry redirected the lookup of {p.name}", p)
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


_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s`'\"]*")
_CRED_RE = re.compile(r"[^\s`'\"/]*:[^\s`'\"@/]*@")


def safe_reason(reason: str) -> str:
    """A refusal reason with every URL and every user:password@ part masked: reasons can
    quote a word of the command, and the command can carry a credential."""
    return _CRED_RE.sub("<credential>@", _URL_RE.sub("<url>", str(reason)))[:300]


def log_event(pol, event: str, package, reason: str, request=None) -> bool:
    """One JSON line. Never holds the command text (it can carry a credential). An approval
    request's id goes in its own field, `request`: the reason is cut at 300 characters, and
    an id at its end was lost with it (0.3.12)."""
    path = (pol.log if pol is not None and pol.log else "") or _default_log()
    rec = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event,
           "reason": safe_reason(reason)}
    if request:
        rec["request"] = str(request)[:8]
    if package is not None:
        rec.update(ecosystem=package.eco, name=package.name, version=package.version)
    try:
        os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
        # The log is the session account's file: a FIFO planted there would block a plain
        # open and the hook would be killed. Non-blocking, and only a regular file.
        # Owner read/write and group read, no access for others: the same reach as its 0750
        # directory, and a record never holds the command text (see safe_reason above).
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                     stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------- the allowlist
#
# Marc's ruling 2 for 0.3.8 (2026-11-19, "Allowlist, refusals to approver"):
#   (a) a command that MENTIONS an install-capable tool anywhere (any case, as a word or as
#       a part of a path) passes without a person only when it is EXACTLY
#           pip install --no-deps --only-binary=:all: NAME==VERSION [NAME==VERSION ...]
#       (one command, nothing before or after it) and every package passes the registry
#       check (exists, at least the cooldown old, in the lock or on the allow-list);
#   (b) every other command that mentions one, and every command without a mention that
#       this reader cannot read plainly, goes to the web approver of 0.3.7;
#   (c) the guard has 20 s and a person needs longer, so the guard files the request and
#       refuses; once a person approves it in the home app, the IDENTICAL command passes
#       one time (web_approval.OneUse), before the request expires (at most MAX_WAIT of
#       web_approval, 8 minutes).
# No approver configured, or one that cannot be used: the command is refused (fail closed).

_EXACT_HEAD = ("pip", "install", "--no-deps", "--only-binary=:all:")
_EXACT_CHARS_RE = re.compile(r"^[A-Za-z0-9._=:+ -]+$")
_EXACT_REQ_RE = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?)"
    r"==([A-Za-z0-9](?:[A-Za-z0-9.+_-]{0,62}[A-Za-z0-9])?)$")


def exact_install(cmd: str):
    """The packages when the whole command is exactly the allowed pip form, else None."""
    if not isinstance(cmd, str) or not _EXACT_CHARS_RE.match(cmd):
        return None
    words = cmd.split()
    if tuple(words[:4]) != _EXACT_HEAD or not 4 < len(words) <= 4 + MAX_PACKAGES:
        return None
    pkgs = []
    for w in words[4:]:
        m = _EXACT_REQ_RE.match(w)
        if not m:
            return None
        pkgs.append(Package("pypi", norm_pypi(m.group(1)), m.group(2).lower()))
    return pkgs


# Install-capable tools, matched anywhere: a word or a part of a path, in any case. Names
# that are also common English words (go, port, stack, mix, apt, snap, bundle ...) are
# matched by the reader in command position with one of their verbs instead (packages_of).
_TOOL_NAMES = (
    "pipx", "ensurepip", "virtualenv", "uv", "uvx", "poetry", "pdm", "pipenv", "conda",
    "mamba", "micromamba", "npm", "npx", "pnpm", "pnpx", "yarn", "yarnpkg", "bun", "bunx",
    "corepack", "gem", "rubygems", "cargo", "easy_install", "hatch", "rye", "pixi", "deno",
    "bower", "volta", "brew", "apt-get", "aptitude", "dnf", "yum", "zypper", "pacman",
    "flatpak", "nix-env", "composer", "cpanm", "luarocks", "opam", "cabal", "vcpkg", "winget",
    "tox", "nox", "pre-commit", "bundler", "piptools", "pip_tools", "pip-tools", "flit",
    "maturin", "pyproject-build", "cnpm", "tnpm", "setup.py")
_MENTION_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:pip[0-9.]*|"
    + "|".join(re.escape(w) for w in sorted(_TOOL_NAMES, key=len, reverse=True))
    + r")(?![A-Za-z0-9])"
    r"|-[A-Za-z]*m[ \t]*(?:venv|ensurepip|pip[A-Za-z0-9_.]*|build|"
    + "|".join(re.escape(w) for w in sorted(set(_TOOL_NAMES) | set(_PY_MANAGER_MODULES),
                                            key=len, reverse=True))
    + r")(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])go[ \t]+(?:install|get|mod[ \t]+download)(?![A-Za-z0-9])", re.I)


# The manager words the reader knows, as whole words: a command without a mention is read
# by packages_of (go build, apt install, port install ... in command position) only then.
_MANAGER_WORD_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:" + "|".join(re.escape(w) for w in _MANAGER_WORDS)
    + r")(?![A-Za-z0-9_-])", re.I)


def _views(cmd: str) -> list:
    views = [cmd, _unq(cmd), _GLOB_RE.sub("", _unq(cmd))] + _ansi_views(cmd)
    try:
        text = _normalise(cmd)
        views += [text, _unq(text)]
    except ValueError:
        pass
    return views


def mentions_tool(cmd: str):
    """The install-capable tool the command mentions (in any of the shell's readings of
    it: as written, with quotes and backslashes taken out, globs dropped, $'..' decoded,
    normalised), or None."""
    for v in _views(cmd):
        m = _MENTION_RE.search(v)
        if m:
            return m.group(0)
    return None


# Part (c): what this reader does not read plainly, in a command that mentions no tool.
_COMPUTED_CHARS = set("$`*?[]{}")
_NOT_GLOBS = {"[", "[[", "]]", "]", "}", "{"}
_INTERPRETERS = {"perl", "ruby", "node", "nodejs", "php", "lua", "tclsh", "osascript", "awk",
                 "gawk", "mawk", "nawk", "rscript", "julia", "expect", "wish", "jshell", "irb"}
# Inline program text that starts programs or builds code at run time.
_SPAWN_RE = re.compile(
    r"system|popen|spawn|subprocess|exec|eval|__import__|importlib|runpy|compile|getattr|"
    r"b64decode|base64|codecs|marshal|pickle|child_process|Function\s*\(|`|\bqx\b|%x|Open3|"
    r"\bpty\b|shell_exec|passthru|proc_open|do shell script|ctypes|cffi|\bopen\s*\(\s*['\"]\|",
    re.I)
_XARGS_VALUE = {"-I", "-L", "-l", "-n", "-P", "-s", "-d", "-E", "-e", "-a", "--arg-file",
                "--delimiter", "--max-args", "--max-procs", "--max-lines", "--replace",
                "--eof", "--max-chars", "--process-slot-var"}
_STDIN_FILES_RE = re.compile(r"^(?:-|/dev/stdin|/dev/fd/\d+|/proc/self/fd/\d+|/dev/tty)$")


def _pipeline_segments(text: str) -> list:
    """(the operator before, the words, the redirection operators) per simple command, as
    _segments reads them. A parenthesis keeps the operator before it (x | (sh) pipes)."""
    t = text.replace("\r", "\n").replace("\n", " ; ")
    lex = shlex.shlex(t, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    out, cur, redirs, prev, skip = [], [], [], None, False
    for tok in lex:
        if tok in _OPERATORS or (tok and set(tok) <= set(";&|()")):
            if cur or redirs:
                out.append((prev, cur, redirs))
            cur, redirs, skip = [], [], False
            if tok not in ("(", ")"):
                prev = tok
        elif tok and set(tok) <= set("<>&") and ("<" in tok or ">" in tok):
            redirs.append(tok)
            skip = True
        elif skip:
            skip = False
        else:
            cur.append(tok)
    if cur or redirs:
        out.append((prev, cur, redirs))
    return out


def _lift(text: str) -> tuple:
    """(the text with every $(..), `..`, <(..) and >(..) outside single quotes replaced by
    the word $SUB, [the command text of each]). Raises ValueError when a quote or one of
    them is not closed. $((..)) is arithmetic: its text stays, and a substitution inside it
    is lifted like any other."""
    out, inners, i, n, sq, dq = [], [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if sq:
            out.append(c)
            sq = c != "'"
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not dq:
            sq = True
            out.append(c)
            i += 1
            continue
        if c == '"':
            dq = not dq
            out.append(c)
            i += 1
            continue
        if text.startswith("$((", i):
            out.append("$((")
            i += 3
            continue
        if text.startswith("$(", i) or (not dq and text.startswith(("<(", ">("), i)):
            j, level, q = i + 2, 1, None
            while j < n and level:
                ch = text[j]
                if q:
                    if ch == q:
                        q = None
                    elif ch == "\\" and q == '"':
                        j += 1
                elif ch in "'\"":
                    q = ch
                elif ch == "\\":
                    j += 1
                elif ch == "(":
                    level += 1
                elif ch == ")":
                    level -= 1
                j += 1
            if level:
                raise ValueError("a substitution is not closed")
            inners.append(text[i + 2:j - 1])
            out.append("$SUB")
            i = j
            continue
        if c == "`":
            j = i + 1
            while j < n and text[j] != "`":
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise ValueError("a substitution is not closed")
            inners.append(text[i + 1:j])
            out.append("$SUB")
            i = j + 1
            continue
        out.append(c)
        i += 1
    if sq or dq:
        raise ValueError("a quote is not closed")
    return "".join(out), inners


def _computed(word: str) -> bool:
    return word not in _NOT_GLOBS and (not word or bool(set(word) & _COMPUTED_CHARS))


def _runs_from_stdin(base: str, args: list) -> bool:
    if _PY_RE.match(base):
        kind, _v, _r = _python_target(args)
        return kind == "stdin" or (kind == "script" and bool(_STDIN_FILES_RE.match(_v)))
    if base in _STDIN_SHELLS or _SHELL_NAME_RE.match(base):
        return _shell_reads_stdin(args) or any(_STDIN_FILES_RE.match(a) for a in args)
    if base in _INTERPRETERS:
        plain = [a for a in args if not a.startswith("-")]
        return not plain or bool(_STDIN_FILES_RE.match(plain[0]))
    return False


def unplain(cmd: str, depth: int = 0):
    """Why a command (that mentions no tool) cannot be read plainly, or None.

    Refers to the approver: a program name the shell computes ($x, $(..), `..`, a glob or
    brace in the program word), eval, source of a computed name or of standard input, a
    shell or interpreter that reads its program from a pipe or a here-document, inline
    program text (python -c, perl -e, node -e ...) that starts programs or builds code,
    xargs / find -exec / parallel running a computed program, a shell, a wrapper or an
    interpreter, and the same inside every command substitution, shell -c string and
    comment."""
    if depth > _MAX_DEPTH:
        return "commands nested too deep to read"
    dropped = []
    try:
        text, inners = _lift(_normalise(cmd, dropped))
        segs = _pipeline_segments(text)
    except ValueError:
        return "the command could not be read (unbalanced quotes or substitutions)"
    for t in inners:                                   # each substitution is a command
        why = unplain(t, depth + 1)
        if why:
            return why
    for d in dropped:
        if d.startswith("#"):                          # a comment: bash may disagree
            why = unplain(d[1:], depth + 1)
            if why:
                return why
    for prev, words, redirs in segs:
        try:
            words, _assigns = _strip_wrappers(words)
        except Refuse as exc:
            return exc.reason
        if not words:
            continue
        w0 = words[0]
        if len(w0) > 1 and w0.startswith("="):
            w0 = w0[1:]
        if _computed(w0):
            return "the program's name is computed by the shell"
        base = os.path.basename(w0).lower()
        args = words[1:]
        if base == "eval":
            return "`eval` runs text the shell builds"
        if base in ("source", "."):
            if not args or _computed(args[0]) or _STDIN_FILES_RE.match(args[0]) or "<" in redirs:
                return "`source` of a computed name or of standard input"
            continue
        piped = prev in ("|", "|&")
        fed = any(r.startswith("<<") for r in redirs)
        if (piped or fed) and _runs_from_stdin(base, args):
            return f"`{safe_reason(base)[:40]}` reads its program from a pipe or a here-document"
        if _PY_RE.match(base):
            kind, value, rest = _python_target(args)
            if kind in ("code", "module") and _SPAWN_RE.search(" ".join([value] + rest)):
                return "inline Python that starts programs or builds code at run time"
            if kind == "script" and _computed(value):
                return "the program's file name is computed by the shell"
        elif base in _INTERPRETERS:
            plain = [a for a in args if not a.startswith("-")]
            inline = any(a in ("-e", "-E", "-c", "-r", "-p", "--eval", "--print") for a in args)
            if (plain and not inline and base not in ("awk", "gawk", "mawk", "nawk")
                    and _computed(plain[0])):
                return "the program's file name is computed by the shell"
            if _SPAWN_RE.search(" ".join(args)):
                return f"inline `{base}` code that starts programs or builds code at run time"
        elif base in _STDIN_SHELLS or _SHELL_NAME_RE.match(base) or base in (
                "su", "script", "watch", "trap", "timeout", "ssh", "busybox", "flock", "chroot"):
            for a in args:
                if not a.startswith("-") and (" " in a or set(a) & set(";|&$`")):
                    why = unplain(a, depth + 1)
                    if why:
                        return why
            plain = [a for a in args if not a.startswith("-")]
            if base in ("timeout", "flock", "chroot") and len(plain) > 1 and _computed(plain[1]):
                return "the program's name is computed by the shell"
        elif base == "xargs":
            k, replace = 0, "{}"
            while k < len(args) and args[k].startswith("-"):
                a = args[k]
                if a in _XARGS_VALUE:
                    if a in ("-I", "--replace") and k + 1 < len(args):
                        replace = args[k + 1]
                    k += 2
                    continue
                if a.startswith("-I") and len(a) > 2:
                    replace = a[2:]
                k += 1
            if k < len(args):
                prog = os.path.basename(args[k]).lower()
                if (_computed(args[k]) or replace in args[k] or prog in _WRAPPERS
                        or prog in _STDIN_SHELLS or _SHELL_NAME_RE.match(prog) or prog == "eval"
                        or _PY_RE.match(prog) or prog in _INTERPRETERS or prog == "xargs"):
                    return "`xargs` runs a program it builds from its input, or a shell"
        elif base == "parallel":
            return "`parallel` runs commands it builds from its input"
        elif base == "find":
            for k, a in enumerate(args):
                if a in ("-exec", "-execdir", "-ok", "-okdir") and k + 1 < len(args):
                    prog = os.path.basename(args[k + 1]).lower()
                    if _computed(args[k + 1]) or prog in _WRAPPERS or prog == "eval":
                        return "`find -exec` runs a computed program"
                    if prog in _STDIN_SHELLS or _SHELL_NAME_RE.match(prog):
                        for s in args[k + 2:]:
                            why = unplain(s, depth + 1)
                            if why:
                                return why
    return None


# --------------------------------------------------------------------------- the approver

_WEB = []
_ASK_MAX = 1600            # the approver sees the whole command; longer ones are refused
_SUMMARY_MAX = 2000        # web_approval.write_request keeps this much of the summary
_ASK_TOOL = "Bash (install gate)"
_REQUEST_NAME_RE = re.compile(r"^[0-9a-f]{32}\.json$")
_REQUEST_SCAN_CAP = 256
_REQUEST_READ_CAP = 64 * 1024


def _web():
    """guards/web_approval.py from this guard's own directory (no sys.path)."""
    if not _WEB:
        import importlib.util  # noqa: PLC0415
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web_approval.py")
        spec = importlib.util.spec_from_file_location("_install_gate_web_approval", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _WEB.append(mod)
    return _WEB[0]


def _approver_config():
    return _web().load_config()


_CALL = [""]               # the id of the tool call being judged ("" when it has none)


def _note_call(payload) -> None:
    call = payload.get("tool_use_id") if isinstance(payload, dict) else ""
    _CALL[0] = call if isinstance(call, str) else ""


def _one_use():
    """The web approver for this call: an approval it returns is used up."""
    return _web().OneUse(_web(), _CALL[0])


def _stable(reason: str) -> str:
    """The reason without the parts that change from one call to the next (an age)."""
    return re.sub(r"\b\d+(?:\.\d+)? days ago", "recently", safe_reason(reason))


def _ask_summary(reason: str, cmd: str, where: str = "", session: str = "") -> str:
    """What the approver reads. The command is shown byte for byte, last: nothing in it is
    masked or cut (a command that cannot be shown so is refused before this)."""
    return ("INSTALL GATE: this command needs your approval.\n"
            f"Why: {_stable(reason)}\n"
            f"Directory: {where or '(not given)'}\n"
            f"Session: {session or '(not given)'}\n"
            "An approval lets this exact command text run once, before the request expires; "
            "the files it reads (a requirements file, package.json) may change until then.\n"
            "Approve only if this exact command may run (it can install software):\n\n"
            f"{cmd}")


def _unshowable(cmd: str):
    """Why the command cannot be shown to the approver exactly as it runs, or None."""
    import unicodedata  # noqa: PLC0415
    for ch in cmd:
        if ch in "\n\t":
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            return (f"it holds a control or formatting character (U+{ord(ch):04X}) that "
                    "would not show as it runs")
    if _CRED_RE.search(cmd):
        return "it carries a user:password@ part, which is never shown to the approver"
    return None


def _parse_iso(value):
    try:
        import calendar  # noqa: PLC0415
        return float(calendar.timegm(time.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ")))
    except (TypeError, ValueError, OverflowError):
        return None


def _matching_requests(wa, cfg, digest: str, summary: str, now: float) -> list:
    """[(id, sha256 of the bytes the gate would have written, expires)] for each live
    request of THIS command by this account. The bytes are rebuilt from the command, not
    read from the file: a request file rewritten to show the approver something else no
    longer matches what the approver signed."""
    uid, _gids = wa._ids()
    found = []
    try:
        entries = sorted(os.listdir(str(cfg.requests)))[:_REQUEST_SCAN_CAP * 4]
    except OSError:
        return []
    for name in [n for n in entries if _REQUEST_NAME_RE.match(n)][:_REQUEST_SCAN_CAP]:
        try:
            fd = os.open(os.path.join(str(cfg.requests), name),
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > _REQUEST_READ_CAP:
                continue
            raw = os.read(fd, _REQUEST_READ_CAP + 1)
        except OSError:
            continue
        finally:
            os.close(fd)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(doc, dict) or doc.get("content_sha256") != digest:
            continue
        rid = name[:-5]
        created, expires = _parse_iso(doc.get("created")), _parse_iso(doc.get("expires"))
        if (doc.get("id") != rid or created is None or expires is None
                or not created - 5 <= now < expires or expires - created > wa.MAX_WAIT + 1):
            continue
        rebuilt = {
            "version": 1, "id": rid, "created": doc.get("created"),
            "expires": doc.get("expires"), "tool": _ASK_TOOL[:200], "summary": summary[:2000],
            "requester": wa._requester_name(uid), "requester_uid": uid,
            "content_sha256": digest,
        }
        data = (json.dumps(rebuilt, indent=2, sort_keys=True, ensure_ascii=False)
                + "\n").encode("utf-8")
        found.append((rid, hashlib.sha256(data).hexdigest(), expires))
    return found


def ask_approver(cmd: str, reason: str, now: float, pol=None, event: str = "refused",
                 package=None, where: str = "", session: str = "") -> tuple:
    """(allowed, reason) for a command the gate does not pass on its own. One log line per
    call: `event` (refused, registry-miss) when it ends in a refusal, else the approver's
    outcome (approval-requested, approval-pending, approved, approver-denied)."""
    try:
        wa = _one_use()
        cfg = _approver_config()
    except Exception as exc:  # noqa: BLE001
        name = type(exc).__name__
        why = ("no approver is configured here" if name == "NotConfigured"
               else f"the approver cannot be used ({name})")
        log_event(pol, event, package, f"{reason}; {why}")
        return False, f"{reason}. {why[0].upper()}{why[1:]}, so the command is refused."
    where = where if isinstance(where, str) else ""
    session = session if isinstance(session, str) else ""
    summary = _ask_summary(reason, cmd, where, session)
    if len(where) > 512 or len(session) > 128:
        log_event(pol, event, package, f"{reason}; directory or session too long")
        return False, f"{reason}. Its directory or session id is too long to show the approver."
    if len(cmd) > _ASK_MAX or len(summary) > _SUMMARY_MAX:
        log_event(pol, event, package, f"{reason}; too long for the approver")
        return False, (f"{reason}. The command is too long to show the approver whole "
                       f"({len(cmd)} characters, at most {_ASK_MAX}); split it.")
    hidden = _unshowable(cmd) or _unshowable(where) or _unshowable(session)
    if hidden:
        log_event(pol, event, package, f"{reason}; not shown to the approver")
        return False, (f"{reason}. It cannot go to the approver because {hidden}, so the "
                       "command is refused.")
    # The approval is for these bytes, run from this directory in this session.
    digest = hashlib.sha256(b"\0".join(
        [b"install-gate-v2"] + [x.encode("utf-8", "surrogateescape")
                                for x in (session, where, cmd)])).hexdigest()
    try:
        matches = _matching_requests(wa, cfg, digest, summary, now)
        states = []
        refused = []
        for rid, sha, expires in matches:
            decision, by, problem = wa.read_decision(cfg, rid, sha)
            if decision is None and problem:
                refused.append(problem)            # a decision is there and does not count:
                continue                           # that request is over; ask again
            states.append((decision, by, rid, expires))
    except Exception as exc:  # noqa: BLE001
        log_event(pol, event, package, f"{reason}; approver read failed ({type(exc).__name__})")
        return False, f"{reason}. The approver's files could not be read, so the command is refused."
    for decision, by, rid, _e in states:
        if decision == "approve":
            log_event(pol, "approved", package, f"approved in the home app by {by} (request {rid[:8]})",
                      request=rid)
            try:
                wa._append_audit(cfg, rid, {"id": rid, "content_sha256": digest,
                                            "tool": _ASK_TOOL, "outcome": "used",
                                            "by": by, "finished": wa._iso(now)})
            except Exception:  # noqa: BLE001
                pass
            return True, ""
    for decision, _by, rid, expires in states:
        if decision is None:
            until = time.strftime("%H:%M UTC", time.gmtime(expires))
            log_event(pol, "approval-pending", package, f"{reason} (request {rid[:8]})", request=rid)
            return False, (f"{reason}. It is waiting for approval in the home app (request "
                           f"{rid[:8]}, until {until}). After it is approved, run the "
                           "identical command again.")
    for decision, by, rid, _e in states:
        if decision == "deny":
            log_event(pol, "approver-denied", package, f"{reason}; denied by {by} (request {rid[:8]})",
                      request=rid)
            return False, f"{reason}. The approver denied it ({by})."
    why = wa.decisions_dir_problem(cfg)
    if why:
        log_event(pol, event, package, f"{reason}; approver unavailable")
        return False, f"{reason}. The approver is unavailable ({why}), so the command is refused."
    try:
        rid, _sha, expires = wa.write_request(cfg, digest, _ASK_TOOL, summary, now)
    except OSError as exc:
        log_event(pol, event, package, f"{reason}; request not written ({type(exc).__name__})")
        return False, f"{reason}. The approval request could not be written, so the command is refused."
    minutes = max(1, int((expires - now) // 60))
    log_event(pol, "approval-requested", package, f"{reason} (request {rid[:8]})"
              + (f"; an earlier decision did not count: {refused[0]}" if refused else ""),
              request=rid)
    again = (f" An earlier decision did not count ({refused[0]})." if refused else "")
    return False, (f"{reason}.{again} It was sent to the approver (request {rid[:8]}). After a person "
                   "approves it in the home app, run the identical command again within "
                   f"{minutes} minutes.")


def decide(cmd: str, now=None, where: str = "", session: str = "") -> tuple:
    """(allowed, reason). The exact pip form is checked against the registry; any other
    command that mentions an install-capable tool, or that cannot be read plainly, goes
    to the approver."""
    now = time.time() if now is None else now
    deadline = time.monotonic() + TOTAL_BUDGET
    pol = None
    exact = exact_install(cmd)
    if exact is not None:
        try:
            pol = load_policy()
            for p in exact:
                verify(p, pol, now, deadline)
        except Refuse as exc:
            return ask_approver(cmd, safe_reason(exc.reason), now, pol,
                                "registry-miss" if exc.miss else "refused", exc.package,
                                where, session)
        for p in exact:
            log_event(pol, "allowed", p, "verified")
        return True, ""
    tool = mentions_tool(cmd)
    if tool:
        detail = None
        try:
            packages_of(cmd, now)
        except Refuse as exc:
            detail = safe_reason(exc.reason)
        reason = (f"the command mentions `{safe_reason(tool)[:40]}`, and only the exact form "
                  "`pip install --no-deps --only-binary=:all: NAME==VERSION` passes without "
                  "a person" + (f" (the reader also found: {detail})" if detail else ""))
    else:
        reason = None
        if any(_MANAGER_WORD_RE.search(v) for v in _views(cmd)):
            try:
                if packages_of(cmd, now):
                    reason = "the command installs packages outside the exact pip form"
            except Refuse as exc:
                reason = safe_reason(exc.reason)
        if reason is None:
            reason = unplain(cmd)
        if reason is None:
            return True, ""
        reason = f"this gate cannot read the command plainly: {safe_reason(reason)}"
    try:
        pol = load_policy()
    except Refuse:
        pol = None
    return ask_approver(cmd, reason, now, pol, where=where, session=session)


def _deny(reason: str) -> None:
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": (
            "INSTALL GATE — this command did not pass on its own.\n\n"
            f"{reason}\n\n"
            "The only form that passes without a person is, exactly:\n"
            "  pip install --no-deps --only-binary=:all: NAME==VERSION [NAME==VERSION ...]\n"
            "for packages that exist, are at least 14 days old and are in the gate's lock "
            "or on its allow-list. Every other command that mentions an install tool, and "
            "every command this gate cannot read plainly, goes to the operator's approver. "
            "Do not look for another way to run it."
        ),
    }}))


def main() -> None:
    payload = json.load(sys.stdin)
    if not isinstance(payload, dict):
        raise ValueError("hook input is not a JSON object")
    if payload.get("tool_name") != "Bash":
        return
    _note_call(payload)
    tool_input = payload.get("tool_input")
    cmd = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(cmd, str) or not cmd:
        return
    allowed, reason = decide(cmd, where=payload.get("cwd") or "",
                             session=payload.get("session_id") or "")
    if not allowed:
        _deny(reason)


def _core_host_approver():
    """The web approver beside this file, as InstallGateHost asks for it: ``(module,
    config)``, or what loading it raises (NotConfigured: no approver)."""
    return _one_use(), _approver_config()


def _load_core():
    """The core's hook module, with the vendored core's install_gate_guard registered
    on a host that is this file's machine; None when the core cannot be loaded."""
    try:
        import importlib.util  # noqa: PLC0415
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "plugin_guard.py")
        spec = importlib.util.spec_from_file_location("_governance_plugin_guard", path)
        pg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pg)
        hook, policies, guard, host = pg.load_core([
            "bulletproof_core.adapters.claude_code_hook", "bulletproof_core.policies",
            "bulletproof_core.policies.install_gate_guard",
            "bulletproof_core.policies.install_gate_host"])
        # The approver reads this file's words: the core's copy still says that an approval
        # holds until the request expires.
        guard._ask_summary = _ask_summary
        policies.register("install_gate_guard", guard.InstallGateGuard(host.InstallGateHost(
            root_policy_dirs=ROOT_POLICY_DIRS, user_policy_dir=USER_POLICY_DIR,
            default_log=_default_log, approver=_core_host_approver,
            clock=lambda: time.time(), monotonic=lambda: time.monotonic())))
        return hook
    except BaseException as exc:  # noqa: BLE001 - a missing, broken or foreign core
        print(f"install gate: the vendored bulletproof-core could not be loaded "
              f"({type(exc).__name__}); running this file's own check", file=sys.stderr)
        return None


def _object(raw):
    """The payload; None when it is no JSON object (main() blocks it, in this file's words)."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    return doc if isinstance(doc, dict) else None


def run_hook():
    """The hook: the vendored core decides; this file's main() when it cannot be loaded or
    breaks before it answers, and for input that is not a JSON object (blocked either way).
    Never returns."""
    hook = _load_core()
    if hook is not None:
        import io  # noqa: PLC0415
        first, raw = sys.stdin, b""
        try:
            raw = first.buffer.read()
            _note_call(_object(raw))
            sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
            code = hook.main(["install_gate_guard"]) if _object(raw) is not None else None
        except BaseException as exc:  # noqa: BLE001 - its entry blocks on a policy's faults;
            # this is for an entry that breaks itself: an uncaught error would pass the call
            print(f"install gate: the vendored bulletproof-core did not decide "
                  f"({type(exc).__name__}); running this file's own check", file=sys.stderr)
            sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
        else:
            if code is not None:
                hook.exit_hook(code)
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        # FAIL CLOSED: exit 2 blocks a PreToolUse call. The input is never printed.
        print(f"install gate: blocked: internal error ({type(exc).__name__})", file=sys.stderr)
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    run_hook()
