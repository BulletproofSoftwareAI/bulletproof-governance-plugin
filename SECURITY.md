# Security Policy

## Reporting a vulnerability

If you discover a security vulnerability in `bulletproof-governance-plugin`,
please report it responsibly:

- Open a [private security advisory](https://github.com/BulletproofSoftwareAI/bulletproof-governance-plugin/security/advisories/new)
  on GitHub (preferred), or
- Open a regular issue **only** if the vulnerability is already public.

Please include:

- a description of the vulnerability and its impact,
- the affected component (e.g. audit bus, policy engine, memory governor, a hook,
  a runtime-security module),
- steps to reproduce, and
- any suggested remediation.

We aim to acknowledge reports within a few business days and to provide a
remediation timeline after triage.

## Supported versions

This project is pre-1.0 (the `0.8.x` line). Security fixes are applied to the
`main` branch. Pin to a commit SHA if you need a stable reference.

## Scope

In scope:

- The governance enforcement logic (manifest resolution, trust brokering, policy
  evaluation, memory-write classification).
- The append-only audit store and its access controls.
- The hooks that run inside the Claude Code host process.
- The read-only HITL API and the optional security dashboard API.

Out of scope:

- Vulnerabilities in third-party dependencies (report those upstream; we track
  them via Dependabot and address them by version bump).
- The security of the separate Qdrant / Ollama backends you deploy.

## Trust boundary of the default (plugin-only) install

The hooks run as the same user as the session they govern. On a plugin-only install
that user owns the plugin files, `hooks/hooks.json` and the approver config file, so the
default tier resists mistakes and injected instructions that work through tool inputs or
environment variables; it does not resist a session that deliberately edits those files.
What the default tier does guarantee since the 2026-11-10 review fixes:

- The approval gate takes nothing that decides an approval from the environment: not the
  API base, the bot token, the approver id, the interpreter or the import path.
- Code and config under `~/.claude/scripts/governance` and
  `/usr/local/governance-lib` are used only when root-owned.
- When the approval gate cannot run, outbound tool calls are denied.
- The `web` approver (0.3.7) is selected by a config file only, and accepts a decision
  only from a file another account owns, in a directory the requesting account cannot
  write, bound to the request's id and text (docs/CONFIGURATION.md, "The `web`
  approver"). Not checked: ACLs on that directory. The approver config file follows the
  Telegram config's rule (owner, no group or other write bit; a root-owned 0644 file is
  accepted): it holds no secret. Known limitations of this backend, accepted after its
  second review round (2026-11-18): the user-tier config path can be moved with
  `GOVERNANCE_APPROVER_ENV`, as the Telegram config's can, so a project `env` block can
  switch the user tier between the two approvers (it cannot produce an approval; install
  the root-owned file to remove the choice); and a Telegram tap that arrives in the last
  seconds of a web request can be consumed by a check the hook no longer waits for, so the
  operator has to approve again (it fails closed).
- A killed hook lets the call go on, so no step of the approval gate may block without a
  bound. Since 0.3.7 a file named by the tool input is read only when it is a regular file
  (a FIFO there used to hold the hook until its timeout), and with the web approver on,
  every Telegram call and every write under `requests/` is bounded. Still unbounded on a
  Telegram-only install: the Telegram approver's own state files under `~/.claude/state`
  (`guards/telegram_approval.py` reads them with a plain open), which the session's
  account can replace. Since 0.3.7 the hook also has a watchdog
  (`hooks/approval_gate_hook.py`, `EVALUATE_BUDGET_S` 570 s): an evaluation that has not
  finished by then, whatever step it is in, is answered with a deny before the 600 s
  timeout, so an unbounded step costs the operator a retry, not the gate. A payload file
  is hashed up to the size it had at open (at most 64 MiB); a larger file, or one that
  grows or shrinks while it is read, is an unreadable payload (a deny).
- The install gate (`guards/install_gate_guard.py`, since 0.3.8, opt-in). Operator ruling 2
  for 0.3.8 (operator, 2026-11-19, "Allowlist, refusals to approver"), which replaces the
  per-form reading below as the decision: (1) a command that MENTIONS an install-capable
  tool anywhere (any case, as a word or a part of a path: pip, pipx, ensurepip, virtualenv,
  `-m venv`, uv, poetry, pdm, conda, mamba, npm, npx, pnpm, yarn, bun, corepack, gem, cargo,
  `go install` / `go get` and the others in `_TOOL_NAMES`, in every reading the guard has
  of the command: as written, without quotes and backslashes, without globs, with `$'...'`
  decoded) passes without a person only when the whole command is exactly
  `pip install --no-deps --only-binary=:all: NAME==VERSION [NAME==VERSION ...]` (nothing
  before or after it, no chaining, redirection, wrapper or quoting) and every package
  passes the registry check; (2) every other command that mentions a tool, and every
  command without a mention that the guard cannot read plainly (a program name the shell
  computes: `$x`, `${..}`, `$(..)`, backticks, a glob or brace; `eval`; `source` of a
  computed name or of standard input; a shell or interpreter reading its program from a
  pipe, a here-document or a process substitution; inline Python, perl, ruby, node, php or
  awk code that starts programs or builds code at run time; xargs, `find -exec` or
  parallel running a computed program, a shell, a wrapper or an interpreter; the same
  inside every substitution, `sh -c` string and comment; unbalanced quotes), goes to the
  0.3.7 web approver; (3) the guard has 20 s under the launcher and a person needs longer,
  so the guard writes the request and refuses, saying so; once a person approves it in the
  home app, the IDENTICAL command passes once, before the request expires (at most 8
  minutes). The approval is used up before the command may start: a second run, a run at the
  same time and a run after the gate was stopped in between are refused and asked again, and
  an approval that cannot be marked as used does not count. The approval is bound to the command, the
  working directory and the session it was asked from (all three shown to the approver) by the
  request's `content_sha256` and to the exact request text the guard would write: a request
  file rewritten by the session (to show the approver a harmless summary, or a later
  expiry) no longer matches the approver's signature and does not count. No approver
  configured, or one that cannot be used: the command is refused. Known costs and limits of
  ruling 2: (v) false alarms go to the approver: a commit message or a path that contains
  "pip" or "npm", `pip list`, `npm test`, `python3 -m venv`, and every here-document fed to
  a shell or to Python; (w) a script FILE the agent wrote is not read (`python3 tool.py`,
  `bash x.sh` pass as before; this is (a)), and inline code that hides a program behind
  constructs `_SPAWN_RE` does not list is not seen; (x) the approver is shown the command
  byte for byte, whole, last in the request: a command that cannot be shown so (longer
  than 1600 characters or than the request's 2000-character summary, holding a control,
  formatting or bidi character, or carrying a `user:password@` part, which is never sent)
  is refused, not routed (fix-confirmation review `review-4.9-install-gate-c9`, HIGH 1 and
  2: a mask and a cut had let the approver see other text than what runs). Accepted after
  c9: (y) an approval covers the command TEXT for one run; files the command reads (a
  requirements file, package.json) can change until that run; the request says so. The mark
  that an approval is used (`requests/used/<id>`) belongs to the session's own account: a
  session that deletes it can use the approval again until the request expires (at most 8
  minutes). A command that another hook or a permission rule stops after the gate has still
  used its approval; (z) the guard reads at most
  256 request files (the first 1024 names in sorted order): a session that fills the
  requests directory can keep a real approval from being found, which is a refusal, never
  a pass; inline code that installs without any listed primitive (urllib plus zipfile into
  site-packages) is (a) and (w).
  The earlier ruling, kept as the reader behind (2) (operator, 2026-11-19, "Fail closed, pip
  only"): a command that names a package
  manager may use only the plain grammar the guard reads; parameter expansion, arithmetic,
  here-documents and here-strings, command and process substitution, eval and source,
  ANSI-C and locale quoting, backslash escapes and quotes inside a word are refused next to
  a manager (a false alarm, never a bypass; the egress proxy stays the second layer). npm
  installs are refused entirely in this release (`NPM_INSTALLS = False`): npm reads the
  project's package.json, whose tarball, git and `file:` dependencies the gate cannot hold
  to its checks; the npm checks stay in the code and tests for a later release. Known
  limitations, also in its docstring: (a) a shell cannot be decided statically: an install
  hidden behind a variable, an alias, a script file or an encoded string is not seen (the
  guard refuses the forms it recognises and cannot read, such as `bash -c`, a wrapper or a
  substitution); where installs must be impossible rather than refused, the boundary is the
  network: let the machine reach only the registries, through a proxy; (b) the session's
  own pip and npm configuration (pip.conf, .npmrc, exported variables) can name another
  index; the guard refuses one named on the command and in the same command, and its own
  lookups always go to the configured registry; (c) for npm, packages beyond the named ones
  are not held to the allow-list, and NOT reliably to the cooldown either: `--before`
  filters only registry metadata, so a project `package.json` (which the session can write)
  naming a tarball URL, a git or a `file:` dependency, or a pinned lock entry, installs it
  unchecked and runs its install scripts (fourth fix-confirmation review,
  `review-4.9-install-gate-c6`, HIGH 3: open, a design decision for the operator: see the
  status file); an allow-listed name ending in `.tgz`, `.tar` or `.tar.gz`
  is read by npm as a local file; (d) the log is
  written by the session's own account: an audit trail, not evidence; a log path that is not
  a regular file is skipped without blocking; (e) a command that merely mentions an install
  inside a substitution or here-document can be refused although it installs nothing.
  Accepted after its first review round (2026-11-18): (f) the 15 s budget is checked
  before each lookup; one slow lookup is bounded by the per-request timeout (8 s per socket
  operation), and under the Bulletproof launcher a guard past 20 s is a refusal; (g) an npm
  subcommand abbreviation this table does not list is not refused; (h) `CA_FILE` is
  checked with lstat and then opened by path; (i) policy files may be world-readable (they
  hold no secret; group and other write are refused); (j) when no root policy directory
  exists the user tier is used: install the root-owned directory where that matters (the
  Bulletproof stack ships one). Accepted after its second review round (2026-11-18; its
  six HIGH findings are fixed and tested): (k) the guard reads the command the way bash
  reads it (comments, `$'...'`, `$"..."`, here-documents, a descriptor number against a
  redirection, zsh's `=NAME`) and reads text given to a shell again, up to three levels;
  it does not model every bash or zsh expansion, and a form outside that reading falls
  under (a); a double-quoted `$(...)` that itself holds double quotes is read as plain
  double-quoted text; (l) a manager not in the guard's table (`_UNCOVERED`) is not seen
  (`bun a` is unconfirmed and not listed); (m) fail-closed false positives: a command whose
  quotes do not close and that names a manager word is refused although bash would not run
  it, and so is install text in a comment (since the fix-confirmation review, any
  comment); (n) Python under a name other than `python*`, `pypy*`, `ipython*` or
  `py*` is read only by the generic check (`-m pip` / `-mpip` followed by an install word);
  (o) on Windows the lookups use Python's default context, whose loader reads
  `SSL_CERT_FILE`; elsewhere only OpenSSL's compiled-in bundle and `CA_FILE` are trusted,
  and with neither present every lookup is refused. Accepted after the fix-confirmation
  review (2026-11-18, `review-4.9-install-gate-c3`; its HIGH, both MEDIUMs and three LOWs
  are fixed): (p) only the policy directory and its files are checked, not the directory's
  parents; where a parent is writable by the session's account the directory can be
  swapped between the check and the opens (every file read must still pass the owner
  check); (q) a word that fails the name check is quoted in the refusal and the log, cut
  to 80 characters, so a bare token typed as a package name (no URL, no `user:pass@`)
  reaches both. Accepted after the second fix-confirmation review (2026-11-18,
  `review-4.9-install-gate-c4`; its three HIGH findings, the MEDIUM and LOW 6-7 are fixed):
  (r) what the guard leaves out of its reading (a comment, a here-document body) is read
  again as commands and refused when it reads as an install, so prose in a here-document
  that reads as a manager command (`cargo build`, `npm i x` at the start of a line) is
  refused although it installs nothing; (s) policy files may carry other-read bits, as (i)
  says: the stated rule refuses group and other write. After the third fix-confirmation
  review (2026-11-18/19, `review-4.9-install-gate-c5`; HIGH 1 and 2 and LOW 4 and 6 fixed;
  the backstop phrase list is now built from the guard's own tables): (t) a program in none
  of the guard's tables that runs ONE of its arguments as a command (`foo 'pip install x'`,
  `nodemon -x 'npx x'`) is not seen. The guard reads an unknown program's arguments as a
  command only from the first argument that names a shell, Python or a manager
  (`entr sh -c ...`, `watchexec -- npm i x`). Reading every argument would refuse
  `git commit -m 'document pip install'`, which the plan requires to pass; this is (a).
  Decided autonomously on 2026-11-19, pending the operator's review. (u) (the `no_proxy` bypass of
  the configured PROXY is fixed: the guard's own proxy handler ignores it); a
  versionless allow-list name that ends like an archive (`foo.zip`) could match a local
  file pip installs (unconfirmed under `--only-binary=:all:`).
- Known limitations of 0.3.7, accepted after the fix-confirmation review (2026-11-18):
  (a) on the user tier the web approver's config may be owned by the session's account,
  so the agent can choose the approvals directory and the approver uids there; a file
  system that reports a foreign owner it does not enforce (a user-mounted FUSE file
  system) would then pass the ownership checks. Install the root-owned config
  (`/usr/local/governance-lib/governance-approver.env`) where that matters; the Bulletproof
  stack does. (b) In web mode the Telegram checks run in threads that are abandoned when
  the hook answers; one stopped in the middle of writing the Telegram approver's offset file can leave it
  truncated (non-atomic `write_text`): updates are then read again, and the `.used` file,
  replaced in one step, still refuses the approvals already used. The session's own account
  can delete `.used`; an approval Telegram still returns then counts again. Telegram returns at
  most 100 updates per request, so while a tap is kept (for another pending send, or because it
  could not be marked as used), a new tap behind more than 100 newer updates is not seen, and no
  reason is shown, until the kept tap is used or Telegram drops it (up to 24 hours). (c) Two tests cannot fail on the check
  they name (`test_decisions_directory_open_never_blocks` and the `{id}.result.json` case
  of the requests-directory FIFO test): an `lstat` and a random temp name catch the FIFO
  first. The O_NONBLOCK they name stays in the code.
- Known limitations of 0.3.7, accepted after the second fix-confirmation review
  (2026-11-18, `review-5.1-web-c4-fixcheck`; no HIGH found):
  (d) MEDIUM, predates 0.3.7 (`hooks/approval_gate_run.sh`, `hooks/approval_gate_hook.py`):
  the watchdog bounds the hook's own work, but the session's account can signal the hook
  from outside. A loop of `SIGSTOP` on the Python child, or `SIGKILL` on the bash launcher,
  holds the hook until its 600 s timeout, and a killed hook lets the call go on. (SIGINT,
  SIGTERM or SIGKILL on the Python child already end in a deny.) It cannot be closed
  inside the hook: the hook runs as the account it gates. Where it matters, run the
  decision outside that account; in the Bulletproof stack the approval decision is
  another account's file, but the hook process itself is still the session's.
  (e) LOW (`hooks/approval_gate_hook.py`): the watchdog's `join` cannot return while the
  evaluation thread holds the interpreter lock inside one long C call; the candidate is
  the third-party regex over up to 2,000,000 characters per named file on a gated skill.
  No way was found to make it span the budget. (f) LOW (`tests/test_approval_gate_hook.py`):
  `test_an_exception_in_the_evaluation_thread_still_denies` checks that the exception
  leaves `main()`, not the deny the `__main__` handler prints (that handler is covered by
  the crash tests at the top of the file). (g) LOW (`governance/lib/approval_gates.py`,
  `record_approval` and `_record_observation`): the approval receipt and the observation
  log are opened with a plain open in directories the session's account can write. A FIFO
  there makes the watchdog deny at 570 s; it fails closed, but the web audit can already
  say "approved" for a call that was then denied, and an observed-only call (git push,
  WebFetch) stalls. (h) LOW (`governance/lib/approval_gates.py`): a payload file above
  64 MiB is always unreadable, so it cannot be approved (documented in the changelog).
- The secret-output guard (`guards/secret_output_guard.py`, armed on install) rewrites a command for
  the shells Claude Code's Bash tool runs it in: **bash and zsh are supported; a POSIX sh
  such as dash or busybox ash is not.** Claude Code's documented shell detection takes
  `SHELL` only when it is bash or zsh, and otherwise looks for zsh, then bash. So
  `SHELL=/bin/sh` still runs bash where bash is installed. That is the case in the
  Bulletproof workspace, where `/bin/sh` is busybox ash and bash 5.3 is `/bin/bash`; it is
  documented there, not yet checked live. Since 0.3.9 the rewrite runs under bash 3.2 and 5, bash
  run as `sh`, and zsh, and keeps the command's exit code. A POSIX sh rejects its
  `${PIPESTATUS[0]...}` at the final `exit`, after the command has run and its output has
  gone through the redactor: the result is exit 2 ("Bad substitution"), and nothing leaks.
  `tests/test_secret_wrapper_shells.py` records this for dash when dash is installed. From
  0.3.4 to 0.3.8 the rewrite did not run at all under bash: a line that starts with `;`
  is a bash syntax error. It failed closed; nothing leaked, and nothing ran.
  Since 0.3.10 the command is one quoted word run by `eval` inside the group. A command can
  no longer close the group and print outside the pipe, as `true\n} ; cat .env ; {\ntrue`
  did through 0.3.9. The redactor runs under the guard's own interpreter, by absolute path,
  with `-I`, so a `python3` or a module the session puts on PATH or PYTHONPATH cannot replace
  it. **The guard still protects against accidents, not a determined session.** A session
  can copy a secret into a file whose name matches none of the guard's patterns and print
  it in a later command. Within one command it can write around the pipe through a file
  descriptor: `exec >/dev/tty`, `/proc/$PPID/fd/1` on Linux, or an inherited descriptor
  above 2. A shell function in its shell snapshot can replace a builtin the rewrite calls,
  in zsh and in bash's default mode. One named `eval` still prints into the pipe. One named
  `exit` runs after the pipe, so what it prints is not redacted. It can
  also edit the guard itself on an install it owns.
  Since 0.3.11 the guard wraps a command that names the secrets mount, `/secrets`, and the
  redactor masks the values of its files as they are. A value shorter than 12 characters is
  not masked, as for every registered file. A copy made in one command and printed in a later
  one (`cp /secrets/a /tmp/b`, then `cat /tmp/b`) is not seen. A path to the mount that the
  command builds is not seen either: `cat "$D/token"` with `D` set elsewhere, `cd /; cat
  secrets/x`, `cat ../secrets/x`, `//secrets/x`, `/./secrets/x`, or a glob in the name
  (`/secrets*/x`, `/secret?/x`). A path built from a default is seen
  (`${D:-/secrets}/x`). A `cd /secrets/workspace` in one Bash call followed by `cat token`
  in the next is not seen. Also outside the redaction: values past a file's first 64 KiB,
  past the 256th file read, past the 4,096th directory entry looked at or more than 16
  levels deep, and output in another form (`base64`, `xxd`, `od`). A partial read is masked
  only for a value without whitespace, from the first 1 MiB of such values (at most 200,000
  pieces), and only when it is 12 characters or longer. Every whole value or line of 12
  characters or more is a literal: their number is not capped, so a mount of many thousands
  of values makes each wrapped command slower. Literals are replaced longest first, so where
  two values overlap in the output (the end of one is the start of the other), the shorter
  one (either one, if they are the same length) loses its exact match, and the rest of it
  is left to its pieces and the shape patterns.
  The pieces can over-redact: a 12-character run that also appears in unrelated output is
  masked there too. The redactor runs as the session's user, so a file the command reads
  as another user (`sudo cat /secrets/x`) cannot be opened by it, and that value is not
  masked. Since 0.3.11 a command the guard would wrap is denied, with the cause, when the
  redactor is missing or the guard's interpreter path is not absolute; it is never run
  unredacted. The guard still fails open on its own exceptions.
- The memory integrity hook (`hooks/memory_integrity_hook.py`, opt-in) fails open on an
  exception, by design: the error is logged to `memory-integrity-errors.log` and the write
  is allowed. From 0.3.4 until this fix it failed open on every `memory_store` call (an
  `UnboundLocalError` before the pipeline, and no log line). **Upgrade note:** once fixed it
  really runs the four-stage pipeline, and it needs `hooks/session_start.py` registered
  too: without the session id that hook records, every memory write is blocked with
  "Missing provenance fields: ['session_id']".

With `GOVERNANCE_POLICY_DIR` set (a root-owned directory, delivered only through a
root-owned source such as managed settings), the four policy YAMLs and the agent
manifests are read only from that directory, after an ownership check of every
directory and symlink on the way to it and of each file. A refused file gives its strict
default, loudly (session-start message and `<data>/logs/policy-errors.log`). The
environment overrides that could loosen the guard are then ignored, and an entry in the
agent-writable manifest registry can only narrow the policy manifest. Known limitations
of that mode: the session can delete its registry entry or change its session id, so
per-delegation narrowing is advisory (never beyond the policy manifest);
`QDRANT_URL`, `OLLAMA_MODEL` and `SECURITY_DASHBOARD_PORT` are still read from the
environment, so pin them in managed settings (the Ollama address of the embedding checks
comes only from the policy file). In that mode the hook
wrappers and hooks also ignore the environment variables that pick code, the interpreter,
the secrets helper or a kill switch (docs/CONFIGURATION.md, "Root-owned policy
directory"); `/usr/bin/python3` is trusted by its location.

- Known limitations of the hook-environment hardening in 0.3.13, accepted after its second
  review (2026-11-23; only a High blocks after round two):
  - **The wrappers unset a fixed list of variables, not everything but an allowlist**
    (`hooks/pre_tool_check_wrapper.sh`, `hooks/pre_tool_security_wrapper.sh`). A variable
    an interpreter reads that is not on the list still reaches it; the review named
    `__PYVENV_LAUNCHER__` on macOS framework builds. Accepted because it was not
    reproduced: with `/usr/bin/python3` (Command Line Tools 3.9.6) and `-I`, a planted
    value changed neither `sys.executable` nor `sys.prefix`, and a planted `.pth` did not
    run. Only that interpreter was tested; a governance venv built on a macOS framework
    Python (python.org or Homebrew) was not. The shipped workspace is Linux, which has no
    framework build. A re-exec through
    `env -i` with an allowlist is planned; 0.3.14 does not have it.
  - **The venv's base-install check has gaps** (`governance/lib/paths.py`,
    `trusted_interpreter`): a venv with no `pyvenv.cfg`, or whose `pyvenv.cfg` has no
    `home` line or a relative one, is not refused; only the top level of the base
    `lib/python3*` directories is checked (not `lib-dynload` or the base site-packages);
    `include-system-site-packages = true` is not refused; the `pyvenv.cfg` handle it
    opens is not closed (harmless). Accepted because the interpreter itself and its venv
    directories are checked, and in the workspace image `/usr/local/governance-venv` (a
    link to the root-owned `/opt/bp/governance/venv`) passed `trusted_interpreter`
    when run inside the image on 2026-11-23.
  - **`hooks/hooks.json` names the wrapper through `${CLAUDE_PLUGIN_ROOT}`**, so the
    wrapper that runs depends on how Claude Code expands it. Accepted because a probe in
    the workspace container (2026-11-23) set `CLAUDE_PLUGIN_ROOT` to another directory in
    the settings `env` block, and Claude Code's own value won, both in the hook's
    environment and in the command it ran; other Claude Code versions were not probed.
    For a root-owned install, an absolute path in managed hooks avoids the question.
  - **`QDRANT_URL` is read from the environment** while the root-owned helper resolves
    `QDRANT_API_KEY`, so an unpinned URL can send the key to an endpoint the session
    chooses. Accepted when the endpoint is pinned in managed settings, as required above
    (the plugin does not pin it itself), and because the helper runs as the session's
    user, so this grants no new privilege.
  - **If the wrapper cannot resolve its own directory, `PLUGIN_ROOT` is empty** and it
    reads `/hooks/lib/data-dir.sh`, a path only root can create; it does not stop with an
    explicit decision. Accepted as not exploitable.
  - **Test coverage** (`tests/test_hook_env_hardening.py`): no policy-mode case sources a
    trusted secrets helper; the plugin copy the tests run trusts the test uid, so the
    "not owned by root" refusal of the helper is covered in-process only; on Linux CI the
    helper refusal case is refused because of `/tmp`, not the helper's own mode; and the
    check of the real `/usr/local/governance-venv` skips where it is absent (CI); it was
    run by hand inside the workspace image (see the venv item above), and a container
    test for it belongs to the installer.

To take the approver's identity and the gate code out of the session's reach, install
them root-owned ([docs/HARDENED-MODE.md](docs/HARDENED-MODE.md)). Reports that depend on
the session rewriting files its own user owns on a plugin-only install are known
limitations, not vulnerabilities; reports that defeat the root-owned tier are in scope.

## Known limits of the text guard (0.3.14)

`guards/destructive_action_guard.py` decides on the command TEXT before the shell runs it.
0.3.14 reads git's global options, quoting, comments and heredocs much as the shell does,
but it is not a shell, and the third review of 0.3.14 (review round 3) found forms it
still misreads. Each form below is **allowed by 0.3.14 and was also allowed by 0.3.13**;
none is a regression. They are accepted for 0.3.14 by the owner's ruling (2026-11-24) and
are the reason for the release-two redesign below.

| Finding | Example command (allowed) | Why |
|---|---|---|
| HIGH: `#` inside `${ }` read as a comment | `echo ${#x}; git -C /work/smoke-clone push --force origin HEAD:main` (also `"${#ITEMS[@]}"`, `true$IFS#; ...`) | the rest of the line is dropped as a comment |
| HIGH: read-only exemption | `echo ${#x} \'; rm -rf ~/Code; echo \'` (also a quoted heredoc delimiter holding a blank, `<<'E F'`) | the quote masker does not know `\'`, and the shell-faithful view loses the line to the `#` above; both views see only `echo` |
| MEDIUM: backslash-newline inside a word | `git -C /work/smoke-clone pu\`&#x23CE;`sh --force origin HEAD:main`, `git push --for\`&#x23CE;`ce origin main` | read as a blank; the shell joins the word |
| MEDIUM: expansion in the subcommand or the git word | `git -C r $NOPE push --force origin main`, `git -C r $(true)push --force origin main`, `${G:-git} -C r push --force origin main` | taken literally |
| MEDIUM: git as an argument of git | `git submodule foreach git -C . push --force origin HEAD:main` | the inner git is read as an argument |
| MEDIUM: alias named like git | `git -C r -c alias.x-git='push --force' x-git origin main` | `x-git` is taken for git, and the alias is lost |
| LOW: quoted `#` | `echo '#'; git -C r pu\`&#x23CE;`sh --force origin main` | the stripped-quotes backstop copy reads the rest as a comment |
| LOW: depth limit | a git call nested more than 6 quoting layers deep | it is skipped, not refused |
| LOW: `GIT_CONFIG_*` | `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.p GIT_CONFIG_VALUE_0='push --force' git -C r p origin main` | aliases from the environment are not read (also `g=git; $g -C r push --force`) |
| LOW: tests | — | the test suite has none of the cases above |

Also not refused (backlog): `git push --delete <ref>` and `git push origin :<ref>` (delete
a published branch), `git branch -M`/`-C`, aliases or push rules in `.git/config`, the
`GIT_PAGER=`/`LESSOPEN=` prefixes that keep the read-only exemption, and the egress regex
in `guards/outbound_surface.py:229`, which needs `git push` straight after `git`.

**What still stands behind the guard.**
- Claude Code's own permission prompt: in the default permission mode, a push still asks.
  This is what stopped the 0.3.13 smoke-run force-push.
- GitHub rulesets on `main`: `non_fast_forward` and `deletion` are enforced on
  bulletproofsoftware, bulletproof-governance-plugin, bulletproof-memory and
  bulletproof-marketplace, so a force-push or a delete of `main` is refused by GitHub
  whatever the guard decides.

**Release-two plan.** A `git` wrapper in the workspace image, ahead of the real git on
`PATH`, that decides on git's real argv after the shell has expanded it. It refuses
force-push (`--force`, `-f`, `+refspec`, `--mirror`), `reset --hard`, `clean -f`,
`branch -D`, `tag -d` and `push --delete`. Reading argv removes the whole class of
text-reading gaps above; the text guard stays as the first, explanatory layer.

## Dependency hygiene

Dependencies are monitored weekly via `.github/dependabot.yml`. Known-vulnerable
dependencies are remediated by bumping to the first patched version.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
