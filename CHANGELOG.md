# Changelog

All notable changes to this plugin. Versions follow semver; the version source is
`.claude-plugin/plugin.json` (mirrored in `plugin.json`, `.claude-plugin/marketplace.json`
and `pyproject.toml`; `tests/test_version_sync.py` enforces it).

## 0.9.0 — 2027-01-02

### Changed

- **An approval of the install gate is good for one run.** Until now the approved command passed as often as it was
  run until the request expired (at most 8 minutes). Now the gate uses the approval up before the command may start:
  a second run, a run at the same time, and a run after the gate was stopped in between are refused and sent to the
  approver again. An approval is still good only for the same command text, directory and session. If you run an
  approved command again, expect to be asked again. The gate notes used approvals in `requests/used/` of the approvals
  directory; where it cannot, the command is refused. The session's own account can delete these notes, so this does
  not stop a session that sets out to reuse an approval within the 8 minutes (`SECURITY.md`).
- **A Telegram approval is used up in one step.** Two checks at the same moment can no longer both pass on one tap.
  While a tap cannot be marked as used (another check holds the lock, or the file cannot be written), the check is
  refused and says why, and the tap is kept: the next check can use it, for as long as Telegram keeps it (up to
  24 hours). This holds for the gate's own check; `telegram_approval.py await` ignores a request sent before it
  started and drops its tap, so send a new request first. With the web approver on and Telegram as the second approver, a refusal without a decision names the
  reason of the Telegram check too. A check that waits no longer drops a tap that belongs to another pending send.
- **With a root-owned policy directory (`GOVERNANCE_POLICY_DIR`), `OLLAMA_URL` is ignored.** The memory and threat
  checks ask the address in `ollama_url` of that directory's `security-config.yaml`, or `http://localhost:11434`, and
  do not use a proxy or certificate setting from the environment. Without a policy directory nothing changes.

### Upgrading

- A request for an install command that is open during the update is asked again.
- If you run copies of the guards outside the plugin, replace `install_gate_guard.py` and `web_approval.py` together.
  The new install gate beside an older `web_approval.py` refuses every command that needs an approval.
- The `requests/` folder of the approvals directory may still be a symbolic link. It and `requests/used/` must be on a
  file system with hard links; where a folder cannot be used, the command is refused and the approval stays unused.
- If you use a policy directory and set the Ollama address with `OLLAMA_URL`, write it into that directory before you
  update. Put your two values into the first two lines:

  ```bash
  policy=/opt/bp/etc/governance/policy
  url=http://localhost:11434
  sudo /bin/sh -c 'f="$1/security-config.yaml"; umask 022
    { grep -v "^ollama_url:" "$f"; printf "ollama_url: \"%s\"\n" "$2"; } > "$f.new" && mv "$f.new" "$f"' sh "$policy" "$url"
  ```

  Check it from a checkout of this release, with a Python that has PyYAML. It must print your address and then
  `None`. Anything else in place of `None` is the reason why the file was refused; the default address applies then:

  ```bash
  env -u OLLAMA_URL GOVERNANCE_POLICY_DIR="$policy" python3 -c 'from governance.lib.security.security_config import load_security_config as c; from governance.lib.paths import read_policy as r; print(c().ollama_url, r("security-config.yaml").refused)'
  ```
- The pins of the hardened installers do not change, so none of them has to run again. If you installed a root-owned
  copy of the Telegram approver, replace it from this release's checkout:
  `sudo install -o root -g wheel -m 0644 guards/telegram_approval.py "$HOME/.claude/scripts/governance/telegram_approval.py"`.
  Do the same with `guards/web_approval.py` if you installed a root-owned copy of it there.
  If your policy directory setup uses a root-owned copy of the plugin, replace that copy with this release.

## 0.8.1 — 2027-01-01

### Changed

- **The documents state hardened mode as macOS only**, and the README says in general how installed hardened copies are
  updated, instead of naming one old release. Its section on the suite describes v1.1.0 (#99).
- **New overview picture, briefing and slide deck.** They describe 0.8.0 (before: 0.3.14). The video is still the one for 0.3.14.
- **Newer libraries.** PyYAML **6.0.5** (#89) in `requirements.txt`, the `yaml` extra and the Python 3.12 hook set;
  qdrant-client **1.20.1** (#102) in `requirements.txt` and the Python 3.12 hook set;
  protobuf **7.37.1** in `requirements.txt` and the Python 3.12 hook set;
  portalocker **4.5.0** (#74), urllib3 **2.8.1** (#91) and grpcio **1.86.1** (#103) in the Python 3.12 hook set;
  fastapi **0.168.3** (#104) for the tests. The Python 3.9 hook set stays as it is:
  these versions need Python 3.10+.
  A hardened install that built its hook environment from Python 3.12 keeps the older libraries until you run
  `sudo bash scripts/build-governance-venv.sh --base /abs/path/to/python3.12` from this release, with its host
  constants set (see `docs/HARDENED-MODE.md`).
- **Dependabot waits 14 days** before it proposes a new version, and proposes version updates for the Python 3.9 hook set no longer.
  Security updates are not affected.

## 0.8.0 — 2026-12-29

### Changed
- **More guards and the approval hooks decide with bulletproof-core.** Besides the three guards
  of 0.6.0, `destructive_action_guard`, `install_gate_guard`, `session_collision_guard`, the
  approval gate (`hooks/approval_gate_hook.py`, with its list of outbound tools) and the policy
  engine step of `hooks/pre_tool_check.py` run as the bulletproof-core policies for the same job.
  The vendored copy is commit `ec23531`. The decisions are meant to be the same as before. State
  files `session_collision_guard` creates give no rights to the group or to others, so sessions of
  different system users can no longer share one state folder. The guard compares a file's time and
  size, so a time changed by more than 1 ms (`touch`) can also count as a write by somebody else.
  A `writes.jsonl` in that folder that is a symbolic link is no longer written to, so other writers can go
  unnoticed: replace it by a regular file. The folder itself may be a link. When
  the core cannot be loaded, the hook's own code decides, with a note on stderr. The hooks that `plugin_guard.py` does not start have no 4-second limit on the core, because the
  install gate and the approval gate may wait for a registry or a person. `hooks/hooks.json` is
  unchanged.

### Fixed
- **The suppression guard reads `run:` as a key in YAML files only.** In a Makefile `run` is a target, so
  `run: pip install pytest` names other targets. Taking `pytest` out of that line passed as a changed install line;
  it is refused now: such a line is judged like any other line that names a check tool.

## 0.7.0 — 2026-12-29

### Added
- **`governance-audit init-token`** makes the audit write gate's key
  (`<data dir>/audit.token`, mode `0600`) and pins its SHA-256 in the audit store. A key file
  that was never pinned is replaced. `--replace` replaces a pinned key. It never prints the
  key.
- **The session is kept away from that key.** A check on the destructive-action guard's hook,
  with no switch of its own, refuses tool calls that would read, search, copy or change it,
  and `init-token` itself, once the setting is on or there is a key. It reads the text of
  the call and is not a sandbox (docs/CONFIGURATION.md, "The session may not read the audit key").

### Fixed
- **With `GOVERNANCE_AUDIT_REQUIRE_TOKEN` on, the shipped hooks' audit records are written.**
  The records of decisions and steps were refused, because no hook held the key. After `init-token` each
  hook reads the key from its file and compares it with the pin. Without the right key the records are still
  refused, with the reason. Decisions are still made, but `max_delegation_count` counts records, so it
  does not see calls whose record was refused. If you already use the setting, run
  `init-token` once, then restart every running service that writes audit records. With the setting off
  records are written as before.
- **Once a key is pinned, the write gate also covers the two paths that skipped it:** the
  background records of low-risk tool calls, and the replay of `audit-buffer.json`. While
  the store shows that no key is pinned, both work as before.
- The documentation says what the gate does not protect against: another process of the same
  OS user (docs/ADMINISTRATOR.md, "Audit bus").
- **The suppression guard notices a selected rule that moves to another tool's list.** In a
  `select` or `extend-select` list written over several lines, an entry taken out of one
  tool's list and added to the list of another tool in the same change was read as a mere
  move and passed. It is now refused like the same change in one-line lists. This also holds
  when a comment follows the table header (`[tool.other]# settings`), when a comment in the
  list names the rule (`; F401`), and when a comma stands at the start of a line. Some
  other settings that move to another tool's table are noticed now as well, for example
  `strict = true` out of `[tool.mypy]`, or `--cov-fail-under` out of `[tool:pytest]`.
  Whatever the guard refused before, it still refuses: the new reading only adds refusals.

## 0.6.2 — 2026-12-26

### Added
- **CI installs the Python 3.9 hook-venv set.** The `py39` job now installs
  `scripts/governance-venv-requirements.txt` into a fresh 3.9 venv with the same
  `pip install --require-hashes` command `scripts/build-governance-venv.sh` uses, then runs
  `tests/hook_venv_smoke.py` (imports the dependency set and every hook entry point, and
  probes `pre_tool_security` and `pre_tool_check` with a benign payload). A pin that needs a
  newer Python now fails CI. It runs on Linux CPython 3.9 with OpenSSL, so it catches
  `requires_python` mismatches, not macOS- or LibreSSL-specific breakage.

### Fixed
- **A refusal or human gate no longer depends on its audit record.** The decision is returned
  also when the record cannot be written: write gate on, store locked, full or not possible to
  open. A busy or unusable store sends the record to `audit-buffer.json` for a later replay, and
  stderr says so. A record that is refused by the write gate, or that the buffer cannot take
  either, is named on stderr and in `logs/pre-tool-check-failopen.log`. When only the store is
  locked, the approval gate's record now reaches the buffer; a record that the gate's own time
  limit loses, or that the write gate refuses, is named on stderr only.
  `pre_tool_check` waits at most 4 seconds for a busy store. Other errors before a decision
  exists keep the documented fail-open behaviour.
- **A delegation is refused when the delegations so far cannot be counted.** A store that exists
  but could not be read counted as zero, so the limit did not apply. The refusal says so and asks
  to try again. Delegations that still wait in the buffer count too. A new installation without
  a store starts at zero as before.
- **The report of a missing record is one short line.** Control characters are removed, each part
  is cut to 300 characters, text that matches the built-in restricted patterns is redacted, a
  part that holds a Unicode format character (zero width, direction) is withheld, and each
  report makes the log readable by its owner only.
- **`GOVERNANCE_AUDIT_REQUIRE_TOKEN` now says what it does to the shipped hooks.** They do not
  hold the service token yet, so with the setting on their audit records are refused. Each hook
  process that opens the audit store says so on stderr and in
  `logs/pre-tool-check-failopen.log`; `session_start.py` shows it as a warning where you have
  registered that hook (it is not registered by default). The documentation says so now.
- **`GOVERNANCE_AUDIT_CONTENT=hash` covers refusal reasons and error messages in the step
  recorder.** `hooks/audit_step.py` still stored their text in the row's detail; now only its
  length and hash are. The setting applies to that hook only.
- **The suppression guard sees a `- ` put before a check in a Makefile.** It was read as a YAML
  list dash; in a Makefile it means that a failure is ignored.
- **The suppression guard tells `[[tool.mypy.overrides]]` blocks apart by their modules.** A
  strictness setting moved from one block to another counted as unchanged.
- **The Python 3.9 hook venv could not be built.** Dependabot bumps had pinned three packages
  in `scripts/governance-venv-requirements.txt` that need Python 3.10+: grpcio 1.86.0,
  portalocker 4.4.2 and hpack 4.2.0, so `pip install --require-hashes` stopped on
  `/usr/bin/python3` (3.9.6) with "No matching distribution found for grpcio==1.86.0".
  Re-locked for 3.9.6 with a 14-day cutoff: grpcio **1.80.1**, portalocker **3.2.0**,
  hpack **4.1.0**; every other pin is unchanged.
- **Known CVE accepted in the 3.9 set: hpack 4.1.0, CVE-2026-59980** (GHSA-8v8h-hg4w-mvq2,
  moderate: unbounded integer decoding on malformed HPACK input). The only fixed release,
  4.2.0, needs Python 3.10+, so no 3.9-compatible fix exists. Not reachable from the hooks:
  hpack is used only by h2 for HTTP/2, the governance Qdrant client is built without
  `http2` (`governance/lib/security/qdrant_client.py`; qdrant-client defaults to HTTP/1.1),
  and gRPC uses its own C-core HPACK. The 3.10+ sets keep hpack 4.2.0. To be rid of it,
  build the hook venv from a 3.12 base (`build-governance-venv.sh --base /abs/path/to/python3.12`).

### Changed
- httpx 0.28.1 → **0.29.0** in `requirements.in`, `requirements.txt` and
  `scripts/governance-venv-requirements-py312.txt` (Dependabot #72). It needs Python 3.10+,
  so the 3.9 set stays on 0.28.1.
- The Python 3.12 hook set is resolved again with a cutoff of 2026-12-10: protobuf **7.37.0**
  (#73), idna **3.22** (#75), pip 26.3.1, pydantic 2.14.4, pydantic-core 2.50.5 and PyYAML
  6.0.4. The 3.9 set keeps its versions: these releases of protobuf and idna need Python 3.10+.

## 0.6.1 — 2026-12-22

### Fixed
- **The secret-output guard leaves names in code alone.** A search for `self.env_name`, `config.env_file` or
  `msg.envelope` runs unchanged again, also under a narrow allow rule such as `Bash(grep:*)`. Files such as `.envrc`
  and `app.env_old` are still masked. The guard goes by a list of endings, and **an env file with another ending is
  shown**, for example `app.env_mycompany` (docs/CONFIGURATION.md, "Guards armed on install", has the list). That now
  holds for a few fixed file names too, which 0.5.0 masked with every ending. A name in code that looks like a file,
  such as `self.env_test`, is still rewritten.
- The self-kill guard no longer prints Python's warning about a nested set for a `pkill` pattern such as
  `[[:space:]]dev$`. The decision is the same.

## 0.6.0 — 2026-12-22

**Upgrading from 0.5.0: what the guards armed on install decide differently.**
- **Rewritten instead of passed:** a command that prints something and contains a name that runs on after `.env`:
  a file such as `.envrc` or `app.env_old`, but also a name in code such as `msg.envelope` or `self.env_name`.
  Secrets are masked in its output. Not affected are `os.environ` and names that end in `.environment`.
  Claude Code no longer treats a rewritten command as a plain search, and it matches no narrow allow rule such as
  `Bash(grep:*)`: you may get a prompt, and a non-interactive `-p` run is denied. The way out: allow
  `Bash` more broadly, or search for a part of the name (`env_name` instead of `self.env_name`).
- **Refused instead of passed:** the same commands with `&` at the end or under `nohup`. Run them without the
  background part, or pipe them through the redactor as the refusal shows.
- **Refused instead of passed:** `kill ${PPID:-0}`, `p=$PPID; kill $p`, `sh -c 'kill $PPID'` and `bash -c 'kill 0'`,
  which signal the session itself. Name the process id you mean.
- **Known false alarm of the self-kill guard:** text that contains `sh -c "kill 0"`, also in a message or for a
  container. The refusal then wrongly says that the session is the target. Put the text into a file.
- **The guards protect against accidents.** Not every way to print the environment, and not every way to end the
  session, is recognised.
- **Rare further refusals:** a key in the field `file_text` or `new_str` of a write tool the guard covers, and a
  `pkill` pattern with a character class that could fit the session.
- The refusal of the credential guard no longer recommends one particular secret vault.
- Each guard keeps its off switch in `~/.claude/governance/guards.json`; edit it by hand, outside the session
  (docs/CONFIGURATION.md, "Guards armed on install").

### Fixed
- **The suppression guard refuses loosenings it let pass.** A coverage or warnings threshold dropped
  from one of two jobs, or weakened behind another key on its line; a threshold or strictness setting
  moved to a table where it has no effect; a rule taken out of `select`; an entry in a nested ignore
  list such as codecov's; and a saved diff that ends inside its metadata, which is now an error (exit 2).
  These checks only add refusals: everything the guard refused before is still refused, and a test keeps
  544 of those verdicts. Some honest edits are refused with them, for example a threshold moved to
  another table or a selected rule the tool has renamed. The guard's docstring lists them, and an
  exception record for the line lets them pass.
- **The suppression guard refuses every change to a CI line that names a check tool.** `pytest` replaced by
  `echo pytest` or `pip install pytest`, a check dropped from one of two jobs, a check narrowed to one folder: the
  line must come back word for word. Honest changes to such a line are refused too and need an exception entry.
  Not compared are the values of `needs`, `key`, `restore-keys`, `name` and `id`, plain install lines and the
  version in an unquoted `uses: action@version`. A line that stays word for word but no longer runs, for example
  with a new `if:` above it, is still not noticed.
- **The guard prints the exception entry to add,** with file and line filled in. An entry whose reason is empty or
  still the placeholder is refused.

### Changed
- **Three armed guards decide with bulletproof-core.** `secret_output_guard`,
  `credential_write_guard` and `self_kill_guard` run as the bulletproof-core policies of the
  same name, vendored and pinned under `guards/_vendor/bulletproof_core/`
  (`guards/_vendor/VENDORED.json`; update with `scripts/update_vendored_core.py`).
  bulletproof-core's golden corpus (the guards' recorded decisions) replays through
  `guards/plugin_guard.py` with zero unlisted differences. Outside it the policies are
  stricter in places, never looser, as each policy's docstring says: some inputs the guards
  passed are now refused, and the scans are linear where the guards' had quadratic inputs.
  The launcher checks every vendored file against its pin before running any. If the core
  cannot be loaded that way, does not know the policy, crashes, takes longer than 4 seconds or
  gives an answer that cannot be read, the guard's own file decides, as before, and a note on
  stderr names the core's version and what to update. Limit: a core that ignores this time
  limit can hang until the hook's own, and the call then passes. `hooks/hooks.json` is unchanged,
  and so are the guard files, apart from the wording of one refusal in `credential_write_guard.py`; its pin in
  `scripts/install-second-workstation-core-guards.sh` is updated.

### Added
- **Suppression guard (W2-7)**, `guards/suppression_guard.py`: a deterministic diff check that refuses an added suppression marker, a newly skipped or focused test, or loosened lint, test, scan or CI configuration unless an exception record (`.bulletproof/suppression-exceptions.json`, read from the side being checked) names the file, the line and the reason; in `--base` mode the entries a change adds to the record are printed. Runs on `--base REF [--head REF]` (the working tree, untracked files included, or a pull request's merge-base diff) or on a saved diff (`--diff`). Exit 0 passed, 1 refused, 2 could not check (fails closed, also on a truncated or non-diff input). Standard library only, Python 3.9+. Not a hook: run it in CI or as a pre-commit step. `guards/tests/test_suppression_guard.py` pairs refusals with passing twins (exception record, a line re-added in the same hunk, prose in a doc file, a raised threshold).
- **Five more opt-in guards** (none registered in `hooks/hooks.json`; see `guards/README.md`):
  `session_collision_guard.py` (a write to a file that changed since this session read it,
  or that another session wrote recently; shadow by default), `leftover_cleanup_gate.py`
  (Stop: background shells, agents or throwaway containers this session started are still
  running and unnamed), `decision_nudge.py` (advisory: record the answer to an
  AskUserQuestion as a decision), `memory_first_gate.py` (recall memory before
  infrastructure commands; advisory note before broad searches) and
  `memory_markup_guard.py` (deny a memory write whose content ends in leaked tool-call
  markup). Environment-specific values (tool names, infrastructure patterns, wording) come
  from `guards/memory-guards.json` (example in `guards/examples/`) or environment variables;
  memory tool names default to bulletproof-memory's `memory_recall` / `memory_store`. Each
  has a script suite under `guards/tests/` with positive and negative controls.

### Dependencies
- The optional governance environment: certifi 2026.11.20, exceptiongroup 1.3.2, grpcio 1.86.0, hpack 4.2.0 and
  portalocker 4.4.2. For development: fastapi 0.166.0 and starlette 1.10.0.

## 0.5.0 — 2026-12-13

### Changed
- **Four guards are armed on install.** `hooks/hooks.json` now registers, besides the
  approval gate and the pre-tool check: `destructive_action_guard` (`PreToolUse`, every
  tool), `secret_output_guard` and `self_kill_guard` (`Bash`), and `credential_write_guard`
  (`Write|Edit|MultiEdit|NotebookEdit` and the memory server's `memory_store`). Until now a
  new install got none of them unless the user registered each one by hand. They run
  through the new `hooks/guard_run.sh` (a fixed list of interpreters, `python -I`, nothing
  taken from the environment) and `guards/plugin_guard.py`; they need only a Python 3.9+
  and pass when none is found, when a guard file is missing or when a guard crashes.
- **Each of the four has its own off switch**, a key in one JSON file: an administrator's
  `guards/guards.json` beside the guards if it exists, else `~/.claude/governance/guards.json`
  in the account's passwd home (never `$HOME` or `$CLAUDE_CONFIG_DIR`, which a project's
  settings `env` block could point at a file of its own; not read with
  `GOVERNANCE_POLICY_DIR`). `{"destructive_action_guard": false}` switches that guard off.
  A symlinked, foreign-owned, group/world-writable, oversized or malformed file is ignored
  and every guard stays on. There is deliberately no environment variable. On the
  plugin-armed copy the session-wide `CLAUDE_CONFIRMED_DESTRUCTIVE` variable is ignored for
  the same reason. See docs/CONFIGURATION.md, "Guards armed on install".
- **The session may not change the guard switch file.** Review of this change found that
  an agent could switch every guard off by writing `~/.claude/governance/guards.json`, and
  that the destructive guard's refusal text named that file. `guards/plugin_guard.py` now
  refuses, for the destructive-action guard and before its own switch is read (so it holds
  with that guard off), any tool call that would change a `guards.json`: `Write`, `Edit`,
  `MultiEdit`, `NotebookEdit`, MCP tools whose path argument names it, and `Bash`/`Monitor`
  commands naming it unless they are a plain read. Reads are not refused. The MCP refusal
  text no longer names the file. A command that assembles the name at run time is not
  caught; the administrator's root-owned file in hardened mode closes that.
  `tests/test_guards_armed_on_install.py`; the second-workstation installer pin is renewed.
- **Monitor commands are guarded.** The destructive-action guard judges a `Monitor`
  command like a `Bash` one (it treated every non-`Bash` tool as an MCP tool, so
  `rm -rf` through `Monitor` passed), and the secret-output guard is registered on
  `Bash|Monitor` so its rewrite applies to `Monitor` watches too.
- **The `CONFIRMED_DESTRUCTIVE=1` override counts only as a leading assignment** of a
  command, as the shell reads it, and confirms only that command. A plain substring match
  let `rm -rf x # CONFIRMED_DESTRUCTIVE=1` and `echo CONFIRMED_DESTRUCTIVE=1; rm -rf x`
  through, and one token used to unlock every other part of the command
  (`rm -rf x; CONFIRMED_DESTRUCTIVE=1 true`).
- **A commit or PR message that mentions a destructive command is not stopped.** Claude
  Code's own `git commit -m "$(cat <<'EOF' ... EOF)"` and `gh pr create --body "$(cat <<'EOF'`
  forms were denied whenever the text named `git push --force`, `rm -rf`, `DROP TABLE` or
  `docker system prune`. When the whole command only writes messages (git commit, tag or
  notes; gh/glab pr, issue or release create/edit/comment/review; plus git add, git push
  and cd) and every heredoc has one quoted plain-word delimiter (`'EOF'`, `"EOF"`,
  `\EOF`), a terminator line that is present, and no body line that starts with the
  delimiter (bash ends `$(cat <<'EOF' ... EOF)` at `EOF)`), the only substitution is
  `$( )`, and a heredoc inside one has none of `( ) ' " \` $ \` in its body (macOS
  /bin/bash 3.2 and /bin/sh end `$( )` at the first unbalanced `)` in the body and run
  what follows), the message text is skipped by the
  destructive matchers. It is an allowlist of whole command shapes: any other program in
  the command and the text is read as before (reviews 3 and 4 showed that a list of
  programs that run things always misses one). The override token no longer covers a
  runnable heredoc body of the command it leads, nor an `awk system()` / `sed e` segment.
- **The redactor streams.** It masks and writes line by line (a private-key block is held
  until its END line), so a long-running command that touches secret material shows its
  output as it comes, instead of all at once when it exits.
- **The secret-output wrapper no longer ends the shell.** It hands back the command's exit
  code with `(exit N)` instead of `exit N`, so what Claude Code runs after the command (its
  working-directory bookkeeping) still runs.
- **Self-kill guard:** `kill $PPID` / `kill "${PPID}"` (the session itself, seen from the
  Bash tool's shell), `/bin/kill`, kills behind `env`, `exec`, `timeout`, `nice`, `nohup` or
  `xargs`, and `kill $(pgrep ...)` / `pgrep ... | xargs kill` aimed at the session are
  refused too.
- **Credential-write guard:** covers `memory_store` under any MCP registration name
  (`mcp__<server>__memory_store`, including a plugin-bundled server's).
- **No developer-tools dialog on macOS.** The guard launcher skips `/usr/bin/python3` when
  the command line developer tools are missing (`xcode-select -p` fails), where running
  that stub opens an install dialog.
- **The secret-output guard wraps heredocs instead of denying them.** The command has run
  through `eval` of one quoted word since 0.3.10, which reads a heredoc body and terminator
  like any other text, so `cat > notes.md <<'EOF'` or a `python3 - <<'PY'` script whose
  text merely mentions `.env` or a `*_TOKEN` name is now redacted and run rather than
  blocked. Background jobs and `nohup` are still denied. Tested under bash, zsh and sh.
### Fixed
- **The audit trail now records session steps.** #62 shipped `hooks/audit_step_run.sh`
  but never registered it, so no prompt, tool call, tool result, refusal or stop row was
  written; only the gates' own decision rows reached the chain. `hooks/hooks.json` now arms
  it, observe-only, on `UserPromptSubmit`, `PreToolUse`, `PostToolUse`,
  `PostToolUseFailure`, `PermissionDenied`, `Stop`, `SubagentStop` and `StopFailure` with no
  tool filter and a 10 s timeout (the hook answers `{}` within its 6 s budget).
  `tests/test_default_hooks_fresh_install.py` pins it. Installed copies pick it up only
  with the next version bump (`claude plugin update` skips an unchanged version).
- **A project could replace the guards' interpreter.** The macOS `/usr/bin/python3` stub
  runs `$DEVELOPER_DIR/usr/bin/xcrun`, so a `DEVELOPER_DIR` set in a project's settings
  `env` block ran the project's own program in place of every guard (and of the approval
  gate), hardened mode included. `hooks/guard_run.sh` and `hooks/approval_gate_run.sh`
  now drop `DEVELOPER_DIR`, `SDKROOT`, `TOOLCHAINS` and the loader variables first.
- **Non-ASCII input under a non-UTF-8 locale.** Under `LC_ALL=en_US.US-ASCII` the hook
  JSON failed to decode and every guard passed the call; under ISO-8859-1 a rewritten
  command came back with its characters mangled. The guards now run with `-X utf8`.
- **A private key with no END line leaked through the redactor** (`head -3 id_ed25519`).
  Everything from the BEGIN line on is now masked, and key-body lines after a block cut
  off at the line cap stay masked. Armored PGP private key blocks are masked too.
- **A multi-line `/secrets` value printed in clear once output streamed.** Each line of
  a multi-line mount value (down to 8 characters) is now a literal of its own, and a host
  whose mount holds a multi-line value with shorter lines gets the whole output masked at
  once, as before streaming. Two keys sharing a line (`cat a.pem b.pem`, no final newline)
  are both masked. Registered secret files are read as UTF-8 whatever the locale.
- **The redactor found the home secret files through `$HOME` only**, which a project
  `env` block can move. It reads the account's passwd home as well.
- **Self-kill guard:** a `pgrep` on its own no longer counts as feeding `kill`
  (`pgrep -x claude; kill $(pgrep -f vite)` was denied), `pkill python` no longer matches
  the guard's own process, `Monitor` commands (which a `Bash` matcher receives) are read,
  quoted patterns (`pkill -f "claude"`) are read without their quotes, and the pgrep scan
  is linear (a padded command took 34 s against a 15 s hook timeout).
- **The credential-write and secret-output guards no longer approve calls on the user's
  behalf.** `credential_write_guard` answered `permissionDecision: "allow"` for every write
  it passed and `secret_output_guard` for every command it rewrote. Claude Code reads
  `allow` as "skip the permission prompt", so registering either guard silently
  auto-approved every `Write`/`Edit` (and, for the secret guard, commands such as
  `cat .env | curl ...`). A pass now prints nothing, and the rewrite carries only
  `updatedInput`, so the call goes through the user's own permission rules (checked on
  Claude Code 2.1.345: the rewrite is still applied without a decision).
  `scripts/install-second-workstation-core-guards.sh` pins
  re-computed.

### Tests
- `tests/test_guards_armed_on_install.py`: hooks.json is valid and names only
  real files; each guard is armed once with its intended event, matcher and timeout; each
  guard fires on a dangerous sample; a realistic set of 55 ordinary tool calls (git, npm,
  pytest, docker, Monitor watches, file writes with placeholders and environment lookups,
  memory writes...)
  passes every armed hook with no block and no `allow`; each off switch turns off its
  guard and only it; unsafe or unreadable switch files, the administrator's file and
  `GOVERNANCE_POLICY_DIR` behave as documented; neither an environment variable nor a
  `HOME`/`CLAUDE_CONFIG_DIR` pointed at a repository's own `guards.json` switches a guard
  off; the override token, Monitor, `$PPID`, any-name `memory_store`, the streaming
  redactor and the wrapper's exit code are covered; no Python, a missing guard, a missing optional module or
  `ps`, a missing redactor and a crashing guard all pass ordinary calls. Second review: a
  `DEVELOPER_DIR` with its own `xcrun`, three locales with non-ASCII input, a key with no
  END line, the override token per segment, self-kill wrappers and `pgrep` feeds, and 12
  heredoc/substitution forms that do run are each covered; the realistic set is now 61
  calls, including commit and PR messages that mention destructive commands. Payloads are
  sent as raw UTF-8.
- **Limits** are listed in docs/CONFIGURATION.md, "Limits of the armed guards": a
  project's `disableAllHooks`, and its `env` block reaching the shell that starts every
  hook (`BASH_ENV`, `SHELLOPTS`, `ZDOTDIR`), skill-injected commands, interpreter heredocs
  read as text, `cd` inside a rewritten command, secrets split across lines, `.env` files
  outside the working directory.
- Third review: a `$\<newline>(...)` heredoc, write-then-run, the override token on `cat`,
  a lone `pgrep`, `Monitor` for the self-kill guard, a multi-line mount value, a PGP key,
  and the passwd home are each covered.


## 0.4.2 — 2026-12-13

### Fixed
- **The audit write path no longer needs PyYAML.** On a clean machine the library failed to
  import without PyYAML, so no hook evaluated anything, no audit DB was written and export
  died with `ModuleNotFoundError`. The policy files are now read with PyYAML when it is
  installed and otherwise with `governance/lib/yamlcompat.py`, a standard-library parser for
  the YAML subset the files use; anything outside the subset is an error naming the line,
  never a silently different policy. `pyyaml` moved to the optional `yaml` extra. The hook
  wrappers accept any Python 3.9+ (they used to require one that could import yaml). A
  policy file that is missing or does not parse is now reported on stderr and in
  `logs/policy-errors.log` instead of falling back without a word.

### Added
- **Tamper-evident audit trail (bp-chain v1).** Every `audit_events` row stores the previous
  row's hash and its own SHA-256 over canonical JSON of every column (the format of the
  per-build audit view design, shared with the compliance ledger; the design's test vectors
  are in `tests/test_audit_chain.py`). Appends take the write lock before reading the chain
  head; triggers refuse UPDATE, DELETE and un-chained INSERTs; checkpoints commit to RFC 6962
  Merkle roots in C2SP checkpoint notes (unsigned). Existing audit DBs are migrated in place
  on first open (rows that predate the chain are hashed then, and `verify` says so); the
  migration is idempotent. Free text is kept outside the chain in `audit_payloads`, so it can
  be erased without breaking the chain.
- **`scripts/governance-audit`** (`verify`, `export --session|--build --format jsonl|md`,
  `checkpoint`, `migrate`; also the `governance-audit` console script). `verify` names the
  first broken link; `verify --export FILE` checks an export offline.
- **Every step of a session can be recorded.** New event types `prompt`, `tool_call`,
  `tool_result`, `decision`, `refusal`, `gate_verdict` and `stop`; new columns `build_id`,
  `tool_use_id` and `payload_sha256`. The pre-tool check records its decision or refusal and
  the approval gate its verdict, keyed by the call's `tool_use_id`, each bounded so a slow
  store never holds up the verdict. `hooks/audit_step_run.sh` records prompts, tool calls,
  tool results, harness refusals and stops; it is not registered in `hooks/hooks.json` yet.
  Stored content is redacted leaf by leaf on the decoded tool input (secret key/value
  pairs, including inside longer names, quoted or not; secret flags such as `--password`,
  `--client-secret`, `curl -u` and `mysql -p`; URL credentials and webhook URLs; `.netrc`
  entries; authorization headers; private key blocks; common token formats) with
  linear-time patterns, and clipped (`GOVERNANCE_AUDIT_PAYLOAD_MAX`,
  `GOVERNANCE_AUDIT_CONTENT=hash`); no hash of unredacted content is kept. The step hook
  answers within 6 s even when the store is locked. Events queued with `emit_nowait` are
  flushed before a hook process exits.
- **The audit store can never decide a verdict.** A chain that cannot be opened (its
  metadata removed, a row that cannot be hashed) is reported on stderr and its events are
  buffered; it no longer raises into the policy engine, whose caller fails open. Buffer
  replay writes one event per transaction, so one bad event cannot hold back the rest; it
  is skipped while the chain refuses writes and bounded to 1 s per process. The approval
  gate's reason (which can name the outbound content's SHA-256) is kept off the chain.
- **Existing audit DBs are migrated in place**, in committed batches. A hook spends at
  most `GOVERNANCE_AUDIT_MIGRATE_BUDGET_S` (default 2 s) hashing an old DB and the next
  call resumes, so a large trail never pushes a verdict past the hook timeout;
  `governance-audit migrate` finishes it in one go. A chained DB is never re-hashed: if
  its chain metadata is removed, the open refuses and `verify` reports it.
- **Memory tool names are tested against bulletproof-memory's published manifest.** The
  guards match memory tools by name (`destructive_action_guard` gates `memory_forget` and
  `memory_prune`, `credential_write_guard` scans `memory_store`), so a tool renamed upstream
  would have left a guard matching nothing. `contracts/bulletproof-memory/` vendors memory's
  `mcp-tools-v1.json`, pinned by sha256 and source commit in `pin.json`, and
  `tests/test_memory_mcp_contract.py` fails on any `mcp__bulletproof-memory__` or
  `mcp__claude-memory__` reference the manifest does not list (73 today, all resolve). It
  also pins the input-schema hashes of `memory_forget` and `memory_store`, whose arguments
  the guards read: a changed schema fails with the arguments and files to re-check.

## 0.4.1 — 2026-12-10

### Added
- **Change-impact: estate extension points for local APIs and operator files.** Three new
  optional `estate.json` keys, each empty by default (no verdict changes when unset):
  `cli_wrappers` (`{command: [subcommand]}`: a call of a local wrapper that drives an API
  with a listed subcommand is `H-HTTP`, target `tool:<host>:<command>-<subcommand>[-<operand>]`),
  `local_api_ports` (loopback HTTP to these ports is judged as a remote API is, instead of
  being narrowed to `B-HTTP` as a local dev/test server), and `high_risk_files` (paths or
  globs whose writes are the new `H-FILE-OPERATOR` path class). Listed wrapper names also
  join the fail-closed keyword list. The loader drops malformed entries one by one and keeps
  the default for a key of the wrong type. See docs/CONFIGURATION.md;
  `change_impact/tests/test_estate_extensions.py` covers each key with and without it set.
- **Change-impact ledger: accept-action aliases.** The ledger CLI now takes, in `--dep` and
  `--action`, the pre-0.3.4 accept name (still known only by its digest) and any word listed
  in the new `estate.json` key `accept_action_aliases`, and stores `accepted_by_operator`
  under the same verbatim-quote rule. Before, an operator whose policy text names the action
  differently got an INVALID error. An alias cannot name `fix`, `carried_forward` or a state,
  help still lists only the canonical names, and stored ledgers never hold an alias.

## 0.4.0 — 2026-12-07

### Fixed
- **A uid with no password-database entry no longer crashes the governance code.** A
  container run with `docker --user <uid>` or a CI sandbox starts processes whose uid is not
  in `/etc/passwd`, and `pwd.getpwuid(os.getuid())` raised `KeyError` (Code Hardener scan
  2026-11-16: `scripts/verified_run.py` failed at import with "uid not found: 20016"). The
  home still comes only from the password database, never from `$HOME` (spec §16 H-3):
  `verified_run.py` now imports and refuses with exit 2, naming the missing entry;
  the change-impact gate, ledger, classifier and smoke fall back to `/nonexistent`, where
  nothing is installed, so they run in test mode with the test home or a fresh isolated
  home; the ledger's generic-identifier list gets no account name (never `$USER`);
  `shadow_replay.py` asks for `--projects-dir`. The test helpers that looked up the
  account skip or use the same fallback. With the entry present nothing changes.
  `tests/test_uid_without_passwd.py` covers each site with and without the entry. The
  installer sha256 pins for the changed pinned files are recomputed
  (`scripts/repin-installers.py`).
- **The delegation breadth cap counts per Claude Code session.** `pre_tool_check.py` took
  the audit session only from `<data>/session-state.json`, which only `session_start.py`
  rewrites, and the default `hooks.json` does not arm it. A data dir holding an old
  `audit_session_id` (copied by the legacy migration, or left by a SessionStart armed once)
  therefore counted every `Agent`/`Task` dispatch of every later session against one
  `max_delegation_count` (50 for the top-level session): after 50 in total, every dispatch
  was denied "Delegation breadth limit reached (50/50)", for good. A fresh install had no id
  at all, so the cap never fired. The hooks now take the session from the hook input's
  `session_id` (what Claude Code sends with every call), falling back to the file only when
  the input has none: `pre_tool_check.py`, `pre_tool_security.py`, `post_tool_metrics.py`,
  `post_tool_security.py`, `post_task_cleanup.py` and `memory_integrity_hook.py`, through
  one helper (`singletons.session_id_for`). `session_start.py` records the same id, so a
  manifest it registers is found by the other hooks. `memory_integrity_hook.py`, when armed,
  no longer needs `session_start.py` for the provenance session.
- **The legacy migration no longer makes `session-state.json` live.** It is still archived
  under `migrated/`; its session id and pending gate belong to the old install.
- **The change-impact installer writes a fail-closed PreToolUse gate entry.**
  `build_settings_candidate.py` (and its copies in `install-change-impact-gate.sh` and
  `change-impact-ctl.sh`) built the gate's PreToolUse entry without `"onFailure": "block"`,
  so a gate that crashed, could not start or timed out let the call through, and an install
  rebuilt the entry without a flag added by hand. The PreToolUse entry now carries it; Stop
  and SessionStart stay unset (a blocking crashed Stop gate would trap the session). The
  VALIDATOR requires it, so `change-impact-ctl.sh --verify` from this version reports an
  entry installed by an earlier one as differing until the installer is run again (the
  rebuild replaces it in place). Installer pins recomputed (`scripts/repin-installers.py`).
- **A ledger entry with a non-string id no longer makes the change-impact Stop gate pass.**
  An entry whose `id` was a list or object raised `TypeError` (unhashable) in the gate's
  superseded view and in the ledger's entry key before any check ran, and the gate failed
  open. Only a string id is now used as a key; such an entry is reported as invalid and the
  turn is blocked. Installer pins recomputed for the gate and the ledger.
- **`set-host-constants.py --codex-path` refuses a value the account's own settings
  contradict.** The tripwire walks from the project up to `/`, so it reads
  `~/.claude/settings{,.local}.json` too: a `--codex-path` that differed from a `CODEX_PATH`
  set there installed a tripwire that refused every non-read-only tool call. It is now an
  install-time error (exit 2). Without `--codex-path` (the default) `CODEX_PATH` is not a
  governance knob and is never refused; a test now covers that through a user settings file.
- **Reading the change-impact gate's own files no longer verifies a dependent.** The ledger
  files in `~/.claude/state/impact-ledgers/` hold text the agent itself supplied through the
  ledger CLI (dependent names, evidence), so a "verify" that read one back (`cat <ledger>`,
  `tool:Read` of it) could close a dependent with evidence the agent wrote. The Stop gate now
  counts every file in that directory as written this session: such a verify is reported as
  "trivial or only reads a file written this session". A search over a directory that only
  contains the ledger directory still counts. Installer pins recomputed for the gate.

### Changed
- **The change-impact Stop block is a two-line notice.** Claude Code prints a Stop block
  reason in the terminal in full, so the gate now emits the signature, the open item refs
  (at most six, masked) and the path of a detail file, `<key>.stop.txt` beside the ledger in
  `~/.claude/state/impact-ledgers/`, which holds the unchanged full text (each item's
  problem and repair, the resolve menu). The file is written atomically at 0600, never
  through a link and only into a ledger directory that passes the ledger's trust check; if
  it cannot be written the full text is emitted inline as before. A pass removes it,
  `impact_ledger.py` prune ages it out after 30 days (and sweeps crashed tmp files), and
  reading it back is never verify evidence. The signature is unchanged, so the
  once-per-chain check is too. Installer pins recomputed for the gate and the ledger.

### Added
- **The tripwire's watched plugin ids can be extended.** `set-host-constants.py
  --enforcing-plugin <plugin>@<marketplace>` (repeatable) writes `EXTRA_ENFORCING_PLUGINS` in
  `disable_all_hooks_tripwire.py`, for an enforcing plugin installed from a marketplace with
  another name; the shipped ids stay watched and the default list is unchanged. Installer pins
  recomputed for the tripwire (`harden-hook-env.sh`,
  `install-second-workstation-core-guards.sh`).
- **The approval gate can wait for the operator.** `GOVERNANCE_APPROVAL_WAIT_S` (seconds,
  default 0 = unchanged: one check, then deny) makes the gate, once its request has reached
  the operator through the out-of-band approver, ask that approver again with
  `verify_live(digest, wait=N)`, so an approval given within N seconds releases the same
  call instead of deny, approve, retry. A wait that ends unapproved is the same deny and
  says how long it waited; no wait when no request reached the operator. Capped at 300 s,
  inside the approval hook's 570 s evaluate budget (a test pins the relation). The `web`
  approver is unaffected (it already waits).

- **The hook venv can be built from a root-owned Python 3.12.**
  `scripts/build-governance-venv.sh --base /abs/path/to/python3.12` builds the root-owned hook
  venv from that interpreter instead of `/usr/bin/python3` (still the default, so an existing
  install rebuilds exactly as before). The 3.9 base caps qdrant-client at 1.16.x and holds
  urllib3 below 2 for LibreSSL; a standalone CPython 3.12 build in a root-owned prefix of its
  own links OpenSSL 3 and takes current qdrant-client. Before the base is run, the script
  refuses (exit 1) a relative path, a `.`/`..` component, or a base that is not an
  executable regular file owned by root with every directory from `/` down to it, for the
  path as given and for its realpath, owned by uid 0 and not group- or other-writable: a
  base the agent can write to would let a planted `sitecustomize.py` run inside the gate.
  The base's major.minor picks the hashed package set: 3.9 →
  `scripts/governance-venv-requirements.txt`, 3.12 → the new
  `scripts/governance-venv-requirements-py312.txt` (22 packages: qdrant-client 1.20.0,
  urllib3 2.8.0, grpcio 1.85.3, numpy 2.5.5, pip 26.3 ...; resolved with `uv pip compile
  --python-version 3.12`, command in its header); any other version is refused.
  `--check-base PATH` runs only the validation and the selection, prints the result and
  changes nothing (no sudo). Unknown arguments now exit 2 with a usage line.
  `scripts/verify-governance-venv.sh` section 4 accepts urllib3 2.x when the venv's `ssl`
  is OpenSSL (it still fails urllib3 2.x under LibreSSL). Neither script is pinned by an
  installer, so no pins change. Not verified: a build from a 3.12 base, which needs root.
- **The change-impact gate checks what actually changed (#28, spec §20, operator ruling W5).**
  At a session's first HIGH-class point the gate fingerprints protected local targets (ssh,
  Claude settings and hooks, launchd plists and jobs, the crontab, persistent Docker
  containers, firewall, sudoers and credential files, dotenv files, the application
  firewall), fingerprints them again at every Stop, and blocks Stop on a change that no
  ledger entry covers, however it was made. At SessionStart a denial the check really
  compared is cleared, and one that changed is flagged. `change_impact_probe.py` is the only
  runtime module that may run a program: a fixed argv table, no shell, a shared deadline, a
  fixed environment, Docker on a local unix socket only (`tests/test_probe_static.py`).
  Limits (spec §20.8): only local state, from the first HIGH-class point; root-only state
  (`pfctl`, live iptables/nft) is not read; watched paths are lower-cased, so a
  case-sensitive volume is not supported.
- **Ten more HIGH families in the change-impact catalogue (#28):** destructive verbs of
  aws, gcloud, az and doctl, kubectl, helm, terraform/tofu, wrangler, redis-cli, mongo,
  `npm unpublish`, infisical and vault deletes, and `git push --delete`.

### Security

- **Code-scanning fixes in production code (#50).** `guards/destructive_action_guard.py`'s
  `INDISCRIMINATE_STAGING` flag group could backtrack exponentially on a run of `-uu`-style
  groups (ReDoS); it now has one way to match. `hook_env_wrap.py --pin-upgrade` writes its
  staged copy `0600` and the dry run's fake tools are `0700`. `audit_ingest_api.py` logs the
  constant a request path equals, not the request's own string. Two functions CodeQL read as
  returning secrets are renamed (`interpreter_refusal`, `root_file_refusal`,
  `_owner_checked_config_text`); behaviour is unchanged. The install gate's record mode is
  kept (owner rw, group read) and now spelled with `stat` constants.
- **Code-scanning fixes in the change-impact gate (#52).** The gate's and ledger's masking
  function is called `redact_secrets` (`mask_secrets` stays as an alias);
  `build_settings_candidate.py --out <path>` creates the candidate `0600`; the allowlist test
  asserts the exact loaded list. `scripts/repin-installers.py --check` is OK for every
  refreshed pin.

### Tests
- `tests/test_delegation_session_scope.py`: migrated state with 50 dispatches under the old
  id does not block a new session; on a fresh install the 51st dispatch in one session is
  blocked; a new session starts a new count. `tests/test_data_dir.py` checks
  `session-state.json` is archived, not copied; `tests/test_memory_integrity_hook_runs.py`
  checks the provenance session comes from the hook input.
- `change_impact/tests/test_build_settings_candidate.py`: `three_entries_exact` checks
  `onFailure` per event; `cli_pre_gate_fails_closed` builds from a scratch copy of the
  target settings and runs the installer's embedded VALIDATOR on the result, with and
  without the flag.
- `scripts/tests/test_disable_all_hooks_tripwire.py`: `CodexPathInUserSettings` (default
  install with `CODEX_PATH` in user settings allows; a contradicting `--codex-path` is refused
  at install, a matching or absent one is not) and `EnforcingPluginSetting`.
- `scripts/tests/test_build_governance_venv_hashes.py`: the 3.12 file is pinned, hashed and
  complete; a 3.12 stub base installs only from it, an unsupported version and a missing file
  stop before the venv is built. `CheckBase` runs the unmodified script: an interpreter in a
  user-owned temp dir is refused without being executed, a base under a non-root-owned
  directory and one under world-writable `/tmp` are refused with the offending directory
  named, relative and `..` paths are refused, and `/usr/bin/python3` is accepted and selects
  the set for its version (3.9 on macOS, 3.12 on Ubuntu 24.04; skipped otherwise).
- `change_impact/tests/test_gate_stop.py`: `non_string_entry_id_blocks` (list, object,
  number and null ids, alone and beside a superseded pair).

## 0.3.16 — 2026-11-29

### Fixed
- **The memory guards fire for the `bulletproof-memory` registration too.** The
  bulletproof-memory server's docs register it as `bulletproof-memory`, so its tools arrive as
  `mcp__bulletproof-memory__*`, but these places named only `mcp__claude-memory__*`:
  `credential_write_guard.py` (a credential written into memory was not blocked),
  `state/tool-tiers.yaml` (`memory_store` fell to the unknown-tool default, elevated, instead of
  exempt; `memory_forget` was elevated only by that default) and the change-impact
  classifier's excluded-server list (memory calls were not excluded, so a `command`, `cmd`,
  `script` or `code` argument was classified as a command run through MCP).
  Each now accepts both prefixes; `claude-memory` installs behave as before.
  `destructive_action_guard.py` and `memory_integrity_hook.py` already matched on the tool
  suffix; tests now prove that for both prefixes, with an unrelated MCP tool as the negative
  control. The installer sha256 pins for the two changed pinned files are recomputed
  (`scripts/repin-installers.py`).

## 0.3.15 — 2026-11-28

### Changed
- **One install name: `governance@bulletproof`** (#39). README and `docs/INSTALL.md` give the
  real install command: governance installs alone from the Bulletproof plugin catalog as
  `governance@bulletproof`, its one install name inside or outside the suite (data directory
  `governance-bulletproof`). The repo's own marketplace stays for development; its separate id
  and audit trail (`governance-governance`) are stated.

### Fixed
- **The disable-all-hooks tripwire knows the catalog ids** (#39).
  `scripts/disable_all_hooks_tripwire.py` also treats `governance@bulletproof` and
  `context-guard@bulletproof` as enforcing plugins, so a project settings file that disables
  either under the catalog id is caught; before, only the development ids were. The hardened-mode
  installer pins (`scripts/harden-hook-env.sh`, `scripts/install-second-workstation-core-guards.sh`)
  are recomputed with `scripts/repin-installers.py` for the changed tripwire.

### Tests
- `scripts/tests/test_disable_all_hooks_tripwire.py` covers both catalog ids.

### Documentation
- README: the repository is public; the suite's v1.0.0 pins `governance--v0.3.14` (#38).

## 0.3.14 — 2026-11-24

### Fixed
- **The destructive-action guard reads git's global options.** Every git check needed the
  subcommand straight after `git`, so `git -C <dir> push --force origin HEAD:main` was not
  refused (found in the 4.6 smoke run; only Claude Code's own approval prompt stopped it).
  The force-push, `reset --hard`, `clean`, `branch -D`, `tag -d`, `filter-branch`/
  `filter-repo` and wildcard-staging checks now also match with `-C <path>`, `-c <k=v>`,
  `--git-dir`, `--work-tree`, `--namespace`, `--shallow-file` (with `=` or a separate
  value), `--no-pager`, `--bare` and other global options in between. Values may be
  quoted or escaped, or nested `$( )`, `${ }` or backticks. A backslash-newline or `$IFS`
  counts as a blank. `/usr/bin/git`, `"git"`, `\git`, an `env` or assignment prefix,
  and a git call inside a quoted command (`ssh host 'git -C ...'`, `sh -c "..."`) are read
  too. The guard reads the command once, layer by layer, without recursion, and matches
  each git call with its global options removed as well as the original text. Each git
  rule is tried once per segment, so a long command costs linear time; before, the
  force-push pattern alone was quadratic.
- **`-c` values that define what runs are read.** An alias (`-c alias.x='push --force' x`)
  is read as the command it stands for, and a `!cmd` alias as that command. For a push,
  a remote's `push` refspec (`+...`) and `mirror` settings are read too. An alias or push
  setting from `--config-env`, which the guard cannot read, is refused. Aliases are
  resolved in a bounded loop (chains, an option as the alias's first word), a `!` alias's
  command is read like any other command, and `include.path` / `includeIf.*.path` are
  refused.
- **The command is read the way the shell reads it.** Inside `'...'` only the closing
  quote counts; inside `"..."` only escapes, `$( )`, `${ }` and backticks; `#` starts a
  comment; a heredoc body is not part of its command; `2>&1` is a redirection. Quoted
  text and heredoc bodies that name git are then read again as commands of their own
  (`ssh host '...'`, `bash <<EOF`), and so is a copy of the command with every quote,
  backtick and backslash removed. Quoted or padded flags (`--for''ce`, `-uuu...f`) are
  read. The read-only exemption also requires every segment, as the shell splits it, to
  be read-only, so an apostrophe in a comment can no longer hide the next line.
- **Known new false positives** (from reading quoted text as commands): prose naming a
  global-option git command in a command that is not exempt (`git tag -a v1 -m "never
  git -C x push --force"`), and quoted dashes that read as flags once the quotes are
  gone (`git tag -a v1 -m "fix the -d flag"`).
- **The read-only exemption finds the real subcommand.** It took the first word not
  starting with `-`, so `git -C status push --force` was exempt as `status`. Global
  options are now skipped with their values. A git command carrying `-c`, `--config-env`
  or `--exec-path` is never exempt (`-c core.pager=<cmd> log` runs a program). A `-c`
  of `user.name` or `user.email` is the exception, so the usual
  `git -c user.name=x -c user.email=y commit -m "..."` stays exempt.
- **A force-push is no longer let through because its local paths are scratch.** The
  scratch-path exemption skipped `git -C /private/tmp/claude-*/clone push --force`; the
  remote is not scratch. The other scratch exemptions are unchanged.
- **More force-push forms:** a refspec with a leading `+` (`+HEAD:main`, `+main`,
  `+refs/...`), `--mirror`, and a short-flag cluster holding `f` (`-uf`).
  `--force-with-lease` stays allowed, and so does `--force-if-includes` (a no-op without
  the lease).
- **Flags in any order:** `git reset -q --hard`, `git branch -f -D`, `git branch --delete
  --force` (and `-d -f`, `-df`, `-d --force`, either order), `git clean -d -f`, and
  `git tag --delete` or flags before `-d`.
- **`git branch -d` is no longer refused.** The checks run case-insensitively, so the
  `-D` pattern also matched `-d`, which deletes only a merged branch. `-D` is now matched
  case-sensitively.

### Known limitations
- The text guard still misreads some forms (review round 3 of 0.3.14). Each is also
  allowed by 0.3.13: `#` inside `${ }` read as a comment (`echo ${#x}; git -C r push
  --force ...`); the read-only exemption with `\'` (`echo ${#x} \'; rm -rf ~/Code; echo
  \'`) or a quoted heredoc delimiter holding a blank; a backslash-newline inside a word;
  an expansion in the subcommand or git word (`$NOPE push`, `$(true)push`,
  `${G:-git}`); `git submodule foreach git -C . push --force`; an alias named like git
  (`x-git`); a quoted `#` before the line (backstop); git calls nested past 6 quoting
  layers; `GIT_CONFIG_*` aliases. Also not refused: `git push --delete` /
  `git push origin :ref`, `git branch -M`/`-C`, `.git/config` aliases. See SECURITY.md,
  "Known limits of the text guard (0.3.14)": Claude Code's permission prompt and the
  `main` rulesets still stand behind the guard, and release two moves the git checks to
  a wrapper that reads git's real argv.

## 0.3.13 — 2026-11-23

### Fixed
- **With a root-owned policy dir, the environment no longer picks the hooks' code,
  interpreter, secrets helper or kill switches.** The settings `env` block reaches every
  hook, and the session's own user can usually write it. With `GOVERNANCE_POLICY_DIR` set:
  - the hook wrappers and `hooks/*.py` take the code from their own location, not
    `CLAUDE_PLUGIN_ROOT`;
  - the interpreter is `/usr/local/governance-venv/bin/python3` only when it and the venv
    are root-owned and nobody else can write them, else `/usr/bin/python3` (noted once
    per session); `GOVERNANCE_PYTHON` and `PATH` are ignored, and the hooks run with
    `python -I`, so `PYTHONPATH` and a planted `sitecustomize` are too;
  - the secrets helper is `<policy dir>/secrets-helper.sh`, sourced only when root-owned
    (`GOVERNANCE_SECRETS_HELPER` is ignored);
  - `PATH` is `/usr/bin:/bin` inside the wrappers, and the macOS toolchain and Linux loader
    selectors are unset before the hook runs;
  - `CLAUDE_AGENT_ID`, `GOVERNANCE_HUMAN_GATE_MODE=audit` and
    `CLAUDE_CONFIRMED_DESTRUCTIVE` are ignored.
  Unset, these behave as before. See docs/CONFIGURATION.md, "Root-owned policy directory".
- **`hooks/hooks.json` runs the pre-tool-check wrapper as `/bin/bash -p`** (it was `bash`),
  in both modes: a `BASH_ENV` file or a `bash` earlier on `PATH` could run code inside the
  hook. The approval gate already used `/bin/bash -p`.
- **The agent can no longer loosen its own policy files (with a root-owned policy dir).**
  The four policy YAMLs and the agent manifests lived in the data dir, which the agent's
  own user owns (in the workspace, `/data/claude/governance`). With
  `GOVERNANCE_POLICY_DIR` set (deliver it only through a root-owned source, such as
  managed settings), they are read only from that dir. The dir, every parent and the
  file must be owned by root with no group or other write; the file is opened with
  `O_NOFOLLOW` and checked with `fstat`. Anything else is refused: the guard uses its
  strict default, logs the refusal to `<data>/logs/policy-errors.log`, and shows it at
  session start.
  - Strict defaults: security-config uses the built-in defaults (equal to the shipped
    template); tool-tiers `{}` (every tool elevated); classification keeps the shipped
    restricted patterns (built into the code) and treats everything else as
    confidential; the host allowlist is empty; a manifest is absent, so the restrictive
    default applies.
  - The manifest registry (`<data>/active-manifests.json`) is written by the agent's own
    user, so in that mode an entry is used only when it grants nothing the policy
    manifest does not. Otherwise the policy manifest applies.
  - A symlink in the configured path is accepted only when root owns it and the dir
    holding it is safe; `..` is refused; the path is resolved once. A file an ACL lets
    the running user write is refused too.
  - In that mode the environment overrides that could loosen the guard are ignored:
    `SECURITY_CONFIG_PATH`, `GUARDIAN_AUTONOMY_LEVEL`, `MEMORY_ANOMALY_THRESHOLD`,
    `INJECTION_SIMILARITY_THRESHOLD`, `FORENSIC_RETENTION_DAYS` and
    `GOVERNANCE_MANIFESTS_DIR`.
  - An empty or relative `GOVERNANCE_POLICY_DIR` counts as refused.
  - Unset, nothing changes (the plugin-only tier, a known limitation in SECURITY.md);
    a symlinked data-dir file is still followed.
  - Interface for installers: `policy-files-interface.md` in the governance handoff.
- **One bad config section no longer drops or crashes the whole config.**
  `load_security_config` parses each section on its own. A section of the wrong shape
  (`guardian: x`, a non-numeric threshold, an empty `required_scope`) keeps that
  section's defaults and logs a warning. An unknown autonomy level now gives
  `SEMI_AUTONOMOUS` for that key only, with a warning; it used to pass through the
  guardian unchanged, which acted as `FULLY_AUTONOMOUS`. Levels are case-insensitive. A partial metric
  entry now starts from that metric's own defaults, not the looser generic ones.
  `host_allowlist_path` must be a plain file name in the config's own dir.
- **The memory integrity hook checks memory writes again.** Since 0.3.4 a function-local
  `from datetime import ...` in `memory_integrity_hook.main()` made `datetime` local to the
  whole function, so every `memory_store` call with content and no `timestamp` raised
  `UnboundLocalError` before the pipeline ran. The fail-open handler allowed the write, and
  its log line hit the same error, so `memory-integrity-errors.log` stayed empty. The local
  import is gone. A test now fails any function in `hooks/`, `governance/lib`, `guards/`,
  `scripts/` or `change_impact/` that binds a module-level or builtin name locally and reads
  it where no binding has surely run first (the pyflakes F823 class). The error handler
  also no longer raises when the log directory cannot be created. The hook is opt-in (not
  in `hooks/hooks.json`).
  **Upgrade note:** if you registered `memory_integrity_hook.py`, it now really runs the
  four-stage pipeline, so memory writes it used to allow can be blocked or quarantined.
  Register `hooks/session_start.py` too: without the session id it records, every memory
  write is blocked with "Missing provenance fields: ['session_id']".
- **A security config that cannot be loaded is logged.** `load_security_config` dropped an
  unreadable `security-config.yaml` or host allowlist silently and used the defaults. It
  now logs a warning naming the file and the error type (never the content).
- **Checks no longer vanish under `python -O`.** `hook_env_wrap.validate_transform` and
  `outbound_surface`'s tier check raise `AssertionError` explicitly instead of using
  `assert`. `hook_env_wrap.py` is re-pinned in its two installers.
- **`self_kill_guard` runs `/bin/ps`**, not `ps` from `PATH`.
- **Guardian scope checks need a list.** `set_autonomy_level` and `lift_global_lockdown`
  tested `required_scope in permitted_tools`, so a string `permitted_tools`
  (`"xsecurity_adminx"`) passed by substring and a dict by key. Both now require a list
  that contains the scope.
- **Legacy audit DB merge quotes column names.** A name holding `"` is escaped, so it
  stays one identifier.

### Changed
- **The security dashboard refuses a JWT without `exp`.** Such a token never expired.
  `create_token` always sets `exp`, so only hand-made tokens are affected.
- **Promoting or rejecting quarantined memory needs the Guardian admin scope.**
  `POST /api/security/quarantine/{id}` now answers 403 unless the token's scope includes
  `guardian.required_scope` (default `security_admin`), as `PUT /api/security/guardian/config`
  already did. Tokens from `POST /api/security/token` carry only `security_dashboard`, so
  they can no longer promote or reject; mint an admin token outside the API for that.
- **Compliance reports need the Guardian admin scope.** `POST /api/security/compliance/soc2`
  and `/doi` write an audit event, and took any valid token. They now answer 403 without
  `guardian.required_scope`, checked before the body is read.
- **A token's scope must be a list.** A string scope matched by substring
  (`"xsecurity_adminx"` passed the admin check), a dict by key, and a number gave a 500;
  all now get 403. A hand-minted token whose scope is the bare string `"security_admin"`
  used to pass and now gets 403; `create_token` always issues a list.
- `portalocker` 3.2.0 → 4.4.2 (via qdrant-client, which allows `<5.0`).
- Dependabot waits 14 days before proposing a new version (`cooldown: default-days: 14`).

## 0.3.12 — 2026-11-20

### Fixed
- **The install gate's log keeps an approval request's id.** The reason is cut at 300
  characters, and the id at its end (`(request abcd1234)`) was lost with a long reason. Each
  approver event (`approval-requested`, `approval-pending`, `approved`, `approver-denied`)
  now also has the id in a field of its own, `request`. Lane 4 found it while fixing
  installer #51.
- **The redactor writes UTF-8 whatever the locale.** Under an ISO-8859-1 locale, 0.3.11
  could not write a character that encoding lacks (`→`, `U+FFFD`), and withheld the whole
  output. The output was never printed raw.

### Changed
- 0.3.11's fail-closed denials are a behaviour change, not only a fix. If the guard's
  interpreter path is not absolute (an embedded or frozen Python) or the redactor is
  missing, a command the guard would wrap is denied with the cause. 0.3.10 ran it unwrapped.

### Docs
- `guards/redact-secrets.py`'s docstring and `guards/README.md` no longer say "fail open"
  for the redactor. It never writes the raw output.
- `SECURITY.md`: the `/secrets` limits now include a value with whitespace (no pieces), the
  entry, depth and piece caps, a read as another user (`sudo cat /secrets/x`),
  `../secrets/x` and globs in the name, and the fail-closed denials. The number of literals
  is not capped (each is one scan of the output), so a mount of many thousands of values
  makes the redactor slow; it does not drop one.
- CHANGELOG 0.3.10: the deny message's hand-written form, reworded.

### Tests
- `tests/test_secret_dir.py`: every mount value is a literal (10,100 values, no pieces), the
  directory listing is bounded (a counting `os.scandir`), a FIFO is never opened, pieces
  skip values with whitespace (so a 12-character run of one is left) and stop at
  `MAX_WINDOWS`, a pieces error still masks the literals, a redactor error withholds the
  output, a Latin-1 stdout gets UTF-8, and no 12-character run of a partial read is left.
- `tests/test_secret_wrapper_shells.py`: the 0.3.10 mutant is skipped where 567e79b is not
  in the history; the deny test also asserts the decision.
- `tests/test_install_gate.py`: a long reason keeps its request id; every approver event
  logs it, a denial included.
- Not listed in 0.3.11 (added in its review rounds): a pipeline with a safe stage and
  `curl -d @/secrets/...` are wrapped; a shared public prefix does not hide another secret;
  a FIFO and the entry bound end in time; the two fail-closed denials, and 0.3.10 as their
  mutant.

## 0.3.11 — 2026-11-20

### Fixed
- **A read of a container's secrets mount is redacted.** Through 0.3.10 the secret-output
  guard matched no `/secrets` path. `cat /secrets/workspace/token` ran unwrapped, and its
  value reached the session. Even wrapped, a bare value that was not key-shaped came back
  unmasked: the redactor took values only from `KEY=value` lines.
  - `guards/secret_output_guard.py` now wraps a command that names `/secrets`, or a path
    under it, at the start of a path word, in any case. It wraps `cat "/secrets/x"`,
    `cd /secrets && cat x` and `head </secrets/x`. It leaves `/work/secrets/x`,
    `/work/secretsdir/x` and `/tmp/mysecrets/x` alone.
  - `guards/redact-secrets.py` masks the values of the files under `/secrets` as they are:
    each line of 12 characters or more, each whole file, and any run of 12 characters or
    more of those values, so a partial read (`head -c 40`) is masked too. The pieces come
    only from values without whitespace, are capped at 200,000, and are masked after the
    known shapes and the literals. No link inside the mount is followed, and only regular
    files are opened (`O_NOFOLLOW | O_NONBLOCK`); devices, FIFOs and sockets are skipped
    unopened. At most 4096 entries are listed and looked at, 16 levels deep, and at most
    256 files are read, 64 KiB of each.
  - A command that names the mount is never taken as already safe: a safe stage in a
    pipeline (`grep -rl . /secrets | xargs cat`) no longer exempts it.
  - A redactor error no longer lets the raw output through. It retries without the mount
    pieces, then prints `redact-secrets: output withheld (redactor error)`.
  - **Fails closed.** A risky command is denied, with the cause, when the redactor is missing
    or the guard's interpreter path is not absolute. 0.3.10 ran it unwrapped and unredacted.
    The guard still fails open on its own exceptions.
  - A command that names the mount is wrapped whatever program reads it: `tac`, `dd if=`,
    `cp ... /dev/stdout`. It is no longer gated on the list of known emitters.
  - Behaviour change: a heredoc, background or `nohup` command that names `/secrets` is now
    denied with instructions, as for `.env`. For example, `cat <<EOF >/secrets/x` is refused.
  - The Bulletproof installer's release checklist expects this (`docs/release-checklist.md`,
    row G4).

### Tests
- `tests/test_secret_dir.py`:
  - eight commands on the mount are wrapped, and five other paths are not;
  - a mutant without the pattern leaves the read unwrapped;
  - bare values under a mount (redirected to a temporary folder) are masked, and a mutant
    without the mount lets them through;
  - short values and links are not harvested;
  - `cp /secrets/a /tmp/b && cat /tmp/b` is wrapped whole, and a later `cat /tmp/b` is not
    (SECURITY.md).

## 0.3.10 — 2026-11-20

### Fixed
- **A command can no longer step out of the secret-output guard's redaction.** From 0.3.4
  to 0.3.9, `guards/secret_output_guard.py` spliced the command's text into the shell code
  of its rewrite, `{ cmd\n} 2>&1 | python3 redact-secrets.py ; ...`. A command with a line of
  its own that is just `}` closed the group early, so whatever came after that line ran
  outside the pipe. `true\n} ; cat .env ; {\ntrue` printed the file unredacted. The
  installer's lane 4 review found it, and the coordinator reproduced it under bash. The
  command is now one single-quoted word (`shlex.quote`), run by `eval` inside the group. A
  stray `}` is a syntax error inside eval: bash reports it after running the lines before
  it, zsh before running anything. The exit is non-zero (1 in bash 3.2 and zsh, 2 in
  bash 5), and the error goes through the redactor.
- **The redactor is no longer found through the session's PATH.** The rewrite called
  `python3` by name, so a `python3` of the session's own, put first on PATH, could replace
  the redactor with a pass-through. It now runs the guard's own interpreter (`sys.executable`)
  by absolute path, in isolated mode (`-I`), so `PYTHONPATH` cannot shadow a module the
  redactor imports either. If `sys.executable` is empty or not absolute (an
  embedded or frozen interpreter), the guard now leaves a command it would wrap alone, as
  it does when the redactor is missing. 0.3.9 wrapped it with `python3` there. A command
  that cannot be wrapped (heredoc, background, nohup) is still denied in that case, as in
  0.3.9. The deny message's hand-written form now names the guard's own interpreter path
  (shell-quoted where it needs quoting) with `-I`, then the redactor's path, or `python3 -I`
  and the redactor's path when there is no absolute interpreter path.

The rewrite is now `{ eval '<cmd>'\n} 2>&1 | '<python>' -I '<redactor>' ; exit
"${PIPESTATUS[0]:-${pipestatus[-2]}}"`. It still keeps the command's exit code under bash,
bash run as sh and zsh. The guard still protects against accidents, not a determined session
(SECURITY.md).

### Tests
- `tests/test_secret_wrapper_shells.py`:
  - two brace-escape commands must not print the fixture key under any shell of the matrix,
    and must exit non-zero. In bash the line before the `}` must run, so the rewrite is
    shown to run. A mutant requires the 0.3.9 shape to print the key under bash;
  - three new matrix commands carry single quotes (at the start, at the end, and spliced
    mid-word);
  - a bash on PATH that is not `/bin/bash` (on a Mac, Homebrew's bash 5) joins the matrix;
  - a quote escape, single quotes around a `}` line, must print no key and run as one
    echo. A mutant with naive `'%s'` quoting must leak it under bash;
  - the eight-command matrix runs again with a pass-through `python3` first on PATH and a
    pass-through `glob` on `PYTHONPATH`, and each command must still come back redacted with
    its exit code;
  - three mutants require the key to come through: the 0.3.9 shape, the 0.3.10 shape with
    only the interpreter swapped back to `python3`, and the 0.3.10 shape without `-I`;
  - without an absolute interpreter path, the guard still denies a secret-touching heredoc
    and leaves `cat .env` alone. With one, the deny names it with `-I`.

## 0.3.9 — 2026-11-20

### Fixed
- **The secret-output guard's rewrite runs under bash again.** Since 0.3.4,
  `guards/secret_output_guard.py` rewrote a secret-touching command as
  `{ cmd\n; } 2>&1 | python3 redact-secrets.py ; exit "${PIPESTATUS[0]}"`. bash refuses a
  line that starts with `;` ("syntax error near unexpected token `;'", exit 2), so under
  bash every rewritten command failed to run. Nothing leaked, but nothing ran. zsh ran it
  but exited 0 whatever the command's code was, because zsh keeps it in `pipestatus`. The
  rewrite is now `{ cmd\n} 2>&1 | python3 redact-secrets.py ; exit
  "${PIPESTATUS[0]:-${pipestatus[-2]}}"`. The newline still ends a trailing `# comment`, and
  the command's own exit code is kept in bash, bash run as sh, and zsh. Found by the Bulletproof
  installer's workspace test (`test_the_secret_rewrite_runs_and_redacts`). Supported shells are bash and
  zsh, the ones Claude Code's Bash tool runs. A POSIX sh (dash, busybox ash) is not
  supported: the command runs and comes back redacted, then the exit fails with "Bad
  substitution" (SECURITY.md).

### Changed
- `guards/README.md`: the install gate's row describes operator ruling 2 (the exact pip form
  passes on its own; everything else goes to the `web` approver), as 0.3.8 shipped it.

### Tests
- `tests/test_secret_wrapper_shells.py`: the guard's own rewrite is run for five commands.
  One ends in a `# comment`, one writes to stderr, and three exit non-zero. Each must run,
  keep its exit code and come back redacted.
  - Shells: `/bin/bash` (also with `-u` and with `-o pipefail`), bash as `sh`, and zsh (also
    with `-u` and with `-o ksharrays`). The zsh cases are skipped where zsh is not
    installed.
  - A control shows the fixture value is printed when it is not wrapped.
  - Four mutant tests require the check to fail: the 0.3.8 shape under bash and under bash
    as `sh`, the shape without `pipestatus` under zsh, and `pipestatus[1]` under zsh with
    `KSH_ARRAYS`.
  - Under dash or busybox ash, when one is installed, a test records the unsupported case:
    the output is redacted and the exit code is 2.

## 0.3.8 — 2026-11-18

A new opt-in guard, the install gate (`guards/install_gate_guard.py`, PreToolUse on
`Bash`). Like its siblings in `guards/` it is not registered in `hooks/hooks.json`, so
nothing changes for an install that does not arm it.

### Added
- **The install gate.** Allowlist, refusals to the approver (operator ruling 2 for 0.3.8,
  2026-11-19). A command that mentions an install-capable tool anywhere passes on its own
  only when it is exactly `pip install --no-deps --only-binary=:all: NAME==VERSION ...` and
  every package exists in its registry, was published at least 14 days ago, and is in the
  gate's lock or on its allow-list. Every other command that mentions a tool, and every
  command the guard cannot read plainly (a computed program name, eval, a shell fed from a
  pipe or a here-document, inline code that starts programs ...), goes to the 0.3.7 web
  approver: the guard files the request and refuses; once a person approves it in the
  home app, the identical command passes until the request expires (at most 8 minutes).
  A request rewritten by the session no longer carries the approval. With no approver
  configured, or one that cannot be used, such a command is refused. Every registry miss
  and every approver outcome is logged. Known cost: false alarms (a commit message that
  says "pip", `npm test`) cost the operator a click. npm installs never pass on their
  own in this release; the npm checks stay in the code and tests for a later release.
  Once registered it fails closed: with no policy directory the exact form is refused;
  an internal error exits 2.
- Its policy is a directory of root-owned files, never the environment:
  `/usr/local/governance-lib/install-gate` or `/opt/bp/etc/install-gate` (the first that
  exists, and it must be root-owned with no group or other write bit and no link), else
  `~/.claude/state/install-gate`. Files: `allow`, `lock`, optional `config` (`PYPI_URL`,
  `NPM_URL`, `PROXY`, `CA_FILE`, `COOLDOWN_DAYS` (may be raised, never lowered), `LOG`).
  The registry lookups use only the configured proxy, follow no redirect, and end within
  15 s in all.
- Arming it: add a PreToolUse hook with matcher `Bash` that runs
  `python3 -I <plugin>/guards/install_gate_guard.py`, and install the policy directory.
  The Bulletproof stack's workspace runs it through its root-owned guard launcher.
- The command is read the way bash reads it before it is split (comments, `$'...'`,
  `$"..."`, here-documents, a descriptor number against a redirection, zsh's `=NAME`);
  the text given to a shell is read again (up to three levels); Python options are read one
  by one; npm subcommands are resolved as npm resolves them (abbreviations, camelCase);
  install text piped into a shell or Python is refused, as is install text in what reads
  as a comment; any program named like a shell (rbash, mksh, tcsh ...) is read as one, and
  npm by its file (`npm-cli.js`). `--before` with a time needs an explicit UTC offset. Refusal reasons and log lines mask
  URLs and credentials. The lookups do not read `SSL_CERT_FILE` / `SSL_CERT_DIR`.
- Tests: `tests/test_install_gate.py` (714), including the plan's six named behaviours,
  every form found by two review rounds, five fix-confirmation reviews and the two reviews
  after the first ruling, the allowlist and approver round trip of ruling 2 and the forms
  its review (c9) found. Every one of 80 mutations of the guard (at the second fix confirmation)
  fails the tests; the mutation run was not repeated after that, and each later fix is
  covered by a test of the form that was reported.


## 0.3.7 — 2026-11-18

A second approver backend for the approval gate, `web`, for installs where the approver
works in a local web page run by another account (the Bulletproof stack's home app).
Off unless a config file selects it; without that file the gate behaves as in 0.3.6.
Tests: `tests/test_web_approver.py`.

### Added
- **`web` approver backend (`guards/web_approval.py`).** On an enforced outbound call
  the approval hook writes `<governance data dir>/approvals/requests/<id>.json` (`id`,
  `created`, `tool`, `summary`, `requester`, `expires`) and polls
  `approvals/decisions/<id>.json` until the request expires (default and maximum 480 s).
  A missing or expired decision is a deny. A decision counts only from a file another
  account owns (no permission bit for "other"), in a directory the requesting account
  cannot write, bound to the request's id and to the SHA-256 of the request text; a
  decision file owned by the requesting account is ignored and recorded. Request files
  are 0600, or 0640 when their group is the configured approver group. Telegram stays an optional second approver:
  the first decision wins (at the same check a web deny wins), and what each approver
  said is written to `requests/<id>.result.json` and `requests/audit.jsonl`.
- **The backend is selected by a file, never by the environment:**
  `/usr/local/governance-lib/governance-approver.env` (root-owned, and then the only file
  read) or `~/.claude/state/governance-approver.env`. The approvals directory is a key in
  that file (`GOVERNANCE_WEB_APPROVAL_DIR`, required), never derived from an environment
  variable. Keys and rules: docs/CONFIGURATION.md, "The `web` approver".
- The approval hook returns a one-line `systemMessage` with the outcome of a web request.
- The hook's self-protection also refuses a shell or editor write that names an
  `approvals/decisions` path.

### Security
- **A FIFO named as the payload file no longer holds the approval hook.** The gate read
  every file the tool input names with a plain `open()`. A FIFO there blocked the hook
  until its timeout killed it, and a killed PreToolUse hook lets the call go on, so the
  send went out unreviewed. A payload file is now read only when it is a regular file,
  without blocking; anything else is an unreadable payload. Found while reviewing the web
  approver; it affects 0.3.6 and earlier with either approver. Test:
  `tests/test_approval_gates.py::test_fifo_as_payload_file_cannot_hold_the_hook`.
- **A payload file that keeps growing no longer holds the approval hook.** The hash read
  each named file until EOF, so a file another process kept extending was never finished,
  and the hook was killed by its timeout (the call went on). The hash now reads the size
  the file had at open, at most 64 MiB; a larger file, or one that grows or shrinks while
  it is read, is an unreadable payload. Affects 0.3.6 and earlier. Test:
  `tests/test_approval_gates.py::test_payload_file_is_hashed_by_its_size_never_until_eof`.
- **Watchdog in the approval hook.** The evaluation runs in a thread; when it has not
  finished in 570 s (`EVALUATE_BUDGET_S`, 30 s inside the 600 s hook timeout) the hook
  answers deny, whatever step is still running. Tests:
  `tests/test_approval_gate_hook.py::test_evaluation_that_never_finishes_is_denied_before_the_timeout`
  and `test_watchdog_budget_sits_between_the_web_wait_and_the_hook_timeout`.

### Changed
- **`hooks/hooks.json`: the approval hook's timeout is 600 s (was 180 s).** The web
  approver holds the hook for at most 550 s (a wait of at most 480 s per request); a hook
  killed by its timeout lets the call go on, so the budget must be the larger number.
  600 s is the value Claude Code documents as the default for command hooks. The
  Telegram path is unchanged and still answers in one poll.
- `tests/conftest.py` keeps the whole suite away from a web approver configured on the
  host, as it already does for the Telegram approver.

### Upgrade notes
- Nothing changes until an approver config file exists. Not verified on a real second
  account in this repository's CI (the suite runs as one user and simulates the other
  account; `test_real_second_account` runs only as root); the Bulletproof stack's
  container tests exercise it with two real accounts.

## 0.3.6 — 2026-11-14

Fixes for the two Low findings assigned to this repository in the 2026-11-13 triage (rows
29 and 31), two development-dependency updates, and CI on the self-hosted runner. Four
pull requests: #8, #4, #3, #9. Regression tests:
`scripts/tests/test_build_governance_venv_hashes.py`,
`guards/tests/test_outbound_surface.py`.

### Security
- **Low-findings fixes, 2026-11-13 triage rows 29 and 31 (#9).** Row 29:
  `scripts/build-governance-venv.sh` filled the root-owned hook venv with
  `pip install --upgrade pip` and five bare package names (no versions, no hashes). It now
  runs one `pip install --require-hashes -r scripts/governance-venv-requirements.txt`: 23
  packages (pip included) pinned with sha256, resolved for `/usr/bin/python3` 3.9.6. The
  script stops before removing the existing venv when the file is missing. Row 31:
  `mcp__claude_ai_Microsoft_365__teams_create_chat` matched no outbound category; it is
  now named in `GENERIC_SEND` (observe tier: recorded, not blocked). Not verified: an
  install on an Intel Mac (only arm64 was run), and the script's steps 3 and 4 and its
  VERIFY block, which need root.

### Changed
- **Development dependency: `fastapi` 0.140.0 → 0.162.2 (#4)**, in the hashed lock
  `requirements-dev.txt`. `requirements.txt` is unchanged.
- **Development dependency: `pytest` 9.1.1 → 9.2.0 (#3)**, in the hashed lock
  `requirements-dev.txt`.
- **CI runs on the self-hosted runner when the repository variable `BP_RUNNER_LINUX` is
  set (#8)**, with the GitHub-hosted image as the fallback; deleting the variable returns
  CI to GitHub-hosted runners. Only `runs-on` lines and comments change. The analysis jobs
  (CodeQL, Scorecard) stay GitHub-hosted and are skipped while the repository is private.

### Upgrade notes
- **A rebuild of the hook venv installs fixed versions (row 29).**
  `scripts/build-governance-venv.sh` now installs the versions in
  `scripts/governance-venv-requirements.txt` instead of the newest ones, and fails if PyPI
  serves a different artifact or the file is missing. pip is upgraded in the same install
  rather than in a step of its own. An existing venv is not touched until the script is
  run again. Updating the venv's packages now means regenerating that file (its header
  gives the command) and reviewing the diff.
- **`teams_create_chat` is now outbound in the observe tier (row 31):** the approval gate
  records it. It is not blocked.

## 0.3.5 — 2026-11-10

Fixes for the High and Medium findings of the 2026-11-10 security review, a suite that
passes on Linux, a vector search that works again, and three dependency updates. Several
calls that were allowed are now denied, and the hardened installers carry new pins: read
**Upgrade notes** at the end of this entry before you update. Regression tests:
`tests/test_review_2026_11_10.py`, `tests/test_qdrant_search_vectors.py`,
`guards/tests/test_destructive_action_guard.py`, `change_impact/tests/`.

### Security
- **Change-impact gate: a shell command past a parser bound is denied.** A Bash command
  over 256 KiB, or one that exhausts the parser's segment budget, used to be allowed when
  it named no HIGH keyword, so an encoded payload padded past the bound ran unclassified.
  It is now `H-UNCLASSIFIABLE` with the target `cmd:local:unclassifiable-unparsed`, which
  a ledger entry covers like any other target.
- **Approval gate: the approver's identity no longer comes from the environment.**
  `TELEGRAM_API_BASE` is gone (the base is fixed), and the bot token and approver id are
  read only from the config file. A root-owned
  `/usr/local/governance-lib/governance-approval-bot.env`, when present, is the only
  config read. The user-tier file must be a regular file owned by you or root that group
  and other cannot write, in a directory with the same property. The gate imports `outbound_surface.py`, `data_classifier.py` and
  the approver from `~/.claude/scripts/governance` only when that directory chain is
  root-owned. The registered command no longer takes its interpreter from
  `GOVERNANCE_PYTHON` or `PATH`; `hooks/approval_gate_run.sh` uses a fixed list, runs
  Python with `-I`, and denies an outbound call when the gate cannot run. **Not closed on
  a plugin-only install:** a config file or plugin copy owned by the session's user can
  still be rewritten by the session; only the root-owned tier removes that.
- **Approval hash covers what is sent.** Canonical JSON of the tool input (key names,
  booleans, numbers) plus the whole of every referenced file, including `file_paths[]`
  and `writes[].file_path`, streamed without the old 2,000,000-character cut. The
  approval request shows a preview of the payload. A file replaced after the gate read
  it is outside what a hook can prevent.
- **Pre-tool check enforces its verdicts.** Delegation is mediated for the `Agent` tool
  as well as `Task`; a named agent with no manifest keeps the restrictive default instead
  of the shipped wildcard manifest; a `human_gate` blocks. An exception in the hook
  still fails open and is logged, as documented in docs/ADMINISTRATOR.md, because a bug
  there would otherwise stop every tool call.
- **Destructive-action guard.** `rm` flags are read as tokens (`-f -r`,
  `--recursive --force`, `-v -rf`, flags after the target); scratch prefixes are tested
  after `..` is resolved; `awk` programs using `system()`, a pipe or `getline`, and `sed`
  programs using `e`, lose the read-only exemption.
- **Secret-output guard.** A safe shape in one segment no longer exempts the rest of the
  command, and a safe shape named only in a trailing comment does not count.
- **Dashboard API.** `run_dashboard()` binds `127.0.0.1` and refuses another address
  without `SECURITY_DASHBOARD_ALLOW_NONLOOPBACK=1`. CORS allows only the origins in
  `SECURITY_DASHBOARD_CORS_ORIGINS` (none by default), without credentials.

### Fixed
- **Tripwire: a long parent command line no longer hides `--settings` / `--setting-sources`
  on Linux.** `disable_all_hooks_tripwire.py` read each ancestor's arguments with
  `ps -o args=`, which Linux `ps` cuts at `$COLUMNS` even when it writes to a pipe. It now
  passes `-ww`. macOS `ps` did not truncate. The tripwire's sha256 pin in
  `harden-hook-env.sh` and `install-second-workstation-core-guards.sh` changed with it
  (see Upgrade notes).
- **`SecurityQdrantClient.search_vectors` raised `AttributeError` on every call.** It
  called `QdrantClient.search`, which the locked qdrant-client does not have (checked on
  1.18.0, the 0.3.4 lock, and on 1.20.0). It now calls `query_points`; the arguments, the
  payload filter and the returned `id` / `score` / `payload` rows are unchanged. No hook
  registered by default reaches this code. It is reached only by the two opt-in hooks in
  docs/HOW-TO-USE.md ("Deliberately not registered"), and only when Qdrant and the
  embedding endpoint both answer:
  - `pre_tool_security_wrapper.sh`: the semantic injection scan caught the exception and
    reported no match, so only the pattern scan ever decided;
  - `memory_integrity_hook.py`: stages 2 to 4 of the memory pipeline (semantic
    consistency, fact verification, anomaly scoring) raised, and the hook's fail-open
    handler logged the error to `memory-integrity-errors.log` and allowed the write.

  The unit tests of both callers replace the whole wrapper with a mock, which is why
  nothing failed. `tests/test_qdrant_search_vectors.py` runs the wrapper and the memory
  stages on a real client in its in-memory mode (`QdrantClient(":memory:")`).

### Tests
- **The suite passes on Linux (GitHub's ubuntu runner) as well as macOS.** The 13 failures
  listed under 0.3.4 were macOS facts written into tests, not guard failures:
  - Tests that execute a uid guard, plant a user site, or need a scratch directory, a
    user-owned directory or a root-owned regular file now take those from the machine
    (`os.getuid()`, the interpreter's own user-site path, the real `/tmp`, a fresh temp
    dir, the target of `/usr/bin/true`).
  - `test_hook_env_wrap`: the shell attacks are attacks on bash running as `sh`. Where
    `/bin/sh` is another shell the whole hostile-environment class runs a second time under
    bash invoked as `sh`, controls included. The old-form control now proves the hook runs
    before it proves the hijack.
  - Two cases reach a macOS-only installer through a temp copy that differs in one
    constant (`OWNER_UID`, the `/private/var/tmp` staging directory), so the option parser
    and the sha256 pin refusal are tested on any account and platform.
  - `test_audit_ingest_api`: the launchd plist is parsed with `plistlib` everywhere;
    `plutil -lint` still runs on macOS.
  - Skipped off macOS, with the reason printed: the control that shows Apple's Python
    reading bytecode from `$HOME/Library/Caches/com.apple.python`. The live ancestor tests
    of the tripwire skip on a host where `ps` cannot show a parent's arguments.
- **Timing bounds are calibrated to the machine.** `_harness.load_scaled` also scales a
  bound by how much slower the machine runs a fixed yardstick than the reference
  (`YARDSTICK_REF_MS`), multiplied with the load factor under the same 8x cap, and the
  TIMING line names the yardstick time. At reference speed or faster a bound is asserted
  as written. A shared CI runner missed the 40, 50 and 60 ms bounds by up to about 30
  percent at low load. `test_timing_load` covers the factor.
- **A timing measurement over its bound is taken again, at most three times.** Every timing
  case asserts through `_harness.assert_within`: it passes only if a measurement is within
  the unchanged bound, a slower gate fails all three, and each miss prints a `TIMING-RETRY`
  line that `run_all.sh` and the pytest warnings summary show (CI failed once on a
  SessionStart p95 of 105.7 ms that passed on a re-run of the same commit).
- **CI job `py39`** compiles the change-impact modules under a real Python 3.9 on
  `ubuntu-24.04`. The image the `test` job uses has no Python 3.9, so there
  `test_py39::compile_under_system_python` is skipped with the reason printed. On macOS
  the case still requires `/usr/bin/python3` to be 3.9.

### Changed
- **Dependencies.** `pyyaml` 6.0.2 → 6.0.3, `qdrant-client` 1.18.0 → 1.20.0 (both in the
  hashed lock `requirements.txt`) and the build backend `setuptools` 83.0.0 → 84.2.1
  (`requirements.in`). The declared minimums moved with them: `pyproject.toml` now asks
  for `pyyaml>=6.0.3` and builds with `setuptools>=84.2.1`, and `requirements.in` asks for
  `qdrant-client>=1.20.0`. `requirements-dev.txt` is unchanged.
- **CI: CodeQL and OpenSSF Scorecard are skipped, not failed, while code scanning is
  unavailable.** Both upload to code scanning, which a private repository without
  Advanced Security does not have. A `gate` job in each workflow asks the API whether the
  repository is private; the analysis starts by itself once it is public. The repository
  variables `CODEQL_ON_PRIVATE=true` and `SCORECARD_ON_PRIVATE=true` force them on.
  Scorecard moves from `scorecard-action` v2.4.0, whose image pull from gcr.io was
  refused, to v2.5.0, which pulls from ghcr.io. Not verified: an actual Scorecard run,
  which needs the repository to be public.

### Docs
- **SBOM regenerated for the new lock.** `docs/governance.cyclonedx.json` is a fresh
  trivy 0.74.0 run on this release's `requirements.txt` (it listed `pyyaml` 6.0.2 and
  `qdrant-client` 1.18.0), now made in `python:3.11-slim` with the lock installed, so all
  21 packages carry a license instead of 6. `docs/SBOM.md` gives the command and the
  current versions. `docs/scan/scan-report.md` records the dependency scan of both lock
  files for 0.3.5 (0 critical, 0 high).
- `docs/ADMINISTRATOR.md` said `memory_integrity_hook.py` fails closed on an error. It
  fails open: an exception is logged and the memory write is allowed; only a pipeline
  verdict (reject or quarantine) or a use-policy rejection blocks. The table now says so.
- README "Known issues in this release" is rewritten for 0.3.5.

### Upgrade notes
- **Hardened mode: installed copies differ from this release's pins until you
  reinstall.** 0.3.5 changes five files the root installers pin by sha256, and the pins
  changed with them:
  - `scripts/disable_all_hooks_tripwire.py` (the `ps -ww` fix), pinned in
    `harden-hook-env.sh` and `install-second-workstation-core-guards.sh`;
  - `guards/destructive_action_guard.py` and `guards/secret_output_guard.py`, pinned in
    `install-second-workstation-core-guards.sh`;
  - `change_impact/change_impact_gate.py` and `change_impact/change_impact_classifier.py`,
    pinned in `install-change-impact-gate.sh`.

  An installed hardened copy of any of them keeps the 0.3.4 behaviour and differs from
  the new pin (`harden-hook-env.sh --status` reports `DIFFERS from pin` for its files)
  until it is reinstalled from this release's installers. A frozen copy of an earlier
  installer refuses this release's files, as described under 0.3.4: review the release's
  installer, copy it over the frozen copy, and run the install from there.
- **A Bash command over 256 KiB, or one that exhausts the parser's segment budget, is
  denied by the change-impact gate** until a ledger entry covers
  `cmd:local:unclassifiable-unparsed`.
- **If you registered `pre_tool_security_wrapper.sh` or `memory_integrity_hook.py`
  yourself** and Qdrant and the embedding endpoint are reachable, their vector checks now
  run for the first time (see Fixed). A tool call whose text is close to a stored
  injection signature is blocked, and a memory write can be quarantined or rejected
  against the `knowledge_anchors` collection. With empty collections nothing changes.
- `TELEGRAM_API_BASE` is no longer read; the approval gate always talks to the fixed
  Telegram API base.
- If you set `GOVERNANCE_BOT_TOKEN` / `GOVERNANCE_APPROVER_ID` as environment variables,
  move them into `~/.claude/state/governance-approval-bot.env` (mode 600); until then the
  gate reports the approver as unconfigured and denies enforced sends.
- A config file that group or other can write, or that is a symlink, is now
  refused: `chmod 600` it and point `GOVERNANCE_APPROVAL_BOT_ENV` at the real path.
- A copy of the guards under `~/.claude/scripts/governance` that is not root-owned is no
  longer imported; the bundled `guards/` are used instead.
- Approvals requested before the upgrade do not match the new hash; request again.
- The approval gate now runs under a system Python 3.9+ (`/usr/bin/python3` first), not
  `GOVERNANCE_PYTHON`.
- Now blocked by the pre-tool check where it was previously allowed: an elevated or
  unclassified tool under the MAJOR conductor tier, any tool for an agent whose manifest
  sets `human_required`, a tool call once `max_autonomy_depth` is exhausted, any tool for
  a named agent (`CLAUDE_AGENT_ID` set) that has no manifest, and an `Agent` dispatch the
  trust broker refuses. Set `GOVERNANCE_HUMAN_GATE_MODE=audit` to keep human gates as
  audited allows.
- The destructive-action guard now asks for confirmation on the `rm` forms above and on
  scratch paths that climb out with `..`.
- A dashboard started with `run_dashboard()` is reachable on loopback only, and a browser
  front end on another origin must be listed in `SECURITY_DASHBOARD_CORS_ORIGINS` and
  send its bearer token in the `Authorization` header.

## 0.3.4 — 2026-11-07

Known issues found after release (see README "Known issues in this release"): 13 macOS-only tests fail on the Linux CI runner, and the OpenSSF Scorecard image cannot be pulled.

Patch: fixes from the release audit. The armed pre-tool check now really runs on a stock
install, hook timeouts are seconds, a second pending send no longer loses its approval,
and the docs say what the code does. Upgrade notes are marked inline and collected under
"Upgrade notes" at the end of this entry.

### Known limitations

- A double-encoded `%2540` is not treated as an `@`: `http://u:pa%2540host/` is used and shown exactly as
  written, so keep credentials out of URLs.
- Non-ASCII text in a URL's path or query passes the credential rule, but the urllib-based clients cannot send
  it and fail without sending anything (docs/CONFIGURATION.md).
- The test suite's service-port guard judges the host and port it is given; a test that deliberately passes a
  str or tuple subclass that misreports its value, or that connects from a child process, is not stopped by it.

### Fixed
- The armed trust/policy pre-tool check failed open on every call of a stock install. Its
  wrapper fell back from `/usr/local/governance-venv` straight to `/usr/bin/python3`,
  which has no PyYAML on stock macOS, so every call was an ImportError, an allow and a
  traceback. It now uses the first of `GOVERNANCE_PYTHON`, the governance venv, the
  `python3` on `PATH` and `/usr/bin/python3` that can import PyYAML (the docs always said
  "the python3 on your PATH"). With none, it says once per session that the check is not
  evaluating, instead of a traceback per call. `pre_tool_security_wrapper.sh` (shipped,
  not armed) picks its interpreter the same way.
- `hooks/hooks.json` timeouts were `10000`, which Claude Code reads as seconds (2.8 hours).
  The pre-tool check now gets 10 s. The approval gate gets 180 s: a hook killed by its
  timeout emits nothing, which Claude Code treats as allow, and the gate's worst-case
  Telegram round trip is about 127 s.
- Telegram approver: with two sends pending, checking one confirmed the other's tap to
  Telegram (the saved offset passed it), so the other send's retry never saw its approval
  and no new request was sent. An approval for another pending send is now held until its
  own check consumes it, and an approval already used is recorded beside the offset file
  (`<offset file>.used`) so it never approves twice.
- `scripts/create_security_collections.py` read a fixed `~/docker/local/.env` and ignored
  the documented `BPM_ENV_FILE`; with the key missing it raised NameError. It now reads
  `BPM_ENV_FILE` (default `~/.bulletproof-memory/.env`) and `QDRANT_URL`.
- The default Qdrant URL was `http://localhost:6334`, Qdrant's gRPC port, while
  qdrant-client with a URL speaks REST. It is now `http://localhost:6333`.
  **Upgrade note:** `state/security-config.yaml` is copied once and never overwritten, so
  an install made before 0.3.4 keeps `qdrant_url: "http://localhost:6334"` until you edit it
  (or set `QDRANT_URL`).
- `scripts/run-audit-ingest.sh` required `./venv` and exited 78 with the `.venv` the README
  creates; it now accepts `./.venv` or `./venv`.
- `scripts/verify-governance-venv.sh` printed a revert command for a fixed operator checkout
  path; it now names the script's own directory. It also checked the hooks and package of
  `$HOME/Code/plugins/governance-plugin` whatever checkout it ran from; it now checks the
  checkout it ships in (the parent of its `scripts/` directory), or `GOVERNANCE_PLUGIN_DIR`
  when set, and prints which one.
- `pytest` was red on every host but the one the HOST CONSTANTS name: 14 change-impact cases need the
  hardened layer installed for the account the HOST CONSTANTS name, and skips were failures
  for uid 501, the first account on every Mac. Ten of those cases now skip, visibly, when
  that layer is not installed, and three `test_build_settings_candidate.py` cases that compare
  against the live files skip when another account runs them; a skip is a failure only for
  the configured account. The eleventh `test_root_scripts.py` case checked the shared-module pins against a commit in a private `~/.claude`
  repo and now checks them against the copies this repo ships.

### Security
- `h2` 4.4.0 → **4.4.1** (transitive via httpx, `requirements.txt` re-locked with
  `pip-compile --generate-hashes --upgrade-package h2==4.4.1`; no other pin moved) fixes
  PYSEC-2026-3628 / GHSA-6hr6-w5qg-qmwg / CVE-2026-71554 (duplicate Host headers forwarded).
  Uploaded to PyPI 2026-08-03, which clears the 14-day minimum. `pip-audit -r requirements.txt`
  now reports no known vulnerabilities. Re-install with
  `.venv/bin/pip install --require-hashes -r requirements.txt`.
- The vendored completion gate (`scripts/vendor/completion_claim_gate.py`) sent an
  `OLLAMA_URL` holding `user:password@` with the password: with `http_proxy` / `https_proxy`
  set, urllib put the whole URL in the proxy's request line and Host header, or in the
  CONNECT line for https. Some such URLs also made urllib raise with the password in the
  text, which the gate printed in its block message, log, verdict file and notifier body; a
  URL with a compatibility '@' (U+FF20) crashed the gate, and a crashed Stop hook lets the
  claim through. A URL whose userinfo is not empty (after NFKC; a percent-encoded '@' counts)
  is now refused before any request is built: a verifier ERROR, which fails closed, naming
  the URL without the password. A URL urllib cannot build a request from is an ERROR too,
  not a crash. Same rule as the standalone validation gate.
- The vendored completion gate followed redirects from the judge URL: urllib turned a POST
  answered 301/302/303 into a GET of the `Location`, and the gate took that other origin's
  body as its verdict (a `PASS` there let the claim through; it would also have received any
  credential the `Location` carried). A 3xx is now never followed: a verifier ERROR ("HTTP
  302 redirect not followed"), which fails closed. Same rule as the standalone validation
  gate. **Upgrade note:** these two fixes change the gate's logic, so `GATE_PATCHED_SHA` is
  now `0de70f3a…`. `2c233db0…`, `8ce31b0f…` (the credential fix alone), `f9e3eba9…` (both
  fixes, with an earlier anywhere-`@` rule) and `ed8c121e…` (an earlier authority rule that
  read only the NFKC form, see below) are the fifth to eighth `GATE_PRIOR_PATCHED_SHAS`
  entries. A hardened host gets the fixes when it reinstalls
  with the release's `harden-hook-env.sh`.
- The embedding client and the Guardian webhook use httpx, which does not follow redirects,
  but the embedding warning quoted the `Location` (with any password it held), and the
  Guardian recorded a webhook that answered a redirect or an error as sent. A 3xx is now
  logged as "answered HTTP 302 (a redirect, never followed)" without the `Location`, and a
  webhook answer outside 2xx is a failed notification. `SecurityQdrantClient` does not follow
  redirects and never sends its `api-key` header to a redirect target (probed).
- The runtime-security embedding clients (`memory_integrity.EmbeddingClient`,
  `threat_detection.PromptInjectionDetector`) had the same hole through httpx: an
  `ollama_url` / `OLLAMA_URL` with `user:password@` went to an `HTTP_PROXY` as a Basic
  Authorization header, and the warning `Embedding failed: …` logged the URL with the
  password. Such a URL is now refused before any request (`url_credential_refusal` in
  `security_config.py`); the embedding is skipped with a warning naming the URL without the
  password.
- Every other client built from a configured URL had the same hole, or connected without
  saying the credential was dropped. Probed with `user:password@` through a recording proxy:
  - the Guardian webhook (`guardian.notification.webhook_url`, httpx) sent the userinfo to an
    `HTTP_PROXY` as Basic auth and logged it in `Notification failed: …`;
  - `TELEGRAM_API_BASE` (`guards/telegram_approval.py`) and the vendored notifier's
    `CONDUCTOR_NOTIFY_URL` (`scripts/vendor/notify_shim.py`) sent it in the proxy request
    line and Host header (CONNECT for https);
  - `scripts/create_security_collections.py` printed `Cannot connect to Qdrant at <url>` with
    the password;
  - `SecurityQdrantClient` leaked nothing (qdrant-client drops the userinfo) but connected
    without the credential the URL seemed to carry.

  Each now refuses such a URL before any request and names it without the password. The
  Qdrant API key stays in the `api-key` header (tested: in no request line and no log
  record); CONFIGURATION.md says to use `https://` for a remote Qdrant. **Upgrade note:**
  `notify_shim.py` is pinned by `harden-hook-env.sh` (`615090d9…` → `decafcf6…`), so an
  installed hardened copy differs from the pin until it is reinstalled.
- How "holds `user:password@`" is judged. The rule has five copies: `security_config.py`,
  `create_security_collections.py`, `telegram_approval.py`, `notify_shim.py` and the vendored
  gate.
  - Every copy reads the URL twice, as written and in its NFKC form, and refuses it when
    either reading finds userinfo in the authority. The authority is what follows the scheme,
    up to the first `/`, `?` or `#`, which is how urllib and httpx split the URL as written.
  - An `@` in the path, query or fragment is not userinfo. A webhook with `@` in its path,
    or a query like `?to=ops@example.com`, is used as configured; an earlier form of the rule
    refused it and showed its host wrong.
  - Still refused: a password holding `/`, `?` or `#` that cuts the authority short; an
    authority holding a control character or a space (urllib drops tab, CR and LF before it
    splits, so `http:/<TAB>/u:pw@host/` has a password for it); and an authority holding any
    non-ASCII character (write an IDN host in punycode).
  - A compatibility character that NFKC turns into `/`, `#` or `?` (U+FF0F, U+FF03, U+FF1F,
    U+FE16, U+FE5F, U+2105 and others) therefore cannot hide a password. An earlier form of
    the rule read only the NFKC form, so `http://u／:pw@host/` passed while httpx sent the
    password.
  - A refused URL that holds a non-ASCII character is shown as its scheme part only.
  - CONFIGURATION.md states the rule and its two limits. One of them: a double-encoded
    `%2540` is used as written.

### Changed (vendored)
- Re-vendored `guards/_vendor/stop_chain.py` from validation-gate 0.3.1 (c7db40d; docstring-only
  changes, sha256 `cf5cdcea…`); the installer pins follow.

### Removed
- Removed operator-specific integration rules: the change-impact classifier no longer carries
  rules for a single deployment's agent platform. Gone: the HTTP form of a local operator
  CLI's wrapper script (and its `http:<platform>:` targets), the loopback exception for a
  local API port in the local-dev-server rule (every loopback PATCH/DELETE on the local host
  is now B-HTTP), the agent-shell wrapper path in H-FILE-SSH, the platform's entries in the
  daemon and infrastructure-MCP lists, its account in the example estate, and the clauses
  that named it in the dependents hints and the deny message. Generic rules whose examples
  named it keep their tests with neutral names.

### Changed
- The change-impact ledger's accept-broken action is now `accepted_by_operator`, and the CLI
  offers only that name. **Upgrade note:** a ledger written before 0.3.4 with the earlier
  action name still loads and validates (the reader matches that name by its sha256 digest),
  and the next write stores it as `accepted_by_operator`.
- `harden-hook-env.sh` messages no longer name an unshipped installer; a gate it did
  not install is "a later installer's gate" and is rolled back with the installer that
  installed it.
- The change-impact estate model is generic and configurable. macOS homes (`~` → `/Users/<user>`,
  `root` → `/var/root`) used to apply to one fixed host alias only; they now apply to every alias
  listed in the new `estate.json` key `workstation_hosts`, with homes from `workstation_homes`.
  The built-in defaults are exactly the synthetic `change_impact/estate.example.json` (now
  `srv1`…`srv4`, `srv4m` and `workstation-2` / `workstation-2.local`, `ops.example.com`); a test
  pins the two together. **Upgrade note:** a local `estate.json` that used the old home-map key
  must rename it to `workstation_homes` and list its macOS hosts in `workstation_hosts`.
- The second-workstation installer is now `scripts/install-second-workstation-core-guards.sh`
  (with `scripts/tests/test_second_workstation_shared_modules.py` and fixture
  `managed-settings.workstation-2.sample.json`); its header describes only what
  it installs. **Upgrade note:** its revert backup is now `$LIB/backups/second-workstation-pre-core-guards`,
  so an install made by the old-named installer is reverted with the copy that installed it.
  The installer pins for `hook_env_wrap.py` and `governance_pycache.py` (docstrings only) and the
  classifier, settings-candidate builder and ctl were recomputed (`repin-installers.py --check` OK).
- `guards/estate_constraint_gate.py` no longer names hosts in its advice: "route the component
  to …" and "deploy to …" list the hosts the estate model marks `accepts_new_services: true`
  (they named two hosts of the example estate whatever the model said).
- Comments in the pinned `guards/destructive_action_guard.py` and `guards/redact-secrets.py` were reworded (comments only) and their second-workstation installer pins recomputed; **Upgrade note:** installed copies no longer match the pins, so reinstall them.
- Shipped comments, docstrings and messages no longer carry personal history: requests, complaints, dated operator decisions and reviewer rulings, builder-session notes, a notes-vault path, instruction-file sections, or details of one deployment's machines. The credential-write and wildcard-staging deny messages state the rule itself ("No hardcoded secrets.", "No `git add .` without review."). The destructive-action guard's firewall-sync message no longer quotes a notes file or a firewall ID; the self-kill guard's deny message no longer cites a dated incident with process ids; the audit-ingest receiver lists its security requirements instead of an approval record; the vendored `harness/gates.py` docstring and the installer comments no longer describe the build sessions or one deployment's workstation. The pins for `destructive_action_guard.py`, `credential_write_guard.py`, `redact-secrets.py`, `disable_all_hooks_tripwire.py`, `harness/gates.py`, `build_settings_candidate.py` and `change-impact-ctl.sh` were recomputed; **Upgrade note:** reinstall with `install-second-workstation-core-guards.sh` / `harden-hook-env.sh` / `install-change-impact-gate.sh` (see "Upgrade notes").
- Comments, docstrings and three messages no longer narrate incidents of one installation (dates, counts, what an agent did in a session, quoted private notes); each now states what it prevents and why. This covers the destructive-action guard's header, comments and deny message (which ended with a dated "History:" line); the secret-output guard and the redactor; the credential-write guard and its deny message (which said when the rule became enforced); `text_masking.py`; the Telegram approver (its "correction" note and a timeout comment) and its tests; the security hook and both hook wrappers; the dead-end, open-ended-question and trust-broker modules; `estate_constraint_gate.py`, whose header now describes the generic configurable estate model and names no unshipped file; `hook_env_wrap.py` and the `harden-hook-env.sh` header; the vendored completion gate's comments and three module-docstring lines; comments in the change-impact gate, ledger and classifier; and test docstrings and labels. Spec §19 describes the deployment model and what the dry runs report instead of one install's measurements and hand-off steps, and no longer cites review records or a backlog file that do not ship (nor does `verification.md`'s FP-backlog heading). The installer pins were recomputed with `scripts/repin-installers.py`; `GATE_PATCHED_SHA` moved to `2c233db0…` and the previous patch `3373a3a6…` became the fourth `GATE_PRIOR_PATCHED_SHAS` entry (that change left the gate's logic unchanged; the credential-URL fix under Security changes it again). **Upgrade note** under "Upgrade notes".
- The vendored `scripts/vendor/completion_claim_gate.py` no longer cites instruction-file sections, a personal constraint, a dated incident, a billing rule or tools of one deployment; its verifier prompt states the rule itself with the same wording and evidence list, and the verifier-unavailable advice is `Check with: ollama ps`. `harden-hook-env.sh` recognises the three earlier reviewed patches (`GATE_PRIOR_PATCHED_SHAS`) as already patched, so a host running one still installs (which updates it to the current patch) and `--revert` still restores the pre-vendor backup.
- A comment in the pinned `change_impact/impact_ledger.py` no longer refers to an earlier review; its pin in `install-change-impact-gate.sh` was recomputed. **Upgrade note:** reinstall with `install-change-impact-gate.sh`.
- The change-impact gate and ledger state the rule itself: the PreToolUse and TAMPER denies, both Stop blocks, the SessionStart context, the printed repairs and `impact_ledger.py --help` no longer cite instruction-file sections, a dated incident or one person (gendered pronouns); the accept-broken placeholder is now `'<their exact words>'`, which the ledger refuses as quote text (the old placeholder was not refused). Spec §0/§12, verification notes, comments and tests no longer carry session ids, vault paths, quoted instruction-file text or "(The operator, date)" attributions; replay labels read "waived (departure 11)" and "accepted (departure 14/15)". New `change_impact/tests/test_neutral_messages.py`. Pins for `change_impact_gate.py`, `impact_ledger.py`, `change_impact_classifier.py`, `destructive_action_guard.py` and `credential_write_guard.py` recomputed; **Upgrade note:** reinstall with `install-change-impact-gate.sh` / `install-second-workstation-core-guards.sh`.
- `GATE_PRIOR_PATCHED_SHAS` is now tested against a committed fixture of the earlier vendored-gate patch shas (`scripts/tests/fixtures/gate_prior_patched_shas.txt`, each with the commit it came from), so the test still holds after a release squash. The fixture has one history boundary line, `# history-starts-at: <description>`: lines above it name commits that predate the published history (the release squash removes them) and are exempt from reach; lines below it must each be on HEAD's history of the vendored gate in a full clone, or the cross-check fails. Wherever history reaches a fixture commit, that commit must hold exactly its sha, and every committed version of the vendored gate on HEAD's history must be in the fixture or be the current patch. Only a shallow clone skips the cross-check; a squashed clone is a normal full clone whose fixture lines all sit above the marker. After a future change to the vendored gate, append the old `GATE_PATCHED_SHA` at the end of the fixture (below the marker) with the commit that introduced it, add it to `GATE_PRIOR_PATCHED_SHAS`, then run `python3 scripts/repin-installers.py`, which sets `GATE_PATCHED_SHA` and the gate's `PINS` line to the new file's sha256, and check that `repin-installers.py --check` says OK. The non-comment lines above the marker are pinned by sha256 in the test (`PRE_SQUASH_BLOCK_SHA256`, line endings included), so in a squashed clone, where no history reaches them, an added, dropped, reordered or edited line there still fails. All eight current lines sit above the marker, because the release squash removes every commit they name. `harden-hook-env.sh` / `docs/HARDENED-MODE.md` say "one of eleven reviewed hashes" (was "three").
- `disable_all_hooks_tripwire.py` no longer hard-codes one allowed `CODEX_PATH` (a shim under the governed account's `~/.local/bin`) and refuses every other value. By default `CODEX_PATH` is not a governance knob. `scripts/set-host-constants.py --codex-path <path>` sets `CODEX_PATH_ALLOWED` in the tripwire; a project env may then set `CODEX_PATH` only to that path (`docs/HARDENED-MODE.md`). **Upgrade note** under "Upgrade notes".

### Tests
- The suite no longer reaches services on the test host. A root `conftest.py` refuses, in
  the test process, connections to the ports of common local services (8085 telemetry,
  6333/6334 Qdrant, 11434 Ollama and others) on any address of this machine, and the test
  that tried fails at teardown. It also points `QDRANT_URL` / `OLLAMA_URL` at the closed
  port 9 for every child process.
  - The guard judges the parsed address, never its spelling: IPv4-mapped IPv6, `::`,
    expanded `::1`, numeric and bytes hosts, and resolved names all count, including the
    machine's own hostname and its LAN and mesh addresses.
  - It covers `_socket.socket` and class-level `connect` calls through an audit hook.
  - It judges a port as the int `connect()` takes from it (`operator.index`), so an int
    subclass, an IntEnum or an `__index__` object counts too.
  `test_vendor_gates.GateBehaviour` ran the vendored gate with the real `emit.py`, which
  posts to 127.0.0.1:8085 on every gate run; it now installs a recording stub and asserts the
  gate's one telemetry call reached it. `scripts/tests/test_service_port_guard.py` checks the
  guard itself:
  - each connection form, against the test's own listener on an ephemeral port, with the
    port list monkeypatched and the guard asserted as installed before any connect;
  - the exact port list, and every listed port against every loopback form (a decision
    only, with no connection);
  - the teardown failure, in a child pytest run. The guard found two more: the `config` fixtures of `test_threat_detection` and
  `test_integration_security` left `ollama_url` at its default, so the semantic scan posted an
  embedding request to localhost:11434; they now use the closed port 9.
- URL-credential refusal tests for the Guardian webhook, `SecurityQdrantClient`, the
  collections script, `TELEGRAM_API_BASE` and the notifier (`tests/test_release_fixes_034.py`,
  `test_vendor_gates.ShimCredentialUrl`), each with a plain-URL control.
  - Every copy of the rule is tested, as a unit and through each client, over the 40 forms
    in `tests/url_forms.py`. They include:
    - `@`, `%40`, `%EF%BC%A0` and `%EF%B9%AB` in upper, lower and mixed case;
    - the NFKC forms, among them characters that become an authority end;
    - tab and newline forms;
    - an `@` inside the password with text after it.
  - Every copy and client is also tested over a generated sweep. It takes every non-ASCII
    code point whose NFKC form holds `/`, `?`, `#`, `@`, `\`, `:` or `%` (23 of them) and
    places each in four positions around the userinfo, which gives 92 URLs.
  - A parser oracle checks every form. Whenever urllib or httpx reads userinfo (on the URL as
    written or on its NFKC form), or raises with the password in its message, every copy
    refuses the URL. The same holds for a parser that also stops at `\`.
  - The password must reach no proxy (raw or as a Basic credential), log, exception, output,
    verdict file or notifier body.
  - Six forms with an `@` outside the authority must be sent as configured.
- `test_vendor_gates.CredentialUrl`: a recording proxy on a free 127.0.0.1 port receives
  nothing for every credentialed `OLLAMA_URL` form of `tests/url_forms.py` (and one without a
  port), and the password is in no output or file; a URL with an `@` outside the authority is
  sent; a plain URL
  does reach it (control); an unbuildable URL blocks instead of crashing; a 301/302/303/307/308
  from the judge is not followed (the redirect target receives nothing) and blocks.
  `test_patch_is_only_the_vendor_substitutions` undoes the credential fix exactly
  (`_without_credential_fix`) before comparing with the reviewed base. On every host,
  `test_credential_fix_undo_applies` asserts that the undone gate's sha256 is the 73acb06
  gate's (`2c233db0…`).
- `tests/test_release_fixes_034.py`: the embedding clients refuse every credentialed URL
  form before any request reaches a recording proxy; control with a plain URL.
- `scripts/tests/test_verify_governance_venv_location.py`: the venv check run from a
  skeleton checkout in another directory checks that checkout; `GOVERNANCE_PLUGIN_DIR`
  overrides it.
- `test_bypass_classes` H-8 bounds (50 ms) and `test_gate_session_start` listing work (60 ms) now use the harness's `load_scaled` factor, as `test_fuzz` does for the same 50 ms budget: exact at a 1-minute load of 2 or less, scaled by load / 2 above it, capped at 8x, with a TIMING line. They failed on a busy machine at load 13 with an unscaled bound. A 10x slower classifier or listing still fails. `test_timing_load` pins that both files use the helper.
- `test_ledger` pins that case and whitespace variants of the pre-0.3.4 accept action name are not mapped to `accepted_by_operator`: the reader hashes the exact string, never a normalised one.
- A stale installer pin now fails the suite and CI: `scripts/tests/test_host_constants_repin.py::CommittedPinsAreCurrent` runs `repin-installers.py --check` on the tree, and `.github/workflows/ci.yml` runs it as its own step before `pytest` (its comment now says that only a shallow clone skips the history cross-check).
- `test_harden_gate_supersede`: `PreSquashBlock` pins the fixture's pre-squash block and checks what the block covers (data lines and their endings above the marker; not comments, not lines below it).
- `test_vendor_gates`: the vendored `harness/gates.py` must equal the root-owned original in code (its module docstring was reworded); decisions of an installed gate and the vendored patch are compared without the reworded "Check with:" advice line; the base-patch shape check lists the reworded docstring lines and ignores blank lines.

### Docs
- `change_impact/docs/verification.md` was a 1,462-line build log (task readbacks, review
  rounds, replay figures of one installation, tooling incidents). It is now a verification
  guide: what the gate assumes about Claude Code and how to check it before installing
  (V-1 to V-6), which test suite covers what and how to run them, how to prove an installed
  gate denies, records and blocks (V-2, V-6 part 2), the latency budgets, the classifier
  narrowings and the H-DOCKER decision, the departure numbers the replay report prints, and
  the known limits (accepted residuals R5-*, the Stop gate's evidence limits, open classifier
  limits, each checked against the current classifier). The spec and test references point
  at its sections.
- `guards/examples/estate.example.yaml` is now an invented estate (edge proxy, application
  host, database, CI build host) with different roles and rules; it no longer mirrors one
  operator's estate. It still has an enforced constraint of every predicate kind the engine
  implements, plus `external` and `false` entries. Its suite gains a kind-coverage layer
  (every implemented kind has an enforced constraint, each of those fires in a case, all
  three `enforced` states appear, `--coverage` lists every id) and runs 62 checks (was 47).
  `estate_constraint_gate.py` lists `forbidden_path` among its kinds, and its precondition
  and SSH-port messages no longer assume a mesh-VPN restart or the operator's SSH config.
- Said honestly: `harden-hook-env.sh` installs only on the host it was written for (it pins
  two user scripts of that host, which are not shipped); the data-classification hard
  stop runs only with `CLAUDE_DATA_CLASSIFICATION_GATE=1` in Claude Code's environment, for the
  whole session; a policy `human_gate` is an audited allow with no permission prompt;
  `forensic_retention_days` and `dashboard_port` are loaded and unused and nothing purges
  forensic events; the audit log is append-only by convention (no trigger, hash chain or
  signature); `--migrate-from` should run with no session open on the old install; the
  approval files live under `~/.claude/state` whatever `CLAUDE_CONFIG_DIR` is.
- OVERVIEW lists the two armed hooks (it listed seven); CONFIGURATION documents 15 more
  environment variables; INSTALL, SECURITY, ADMINISTRATOR, audit-ingest-receiver,
  guards/README and the change-impact spec correct stale versions, paths, pins, counts and
  commands.
- SBOM: `docs/governance.cyclonedx.json` is regenerated from the current lock (trivy 0.74.0,
  CycloneDX 1.7, all 21 packages in `requirements.txt`, dated 2026-11-05). The committed file
  was a 2026-07-27 trivy 0.69.1 snapshot (CycloneDX 1.6) that lagged the lock on certifi, h2
  and urllib3. `docs/SBOM.md` now says what the file is; it described a hand-authored
  CycloneDX 1.5 document of direct dependencies only. The new snapshot carries no artifact
  hashes; `requirements.txt` holds them.
- The change-impact spec and verification notes describe the product, not one installation:
  no notes-vault frontmatter, no unshipped host gates in the install-impact table (§13) or in
  V-4, no named deployment machines in §19, and no build-session byline or shadow-log
  census of one run.
- Removed two estate-specific documents that were not product documentation:
  `scripts/docs/hook-env-audit.md` (an install log with private hashes and hosts) and
  `change_impact/docs/analysis.md` (an analysis of one installed tree). Machine-specific
  temp paths in test fixtures are now synthetic.

### Upgrade notes
- **Frozen root installers refuse this release's files until they are replaced.** 0.3.4
  changes files the root installers pin by sha256:
  - `harden-hook-env.sh` pins `scripts/vendor/harness/gates.py` (was `7d8c5271…`),
    `scripts/vendor/completion_claim_gate.py`, `scripts/vendor/notify_shim.py`,
    `scripts/disable_all_hooks_tripwire.py`,
    `scripts/hook_env_wrap.py` and `scripts/governance_pycache.py`;
  - `install-second-workstation-core-guards.sh` pins the tripwire, `hook_env_wrap.py`,
    `governance_pycache.py`, `guards/destructive_action_guard.py`,
    `guards/credential_write_guard.py`, `guards/secret_output_guard.py`,
    `guards/redact-secrets.py` and the shared modules `guards/text_masking.py` and
    `guards/_vendor/stop_chain.py`;
  - `install-change-impact-gate.sh` pins `change_impact/change_impact_gate.py`,
    `change_impact/impact_ledger.py`, `change_impact/change_impact_classifier.py`,
    `change_impact/build_settings_candidate.py`, `scripts/change-impact-ctl.sh` and the two
    shared modules.

  Every one of these changed in comments, docstrings or messages only, except where an
  entry above says otherwise. An installed hardened copy of any of them therefore differs
  from the release's pin (`harden-hook-env.sh --status` reports `DIFFERS from pin` for its
  files) until it is reinstalled
  from the release's installers.

  A frozen copy of an earlier installer (for example the root-owned
  `/usr/local/governance-lib/harden-hook-env.sh`) checks the files it stages from the checkout
  against its own pins. Its install therefore stops before it changes anything, with
  `Refusing: gates.py sha256 <new> != pinned 7d8c5271…` (or `MANIFEST PIN MISMATCH` for
  the change-impact installer). With the frozen `harden-hook-env.sh`, `--status` and
  `--revert` keep working. `--check-v7b` and `--upgrade-v7b` from the frozen copy refuse too
  (`Refusing: hook_env_wrap.py sha256 <new> != pinned <old>`): V-7b stages `verified_run.py`,
  `hook_env_wrap.py` and `governance_pycache.py`, and 0.3.4 changes the docstrings of the
  last two. Run them from the release's installer once it is the frozen copy. The steps to
  install 0.3.4:
  1. Review the release's installer.
  2. Copy it over the frozen copy (root-owned, as its header and spec §11.1 describe).
  3. Run the install from that new frozen copy. On an already hardened host, run `--revert`
     first: the install refuses managed commands that are already converted.

  Until then, the release's `harden-hook-env.sh --status` reports an installed earlier
  `gates.py` as `DIFFERS from pin`. The install overwrites `gates.py` whatever is installed,
  so no earlier `gates.py` sha needs to stay accepted. The installed completion gate is
  different: the install refuses an unknown one. `harden-hook-env.sh` therefore accepts every
  earlier vendored patch (`GATE_PRIOR_PATCHED_SHAS`, now including `99f6bfdb…`, `3373a3a6…`, `2c233db0…`, `8ce31b0f…`, `f9e3eba9…` and `ed8c121e…`).
- **`CODEX_PATH`.** The old tripwire allowed exactly one `CODEX_PATH` in a project env, the
  QA shim under the governed account's `~/.local/bin`, and refused every other value. 0.3.4
  allows any value by default. To keep the old restriction, run
  `python3 scripts/set-host-constants.py --user <you> --codex-path <home>/.local/bin/<shim file name>`
  with the shim path the old tripwire allowed. Review and commit the change, then reinstall the
  tripwire (`harden-hook-env.sh` or `install-second-workstation-core-guards.sh`): the script
  re-pins the installers, so the installed tripwire no longer matches until it is reinstalled.

## 0.3.3 — 2026-11-02

Patch: archive labels belong to a source however its path is spelled, and tests pin five
more migration guarantees. Nothing to do by hand.

### Fixed
- `--migrate-from` with a relative path could mix two old installs in one archive
  folder again. The migration marker recorded the path as typed (`governance`), and a
  later run resolved it against its own working directory, so a different
  `.../governance` given relatively from elsewhere was taken for the first one: its
  database went to `audit.1.db` in the first source's folder and its edited files with
  the same names were not archived. The same source given absolutely got a second,
  duplicate folder. No data was lost (sources are never modified and every event was
  merged). The marker now records the resolved path (realpath), and a source reuses the
  label it already owns whatever the spelling: relative, absolute, through a symlink, or
  `.`.
- Markers written by 0.3.0-0.3.2 are still read. Absolute paths in them are resolved as
  before. A relative path in them cannot be resolved (the directory it was relative to is
  unknown), so its label is treated as owned by no source that can be named: it is never
  reused and nothing is mixed into it. A later `--migrate-from` of that source writes a
  new `<label>-N` folder (a duplicate copy, never a mix or a loss).

### Tests
- Relative, absolute and symlinked spellings of the same source, from different working
  directories, keep one label; a different same-named source keeps its own; the marker
  holds resolved paths; nothing is lost and the sources are unchanged.
- A relative path in a 0.3.2-style marker is never reused and never mixed into.
- The first run that recorded a label owns it (a 0.3.1 marker can name two sources under
  one label).
- With the marker lost, an archive folder already on disk is never reused.
- Making `migrated/` owner-only never follows a symlink (the target's mode is unchanged).
- A symlinked sibling version that points to another sibling is skipped too, so that
  version is archived once.

### Docs
- `scripts/install-change-impact-gate.sh`: the `SHARED_SHA256_*` comment now says the
  pins are the sha256 of this repo's shipped `guards/_vendor/stop_chain.py` and
  `guards/text_masking.py` (installed into the governance dir by
  `install-second-workstation-core-guards.sh`). It named a `~/.claude` commit whose `text_masking.py`
  does not match the pin.

## 0.3.2 — 2026-11-01

Patch: migration archives become private and stay apart per source, and tests pin four
more migration guarantees. Nothing to do by hand.

### Fixed
- `migrated/` archives (copies of old audit dbs, policy files and logs) are now
  owner-only: directories 0700, files 0600, whatever the umask. They used to keep the
  umask's 0755/0644 and were private only because the data directory itself is 0700.
  Archives written by 0.3.0/0.3.1 get the new modes on the next
  `python -m governance.lib.paths --migrate-from DIR`; or run
  `chmod -R go= <data dir>/migrated`.
- Two old installs in directories with the same name (for example `/a/governance` and
  `/b/governance`, through `GOVERNANCE_LEGACY_ROOTS` or `--migrate-from`) are archived
  under `migrated/governance/` and `migrated/governance-2/` instead of being mixed into
  one folder, where the second one's edited files with the same names were dropped. Each
  label belongs to one source path, as recorded in the migration marker, so a repeat
  `--migrate-from` of either reuses its own folder. No data was lost before (sources are
  never modified, and every event was merged); only the archive was mixed.

### Tests
- A repeat `--migrate-from` after live edits to policy files, manifests,
  `session-state.json` and logs leaves those live files byte-identical.
- The data directory is 0700, and every archive directory/file is 0700/0600, under umask
  022 with 0644 sources, also after a repeat run that writes `audit.<n>.db`.
- A legacy row whose `event_id` is already in the live audit trail never replaces the
  live row (INSERT OR IGNORE, not OR REPLACE).
- A symlinked sibling version directory in the plugin cache is never a migration source,
  wherever it points, and is left untouched (documented in `governance/lib/paths.py`).

### Docs
- `scripts/install-second-workstation-core-guards.sh` and `scripts/docs/hook-env-audit.md` now say that
  the `stop_chain.py` / `text_masking.py` pins are the sha256 of this repo's shipped
  `guards/_vendor/stop_chain.py` (cb579852a2e2…) and `guards/text_masking.py`
  (28b4ad259903…). The audit table listed an older `text_masking.py` hash (ff73acaf…)
  that the installer refuses.

## 0.3.1 — 2026-10-31

Patch: one migration fix, tests that pin the 0.3.0 migration guarantees, and docs.
Nothing to do by hand.

### Fixed
- A repeat `python -m governance.lib.paths --migrate-from DIR` no longer overwrites the
  archived `migrated/<label>/state/audit.db`, as the documentation always said. An
  unchanged source is skipped; a source with new events since the last run is archived
  to `audit.<n>.db` beside the first copy. Its new events are still merged into the live
  audit trail as before.

### Tests
- 12 hook processes starting a first run at once on one data directory give exactly
  one migration run, no tracebacks and the full row count (pins the migration lock).
- A legacy audit db left by a killed session (`audit.db` with a non-empty `-wal` and a
  `-shm`, no process holding it) stays byte-identical after migration, and its
  WAL-only events are migrated (pins the read-through-a-private-copy rule).
- `scripts/tests/test_second_workstation_shared_modules.py` checks the installer's sha256 pins
  against the files this repo ships (`guards/`, `guards/_vendor/`, `scripts/`), which
  are the only bytes the installer accepts, instead of a private `~/.claude` checkout.

### Docs
- README: a warning that `claude plugin uninstall` deletes the data directory, and the
  audit trail with it, without printing anything. Keep it with
  `claude plugin uninstall --keep-data`, or set `GOVERNANCE_DATA_DIR` to a directory
  outside `~/.claude/plugins/data/`.

## 0.3.0 — 2026-10-31

Minor bump, not a patch: where the plugin keeps its data changes, and existing
installs are migrated on first run. Nothing to do by hand in the common case.

### Changed
- **State lives outside the plugin directory.** The audit trail (`audit.db`), the
  audit buffer, the manifest registry, session state, the audit token, agent manifests,
  the hook logs (formerly `governance/state/`) and your editable policy files now live
  in a per-user data directory: `GOVERNANCE_DATA_DIR`, else Claude Code's
  `${CLAUDE_PLUGIN_DATA}` (`~/.claude/plugins/data/governance-<marketplace>/`), else
  `${CLAUDE_CONFIG_DIR:-~/.claude}/governance/`. Before this, every plugin update
  installed into a new version directory and silently started an empty audit trail.
  See docs/CONFIGURATION.md, "Where governance keeps its data".
- **`state/*.yaml` are read-only templates.** `tool-tiers.yaml`, `host-allowlist.yaml`,
  `classification-patterns.yaml`, `security-config.yaml` and `manifests/unknown.yaml`
  are copied into the data directory on first run and never overwritten after that,
  so your edits survive updates. Edit the data-directory copies.
- `GOVERNANCE_PLUGIN_ROOT` now only says where to import the code from; it no longer
  moves state. The slash commands import from `${CLAUDE_PLUGIN_ROOT}` and read the same
  data directory as the hooks.
- The wrappers' "no QDRANT_API_KEY ... runs without Qdrant" and "venv python missing"
  notes print once per session (keyed by the `session_id` in the hook's stdin payload)
  instead of on every tool call. `GOVERNANCE_DEBUG=1` restores every-call output.
- `hooks/hooks.json` no longer carries `_history`, `_staged_out`, `_known_limitation`
  or `_revert`; Claude Code reported the top-level ones as unknown keys at ERROR level
  on every start. Their text is in docs/HOW-TO-USE.md ("Arming more hooks").

### Migration (automatic)
- On first run, under a lock, 0.3.0 copies state from the current plugin directory and
  from older version directories Claude Code still keeps beside it
  (`plugins/cache/<marketplace>/governance/<version>/`, kept 14 days after an update).
  Audit events from every old database are merged by `event_id`; each YAML file,
  manifest and state file comes from the newest old copy that has it; whole untouched
  copies go to `<data dir>/migrated/<plugin>-<version>/`. Nothing in the old
  directories is changed or deleted; each gets a `state/.migrated-to` note. The run is
  recorded in `<data dir>/.migrated-from-plugin-root.json` and does not repeat.
- **If your old install is somewhere else** (for example a hand-installed copy under
  `~/.claude/plugins/local/`, or an update older than 14 days whose directory Claude Code
  already removed), import it explicitly:
  `python -m governance.lib.paths --migrate-from /path/to/old/governance` (safe to repeat).
  `GOVERNANCE_LEGACY_ROOTS` replaces the automatic source list.
- **Uninstall now deletes the audit trail** with the rest of `CLAUDE_PLUGIN_DATA`
  unless you pass `claude plugin uninstall --keep-data`.
- Sessions still running 0.2.x keep writing to their old directory until restarted;
  events they write after the migration ran are not copied automatically (use
  `--migrate-from` on that directory).

### Added
- `governance/lib/paths.py` (resolution, seeding, migration; `python -m
  governance.lib.paths [--ensure | --migrate-from DIR]`), `hooks/lib/data-dir.sh` (the
  same resolution for the bash wrappers), `tests/test_data_dir.py`.

## 0.2.0 — 2026-10-29 dogfood port

Ports three months of production use back into the public plugin. Highlights first,
then everything a user must know to upgrade.

### Added
- **External-communication approval gate** (`governance/lib/approval_gates.py`,
  `hooks/approval_gate_hook.py`): outbound sends in the enforced tier (Artifact
  publish, email send/draft, calendar invites) are denied until the operator approves
  that exact content SHA-256 out of band; other outbound categories (code hosting,
  deploys, cloud storage, web fetch, automation, shell egress) are logged, not blocked.
  A data-classification hard stop for third-party data in gated skills. **Fails
  closed.** The outbound surface is one module, `guards/outbound_surface.py`.
- **Bundled out-of-band approver** `guards/telegram_approval.py` (off until
  `GOVERNANCE_BOT_TOKEN` / `GOVERNANCE_APPROVER_ID` are configured).
- **Change-impact gate** (`change_impact/`): a ledger-backed gate that denies
  high-risk changes (keys, ssh, settings/hooks, launchd/systemd, cron, firewall,
  destructive docker/compose, account and permission changes...) until a ledger entry
  lists what depends on the target and how each dependent is handled; Stop and
  SessionStart checks, shadow replay, smoke test, and its full test matrix. Estate
  catalogue externalized to `change_impact/estate.json` (synthetic default).
- **Audit-ingest receiver** (`governance/lib/audit_ingest_api.py`,
  `scripts/run-audit-ingest.sh`, example LaunchAgent, `docs/audit-ingest-receiver.md`)
  and the external-producer path in the audit bus.
- **Opt-in guards** (`guards/`, see `guards/README.md`): destructive-action guard,
  credential-write guard, secret-output guard + redactor, self-kill guard, estate
  constraint gate (generic engine + `examples/estate.example.yaml`), and the two
  interactive Stop gates — **dead-end gate** and **open-ended-question gate** — with
  their operator wording now in `stop-gates.json` instead of the code. None is armed by
  installing the plugin.
- **Shared dependency, vendored:** `guards/_vendor/stop_chain.py` (the "did this gate
  already block in this chain?" walk) is owned by the validation-gate project and
  vendored here unchanged (sha256 pinned by the installers). Update it from there.
- **Hardened-mode engines** (`scripts/verified_run.py`, `disable_all_hooks_tripwire.py`,
  `hook_env_wrap.py`, `governance_pycache.py`) and the per-host sudo installers, with
  `scripts/set-host-constants.py` and `scripts/repin-installers.py`. The generic
  installer is **proposed, not implemented**: `docs/HARDENED-MODE.md`.
- `state/manifests/unknown.yaml` — shipped top-level manifest (see Fixed).
- Docs: `docs/CONFIGURATION.md`, `docs/HARDENED-MODE.md`, `guards/README.md`,
  `config/governance.env.example`, this changelog.
- Tests: approval gates, audit ingest, external audit bus, provenance hook, the guard
  suites, the change-impact suites (run from `pytest` via `tests/test_script_suites.py`),
  a fresh-install test for the default hooks, version-sync test, stop-gate wording tests.

### Changed
- **Default hook set is conservative:** only the approval gate and the trust-broker
  pre-tool check (`pre_tool_check_wrapper.sh`) are registered in `hooks/hooks.json`.
  0.1.x registered all seven hooks; that set once caused a total tool blockage. The
  rest stay on disk — `docs/HOW-TO-USE.md#arming-more-hooks`.
- Hook wrappers take `GOVERNANCE_PYTHON` and `GOVERNANCE_SECRETS_HELPER`, and use an
  already-exported `QDRANT_API_KEY` first.
- `threat_detection.py`: curl `--request`/`-T` exfiltration detection.
  `trust_broker.py`: a Task/Agent call with no `subagent_type` maps to the harness
  default agent instead of being refused. `pre_tool_check.py` logs its fail-open path.
- `verified_run.py` and the tripwire derive the governed account's home from the
  password database (no hardcoded home).

### Fixed
- An armed `pre_tool_check` on a fresh install denied every tool ("Tool not in agent's
  permitted_tools") because no top-level manifest existed; `state/manifests/unknown.yaml`
  now ships.
- Kept from 0.1.x and re-applied onto the ported code: dashboard token minting requires
  the bootstrap secret (no anonymous operator tokens); manifest loading rejects path
  traversal; the audit buffer redacts credential-named fields and is created `0600`.
- `scripts/set-host-constants.py` now re-pins the installers in the same run (`--no-repin`
  opts out). A rewrite without a repin left `install-change-impact-gate.sh` refusing its
  own manifest. The launcher refusal now prints the installed and pinned sha256 and says
  to install this tree's launcher first (`harden-hook-env.sh --upgrade-v7b`).
- The change-impact host-integration suites read the governed account from the
  installers' HOST CONSTANTS instead of hardcoding the example account, so they give the
  same results on a tree configured for another account.
- The bytecode-cache tests (`test_governance_pycache`, `test_verified_run_pycache`) build
  their pyc names, forged bytecode and user-site path for `/usr/bin/python3`, the
  interpreter under test, instead of the interpreter running pytest. They failed when
  pytest ran from a venv of another Python version.

### Security
- **Dependency bumps (transitive, `requirements.txt`, re-locked with
  `pip-compile --generate-hashes --upgrade-package`):**
  - `certifi` 2026.7.22 → **2026.10.18** fixes CRITICAL GHSA-6q48-6c7w-9gw2 (via httpx/httpcore).
    **Release age:** PyPI `upload_time` is 2026-10-18T16:21:06, 11 days before this entry.
    That is under the project's 14-day minimum, but it is the only fixed release for a
    CRITICAL, so it is taken anyway.
  - `urllib3` 2.7.0 → **2.8.0** fixes HIGH CVE-2026-97687 and CVE-2026-97689 (via
    qdrant-client). Uploaded 2026-09-15, which clears the 14-day minimum.
  - `trivy fs --scanners vuln --severity HIGH,CRITICAL --skip-dirs .venv .` now reports
    0 HIGH / 0 CRITICAL. Re-install with
    `.venv/bin/pip install --require-hashes -r requirements.txt`.
- **PyJWT 2.13.0 → 2.15.1** (`requirements-dev.txt`, used at runtime by the optional
  dashboard API) fixes 1 CRITICAL (CVE-2026-102268, auth bypass) and 6 HIGH advisories.
  `requirements-dev.in` now floors `PyJWT>=2.14.0`; 2.15.1 was uploaded 2026-09-28, which
  clears the 14-day minimum. Dashboard installs: `pip install fastapi 'PyJWT>=2.14.0'`.
  The README and scan report now show how to trivy-scan every `requirements*.txt` file.
- **Scan claims dated:** the README and `docs/scan/scan-report.md` now tie "0 critical / 0 high"
  to the 0.1.x Code Hardener scan of 2026-07-24 and show the current trivy result next to it.
  `requirements-dev.txt` is outside trivy's default scope, and it still pins `pyjwt` 2.13.0
  (1 CRITICAL and 6 HIGH, fixed in 2.14.0). The scan report records this.
- Test fixture: a container name in `change_impact/tests/test_classifier.py` that pointed at
  an operator's private deployment is now the neutral `agent_api_1`. It keeps the same
  compose `<project>_<service>_<n>` shape and the same `H-DOCKER` expectation.

### Upgrade notes (config migration)
1. **Hooks:** if you relied on the 0.1.x hooks other than the two above, re-arm them
   one at a time (HOW-TO-USE). After upgrading, open a fresh session and confirm
   ordinary tools work.
2. **Approval gate:** Artifact publishes and email sends are now denied until you
   configure an approver (`docs/CONFIGURATION.md#approval-gate-and-the-approver`) —
   or remove the gate's entry from `hooks/hooks.json`.
3. **Manifests:** if you keep your own `state/manifests/unknown.yaml`, it is now a
   tracked file; keep your local edits or move them to a per-agent manifest.
4. **Interpreter:** point `GOVERNANCE_PYTHON` at a Python 3.11+ with
   `requirements.txt` installed if `python3` on your PATH lacks it.
5. **Guards / change-impact / hardened mode:** new and opt-in; nothing to migrate.
