# Guards

Claude Code hook scripts that complement the plugin's own hooks.

**Armed by installing the plugin** (`hooks/hooks.json`, through `hooks/guard_run.sh` and
`plugin_guard.py`): `destructive_action_guard.py`, `secret_output_guard.py`,
`credential_write_guard.py` and `self_kill_guard.py`. Each has its own off switch, a key
in `~/.claude/governance/guards.json` in your account's home (for example
`{"self_kill_guard": false}`; `$HOME` and `$CLAUDE_CONFIG_DIR` are not consulted; see
`examples/guards.example.json` and
[docs/CONFIGURATION.md](../docs/CONFIGURATION.md#guards-armed-on-install)). A guard that
cannot run (no Python 3.9+, a missing file) passes the call. None of them ever answers
`allow`, so Claude Code's own permission prompts are unchanged. The first one's hook also
runs two checks with no switch: nothing in the session changes `guards.json`
(`plugin_guard.py`) or reaches the audit write gate's key (`audit_key_guard.py`).

**Opt-in:** every other guard here. You register each one yourself, one at a time, in
`~/.claude/settings.json` (or, in hardened mode, root-owned managed settings — see
[docs/HARDENED-MODE.md](../docs/HARDENED-MODE.md)). Registering one of the four above
yourself as well runs it twice; harmless, but remove one. Every guard but one is
stdlib-only Python (3.9+), reads the hook JSON on stdin and prints a decision. The
exception is `estate_constraint_gate.py`, which imports PyYAML and fails open without it:
register it with an interpreter that has PyYAML (stock macOS `/usr/bin/python3` does not).

| Guard | Event / matcher | What it does | Failure posture |
|---|---|---|---|
| `destructive_action_guard.py` (**armed on install**) | `PreToolUse` / `""` | Requires explicit operator confirmation before irreversible actions (recursive deletes, force pushes, `git add .`, dropping databases, VPS stop/firewall changes...). Override per call with `CONFIRMED_DESTRUCTIVE=1` after the operator confirms. Uses `text_masking.py`. | fail open |
| `credential_write_guard.py` (**armed on install**) | `PreToolUse` / `Write\|Edit\|MultiEdit\|NotebookEdit` (the plugin adds the memory server's `memory_store`) | Blocks a real-looking credential VALUE being written into a file; placeholders, `${VAR}` and `os.environ` lookups pass. | fail open |
| `secret_output_guard.py` + `redact-secrets.py` (**armed on install**) | `PreToolUse` / `Bash` (the plugin adds `Monitor`) | Rewrites secret-touching commands (`cat .env`, `printenv TOKEN`, `docker inspect`, a heredoc...) so their output is piped through `redact-secrets.py`; denies shapes that cannot be wrapped (background, `nohup`). The rewrite carries no permission decision, so the command still goes through your permission rules. The redactor masks known key shapes and the literal values of secret files (extend with `redact-globs.txt`). | **fails closed** when it cannot redact: a risky command is denied if the redactor is missing or the interpreter path is not absolute; on a redactor error it masks again without the mount pieces, and withholds the output if that fails too; fails open on the guard's own exceptions |
| `install_gate_guard.py` | `PreToolUse` / `Bash` | A command that mentions an install-capable tool passes on its own only when it is exactly `pip install --no-deps --only-binary=:all: NAME==VERSION ...` and every package exists in its registry, is at least 14 days old and is in the gate's lock or on its allow-list (a root-owned policy directory; see the file's docstring). Every other such command, and every command it cannot read plainly, is refused and sent to the `web` approver; once a person approves it, the identical command passes until the request expires. Logs each registry miss (with an approver configured, inside the approval request's line) and each approver outcome. | **fail closed**: no policy, no registry answer, no publication date, an unreadable command or no usable approver is a refusal |
| `suppression_guard.py` | (CLI over a diff; CI or a pre-commit step, not a hook) | W2-7. Refuses a diff that adds a suppression marker (`noqa` incl. the file-level forms, `type: ignore`, `nosec`, `eslint-disable`, `@ts-ignore`, `nosemgrep`, `gitleaks:allow`...), newly skips or focuses a test (`pytest.mark.skip`, `pytestmark`, `it.skip(`, `it.only(`, `t.Skip(`, `@Disabled`...) or loosens lint, test, scan or CI config (an added ignore/exclude/disable, an entry in an ignore list, `continue-on-error: true`, `\|\| true`, `set +e`, a lowered coverage threshold, a rule taken out of `select`, a removed CI test or scan step, a deleted config file, a workflow moved out of `.github/workflows`), unless `.bulletproof/suppression-exceptions.json` on the checked side names the file, the line's text and a reason. A removed threshold or strictness setting counts as back only in the same file and table, at least as strict; a removed `select` rule only while the tool still selects it. A CI line that names a check tool may not change at all: it must come back word for word, or the diff is refused (not compared: the values of `needs`, cache keys, names and ids, plain install lines and the version in an unquoted `uses: action@version`). The refusal prints a ready exception entry; only the reason is left to write, and an entry with the placeholder is refused. Some harmless edits are refused, for example a check moved to another file or a threshold moved to another table: the docstring lists them, and an exception record for the removed line lets them pass. In `--base` mode the entries a change adds to the record are printed; protect `.bulletproof/` with CODEOWNERS. `python3 guards/suppression_guard.py --base origin/main --head HEAD`; `--diff FILE` checks a saved diff. Example record: `examples/suppression-exceptions.example.json`. Docs files are not checked for markers; limits are in the docstring. | **fails closed**: exit 2 (refused) when git, the diff, a file or the exception record cannot be read, the diff is truncated, or anything unexpected happens |
| `self_kill_guard.py` (**armed on install**) | `PreToolUse` / `Bash` | Refuses `kill`/`pkill` that would signal the Claude Code process itself or its ancestors. | fail open |
| `estate_constraint_gate.py` | `PreToolUse` / `Bash` and `Write\|Edit\|MultiEdit\|NotebookEdit` | Enforces a declarative estate model (`~/.claude/ontology/estate.yaml`): forbidden roles per host, required SSH port, placement of new services, expired credentials, rate limits, preconditions with cached probes, forbidden paths. See `examples/estate.example.yaml`; `--coverage` prints the rule map. | fail open |
| `dead_end_gate.py` | `Stop` / `""` (timeout 30) | Blocks a turn that ends with work remaining and no selectable next step. Wording from `stop-gates.json`. Continuation turns are shadow-logged unless `DEAD_END_GATE_CONTINUATION_MODE=live`. | fail open, never loops |
| `open_ended_question_gate.py` | `Stop` / `""` (timeout 30) | Blocks a turn that ends with an open-ended question instead of a choice list / `AskUserQuestion`. Wording from `stop-gates.json`. | fail open, never loops |
| `telegram_approval.py` | (library + CLI) | The bundled out-of-band approver for the plugin's approval gate. Off until configured (`GOVERNANCE_BOT_TOKEN`, `GOVERNANCE_APPROVER_ID`; see [docs/CONFIGURATION.md](../docs/CONFIGURATION.md)). | unconfigured = gate stays closed |
| `web_approval.py` | (library) | The `web` approver backend for the approval gate: a request file, and a decision file that only another account can have written. Off until a config file selects it (`GOVERNANCE_APPROVER=web`; see [docs/CONFIGURATION.md](../docs/CONFIGURATION.md)). | no valid decision before the request expires = deny |
| `outbound_surface.py` | (library) | The one definition of which tools are outbound and which tier is enforced, imported by the approval gate. | — |
| `session_collision_guard.py` | `PostToolUse` / `Read\|Write\|Edit\|MultiEdit\|NotebookEdit` and `PreToolUse` / `Write\|Edit\|MultiEdit\|NotebookEdit` | Catches a write to a file that changed since this session read or wrote it (stale read) or that another session wrote within the window (concurrent writer). Shadow-logs by default; `SESSION_COLLISION_ENFORCE=1` denies; `--report` prints the fire rate. State dir and window via `SESSION_COLLISION_STATE` / `SESSION_COLLISION_WINDOW_S`. | fail open |
| `leftover_cleanup_gate.py` | `Stop` / `""` (timeout 30) | Blocks a turn that ends while background shells, background agents or throwaway containers this session started are still running and the last 3 turns do not name them. Liveness via `lsof` / `docker inspect` (`LEFTOVER_CLEANUP_LSOF` / `LEFTOVER_CLEANUP_DOCKER`); wording from `stop-gates.json`. Uses `_vendor/stop_chain.py`. | fail open, never loops |
| `decision_nudge.py` | `PostToolUse` / `AskUserQuestion` | Advisory note after the user answers: record the ruling as a decision. Never echoes question or answer text; skips subagents. Wording from `memory-guards.json`; `DECISION_NUDGE_DISABLED=1` turns it off. | fail open, never blocks |
| `memory_first_gate.py` | `PostToolUse` / the recall tool, `PreToolUse` / `Bash` and `Grep\|Glob` | Denies infrastructure commands (ssh, firewalls, service managers, container lifecycle, remote copies) until the session has recalled memory (also a harmless command that contains such a word, for example a search for `ssh`); a broad (non-code) Grep/Glob before a recall gets an advisory note (`search_mode` `advise`/`deny`/`off`). Tool names, patterns and hint text from `memory-guards.json`. | fail open |
| `memory_markup_guard.py` | `PreToolUse` / the memory store tool | Denies a memory write whose `content` ends in leaked tool-call markup (`</content>`, `<parameter name=...>`); quoted or fenced mentions pass; an unquoted mention may be refused. Store tool names from `memory-guards.json` (default: bulletproof-memory's `memory_store`). | fail open |

Shared modules: `text_masking.py` (quote/markdown masking) and `_vendor/stop_chain.py`
(the "did *this* gate already block in this chain?" walk the Stop gates use to avoid
loops). `stop_chain.py` is **vendored** from the validation-gate project, which owns it;
update it from there, not here.

**bulletproof-core.** `destructive_action_guard`, `secret_output_guard`,
`credential_write_guard` and `self_kill_guard` are ported to bulletproof-core,
the framework-agnostic policy library, and the plugin decides them with it: `plugin_guard.py`
runs the core policy of the same name from `_vendor/bulletproof_core/`, a pinned subset
(`_vendor/VENDORED.json` holds the source commit and each file's sha256;
`tests/test_vendored_core.py` checks them). The launcher reads each vendored file once,
checks it against its pin and runs it (its compiled code is cached in the package's own
`__pycache__`, keyed by that pin); if a file is missing or differs, `_vendor/`
is a symlink, or a path resolves outside it, the launcher runs the guard's own file as
before and says so on stderr. `install_gate_guard.py`, `session_collision_guard.py`,
`hooks/approval_gate_hook.py` and the policy engine step of `hooks/pre_tool_check.py` load the
same copy themselves, and use their own code when it cannot be loaded or breaks
(`tests/test_vendored_core_hooks.py`). `session_collision_guard.py` records the session's own
finished writes itself, because the vendored core records reads only. When the launcher
refuses a call because of the audit key, the guard's own file says whether it denies the call too.
On the guards' recorded decisions (the core's golden corpus; for `session_collision_guard`
recorded again from the present guard) the output is the guard's, byte for byte, apart from
two listed self-kill cases (malformed payloads: the guard exited 1, the core exits 0; both
print nothing). Outside it the answers can differ. The policies are stricter in places: each
policy's module docstring under `_vendor/bulletproof_core/policies/` says where (for example, the
credential policy also scans the text-editor tool's `file_text` and `new_str`, and the
self-kill policy matches a `pkill` pattern by its literal text without running the regex,
erring toward denying). The install gate and the approval gate block a call when they cannot
write their answer on stdout. The session-collision guard differs in two known cases: it does
not write its logs through a symlink, so a writer seen only there is missed, and it reads a
session id that is a number as text (Claude Code sends text). The guard files stay as they are, apart
from the wording of one refusal in `credential_write_guard.py`, so manual registrations need no change; the hardened
installer's pin for that file is updated. Update the
vendored copy with `python3 scripts/update_vendored_core.py --core <bulletproof-core checkout>`,
never by hand.

The change-impact gate (ledger-backed review of risky changes) lives in
[`change_impact/`](../change_impact/) with its own spec in `change_impact/docs/spec.md`.

## Registering a guard

Use an absolute path to the guard. Example for the destructive-action guard and the
two Stop gates in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "", "hooks": [
        {"type": "command", "command": "/usr/bin/python3 /ABS/PATH/guards/destructive_action_guard.py", "timeout": 10}
      ]}
    ],
    "Stop": [
      {"matcher": "", "hooks": [
        {"type": "command", "command": "/usr/bin/python3 /ABS/PATH/guards/dead_end_gate.py", "timeout": 30},
        {"type": "command", "command": "/usr/bin/python3 /ABS/PATH/guards/open_ended_question_gate.py", "timeout": 30}
      ]}
    ]
  }
}
```

Arm one guard, open a fresh session, exercise ordinary tools, then arm the next.

## Configuration files (beside the guard)

| File | Read by | Example |
|---|---|---|
| `stop-gates.json` | the two Stop gates (or `STOP_GATES_CONFIG=<path>`) | `examples/stop-gates.example.json` |
| `redact-globs.txt` | `redact-secrets.py` | `examples/redact-globs.example.txt` |
| `guards.json` (administrator's), or `~/.claude/governance/guards.json` (yours) | `plugin_guard.py` — off switches for the four guards armed on install | `examples/guards.example.json` |
| `~/.claude/ontology/estate.yaml` | `estate_constraint_gate.py` | `examples/estate.example.yaml` |
| `memory-guards.json` | `memory_first_gate.py`, `memory_markup_guard.py`, `decision_nudge.py` (or `MEMORY_GUARDS_CONFIG=<path>`) | `examples/memory-guards.example.json` |

These are your private data and are gitignored. When the guards are installed
root-owned, install these files root-owned too, so a session cannot edit them.

## Tests

Each file in `tests/` is a plain script (exit 0 = pass). From the repo root, `pytest`
runs them all via `tests/test_script_suites.py`, each under a scratch `HOME`;
or run one directly, e.g. `python3 guards/tests/test_stop_gate_messages.py`.
`GUARD=<path>` / `GATE_PATH=<path>` / `REDACTOR=<path>` point a suite at a staged copy
before you install it.
